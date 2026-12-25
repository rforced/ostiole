package cli

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ostiole/internal/logging"
	"ostiole/internal/notify"
	"ostiole/internal/waflog"
)

// A second daemon on the same configuration is refused, and says which
// process holds it. The lock goes with the first, so a restart is free.
func TestOneDaemonPerConfiguration(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	release, err := lockDaemon(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = lockDaemon(dir)
	if err == nil || !strings.Contains(err.Error(), "already running") || !strings.Contains(err.Error(), strconv.Itoa(os.Getpid())) {
		t.Fatalf("second daemon: %v", err)
	}
	release()
	again, err := lockDaemon(dir)
	if err != nil {
		t.Fatalf("after the first stopped: %v", err)
	}
	again()
}

// Releasing the daemon lock must unlock the open file description even if a
// concurrently forked child still holds a duplicated descriptor before exec.
func TestLockDaemonReleasesWithInheritedFD(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	release, err := lockDaemon(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	lockPath, err := filepath.EvalSymlinks(filepath.Join(dir, ".serve.lock"))
	if err != nil {
		t.Fatalf("resolve lock path: %v", err)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	dupFD := -1
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err != nil || target != lockPath {
			continue
		}
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd < 0 {
			continue
		}
		dupFD, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("F_DUPFD_CLOEXEC(%d): %v", fd, err)
		}
		break
	}
	if dupFD < 0 {
		t.Fatalf("could not find open descriptor for %s", lockPath)
	}
	defer func() { _ = unix.Close(dupFD) }()

	release()
	again, err := lockDaemon(dir)
	if err != nil {
		t.Fatalf("re-locking while duplicated fd is open failed: %v", err)
	}
	defer again()
}

// ostiole status reports the backend of the daemon holding the
// configuration, read from its command line, and ignores whatever took
// the pid of one that has gone.
func TestStatusFindsTheDaemonsCommandLine(t *testing.T) {
	t.Parallel()
	dir, proc := t.TempDir(), t.TempDir()
	if got := daemonArgs(dir, proc); got != nil {
		t.Errorf("no daemon ever ran, yet found %q", got)
	}
	release, err := lockDaemon(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	pid := filepath.Join(proc, strconv.Itoa(os.Getpid()))
	cmdline := func(args ...string) {
		t.Helper()
		if err := os.MkdirAll(pid, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pid, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cmdline("/usr/local/bin/ostiole", "--config-dir", dir, "--network-backend", "none", "serve", "--tls")
	if got := flagValue(daemonArgs(dir, proc), "network-backend", "auto"); got != "none" {
		t.Errorf("backend = %q, want the daemon's none", got)
	}
	cmdline("/usr/local/bin/ostiole", "--config-dir="+dir, "serve")
	if got := flagValue(daemonArgs(dir, proc), "network-backend", "auto"); got != "auto" {
		t.Errorf("backend = %q, want the default a daemon without the flag runs with", got)
	}
	for _, args := range [][]string{
		{"/usr/bin/sleep", "60"},
		{"/usr/local/bin/ostiole", "--config-dir", "/etc/elsewhere", "serve"},
		{"/usr/local/bin/ostiole", "--config-dir", dir, "status"},
	} {
		cmdline(args...)
		if got := daemonArgs(dir, proc); got != nil {
			t.Errorf("%q taken for the daemon", args)
		}
	}
	if err := os.RemoveAll(pid); err != nil {
		t.Fatal(err)
	}
	if got := daemonArgs(dir, proc); got != nil {
		t.Errorf("a daemon that has gone, yet found %q", got)
	}
}

// A stopping daemon waits for its last writes, but not for ever.
func TestStopWaitsForTheLastWrites(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	var wg sync.WaitGroup
	wrote := false
	wg.Go(func() {
		time.Sleep(20 * time.Millisecond)
		wrote = true
	})
	if !waitFor(&wg, time.Minute, log) || !wrote {
		t.Error("returned before the write")
	}
	var stuck sync.WaitGroup
	block := make(chan struct{})
	defer close(block)
	stuck.Go(func() { <-block })
	started := time.Now()
	if waitFor(&stuck, 30*time.Millisecond, log) || time.Since(started) > 5*time.Second {
		t.Error("waited past the limit")
	}
}

type noticeCounter struct{ got []string }

func (n *noticeCounter) Notify(ev notify.Event) { n.got = append(n.got, ev.Kind) }

// An apply that is undone because nobody confirmed it wakes the refresher,
// as one that was reverted by hand does; other notices only pass.
func TestAnUnconfirmedApplyUndoneWakesTheRefresher(t *testing.T) {
	t.Parallel()
	next, woken := &noticeCounter{}, 0
	n := wakeOnRevert{next, func() { woken++ }}
	n.Notify(notify.Event{Kind: notify.KindApplyReverted})
	n.Notify(notify.Event{Kind: "something-else"})
	if woken != 1 {
		t.Errorf("woken %d times, want once", woken)
	}
	if want := []string{notify.KindApplyReverted, "something-else"}; len(next.got) != 2 || next.got[0] != want[0] || next.got[1] != want[1] {
		t.Errorf("passed on %v, want %v", next.got, want)
	}
}

func TestWarnInterfaceLoopMigration(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, content string, write bool) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.json")
		if write {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var buf bytes.Buffer
		log := slog.New(logging.Handler(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError})))
		warnInterfaceLoopMigration(context.Background(), path, log)
		return buf.String()
	}

	t.Run("v18 breakable member drop", func(t *testing.T) {
		t.Parallel()
		got := run(t, `{"version":18,"interfaces":[
			{"name":"br0","bridge":{"members":["eth1","br0.10"]}},
			{"name":"br0.10","vlan":{"parent":"br0","id":10}}
		]}`, true)
		for _, want := range []string{
			"broke an interface parent loop in the stored configuration: member br0.10 dropped from bridge br0; this repeats at every start until the next apply saves it",
			"interface=br0",
			"kind=bridge",
			"target=br0.10",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("log missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("v18 breakable vlan drop", func(t *testing.T) {
		t.Parallel()
		got := run(t, `{"version":18,"interfaces":[
			{"name":"br0","bridge":{"members":["br0.10"]}},
			{"name":"br0.10","vlan":{"parent":"br0","id":10}}
		]}`, true)
		for _, want := range []string{
			"broke an interface parent loop in the stored configuration: vlan parent br0 id 10 dropped from br0.10; this repeats at every start until the next apply saves it",
			"interface=br0.10",
			"kind=vlan",
			"target=br0",
			"vlanId=10",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("log missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("v18 breakable bond clears primary", func(t *testing.T) {
		t.Parallel()
		got := run(t, `{"version":18,"interfaces":[
			{"name":"bond0","bond":{"mode":"active-backup","members":["eth1","bond0.10"],"primary":"bond0.10"}},
			{"name":"bond0.10","vlan":{"parent":"bond0","id":10}}
		]}`, true)
		for _, want := range []string{
			"broke an interface parent loop in the stored configuration: member bond0.10 dropped from bond bond0, which also clears its primary; this repeats at every start until the next apply saves it",
			"interface=bond0",
			"kind=bond",
			"target=bond0.10",
			"clearedPrimary=true",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("log missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("v17 breakable runs step 17 then 18", func(t *testing.T) {
		t.Parallel()
		got := run(t, `{"version":17,"system":{"dnsServers":["fe80::1%eth0"]},"interfaces":[
			{"name":"br0","bridge":{"members":["eth1","br0.10"]}},
			{"name":"br0.10","vlan":{"parent":"br0","id":10}}
		]}`, true)
		want := "broke an interface parent loop in the stored configuration: member br0.10 dropped from bridge br0; this repeats at every start until the next apply saves it"
		if !strings.Contains(got, want) {
			t.Errorf("v17 log = %q", got)
		}
	})

	t.Run("v18 unbreakable loop", func(t *testing.T) {
		t.Parallel()
		got := run(t, `{"version":18,"interfaces":[
			{"name":"ppp0","pppoe":{"parent":"ppp1"}},
			{"name":"ppp1","pppoe":{"parent":"ppp0"}}
		]}`, true)
		for _, want := range []string{
			"the stored configuration has an interface parent loop the upgrade could not break, so it was left as it is; fix the loop under Interfaces and apply",
			`reason="interface parent loop: ppp0 -> ppp1 -> ppp0"`,
		} {
			if !strings.Contains(got, want) {
				t.Errorf("unbreakable log missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("v18 cap exceeded", func(t *testing.T) {
		t.Parallel()
		var parts []string
		for i := range 257 {
			a, b := fmt.Sprintf("v%da", i), fmt.Sprintf("v%db", i)
			parts = append(parts,
				fmt.Sprintf(`{"name":%q,"vlan":{"parent":%q,"id":10}}`, a, b),
				fmt.Sprintf(`{"name":%q,"vlan":{"parent":%q,"id":20}}`, b, a),
			)
		}
		got := run(t, `{"version":18,"interfaces":[`+strings.Join(parts, ",")+`]}`, true)
		want := "the stored configuration has an interface parent loop the upgrade could not break, so it was left as it is; fix the loop under Interfaces and apply"
		if !strings.Contains(got, want) || !strings.Contains(got, "more than 256 interface parent loops") {
			t.Errorf("cap log = %q", got)
		}
	})

	t.Run("silent when no loop or current version or missing file", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			raw   string
			write bool
		}{
			"v18 no loop":   {`{"version":18,"interfaces":[{"name":"eth0"},{"name":"eth0.10","vlan":{"parent":"eth0","id":10}}]}`, true},
			"v19 with loop": {`{"version":19,"interfaces":[{"name":"br0","bridge":{"members":["br0.10"]}},{"name":"br0.10","vlan":{"parent":"br0","id":10}}]}`, true},
			"missing file":  {"", false},
		} {
			if got := run(t, tc.raw, tc.write); got != "" {
				t.Errorf("%s: expected no log, got:\n%s", name, got)
			}
		}
	})
}

func TestLoadFakeFirewallLog(t *testing.T) {
	t.Parallel()
	writeFile := func(t *testing.T, body string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "fwlog.json")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("with sequence numbers", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, `[
			{"seq":20,"time":"2026-12-12T14:30:00Z","kind":"rule","ruleId":"r2","action":"drop","family":"ipv4","src":"198.51.100.2","dst":"192.0.2.10"},
			{"seq":10,"kind":"rule","ruleId":"r1","action":"drop","family":"ipv4","src":"198.51.100.1","dst":"192.0.2.10"}
		]`)
		ring, err := loadFakeFirewallLog(p)
		if err != nil {
			t.Fatal(err)
		}
		if ring.Oldest() != 10 || ring.Newest() != 20 {
			t.Fatalf("oldest=%d newest=%d, want 10 and 20", ring.Oldest(), ring.Newest())
		}
		e10, ok := ring.Get(10)
		if !ok || e10.RuleID != "r1" || e10.Time.IsZero() {
			t.Errorf("seq 10 = %+v (ok=%v), want r1 with filled time", e10, ok)
		}
		e20, ok := ring.Get(20)
		if !ok || e20.RuleID != "r2" || !e20.Time.Equal(time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)) {
			t.Errorf("seq 20 = %+v (ok=%v), want r2 at 2026-12-12T14:30:00Z", e20, ok)
		}
	})

	t.Run("without sequence numbers", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, `[
			{"kind":"rule","ruleId":"first","action":"drop","family":"ipv4","src":"198.51.100.1","dst":"192.0.2.10"},
			{"time":"2026-12-12T14:31:00Z","kind":"rule","ruleId":"second","action":"reject","family":"ipv4","src":"198.51.100.2","dst":"192.0.2.10"}
		]`)
		ring, err := loadFakeFirewallLog(p)
		if err != nil {
			t.Fatal(err)
		}
		if ring.Oldest() != 1 || ring.Newest() != 2 {
			t.Fatalf("oldest=%d newest=%d, want 1 and 2", ring.Oldest(), ring.Newest())
		}
		e1, ok := ring.Get(1)
		if !ok || e1.RuleID != "first" || e1.Time.IsZero() {
			t.Errorf("seq 1 = %+v (ok=%v), want first with filled time", e1, ok)
		}
		e2, ok := ring.Get(2)
		if !ok || e2.RuleID != "second" {
			t.Errorf("seq 2 = %+v (ok=%v), want second", e2, ok)
		}
	})

	t.Run("empty array", func(t *testing.T) {
		t.Parallel()
		ring, err := loadFakeFirewallLog(writeFile(t, `[]`))
		if err != nil {
			t.Fatal(err)
		}
		if ring.Oldest() != 0 || ring.Newest() != 0 {
			t.Errorf("empty ring oldest=%d newest=%d, want 0 and 0", ring.Oldest(), ring.Newest())
		}
	})

	t.Run("bad JSON", func(t *testing.T) {
		t.Parallel()
		if _, err := loadFakeFirewallLog(writeFile(t, `{not json`)); err == nil {
			t.Error("bad JSON succeeded, want error")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		t.Parallel()
		if _, err := loadFakeFirewallLog(filepath.Join(t.TempDir(), "missing.json")); err == nil {
			t.Error("missing file succeeded, want error")
		}
	})
}

func TestLoadFakeWAFAndRequestLogs(t *testing.T) {
	t.Parallel()
	writeFile := func(t *testing.T, body string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "fake.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("waf defaults zero logged to event time or now", func(t *testing.T) {
		t.Parallel()
		recent := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Second)
		p := writeFile(t, `[
			{"time":"`+recent.Format(time.RFC3339)+`","site":"app","client":"203.0.113.1","verdict":"blocked"},
			{"site":"app","client":"203.0.113.2","verdict":"would-block"}
		]`)
		l, err := loadFakeWAFLog(p)
		if err != nil {
			t.Fatal(err)
		}
		held, _ := l.Held()
		if held != 2 {
			t.Fatalf("waf held = %d, want 2", held)
		}
		buf := make([]waflog.Entry, 4)
		n, _ := l.Before(0, buf)
		if n != 2 || buf[0].Logged.IsZero() || !buf[1].Logged.Equal(recent) {
			t.Errorf("waf entries = %+v", buf[:n])
		}
	})

	t.Run("request log defaults zero time", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, `[
			{"site":"app","client":"203.0.113.1","method":"GET","host":"app.example.com","path":"/","status":502,"by":"proxy","duration":2.5}
		]`)
		l, err := loadFakeRequestLog(p)
		if err != nil {
			t.Fatal(err)
		}
		held, oldest := l.Held()
		if held != 1 || oldest.IsZero() {
			t.Fatalf("requests held=%d oldest=%v", held, oldest)
		}
	})
}

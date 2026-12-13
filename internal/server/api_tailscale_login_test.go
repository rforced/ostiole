package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/network"
	"ostiole/internal/services"
	"ostiole/internal/store"
	"ostiole/internal/tailscale"
)

// loginRig is a router whose Tailscale is installed, running and applied on,
// with the interface in the saved configuration, so a login gets as far as
// tailscale up.
func loginRig(t *testing.T, cli *tsCLI) *pkgRig {
	t.Helper()
	rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}})
	markApplied(t, rig.backend, tailscaleConfig())
	return rig
}

// pushed waits for the push a login ends with, the last file it touches, so a
// test does not end while the login still writes into its folder.
func pushed(t *testing.T, cli *tsCLI) {
	t.Helper()
	waitFor(t, func() bool { _, ok := cli.ran("set"); return ok }, "the login never pushed its preferences")
}

func logins(t *testing.T, rig *pkgRig) []audit.Event {
	t.Helper()
	events, err := rig.log.Events()
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, ev := range events {
		if ev.Action == audit.TailscaleLogin {
			out = append(out, ev)
		}
	}
	return out
}

// An attempt is in the log whatever came of it, since --reset has landed by
// the time it fails.
func TestTailscaleLoginIsAuditedWhateverItsOutcome(t *testing.T) {
	t.Parallel()
	t.Run("signed in with a key", func(t *testing.T) {
		t.Parallel()
		hold := make(chan struct{})
		release := sync.OnceFunc(func() { close(hold) })
		t.Cleanup(release)
		cli := &tsCLI{status: tsRunningStatus, stream: `{"BackendState":"Running"}` + "\n", hold: hold}
		rig := loginRig(t, cli)
		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-x"})
		if rec.Code != http.StatusOK {
			t.Fatalf("login: %d %s", rec.Code, rec.Body)
		}
		got := logins(t, rig)
		if len(got) != 1 || got[0].Detail != "" || got[0].By.Name != "alice" {
			t.Errorf("audit = %+v, want one entry by alice with no detail", got)
		}
		release()
		cli.loginEnded(t)
		if got := logins(t, rig); len(got) != 1 {
			t.Errorf("audit = %+v, want the one entry", got)
		}
	})
	t.Run("refused by tailscale", func(t *testing.T) {
		t.Parallel()
		cli := &tsCLI{status: tsRunningStatus, stream: "{\n\t\"Error\": \"invalid key: not found\"\n}\n"}
		rig := loginRig(t, cli)
		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-wrong"})
		if rec.Code == http.StatusOK {
			t.Fatalf("login with a refused key: %d %s", rec.Code, rec.Body)
		}
		pushed(t, cli)
		got := logins(t, rig)
		if len(got) != 1 || got[0].Detail != "error: invalid key: not found" || got[0].By.Name != "alice" {
			t.Errorf("audit = %+v, want one entry by alice with the error", got)
		}
	})
	t.Run("the key stays out of the detail", func(t *testing.T) {
		t.Parallel()
		cli := &tsCLI{status: tsRunningStatus, stream: `{"Error":"invalid key tskey-wrong: not found"}` + "\n"}
		rig := loginRig(t, cli)
		rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-wrong"})
		pushed(t, cli)
		got := logins(t, rig)
		if len(got) != 1 || strings.Contains(got[0].Detail, "tskey-wrong") || !strings.HasPrefix(got[0].Detail, "error: invalid key ") {
			t.Errorf("audit = %+v, want the error without the key", got)
		}
	})
	t.Run("not tried", func(t *testing.T) {
		t.Parallel()
		cli := &tsCLI{status: tsRunningStatus}
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli})
		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("login with no daemon: %d %s", rec.Code, rec.Body)
		}
		if got := logins(t, rig); len(got) != 0 {
			t.Errorf("a login that never reached tailscale up was audited: %+v", got)
		}
	})
}

// A login that needs a browser is in the log once, when up has exited: signed
// in, or why not, and never "signed in" for a link nobody opened.
func TestTailscaleBrowserLoginIsAuditedWhenItEnds(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		upErr  error
		detail string
	}{
		"signed in": {nil, ""},
		"gave up":   {errors.New("timeout waiting for Tailscale service to enter a Running state"), "error: timeout waiting for Tailscale service to enter a Running state"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hold := make(chan struct{})
			release := sync.OnceFunc(func() { close(hold) })
			t.Cleanup(release)
			cli := &tsCLI{
				status: tsRunningStatus,
				stream: `{"AuthURL":"https://login.tailscale.com/a/abc"}` + "\n",
				hold:   hold,
				upErr:  tc.upErr,
			}
			rig := loginRig(t, cli)
			rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
			if rec.Code != http.StatusOK {
				t.Fatalf("login: %d %s", rec.Code, rec.Body)
			}
			if got := logins(t, rig); len(got) != 0 {
				t.Errorf("audit = %+v while the link waits, want nothing yet", got)
			}
			release()
			cli.loginEnded(t)
			got := logins(t, rig)
			if len(got) != 1 || got[0].Detail != tc.detail || got[0].By.Name != "alice" {
				t.Errorf("audit = %+v, want one entry by alice with detail %q", got, tc.detail)
			}
		})
	}
}

// A turn-off ends a login before it puts the shields up, and the log says why
// the login did not finish. One still waiting for its first answer, a key login
// or a browser login before its link, is answered as turned off too.
func TestTailscaleTurnOffEndsALoginInFlight(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		stream string
		key    string
	}{
		"a browser login waiting on its link": {stream: `{"AuthURL":"https://login.tailscale.com/a/abc"}` + "\n"},
		"a browser login before its link":     {},
		"a key login":                         {key: "tskey-auth-k123"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hold := make(chan struct{})
			t.Cleanup(sync.OnceFunc(func() { close(hold) }))
			cli := &tsCLI{status: tsRunningStatus, stream: tc.stream, hold: hold, endOnCancel: true}
			rig := loginRig(t, cli)
			replied := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				replied <- rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": tc.key})
			}()
			waitFor(t, func() bool { _, ok := cli.ran("up"); return ok }, "up never ran")
			// The engine's backend is another value over the same directory.
			off := &services.Tailscale{
				Dir: rig.backend.Dir, Cmd: tsUnit{installed: true, active: true},
				Client:   &tailscale.Client{Bin: "tailscale", Run: cli},
				LookPath: func(string) string { return "/usr/sbin/tailscaled" },
			}
			if err := off.Apply(t.Context(), network.Files{}); err != nil {
				t.Fatal(err)
			}
			if ended, set := cli.at("up-ended"), cli.at("set"); ended < 0 || set < ended {
				t.Errorf("up ended at %d and the shields went up at %d, want up ended first", ended, set)
			}
			if !off.ShieldsUp() {
				t.Error("no record that the shields went up")
			}
			var rec *httptest.ResponseRecorder
			select {
			case rec = <-replied:
			case <-time.After(5 * time.Second):
				t.Fatal("the login never answered")
			}
			if tc.stream == "" && (rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Tailscale was turned off")) {
				t.Errorf("answer = %d %s, want 400 and that Tailscale was turned off", rec.Code, rec.Body)
			}
			waitFor(t, func() bool {
				got := logins(t, rig)
				return len(got) == 1 && got[0].Detail == "error: Tailscale was turned off"
			}, "the login was not recorded as ended by the turn-off")
		})
	}
}

// up gives up on a link nobody opened after its own timeout, and says so; the
// login's own time runs past that, so its kill does not cut up's words short.
func TestTailscaleLoginOutlastsUpsOwnTimeout(t *testing.T) {
	t.Parallel()
	cli := &tsCLI{status: tsRunningStatus, stream: `{"AuthURL":"https://login.tailscale.com/a/abc"}` + "\n"}
	rig := loginRig(t, cli)
	began := time.Now()
	rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
	argv, _ := cli.ran("up")
	if !strings.Contains(argv, "--timeout="+tailscale.UpTimeout.String()) {
		t.Errorf("up = %q, want --timeout=%s", argv, tailscale.UpTimeout)
	}
	cli.mu.Lock()
	ctx := cli.upCtx
	cli.mu.Unlock()
	if deadline, ok := ctx.Deadline(); !ok || deadline.Sub(began) <= tailscale.UpTimeout+5*time.Second {
		t.Errorf("the login's time ends %v after it began, want well past up's %v", deadline.Sub(began), tailscale.UpTimeout)
	}
	pushed(t, cli)
}

// BeginLogin can wait for the prefs lock behind a push or an apply. The login's
// time starts once it has the lock, so up still gets all of its own.
func TestTailscaleLoginTimeStartsOnceTheLockIsHad(t *testing.T) {
	t.Parallel()
	cli := &tsCLI{status: tsRunningStatus, stream: `{"AuthURL":"https://login.tailscale.com/a/abc"}` + "\n"}
	rig := loginRig(t, cli)
	lock, err := os.OpenFile(filepath.Join(rig.backend.Dir, "prefs.lock"), os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(500 * time.Millisecond)
		_ = lock.Close()
	}()
	rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
	cli.mu.Lock()
	ctx, at := cli.upCtx, cli.upAt
	cli.mu.Unlock()
	if ctx == nil {
		t.Fatal("up was never run")
	}
	want := tailscale.UpTimeout + 15*time.Second - 200*time.Millisecond
	if deadline, ok := ctx.Deadline(); !ok || deadline.Sub(at) < want {
		t.Errorf("up had %v of the login's time left, want at least %v", deadline.Sub(at), want)
	}
	pushed(t, cli)
}

// Once Tailscale is off a login does not start, whatever the configuration
// still says while the turn-off waits for its confirm.
func TestTailscaleLoginNeedsTailscaleApplied(t *testing.T) {
	t.Parallel()
	cli := &tsCLI{status: tsRunningStatus, stream: `{"AuthURL":"https://login.tailscale.com/a/abc"}` + "\n"}
	rig := loginRig(t, cli)
	if err := os.Remove(rig.backend.EnvPath()); err != nil {
		t.Fatal(err)
	}
	rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "apply the Tailscale interface first") {
		t.Errorf("login with Tailscale off: %d %s", rec.Code, rec.Body)
	}
	if _, ok := cli.ran("up"); ok {
		t.Error("a login with Tailscale off reached tailscale up")
	}
}

// A key pasted with a space or a line break round it is the key: up is given it
// trimmed, and an error that echoes it reaches neither the log nor the caller.
func TestTailscaleLoginTrimsTheKeyAndStrikesItOut(t *testing.T) {
	t.Parallel()
	cli := &tsCLI{status: tsRunningStatus, stream: `{"Error":"invalid key tskey-wrong: not found"}` + "\n"}
	rig := loginRig(t, cli)
	rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": " tskey-wrong\n"})
	if rec.Code == http.StatusOK {
		t.Fatalf("login with a refused key: %d %s", rec.Code, rec.Body)
	}
	if got := cli.keyRead(); got != "tskey-wrong" {
		t.Errorf("up read the key %q, want it trimmed", got)
	}
	if strings.Contains(rec.Body.String(), "tskey-") {
		t.Errorf("answer = %s, carries the key", rec.Body)
	}
	if got := logins(t, rig); len(got) != 1 || strings.Contains(got[0].Detail, "tskey-") {
		t.Errorf("audit = %+v, want one entry without the key", got)
	}
	pushed(t, cli)
}

// up would read a key that starts with "file:" from that path as root, and
// send what it read to a login server the administrator chose, so a key with
// anything but a key's characters never reaches it.
func TestTailscaleLoginRefusesAKeyThatIsNotAKey(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"file:/etc/shadow", "tskey abc", "tskey-x;y"} {
		cli := &tsCLI{status: tsRunningStatus, stream: `{"BackendState":"Running"}` + "\n"}
		rig := loginRig(t, cli)
		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": key})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%q: %d %s, want 400", key, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), key) {
			t.Errorf("%q: the answer quotes the key: %s", key, rec.Body)
		}
		if _, ok := cli.ran("up"); ok {
			t.Errorf("%q reached tailscale up", key)
		}
	}
}

// The key file is gone once up has exited, whether the login worked or not.
func TestTailscaleLoginLeavesNoKeyFile(t *testing.T) {
	t.Parallel()
	for name, cli := range map[string]*tsCLI{
		"signed in": {status: tsRunningStatus, stream: `{"BackendState":"Running"}` + "\n"},
		"refused":   {status: tsRunningStatus, stream: `{"Error":"invalid key: not found"}` + "\n", upErr: errors.New("exit status 1")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rig := loginRig(t, cli)
			rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-auth-k123"})
			pushed(t, cli)
			if got := cli.keyRead(); got != "tskey-auth-k123" {
				t.Errorf("up read the key %q", got)
			}
			if left, _ := filepath.Glob(filepath.Join(rig.backend.Dir, "login-key-*")); len(left) != 0 {
				t.Errorf("the key file outlived up: %v", left)
			}
		})
	}
}

// An error printed early does not mean tailscale up is gone, and a push
// beside it would race what it is still doing.
func TestTailscaleLoginPushesOnlyOnceUpHasExited(t *testing.T) {
	t.Parallel()
	hold := make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	cli := &tsCLI{
		status: tsRunningStatus,
		stream: `{"Error":"invalid key: not found"}` + "\n",
		hold:   hold,
		upErr:  errors.New("exit status 1"),
	}
	rig := loginRig(t, cli)
	rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-wrong"})
	if rec.Code == http.StatusOK {
		t.Fatalf("login with a refused key: %d %s", rec.Code, rec.Body)
	}
	time.Sleep(100 * time.Millisecond)
	if argv, ok := cli.ran("set"); ok {
		t.Fatalf("preferences pushed while up was still running: %s", argv)
	}
	release()
	waitFor(t, func() bool {
		argv, ok := cli.ran("set")
		return ok && strings.Contains(argv, "--update-check=false")
	}, "the preferences were not pushed once up had exited")
}

// An apply that turned Tailscale off has put the shields up and is taking the
// daemon down; a push after it would lower them again.
func TestTailscaleLoginPushesNothingOnceTailscaleIsOff(t *testing.T) {
	t.Parallel()
	for name, upErr := range map[string]error{
		"up worked": nil,
		"up failed": errors.New("timeout"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hold := make(chan struct{})
			cli := &tsCLI{
				status: tsRunningStatus,
				stream: `{"AuthURL":"https://login.tailscale.com/a/abc"}` + "\n",
				hold:   hold,
				upErr:  upErr,
			}
			rig := loginRig(t, cli)
			rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
			if rec.Code != http.StatusOK {
				t.Fatalf("login: %d %s", rec.Code, rec.Body)
			}
			if err := os.Remove(rig.backend.EnvPath()); err != nil {
				t.Fatal(err)
			}
			close(hold)
			cli.loginEnded(t)
			if argv, ok := cli.ran("set"); ok {
				t.Errorf("preferences pushed after Tailscale was turned off: %s", argv)
			}
		})
	}
}

// An apply can change the preferences while a login waits in the browser,
// and even while its push waits for the lock. What is pushed once the login is
// through is what the latest apply wrote, read under that lock.
func TestTailscaleLoginThatWorkedPushesWhatTheLatestApplyWrote(t *testing.T) {
	t.Parallel()
	hold := make(chan struct{})
	cli := &tsCLI{
		status: tsRunningStatus,
		stream: `{"AuthURL":"https://login.tailscale.com/a/abc"}` + "\n",
		hold:   hold,
	}
	rig := loginRig(t, cli)
	rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	if argv, _ := cli.ran("up"); !strings.Contains(argv, "--hostname=fw") {
		t.Fatalf("up = %s, want the hostname the login began with", argv)
	}

	// An apply's push holds the prefs lock while the login ends.
	lock, err := os.OpenFile(filepath.Join(rig.backend.Dir, "prefs.lock"), os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	close(hold)
	time.Sleep(100 * time.Millisecond)
	// The apply wrote the new list and saves the configuration, and lets go.
	changed := tailscaleConfig()
	in, _ := changed.TailscaleInterface()
	in.Tailscale.Hostname = "renamed"
	in.Tailscale.AdvertiseRoutes = []string{"192.168.1.0/24"}
	markApplied(t, rig.backend, changed)
	if _, err := rig.store.Save(changed, "table inet ostiole {}\n", store.Author{}); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	cli.loginEnded(t)

	argv, ok := cli.ran("set")
	if !ok {
		t.Fatal("the preferences were not pushed")
	}
	for _, want := range []string{"--hostname=renamed", "--advertise-routes=192.168.1.0/24", "--update-check=false"} {
		if !strings.Contains(argv, want) {
			t.Errorf("missing %s in %s", want, argv)
		}
	}
	if strings.Contains(argv, "--hostname=fw") {
		t.Errorf("the preferences from before the apply were pushed: %s", argv)
	}
}

// A login that did not work has only had --reset land. The settings an apply
// may have changed since are the next apply's to write, and the shields are
// the removal's.
func TestTailscaleLoginThatFailedPushesOnlyWhatUpDoesNotTake(t *testing.T) {
	t.Parallel()
	for name, stream := range map[string]string{
		"refused early":      `{"Error":"invalid key: not found"}` + "\n",
		"gave up in the end": `{"AuthURL":"https://login.tailscale.com/a/abc"}` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hold := make(chan struct{})
			release := sync.OnceFunc(func() { close(hold) })
			t.Cleanup(release)
			cli := &tsCLI{status: tsRunningStatus, stream: stream, hold: hold, upErr: errors.New("exit status 1")}
			rig := loginRig(t, cli)
			rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
			release()
			waitFor(t, func() bool { _, ok := cli.ran("set"); return ok }, "the preferences up does not take were not pushed")
			argv, _ := cli.ran("set")
			if want := "tailscale set --auto-update=false --update-check=false --webclient=false"; argv != want {
				t.Errorf("set = %q, want %q", argv, want)
			}
		})
	}
}

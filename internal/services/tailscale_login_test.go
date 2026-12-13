package services

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/network"
	"ostiole/internal/tailscale"
)

// tsLog is a tailscale command line that writes each call into one log, beside
// the stop of the unit, in the order they land. onSet runs once a `tailscale
// set` has landed.
type tsLog struct {
	mu    sync.Mutex
	lines []string
	onSet func(args []string)
}

func (l *tsLog) add(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
}

func (l *tsLog) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	l.add("tailscale " + strings.Join(args, " "))
	if l.onSet != nil && len(args) > 0 && args[0] == "set" {
		l.onSet(args)
	}
	return nil, nil
}

func (l *tsLog) Stream(context.Context, string, ...string) (io.ReadCloser, func() error, error) {
	return nil, nil, errors.New("not used")
}

// between is what landed after the shields went up and before the unit
// stopped.
func (l *tsLog) between(t *testing.T) []string {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	up := slices.Index(l.lines, "tailscale set --shields-up=true")
	stop := slices.Index(l.lines, "systemctl disable --now "+TailscaleUnit)
	if up < 0 || stop < up {
		t.Fatalf("log = %q, want the shields up, then the stop", l.lines)
	}
	return l.lines[up+1 : stop]
}

// turnOffRig is a backend with Tailscale applied and its daemon running, whose
// calls go into one log, and a second value over the same directory, as the
// server holds beside the engine's.
func turnOffRig(t *testing.T) (ts, server *Tailscale, log *tsLog) {
	t.Helper()
	ts, cmd, _ := tailscaleBackend(t)
	if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
		t.Fatal(err)
	}
	cmd.active = true
	log = &tsLog{}
	ts.Client = &tailscale.Client{Bin: "tailscale", Run: log}
	cmd.onRun = func(name string, args []string) {
		if name == "systemctl" && len(args) > 0 && args[0] == "disable" {
			log.add(name + " " + strings.Join(args, " "))
		}
	}
	return ts, &Tailscale{Dir: ts.Dir, Client: &tailscale.Client{Bin: "tailscale", Run: log}}, log
}

// A login's push that comes while a turn-off is putting the shields up waits
// for the turn-off, and then finds Tailscale off and pushes nothing.
func TestTailscaleTurnOffKeepsAPushOutUntilTheDaemonStops(t *testing.T) {
	t.Parallel()
	ts, server, log := turnOffRig(t)
	pushed := make(chan bool, 1)
	log.onSet = func(args []string) {
		if !slices.Equal(args, []string{"set", "--shields-up=true"}) {
			return
		}
		go func() {
			ran, _ := server.PushIfApplied(context.Background(), nil, true)
			pushed <- ran
		}()
		// The push gets its chance to land in the window.
		select {
		case ran := <-pushed:
			pushed <- ran
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err := ts.Apply(t.Context(), network.Files{}); err != nil {
		t.Fatal(err)
	}
	if got := log.between(t); len(got) != 0 {
		t.Errorf("landed between the shields and the stop: %q", got)
	}
	select {
	case ran := <-pushed:
		if ran {
			t.Error("the push ran once Tailscale was off")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the push never ended")
	}
	if !ts.ShieldsUp() {
		t.Error("no record that the shields went up")
	}
}

// A login still running is ended, and its up has exited, before the shields go
// up: what it gave the daemon lands before them, never after.
func TestTailscaleTurnOffEndsALoginBeforeTheShieldsGoUp(t *testing.T) {
	t.Parallel()
	ts, server, log := turnOffRig(t)
	var ended atomic.Bool
	var exited func()
	exited, err := server.BeginLogin(t.Context(), func() {
		if ended.CompareAndSwap(false, true) {
			log.add("tailscale up --shields-up=false")
			go exited()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	// Left alone, the login finishes the moment the shields have gone up.
	log.onSet = func(args []string) {
		if slices.Equal(args, []string{"set", "--shields-up=true"}) && ended.CompareAndSwap(false, true) {
			log.add("tailscale up --shields-up=false")
		}
	}
	if err := ts.Apply(t.Context(), network.Files{}); err != nil {
		t.Fatal(err)
	}
	if got := log.between(t); len(got) != 0 {
		t.Errorf("landed between the shields and the stop: %q", got)
	}
	if !ts.ShieldsUp() {
		t.Error("no record once the login had ended")
	}
}

// A login the turn-off cannot end, here or in another process, may still take
// the shields down, so the turn-off goes on and leaves no record of them.
func TestTailscaleTurnOffBesideALoginItCannotEndLeavesNoRecord(t *testing.T) {
	t.Parallel()
	t.Run("one that does not stop", func(t *testing.T) {
		t.Parallel()
		ts, server, _ := turnOffRig(t)
		ts.loginWait = 50 * time.Millisecond
		exited, err := server.BeginLogin(t.Context(), func() {})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(exited)
		if err := ts.Apply(t.Context(), network.Files{}); err != nil {
			t.Fatalf("the turn-off failed: %v", err)
		}
		if ts.ShieldsUp() {
			t.Error("a record beside a login still running")
		}
		if ts.Applied() {
			t.Error("the turn-off did not finish")
		}
	})
	t.Run("one in another process", func(t *testing.T) {
		t.Parallel()
		ts, _, _ := turnOffRig(t)
		f, err := os.OpenFile(ts.path(tailscaleLoginLock), os.O_CREATE|os.O_RDONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
			t.Fatal(err)
		}
		if err := ts.Apply(t.Context(), network.Files{}); err != nil {
			t.Fatalf("the turn-off failed: %v", err)
		}
		if ts.ShieldsUp() {
			t.Error("a record beside another process's login")
		}
	})
}

// A child forked while a login lets its lock go holds a copy of the lock file
// until it execs. The lock is let go all the same, or a turn-off in that
// instant would take the login for one still running.
func TestTailscaleLoginLetsItsLockGoBesideACopyOfTheFile(t *testing.T) {
	t.Parallel()
	_, server, _ := turnOffRig(t)
	exited, err := server.BeginLogin(t.Context(), func() {})
	if err != nil {
		t.Fatal(err)
	}
	child := dupOpen(t, server.path(tailscaleLoginLock))
	t.Cleanup(func() { _ = syscall.Close(child) })
	exited()
	f, err := server.openLock(tailscaleLoginLock)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if free, err := tryLock(f, syscall.LOCK_EX); err != nil || !free {
		t.Errorf("the login's lock is still held: %v, %v", free, err)
	}
}

// up's --reset turns the update check back on whatever came of the login, so
// the push after a login always turns it off again: with the list an apply
// wrote missing, or written before it carried the flags up does not take.
func TestTailscaleLoginPushAlwaysTurnsTheUpdateCheckOff(t *testing.T) {
	t.Parallel()
	const notForUp = "--auto-update=false --update-check=false --webclient=false"
	for _, list := range []string{"", "--hostname=fw\n--accept-routes=false\n"} {
		for _, full := range []bool{true, false} {
			t.Run(fmt.Sprintf("list %q, full %v", list, full), func(t *testing.T) {
				t.Parallel()
				_, server, log := turnOffRig(t)
				path := server.path(tailscalePrefsName)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if list != "" {
					if err := os.WriteFile(path, []byte(list), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if ran, err := server.PushIfApplied(t.Context(), nil, full); !ran || err != nil {
					t.Fatalf("PushIfApplied = %v, %v", ran, err)
				}
				want := "tailscale set " + notForUp
				if full && list != "" {
					want = "tailscale set --hostname=fw --accept-routes=false " + notForUp
				}
				log.mu.Lock()
				defer log.mu.Unlock()
				if !slices.Equal(log.lines, []string{want}) {
					t.Errorf("pushed %q, want %q", log.lines, want)
				}
			})
		}
	}
}

// A daemon killed while a login ran leaves that login's key file. The next
// login removes it, but not while another login runs, whose file it may be.
func TestTailscaleLoginRemovesTheKeyFileAKilledOneLeft(t *testing.T) {
	t.Parallel()
	_, server, _ := turnOffRig(t)
	left := server.path("login-key-123")
	if err := os.WriteFile(left, []byte("tskey-auth-old"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := server.BeginLogin(t.Context(), func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer first()
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the key file a killed login left is still there: %v", err)
	}
	mine := server.path("login-key-456")
	if err := os.WriteFile(mine, []byte("tskey-auth-new"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := server.BeginLogin(t.Context(), func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer second()
	if _, err := os.Stat(mine); err != nil {
		t.Errorf("a login removed the key file of one still running: %v", err)
	}
}

// dupOpen copies this process's open descriptor of path, as a fork does.
func dupOpen(t *testing.T, path string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && target == path {
			var fd int
			if _, err := fmt.Sscan(e.Name(), &fd); err != nil {
				t.Fatal(err)
			}
			dup, err := syscall.Dup(fd)
			if err != nil {
				t.Fatal(err)
			}
			return dup
		}
	}
	t.Fatalf("%s is not open", path)
	return -1
}

// A turn-off that cannot take the prefs lock still ends the logins it can, so
// none outlives the daemon it was talking to, and it leaves no record.
func TestTailscaleTurnOffWithoutTheLockStillEndsALogin(t *testing.T) {
	t.Parallel()
	ts, server, _ := turnOffRig(t)
	var stopped atomic.Bool
	var exited func()
	exited, err := server.BeginLogin(t.Context(), func() {
		if stopped.CompareAndSwap(false, true) {
			go exited()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	// A lock file that cannot be opened: a link into a directory that is not there.
	if err := os.Remove(ts.path(tailscalePrefsLock)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "gone", "prefs.lock"), ts.path(tailscalePrefsLock)); err != nil {
		t.Fatal(err)
	}
	if err := ts.Apply(t.Context(), network.Files{}); err != nil {
		t.Fatalf("the turn-off failed: %v", err)
	}
	if !stopped.Load() {
		t.Error("the login was left running")
	}
	if ts.ShieldsUp() {
		t.Error("a record without the lock")
	}
	if ts.Applied() {
		t.Error("the turn-off did not finish")
	}
}

// lateRunner is a tailscale command line whose call lands in the log only
// after before has run.
type lateRunner struct {
	log    *tsLog
	before func()
}

func (r lateRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.before()
	return r.log.Run(ctx, name, args...)
}

func (r lateRunner) Stream(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	return r.log.Stream(ctx, name, args...)
}

// An apply that changes the preferences while a login's push of the older list
// is landing pushes after it, so the newer list is the one the daemon keeps.
func TestTailscaleApplyPushesAfterALoginsPush(t *testing.T) {
	t.Parallel()
	ts, server, log := turnOffRig(t)
	cfg := loadConfig(t, "testdata/tailscale.json")
	in, _ := cfg.TailscaleInterface()
	in.Tailscale.AdvertiseRoutes = []string{"192.0.2.0/24"}
	changed := mustRender(t, ts, cfg)
	applied := make(chan error, 1)
	server.Client = &tailscale.Client{Bin: "tailscale", Run: lateRunner{log: log, before: func() {
		go func() { applied <- ts.Apply(context.Background(), changed) }()
		// The apply gets its chance to push before the login's push lands.
		select {
		case err := <-applied:
			applied <- err
		case <-time.After(200 * time.Millisecond):
		}
	}}}
	if ran, err := server.PushIfApplied(t.Context(), nil, true); !ran || err != nil {
		t.Fatalf("PushIfApplied = %v, %v", ran, err)
	}
	select {
	case err := <-applied:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the apply never ended")
	}
	log.mu.Lock()
	defer log.mu.Unlock()
	last := ""
	for _, line := range log.lines {
		if strings.HasPrefix(line, "tailscale set ") {
			last = line
		}
	}
	if !strings.Contains(last, "--advertise-routes=192.0.2.0/24") {
		t.Errorf("the last push was %q, want the apply's routes", last)
	}
}

// A login begins only while Tailscale is applied, and a push after a turn-off
// does nothing.
func TestTailscaleLoginAndPushNeedTailscaleApplied(t *testing.T) {
	t.Parallel()
	never, _, _ := tailscaleBackend(t)
	never.Dir = filepath.Join(never.Dir, "tailscale")
	if _, err := never.BeginLogin(t.Context(), func() {}); !errors.Is(err, ErrTailscaleOff) {
		t.Errorf("BeginLogin before any apply = %v, want ErrTailscaleOff", err)
	}

	ts, server, log := turnOffRig(t)
	exited, err := server.BeginLogin(t.Context(), func() {})
	if err != nil {
		t.Fatalf("BeginLogin while applied = %v", err)
	}
	exited()
	if err := ts.Apply(t.Context(), network.Files{}); err != nil {
		t.Fatal(err)
	}
	if _, err := server.BeginLogin(t.Context(), func() {}); !errors.Is(err, ErrTailscaleOff) {
		t.Errorf("BeginLogin after the turn-off = %v, want ErrTailscaleOff", err)
	}
	before := len(log.lines)
	if ran, err := server.PushIfApplied(t.Context(), nil, true); ran || err != nil {
		t.Errorf("PushIfApplied after the turn-off = %v, %v", ran, err)
	}
	if len(log.lines) != before {
		t.Errorf("a push after the turn-off: %q", log.lines[before:])
	}
}

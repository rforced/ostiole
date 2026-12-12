package tspkg

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeDaemon struct {
	mu         sync.Mutex
	replaced   bool
	restartErr error
	restarts   int
}

func (d *fakeDaemon) Replaced(context.Context) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.replaced
}

func (d *fakeDaemon) TryRestart(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.restarts++
	return d.restartErr
}

func (d *fakeDaemon) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.restarts
}

func TestRestartRestartsOnlyWhenTheRunningBinaryWasReplaced(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		replaced      bool
		active, avail bool
		want          int
	}{
		{"the binary was replaced", true, true, true, 1},
		{"the binary is the one running", false, true, true, 0},
		{"the unit is not running", true, false, true, 0},
		{"no package job can run here", true, true, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			d := &fakeDaemon{replaced: c.replaced}
			g.r.Daemon = d
			g.be.with(func() { g.be.active = c.active })
			g.host.avail = c.avail
			g.r.Restart(g.ctx)
			if got := d.count(); got != c.want {
				t.Errorf("restarted %d times, want %d", got, c.want)
			}
		})
	}
}

func TestARestartThatFailsIsLoggedAndNothingMore(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	d := &fakeDaemon{replaced: true, restartErr: errors.New("systemctl failed")}
	g.r.Daemon = d
	g.be.with(func() { g.be.active = true })
	g.r.Restart(g.ctx)
	if d.count() != 1 {
		t.Errorf("restarted %d times", d.count())
	}
}

func TestRestartWithNothingToAskIsANoOp(t *testing.T) {
	t.Parallel()
	var nilRunner *Runner
	nilRunner.Restart(context.Background())
	g := newRig(t)
	g.be.with(func() { g.be.active = true })
	g.r.Restart(g.ctx)
}

func TestRunLooksAtTheDaemonOnceAtStart(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	d := &fakeDaemon{replaced: true}
	g.r.Daemon = d
	g.r.Interval = 10 * time.Millisecond
	g.be.with(func() { g.be.active = true })
	ctx, cancel := context.WithCancel(g.ctx)
	done := make(chan struct{})
	go func() { defer close(done); g.r.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	if d.count() != 1 {
		t.Errorf("restarted %d times over several passes, want once, at start", d.count())
	}
}

type recordedSystemctl struct {
	out  string
	args []string
	err  error
}

func (s *recordedSystemctl) Run(_ context.Context, args ...string) (string, error) {
	s.args = args
	return s.out, s.err
}

// A package manager unlinks the binary it replaces, and the kernel reports a
// running process's unlinked binary with " (deleted)" after its path, whatever
// version the new one is.
func TestTheSystemDaemonIsReplacedWhenItsBinaryWasUnlinked(t *testing.T) {
	t.Parallel()
	proc := t.TempDir()
	exe := func(pid int, target string) {
		t.Helper()
		dir := filepath.Join(proc, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	exe(4242, "/usr/sbin/tailscaled (deleted)")
	exe(4343, "/usr/sbin/tailscaled")
	exe(4444, "/usr/bin/tailscaled (deleted)")

	ctl := &recordedSystemctl{}
	d := &SystemDaemon{Systemctl: ctl, Proc: proc}
	ctx := context.Background()
	for name, tc := range map[string]struct {
		out  string
		err  error
		want bool
	}{
		"an unlinked binary":     {"MainPID=4242", nil, true},
		"another path":           {"MainPID=4444", nil, true},
		"the binary on disk":     {"MainPID=4343", nil, false},
		"no process":             {"MainPID=0", nil, false},
		"a process that is gone": {"MainPID=999", nil, false},
		"a warning first":        {"Warning: unit changed on disk\nMainPID=4242\n", nil, true},
		"no answer":              {"", nil, false},
		"an answer of no use":    {"MainPID=abc", nil, false},
		"systemctl failed":       {"MainPID=4242", errors.New("exit status 1"), false},
	} {
		ctl.out, ctl.err = tc.out, tc.err
		if got := d.Replaced(ctx); got != tc.want {
			t.Errorf("%s: replaced = %v, want %v", name, got, tc.want)
		}
		if !slices.Equal(ctl.args, []string{"show", "-p", "MainPID", "ostiole-tailscaled.service"}) {
			t.Errorf("%s: asked %v", name, ctl.args)
		}
	}

	ctl.out, ctl.err = "", nil
	if err := d.TryRestart(ctx); err != nil || !slices.Equal(ctl.args, []string{"try-restart", "ostiole-tailscaled.service"}) {
		t.Errorf("TryRestart = %v with %v", err, ctl.args)
	}
	ctl.err = errors.New("failed")
	if err := d.TryRestart(ctx); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Errorf("TryRestart = %v", err)
	}
	if NewSystemDaemon().Proc != "/proc" {
		t.Error("the real daemon does not read /proc")
	}
}

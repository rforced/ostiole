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

	"ostiole/internal/engine"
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
			g.be.with(func() { g.be.applied, g.be.active = true, c.active })
			g.host.avail = c.avail
			g.r.Restart(g.ctx)
			if got := d.count(); got != c.want {
				t.Errorf("restarted %d times, want %d", got, c.want)
			}
		})
	}
}

// A restart in the middle of an apply fails the apply's `tailscale set`, which
// has the whole apply undone, and one beside a package job drops the node
// under it. It is not made then, and not tried again by itself.
func TestRestartWaitsForWhatIsHappeningToTailscale(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		hold func(g *rig)
		want int
	}{
		{"nothing is happening", func(*rig) {}, 1},
		{"Tailscale is not applied on", func(g *rig) { g.be.with(func() { g.be.applied = false }) }, 0},
		{"a job this daemon runs", func(g *rig) {
			g.r.init()
			g.r.mu.Lock()
			g.r.running[InstallUnit] = &running{kind: kindInstall}
			g.r.mu.Unlock()
		}, 0},
		{"a job unit that is active", func(g *rig) { g.be.with(func() { g.be.jobActive = true }) }, 0},
		{"an apply being made", func(g *rig) {
			g.eng.mu.Lock()
			g.eng.busy = true
			g.eng.mu.Unlock()
		}, 0},
		{"an apply awaiting its confirm", func(g *rig) { g.eng.set(engine.IdlePending) }, 0},
		{"an apply left unfinished", func(g *rig) { g.eng.set(engine.IdleUnfinished) }, 0},
		{"a runner with no engine", func(g *rig) { g.r.Engine = nil }, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			d := &fakeDaemon{replaced: true}
			g.r.Daemon = d
			g.be.with(func() { g.be.applied, g.be.active = true, true })
			c.hold(g)
			g.r.Restart(g.ctx)
			if got := d.count(); got != c.want {
				t.Errorf("restarted %d times, want %d", got, c.want)
			}
			if c.want == 0 {
				// Nothing retries on its own; the next trigger finds the binary
				// still replaced once the router is quiet.
				g.be.with(func() { g.be.applied, g.be.jobActive = true, false })
				g.eng.set(engine.IdleRan)
				g.eng.mu.Lock()
				g.eng.busy = false
				g.eng.mu.Unlock()
				g.r.mu.Lock()
				clear(g.r.running)
				g.r.mu.Unlock()
				g.r.Restart(g.ctx)
				if got := d.count(); got != 1 {
					t.Errorf("restarted %d times by the next trigger, want 1", got)
				}
			}
		})
	}
}

// lookFake answers a glance with what it is told.
type lookFake struct {
	mu sync.Mutex
	g  engine.Glance
}

func (l *lookFake) Glance() engine.Glance {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.g
}

func (l *lookFake) set(g engine.Glance) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.g = g
}

// The shell's runner has no engine but a look at the apply's record on disk,
// and holds the restart for an apply the daemon makes or has pending.
func TestARestartFromTheShellWaitsForAnApplyItCanSeeOnDisk(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		look engine.Glance
		want int
	}{
		{"no apply", engine.Glance{Idle: engine.IdleRan}, 1},
		{"an apply awaiting its confirm", engine.Glance{Idle: engine.IdlePending}, 0},
		{"an apply being made", engine.Glance{Busy: true}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			d := &fakeDaemon{replaced: true}
			g.r.Daemon, g.r.Engine = d, nil
			look := &lookFake{g: c.look}
			g.r.Look = look
			g.be.with(func() { g.be.applied, g.be.active = true, true })
			g.r.Restart(g.ctx)
			if got := d.count(); got != c.want {
				t.Errorf("restarted %d times, want %d", got, c.want)
			}
			if c.want == 0 {
				look.set(engine.Glance{Idle: engine.IdleRan})
				g.r.Restart(g.ctx)
				if got := d.count(); got != 1 {
					t.Errorf("restarted %d times by the next trigger, want 1", got)
				}
			}
		})
	}
}

// The look of a runner that has one is the one that counts, over the engine's.
func TestALookIsAskedBeforeTheEngine(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	d := &fakeDaemon{replaced: true}
	g.r.Daemon = d
	g.r.Look = &lookFake{g: engine.Glance{Idle: engine.IdlePending}}
	g.be.with(func() { g.be.applied, g.be.active = true, true })
	g.r.Restart(g.ctx)
	if got := d.count(); got != 0 {
		t.Errorf("restarted %d times with the look at an apply, want 0", got)
	}
}

// deadlineBackend keeps the context its Active was asked with.
type deadlineBackend struct {
	*fakeBackend
	limited bool
}

func (b *deadlineBackend) Active(ctx context.Context) bool {
	_, b.limited = ctx.Deadline()
	return b.fakeBackend.Active(ctx)
}

// At the daemon's start the context has no deadline, and a systemctl that
// hangs would hold up the runner's first pass.
func TestRestartBoundsEverythingItAsks(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.be.with(func() { g.be.applied, g.be.active = true, true })
	b := &deadlineBackend{fakeBackend: g.be}
	g.r.Backend = b
	g.r.Daemon = &fakeDaemon{}
	g.r.Restart(context.Background())
	if !b.limited {
		t.Error("the unit was asked about without a time limit")
	}
}

// slowDaemon is a tailscaled whose restart takes a while and puts the new
// binary in place, as a restart does.
type slowDaemon struct {
	mu       sync.Mutex
	replaced bool
	restarts int
}

func (d *slowDaemon) Replaced(context.Context) bool {
	d.mu.Lock()
	replaced := d.replaced
	d.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	return replaced
}

func (d *slowDaemon) TryRestart(context.Context) error {
	d.mu.Lock()
	d.restarts++
	d.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	d.mu.Lock()
	d.replaced = false
	d.mu.Unlock()
	return nil
}

// An OS update that ends as the daemon starts has the daemon's start and the
// update's hook ask at once. Each would find the old binary, and each would
// drop the tailnet.
func TestTwoRestartsAtOnceMakeOne(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.be.with(func() { g.be.applied, g.be.active = true, true })
	d := &slowDaemon{replaced: true}
	g.r.Daemon = d
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 6 {
		wg.Go(func() {
			<-start
			g.r.Restart(g.ctx)
		})
	}
	close(start)
	wg.Wait()
	if d.restarts != 1 {
		t.Errorf("restarted %d times, want 1", d.restarts)
	}
}

func TestARestartThatFailsIsLoggedAndNothingMore(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	d := &fakeDaemon{replaced: true, restartErr: errors.New("systemctl failed")}
	g.r.Daemon = d
	g.be.with(func() { g.be.applied, g.be.active = true, true })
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
	g.be.with(func() { g.be.applied, g.be.active = true, true })
	g.r.Restart(g.ctx)
}

func TestRunLooksAtTheDaemonOnceAtStart(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	d := &fakeDaemon{replaced: true}
	g.r.Daemon = d
	g.r.Interval = 10 * time.Millisecond
	g.be.with(func() { g.be.applied, g.be.active = true, true })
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

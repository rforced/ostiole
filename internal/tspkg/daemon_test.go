package tspkg

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/tailscale"
)

type fakeDaemon struct {
	mu         sync.Mutex
	running    string
	disk       string
	restartErr error
	restarts   int
}

func (d *fakeDaemon) Running(context.Context) string { return d.running }
func (d *fakeDaemon) OnDisk(context.Context) string  { return d.disk }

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

func TestRestartRestartsOnlyWhenTheBinaryOnDiskIsNotTheOneRunning(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		running, disk string
		active, avail bool
		want          int
	}{
		{"the same release", "1.76.6", "1.76.6", true, true, 0},
		{"the running one carries its commits", "1.76.6-t0ef3dd64a-g3f3a9f0b4", "1.76.6\n  tailscale commit: 0ef3dd64a\n  go version: go1.23\n", true, true, 0},
		{"an update", "1.76.6-t0ef3dd64a-g3f3a9f0b4", "1.78.1\n  tailscale commit: abc\n", true, true, 1},
		{"an unstable build", "1.77.0-dev20241205-t0ef3dd64a-g3f3a9f0b4", "1.77.0-dev20241205\n", true, true, 0},
		{"the unit is not running", "1.76.6", "1.78.1", false, true, 0},
		{"the daemon does not answer", "", "1.78.1", true, true, 0},
		{"the binary cannot be read", "1.76.6", "", true, true, 0},
		{"no package job can run here", "1.76.6", "1.78.1", true, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			d := &fakeDaemon{running: c.running, disk: c.disk}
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
	d := &fakeDaemon{running: "1.76.6", disk: "1.78.1", restartErr: errors.New("systemctl failed")}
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
	d := &fakeDaemon{running: "1.76.6", disk: "1.78.1"}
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

func TestAVersionIsTheReleaseItNames(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                                   "",
		"1.76.6":                             "1.76.6",
		"1.76.6\n":                           "1.76.6",
		"1.76.6-t0ef3dd64a":                  "1.76.6",
		"1.76.6-t0ef3dd64a-g3f3a9f0b4":       "1.76.6",
		"1.77.0-dev20241205":                 "1.77.0-dev20241205",
		"1.77.0-dev20241205-t0ef3dd64a-gabc": "1.77.0-dev20241205",
		"1.76.6\n  tailscale commit: abc":    "1.76.6",
		"  1.76.6  ":                         "1.76.6",
		"1.2.3-test":                         "1.2.3-test",
	} {
		if got := short(in); got != want {
			t.Errorf("short(%q) = %q, want %q", in, got, want)
		}
	}
}

type statusRunner struct {
	out string
	err error
}

func (s statusRunner) Run(context.Context, string, ...string) ([]byte, error) {
	return []byte(s.out), s.err
}

func (statusRunner) Stream(context.Context, string, ...string) (io.ReadCloser, func() error, error) {
	return nil, nil, errors.New("not used")
}

type recordedSystemctl struct {
	args []string
	err  error
}

func (s *recordedSystemctl) Run(_ context.Context, args ...string) (string, error) {
	s.args = args
	return "", s.err
}

func TestTheSystemDaemonAsksTheDaemonTheBinaryAndSystemd(t *testing.T) {
	t.Parallel()
	bin := filepath.Join(t.TempDir(), "tailscaled")
	script := "#!/bin/sh\n[ \"$1\" = --version ] || exit 2\necho 1.78.1\necho '  tailscale commit: abc'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ctl := &recordedSystemctl{}
	d := &SystemDaemon{
		Client:    &tailscale.Client{Bin: "tailscale", Run: statusRunner{out: `{"BackendState":"Running","Version":"1.76.6-t0ef3dd64a-g3f3a9f0b4"}`}},
		Systemctl: ctl,
		Binary:    func() string { return bin },
	}
	ctx := context.Background()
	if got := short(d.Running(ctx)); got != "1.76.6" {
		t.Errorf("running = %q", got)
	}
	if got := short(d.OnDisk(ctx)); got != "1.78.1" {
		t.Errorf("on disk = %q", got)
	}
	if err := d.TryRestart(ctx); err != nil || !slices.Equal(ctl.args, []string{"try-restart", "ostiole-tailscaled.service"}) {
		t.Errorf("TryRestart = %v with %v", err, ctl.args)
	}

	d.Client = &tailscale.Client{Bin: "tailscale", Run: statusRunner{err: errors.New("exit status 1")}}
	if got := d.Running(ctx); got != "" {
		t.Errorf("a daemon that does not answer has version %q", got)
	}
	d.Binary = func() string { return "" }
	if got := d.OnDisk(ctx); got != "" {
		t.Errorf("no binary has version %q", got)
	}
	d.Binary = func() string { return filepath.Join(t.TempDir(), "missing") }
	if got := d.OnDisk(ctx); got != "" {
		t.Errorf("a binary that cannot run has version %q", got)
	}
	ctl.err = errors.New("failed")
	if err := d.TryRestart(ctx); !strings.Contains(err.Error(), "failed") {
		t.Errorf("TryRestart = %v", err)
	}
}

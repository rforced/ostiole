package services

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/network"
)

var (
	tsOn  = network.Files{"env": "PORT=41641\n", "prefs": "--hostname=gw\n"}
	tsOff = network.Files{}
)

func order(sum string) *TailscaleOrder {
	return &TailscaleOrder{Sum: sum, At: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC), By: "alice"}
}

// failingCmd is a systemctl that answers nothing.
type failingCmd struct{}

func (failingCmd) Run(context.Context, string, ...string) ([]byte, error) {
	return nil, errors.New("no systemd")
}

func commitOf(sum string) network.Commit {
	return network.Commit{Sum: sum, At: time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC), By: "bob"}
}

func mustLoad(t *testing.T, ts *Tailscale) TailscaleOrders {
	t.Helper()
	o, err := LoadTailscaleOrders(ts.Dir)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestTailscaleCommittedTurnOffOrdersARemoval(t *testing.T) {
	t.Parallel()
	ts, cmd, _ := tailscaleBackend(t)
	if err := (TailscaleOrders{Install: order("waiting")}).Save(ts.Dir); err != nil {
		t.Fatal(err)
	}
	if err := ts.Committed(tsOn, tsOff, commitOf("abc")); err != nil {
		t.Fatal(err)
	}
	got := mustLoad(t, ts)
	if got.Install != nil {
		t.Errorf("a waiting install survived a turn-off: %+v", got.Install)
	}
	want := commitOf("abc")
	if r := got.Remove; r == nil || r.Sum != "abc" || !r.At.Equal(want.At) || r.By != "bob" || r.Started != nil {
		t.Errorf("remove order = %+v", r)
	}
	if len(cmd.calls) != 0 {
		t.Errorf("a commit ran commands: %v", cmd.calls)
	}
}

func TestTailscaleCommittedTurnOnOrdersAnInstall(t *testing.T) {
	t.Parallel()
	ts, _, _ := tailscaleBackendWithJobs(t)
	if err := ts.Committed(tsOff, tsOn, commitOf("def")); err != nil {
		t.Fatal(err)
	}
	got := mustLoad(t, ts)
	if r := got.Install; r == nil || r.Sum != "def" || r.By != "bob" {
		t.Errorf("install order = %+v", r)
	}
	if got.Remove != nil {
		t.Errorf("a removal appeared: %+v", got.Remove)
	}
}

func TestTailscaleCommittedTurnOnCancelsARemovalThatHasNotStarted(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		stamped bool
		running []string
		keeps   bool
	}{
		"started, and systemd cannot see the unit yet": {true, nil, true},
		"started, and the remove unit is running":      {true, []string{TailscaleRemoveUnit}, true},
		"waiting, with nothing running":                {false, nil, false},
		"waiting, with the install unit running":       {false, []string{TailscaleInstallUnit}, false},
		"waiting, with the repository unit running":    {false, []string{TailscaleRepoUnit}, false},
		// A job of an older order, for which this one was written without a stamp.
		"waiting, with the remove unit running": {false, []string{TailscaleRemoveUnit}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ts, cmd, _ := tailscaleBackendWithJobs(t, tc.running...)
			started := time.Date(2026, 12, 12, 10, 5, 0, 0, time.UTC)
			remove := order("old")
			if tc.stamped {
				remove.Started = &started
			}
			if err := (TailscaleOrders{Remove: remove}).Save(ts.Dir); err != nil {
				t.Fatal(err)
			}
			if err := ts.Committed(tsOff, tsOn, commitOf("new")); err != nil {
				t.Fatal(err)
			}
			got := mustLoad(t, ts)
			if got.Install == nil || got.Install.Sum != "new" {
				t.Errorf("install = %+v", got.Install)
			}
			switch {
			case tc.keeps && (got.Remove == nil || got.Remove.Sum != "old" || got.Remove.Started == nil || !got.Remove.Started.Equal(started)):
				t.Errorf("the started removal was not left as it was: %+v", got.Remove)
			case !tc.keeps && got.Remove != nil:
				t.Errorf("the removal survived: %+v", got.Remove)
			}
			// The stamp decides, so systemd is not asked.
			if len(cmd.calls) != 0 {
				t.Errorf("a commit asked systemd: %v", cmd.calls)
			}
		})
	}
}

// An apply that leaves Tailscale as it was writes nothing, whatever the
// files say about anything else.
func TestTailscaleCommittedNoChangeWritesNothing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ before, after network.Files }{
		"off and off":        {tsOff, tsOff},
		"on and on":          {tsOn, tsOn},
		"on, with new prefs": {tsOn, network.Files{"env": "PORT=41641\n", "prefs": "--hostname=other\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ts, cmd, _ := tailscaleBackendWithJobs(t)
			if err := ts.Committed(tc.before, tc.after, commitOf("x")); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(ts.Dir, tailscaleOrdersName)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("an order file appeared: %v", err)
			}
			if len(cmd.calls) != 0 {
				t.Errorf("commands run: %v", cmd.calls)
			}
		})
	}
	t.Run("a waiting order is left as it is", func(t *testing.T) {
		t.Parallel()
		ts, _, _ := tailscaleBackendWithJobs(t)
		if err := (TailscaleOrders{Remove: order("r"), Install: order("i")}).Save(ts.Dir); err != nil {
			t.Fatal(err)
		}
		if err := ts.Committed(tsOn, tsOn, commitOf("x")); err != nil {
			t.Fatal(err)
		}
		got := mustLoad(t, ts)
		if got.Remove == nil || got.Install == nil {
			t.Errorf("orders changed: %+v", got)
		}
	})
}

func TestTailscaleCommittedReplacesAnUnreadableOrderFile(t *testing.T) {
	t.Parallel()
	ts, _, _ := tailscaleBackendWithJobs(t)
	if err := os.WriteFile(filepath.Join(ts.Dir, tailscaleOrdersName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ts.Committed(tsOn, tsOff, commitOf("abc")); err != nil {
		t.Fatal(err)
	}
	if got := mustLoad(t, ts); got.Remove == nil || got.Remove.Sum != "abc" {
		t.Errorf("remove = %+v", got.Remove)
	}
}

func TestTailscaleCommittedSavesThroughTheBundleWithOnlyItsFiles(t *testing.T) {
	t.Parallel()
	ts, _, _ := tailscaleBackendWithJobs(t)
	other := hears("openvpn")
	before := network.Files{"tailscale/env": "x", "tailscale/prefs": "y", "openvpn/env": "z"}
	if err := NewBundleOf(other, ts).Committed(before, network.Files{"openvpn/env": "z"}, commitOf("abc")); err != nil {
		t.Fatal(err)
	}
	if got := mustLoad(t, ts); got.Remove == nil || got.Remove.Sum != "abc" {
		t.Errorf("remove = %+v", got.Remove)
	}
}

func TestTailscaleOrdersFile(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "tailscale")
	if got, err := LoadTailscaleOrders(dir); err != nil || !got.Empty() {
		t.Fatalf("a missing file = %+v, %v; want no orders", got, err)
	}
	started := time.Date(2026, 12, 12, 10, 5, 0, 0, time.UTC)
	remove := order("r")
	remove.Started = &started
	want := TailscaleOrders{Remove: remove, Install: order("i")}
	if err := want.Save(dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, tailscaleOrdersName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	got, err := LoadTailscaleOrders(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Remove == nil || got.Install == nil || got.Remove.Sum != "r" || got.Install.By != "alice" ||
		got.Remove.Started == nil || !got.Remove.Started.Equal(started) || got.Install.Started != nil {
		t.Errorf("round trip = %+v", got)
	}

	if err := (TailscaleOrders{}).Save(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, tailscaleOrdersName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an empty save left the file: %v", err)
	}
	if err := (TailscaleOrders{}).Save(dir); err != nil {
		t.Errorf("saving no orders twice: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, tailscaleOrdersName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTailscaleOrders(dir); err == nil {
		t.Error("a broken file loaded")
	}
}

func TestTailscaleOrderInstallByHand(t *testing.T) {
	t.Parallel()
	ts, _, _ := tailscaleBackendWithJobs(t)
	if err := ts.OrderInstall("alice"); err != nil {
		t.Fatal(err)
	}
	got := mustLoad(t, ts)
	if got.Install == nil || got.Install.By != "alice" || got.Install.At.IsZero() || got.Install.Sum != "" || got.Remove != nil {
		t.Errorf("orders = %+v", got)
	}
}

func TestTailscaleApplied(t *testing.T) {
	t.Parallel()
	ts, _, _ := tailscaleBackend(t)
	if ts.Applied() {
		t.Error("applied with no env")
	}
	if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
		t.Fatal(err)
	}
	if !ts.Applied() {
		t.Error("not applied with env")
	}
}

func TestTailscaleJobActive(t *testing.T) {
	t.Parallel()
	for _, unit := range []string{TailscaleInstallUnit, TailscaleRemoveUnit, TailscaleRepoUnit} {
		t.Run(unit, func(t *testing.T) {
			t.Parallel()
			ts, _, _ := tailscaleBackendWithJobs(t, unit)
			if !ts.JobActive(t.Context()) {
				t.Error("a running job unit was not seen")
			}
		})
	}
	t.Run("units that ran and stayed are not jobs", func(t *testing.T) {
		t.Parallel()
		ts, _, _ := tailscaleBackendWithJobs(t)
		if ts.JobActive(t.Context()) {
			t.Error("a finished unit counted as running")
		}
	})
	t.Run("a question systemctl does not answer is a job", func(t *testing.T) {
		t.Parallel()
		ts, _, _ := tailscaleBackend(t)
		ts.Cmd = failingCmd{}
		if !ts.JobActive(t.Context()) {
			t.Error("a failed question counted as no job")
		}
	})
	t.Run("one unit unread is enough", func(t *testing.T) {
		t.Parallel()
		ts, jc, _ := tailscaleBackendWithJobs(t)
		jc.unread[TailscaleRepoUnit] = -1
		if !ts.JobActive(t.Context()) {
			t.Error("an unread unit counted as no job")
		}
	})
}

// An install or a removal the apply cannot rule out is one. The repository
// job is no reason, read or not, since no apply meets it half way.
func TestTailscalePkgJobActive(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		running []string
		unread  []string
		want    bool
	}{
		{"nothing at work", nil, nil, false},
		{"an install", []string{TailscaleInstallUnit}, nil, true},
		{"a removal", []string{TailscaleRemoveUnit}, nil, true},
		{"the repository job", []string{TailscaleRepoUnit}, nil, false},
		{"the install unit unread", nil, []string{TailscaleInstallUnit}, true},
		{"the removal unit unread", nil, []string{TailscaleRemoveUnit}, true},
		{"the repository unit unread", nil, []string{TailscaleRepoUnit}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ts, jc, _ := tailscaleBackendWithJobs(t, tc.running...)
			for _, unit := range tc.unread {
				jc.unread[unit] = -1
			}
			ts.readPause = time.Nanosecond
			if got := ts.pkgJobActive(t.Context()); got != tc.want {
				t.Errorf("pkgJobActive = %v, want %v", got, tc.want)
			}
		})
	}
}

// A failed read is an error and never "not running": only a readable unit
// says it is idle.
func TestJobUnitRunningReportsAFailedRead(t *testing.T) {
	t.Parallel()
	_, err := JobUnitRunning(t.Context(), failingCmd{}, TailscaleInstallUnit)
	if err == nil || !strings.Contains(err.Error(), TailscaleInstallUnit) {
		t.Errorf("a failed read gave %v", err)
	}
	// The runners return systemctl's stderr as output, beside the error.
	ts, jc, _ := tailscaleBackendWithJobs(t)
	jc.unread[TailscaleInstallUnit] = -1
	if running, err := JobUnitRunning(t.Context(), ts.Cmd, TailscaleInstallUnit); running || err == nil || !strings.Contains(err.Error(), TailscaleInstallUnit) {
		t.Errorf("a failed read with output read as %v, %v", running, err)
	}
	ts, _, _ = tailscaleBackendWithJobs(t, TailscaleInstallUnit)
	if running, err := JobUnitRunning(t.Context(), ts.Cmd, TailscaleInstallUnit); !running || err != nil {
		t.Errorf("a running unit read as %v, %v", running, err)
	}
	if running, err := JobUnitRunning(t.Context(), ts.Cmd, TailscaleRemoveUnit); running || err != nil {
		t.Errorf("a finished unit read as %v, %v", running, err)
	}
}

// showCmd answers a `systemctl show` with a fixed text and keeps what it was
// asked for.
type showCmd struct {
	out  string
	args []string
}

func (s *showCmd) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	s.args = args
	return []byte(s.out), nil
}

// A start queued with --no-block reads inactive until its job runs, and that
// is a unit about to run. Only a positive job id says so.
func TestJobUnitRunningSeesAQueuedStart(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, out string
		want      bool
	}{
		{"a queued job", "ActiveState=inactive\nSubState=dead\nJob=4711\n", true},
		{"a queued job with its type", "ActiveState=inactive\nSubState=dead\nJob=4711 start\n", true},
		{"no job", "ActiveState=inactive\nSubState=dead\nJob=\n", false},
		{"job zero", "ActiveState=inactive\nSubState=dead\nJob=0\n", false},
		{"a job that is not a number", "ActiveState=active\nSubState=exited\nJob=none\n", false},
		{"a unit at work with no job", "ActiveState=activating\nSubState=start\nJob=\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run := &showCmd{out: tc.out}
			got, err := JobUnitRunning(t.Context(), run, TailscaleInstallUnit)
			if err != nil || got != tc.want {
				t.Errorf("read as %v, %v, want %v", got, err, tc.want)
			}
			if !slices.Contains(run.args, "Job") {
				t.Errorf("the job was not asked for: %v", run.args)
			}
		})
	}
}

// deadlineCmd fails every question and keeps the deadline each was put under.
type deadlineCmd struct {
	mu        sync.Mutex
	deadlines []time.Time
}

func (d *deadlineCmd) Run(ctx context.Context, _ string, _ ...string) ([]byte, error) {
	dl, _ := ctx.Deadline()
	d.mu.Lock()
	d.deadlines = append(d.deadlines, dl)
	d.mu.Unlock()
	return []byte("Failed to connect to bus\n"), errors.New("exit status 1")
}

// hungCmd answers when its context ends.
type hungCmd struct{}

func (hungCmd) Run(ctx context.Context, _ string, _ ...string) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// A blip is asked about again; one that lasts counts as a job after the third
// try, and an apply that is cancelled does not sit out the pause.
func TestTailscalePkgJobActiveAsksAgain(t *testing.T) {
	t.Parallel()
	shows := func(jc *jobCmd, unit string) (n int) {
		for _, c := range jc.calls {
			if len(c) > 2 && c[1] == "show" && c[2] == unit {
				n++
			}
		}
		return n
	}
	t.Run("a blip that clears", func(t *testing.T) {
		t.Parallel()
		ts, jc, _ := tailscaleBackendWithJobs(t)
		ts.readPause = time.Nanosecond
		jc.unread[TailscaleRemoveUnit] = 2
		if ts.pkgJobActive(t.Context()) {
			t.Error("a unit that read as idle on the third try counted as a job")
		}
		if n := shows(jc, TailscaleRemoveUnit); n != 3 {
			t.Errorf("the removal unit was asked about %d times, want 3", n)
		}
	})
	t.Run("a blip that clears on a running job", func(t *testing.T) {
		t.Parallel()
		ts, jc, _ := tailscaleBackendWithJobs(t, TailscaleRemoveUnit)
		ts.readPause = time.Nanosecond
		jc.unread[TailscaleRemoveUnit] = 1
		if !ts.pkgJobActive(t.Context()) {
			t.Error("a running removal was missed")
		}
	})
	t.Run("one that lasts", func(t *testing.T) {
		t.Parallel()
		ts, jc, _ := tailscaleBackendWithJobs(t)
		ts.readPause = time.Nanosecond
		jc.unread[TailscaleRemoveUnit] = -1
		if !ts.pkgJobActive(t.Context()) {
			t.Error("a unit that never read counted as no job")
		}
		if n := shows(jc, TailscaleRemoveUnit); n != 3 {
			t.Errorf("the removal unit was asked about %d times, want 3", n)
		}
	})
	t.Run("the retries share one deadline", func(t *testing.T) {
		t.Parallel()
		ts, _, _ := tailscaleBackend(t)
		run := &deadlineCmd{}
		ts.Cmd = run
		ts.readPause = 20 * time.Millisecond
		if !ts.pkgJobActive(t.Context()) {
			t.Error("a question that failed counted as no job")
		}
		if len(run.deadlines) != 6 {
			t.Fatalf("%d questions were put, want 6", len(run.deadlines))
		}
		for _, d := range run.deadlines {
			if !d.Equal(run.deadlines[0]) {
				t.Fatalf("the deadlines differ: %v", run.deadlines)
			}
		}
		if until := time.Until(run.deadlines[0]); until > unitAskTimeout {
			t.Errorf("the question has %v, want at most %v", until, unitAskTimeout)
		}
	})
	t.Run("a hung systemctl ends at the context's deadline", func(t *testing.T) {
		t.Parallel()
		ts, _, _ := tailscaleBackend(t)
		ts.Cmd = hungCmd{}
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		if !ts.pkgJobActive(ctx) {
			t.Error("a question that never answered counted as no job")
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("the question took %v", took)
		}
	})
	t.Run("a cancelled context does not wait", func(t *testing.T) {
		t.Parallel()
		ts, _, _ := tailscaleBackend(t)
		ts.Cmd = failingCmd{}
		ts.readPause = time.Hour
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if !ts.pkgJobActive(ctx) {
			t.Error("a question that failed counted as no job")
		}
	})
}

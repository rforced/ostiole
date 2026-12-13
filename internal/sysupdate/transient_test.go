package sysupdate

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A finished unit keeps its name (RemainAfterExit), and systemd-run
// refuses to start a second one by that name. The console never
// collects the daemon's runs, so the stale one is cleared first; a unit
// that is still running is somebody else's transaction and refused.
func TestStartClearsAFinishedUnitAndRefusesARunningOne(t *testing.T) {
	t.Parallel()
	show := "systemctl show " + TransientUnit + " -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus -p InvocationID -p Job"
	run := &fakeRunner{out: map[string]string{
		show: "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=abc",
	}, clears: true}
	tr := transient{unit: TransientUnit, run: run}
	if err := tr.start(context.Background(), []string{"apt-get", "-s", "remove", "ufw"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	var stopped, started bool
	for _, c := range run.calls {
		if c == "systemctl stop "+TransientUnit {
			stopped = true
		}
		if strings.HasPrefix(c, "systemd-run --unit="+TransientUnit) && stopped {
			started = true
		}
	}
	if !stopped || !started {
		t.Errorf("the finished unit was not cleared before the new one started: %v", run.calls)
	}

	run = &fakeRunner{out: map[string]string{
		show: "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=\nExecMainStatus=0\nInvocationID=def",
	}}
	tr = transient{unit: TransientUnit, run: run}
	err := tr.start(context.Background(), []string{"apt-get", "-s", "remove", "ufw"}, time.Minute)
	if !errors.Is(err, ErrBusy) {
		t.Errorf("err = %v, want busy", err)
	}
	for _, c := range run.calls {
		if strings.HasPrefix(c, "systemd-run") || strings.HasPrefix(c, "systemctl stop") {
			t.Errorf("a running transaction was touched: %v", run.calls)
		}
	}
}

// A unit that timed out is stopped before it is failed, and while it is being
// stopped the transaction still holds the package database: it is running,
// and a new one must not start over it.
func TestStateCountsAStoppingUnitAsActive(t *testing.T) {
	t.Parallel()
	show := "systemctl show " + TransientUnit + " -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus -p InvocationID -p Job"
	for _, tc := range []struct {
		name, out string
		active    bool
	}{
		{"stopping", "LoadState=loaded\nActiveState=deactivating\nSubState=stop-sigterm\nResult=timeout\nExecMainStatus=0\nInvocationID=abc", true},
		{"a plain service running", "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nExecMainStatus=0\nInvocationID=abc", true},
		{"starting", "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=\nExecMainStatus=0\nInvocationID=abc", true},
		{"finished", "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=abc", false},
		{"failed", "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=timeout\nExecMainStatus=0\nInvocationID=abc", false},
	} {
		tr := transient{unit: TransientUnit, run: &fakeRunner{out: map[string]string{show: tc.out}}}
		st := tr.state(context.Background())
		if !st.Known || st.Active != tc.active {
			t.Errorf("%s: known %v, active %v, want active %v", tc.name, st.Known, st.Active, tc.active)
		}
	}

	run := &fakeRunner{out: map[string]string{
		show: "LoadState=loaded\nActiveState=deactivating\nSubState=stop-sigterm\nResult=timeout\nExecMainStatus=0\nInvocationID=abc",
	}}
	tr := transient{unit: TransientUnit, run: run}
	if err := tr.start(context.Background(), []string{"apt-get", "-s", "remove", "ufw"}, time.Minute); !errors.Is(err, ErrBusy) {
		t.Errorf("err = %v, want busy", err)
	}
	for _, c := range run.calls {
		if strings.HasPrefix(c, "systemd-run") || strings.HasPrefix(c, "systemctl stop") {
			t.Errorf("a stopping transaction was touched: %v", run.calls)
		}
	}
}

// systemd-run exiting 1 after the job was queued — the bus dropped under
// it — is not a failure to start: the unit is there, and the state poll
// takes it from here.
func TestStartSurvivesABusDropAfterQueueing(t *testing.T) {
	t.Parallel()
	show := "systemctl show " + TransientUnit + " -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus -p InvocationID -p Job"
	run := &fakeRunner{
		out: map[string]string{
			show: "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=\nExecMainStatus=0\nInvocationID=abc",
		},
		code: map[string]int{},
	}
	// The unit is unknown before the start and known after it.
	tr := transient{unit: TransientUnit, run: run}
	calls := 0
	run.out[show] = ""
	wrapped := &sequencedRunner{inner: run, before: func(line string) {
		if strings.HasPrefix(line, "systemd-run") {
			calls++
			run.mu.Lock()
			run.out[show] = "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=\nExecMainStatus=0\nInvocationID=abc"
			run.code["systemd-run --unit="+TransientUnit+" --quiet --no-block --property=Type=oneshot --property=RemainAfterExit=yes --property=TimeoutStartSec=60 --setenv=LC_ALL=C --setenv=LANG=C --setenv=DEBIAN_FRONTEND=noninteractive -- apt-get -s remove ufw"] = 1
			run.mu.Unlock()
		}
	}}
	tr.run = wrapped
	if err := tr.start(context.Background(), []string{"apt-get", "-s", "remove", "ufw"}, time.Minute); err != nil {
		t.Fatalf("a queued unit was reported as not started: %v", err)
	}
	if calls != 1 {
		t.Errorf("systemd-run ran %d times", calls)
	}
}

// A unit that cannot be read may be running, and systemd-run would refuse its
// name; the read after that refusal would then take it for the new command.
func TestStartFailsClosedWhenTheUnitCannotBeRead(t *testing.T) {
	t.Parallel()
	show := "systemctl show " + TransientUnit + " -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus -p InvocationID -p Job"
	argv := []string{"apt-get", "-s", "remove", "ufw"}

	run := &fakeRunner{}
	tr := transient{unit: TransientUnit, run: &failingRunner{inner: run, fail: func(line string) bool { return line == show }}}
	if err := tr.start(t.Context(), argv, time.Minute); !errors.Is(err, ErrUnitUnreadable) || errors.Is(err, ErrMaybeQueued) {
		t.Errorf("start with no answer = %v, want ErrUnitUnreadable with nothing queued", err)
	}
	if run.count() != 0 {
		t.Errorf("a unit that could not be read was touched:\n%s", run.transcript())
	}

	// systemd-run fails, and the unit cannot be read after it either.
	run = &fakeRunner{code: map[string]int{}}
	reads := 0
	tr = transient{unit: TransientUnit, run: &failingRunner{inner: run, fail: func(line string) bool {
		if line == show {
			reads++
			return reads > 1
		}
		return strings.HasPrefix(line, "systemd-run")
	}}}
	if err := tr.start(t.Context(), argv, time.Minute); !errors.Is(err, ErrUnitUnreadable) || !errors.Is(err, ErrMaybeQueued) || errors.Is(err, errUnitStart) {
		t.Errorf("start whose unit cannot be read after systemd-run failed = %v, want ErrUnitUnreadable, maybe queued", err)
	}
}

// A stop that failed leaves the old, finished unit loaded. systemd-run would
// refuse its name, and the read after that refusal would find a unit systemd
// knows, which is not the new command. So the clear is read back first, and
// systemd-run does not run over a unit still there or one that cannot be read.
func TestStartDoesNotTakeAnOldUnitForTheNewCommandWhenTheClearFailed(t *testing.T) {
	t.Parallel()
	show := showOf(TransientUnit)
	const (
		old    = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=old1\n"
		fresh  = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=new2\n"
		queued = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\nInvocationID=\nJob=4711\n"
	)
	argv := []string{"apt-get", "-s", "remove", "ufw"}

	// The old unit as it was, still stopping, or with its stop job queued,
	// after a stop that lost the bus.
	for name, after := range map[string]string{
		"still there": old,
		"stopping":    "LoadState=loaded\nActiveState=deactivating\nSubState=stop\nResult=success\nExecMainStatus=0\nInvocationID=old1\n",
		"stop queued": "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=old1\nJob=4712\n",
	} {
		run := &fakeRunner{out: map[string]string{show: old}}
		reads := 0
		tr := transient{unit: TransientUnit, run: &failingRunner{inner: &sequencedRunner{inner: run, before: func(line string) {
			if line == show {
				if reads++; reads == 2 {
					run.say(show, after)
				}
			}
		}}, fail: func(line string) bool { return line == "systemctl stop "+TransientUnit }}}
		err := tr.start(t.Context(), argv, time.Minute)
		if !errors.Is(err, ErrUnitUnreadable) || errors.Is(err, ErrMaybeQueued) || errors.Is(err, errUnitStart) {
			t.Errorf("start over the old unit (%s) = %v, want ErrUnitUnreadable with nothing queued", name, err)
		}
		if run.ranMatching("systemd-run") {
			t.Errorf("systemd-run ran over the old unit (%s):\n%s", name, run.transcript())
		}
	}

	// Nor over a unit that cannot be read after its clear.
	run := &fakeRunner{out: map[string]string{show: old}, clears: true}
	reads := 0
	tr := transient{unit: TransientUnit, run: &failingRunner{inner: run, fail: func(line string) bool {
		if line != show {
			return false
		}
		reads++
		return reads == 2
	}}}
	if err := tr.start(t.Context(), argv, time.Minute); !errors.Is(err, ErrUnitUnreadable) || errors.Is(err, ErrMaybeQueued) || errors.Is(err, errUnitStart) {
		t.Errorf("start whose unit cannot be read after its clear = %v, want ErrUnitUnreadable with nothing queued", err)
	}
	if run.ranMatching("systemd-run") {
		t.Errorf("systemd-run ran over a unit that could not be read:\n%s", run.transcript())
	}

	// A unit there after the failed systemd-run, finished or still queued, is
	// the new command.
	for name, after := range map[string]string{"finished": fresh, "queued": queued} {
		run := &fakeRunner{out: map[string]string{show: old}, clears: true}
		tr := transient{unit: TransientUnit, run: &failingRunner{inner: run, fail: func(line string) bool {
			if !strings.HasPrefix(line, "systemd-run") {
				return false
			}
			run.say(show, after)
			return true
		}}}
		if err := tr.start(t.Context(), argv, time.Minute); err != nil {
			t.Errorf("start whose unit was queued before systemd-run failed (%s) = %v", name, err)
		}
	}
}

// A start job that is queued leaves the unit inactive, which a read must not
// take for a unit that does not exist or has ended.
func TestAQueuedStartJobReadsAsRunning(t *testing.T) {
	t.Parallel()
	show := showOf(TransientUnit)
	const (
		queued = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\nInvocationID=\nJob=4711\n"
		exited = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=abc\n"
	)
	run := &fakeRunner{out: map[string]string{show: queued}}
	tr := transient{unit: TransientUnit, run: run, poll: time.Millisecond}
	if st, err := tr.read(t.Context()); err != nil || !st.Known || !st.Active {
		t.Errorf("a queued start: %+v, %v", st, err)
	}
	// The same is true of a unit that systemd has not loaded yet.
	run.say(show, "LoadState=not-found\nActiveState=inactive\nSubState=dead\nJob=4711\n")
	if st := tr.state(t.Context()); !st.Known || !st.Active {
		t.Errorf("a queued job on an unloaded unit: %+v", st)
	}

	// A wait that meets it goes on until the job has run and the unit ended.
	run.say(show, queued)
	reads := 0
	tr.run = &sequencedRunner{inner: run, before: func(line string) {
		if line == show {
			if reads++; reads == 3 {
				run.say(show, exited)
			}
		}
	}}
	if st, err := tr.wait(t.Context()); err != nil || !st.Known || st.Active || reads < 3 {
		t.Errorf("wait on a queued unit: %+v, %v after %d reads", st, err, reads)
	}
}

// Only a job id above zero is a queued job. A unit that has none must read as
// the unit that is gone or inactive, whatever its Job line says, or nothing
// would ever be taken as free.
func TestOnlyAPositiveJobIdIsAQueuedJob(t *testing.T) {
	t.Parallel()
	show := showOf(TransientUnit)
	const idle = "LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\nInvocationID=\n"
	for _, tc := range []struct {
		job    string
		queued bool
	}{
		{"", false},
		{"Job=", false},
		{"Job=0", false},
		{"Job=0 /", false},
		{"Job=junk", false},
		{"Job=-3", false},
		{"Job=4294967296", false},
		{"Job=4294967295", true},
		{"Job=4711", true},
		{"Job=4711 /org/freedesktop/systemd1/job/4711", true},
	} {
		tr := transient{unit: TransientUnit, run: &fakeRunner{out: map[string]string{show: idle + tc.job + "\n"}}}
		st, err := tr.read(t.Context())
		if err != nil || st.Known != tc.queued || st.Active != tc.queued {
			t.Errorf("%q: %+v, %v, want a unit that is queued: %v", tc.job, st, err, tc.queued)
		}
	}
}

// sequencedRunner lets a test change the router's answers as commands
// run, in the order they run.
type sequencedRunner struct {
	inner  *fakeRunner
	before func(line string)
}

func (s *sequencedRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	s.before(strings.TrimSpace(name + " " + strings.Join(args, " ")))
	return s.inner.Run(ctx, name, args...)
}

// failingRunner fails the commands fail picks, the way a systemctl does that
// cannot reach the bus or was killed with its context: with an error and no
// output.
type failingRunner struct {
	inner Runner
	fail  func(line string) bool
}

func (f *failingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if f.fail(strings.TrimSpace(name + " " + strings.Join(args, " "))) {
		return nil, errors.New("exit status 1")
	}
	return f.inner.Run(ctx, name, args...)
}

// A unit that does not exist or is inactive is an answer, which systemctl show
// gives with status 0. A command that failed is not one, and must never read
// as a unit that is gone.
func TestAFailedReadIsNotAUnitThatIsGone(t *testing.T) {
	t.Parallel()
	show := "systemctl show " + TransientUnit + " -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus -p InvocationID -p Job"
	run := &fakeRunner{out: map[string]string{show: "LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\nInvocationID=\n"}}
	tr := transient{unit: TransientUnit, run: run}
	if st, err := tr.read(t.Context()); err != nil || st.Known || st.Active {
		t.Errorf("a unit that is gone: %+v, %v", st, err)
	}

	run.code = map[string]int{show: 1}
	run.out[show] = "Failed to connect to bus: No such file or directory"
	if _, err := tr.read(t.Context()); err == nil {
		t.Error("a failed systemctl was read as an answer")
	}
	if st := tr.state(t.Context()); st.Known || st.Active {
		t.Errorf("state of a failed read: %+v", st)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := tr.read(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("a read with its context done: %v", err)
	}
}

// The wait is the one place where taking "I could not ask" for "it ended"
// stops a transaction in the middle: the unit is cleared, which stops it.
func TestWaitNeverTakesAFailedReadForTheEnd(t *testing.T) {
	t.Parallel()
	show := "systemctl show " + TransientUnit + " -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus -p InvocationID -p Job"
	const running = "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\nInvocationID=abc\n"
	const exited = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=abc\n"

	// The context ends: that is its answer, whatever the unit does.
	run := &fakeRunner{out: map[string]string{show: running}}
	tr := transient{unit: TransientUnit, run: run, poll: time.Millisecond}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if st, err := tr.wait(ctx); !errors.Is(err, context.Canceled) || st.Known {
		t.Errorf("a done context: %+v, %v", st, err)
	}

	// A few failed reads in a row are asked again.
	reads := 0
	tr.run = &failingRunner{inner: run, fail: func(line string) bool {
		if line != show {
			return false
		}
		reads++
		if reads == readRetries {
			run.say(show, exited)
		}
		return reads < readRetries
	}}
	if st, err := tr.wait(t.Context()); err != nil || !st.Known || st.Active || reads != readRetries {
		t.Errorf("failed reads then an answer: %+v, %v after %d reads", st, err, reads)
	}

	// An answer in between starts the count again.
	reads = 0
	run.say(show, running)
	tr.run = &failingRunner{inner: run, fail: func(line string) bool {
		if line != show {
			return false
		}
		reads++
		if reads == 3*readRetries {
			run.say(show, exited)
		}
		return reads%readRetries != 0 && reads < 3*readRetries
	}}
	if _, err := tr.wait(t.Context()); err != nil {
		t.Errorf("failures with answers between them: %v", err)
	}

	// Never an answer: an error, and the unit is left alone.
	run = &fakeRunner{out: map[string]string{show: running}}
	tr = transient{unit: TransientUnit, run: &failingRunner{inner: run, fail: func(line string) bool { return line == show }}, poll: time.Millisecond}
	if st, err := tr.wait(t.Context()); !errors.Is(err, ErrUnitUnreadable) || st.Known {
		t.Errorf("no answer at all: %+v, %v", st, err)
	}
	if run.count() != 0 {
		t.Errorf("a unit that could not be read was touched:\n%s", run.transcript())
	}
}

// A transaction nobody else collects is asked about for as long as an upgrade
// may take, at a slower step once systemd stops answering. The first fast
// reads are the same as a job's.
func TestWaitCollectedKeepsAskingAtASlowerStepUntilItsPatienceEnds(t *testing.T) {
	t.Parallel()
	show := showOf(TransientUnit)
	const running = "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\nInvocationID=abc\n"
	const exited = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=abc\n"

	// Systemd comes back after many more failed reads than a job's wait takes.
	run := &fakeRunner{out: map[string]string{show: running}}
	reads := 0
	tr := transient{unit: TransientUnit, poll: time.Millisecond, slow: time.Millisecond, patience: time.Minute,
		run: &failingRunner{inner: run, fail: func(line string) bool {
			if line != show {
				return false
			}
			if reads++; reads == 4*readRetries {
				run.say(show, exited)
			}
			return reads < 4*readRetries
		}}}
	if st, err := tr.waitCollected(t.Context()); err != nil || !st.Known || st.Active {
		t.Errorf("after a long silence: %+v, %v", st, err)
	}
	if reads != 4*readRetries {
		t.Errorf("asked %d times, want %d", reads, 4*readRetries)
	}

	// It never does: the wait gives up once its patience has passed, and at
	// the slow step that takes far fewer reads than at the fast one.
	reads = 0
	tr = transient{unit: TransientUnit, poll: time.Millisecond, slow: 20 * time.Millisecond, patience: 100 * time.Millisecond,
		run: &failingRunner{inner: run, fail: func(line string) bool {
			if line == show {
				reads++
			}
			return line == show
		}}}
	if _, err := tr.waitCollected(t.Context()); !errors.Is(err, ErrUnitUnreadable) {
		t.Errorf("no answer at all: %v", err)
	}
	if reads < readRetries || reads > 40 {
		t.Errorf("asked %d times", reads)
	}
}

func TestLocateReturnsNothingForAnUnknownCommand(t *testing.T) {
	t.Parallel()
	if got := Locate("definitely-not-a-command-anywhere"); got != "" {
		t.Errorf("Locate invented %q", got)
	}
}

type argvKeeper struct{ argv [][]string }

func (a *argvKeeper) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	a.argv = append(a.argv, append([]string{name}, args...))
	return nil, nil
}

// systemd-run takes the statuses as one property holding a
// space-separated list, which must reach it as a single argument.
func TestHostRunnerPassesOKStatusesToSystemd(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ok   []int
		want string
	}{
		{nil, ""},
		{[]int{100}, "--property=SuccessExitStatus=100"},
		{[]int{1, 2}, "--property=SuccessExitStatus=1 2"},
	} {
		rec := &argvKeeper{}
		_, _ = hostRunner{inner: rec, seq: &cmdSeq}.RunOK(context.Background(), tc.ok, "true")
		got := ""
		for _, a := range rec.argv[0] {
			if strings.HasPrefix(a, "--property=SuccessExitStatus") {
				got = a
			}
		}
		if rec.argv[0][0] != "systemd-run" || got != tc.want {
			t.Errorf("ok %v: %q in %q, want %q", tc.ok, got, rec.argv[0], tc.want)
		}
	}
}

// ctxRunner is a Runner that tells the test what each command was asked with.
type ctxRunner func(ctx context.Context, line string) ([]byte, error)

func (f ctxRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return f(ctx, strings.TrimSpace(name+" "+strings.Join(args, " ")))
}

// A check that runs out of time kills systemd-run, and the command goes on in
// its unit: the unit is stopped before the lock goes, on a context that the
// end of the check's does not reach.
func TestHostRunnerStopsItsUnitWhenTheContextEnds(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls []string
	var stopLive, stopLimited bool
	var stopLeft time.Duration
	inner := ctxRunner(func(c context.Context, line string) ([]byte, error) {
		calls = append(calls, line)
		switch {
		case strings.HasPrefix(line, "systemd-run"):
			cancel()
			return nil, context.Canceled
		case strings.HasPrefix(line, "systemctl stop"):
			var deadline time.Time
			deadline, stopLimited = c.Deadline()
			stopLeft = time.Until(deadline)
			stopLive = c.Err() == nil
		}
		return nil, nil
	})
	h := hostRunner{inner: inner, seq: &cmdSeq}
	if _, err := h.Run(ctx, "dnf", "check-update"); err == nil {
		t.Error("a command that was cut short reported no error")
	}
	var stopped string
	for _, c := range calls {
		if strings.HasPrefix(c, "systemctl stop ") {
			stopped = strings.TrimPrefix(c, "systemctl stop ")
		}
	}
	unit := ""
	for _, a := range strings.Fields(calls[0]) {
		if v, ok := strings.CutPrefix(a, "--unit="); ok {
			unit = v
		}
	}
	if unit == "" || stopped != unit+".service" {
		t.Errorf("stopped %q, want the unit %q systemd-run was given:\n%s", stopped, unit, strings.Join(calls, "\n"))
	}
	if !stopLive || !stopLimited {
		t.Errorf("the stop ran on a context that is done (%v) or has no time limit (%v)", !stopLive, !stopLimited)
	}
	// systemd waits TimeoutStopSec after SIGTERM and again after SIGKILL, and
	// a stop cut short leaves the command running past the lock.
	var grace time.Duration
	for _, a := range strings.Fields(calls[0]) {
		if v, ok := strings.CutPrefix(a, "--property=TimeoutStopSec="); ok {
			if n, err := strconv.Atoi(v); err == nil {
				grace = time.Duration(n) * time.Second
			}
		}
	}
	if grace <= 0 || stopLeft < 2*grace {
		t.Errorf("the unit's TimeoutStopSec is %v and the stop has %v, want a stop time it covers twice", grace, stopLeft)
	}

	// A command that ended with its context alive is not stopped.
	calls = nil
	if _, err := (hostRunner{inner: ctxRunner(func(_ context.Context, line string) ([]byte, error) {
		calls = append(calls, line)
		return nil, nil
	}), seq: &cmdSeq}).Run(t.Context(), "dnf", "check-update"); err != nil {
		t.Fatal(err)
	}
	for _, c := range calls {
		if strings.HasPrefix(c, "systemctl stop") {
			t.Errorf("a command that finished was stopped: %s", c)
		}
	}
}

type argvRecorder struct{ calls []string }

func (a *argvRecorder) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	a.calls = append(a.calls, name+" "+strings.Join(args, " "))
	return nil, nil
}

func TestHostRunnerNamesNeverRepeat(t *testing.T) {
	t.Parallel()
	rec := &argvRecorder{}
	a, b := hostRunner{inner: rec, seq: &cmdSeq}, hostRunner{inner: rec, seq: &cmdSeq}
	for _, r := range []Runner{a, b, a} {
		_, _ = r.Run(context.Background(), "true")
	}
	seen := map[string]bool{}
	for _, call := range rec.calls {
		if !strings.HasPrefix(call, "systemd-run --unit=") {
			continue
		}
		unit := strings.Fields(call)[1]
		if seen[unit] {
			t.Errorf("unit name %s was handed out twice", unit)
		}
		seen[unit] = true
	}
	if len(seen) != 3 {
		t.Errorf("saw %d unit names in %v, want 3", len(seen), rec.calls)
	}
}

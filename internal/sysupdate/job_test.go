package sysupdate

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	installUnit = "ostiole-tailscale-install"
	removeUnit  = "ostiole-tailscale-remove"
	repoUnit    = "ostiole-tailscale-repo"
	finishUnit  = "ostiole-finish"

	unitAbsent  = "LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\nInvocationID=\n"
	unitRunning = "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\nInvocationID=abc123\n"
	unitServing = "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nExecMainStatus=0\nInvocationID=abc123\n"
	// unitQueued is a unit whose start job systemd has not run yet.
	unitQueued = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\nInvocationID=\nJob=4711\n"

	unitStopping = "LoadState=loaded\nActiveState=deactivating\nSubState=stop-sigterm\nResult=timeout\nExecMainStatus=0\nInvocationID=abc123\n"
	unitExited   = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=abc123\n"
	unitFailed   = "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=3\nInvocationID=abc123\n"

	journalOf = "journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID=abc123"
)

func showOf(unit string) string {
	return "systemctl show " + unit + " -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus -p InvocationID -p Job"
}

// jobManager is a dnf router with systemd, where no unit exists yet.
func jobManager(t *testing.T, guard ...string) (*Manager, *fakeRunner) {
	t.Helper()
	withSystemd(t, true)
	run := dnfRunner(t)
	for _, u := range []string{installUnit, removeUnit, repoUnit, finishUnit, TransientUnit} {
		run.say(showOf(u), unitAbsent)
	}
	run.clears = true
	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Direct: true, Guard: guard, Log: discard()})
	m.unit.poll = time.Millisecond
	return m, run
}

var installArgv = []string{"/usr/bin/ostiole", "--config-dir", "/etc/ostiole", "tailscale-package", "install"}

func TestAJobRunsInItsOwnUnitAndHoldsThePackageManager(t *testing.T) {
	m, run := jobManager(t)
	started := &sequencedRunner{inner: run, before: func(line string) {
		if strings.HasPrefix(line, "systemd-run --unit="+installUnit+" ") {
			run.say(showOf(installUnit), unitRunning)
		}
	}}
	m.unit.run = started

	job, err := m.StartJob(t.Context(), installUnit, installArgv, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const want = "systemd-run --unit=" + installUnit + " --quiet --no-block --property=Type=oneshot --property=RemainAfterExit=yes --property=TimeoutStartSec=900 --setenv=LC_ALL=C --setenv=LANG=C --setenv=DEBIAN_FRONTEND=noninteractive -- /usr/bin/ostiole --config-dir /etc/ostiole tailscale-package install"
	if !run.ran(want) {
		t.Errorf("no such command in:\n%s", run.transcript())
	}
	// The page does not call a Tailscale install an update.
	if m.Status().Running {
		t.Error("a job set the update flag")
	}
	if !m.Busy(t.Context()) || !m.JobActive(t.Context(), installUnit) || m.JobActive(t.Context(), removeUnit) {
		t.Errorf("busy %v, install active %v, remove active %v", m.Busy(t.Context()), m.JobActive(t.Context(), installUnit), m.JobActive(t.Context(), removeUnit))
	}

	// Nothing else gets the package manager: not a second job, not an
	// update, not a check, and the refusal says why.
	before := run.count()
	if _, err := m.StartJob(t.Context(), removeUnit, installArgv, time.Minute); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("second job = %v, want ErrManagerBusy", err)
	}
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("the same job again = %v, want ErrManagerBusy", err)
	}
	if err := m.Start(false, nil); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("update = %v, want ErrManagerBusy", err)
	}
	if _, err := m.Apply(t.Context(), true, nil); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("Apply = %v, want ErrManagerBusy", err)
	}
	if _, err := m.CheckNow(t.Context()); !errors.Is(err, ErrManagerBusy) || err.Error() != "the package manager is busy" {
		t.Errorf("CheckNow = %v, want ErrManagerBusy", err)
	}
	if _, err := m.CheckScheduled(t.Context()); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("CheckScheduled = %v, want ErrManagerBusy", err)
	}
	if _, err := m.RunScheduled(t.Context(), ModeSecurity, nil); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("RunScheduled = %v, want ErrManagerBusy", err)
	}
	for _, c := range run.calls[before:] {
		if strings.Contains(c, "dnf") || strings.HasPrefix(c, "systemd-run") {
			t.Errorf("a refused call ran %q", c)
		}
	}

	run.say(showOf(installUnit), unitExited)
	run.say(journalOf, "installed tailscale 1.80.2")
	out, err := job.Wait(t.Context())
	if err != nil || out != "installed tailscale 1.80.2" {
		t.Errorf("Wait = %q, %v", out, err)
	}
	if !run.ran("systemctl stop " + installUnit) {
		t.Error("the unit was not cleared")
	}
	// A second Wait says the same, and nothing is held any more.
	if again, err := job.Wait(t.Context()); again != out || err != nil {
		t.Errorf("second Wait = %q, %v", again, err)
	}
	run.say(showOf(installUnit), unitAbsent)
	if m.Busy(t.Context()) {
		t.Error("still busy after the job was collected")
	}
	if _, err := m.CheckNow(t.Context()); err != nil {
		t.Errorf("CheckNow after the job: %v", err)
	}
	if next, err := m.StartJob(t.Context(), removeUnit, installArgv, time.Minute); err != nil || next == nil {
		t.Errorf("a job after the job: %v", err)
	}
}

func TestAJobThatFailedOrVanishedIsAnError(t *testing.T) {
	m, run := jobManager(t)
	run.say(showOf(installUnit), unitFailed)
	run.say(journalOf, "dnf: no such package")
	job, ok := m.AttachJob(t.Context(), installUnit)
	if !ok {
		t.Fatal("a failed unit was not attached")
	}
	out, err := job.Wait(t.Context())
	var coded interface{ ExitCode() int }
	if out != "dnf: no such package" || !errors.As(err, &coded) || coded.ExitCode() != 3 {
		t.Errorf("failed job: %q, %v", out, err)
	}
	if m.Busy(t.Context()) {
		t.Error("a failed job kept the claim")
	}

	// Somebody stopped the unit and it left no result: not a success.
	run.say(showOf(removeUnit), unitRunning)
	job, ok = m.AttachJob(t.Context(), removeUnit)
	if !ok {
		t.Fatal("a running unit was not attached")
	}
	run.say(showOf(removeUnit), unitAbsent)
	if _, err := job.Wait(t.Context()); err == nil || !strings.Contains(err.Error(), "without a result") {
		t.Errorf("vanished job: %v", err)
	}
	if run.ran("systemctl stop " + removeUnit) {
		t.Error("a unit that is not there was stopped")
	}
	if m.Busy(t.Context()) {
		t.Error("a vanished job kept the claim")
	}
}

func TestAWaitThatIsCancelledLeavesTheJobHeld(t *testing.T) {
	m, run := jobManager(t)
	run.say(showOf(installUnit), unitRunning)
	job, ok := m.AttachJob(t.Context(), installUnit)
	if !ok {
		t.Fatal("not attached")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := job.Wait(ctx); err == nil {
		t.Fatal("Wait returned with the job still running")
	}
	if !m.Busy(t.Context()) {
		t.Error("the claim was let go while the job runs")
	}
	run.say(showOf(installUnit), unitExited)
	if _, err := job.Wait(t.Context()); err != nil {
		t.Errorf("Wait again: %v", err)
	}
	if m.Busy(t.Context()) {
		t.Error("still held")
	}
}

// The daemon stopping ends the context of a Wait, and kills the systemctl it
// is asking just then, which answers nothing. That is not a unit that ended:
// clearing it would stop dnf or apt in the middle of a transaction.
func TestAWaitThatIsCancelledWhileAskingDoesNotStopTheJob(t *testing.T) {
	m, run := jobManager(t)
	run.say(showOf(installUnit), unitRunning)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	armed := false
	m.unit.run = &sequencedRunner{inner: run, before: func(line string) {
		if armed && line == showOf(installUnit) {
			cancel()
		}
	}}
	job, ok := m.AttachJob(t.Context(), installUnit)
	if !ok {
		t.Fatal("not attached")
	}
	armed = true
	if _, err := job.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Wait = %v, want the context's error", err)
	}
	if run.ranMatching("systemctl stop") || run.ranMatching("reset-failed") {
		t.Errorf("a running job was cleared:\n%s", run.transcript())
	}
	if !m.Busy(t.Context()) {
		t.Error("the claim was let go while the job runs")
	}

	armed = false
	run.say(showOf(installUnit), unitExited)
	run.say(journalOf, "installed")
	if out, err := job.Wait(t.Context()); out != "installed" || err != nil {
		t.Errorf("Wait again: %q, %v", out, err)
	}
}

func TestAWaitAsksAgainAfterAFailedRead(t *testing.T) {
	m, run := jobManager(t)
	run.say(showOf(installUnit), unitRunning)
	reads, armed := 0, false
	m.unit.run = &failingRunner{inner: run, fail: func(line string) bool {
		if !armed || line != showOf(installUnit) {
			return false
		}
		if reads++; reads == 3 {
			run.say(showOf(installUnit), unitExited)
		}
		return reads <= 2
	}}
	job, ok := m.AttachJob(t.Context(), installUnit)
	if !ok {
		t.Fatal("not attached")
	}
	armed = true
	run.say(journalOf, "installed")
	if out, err := job.Wait(t.Context()); out != "installed" || err != nil {
		t.Errorf("Wait = %q, %v", out, err)
	}
	// Two failed reads, the one that found it ended, and the one after its clear.
	if reads != 4 {
		t.Errorf("asked %d times", reads)
	}
}

func TestAWaitThatCannotReadTheUnitLeavesItRunning(t *testing.T) {
	m, run := jobManager(t)
	run.say(showOf(installUnit), unitRunning)
	broken := false
	m.unit.run = &failingRunner{inner: run, fail: func(line string) bool { return broken && line == showOf(installUnit) }}
	job, ok := m.AttachJob(t.Context(), installUnit)
	if !ok {
		t.Fatal("not attached")
	}
	broken = true
	if _, err := job.Wait(t.Context()); !errors.Is(err, ErrUnitUnreadable) {
		t.Errorf("Wait = %v, want ErrUnitUnreadable", err)
	}
	if run.ranMatching("systemctl stop") {
		t.Errorf("a job that could not be read was stopped:\n%s", run.transcript())
	}
	if !m.Busy(t.Context()) {
		t.Error("the claim was let go while the job may run")
	}

	broken = false
	run.say(showOf(installUnit), unitExited)
	if _, err := job.Wait(t.Context()); err != nil {
		t.Errorf("Wait once systemd answers: %v", err)
	}
	if m.Busy(t.Context()) {
		t.Error("still held")
	}
}

// A stop that fails leaves an ended unit loaded. Until it is cleared the job
// keeps its claim, so the unit is not attached and collected a second time,
// and the next Wait clears it and gives the result it read.
func TestAJobWhoseUnitCouldNotBeClearedIsCollectedOnce(t *testing.T) {
	m, run := jobManager(t)
	run.say(showOf(installUnit), unitExited)
	run.say(journalOf, "installed")
	run.code = map[string]int{"systemctl stop " + installUnit: 1}
	job, ok := m.AttachJob(t.Context(), installUnit)
	if !ok {
		t.Fatal("not attached")
	}
	if _, err := job.Wait(t.Context()); !errors.Is(err, ErrUnitUnreadable) {
		t.Errorf("Wait over a unit still there = %v, want ErrUnitUnreadable", err)
	}
	if !m.Busy(t.Context()) {
		t.Error("the claim was let go while the unit is still there")
	}
	if _, again := m.AttachJob(t.Context(), installUnit); again {
		t.Error("a unit collected but not cleared was attached again")
	}

	run.mu.Lock()
	run.code = nil
	run.mu.Unlock()
	run.say(journalOf, "")
	if out, err := job.Wait(t.Context()); out != "installed" || err != nil {
		t.Errorf("Wait once the clear works = %q, %v", out, err)
	}
	if m.Busy(t.Context()) {
		t.Error("still held after the unit was cleared")
	}
	if _, again := m.AttachJob(t.Context(), installUnit); again {
		t.Error("a cleared unit was attached")
	}
}

// hangingRunner holds the commands hang picks until their context ends, as a
// systemctl or a journalctl does on a bus that does not answer. release lets
// them go when the test is over.
type hangingRunner struct {
	inner   Runner
	hang    func(line string) bool
	release chan struct{}
}

func (h *hangingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if !h.hang(strings.TrimSpace(name + " " + strings.Join(args, " "))) {
		return h.inner.Run(ctx, name, args...)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-h.release:
		return nil, errors.New("signal: killed")
	}
}

// A journalctl or a systemctl that hangs once the run has ended is cut off, so
// it cannot hold the claim, or the daemon's stop, forever. A clear cut off
// keeps the claim, as a failed one does, and the next Wait clears the unit.
func TestAWaitDoesNotHangOnACommandAfterTheRun(t *testing.T) {
	for _, tc := range []struct {
		name, hung string
	}{
		{"journal", journalOf},
		{"clear", "systemctl stop " + installUnit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, run := jobManager(t)
			m.unit.ask = 20 * time.Millisecond
			run.say(showOf(installUnit), unitExited)
			run.say(journalOf, "installed")
			var stuck atomic.Bool
			stuck.Store(true)
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			m.unit.run = &hangingRunner{inner: run, release: release, hang: func(line string) bool {
				return stuck.Load() && line == tc.hung
			}}
			job, ok := m.AttachJob(t.Context(), installUnit)
			if !ok {
				t.Fatal("not attached")
			}
			wait := func() (string, error) {
				t.Helper()
				type answer struct {
					out string
					err error
				}
				done := make(chan answer, 1)
				go func() {
					out, err := job.Wait(t.Context())
					done <- answer{out, err}
				}()
				select {
				case a := <-done:
					return a.out, a.err
				case <-time.After(5 * time.Second):
					t.Fatalf("Wait hung on %q", tc.hung)
				}
				return "", nil
			}

			out, err := wait()
			if tc.hung == journalOf {
				// What the run printed is lost; how it ended is not.
				if out != "" || err != nil {
					t.Errorf("Wait with the journal hung = %q, %v", out, err)
				}
				if m.Busy(t.Context()) {
					t.Error("still held after the unit was cleared")
				}
				return
			}
			if out != "" || !errors.Is(err, ErrUnitUnreadable) {
				t.Errorf("Wait with the stop hung = %q, %v, want ErrUnitUnreadable", out, err)
			}
			if !m.Busy(t.Context()) {
				t.Error("the claim was let go while the unit is still there")
			}
			stuck.Store(false)
			if out, err := wait(); out != "installed" || err != nil {
				t.Errorf("Wait once the stop answers = %q, %v", out, err)
			}
			if m.Busy(t.Context()) {
				t.Error("still held after the unit was cleared")
			}
		})
	}
}

// slowRunner answers the commands slow picks only after delay, as a journalctl
// does that searches a large journal on a slow disk.
type slowRunner struct {
	inner Runner
	slow  func(line string) bool
	delay time.Duration
}

func (s *slowRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if s.slow(strings.TrimSpace(name + " " + strings.Join(args, " "))) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(s.delay):
		}
	}
	return s.inner.Run(ctx, name, args...)
}

// The journal read gets longer than a systemctl, so a slow one still gives the
// run's output, and with it the reason a job failed.
func TestAJobsOutputMayTakeLongerThanItsClear(t *testing.T) {
	m, run := jobManager(t)
	m.unit.ask = 100 * time.Millisecond
	run.say(showOf(installUnit), unitFailed)
	run.say(journalOf, "dnf: no such package")
	m.unit.run = &slowRunner{inner: run, delay: 2 * m.unit.ask, slow: func(line string) bool { return line == journalOf }}
	job, ok := m.AttachJob(t.Context(), installUnit)
	if !ok {
		t.Fatal("not attached")
	}
	if out, err := job.Wait(t.Context()); out != "dnf: no such package" || err == nil {
		t.Errorf("Wait = %q, %v, want the output of the failed run", out, err)
	}
}

func TestAJobAndAnUpdateExcludeEachOther(t *testing.T) {
	m, run := jobManager(t)
	if err := m.begin(false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrBusy) || errors.Is(err, ErrManagerBusy) {
		t.Errorf("job during an update = %v, want ErrBusy", err)
	}
	if !m.Busy(t.Context()) {
		t.Error("an update is not busy")
	}
	if run.ranMatching("systemd-run", installUnit) {
		t.Errorf("a job was started beside an update:\n%s", run.transcript())
	}
	m.end()
	if m.Busy(t.Context()) {
		t.Error("busy with nothing running")
	}
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); err != nil {
		t.Errorf("job after the update: %v", err)
	}
}

func TestAnUpdateUnitTheDaemonDoesNotKnowIsBusy(t *testing.T) {
	m, run := jobManager(t)
	run.say(showOf(TransientUnit), unitRunning)
	if !m.Busy(t.Context()) {
		t.Error("an update running in its unit is not busy")
	}
	run.say(showOf(TransientUnit), unitStopping)
	if !m.Busy(t.Context()) {
		t.Error("an update being stopped is not busy")
	}
}

// A check refreshes the repositories, which an update running in its unit
// is reading from: the daemon refuses it whoever started that update.
func TestNothingStartsBesideAnUpdateUnitTheDaemonDoesNotKnow(t *testing.T) {
	for name, state := range map[string]string{"running": unitRunning, "being stopped": unitStopping} {
		m, run := jobManager(t)
		run.say(showOf(TransientUnit), state)

		if _, err := m.CheckNow(t.Context()); !errors.Is(err, ErrBusy) || errors.Is(err, ErrManagerBusy) {
			t.Errorf("%s: CheckNow = %v, want ErrBusy", name, err)
		}
		if _, err := m.CheckScheduled(t.Context()); !errors.Is(err, ErrBusy) {
			t.Errorf("%s: CheckScheduled = %v, want ErrBusy", name, err)
		}
		if _, err := m.RunScheduled(t.Context(), ModeSecurity, nil); !errors.Is(err, ErrBusy) {
			t.Errorf("%s: RunScheduled = %v, want ErrBusy", name, err)
		}
		if _, err := m.Apply(t.Context(), false, nil); !errors.Is(err, ErrBusy) {
			t.Errorf("%s: Apply = %v, want ErrBusy", name, err)
		}
		if err := m.Start(false, nil); !errors.Is(err, ErrBusy) {
			t.Errorf("%s: Start = %v, want ErrBusy", name, err)
		}
		if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrBusy) || errors.Is(err, ErrManagerBusy) {
			t.Errorf("%s: StartJob = %v, want ErrBusy", name, err)
		}
		if run.ranMatching("check-update") || run.ranMatching("systemd-run") || m.Status().Running {
			t.Errorf("%s: something ran beside the update unit:\n%s", name, run.transcript())
		}
	}

	// Once it is done, and keeps its name, the router is free again.
	m, run := jobManager(t)
	run.say(showOf(TransientUnit), unitExited)
	if _, err := m.CheckNow(t.Context()); err != nil {
		t.Errorf("CheckNow after the update unit: %v", err)
	}
}

func TestAGuardedUnitBlocksEverythingUntilItEnds(t *testing.T) {
	m, run := jobManager(t, finishUnit)
	run.say(showOf(finishUnit), unitRunning)

	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("job beside the guarded unit = %v", err)
	}
	if _, err := m.CheckNow(t.Context()); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("check beside the guarded unit = %v", err)
	}
	if err := m.Start(true, nil); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("update beside the guarded unit = %v", err)
	}
	if !m.Busy(t.Context()) {
		t.Error("not busy with a guarded unit running")
	}
	if run.ranMatching("systemd-run", installUnit) || run.ranMatching("check-update") {
		t.Errorf("something ran beside the guarded unit:\n%s", run.transcript())
	}

	run.say(showOf(finishUnit), unitStopping)
	if _, err := m.CheckNow(t.Context()); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("check beside a guarded unit being stopped = %v", err)
	}

	// A plain service, which systemd-run starts as Type=simple, reads
	// active/running while it works.
	run.say(showOf(finishUnit), unitServing)
	if _, err := m.CheckNow(t.Context()); !errors.Is(err, ErrManagerBusy) || !m.Busy(t.Context()) {
		t.Errorf("check beside a running service = %v, busy %v", err, m.Busy(t.Context()))
	}

	// A finished guard unit that keeps its name does not block.
	run.say(showOf(finishUnit), unitExited)
	if m.Busy(t.Context()) {
		t.Error("busy with the guarded unit done")
	}
	if _, err := m.CheckNow(t.Context()); err != nil {
		t.Errorf("check after the guarded unit: %v", err)
	}
}

func TestAttachJobTakesOverWhatAPreviousDaemonLeft(t *testing.T) {
	// The unit being attached is itself guarded, as the daemon configures it.
	m, run := jobManager(t, installUnit, removeUnit, repoUnit, finishUnit)

	if _, ok := m.AttachJob(t.Context(), installUnit); ok {
		t.Error("attached a unit that does not exist")
	}

	run.say(showOf(installUnit), unitRunning)
	job, ok := m.AttachJob(t.Context(), installUnit)
	if !ok {
		t.Fatal("a running unit was not attached")
	}
	if _, again := m.AttachJob(t.Context(), installUnit); again {
		t.Error("the same unit was attached twice")
	}
	if !m.Busy(t.Context()) || m.Status().Running {
		t.Errorf("busy %v, running %v", m.Busy(t.Context()), m.Status().Running)
	}
	if err := m.Start(false, nil); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("update beside an attached job = %v", err)
	}

	// Units that finished while nobody was looking are collected one by
	// one, each as its own job, while the first still runs.
	run.say(showOf(removeUnit), unitExited)
	run.say(showOf(repoUnit), unitFailed)
	removal, ok := m.AttachJob(t.Context(), removeUnit)
	if !ok {
		t.Fatal("a finished unit was not attached")
	}
	repo, ok := m.AttachJob(t.Context(), repoUnit)
	if !ok {
		t.Fatal("a failed unit was not attached")
	}
	run.say(journalOf, "removed")
	if out, err := removal.Wait(t.Context()); out != "removed" || err != nil {
		t.Errorf("finished unit: %q, %v", out, err)
	}
	if _, err := repo.Wait(t.Context()); err == nil {
		t.Error("a failed unit was collected as a success")
	}
	if !m.Busy(t.Context()) {
		t.Error("the running job's claim went with the others'")
	}
	run.say(showOf(installUnit), unitExited)
	if _, err := job.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	run.say(showOf(installUnit), unitAbsent)
	run.say(showOf(removeUnit), unitAbsent)
	run.say(showOf(repoUnit), unitAbsent)
	if m.Busy(t.Context()) {
		t.Error("busy after every job was collected")
	}
}

func TestAJobUnitBeingStoppedStillCountsAsActive(t *testing.T) {
	m, run := jobManager(t)
	run.say(showOf(removeUnit), unitStopping)
	if !m.JobActive(t.Context(), removeUnit) {
		t.Error("a unit that is being stopped is not active")
	}
	if _, err := m.StartJob(t.Context(), removeUnit, installArgv, time.Minute); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("a job over a stopping one = %v", err)
	}
	if run.ranMatching("systemd-run", removeUnit) {
		t.Error("a job was started over a unit that is still being stopped")
	}
}

// The update unit is the update's: a job API that took its name could attach
// to it, and clear it, from outside Reattach.
func TestNoJobCallTouchesAUnitThatCannotBeAJob(t *testing.T) {
	m, run := jobManager(t, finishUnit)
	run.say(showOf(TransientUnit), unitRunning)
	for name, unit := range map[string]string{
		"the update unit": TransientUnit,
		"no name":         "",
		"a space":         "a b",
		"a newline":       "a\nb",
		"an option":       "x=y",
		"a path":          "../x",
		"a dash":          "-all",
	} {
		if _, ok := m.AttachJob(t.Context(), unit); ok {
			t.Errorf("%s: attached", name)
		}
		if m.JobActive(t.Context(), unit) {
			t.Errorf("%s: active", name)
		}
		if _, err := m.StartJob(t.Context(), unit, installArgv, time.Minute); err == nil {
			t.Errorf("%s: started", name)
		}
	}
	if run.count() != 0 {
		t.Errorf("systemd was asked about a name that cannot be a job:\n%s", run.transcript())
	}
	m.mu.Lock()
	held := len(m.jobs)
	m.mu.Unlock()
	if held != 0 {
		t.Error("a refused name kept the claim")
	}
	// A real job unit is still one.
	run.say(showOf(finishUnit), unitRunning)
	if !m.JobActive(t.Context(), finishUnit) {
		t.Error("a job unit is not active")
	}
}

// systemd expands $VAR in what a unit runs, so a configuration directory or
// anything else with a $ in it would not reach the command as written.
func TestStartJobRefusesACommandWithADollarInIt(t *testing.T) {
	m, run := jobManager(t)
	for _, argv := range [][]string{
		{"/usr/bin/ostiole", "--config-dir", "/etc/$HOME/ostiole", "tailscale-package", "install"},
		{"/usr/bin/ostiole", "--config-dir", "/etc/ostiole", "tailscale-package", "${ACTION}"},
		{"/usr/bin/o$tiole", "tailscale-package", "install"},
	} {
		if _, err := m.StartJob(t.Context(), installUnit, argv, time.Minute); err == nil || !strings.Contains(err.Error(), "$") {
			t.Errorf("%q: %v", argv, err)
		}
	}
	if run.ranMatching("systemd-run") || m.Busy(t.Context()) {
		t.Errorf("a refused command was started or kept the claim:\n%s", run.transcript())
	}
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); err != nil {
		t.Errorf("a command without one: %v", err)
	}
}

func TestStartJobRefusesWhatItCannotRun(t *testing.T) {
	m, _ := jobManager(t)
	for name, tc := range map[string]struct {
		unit    string
		timeout time.Duration
	}{
		"no name":         {"", time.Minute},
		"the update unit": {TransientUnit, time.Minute},
		"a space":         {"a b", time.Minute},
		"an option":       {"x=y", time.Minute},
		"no limit":        {installUnit, 0},
	} {
		if _, err := m.StartJob(t.Context(), tc.unit, installArgv, tc.timeout); err == nil {
			t.Errorf("%s: started", name)
		}
	}
	if _, err := m.StartJob(t.Context(), installUnit, nil, time.Minute); err == nil {
		t.Error("an empty command was started")
	}
	if m.Busy(t.Context()) {
		t.Error("a refused job kept the claim")
	}

	notRoot := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: &fakeRunner{}, Log: discard()})
	if _, err := notRoot.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrNotRoot) {
		t.Errorf("without root = %v", err)
	}
	withSystemd(t, false)
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); err == nil {
		t.Error("a job started without systemd")
	}
	if _, ok := m.AttachJob(t.Context(), installUnit); ok || m.JobActive(t.Context(), installUnit) {
		t.Error("a unit was found without systemd")
	}
}

// Systemd stops answering for a moment while a package's scriptlet reloads it,
// which is when a transaction is going. The exclusion reads that as busy, and
// nothing starts until it can look.
func TestAFailedReadOfTheUpdateUnitCountsAsBusy(t *testing.T) {
	m, run := jobManager(t)
	broken := true
	m.unit.run = &failingRunner{inner: run, fail: func(line string) bool { return broken && line == showOf(TransientUnit) }}

	if !m.Busy(t.Context()) {
		t.Error("not busy while the update unit cannot be read")
	}
	if _, err := m.CheckNow(t.Context()); !errors.Is(err, ErrBusy) {
		t.Errorf("CheckNow = %v, want ErrBusy", err)
	}
	if err := m.Start(false, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("Start = %v, want ErrBusy", err)
	}
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrBusy) {
		t.Errorf("StartJob = %v, want ErrBusy", err)
	}
	if run.ranMatching("check-update") || run.ranMatching("systemd-run") || m.Status().Running {
		t.Errorf("something started while the update unit could not be read:\n%s", run.transcript())
	}

	broken = false
	if m.Busy(t.Context()) {
		t.Error("busy once systemd answers that nothing runs")
	}
	if _, err := m.CheckNow(t.Context()); err != nil {
		t.Errorf("CheckNow once systemd answers: %v", err)
	}
}

func TestAFailedReadOfAGuardedUnitCountsAsBusy(t *testing.T) {
	m, run := jobManager(t, finishUnit)
	broken := true
	m.unit.run = &failingRunner{inner: run, fail: func(line string) bool { return broken && line == showOf(finishUnit) }}

	if !m.Busy(t.Context()) {
		t.Error("not busy while the guarded unit cannot be read")
	}
	if _, err := m.CheckNow(t.Context()); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("CheckNow = %v, want ErrManagerBusy", err)
	}
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("StartJob = %v, want ErrManagerBusy", err)
	}
	if run.ranMatching("check-update") || run.ranMatching("systemd-run") {
		t.Errorf("something started while the guarded unit could not be read:\n%s", run.transcript())
	}

	broken = false
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); err != nil {
		t.Errorf("StartJob once systemd answers: %v", err)
	}
}

// A job whose own unit cannot be read at the start may be running there:
// that is busy too, and the claim is let go for the next try.
func TestAJobWhoseUnitCannotBeReadAtStartIsRefusedAsBusy(t *testing.T) {
	m, run := jobManager(t)
	broken := true
	m.unit.run = &failingRunner{inner: run, fail: func(line string) bool { return broken && line == showOf(installUnit) }}

	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrManagerBusy) || !errors.Is(err, ErrUnitUnreadable) || errors.Is(err, ErrMaybeQueued) {
		t.Errorf("StartJob = %v, want ErrManagerBusy from ErrUnitUnreadable, with nothing queued", err)
	}
	if run.ranMatching("systemd-run") {
		t.Errorf("a unit that could not be read was started over:\n%s", run.transcript())
	}
	if m.Busy(t.Context()) {
		t.Error("the claim was kept after the refusal")
	}

	broken = false
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); err != nil {
		t.Errorf("StartJob once systemd answers: %v", err)
	}
}

// A job unit that has ended and that nobody collected holds a run's result. A
// start leaves it for AttachJob, which reads and clears it, rather than
// clearing it and losing that run.
func TestAStartLeavesAnEndedJobUnitToBeCollected(t *testing.T) {
	for name, ended := range map[string]string{"exited": unitExited, "failed": unitFailed} {
		t.Run(name, func(t *testing.T) {
			m, run := jobManager(t)
			run.say(showOf(installUnit), ended)
			if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrManagerBusy) {
				t.Errorf("StartJob over the ended unit = %v, want ErrManagerBusy", err)
			}
			if run.ranMatching("systemctl stop") || run.ranMatching("systemd-run") {
				t.Errorf("the ended unit was cleared or started over:\n%s", run.transcript())
			}
			if m.Busy(t.Context()) {
				t.Error("the claim was kept after the refusal")
			}
			job, ok := m.AttachJob(t.Context(), installUnit)
			if !ok {
				t.Fatal("the ended unit was not attached")
			}
			if _, err := job.Wait(t.Context()); errors.Is(err, ErrUnitUnreadable) {
				t.Fatalf("Wait = %v", err)
			}
			if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); err != nil {
				t.Errorf("StartJob once the unit was collected: %v", err)
			}
		})
	}
}

// systemd-run can fail after it queued the unit. When the unit cannot be read
// after it, the start may have been queued, and the refusal says so.
func TestAJobWhoseStartMayHaveBeenQueuedSaysSo(t *testing.T) {
	m, run := jobManager(t)
	ran := false
	m.unit.run = &failingRunner{inner: run, fail: func(line string) bool {
		if strings.HasPrefix(line, "systemd-run --unit="+installUnit+" ") {
			ran = true
			return true
		}
		return ran && line == showOf(installUnit)
	}}
	_, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute)
	if !errors.Is(err, ErrManagerBusy) || !errors.Is(err, ErrUnitUnreadable) || !errors.Is(err, ErrMaybeQueued) {
		t.Errorf("StartJob = %v, want ErrManagerBusy from ErrUnitUnreadable, maybe queued", err)
	}
	if m.Busy(t.Context()) {
		t.Error("the claim was kept after the refusal")
	}
}

// systemd-run --no-block returns with the start job queued, and until the job
// runs the unit reads inactive. That is a unit about to run, not one that
// ended: the wait goes on, and nothing stops it.
func TestAJobWhoseStartIsStillQueuedIsNotOneThatEnded(t *testing.T) {
	m, run := jobManager(t)
	started, queuedReads := false, 0
	m.unit.run = &sequencedRunner{inner: run, before: func(line string) {
		switch {
		case strings.HasPrefix(line, "systemd-run --unit="+installUnit+" "):
			started = true
			run.say(showOf(installUnit), unitQueued)
		case started && line == showOf(installUnit):
			if queuedReads++; queuedReads == 4 {
				run.say(showOf(installUnit), unitExited)
			}
		}
	}}
	run.say(journalOf, "installed tailscale 1.80.2")

	job, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !m.JobActive(t.Context(), installUnit) || !m.Busy(t.Context()) {
		t.Error("a unit with its start queued is not running")
	}
	out, err := job.Wait(t.Context())
	if err != nil || out != "installed tailscale 1.80.2" {
		t.Errorf("Wait = %q, %v", out, err)
	}
	if queuedReads <= 3 {
		t.Errorf("Wait stopped asking after %d reads of a queued unit", queuedReads)
	}
	if stops := strings.Count(run.transcript(), "systemctl stop "+installUnit); stops != 1 {
		t.Errorf("the unit was stopped %d times, want once after it ended:\n%s", stops, run.transcript())
	}
}

// begin looks at the guarded units, and then the check refreshes the
// repositories for minutes before the update's unit starts. A job that began in
// between holds the package manager, and the update does not start over it.
func TestAnUpdateDoesNotStartBesideAGuardedUnitThatBeganDuringItsCheck(t *testing.T) {
	m, run := jobManager(t, finishUnit)
	m.Run = &sequencedRunner{inner: run, before: func(line string) {
		if strings.Contains(line, "--refresh check-update") {
			run.say(showOf(finishUnit), unitRunning)
		}
	}}

	if _, err := m.Apply(t.Context(), false, nil); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("Apply = %v, want ErrManagerBusy", err)
	}
	if run.ranMatching("systemd-run") {
		t.Errorf("the update started beside a guarded unit:\n%s", run.transcript())
	}
	if st := m.Status(); st.Running || !strings.Contains(st.LastError, "busy") {
		t.Errorf("status = running %v, %+v", st.Running, st.Snapshot)
	}

	// Without one, the same update starts.
	run.say(showOf(finishUnit), unitAbsent)
	m.Run = run
	m.unit.run = &sequencedRunner{inner: run, before: func(line string) {
		if strings.HasPrefix(line, "systemd-run --unit="+TransientUnit+" ") {
			run.say(showOf(TransientUnit), unitExited)
		}
	}}
	if _, err := m.Apply(t.Context(), false, nil); err != nil {
		t.Errorf("Apply with nothing in the way: %v", err)
	}
	if !run.ranMatching("systemd-run") {
		t.Errorf("the update did not start:\n%s", run.transcript())
	}
}

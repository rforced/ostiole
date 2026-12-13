package sysupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// jobGuard is what the daemon and a cron run from a shell both guard.
var jobGuard = []string{installUnit, removeUnit, repoUnit}

// shellManager is a second manager on the state directory of m, which is what
// a cron run from a shell is to the daemon.
func shellManager(t *testing.T, m *Manager, run Runner) *Manager {
	t.Helper()
	s := New(Options{PackageManager: "dnf", StateDir: m.State.Dir, Run: run, Root: true, Direct: true, Guard: jobGuard, Log: discard()})
	s.unit.poll = time.Millisecond
	return s
}

// A check phase runs for minutes with no unit of ours, and neither process can
// see the other's memory: the lock is what tells them apart.
func TestAnUpdateOrCheckOfOneProcessKeepsOutTheOther(t *testing.T) {
	m, run := jobManager(t, jobGuard...)
	s := shellManager(t, m, run)

	if err := s.begin(false); err != nil {
		t.Fatal(err)
	}
	before := run.count()
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("job beside a shell's check = %v, want ErrManagerBusy", err)
	}
	if _, err := m.CheckNow(t.Context()); !errors.Is(err, ErrBusy) {
		t.Errorf("CheckNow beside a shell's check = %v, want ErrBusy", err)
	}
	if _, err := m.CheckScheduled(t.Context()); !errors.Is(err, ErrBusy) {
		t.Errorf("CheckScheduled = %v, want ErrBusy", err)
	}
	if _, err := m.RunScheduled(t.Context(), ModeAll, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("RunScheduled = %v, want ErrBusy", err)
	}
	if _, err := m.Apply(t.Context(), false, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("Apply = %v, want ErrBusy", err)
	}
	if err := m.Start(false, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("Start = %v, want ErrBusy", err)
	}
	for _, c := range run.calls[before:] {
		if strings.Contains(c, "dnf") || strings.HasPrefix(c, "systemd-run") {
			t.Errorf("a refused call ran %q", c)
		}
	}
	if m.Status().Running {
		t.Error("the daemon says it is updating beside a shell's check")
	}

	s.end()
	if _, err := m.CheckNow(t.Context()); err != nil {
		t.Errorf("CheckNow once the shell is done: %v", err)
	}

	// And the other way round: a daemon's update keeps a shell's out.
	if err := m.begin(false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckNow(t.Context()); !errors.Is(err, ErrBusy) {
		t.Errorf("a shell's CheckNow beside the daemon's update = %v, want ErrBusy", err)
	}
	m.end()
	if _, err := s.CheckNow(t.Context()); err != nil {
		t.Errorf("a shell's CheckNow once the daemon is done: %v", err)
	}
}

// A check of a shell's, and an update before its unit has started, show nothing
// but the lock. Busy asks it, and lets go at once.
func TestBusyAsksTheLockOfOtherProcesses(t *testing.T) {
	m, run := jobManager(t, jobGuard...)
	s := shellManager(t, m, run)
	if m.Busy(t.Context()) {
		t.Fatal("busy with nothing running")
	}
	if err := s.begin(false); err != nil {
		t.Fatal(err)
	}
	if !m.Busy(t.Context()) {
		t.Error("not busy beside a shell's check")
	}
	s.end()
	if m.Busy(t.Context()) {
		t.Error("busy once the shell is done")
	}
	unlock, err := s.lockPackageManager()
	if err != nil {
		t.Fatalf("Busy kept the lock: %v", err)
	}
	unlock()
	if m.Busy(t.Context()) {
		t.Error("busy with the lock free again")
	}
}

// The unit of a job is not there until its start has been queued, so until
// then the claim is held with the lock; after it, the unit is what shows.
func TestAJobClaimKeepsOutOtherProcessesUntilItsUnitStarted(t *testing.T) {
	m, run := jobManager(t, jobGuard...)
	s := shellManager(t, m, run)
	var during error
	m.unit.run = &sequencedRunner{inner: run, before: func(line string) {
		if strings.HasPrefix(line, "systemd-run --unit="+installUnit+" ") {
			during = s.begin(false)
			run.say(showOf(installUnit), unitRunning)
		}
	}}

	job, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(during, ErrBusy) {
		t.Errorf("a shell's update while the job's unit was being started = %v, want ErrBusy", during)
	}
	if err := s.begin(false); !errors.Is(err, ErrManagerBusy) {
		t.Errorf("a shell's update beside the job's unit = %v, want ErrManagerBusy from the guard", err)
	}

	run.say(showOf(installUnit), unitExited)
	run.say(journalOf, "installed")
	if _, err := job.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	run.say(showOf(installUnit), unitAbsent)
	if err := s.begin(false); err != nil {
		t.Errorf("a shell's update once the job is collected: %v", err)
	}
}

// A claim that is refused, or whose unit failed to start, let go of the lock.
func TestARefusedClaimLetsGoOfTheLock(t *testing.T) {
	m, run := jobManager(t, finishUnit)
	s := shellManager(t, m, run)
	run.say(showOf(finishUnit), unitRunning)

	if err := m.begin(false); !errors.Is(err, ErrManagerBusy) {
		t.Fatalf("begin beside a guarded unit = %v", err)
	}
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrManagerBusy) {
		t.Fatalf("StartJob beside a guarded unit = %v", err)
	}
	unlock, err := s.lockPackageManager()
	if err != nil {
		t.Fatalf("the lock is still held after the refusals: %v", err)
	}
	unlock()

	run.say(showOf(finishUnit), unitAbsent)
	m.unit.run = &failingRunner{inner: run, fail: func(line string) bool { return strings.HasPrefix(line, "systemd-run") }}
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); err == nil {
		t.Fatal("a start that failed was reported as one that worked")
	}
	if unlock, err := s.lockPackageManager(); err != nil {
		t.Errorf("the lock is still held after a start that failed: %v", err)
	} else {
		unlock()
	}
}

// A child forked while the lock is held keeps a copy of its file until it
// execs. The lock is let go all the same, or the next claim in that instant
// would find it held.
func TestTheLockGoesBesideACopyOfItsFile(t *testing.T) {
	m, _ := jobManager(t)
	unlock, err := m.lockPackageManager()
	if err != nil {
		t.Fatal(err)
	}
	child := copyOpen(t, filepath.Join(m.State.Dir, lockFile))
	t.Cleanup(func() { _ = syscall.Close(child) })
	unlock()
	again, err := m.lockPackageManager()
	if err != nil {
		t.Fatalf("the lock is still held: %v", err)
	}
	again()
}

// copyOpen copies this process's open descriptor of path, as a fork does.
func copyOpen(t *testing.T, path string) int {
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

// Running without the lock would be running beside whatever else holds the
// package manager: it is refused, with the reason.
func TestWithoutTheLockNothingRuns(t *testing.T) {
	m, run := jobManager(t)
	if err := os.Mkdir(filepath.Join(m.State.Dir, lockFile), 0o700); err != nil {
		t.Fatal(err)
	}

	check := func(what string, err error) {
		t.Helper()
		if err == nil || errors.Is(err, ErrBusy) || errors.Is(err, ErrManagerBusy) || !strings.Contains(err.Error(), "package manager lock") {
			t.Errorf("%s = %v, want the lock's own error", what, err)
		}
	}
	_, err := m.CheckNow(t.Context())
	check("CheckNow", err)
	_, err = m.Apply(t.Context(), false, nil)
	check("Apply", err)
	_, err = m.RunScheduled(t.Context(), ModeAll, nil)
	check("RunScheduled", err)
	check("Start", m.Start(false, nil))
	_, err = m.StartJob(t.Context(), installUnit, installArgv, time.Minute)
	check("StartJob", err)
	if run.count() != 0 || m.Status().Running || m.Busy(t.Context()) {
		t.Errorf("something ran without the lock:\n%s", run.transcript())
	}

	// A manager with nowhere to keep it has no lock either.
	run = dnfRunner(t)
	bare := New(Options{PackageManager: "dnf", Run: run, Root: true, Direct: true, Log: discard()})
	_, err = bare.CheckNow(t.Context())
	check("CheckNow with no state directory", err)
}

// An update that outlived the daemon holds the lock until it is collected and
// the re-check is in.
func TestAReattachedUpdateHoldsTheLockUntilItIsDone(t *testing.T) {
	m, run := jobManager(t, jobGuard...)
	s := shellManager(t, m, run)
	run.say(showOf(TransientUnit), unitRunning)
	m.Reattach(t.Context())
	if !m.Status().Running {
		t.Fatal("not reattached")
	}
	if _, err := s.lockPackageManager(); !errors.Is(err, errLockHeld) {
		t.Errorf("the lock of a reattached update = %v, want it held", err)
	}

	run.say(showOf(TransientUnit), unitExited)
	waitUntil(t, func() bool { return !m.Status().Running })
	unlock, err := s.lockPackageManager()
	if err != nil {
		t.Fatalf("the lock was kept after the update was collected: %v", err)
	}
	unlock()
}

// The process that holds the lock beside a running update unit started it: it
// collects it and runs the hook, and the daemon that comes up meanwhile leaves
// both alone, or the two record one result over the other.
func TestReattachLeavesARunningUpdateToTheProcessThatHoldsTheLock(t *testing.T) {
	m, run := jobManager(t, jobGuard...)
	hook := 0
	m.afterInstall = func(context.Context) { hook++ }
	s := shellManager(t, m, run)
	if err := s.begin(false); err != nil {
		t.Fatal(err)
	}
	run.say(showOf(TransientUnit), unitRunning)

	m.Reattach(t.Context())
	if m.Status().Running {
		t.Error("the daemon took over an update that a process holding the lock owns")
	}
	run.say(showOf(TransientUnit), unitExited)
	run.say(journalOf, "upgraded")
	if run.ranMatching("journalctl") || run.ranMatching("systemctl stop") || run.ranMatching("check-update") || hook != 0 || !m.Status().LastRun.IsZero() {
		t.Errorf("the daemon collected an update that is not its own, %d hook calls:\n%s", hook, run.transcript())
	}

	// Once the owner lets go with the unit still running, nothing starts
	// beside it.
	run.say(showOf(TransientUnit), unitRunning)
	s.end()
	if _, err := m.CheckNow(t.Context()); !errors.Is(err, ErrBusy) {
		t.Errorf("CheckNow beside the unit = %v, want ErrBusy", err)
	}
	if _, err := m.StartJob(t.Context(), installUnit, installArgv, time.Minute); !errors.Is(err, ErrBusy) {
		t.Errorf("StartJob beside the unit = %v, want ErrBusy", err)
	}
}

// A unit that has ended and waits to be collected is also its owner's while the
// lock is held, and where it is not, it is collected with the lock held, so
// that the hook runs alone.
func TestReattachLeavesAFinishedUpdateToTheProcessThatHoldsTheLock(t *testing.T) {
	m, run := jobManager(t, jobGuard...)
	s := shellManager(t, m, run)
	var duringHook error
	hook := 0
	m.afterInstall = func(context.Context) {
		hook++
		var unlock func()
		if unlock, duringHook = s.lockPackageManager(); unlock != nil {
			unlock()
		}
	}
	if err := s.begin(false); err != nil {
		t.Fatal(err)
	}
	run.say(showOf(TransientUnit), unitExited)
	run.say(journalOf, "upgraded")

	m.Reattach(t.Context())
	if run.ranMatching("journalctl") || run.ranMatching("systemctl stop") || hook != 0 || !m.Status().LastRun.IsZero() {
		t.Errorf("the daemon collected an update that is not its own, %d hook calls:\n%s", hook, run.transcript())
	}

	s.end()
	m.Reattach(t.Context())
	if hook != 1 || m.Status().LastRun.IsZero() || !run.ranMatching("systemctl stop") {
		t.Errorf("the finished update was not collected once the lock was free, %d hook calls:\n%s", hook, run.transcript())
	}
	if !errors.Is(duringHook, errLockHeld) {
		t.Errorf("the lock during the hook = %v, want it held", duringHook)
	}
	unlock, err := s.lockPackageManager()
	if err != nil {
		t.Fatalf("the lock was kept after a finished update was collected: %v", err)
	}
	unlock()
}

// A lock that cannot be had for any other reason says nothing about who owns
// the update, which is collected as it was before the lock.
func TestReattachCollectsWithoutALockThatCannotBeHad(t *testing.T) {
	m, run := jobManager(t, jobGuard...)
	if err := os.Mkdir(filepath.Join(m.State.Dir, lockFile), 0o700); err != nil {
		t.Fatal(err)
	}
	run.say(showOf(TransientUnit), unitRunning)
	m.Reattach(t.Context())
	if !m.Status().Running {
		t.Fatal("an update was left uncollected for want of the lock")
	}
	run.say(showOf(TransientUnit), unitExited)
	waitUntil(t, func() bool { return !m.Status().Running })
	if m.Status().LastRun.IsZero() {
		t.Error("the update was not recorded")
	}
}

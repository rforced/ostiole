package sysupdate

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// discard keeps a failing update out of the test output.
func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

const showUnit = "systemctl show ostiole-sysupdate -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus -p InvocationID -p Job"

// ranAs is run with the update unit as systemd keeps it: a stop that works
// takes it away, and systemd-run leaves it reading st.
func ranAs(run *fakeRunner, st string) Runner {
	run.clears = true
	return &sequencedRunner{inner: run, before: func(line string) {
		if strings.HasPrefix(line, "systemd-run --unit="+TransientUnit+" ") {
			run.say(showUnit, st)
		}
	}}
}

// dnfRunner answers the commands a dnf check makes, so a manager test can
// concentrate on what the manager does with the answers.
func dnfRunner(t *testing.T) *fakeRunner {
	t.Helper()
	return &fakeRunner{
		out: map[string]string{
			"dnf -q --setopt=*.countme=0 --refresh check-update":                                             fixture(t, "dnf-check-update.txt"),
			"dnf -q --setopt=*.countme=0 --cacheonly check-update --security":                                fixture(t, "dnf-check-update-security.txt"),
			"rpm -q --qf %{NAME} %{EVR}\\n NetworkManager-libnm bash kernel kernel-core openssl-libs tzdata": fixture(t, "rpm-installed.txt"),
			"dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r":                                   "Reboot is required to fully utilize these updates.",
		},
		code: map[string]int{
			"dnf -q --setopt=*.countme=0 --refresh check-update":              dnfPending,
			"dnf -q --setopt=*.countme=0 --cacheonly check-update --security": dnfPending,
			"dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r":    1,
		},
	}
}

// withSystemd makes the transient unit look available, whatever the router
// running the tests actually has.
func withSystemd(t *testing.T, present bool) {
	t.Helper()
	restore := lookPath
	lookPath = func(name string) (string, error) {
		if !present && (name == "systemd-run" || name == "systemctl") {
			return "", os.ErrNotExist
		}
		return "/usr/bin/" + name, nil
	}
	t.Cleanup(func() { lookPath = restore })
}

func TestManagerCheckIsRemembered(t *testing.T) {
	dir := t.TempDir()
	run := dnfRunner(t)
	m := New(Options{PackageManager: "dnf", StateDir: dir, Run: run, Root: true})
	if !m.Available() {
		t.Fatalf("manager unavailable: %s", m.Unavailable)
	}
	if _, err := m.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	st := m.Status()
	if len(st.Pending.Packages) != 6 || st.Pending.Security != 3 {
		t.Errorf("pending = %+v", st.Pending)
	}
	if !st.RebootRequired || st.RebootReason == "" {
		t.Errorf("reboot = %v %q", st.RebootRequired, st.RebootReason)
	}
	if st.LastCheck.IsZero() {
		t.Error("the check was not dated")
	}

	// An update restarts the daemon often enough that the page has to
	// survive it.
	reloaded := NewState(dir).Snapshot()
	if len(reloaded.Pending.Packages) != 6 || !reloaded.RebootRequired {
		t.Errorf("state on disk = %+v", reloaded)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		t.Error(err)
	}
}

func TestManagerApplyRunsInATransientUnit(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	run.out[showUnit] = unitExited
	run.out["journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID=abc123"] = "Upgraded:\n  openssl-libs-1:3.2.2-12.el10.x86_64"

	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: ranAs(run, unitExited), Root: true})
	out, err := m.Apply(t.Context(), true, []string{"kernel"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "openssl-libs") {
		t.Errorf("output = %q, want what the journal held", out)
	}

	want := "systemd-run --unit=ostiole-sysupdate --quiet --no-block --property=Type=oneshot " +
		"--property=RemainAfterExit=yes --property=TimeoutStartSec=3600 " +
		"--setenv=LC_ALL=C --setenv=LANG=C --setenv=DEBIAN_FRONTEND=noninteractive " +
		"-- dnf --setopt=*.countme=0 -y upgrade --security --exclude=kernel"
	if !run.ran(want) {
		t.Errorf("the transaction was not started as asked:\n%s", run.transcript())
	}
	// The unit name is reused every run, so it has to be given back.
	if !run.ran("systemctl stop ostiole-sysupdate") {
		t.Error("the unit was left behind")
	}
	st := m.Status()
	if st.LastMode != "security" || st.LastError != "" || st.Running {
		t.Errorf("status = %+v", st)
	}
}

// A unit that is still waiting for its start job reads inactive. The update
// waits for it, and the unit is cleared only once it has ended.
func TestAnUpdateWhoseStartJobIsQueuedIsWaitedFor(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	run.say(showUnit, unitAbsent)
	run.say("journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID=abc123", "Upgraded: openssl-libs")
	started, reads := false, 0
	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard()})
	m.unit.poll = time.Millisecond
	m.unit.run = &sequencedRunner{inner: run, before: func(line string) {
		switch {
		case strings.HasPrefix(line, "systemd-run --unit="+TransientUnit+" "):
			started = true
			run.say(showUnit, unitQueued)
		case started && line == showUnit:
			if reads++; reads > 3 {
				run.say(showUnit, unitExited)
			}
		}
	}}

	out, err := m.Apply(t.Context(), false, nil)
	if err != nil || !strings.Contains(out, "openssl-libs") {
		t.Errorf("Apply = %q, %v", out, err)
	}
	if reads <= 3 {
		t.Errorf("the update was collected after %d reads of a queued unit", reads)
	}
	if stops := strings.Count(run.transcript(), "systemctl stop "+TransientUnit); stops != 1 {
		t.Errorf("the unit was stopped %d times, want once after it ended:\n%s", stops, run.transcript())
	}
}

// A unit that is not there when the wait looks has left no result, which is
// not a success, and there is nothing to stop.
func TestAnUpdateWhoseUnitVanishedIsAnError(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	run.say(showUnit, unitAbsent)
	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard()})
	m.unit.poll = time.Millisecond

	if _, err := m.Apply(t.Context(), false, nil); err == nil || !strings.Contains(err.Error(), "without a result") {
		t.Errorf("Apply = %v, want an error that the unit ended without a result", err)
	}
	if st := m.Status(); !strings.Contains(st.LastError, "without a result") {
		t.Errorf("status = %+v", st.Snapshot)
	}
	if run.ranMatching("systemctl stop") {
		t.Errorf("a unit that is not there was stopped:\n%s", run.transcript())
	}
}

// A journalctl or a systemctl that hangs once the update has run is cut off, so
// the update ends and lets go of the package manager.
func TestAnUpdateDoesNotHangOnACommandAfterItsRun(t *testing.T) {
	for name, hung := range map[string]string{
		"journal": journalOf,
		"clear":   "systemctl stop " + TransientUnit,
	} {
		t.Run(name, func(t *testing.T) {
			withSystemd(t, true)
			run := dnfRunner(t)
			run.say(showUnit, unitAbsent)
			run.say(journalOf, "Upgraded: openssl-libs")
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			stuck := &hangingRunner{inner: ranAs(run, unitExited), release: release, hang: func(line string) bool { return line == hung }}
			m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: stuck, Root: true, Log: discard()})
			m.unit.poll = time.Millisecond
			m.unit.ask = 20 * time.Millisecond
			done := make(chan error, 1)
			go func() {
				_, err := m.Apply(t.Context(), false, nil)
				done <- err
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Apply = %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("the update hung on %q", hung)
			}
			if m.Status().Running {
				t.Error("the update still holds the package manager")
			}
		})
	}
}

func TestManagerApplyReportsAFailedTransaction(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	const failed = "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=1\nInvocationID=def456\n"
	run.out[showUnit] = failed
	run.out["journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID=def456"] = "Error: Transaction test error"

	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: ranAs(run, failed), Root: true})
	_, err := m.Apply(t.Context(), false, nil)
	if err == nil {
		t.Fatal("a failed transaction was reported as success")
	}
	if st := m.Status(); !strings.Contains(st.LastError, "exit-code") || !strings.Contains(st.LastOutput, "Transaction test error") {
		t.Errorf("status = %+v", st)
	}
}

func TestManagerFallsBackToAChildProcess(t *testing.T) {
	withSystemd(t, false)
	run := dnfRunner(t)
	run.out["dnf --setopt=*.countme=0 -y upgrade"] = "Nothing to do."

	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true})
	out, err := m.Apply(t.Context(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out != "Nothing to do." {
		t.Errorf("output = %q", out)
	}
}

func TestManagerRefusesSecurityWhereThereIsNone(t *testing.T) {
	run := &fakeRunner{}
	m := New(Options{PackageManager: "pacman", StateDir: t.TempDir(), Run: run, Root: true})
	_, err := m.Apply(t.Context(), true, nil)
	if err == nil || !strings.Contains(err.Error(), "All or Manual") {
		t.Fatalf("err = %v, want the explanation the page shows", err)
	}
	if run.count() != 0 {
		t.Errorf("it ran something anyway: %s", run.transcript())
	}
	if st := m.Status(); st.SecurityCapable {
		t.Error("pacman is reported as able to install security fixes alone")
	}
}

func TestManagerWithoutRootExplainsItself(t *testing.T) {
	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: &fakeRunner{}, Root: false})
	if m.Available() {
		t.Fatal("an unprivileged daemon claimed it could update the router")
	}
	st := m.Status()
	if !strings.Contains(st.Unavailable, "root") {
		t.Errorf("unavailable = %q", st.Unavailable)
	}
	// The manager is still named, so the page can say what it would use.
	if st.Manager != "dnf" {
		t.Errorf("manager = %q", st.Manager)
	}
	if _, err := m.Check(t.Context()); err == nil {
		t.Error("checked anyway")
	}
}

func TestManagerReattachesToARunningUpdate(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	run.out[showUnit] = "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\nInvocationID=ghi789\n"
	run.out["journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID=ghi789"] = "Upgrading…"

	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true})
	m.unit.poll = time.Millisecond
	m.Reattach(t.Context())
	if !m.Status().Running {
		t.Fatal("an update that outlived the daemon is not reported as running")
	}

	// When it finishes, the result is picked up without anyone asking, and
	// the re-check is in before the router is let go: the page stops
	// polling at the first status that is not running.
	run.say(showUnit, "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=ghi789\n")
	waitUntil(t, func() bool { return !m.Status().Running })
	if st := m.Status(); st.LastRun.IsZero() || st.LastCheck.IsZero() {
		t.Errorf("the router was let go before the update was recorded: %+v", st.Snapshot)
	}
}

func TestTheRebootIsAskedAboutAgainAtStart(t *testing.T) {
	dir := t.TempDir()
	run := dnfRunner(t)
	m := New(Options{PackageManager: "dnf", StateDir: dir, Run: run, Root: true, Log: discard()})
	// Nothing on record wants a reboot, so nothing is asked.
	m.RecheckReboot(t.Context())
	if run.ranMatching("needs-restarting") {
		t.Fatalf("asked with no reboot on record:\n%s", run.transcript())
	}

	if _, err := m.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !m.Status().RebootRequired {
		t.Fatal("the check found no reboot wanted")
	}
	// Until the re-check at start answers, the record may be from before
	// the reboot it asked for, so it is not shown.
	gate := gatedRunner{Runner: run, release: make(chan struct{})}
	waiting := New(Options{PackageManager: "dnf", StateDir: dir, Run: gate, Root: true, Log: discard()})
	waiting.RecheckReboot(t.Context())
	if st := waiting.Status(); st.RebootRequired || st.RebootReason != "" {
		t.Errorf("the record before the re-check was shown: %v %q", st.RebootRequired, st.RebootReason)
	}
	close(gate.release)
	waitUntil(t, func() bool { return waiting.Status().RebootRequired })

	// The router rebooted, and the daemon starts again.
	run.say("dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r", "No core libraries or services have been updated since boot-up.\nReboot should not be necessary.")
	run.mu.Lock()
	delete(run.code, "dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r")
	run.mu.Unlock()
	started := New(Options{PackageManager: "dnf", StateDir: dir, Run: run, Root: true, Log: discard()})
	started.RecheckReboot(t.Context())
	waitUntil(t, func() bool { return !NewState(dir).Snapshot().RebootRequired })
	if st := started.Status(); st.RebootRequired || st.RebootReason != "" {
		t.Errorf("still wants a reboot: %v %q", st.RebootRequired, st.RebootReason)
	}
}

// gatedRunner holds needs-restarting back until release is closed.
type gatedRunner struct {
	Runner
	release chan struct{}
}

func (g gatedRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if slices.Contains(args, "needs-restarting") {
		<-g.release
	}
	return g.Runner.Run(ctx, name, args...)
}

func TestDistroName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "os-release")
	body := "NAME=\"Rocky Linux\"\nVERSION=\"10.0 (Red Quartz)\"\nID=\"rocky\"\nPRETTY_NAME=\"Rocky Linux 10.0 (Red Quartz)\"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := osRelease
	osRelease = path
	defer func() { osRelease = restore }()

	if got := distroName(); got != "Rocky Linux 10.0 (Red Quartz)" {
		t.Errorf("distroName = %q", got)
	}
}

func TestRunScheduledObeysTheMode(t *testing.T) {
	withSystemd(t, true)

	newManager := func(run *fakeRunner) *Manager {
		run.say(showUnit, unitExited)
		run.say("journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID=abc123", "Complete!")
		return New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: ranAs(run, unitExited), Root: true})
	}

	// Manual still checks, so the page can say what is waiting, but the
	// router does not change under anyone.
	run := dnfRunner(t)
	m := newManager(run)
	out, err := m.RunScheduled(t.Context(), ModeManual, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "by hand") || !strings.Contains(out, "6 update(s)") {
		t.Errorf("manual = %q", out)
	}
	if run.ran("systemd-run --unit=ostiole-sysupdate --quiet --no-block --property=Type=oneshot --property=RemainAfterExit=yes --property=TimeoutStartSec=3600 --setenv=LC_ALL=C --setenv=LANG=C --setenv=DEBIAN_FRONTEND=noninteractive -- dnf --setopt=*.countme=0 -y upgrade") {
		t.Error("manual mode installed something")
	}
	if st := m.Status(); len(st.Pending.Packages) != 6 {
		t.Errorf("manual mode did not record what is waiting: %+v", st.Pending)
	}

	// Security installs, and only the security fixes.
	run = dnfRunner(t)
	m = newManager(run)
	if _, err := m.RunScheduled(t.Context(), ModeSecurity, nil); err != nil {
		t.Fatal(err)
	}
	if !run.ran("systemd-run --unit=ostiole-sysupdate --quiet --no-block --property=Type=oneshot --property=RemainAfterExit=yes --property=TimeoutStartSec=3600 --setenv=LC_ALL=C --setenv=LANG=C --setenv=DEBIAN_FRONTEND=noninteractive -- dnf --setopt=*.countme=0 -y upgrade --security") {
		t.Errorf("security did not run the security upgrade:\n%s", run.transcript())
	}

	// Security with nothing security-flagged waiting leaves the router
	// alone rather than upgrading everything.
	run = dnfRunner(t)
	run.say("dnf -q --setopt=*.countme=0 --cacheonly check-update --security", "")
	run.code["dnf -q --setopt=*.countme=0 --cacheonly check-update --security"] = 0
	m = newManager(run)
	out, err = m.RunScheduled(t.Context(), ModeSecurity, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "nothing installed") {
		t.Errorf("security with no fixes = %q", out)
	}
	if run.ran("systemd-run --unit=ostiole-sysupdate --quiet --no-block --property=Type=oneshot --property=RemainAfterExit=yes --property=TimeoutStartSec=3600 --setenv=LC_ALL=C --setenv=LANG=C --setenv=DEBIAN_FRONTEND=noninteractive -- dnf --setopt=*.countme=0 -y upgrade --security") {
		t.Error("it upgraded anyway")
	}
}

// The scheduled check asks what is waiting and touches nothing, whatever
// the mode is, so a router that installs by hand still knows where it
// stands.
func TestCheckScheduledInstallsNothing(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard()})

	out, err := m.CheckScheduled(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "6 update(s) waiting") || !strings.Contains(out, "security fixes") {
		t.Errorf("out = %q", out)
	}
	if run.ran("systemd-run --unit=ostiole-sysupdate --quiet --no-block --property=Type=oneshot --property=RemainAfterExit=yes --property=TimeoutStartSec=3600 --setenv=LC_ALL=C --setenv=LANG=C --setenv=DEBIAN_FRONTEND=noninteractive -- dnf --setopt=*.countme=0 -y upgrade") {
		t.Errorf("a check installed something:\n%s", run.transcript())
	}
	// What it found is what the page draws itself from.
	st := m.Status()
	if len(st.Pending.Packages) != 6 || st.LastCheck.IsZero() {
		t.Errorf("status = %+v", st)
	}
	// And the router is free again afterwards.
	if st.Running {
		t.Error("the check did not let go of the router")
	}
}

func TestStartClaimsTheBoxBeforeItReturns(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	// The unit is absent to begin with and reports activating from the
	// moment the transaction's own systemd-run is issued, so the update
	// really is still going while the assertions below run. Told it was
	// activating from the start, transient.start would refuse it as
	// somebody else's transaction, the worker would end straight away, and
	// the test would only pass when it won the race against its own
	// goroutine. The line is matched on the unit and not on systemd-run
	// alone because every command the check runs leaves the sandbox through
	// a transient unit of its own first.
	const absent = "LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\nInvocationID=\n"
	const running = "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\nInvocationID=abc123\n"
	run.say(showUnit, absent)
	started := &sequencedRunner{inner: run, before: func(line string) {
		if strings.HasPrefix(line, "systemd-run --unit="+TransientUnit+" ") {
			run.say(showUnit, running)
		}
	}}
	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: started, Root: true, Log: discard()})
	m.unit.poll = time.Millisecond

	if err := m.Start(false, nil); err != nil {
		t.Fatal(err)
	}
	if !m.Status().Running {
		t.Error("the status the browser gets back does not say an update is running")
	}
	// A second press is refused rather than starting a second dnf.
	if err := m.Start(false, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("second Start = %v, want ErrBusy", err)
	}

	// Let it finish before the test does: a goroutine still polling
	// after the router it was told about has been taken away is a data race
	// waiting to be reported against the next test. A unit can only be
	// told it exited once it has been started, or the hook above overwrites
	// the answer and the worker polls an activating unit until the timeout.
	waitUntil(t, func() bool { return run.ranMatching("systemd-run", "--unit="+TransientUnit+" ") })
	run.say(showUnit, "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=abc123\n")
	waitUntil(t, func() bool { return !m.Status().Running })
}

// The check button claims the router for as long as it runs and is refused
// while an update does: a refresh would otherwise rewrite the repository
// metadata under the transaction.
func TestCheckNowClaimsTheRouter(t *testing.T) {
	withSystemd(t, false)
	run := dnfRunner(t)
	var m *Manager
	var startDuringCheck error
	hooked := &sequencedRunner{inner: run, before: func(line string) {
		if strings.HasSuffix(line, "--refresh check-update") {
			startDuringCheck = m.Start(false, nil)
		}
	}}
	m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: hooked, Root: true, Direct: true, Log: discard()})

	if err := m.begin(false); err != nil {
		t.Fatal(err)
	}
	before := run.count()
	if _, err := m.CheckNow(t.Context()); !errors.Is(err, ErrBusy) {
		t.Errorf("check during an update = %v, want ErrBusy", err)
	}
	if run.count() != before {
		t.Errorf("a refused check ran commands:\n%s", run.transcript())
	}
	m.end()

	pending, err := m.CheckNow(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending.Packages) != 6 || len(m.Status().Pending.Packages) != 6 {
		t.Errorf("pending = %+v", pending)
	}
	if !errors.Is(startDuringCheck, ErrBusy) {
		t.Errorf("an update started during a check: %v", startDuringCheck)
	}
	if m.Status().Running {
		t.Error("the check did not let go of the router")
	}
}

// hookLog counts the calls of an AfterInstall hook and keeps what the router
// said at each.
type hookLog struct {
	mu      sync.Mutex
	calls   int
	live    bool
	limited bool
	ran     time.Time
}

func (h *hookLog) hook(m func() *Manager) func(context.Context) {
	return func(ctx context.Context) {
		_, limited := ctx.Deadline()
		var ran time.Time
		if mgr := m(); mgr != nil {
			ran = mgr.State.Snapshot().LastRun
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.calls++
		h.live, h.limited, h.ran = ctx.Err() == nil, limited, ran
	}
}

func (h *hookLog) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls
}

// afterInstallManager is a manager of this kind whose hook is h, with every
// command run as a child of the test.
func afterInstallManager(t *testing.T, manager string, run Runner, h *hookLog) *Manager {
	t.Helper()
	withSystemd(t, false)
	var m *Manager
	m = New(Options{PackageManager: manager, StateDir: t.TempDir(), Run: run, Root: true, Direct: true, Log: discard(),
		AfterInstall: h.hook(func() *Manager { return m })})
	return m
}

// An update can replace a binary the router is running, so whoever asked
// to be told hears of every install, in every mode and for every manager,
// and of none of the runs that installed nothing.
func TestAfterInstallRunsOnceAfterEveryInstall(t *testing.T) {
	h := &hookLog{}
	m := afterInstallManager(t, "dnf", dnfRunner(t), h)
	if _, err := m.CheckNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RunScheduled(t.Context(), ModeManual, nil); err != nil {
		t.Fatal(err)
	}
	if h.count() != 0 {
		t.Fatalf("called after %d runs that installed nothing", h.count())
	}

	// A security install, a manual one by the button, and an install that
	// fails: one call each.
	if _, err := m.RunScheduled(t.Context(), ModeSecurity, nil); err != nil {
		t.Fatal(err)
	}
	if h.count() != 1 {
		t.Errorf("security install: %d calls", h.count())
	}
	if _, err := m.Apply(t.Context(), false, nil); err != nil {
		t.Fatal(err)
	}
	if h.count() != 2 {
		t.Errorf("update by hand: %d calls", h.count())
	}
	failing := dnfRunner(t)
	failing.code["dnf --setopt=*.countme=0 -y upgrade"] = 1
	h = &hookLog{}
	m = afterInstallManager(t, "dnf", failing, h)
	if _, err := m.Apply(t.Context(), false, nil); err == nil {
		t.Fatal("the install did not fail")
	}
	if h.count() != 1 || !h.live || !h.limited {
		t.Errorf("failed install: %d calls, live %v, limited %v", h.count(), h.live, h.limited)
	}
	// The record is in before it is called, so the hook sees the router as
	// the page will.
	if h.ran.IsZero() {
		t.Error("the hook ran before the install was recorded")
	}

	// Nothing to install is not an install.
	h = &hookLog{}
	m = afterInstallManager(t, "dnf", &fakeRunner{}, h)
	if out, err := m.Apply(t.Context(), true, nil); err != nil || out != "nothing to install" || h.count() != 0 {
		t.Errorf("nothing to install: %q, %v, %d calls", out, err, h.count())
	}
}

func TestAfterInstallIsNotCutShortByTheCallerGivingUp(t *testing.T) {
	h := &hookLog{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run := &sequencedRunner{inner: dnfRunner(t), before: func(line string) {
		if strings.HasSuffix(line, "-y upgrade") {
			cancel()
		}
	}}
	m := afterInstallManager(t, "dnf", run, h)
	_, _ = m.Apply(ctx, false, nil)
	if h.count() != 1 || !h.live {
		t.Errorf("%d calls, context alive %v", h.count(), h.live)
	}
}

func TestAfterInstallRunsOnceForAnInstallOfSeveralCommands(t *testing.T) {
	h := &hookLog{}
	registry(t, "ostiole-tailscale\nelrepo\n")
	run := dnfOwn(fixture(t, "dnf-check-update-own.txt"), fixture(t, "dnf-check-update-own-security.txt"))
	m := afterInstallManager(t, "dnf", run, h)
	if _, err := m.Apply(t.Context(), true, nil); err != nil {
		t.Fatal(err)
	}
	if got := len(upgrades(run)); got != 3 || h.count() != 1 {
		t.Errorf("%d commands, %d calls", got, h.count())
	}
}

// An update whose unit cannot be read may still be going. The next command
// would meet it, the hook would restart a service in the middle of it, and the
// re-check would read the package database under it: none of them runs, and
// the failure is on record.
func TestAnUpdateWhoseUnitCannotBeReadRunsNothingAfterIt(t *testing.T) {
	withSystemd(t, true)
	registry(t, "ostiole-tailscale\nelrepo\n")
	run := dnfOwn(fixture(t, "dnf-check-update-own.txt"), fixture(t, "dnf-check-update-own-security.txt"))
	h := &hookLog{}
	var m *Manager
	m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard(),
		AfterInstall: h.hook(func() *Manager { return m })})
	// Systemd is silent for as many reads as the wait makes before it gives
	// up, and then says the unit still runs: a second command that was tried
	// would be told so.
	m.unit.poll, m.unit.slow, m.unit.patience = time.Millisecond, time.Millisecond, time.Nanosecond
	started, reads := false, 0
	m.unit.run = &failingRunner{inner: run, fail: func(line string) bool {
		if strings.HasPrefix(line, "systemd-run --unit="+TransientUnit+" ") {
			started = true
		}
		if !started || line != showUnit {
			return false
		}
		if reads++; reads > readRetries {
			run.say(showUnit, unitRunning)
			return false
		}
		return true
	}}

	out, err := m.Apply(t.Context(), true, nil)
	if !errors.Is(err, ErrUnitUnreadable) || strings.Contains(err.Error(), "still running") {
		t.Fatalf("Apply = %v, want ErrUnitUnreadable and nothing else", err)
	}
	if got := len(upgrades(run)); got != 1 || strings.Count(out, "$ dnf") != 1 {
		t.Errorf("%d commands were started, and %d have output, want the first only:\n%s", got, strings.Count(out, "$ dnf"), run.transcript())
	}
	if h.count() != 0 {
		t.Errorf("the hook ran %d times for a transaction that may still be going", h.count())
	}
	if got := strings.Count(run.transcript(), "--refresh check-update"); got != 1 {
		t.Errorf("%d checks ran, want the one before the update", got)
	}
	if run.ranMatching("systemctl stop") {
		t.Errorf("a unit that could not be read was stopped:\n%s", run.transcript())
	}
	if st := m.Status(); st.Running || !strings.Contains(st.LastError, "did not answer") {
		t.Errorf("status = running %v, %+v", st.Running, st.Snapshot)
	}
}

// A guarded unit that began during the check holds the package manager. The
// update is refused at its first command, and the next commands would be
// refused as well; the hook and the re-check would run beside the guarded unit
// the refusal was for.
func TestAnUpdateRefusedAtAGuardedUnitRunsNothingAfterIt(t *testing.T) {
	withSystemd(t, true)
	registry(t, "ostiole-tailscale\nelrepo\n")
	run := dnfOwn(fixture(t, "dnf-check-update-own.txt"), fixture(t, "dnf-check-update-own-security.txt"))
	h := &hookLog{}
	var m *Manager
	m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard(), Guard: []string{finishUnit},
		AfterInstall: h.hook(func() *Manager { return m })})
	m.unit.poll = time.Millisecond
	m.unit.run = &sequencedRunner{inner: run, before: func(line string) {
		// begin's look finds nothing; the next one finds the unit.
		if line == showOf(finishUnit) && strings.Count(run.transcript(), line) >= 1 {
			run.say(showOf(finishUnit), unitRunning)
		}
	}}

	out, err := m.Apply(t.Context(), true, nil)
	if !errors.Is(err, ErrManagerBusy) {
		t.Fatalf("Apply = %v, want ErrManagerBusy", err)
	}
	if got := strings.Count(run.transcript(), showOf(finishUnit)); got != 2 || strings.Count(out, "$ dnf") != 1 {
		t.Errorf("%d looks at the guarded unit and %d commands with output, want begin's and the first command's:\n%s", got, strings.Count(out, "$ dnf"), run.transcript())
	}
	if h.count() != 0 {
		t.Errorf("the hook ran %d times beside a guarded unit", h.count())
	}
	if got := strings.Count(run.transcript(), "--refresh check-update"); got != 1 || len(upgrades(run)) != 0 {
		t.Errorf("%d checks and %d updates ran, want the one check before the update:\n%s", got, len(upgrades(run)), run.transcript())
	}
	if st := m.Status(); st.Running || !strings.Contains(st.LastError, "busy") {
		t.Errorf("status = running %v, %+v", st.Running, st.Snapshot)
	}
}

// Systemd can be silent for longer than a job's few reads: a scriptlet that
// restarts it, or a bus that takes a while to come back. The update waits for
// it, and what follows an update still follows.
func TestAnUpdateWaitsOutALongSilenceFromSystemd(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	run.say("journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID=abc123", "Upgraded: openssl-libs")
	h := &hookLog{}
	var m *Manager
	m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard(),
		AfterInstall: h.hook(func() *Manager { return m })})
	m.unit.poll, m.unit.slow, m.unit.patience = time.Millisecond, time.Millisecond, time.Minute
	started, reads := false, 0
	m.unit.run = &failingRunner{inner: run, fail: func(line string) bool {
		if strings.HasPrefix(line, "systemd-run --unit="+TransientUnit+" ") {
			started = true
		}
		if !started || line != showUnit {
			return false
		}
		if reads++; reads == 5*readRetries {
			run.say(showUnit, "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=abc123\n")
		}
		return reads < 5*readRetries
	}}

	out, err := m.Apply(t.Context(), false, nil)
	if err != nil || !strings.Contains(out, "openssl-libs") {
		t.Errorf("Apply = %q, %v", out, err)
	}
	if h.count() != 1 {
		t.Errorf("the hook ran %d times", h.count())
	}
}

// A reattached update that cannot be read for as long as an upgrade may take
// is on record as a failure, and nothing runs after it either.
func TestAReattachedUpdateThatCannotBeReadRunsNothingAfterIt(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	run.say(showUnit, "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\nInvocationID=ghi789\n")
	h := &hookLog{}
	var m *Manager
	m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard(),
		AfterInstall: h.hook(func() *Manager { return m })})
	m.unit.poll, m.unit.slow, m.unit.patience = time.Millisecond, time.Millisecond, 20*time.Millisecond
	reads := 0
	m.unit.run = &failingRunner{inner: run, fail: func(line string) bool {
		// The first two reads are Reattach's own, before and under the lock.
		if line == showUnit {
			reads++
			return reads > 2
		}
		return false
	}}

	m.Reattach(t.Context())
	waitUntil(t, func() bool { return !m.Status().Running })
	if st := m.Status(); !strings.Contains(st.LastError, "did not answer") {
		t.Errorf("no failure on record: %+v", st.Snapshot)
	}
	if h.count() != 0 || run.ranMatching("check-update") || run.ranMatching("systemctl stop") {
		t.Errorf("something ran after an update that cannot be read, %d hook calls:\n%s", h.count(), run.transcript())
	}
}

func TestAfterInstallRunsForEveryManager(t *testing.T) {
	aptRun := &fakeRunner{out: map[string]string{
		"apt-get -q -s upgrade --with-new-pkgs": fixture(t, "apt-simulate.txt"),
	}}
	for name, run := range map[string]Runner{"apt-get": aptRun, "pacman": &fakeRunner{}} {
		h := &hookLog{}
		m := afterInstallManager(t, name, run, h)
		if _, err := m.Apply(t.Context(), false, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if h.count() != 1 {
			t.Errorf("%s: %d calls", name, h.count())
		}
	}
}

// The hook set through Options is there before Reattach reads it, for an
// update that is still going and for one that ended while the daemon was away.
func TestAfterInstallIsCalledForAReattachedUpdate(t *testing.T) {
	withSystemd(t, true)
	const (
		running  = "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\nInvocationID=ghi789\n"
		finished = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=ghi789\n"
	)
	run := dnfRunner(t)
	run.say(showUnit, running)
	run.say("journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID=ghi789", "Upgrading…")
	h := &hookLog{}
	var m *Manager
	m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard(),
		AfterInstall: h.hook(func() *Manager { return m })})
	m.unit.poll = time.Millisecond

	m.Reattach(t.Context())
	if h.count() != 0 {
		t.Fatal("called while the update still runs")
	}
	run.say(showUnit, finished)
	waitUntil(t, func() bool { return !m.Status().Running })
	if h.count() != 1 || h.ran.IsZero() {
		t.Errorf("after the update was collected: %d calls, recorded at %v", h.count(), h.ran)
	}

	// It finished while nobody was looking.
	h = &hookLog{}
	run.say(showUnit, finished)
	m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard(),
		AfterInstall: h.hook(func() *Manager { return m })})
	m.Reattach(t.Context())
	if h.count() != 1 || h.ran.IsZero() {
		t.Errorf("after a finished update: %d calls, recorded at %v", h.count(), h.ran)
	}

	// Nothing there, nothing to tell.
	h = &hookLog{}
	run.say(showUnit, "LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\nInvocationID=\n")
	m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard(),
		AfterInstall: h.hook(func() *Manager { return m })})
	m.Reattach(t.Context())
	if h.count() != 0 {
		t.Errorf("%d calls with no update", h.count())
	}
}

// A daemon that is stopped again while an update still runs leaves the update
// alone: the unit is not cleared, no result is recorded for it, and the next
// daemon takes it up.
func TestReattachLeavesTheUpdateRunningWhenTheDaemonStopsAgain(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	run.say(showUnit, "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\nInvocationID=ghi789\n")
	h := &hookLog{}
	var m *Manager
	m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard(),
		AfterInstall: h.hook(func() *Manager { return m })})
	m.unit.poll = time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reads := 0
	m.unit.run = &sequencedRunner{inner: run, before: func(line string) {
		// The first two reads are Reattach's own, before and under the lock;
		// the third is the wait's.
		if line == showUnit {
			if reads++; reads == 3 {
				cancel()
			}
		}
	}}

	m.Reattach(ctx)
	waitUntil(t, func() bool { return ctx.Err() != nil })
	waitUntil(t, func() bool { return !m.Status().Running })
	if run.ranMatching("systemctl stop") {
		t.Errorf("the update was stopped:\n%s", run.transcript())
	}
	if st := m.Status(); !st.LastRun.IsZero() || st.LastError != "" || h.count() != 0 {
		t.Errorf("a result was recorded for an update that is still going: %+v, %d hook calls", st.Snapshot, h.count())
	}
}

// A shell that held the lock can collect the update between Reattach's first
// read and its lock. Reattach goes by what it reads under the lock: here that
// the unit is gone, so it records nothing and runs nothing.
func TestReattachGoesByWhatItReadsUnderTheLock(t *testing.T) {
	withSystemd(t, true)
	const absent = "LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\nInvocationID=\n"
	for name, before := range map[string]string{
		"running":  "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\nInvocationID=ghi789\n",
		"finished": "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=ghi789\n",
	} {
		run := dnfRunner(t)
		run.say(showUnit, before)
		h := &hookLog{}
		var m *Manager
		m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard(),
			AfterInstall: h.hook(func() *Manager { return m })})
		m.unit.poll = time.Millisecond
		reads := 0
		m.unit.run = &sequencedRunner{inner: run, before: func(line string) {
			if line == showUnit {
				if reads++; reads == 2 {
					run.say(showUnit, absent)
				}
			}
		}}
		m.Reattach(t.Context())
		waitUntil(t, func() bool { return !m.Status().Running })
		if st := m.Status(); !st.LastRun.IsZero() || st.LastError != "" || h.count() != 0 {
			t.Errorf("%s: a result was recorded for an update the shell collected: %+v, %d hook calls", name, st.Snapshot, h.count())
		}
		if run.ranMatching("systemctl stop") {
			t.Errorf("%s: the unit was cleared:\n%s", name, run.transcript())
		}
		if unlock, err := m.lockPackageManager(); err != nil {
			t.Errorf("%s: the lock was kept: %v", name, err)
		} else {
			unlock()
		}
	}
}

// waitUntil spins until something becomes true, or the test fails.
func waitUntil(t *testing.T, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if done() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed out waiting")
}

// The daemon's unit is hardened: ProtectSystem=strict leaves /var
// read-only, and every package manager writes there — dnf to
// /var/log/dnf.log before it reads a single package. So the commands
// have to leave the sandbox, not just the long upgrade.
func TestPackageCommandsLeaveTheSandbox(t *testing.T) {
	withSystemd(t, true)
	run := dnfRunner(t)
	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard()})
	if _, err := m.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-- dnf -q --setopt=*.countme=0 --refresh check-update", "-- dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r"} {
		if !run.ranMatching("systemd-run --unit="+commandTag, "--wait", want) {
			t.Errorf("%q ran inside the sandbox, where /var is read-only:\n%s", want, run.transcript())
		}
	}
	// check-update's 100 and needs-restarting's 1 are answers, so systemd
	// must not log those runs as failed units.
	for status, cmd := range map[string]string{
		"100": "-- dnf -q --setopt=*.countme=0 --refresh check-update",
		"1":   "-- dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r",
	} {
		if !run.ranMatching("--property=SuccessExitStatus="+status+" ", cmd) {
			t.Errorf("%q ran without SuccessExitStatus=%s:\n%s", cmd, status, run.transcript())
		}
	}
	// The 1 came back as 0, so only dnf's words say a reboot waits.
	if st := m.Status(); !st.RebootRequired {
		t.Errorf("the reboot dnf asked for was lost: %+v", st)
	}
	// Neither our own descriptors nor a file the daemon can write will
	// do, so the output is read back out of the journal — tagged, so it
	// is the command's output and not systemd's commentary about it.
	if !run.ranMatching("journalctl", "SYSLOG_IDENTIFIER="+commandTag, "-o", "cat") {
		t.Errorf("the output was never read back:\n%s", run.transcript())
	}
	if !run.ranMatching("journalctl -b -u "+commandTag, "SYSLOG_IDENTIFIER="+commandTag) {
		t.Errorf("the output was read from every boot, where the unit name may repeat:\n%s", run.transcript())
	}
	if !run.ranMatching("--property=SyslogIdentifier=" + commandTag) {
		t.Errorf("the output was not tagged, so it cannot be told from systemd's:\n%s", run.transcript())
	}

	// systemd's own tools work perfectly well from inside the sandbox,
	// and wrapping them in a second transient unit would be absurd.
	for line := range strings.SplitSeq(run.transcript(), "\n") {
		if strings.Contains(line, "-- systemctl") || strings.Contains(line, "-- journalctl") {
			t.Errorf("systemd was driven through a transient unit: %q", line)
		}
	}
}

func TestWithoutSystemdCommandsRunDirectly(t *testing.T) {
	withSystemd(t, false)
	run := dnfRunner(t)
	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard()})
	if _, err := m.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !run.ran("dnf -q --setopt=*.countme=0 --refresh check-update") {
		t.Errorf("a router without systemd-run could not check at all:\n%s", run.transcript())
	}
}

func TestPendingHeldSecurity(t *testing.T) {
	t.Parallel()
	p := Pending{Packages: []Package{
		{Name: "openssl", Security: true},
		{Name: "kernel", Security: true},
		{Name: "kernel-core", Security: true},
		{Name: "vim"},
		{Name: "kernel-tools"},
	}, Security: 3}
	for name, tc := range map[string]struct {
		exclude []string
		want    []string
	}{
		"nothing held":                 {nil, nil},
		"an empty list":                {[]string{}, nil},
		"by name":                      {[]string{"openssl"}, []string{"openssl"}},
		"by glob, in the stored order": {[]string{"kernel*"}, []string{"kernel", "kernel-core"}},
		"not a security fix":           {[]string{"vim", "kernel-tools"}, nil},
		"a name that is not waiting":   {[]string{"glibc"}, nil},
	} {
		if got := p.HeldSecurity(tc.exclude); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	if got := (Pending{}).HeldSecurity([]string{"*"}); len(got) != 0 {
		t.Errorf("nothing waiting: %q", got)
	}
}

// dnf matches an exclude against the whole package spec, not the name
// alone, so what its check listed is matched the same way. The other
// managers list no arch and match by name. The page matches them the same
// way, from the same table (web/src/lib/__tests__/packages.spec.ts).
func TestPendingHeldSecurityByDNFSpec(t *testing.T) {
	t.Parallel()
	var table struct {
		Packages []Package `json:"packages"`
		Cases    []struct {
			Name    string   `json:"name"`
			Exclude []string `json:"exclude"`
			Held    []string `json:"held"`
		} `json:"cases"`
	}
	if err := json.Unmarshal([]byte(fixture(t, "held.json")), &table); err != nil {
		t.Fatal(err)
	}
	p := Pending{Packages: table.Packages}
	for _, tc := range table.Cases {
		if got := p.HeldSecurity(tc.Exclude); !slices.Equal(got, tc.Held) {
			t.Errorf("%s: %q, want %q", tc.Name, got, tc.Held)
		}
	}
}

func TestReattachDoesNotRecordSameInvocationTwiceWhenClearFails(t *testing.T) {
	withSystemd(t, true)
	dir := t.TempDir()

	// Apply records the result while systemctl stop fails and leaves the unit behind.
	run := dnfRunner(t)
	run.say(showUnit, unitAbsent)
	run.say(journalOf, "Upgraded: openssl-libs")
	run.code["systemctl stop "+TransientUnit] = 1
	seq := &sequencedRunner{inner: run, before: func(line string) {
		if strings.HasPrefix(line, "systemd-run --unit="+TransientUnit+" ") {
			run.say(showUnit, unitExited)
		}
	}}
	h1 := &hookLog{}
	var m1 *Manager
	m1 = New(Options{PackageManager: "dnf", StateDir: dir, Run: seq, Root: true, Log: discard(),
		AfterInstall: h1.hook(func() *Manager { return m1 })})
	m1.unit.poll = time.Millisecond
	if _, err := m1.Apply(t.Context(), false, nil); err != nil {
		t.Fatalf("Apply = %v", err)
	}
	first := m1.Status()
	if first.LastInvocation != "abc123" || h1.count() != 1 {
		t.Fatalf("after Apply: invocation = %q, hooks = %d", first.LastInvocation, h1.count())
	}

	// Next daemon start sees the same finished unit; it retries clear only.
	run2 := dnfRunner(t)
	run2.say(showUnit, unitExited)
	run2.say(journalOf, "Upgraded: openssl-libs")
	run2.code["systemctl stop "+TransientUnit] = 1
	h2 := &hookLog{}
	var m2 *Manager
	m2 = New(Options{PackageManager: "dnf", StateDir: dir, Run: run2, Root: true, Log: discard(),
		AfterInstall: h2.hook(func() *Manager { return m2 })})
	m2.Reattach(t.Context())
	if !run2.ran("systemctl stop " + TransientUnit) {
		t.Errorf("Reattach did not retry clear:\n%s", run2.transcript())
	}
	if run2.ranMatching("journalctl") {
		t.Errorf("Reattach read the journal again for an already-recorded invocation:\n%s", run2.transcript())
	}
	if h2.count() != 0 {
		t.Errorf("AfterInstall ran %d times on restart, want 0", h2.count())
	}
	if got := m2.Status().LastRun; !got.Equal(first.LastRun) {
		t.Errorf("LastRun changed from %v to %v", first.LastRun, got)
	}
}

func TestReattachFinishedUnitRecordsOnceThenSkipsOnSecondRestart(t *testing.T) {
	withSystemd(t, true)
	dir := t.TempDir()

	run1 := dnfRunner(t)
	run1.say(showUnit, unitExited)
	run1.say(journalOf, "Upgraded: openssl-libs")
	run1.code["systemctl stop "+TransientUnit] = 1
	h1 := &hookLog{}
	var m1 *Manager
	m1 = New(Options{PackageManager: "dnf", StateDir: dir, Run: run1, Root: true, Log: discard(),
		AfterInstall: h1.hook(func() *Manager { return m1 })})
	m1.Reattach(t.Context())
	first := m1.Status()
	if first.LastRun.IsZero() || first.LastInvocation != "abc123" || h1.count() != 1 {
		t.Fatalf("first Reattach: lastRun=%v invocation=%q hooks=%d", first.LastRun, first.LastInvocation, h1.count())
	}

	run2 := dnfRunner(t)
	run2.say(showUnit, unitExited)
	run2.say(journalOf, "Upgraded: openssl-libs")
	h2 := &hookLog{}
	var m2 *Manager
	m2 = New(Options{PackageManager: "dnf", StateDir: dir, Run: run2, Root: true, Log: discard(),
		AfterInstall: h2.hook(func() *Manager { return m2 })})
	m2.Reattach(t.Context())
	if !run2.ran("systemctl stop " + TransientUnit) {
		t.Errorf("second Reattach did not retry clear:\n%s", run2.transcript())
	}
	if run2.ranMatching("journalctl") || h2.count() != 0 || !m2.Status().LastRun.Equal(first.LastRun) {
		t.Errorf("second Reattach re-recorded: hooks=%d lastRun=%v\n%s", h2.count(), m2.Status().LastRun, run2.transcript())
	}
}

func TestReattachStillRecordsWhenInvocationIDIsEmpty(t *testing.T) {
	withSystemd(t, true)
	const noID = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=\n"
	run := dnfRunner(t)
	run.say(showUnit, noID)
	h := &hookLog{}
	var m *Manager
	m = New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Log: discard(),
		AfterInstall: h.hook(func() *Manager { return m })})
	m.Reattach(t.Context())
	if m.Status().LastRun.IsZero() || h.count() != 1 {
		t.Errorf("empty invocation was skipped: lastRun=%v hooks=%d", m.Status().LastRun, h.count())
	}
}

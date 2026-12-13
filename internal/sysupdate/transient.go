package sysupdate

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// TransientUnit is where a package transaction runs. It is a unit of its
// own rather than a child of the daemon because an update can upgrade
// Ostiole itself: systemd would then restart ostiole.service and kill
// everything in its cgroup, which is a fine way to end up with a package
// database half written. In its own unit the transaction finishes, and
// the daemon reattaches to it when it comes back.
const TransientUnit = "ostiole-sysupdate"

// transient starts commands in a unit of that name and reports on them.
type transient struct {
	unit string
	run  Runner
	// poll is how often the unit's state is read while it works.
	poll time.Duration
	// slow is how often a transaction that must be collected is read once
	// systemd has stopped answering, and patience how long that goes on:
	// zero is slowPoll and UpgradeTimeout.
	slow, patience time.Duration
	// ask bounds each systemctl that collects a run once it has ended, and
	// the journal read journalFactor times over: zero is guardTimeout.
	ask time.Duration
	// keep leaves a unit that has ended to whoever collects it: start refuses
	// it rather than clearing it, which would lose its result.
	keep bool
}

// result is how a transient run ended.
type result struct {
	// Active is true while the command is still going.
	Active bool
	// Known is false when the unit does not exist at all, which is the
	// usual state and not an error.
	Known bool
	// Result is systemd's word for it: success, exit-code, timeout…
	Result string
	// Status is the command's exit status.
	Status int
	// Invocation identifies this run in the journal.
	Invocation string
}

func (t transient) systemctl(ctx context.Context, args ...string) (string, error) {
	out, err := t.run.Run(ctx, "systemctl", args...)
	return strings.TrimSpace(string(out)), err
}

// errUnitStart means systemd would not take the command at all, as
// opposed to the command running and exiting with a status of its own.
// A preview reads exit status 1 as the manager declining to run its
// transaction, and systemd-run also exits 1 when it cannot start a unit,
// so the two have to be told apart.
var errUnitStart = errors.New("could not start the transient unit")

// start queues the command. It returns as soon as systemd has taken it,
// not when it has finished.
func (t transient) start(ctx context.Context, argv []string, timeout time.Duration) error {
	if len(argv) == 0 {
		return errors.New("nothing to run")
	}
	// The unit keeps its name after it exits (RemainAfterExit), so a run
	// nobody collected — the daemon was restarted by the upgrade it was
	// running, or the console ran one — is still registered, and
	// systemd-run refuses to start a second unit by that name. A finished
	// one is cleared, unless keep leaves it to be collected; one still
	// running is somebody else's transaction.
	// A failed read is not "no such unit": systemd-run would refuse a name
	// still in use, and the read after that refusal would take the old unit
	// for the new command. For the same reason the clear is read back before
	// systemd-run, so that a unit there after it is the new command.
	st, err := t.read(ctx)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrUnitUnreadable, t.unit, err)
	}
	if st.Known {
		switch {
		case st.Active:
			return fmt.Errorf("%w: %s is still running", ErrBusy, t.unit)
		case t.keep:
			return fmt.Errorf("%w: %s has ended and is not collected yet", ErrBusy, t.unit)
		}
		t.clear(ctx)
		st, err = t.read(ctx)
		switch {
		case err != nil:
			return fmt.Errorf("%w: %s: %w", ErrUnitUnreadable, t.unit, err)
		case st.Known:
			return fmt.Errorf("%w: %s is still there after its clear", ErrUnitUnreadable, t.unit)
		}
	}
	// A unit left failed from a previous run would refuse to start.
	_, _ = t.systemctl(ctx, "reset-failed", t.unit)
	args := []string{
		"--unit=" + t.unit,
		"--quiet",
		// Without this, systemd-run keeps a bus connection open until the
		// start job completes, and for a oneshot that is the whole
		// transaction: an upgrade that reloads or restarts dbus in the
		// middle reset that connection and systemd-run exited 1 while the
		// unit itself ran to completion. The unit is polled by state
		// instead, which needs no long-lived connection.
		"--no-block",
		"--property=Type=oneshot",
		// Without this the unit is gone the moment it exits, and with it
		// the result and the invocation the output is read by.
		"--property=RemainAfterExit=yes",
		"--property=TimeoutStartSec=" + strconv.Itoa(int(timeout.Seconds())),
		"--setenv=LC_ALL=C",
		"--setenv=LANG=C",
		"--setenv=DEBIAN_FRONTEND=noninteractive",
		"--",
	}
	args = append(args, argv...)
	out, err := t.run.Run(ctx, "systemd-run", args...)
	if err != nil {
		// systemd-run can fail after the job was queued, if the bus
		// dropped under it. The unit was not there before, so one there now
		// is the new command, and one systemd cannot be asked about may be.
		after, readErr := t.read(ctx)
		switch {
		case readErr != nil:
			return fmt.Errorf("%w: %w: %s: %w", ErrMaybeQueued, ErrUnitUnreadable, t.unit, readErr)
		case after.Known:
			return nil
		}
		return fmt.Errorf("%w: systemd-run: %w: %s", errUnitStart, err, tail(out))
	}
	return nil
}

// ErrUnitUnreadable means systemd could not be asked about a unit, which says
// nothing about whether it is still running.
var ErrUnitUnreadable = errors.New("systemd did not answer about the unit")

// ErrMaybeQueued comes wrapped with ErrUnitUnreadable from a start whose
// systemd-run failed and whose unit systemd did not answer about after it: the
// unit may have been queued all the same. No other failed start can have
// queued one.
var ErrMaybeQueued = errors.New("systemd may have queued the unit")

// readRetries is how many reads in a row may fail before a wait gives up. A
// package's scriptlet can reload systemd's bus for a moment.
const readRetries = 5

// read asks systemd about the unit. A unit that does not exist or is inactive
// is an answer, which systemctl show gives with status 0 and Known false, unless
// a job is queued for it, which is a unit that is about to run. A
// command that fails, or whose context ended, is an error, and says nothing
// about the unit.
func (t transient) read(ctx context.Context) (result, error) {
	out, err := t.systemctl(ctx, "show", t.unit,
		"-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
		"-p", "Result", "-p", "ExecMainStatus", "-p", "InvocationID", "-p", "Job")
	if err != nil {
		return result{}, err
	}
	fields := map[string]string{}
	for _, line := range lines([]byte(out)) {
		if k, v, ok := strings.Cut(line, "="); ok {
			fields[k] = v
		}
	}
	// systemd-run --no-block returns with the start job queued, and until it
	// runs the unit reads inactive: a queued job is a unit about to run.
	queued := queuedJob(fields["Job"])
	if !queued && (fields["LoadState"] == "not-found" || fields["ActiveState"] == "" || fields["ActiveState"] == "inactive") {
		return result{}, nil
	}
	status, _ := strconv.Atoi(fields["ExecMainStatus"])
	return result{
		Known:      true,
		Active:     queued || fields["ActiveState"] == "activating" || fields["ActiveState"] == "deactivating" || fields["SubState"] == "start" || fields["SubState"] == "running",
		Result:     fields["Result"],
		Status:     status,
		Invocation: fields["InvocationID"],
	}, nil
}

// queuedJob reports whether a Job property names a job: a positive id that
// fits systemd's 32 bits, with whatever systemd prints after it. An empty
// value and 0 are no job.
func queuedJob(v string) bool {
	f := strings.Fields(v)
	if len(f) == 0 {
		return false
	}
	id, err := strconv.ParseUint(f[0], 10, 32)
	return err == nil && id > 0
}

// state is read for a caller that has no better answer to a failed read than
// that the unit is not running, and for which that is the safe one: nothing
// is refused or collected on it. A wait, a start and an exclusion use read.
func (t transient) state(ctx context.Context) result {
	st, _ := t.read(ctx)
	return st
}

// slowPoll is the step of a wait that systemd has stopped answering.
const slowPoll = 30 * time.Second

// wait blocks until the unit stops running. It returns ctx's error when ctx
// ends, and ErrUnitUnreadable when systemd fails to answer readRetries times
// in a row; it never takes a failed read for the unit having ended.
func (t transient) wait(ctx context.Context) (result, error) {
	return t.waitFor(ctx, 0)
}

// waitCollected is wait for a transaction nobody else will collect. After
// readRetries failed reads it asks at a slower step until patience has
// passed: systemd ends the unit at its TimeoutStartSec whether it is asked
// about it or not, so the answer comes back.
func (t transient) waitCollected(ctx context.Context) (result, error) {
	patience := t.patience
	if patience <= 0 {
		patience = UpgradeTimeout
	}
	return t.waitFor(ctx, patience)
}

// waitFor is wait that keeps asking for patience after readRetries failed
// reads.
func (t transient) waitFor(ctx context.Context, patience time.Duration) (result, error) {
	poll, slow := t.poll, t.slow
	if poll <= 0 {
		poll = 2 * time.Second
	}
	if slow <= 0 {
		slow = slowPoll
	}
	delay := poll
	failed := 0
	var giveUp time.Time
	for {
		st, err := t.read(ctx)
		switch {
		case ctx.Err() != nil:
			return result{}, ctx.Err()
		case err != nil:
			if failed++; failed >= readRetries {
				if giveUp.IsZero() {
					giveUp = time.Now().Add(patience)
				}
				if !time.Now().Before(giveUp) {
					return result{}, fmt.Errorf("%w: %s: %w", ErrUnitUnreadable, t.unit, err)
				}
				delay = slow
			}
		case !st.Known || !st.Active:
			return st, nil
		default:
			failed, giveUp, delay = 0, time.Time{}, poll
		}
		select {
		case <-ctx.Done():
			return result{}, ctx.Err()
		case <-time.After(delay):
		}
	}
}

// journalFactor is how many times as long as a systemctl the journal read of a
// run that has ended may take, 30 s by default: a large journal on a slow disk
// is slow to search, and the reason for a failure cut off is lost for good.
const journalFactor = 3

// afterRun is the context of a command that collects a run once it has ended:
// a systemctl or, with journal, the read of its output. The daemon stopping
// does not cut it short, but a bound does: one that hangs would otherwise hold
// the package manager, and the daemon's stop, forever.
func (t transient) afterRun(ctx context.Context, journal bool) (context.Context, context.CancelFunc) {
	d := t.ask
	if d <= 0 {
		d = guardTimeout
	}
	if journal {
		d *= journalFactor
	}
	return context.WithTimeout(context.WithoutCancel(ctx), d)
}

// output reads what the command printed, from the journal.
func (t transient) output(ctx context.Context, invocation string) string {
	args := []string{"--no-pager", "-o", "cat"}
	if invocation != "" {
		args = append(args, "_SYSTEMD_INVOCATION_ID="+invocation)
	} else {
		args = append(args, "-u", t.unit+".service", "-n", "500")
	}
	out, err := t.run.Run(ctx, "journalctl", args...)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// clear puts the unit back so the next run can have the same name.
func (t transient) clear(ctx context.Context) {
	_, _ = t.systemctl(ctx, "stop", t.unit)
	_, _ = t.systemctl(ctx, "reset-failed", t.unit)
}

// clearRun clears the unit of the run invocation names and reads it again: it
// is cleared when it is gone or has a run of its own since. Otherwise it is
// ErrUnitUnreadable.
func (t transient) clearRun(ctx context.Context, invocation string) error {
	t.clear(ctx)
	st, err := t.read(ctx)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %s: %w", ErrUnitUnreadable, t.unit, err)
	case st.Known && st.Invocation == invocation:
		return fmt.Errorf("%w: %s is still there after its clear", ErrUnitUnreadable, t.unit)
	}
	return nil
}

// supported reports whether this router can run a transaction in a unit of
// its own. A dev run or a container falls back to a plain child process,
// where the worst case is an update cut short by a restart nobody is
// doing anyway.
func (t transient) supported() bool {
	if _, err := lookPath("systemd-run"); err != nil {
		return false
	}
	_, err := lookPath("systemctl")
	return err == nil
}

// runDirect is the fallback: run the command as a child and wait.
func runDirect(ctx context.Context, run Runner, name string, args []string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := run.Run(ctx, name, args...)
	text := strings.TrimSpace(string(out))
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return text, fmt.Errorf("gave up after %s", timeout)
	}
	if err != nil {
		return text, fmt.Errorf("%s: %w", name, err)
	}
	return text, nil
}

// exited is a command's non-zero status, reported the way
// exec.ExitError reports it. A caller that cares which failure it got —
// a dry run declining to do anything, say — can then ask the same
// question whether the command ran as a child of the daemon or in a unit
// of its own.
type exited struct {
	status int
	text   string
}

func (e exited) Error() string { return e.text }

// ExitCode satisfies the interface exitCode digs for.
func (e exited) ExitCode() int { return e.status }

// exitError keeps a failed transient run readable: the status and what
// systemd called it.
func (r result) err() error {
	if r.Result == "" || r.Result == "success" {
		if r.Status == 0 {
			return nil
		}
		return exited{status: r.Status, text: fmt.Sprintf("exit status %d", r.Status)}
	}
	if r.Status != 0 {
		return exited{status: r.Status, text: fmt.Sprintf("%s (exit status %d)", r.Result, r.Status)}
	}
	return errors.New(r.Result)
}

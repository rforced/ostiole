package sysupdate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

// guardTimeout bounds the questions put to systemd about the guarded units, and
// each command a job's Wait runs once the run has ended.
const guardTimeout = 10 * time.Second

// Job is a command running in a transient unit of its own that holds the
// package manager until Wait has seen it end.
type Job struct {
	m    *Manager
	t    transient
	unit string

	mu   sync.Mutex
	done bool
	// ended says res, out and err hold how the run ended, while done waits
	// for its unit to be cleared.
	ended  bool
	res    result
	warned bool
	out    string
	err    error
}

// jobUnit is the unit a job of this name runs in. It shares the systemd
// plumbing of the update unit, except that a run that has ended is left for
// AttachJob to collect rather than cleared by the next start.
func (m *Manager) jobUnit(unit string) transient {
	return transient{unit: unit, run: m.unit.run, poll: m.unit.poll, ask: m.unit.ask, keep: true}
}

// guardActive reports whether a guarded unit is running. A unit systemd does
// not answer about counts as running: a package scriptlet can drop its bus for
// a moment, and that is when a transaction is going.
func (m *Manager) guardActive(ctx context.Context) bool {
	if len(m.guard) == 0 || !m.unit.supported() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	for _, unit := range m.guard {
		if st, err := m.jobUnit(unit).read(ctx); err != nil || st.Active {
			return true
		}
	}
	return false
}

// updateUnitActive reports whether the update unit is running, whoever
// started it: a daemon that has since gone, or the console. A unit systemd
// does not answer about counts as running, as in guardActive.
func (m *Manager) updateUnitActive(ctx context.Context) bool {
	if !m.unit.supported() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	st, err := m.unit.read(ctx)
	return err != nil || st.Active
}

// claimJob takes the package manager for a job. An update running, in this
// daemon or in its unit, is ErrBusy; another job, a guarded unit, or a claim
// of another process is ErrManagerBusy. What it returns lets go of the lock
// that keeps other processes out: the caller calls it once the job's unit has
// started, since the unit is then what shows.
func (m *Manager) claimJob(ctx context.Context, unit string) (func(), error) {
	unlock, err := m.lockFor(ErrManagerBusy)
	if err != nil {
		return nil, err
	}
	guarded := m.guardActive(ctx)
	updating := m.updateUnitActive(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.running || updating:
		unlock()
		return nil, ErrBusy
	case guarded || len(m.jobs) > 0:
		unlock()
		return nil, ErrManagerBusy
	}
	m.holdJob(unit)
	return unlock, nil
}

func (m *Manager) holdJob(unit string) {
	if m.jobs == nil {
		m.jobs = map[string]bool{}
	}
	m.jobs[unit] = true
}

func (m *Manager) releaseJob(unit string) {
	m.mu.Lock()
	delete(m.jobs, unit)
	m.mu.Unlock()
}

// checkJobUnit says whether unit can name a job unit: not the update's own,
// and nothing systemctl or systemd-run would read as something else.
func checkJobUnit(unit string) error {
	if unit == "" || unit == TransientUnit || strings.HasPrefix(unit, "-") ||
		strings.ContainsFunc(unit, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == '/' || r == '=' }) {
		return fmt.Errorf("%q cannot name a job unit", unit)
	}
	return nil
}

// StartJob runs argv in the named transient unit and claims the package
// manager. ErrBusy while an update runs, ErrManagerBusy while a job, a guarded
// unit or another process's claim holds it, or the unit holds a run that has
// ended and is not collected yet, and the error itself where the lock for it
// cannot be had. Waiting for the result is Job.Wait's.
func (m *Manager) StartJob(ctx context.Context, unit string, argv []string, timeout time.Duration) (*Job, error) {
	switch {
	case !m.root:
		return nil, ErrNotRoot
	case !m.unit.supported():
		return nil, errors.New("a package job needs systemd")
	case checkJobUnit(unit) != nil:
		return nil, checkJobUnit(unit)
	case timeout <= 0:
		return nil, errors.New("a package job needs a time limit")
	case slices.ContainsFunc(argv, func(arg string) bool { return strings.Contains(arg, "$") }):
		// systemd expands $VAR in the command it runs.
		return nil, errors.New("a package job's command cannot hold a $")
	}
	unlock, err := m.claimJob(ctx, unit)
	if err != nil {
		return nil, err
	}
	defer unlock()
	t := m.jobUnit(unit)
	if err := t.start(ctx, argv, timeout); err != nil {
		m.releaseJob(unit)
		// A unit of that name that is running is a job, not an update.
		if errors.Is(err, ErrBusy) {
			return nil, ErrManagerBusy
		}
		// One that cannot be read may be running: ask again later.
		if errors.Is(err, ErrUnitUnreadable) {
			return nil, fmt.Errorf("%w: %w", ErrManagerBusy, err)
		}
		return nil, err
	}
	m.Log.Info("package job started", "unit", unit)
	return &Job{m: m, t: t, unit: unit}, nil
}

// AttachJob takes over a job unit a previous daemon started. It claims the
// package manager, ignoring unit itself in the guard, and returns a Job to
// wait on. False when no such unit runs or waits to be collected, or when
// this daemon already holds it. The unit is already there, so another job or
// update running does not keep it from being taken over: what ended must be
// collected whatever else is going on.
func (m *Manager) AttachJob(ctx context.Context, unit string) (*Job, bool) {
	if !m.unit.supported() || checkJobUnit(unit) != nil {
		return nil, false
	}
	t := m.jobUnit(unit)
	// A failed read attaches nothing: a start of the same unit reads it
	// again and refuses while it runs.
	if !t.state(ctx).Known {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.jobs[unit] {
		return nil, false
	}
	m.holdJob(unit)
	return &Job{m: m, t: t, unit: unit}, true
}

// Wait blocks until the job ends, returns its output, clears the unit and
// releases the claim. When ctx ends first it returns ctx's error, and when
// systemd stops answering about the unit, or the unit is still there after
// its clear, ErrUnitUnreadable: either way the job and its claim stay as they
// are, and Wait can be called again. A unit left there would be attached and
// collected a second time.
func (j *Job) Wait(ctx context.Context) (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.done {
		return j.out, j.err
	}
	if !j.ended {
		res, err := j.t.wait(ctx)
		if err != nil {
			return "", err
		}
		octx, cancel := j.afterRun(ctx)
		j.out = j.t.output(octx, res.Invocation)
		cancel()
		j.err = res.err()
		if !res.Known {
			// Somebody stopped the unit, or cleared it, before it was done.
			j.err = fmt.Errorf("%s ended without a result", j.unit)
		}
		j.ended, j.res = true, res
	}
	if j.res.Known {
		cctx, cancel := j.afterRun(ctx)
		err := j.t.clearRun(cctx, j.res.Invocation)
		cancel()
		if err != nil {
			if !j.warned {
				j.warned = true
				j.m.Log.Warn("a package job ended, but its unit could not be cleared; it stays held until it is", "unit", j.unit, "err", err)
			}
			return "", err
		}
	}
	j.done = true
	j.m.releaseJob(j.unit)
	return j.out, j.err
}

// afterRun is the context of a command Wait runs once the run has ended. The
// daemon stopping does not cut it short, but a bound does: a systemctl or a
// journalctl that hangs would otherwise hold the claim, and the daemon's stop,
// forever.
func (j *Job) afterRun(ctx context.Context) (context.Context, context.CancelFunc) {
	d := j.t.ask
	if d <= 0 {
		d = guardTimeout
	}
	return context.WithTimeout(context.WithoutCancel(ctx), d)
}

// JobActive reports whether a job unit is still running, whoever started it.
// A name that cannot be a job unit, the update's own included, is not. Nothing
// is refused on the answer, so a failed read is simply not running.
func (m *Manager) JobActive(ctx context.Context, unit string) bool {
	return m.unit.supported() && checkJobUnit(unit) == nil && m.jobUnit(unit).state(ctx).Active
}

// Busy reports whether an update, a check, a job or a guarded unit holds the
// package manager, here or in another process: a check or the start of an
// update of a shell's has no unit to show, only the lock.
func (m *Manager) Busy(ctx context.Context) bool {
	m.mu.Lock()
	held := m.running || len(m.jobs) > 0
	m.mu.Unlock()
	if held {
		return true
	}
	if m.updateUnitActive(ctx) || m.guardActive(ctx) {
		return true
	}
	// Any other lock error is the claims' to report; Busy only asks.
	unlock, err := m.lockPackageManager()
	if unlock != nil {
		unlock()
	}
	return errors.Is(err, errLockHeld)
}

// Package tspkg carries out the orders a committed apply leaves for
// Tailscale's package: installing it when Tailscale was turned on, removing
// it, with a logout and the node's state, when Tailscale was turned off. It
// never makes an order up. The engine's commit writes one, and nothing else
// does, so a package that is merely present is left alone.
package tspkg

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/services"
	"ostiole/internal/store"
	"ostiole/internal/sysupdate"
)

// The units the three jobs run in, one per action, so that a unit found
// after a daemon restart says what it ran.
const (
	InstallUnit = services.TailscaleInstallUnit
	RemoveUnit  = services.TailscaleRemoveUnit
	RepoUnit    = services.TailscaleRepoUnit
)

// ErrNotIdle is what Retry answers while an apply is pending or unfinished.
var ErrNotIdle = errors.New("an apply is waiting to be confirmed; confirm or revert it first")

// What Status.State says.
const (
	StateAbsent            = "absent"
	StateUnused            = "unused"
	StateMissing           = "missing"
	StateWaitingConfirmOn  = "waiting-confirm-on"
	StateWaitingConfirmOff = "waiting-confirm-off"
	StateWaitingApply      = "waiting-apply"
	StateWaitingUpdates    = "waiting-updates"
	StateBlocked           = "blocked"
	StateInstalling        = "installing"
	StateInstallFailed     = "install-failed"
	StateInstalled         = "installed"
	StateRemoving          = "removing"
	StateRemoveFailed      = "remove-failed"
	StateUnavailable       = "unavailable"
)

const (
	sourceTailscale    = "tailscale"
	sourceDistribution = "distribution"
	sourceExisting     = "existing"

	busyRetry       = 30 * time.Second
	startTimeout    = 30 * time.Second
	defaultInterval = 10 * time.Second
	maxErrorLength  = 300
)

// Status is what the Tailscale page shows about the package. It is worked
// out when asked, not kept from the last pass.
type Status struct {
	// State is one of the State constants.
	State string `json:"state"`
	// Source of what is installed: "tailscale" (Ostiole's repository),
	// "distribution" (Arch, always), "existing" (here before, repository
	// untouched).
	Source string `json:"source,omitempty"`
	// Origin is where an install on this router would come from, known
	// before anything is installed: "tailscale" or "distribution".
	Origin string `json:"origin"`
	// Applied: the last apply left Tailscale on, so an apply that turns it
	// off and is confirmed logs the router out.
	Applied bool       `json:"applied"`
	Version string     `json:"version,omitempty"`
	Error   string     `json:"error,omitempty"`
	NextTry *time.Time `json:"nextTry,omitempty"`
	// Logout is the last removal's word: "ok", "failed: why", "skipped",
	// "not attempted".
	Logout string `json:"logout,omitempty"`
}

// Looker is a look at the engine that does not wait for an apply, for Status
// and for a restart.
type Looker interface {
	Glance() engine.Glance
}

// Engine is the part of the engine the runner works through.
type Engine interface {
	Looker
	WhileIdle(fn func() error) (engine.Idle, error)
}

// Backend is the Tailscale services backend as the runner uses it.
type Backend interface {
	// Applied reports whether the last apply left Tailscale on.
	Applied() bool
	Installed(ctx context.Context) bool
	Active(ctx context.Context) bool
	// JobActive reports whether one of the three job units is active.
	JobActive(ctx context.Context) bool
	// Start enables and starts the unit and pushes the preferences.
	Start(ctx context.Context) error
	// Push makes the push an apply skipped, restart included, and says
	// whether one was owed.
	Push(ctx context.Context) (bool, error)
	// Owed reports whether an apply left a push owed, from its word alone.
	Owed() bool
	// OrderInstall writes an install order by hand. The caller holds the
	// store's lock.
	OrderInstall(by string) error
}

// Job is a command that runs in a unit of its own.
type Job interface {
	Wait(ctx context.Context) (string, error)
}

// Jobs runs package jobs, one at a time, beside the OS updates.
type Jobs interface {
	StartJob(ctx context.Context, unit string, argv []string, timeout time.Duration) (Job, error)
	AttachJob(ctx context.Context, unit string) (Job, bool)
}

// FromManager lets the package manager of System › Updates run the jobs.
func FromManager(m *sysupdate.Manager) Jobs { return manager{m} }

type manager struct{ m *sysupdate.Manager }

func (m manager) StartJob(ctx context.Context, unit string, argv []string, timeout time.Duration) (Job, error) {
	j, err := m.m.StartJob(ctx, unit, argv, timeout)
	if err != nil {
		return nil, err
	}
	return j, nil
}

// Busy says an update, a check, a job or a guarded unit holds the package
// manager.
func (m manager) Busy(ctx context.Context) bool { return m.m.Busy(ctx) }

func (m manager) AttachJob(ctx context.Context, unit string) (Job, bool) {
	j, ok := m.m.AttachJob(ctx, unit)
	if !ok {
		return nil, false
	}
	return j, true
}

// kind is one of the three jobs.
type kind struct {
	// name is the action the hidden CLI command is given.
	name    string
	unit    string
	timeout time.Duration
}

var (
	kindInstall = kind{"install", InstallUnit, 15 * time.Minute}
	kindRemove  = kind{"remove", RemoveUnit, 5 * time.Minute}
	kindRepo    = kind{"repo", RepoUnit, 5 * time.Minute}
	kinds       = []kind{kindRemove, kindInstall, kindRepo}
)

// orderKey says which order a failure was counted for: another order, written
// by a later commit, starts the count again.
type orderKey struct {
	sum string
	at  int64
}

func keyOf(o *services.TailscaleOrder) orderKey {
	if o == nil {
		return orderKey{}
	}
	return orderKey{o.Sum, o.At.UnixNano()}
}

// hold is why a kind of job does not start yet.
type hold struct {
	// busyUntil is when to look again after the package manager answered
	// busy, which is not a failure.
	busyUntil time.Time
	fails     int
	next      time.Time
	err       string
	order     orderKey
	// queued is the order of a start whose systemd-run failed and whose unit
	// could not be read after it: systemd may have queued the unit for it. The
	// next unit taken over, or a start that works, uses it up.
	queued orderKey
}

// running is a job this daemon waits for.
type running struct {
	kind kind
	job  Job
	// stamp is the order's started value as this job wrote it, or nil when
	// it wrote none.
	stamp *time.Time
	// order and by are the order the job carries out, and the name on it.
	order orderKey
	by    string
	// started says order is the one the job was started for, not only the
	// one on disk when it was taken over, which may have come after the unit.
	started bool
	// watching says a goroutine is in Wait for the job. The Runner's mu
	// guards it.
	watching bool
}

// Runner carries out the orders in orders.json, one job at a time, only
// while no apply is being made, pending or left unfinished.
type Runner struct {
	Engine Engine
	// Look is how a runner with no Engine, the shell's, sees an apply before
	// it restarts tailscaled; nil means Engine's.
	Look    Looker
	Store   *store.Store
	Backend Backend
	Jobs    Jobs
	Host    Host
	Daemon  Daemon
	Audit   *audit.Log
	Log     *slog.Logger
	// Interval is how often the orders are looked at, apart from a Wake; zero
	// means ten seconds. The timer is how an order a CLI apply wrote is found.
	Interval time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Argv builds a job's command from its action; nil runs the hidden
	// command of the installed binary.
	Argv func(action string) ([]string, error)

	once sync.Once
	wake chan struct{}
	wg   sync.WaitGroup

	mu       sync.Mutex
	running  map[string]*running
	holds    map[string]*hold
	startDue bool
	warned   string
	// startAt is when to try Start again after it failed, and startFails
	// how many times in a row it has.
	startAt    time.Time
	startFails int
	// pushAt and pushFails are the same for the push an apply left owed.
	pushAt    time.Time
	pushFails int
}

func (r *Runner) init() {
	r.once.Do(func() {
		r.wake = make(chan struct{}, 1)
		r.running = map[string]*running{}
		r.holds = map[string]*hold{}
	})
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

func (r *Runner) dir() string { return services.TailscaleDir(r.Store.Dir) }

// argv is the command of a job. No value from the configuration, the API,
// an order or the tailnet reaches it, and it holds no `$`.
func (r *Runner) argv(action string) ([]string, error) {
	if r.Argv != nil {
		return r.Argv(action)
	}
	bin, err := install.ServiceBinary(install.DefaultLayout())
	if err != nil {
		return nil, err
	}
	return []string{bin, "--config-dir", r.Store.Dir, "tailscale-package", action}, nil
}

// Wake has the loop look at the orders now.
func (r *Runner) Wake() {
	if r == nil {
		return
	}
	r.init()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Run carries out orders until ctx is done. A job that is still going when
// it stops goes on in its unit, and the next daemon attaches to it.
func (r *Runner) Run(ctx context.Context) {
	r.init()
	// A job that ended while no daemon looked gets its one Start.
	r.wantStart()
	if r.Host.Available() {
		r.attach(ctx)
		// Whatever holds the package manager now restarts tailscaled itself
		// when it ends, if there is anything to restart: a reattached update
		// through its AfterInstall, and a job of ours has no daemon running
		// or takes it away.
		if !r.holdsPackages(ctx) {
			r.Restart(ctx)
		}
	}
	interval := r.Interval
	if interval <= 0 {
		interval = defaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		r.pass(ctx)
		select {
		case <-ctx.Done():
			r.wg.Wait()
			return
		case <-r.wake:
		case <-t.C:
		}
	}
}

// holdsPackages says a job of this daemon's is attached, or an OS update runs
// or is being reattached. Only a package manager that says whether it is held
// can tell the second; one that cannot is taken as free.
func (r *Runner) holdsPackages(ctx context.Context) bool {
	if r.tracking() {
		return true
	}
	b, ok := r.Jobs.(interface {
		Busy(ctx context.Context) bool
	})
	return ok && b.Busy(ctx)
}

// attach takes over the job units a previous daemon left running, or
// finished and uncollected, and finishes them as its own. Every pass asks
// again for the kinds it does not track: a unit whose read failed at the
// daemon's start, or one a start queued although the read after it failed,
// is nobody's until then.
func (r *Runner) attach(ctx context.Context) {
	for _, k := range kinds {
		if r.tracks(k) {
			continue
		}
		job, ok := r.Jobs.AttachJob(ctx, k.unit)
		if !ok {
			continue
		}
		run := &running{kind: k, job: job}
		if k != kindRepo {
			r.read(run)
			r.mu.Lock()
			if h := r.holds[k.name]; h != nil {
				// The unit a start may have queued is this one or none: one
				// found later is older.
				run.started = run.order != (orderKey{}) && h.queued == run.order
				h.queued = orderKey{}
			}
			r.mu.Unlock()
		}
		r.track(ctx, run)
	}
}

// read takes the stamp, the key and the name from the order of run's kind as
// it is on disk now, under the store's lock.
func (r *Runner) read(run *running) {
	unlock, err := r.Store.Lock()
	if err != nil {
		r.log().Warn("could not read the Tailscale orders to take over a job", "err", err)
		return
	}
	defer unlock()
	orders, err := services.LoadTailscaleOrders(r.dir())
	if err != nil {
		r.log().Warn("could not read the Tailscale orders to take over a job", "err", err)
		return
	}
	s := slot(&orders, run.kind)
	if s == nil || *s == nil {
		return
	}
	o := *s
	run.order, run.by = keyOf(o), o.By
	if o.Started != nil {
		t := *o.Started
		run.stamp = &t
	}
}

// slot is the order of k inside orders; nil for the repo job, which has none.
func slot(orders *services.TailscaleOrders, k kind) **services.TailscaleOrder {
	switch k {
	case kindRemove:
		return &orders.Remove
	case kindInstall:
		return &orders.Install
	}
	return nil
}

func (r *Runner) pass(ctx context.Context) {
	if !r.Host.Available() {
		return
	}
	r.rewatch(ctx)
	r.attach(ctx)
	_, err := r.Engine.WhileIdle(func() error { return r.act(ctx) })
	r.warn(err)
}

// warn logs an error once, until something else is wrong.
func (r *Runner) warn(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case err == nil:
		r.warned = ""
	case err.Error() != r.warned:
		r.warned = err.Error()
		r.log().Warn("the Tailscale package runner could not look at its orders", "err", err)
	}
}

// act is a pass under the engine's lock and the store's, with no apply in
// the way. At most one job starts.
func (r *Runner) act(ctx context.Context) error {
	if !r.Store.Exists() {
		return nil
	}
	if r.tracking() || r.Backend.JobActive(ctx) {
		return nil
	}
	stale := r.Host.RepoStale()
	if !stale {
		// Nothing to rotate, so a failure of an earlier rotation is over.
		r.mu.Lock()
		delete(r.holds, kindRepo.name)
		r.mu.Unlock()
	}
	orders, err := services.LoadTailscaleOrders(r.dir())
	if err != nil {
		return err
	}
	if orders.Remove != nil {
		if !r.Backend.Applied() {
			r.start(ctx, kindRemove, &orders)
			return nil
		}
		// The last apply left Tailscale on, so the removal that waits is
		// one a turn-off wrote and a later turn-on did not get to cancel.
		// Dropping it creates nothing.
		r.log().Warn("dropped a waiting Tailscale removal, since the last apply left Tailscale on",
			"by", orders.Remove.By)
		by := orders.Remove.By
		orders.Remove = nil
		if err := orders.Save(r.dir()); err != nil {
			return err
		}
		// The commit that ordered it was audited, and this is why the router
		// was not signed out.
		r.Audit.Add(audit.Event{
			Action: audit.TailscaleRemove, Target: by,
			Detail: "error: not started, as Tailscale was turned on again",
		})
		r.mu.Lock()
		delete(r.holds, kindRemove.name)
		r.mu.Unlock()
	}
	if orders.Install != nil {
		if !r.Backend.Installed(ctx) {
			r.start(ctx, kindInstall, &orders)
			return nil
		}
		// The package is here, so tailscaled only has to be started.
		orders.Install = nil
		if err := orders.Save(r.dir()); err != nil {
			return err
		}
		r.wantStart()
	}
	if stale && r.start(ctx, kindRepo, &orders) {
		return nil
	}
	if r.pushOwed(ctx) {
		return nil
	}
	r.mu.Lock()
	due := r.startDue && !r.now().Before(r.startAt)
	if due {
		r.startDue = false
	}
	r.mu.Unlock()
	if !due {
		return nil
	}
	if !r.Backend.Applied() || !r.Backend.Installed(ctx) || r.Backend.Active(ctx) {
		r.mu.Lock()
		r.startFails = 0
		r.mu.Unlock()
		return nil
	}
	sctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	err = r.Backend.Start(sctx)
	r.mu.Lock()
	if err == nil {
		r.startFails = 0
		r.mu.Unlock()
		return nil
	}
	// Tailscale is on and here and not running: try again, a little later
	// each time, for as long as that stays so.
	r.startFails++
	r.startDue, r.startAt = true, r.now().Add(startBackoff(r.startFails))
	next := r.startAt
	r.mu.Unlock()
	r.log().Warn("could not start tailscaled after its package was installed", "err", err, "next", next)
	return nil
}

// pushOwed has the backend make the push an apply skipped because it could
// not read a job unit, now that no job runs, and says whether it tried. That
// covers the start of a stopped daemon too, so nothing else is done this
// pass. A failure is tried again, a little later each time, and a pass that
// comes before then does nothing else either while the push is still owed: a
// start would make the same push without the wait.
func (r *Runner) pushOwed(ctx context.Context) bool {
	r.mu.Lock()
	held := r.now().Before(r.pushAt)
	r.mu.Unlock()
	if held {
		return r.Backend.Owed()
	}
	sctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	tried, err := r.Backend.Push(sctx)
	r.mu.Lock()
	if err == nil {
		r.pushFails = 0
		r.mu.Unlock()
		return tried
	}
	r.pushFails++
	r.pushAt = r.now().Add(startBackoff(r.pushFails))
	next := r.pushAt
	r.mu.Unlock()
	r.log().Warn("could not push what an apply left to tailscaled", "err", err, "next", next)
	return true
}

// wantStart has the next pass start tailscaled if it is on, here and not
// running. A start or a push that failed before is forgotten.
func (r *Runner) wantStart() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.startDue, r.startAt, r.startFails = true, time.Time{}, 0
	r.pushAt, r.pushFails = time.Time{}, 0
}

// startBackoff is how long after its nth failure Start waits: ten seconds,
// half a minute, a minute, then five.
func startBackoff(fails int) time.Duration {
	switch fails {
	case 1:
		return 10 * time.Second
	case 2:
		return 30 * time.Second
	case 3:
		return time.Minute
	}
	return 5 * time.Minute
}

// tracks says whether the job of k is one this daemon waits for.
func (r *Runner) tracks(k kind) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running[k.unit] != nil
}

// tracking says whether a job of this daemon's is still going.
func (r *Runner) tracking() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.running) > 0
}

// start runs the job of k unless it is held back, and says whether it did.
// A busy package manager writes nothing and is tried again soon; any other
// refusal counts as a failure.
func (r *Runner) start(ctx context.Context, k kind, orders *services.TailscaleOrders) bool {
	var order *services.TailscaleOrder
	if s := slot(orders, k); s != nil {
		order = *s
	}
	now := r.now()
	if r.held(k, order, now) {
		return false
	}
	argv, err := r.argv(k.name)
	if err != nil {
		r.failed(k, keyOf(order), err.Error())
		return false
	}
	job, err := r.Jobs.StartJob(ctx, k.unit, argv, k.timeout)
	if errors.Is(err, sysupdate.ErrBusy) || errors.Is(err, sysupdate.ErrManagerBusy) {
		r.mu.Lock()
		h := r.holdOf(k)
		h.busyUntil = now.Add(busyRetry)
		if errors.Is(err, sysupdate.ErrMaybeQueued) {
			h.queued = keyOf(order)
		}
		r.mu.Unlock()
		return false
	}
	r.mu.Lock()
	if h := r.holds[k.name]; h != nil {
		// A start not refused as busy found no unit, or can start none, so
		// nothing an earlier start queued is left.
		h.queued = orderKey{}
	}
	r.mu.Unlock()
	if err != nil {
		r.failed(k, keyOf(order), err.Error())
		return false
	}
	run := &running{kind: k, job: job, order: keyOf(order), started: true}
	if order != nil {
		run.by = order.By
		stamp := now.UTC().Round(0)
		order.Started = &stamp
		if err := orders.Save(r.dir()); err != nil {
			r.log().Warn("could not note in the Tailscale orders that a job started", "err", err)
		} else {
			run.stamp = &stamp
		}
	}
	r.track(ctx, run)
	return true
}

// holdOf is the record of why k does not start. The caller holds r.mu.
func (r *Runner) holdOf(k kind) *hold {
	h := r.holds[k.name]
	if h == nil {
		h = &hold{}
		r.holds[k.name] = h
	}
	return h
}

// held says whether k waits for a busy package manager or a failure's
// backoff. A different order than the one that failed starts over.
func (r *Runner) held(k kind, order *services.TailscaleOrder, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.holds[k.name]
	switch {
	case h == nil:
		return false
	case now.Before(h.busyUntil):
		return true
	case h.fails == 0:
		return false
	case h.order != keyOf(order):
		*h = hold{}
		return false
	}
	return now.Before(h.next)
}

// failed counts a failure of k's job for the order it carried out.
func (r *Runner) failed(k kind, order orderKey, why string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.holdOf(k)
	if h.order != order {
		h.fails = 0
	}
	h.fails++
	h.order, h.busyUntil, h.err = order, time.Time{}, shorten(why)
	h.next = r.now().Add(backoff(h.fails))
}

// backoff is how long after its nth failure a job waits: a minute, five, half
// an hour, then six hours.
func backoff(fails int) time.Duration {
	switch fails {
	case 1:
		return time.Minute
	case 2:
		return 5 * time.Minute
	case 3:
		return 30 * time.Minute
	}
	return 6 * time.Hour
}

// track waits for a job in the background and finishes it when it ends.
func (r *Runner) track(ctx context.Context, run *running) {
	r.mu.Lock()
	r.running[run.kind.unit] = run
	r.mu.Unlock()
	r.watch(ctx, run)
}

func (r *Runner) watch(ctx context.Context, run *running) {
	r.mu.Lock()
	run.watching = true
	r.mu.Unlock()
	r.wg.Go(func() {
		out, err := run.job.Wait(ctx)
		if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			// The daemon is stopping and the job was not over; the unit
			// goes on and the next daemon attaches to it. A job that Wait
			// had collected and cleared before that is settled here, or
			// nobody would ever find it ended.
			return
		}
		if errors.Is(err, sysupdate.ErrUnitUnreadable) {
			// Systemd did not say whether the unit ended, or it is still
			// there after its clear: the next pass waits for it again.
			r.mu.Lock()
			run.watching = false
			r.mu.Unlock()
			return
		}
		r.finish(run, out, err)
	})
}

// rewatch waits again for the jobs whose wait ended without a result.
func (r *Runner) rewatch(ctx context.Context) {
	r.mu.Lock()
	var again []*running
	for _, run := range r.running {
		if !run.watching {
			again = append(again, run)
		}
	}
	r.mu.Unlock()
	for _, run := range again {
		r.watch(ctx, run)
	}
}

// finish settles the order of a job that ended, at once and under the
// store's lock alone, not while the engine is idle: an apply waiting for its
// confirm must not keep a finished order on disk, or the job would run and
// be audited a second time. An apply that is not committed cannot change the
// orders, and a commit takes the same lock.
func (r *Runner) finish(run *running, out string, jerr error) {
	k := run.kind
	key := run.order
	if unlock, err := r.Store.Lock(); err != nil {
		r.log().Warn("could not settle the order of a Tailscale package job", "err", err)
	} else {
		r.settle(run, jerr == nil)
		if jerr != nil && key == (orderKey{}) {
			// A job taken over with no order to go by fails for the order
			// there is now, so that its backoff holds.
			key = r.currentKey(k)
		}
		unlock()
	}
	why := ""
	if jerr != nil {
		if why = lastLine(out); why == "" {
			why = jerr.Error()
		}
		r.failed(k, key, why)
	}
	r.mu.Lock()
	if jerr == nil {
		delete(r.holds, k.name)
		if k == kindRemove {
			// The removal takes the repository with it.
			delete(r.holds, kindRepo.name)
		}
	}
	r.startDue, r.startAt, r.startFails = true, time.Time{}, 0
	r.pushAt, r.pushFails = time.Time{}, 0
	r.mu.Unlock()
	r.record(run, why)
	r.mu.Lock()
	delete(r.running, k.unit)
	r.mu.Unlock()
	r.Wake()
}

// currentKey is the key of the order of k on disk now, the zero key when
// there is none. The caller holds the store's lock.
func (r *Runner) currentKey(k kind) orderKey {
	orders, err := services.LoadTailscaleOrders(r.dir())
	if err != nil {
		return orderKey{}
	}
	if s := slot(&orders, k); s != nil {
		return keyOf(*s)
	}
	return orderKey{}
}

// settle drops the order of a job that succeeded, or clears its stamp when
// it failed, but only for the order the job carried out: one a commit wrote
// meanwhile has no stamp, or another, and is carried out next. A job that
// wrote no stamp but was started for its order, still there unstamped, drops
// it when it succeeded, or a removal would run a second time. A unit taken
// over with no such start may be older than the order there now, which then
// runs once more and finds nothing to do.
func (r *Runner) settle(run *running, ok bool) {
	orders, err := services.LoadTailscaleOrders(r.dir())
	if err != nil {
		r.log().Warn("could not read the Tailscale orders to settle a job", "err", err)
		return
	}
	s := slot(&orders, run.kind)
	if s == nil || *s == nil {
		return
	}
	o := *s
	stamped := run.stamp != nil && o.Started != nil && o.Started.Equal(*run.stamp)
	unstamped := ok && run.started && run.stamp == nil && o.Started == nil && keyOf(o) == run.order
	if !stamped && !unstamped {
		return
	}
	if ok {
		*s = nil
	} else {
		(*s).Started = nil
	}
	if err := orders.Save(r.dir()); err != nil {
		r.log().Warn("could not settle the Tailscale orders", "err", err)
	}
}

// record writes the audit event of an install or a removal.
func (r *Runner) record(run *running, why string) {
	var action string
	switch run.kind {
	case kindInstall:
		action = audit.TailscaleInstall
	case kindRemove:
		action = audit.TailscaleRemove
	default:
		return
	}
	detail := ""
	switch {
	case why != "":
		detail = "error: " + why
	case run.kind == kindRemove:
		detail = r.readPackage().logout()
	default:
		detail = "ok"
	}
	r.Audit.Add(audit.Event{Action: action, Target: run.by, Detail: detail})
}

// Retry clears the backoffs of the jobs, the start and the push, and wakes the
// loop. On a router whose package went missing it first writes an install
// order in the administrator's name, and says so. ErrNotIdle while an apply is
// pending or unfinished.
func (r *Runner) Retry(by string) (ordered bool, err error) {
	r.init()
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	idle, err := r.Engine.WhileIdle(func() error {
		r.mu.Lock()
		for _, h := range r.holds {
			// A unit a start may have queued is still that order's run.
			*h = hold{queued: h.queued}
		}
		r.startAt, r.startFails = time.Time{}, 0
		r.pushAt, r.pushFails = time.Time{}, 0
		r.mu.Unlock()
		orders, err := services.LoadTailscaleOrders(r.dir())
		if err != nil {
			return err
		}
		if orders.Remove == nil && orders.Install == nil && r.Backend.Applied() && !r.Backend.Installed(ctx) {
			if err := r.Backend.OrderInstall(by); err != nil {
				return err
			}
			ordered = true
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if idle != engine.IdleRan {
		return false, ErrNotIdle
	}
	r.Wake()
	return ordered, nil
}

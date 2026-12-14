package sysupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ostiole/internal/panics"
)

// ErrBusy means an update is already running.
var ErrBusy = errors.New("an update is already running on this router")

// ErrManagerBusy is what a check, an update or a job gets while a job or a
// guarded unit runs.
var ErrManagerBusy = errors.New("the package manager is busy")

// ErrNotRoot means the daemon cannot drive a package manager from here.
var ErrNotRoot = errors.New("system updates need root; this daemon is not running as root")

// Status is the whole answer to "what about the operating system", as
// the page shows it. The mode and schedule are filled in by the caller
// from the configuration, because those are settings rather than facts
// about the router.
type Status struct {
	Snapshot
	// Manager is the package manager found, e.g. "dnf".
	Manager string `json:"manager,omitempty"`
	// Distro is what /etc/os-release calls this router.
	Distro string `json:"distro,omitempty"`
	// Available says whether updates can be driven from here at all.
	Available bool `json:"available"`
	// Unavailable explains why not, in the words the page shows.
	Unavailable string `json:"unavailable,omitempty"`
	// SecurityCapable is false where the distro has no security-only
	// channel, which is what greys out that choice.
	SecurityCapable bool `json:"securityCapable"`
	// Mode and the two schedules come from the configuration: one for
	// asking what is waiting, one for installing it.
	Mode            string `json:"mode,omitempty"`
	CheckSchedule   string `json:"checkSchedule,omitempty"`
	InstallSchedule string `json:"installSchedule,omitempty"`
	// DefaultMode is what a configuration with no mode means here.
	DefaultMode string `json:"defaultMode,omitempty"`
	// Running is true while a transaction is going.
	Running bool `json:"running"`
	// OwnRepos names the repositories Ostiole added whose updates security
	// mode installs too, because they publish no advisories.
	OwnRepos []string `json:"ownRepos"`
}

// Manager drives the package manager on this router for the API and the
// scheduled cron.
type Manager struct {
	// Driver is the package manager found, nil when there is none.
	Driver Driver
	// Unavailable explains a nil driver, or a router that cannot install.
	Unavailable string
	// Distro is the pretty name from /etc/os-release.
	Distro string
	// Run is how the package manager is run: outside the daemon's
	// sandbox where that is possible, because none of these tools can
	// work with a read-only /var.
	Run   Runner
	State *State
	Log   *slog.Logger

	// unit drives systemd itself — systemctl, journalctl, systemd-run —
	// which works perfectly well from inside the sandbox and must not be
	// wrapped in another transient unit.
	unit transient
	// direct skips the transient unit; see Options.Direct.
	direct bool
	// root is Options.Root, which a job needs whether or not a package
	// manager was found.
	root bool
	// guard is Options.Guard.
	guard []string
	// afterInstall is Options.AfterInstall.
	afterInstall func(context.Context)

	mu      sync.Mutex
	running bool
	// release lets go of the lock that running holds, when it holds one.
	release func()
	// jobs holds the units of the jobs in flight. A job sets this and not
	// running, so the page does not say "Updating" during one.
	jobs map[string]bool
	// rechecking is the reboot re-check at start under way.
	rechecking bool
}

// Options tune New.
type Options struct {
	// PackageManager names the manager instead of looking for one, for a
	// router with two and for tests.
	PackageManager string
	// StateDir is where the snapshot is kept.
	StateDir string
	// Run executes commands; nil uses the real ones.
	Run Runner
	// Root says whether this daemon can actually install. A router that is
	// not root still gets a page, and an explanation on it.
	Root bool
	// Direct runs every package manager command as a child of this
	// process instead of in a transient unit. A test sets it, so that its
	// fake runner sees the command and not systemd-run.
	Direct bool
	// Guard names units whose running blocks an update, a check and a job:
	// another part of Ostiole that removes packages. A unit counts from its
	// start until it has exited, whether it is a oneshot or a plain service.
	Guard []string
	// AfterInstall is called once the packages may have changed: after every
	// install, whatever the mode and the manager, and after Reattach has
	// collected an update that outlived the daemon, with a time limit of its
	// own.
	AfterInstall func(context.Context)
	Log          *slog.Logger
}

// New finds the package manager and reads what is known about it.
func New(o Options) *Manager {
	run := o.Run
	if run == nil {
		run = ExecRunner{}
	}
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	m := &Manager{
		Run:          run,
		State:        NewState(o.StateDir),
		Log:          log,
		Distro:       distroName(),
		unit:         transient{unit: TransientUnit, run: run},
		direct:       o.Direct,
		root:         o.Root,
		guard:        slices.Clone(o.Guard),
		afterInstall: o.AfterInstall,
	}
	// Only root can raise a transient unit, and only a router with systemd
	// has one to raise; everywhere else the command runs as a child and
	// takes the sandbox with it.
	if o.Root && !o.Direct && m.unit.supported() {
		m.Run = hostRunner{inner: run, seq: &cmdSeq}
	}
	driver, err := Detect(o.PackageManager)
	switch {
	case err != nil:
		m.Unavailable = err.Error()
	case !o.Root:
		m.Driver = driver
		m.Unavailable = ErrNotRoot.Error()
	default:
		m.Driver = driver
	}
	// A driver that needs scratch space needs it where the daemon and a
	// transient unit both see the same directory: PrivateTmp means /tmp
	// is not that place.
	if scratch, ok := m.Driver.(scratchUser); ok && o.StateDir != "" {
		m.Driver = scratch.useScratch(o.StateDir)
	}
	return m
}

var cmdSeq atomic.Int64

// scratchUser is a driver that writes somewhere while it works.
type scratchUser interface {
	useScratch(dir string) Driver
}

// Available reports whether this router can be checked and updated.
func (m *Manager) Available() bool { return m.Driver != nil && m.Unavailable == "" }

// Status is what the API returns.
func (m *Manager) Status() Status {
	st := Status{
		Snapshot:    m.State.Snapshot(),
		Distro:      m.Distro,
		Available:   m.Available(),
		Unavailable: m.Unavailable,
		OwnRepos:    ownNames(m.ownIDs()),
	}
	if m.Driver != nil {
		st.Manager = m.Driver.Name()
		st.SecurityCapable = m.Driver.SecurityCapable()
	}
	m.mu.Lock()
	st.Running = m.running
	rechecking := m.rechecking
	m.mu.Unlock()
	// The answer on record may be from before the reboot it asked for.
	if rechecking {
		st.RebootRequired, st.RebootReason = false, ""
	}
	return st
}

// Check asks the package manager what is waiting and records it.
func (m *Manager) Check(ctx context.Context) (Pending, error) {
	if !m.Available() {
		return Pending{}, m.unavailable()
	}
	ctx, cancel := context.WithTimeout(ctx, CheckTimeout)
	defer cancel()
	var pending Pending
	var err error
	if d, ok := m.Driver.(ownRepoDriver); ok {
		pending, err = d.checkOwn(ctx, m.Run, d.ownIDs(addedRepos()))
	} else {
		pending, err = m.Driver.Check(ctx, m.Run)
	}
	now := time.Now()
	if err != nil {
		m.State.Update(func(s *Snapshot) {
			s.LastCheck, s.CheckError = now, err.Error()
		})
		return Pending{}, err
	}
	need, why := m.Driver.RebootRequired(ctx, m.Run)
	m.State.Update(func(s *Snapshot) {
		s.LastCheck, s.CheckError, s.Pending = now, "", pending
		s.RebootRequired, s.RebootReason = need, why
	})
	return pending, nil
}

// CheckNow is Check for a caller that has not claimed the router: the API's
// button. It refuses while an update runs, since a refresh must not read
// the package database under a transaction.
func (m *Manager) CheckNow(ctx context.Context) (Pending, error) {
	if err := m.begin(false); err != nil {
		return Pending{}, err
	}
	defer m.end()
	return m.Check(ctx)
}

// Mode is what a scheduled run may install. It mirrors the update mode
// in the configuration without this package having to know about the
// configuration.
type Mode string

// Modes.
const (
	ModeManual   Mode = "manual"
	ModeSecurity Mode = "security"
	ModeAll      Mode = "all"
	ModeDisabled Mode = "disabled"
)

// Apply installs what is waiting and returns what it did. It blocks
// until the transaction finishes; the API starts it in the background
// with Start instead.
func (m *Manager) Apply(ctx context.Context, security bool, exclude []string) (string, error) {
	if err := m.begin(security); err != nil {
		return "", err
	}
	defer m.end()
	return m.apply(ctx, security, exclude)
}

// apply is Apply for a caller that has already claimed the router.
func (m *Manager) apply(ctx context.Context, security bool, exclude []string) (string, error) {
	// The list is taken fresh: it decides what an apt run names on its
	// command line, and a stale list installs the wrong things.
	pending, err := m.Check(ctx)
	if err != nil {
		return "", err
	}
	return m.install(ctx, security, exclude, pending)
}

// CheckScheduled is the scheduled check: ask what is waiting and record
// it, installing none of it. It claims the router the way an install
// does, because no package manager enjoys being asked a question while it
// is in the middle of a transaction.
func (m *Manager) CheckScheduled(ctx context.Context) (string, error) {
	if err := m.begin(false); err != nil {
		return "", err
	}
	defer m.end()

	pending, err := m.Check(ctx)
	if err != nil {
		return "", err
	}
	return waitingLine(pending), nil
}

// waitingLine is what a check found, in the words both scheduled runs
// report it in.
func waitingLine(p Pending) string {
	line := fmt.Sprintf("%d update(s) waiting, %d of them security fixes", len(p.Packages), p.Security)
	if p.OwnRepo > 0 {
		line += fmt.Sprintf(", %d from repositories Ostiole added", p.OwnRepo)
	}
	return line
}

// RunScheduled is the scheduled cron: always check, then install only
// what the mode allows. Manual still checks, so the page can say what is
// waiting without the router changing under anyone.
func (m *Manager) RunScheduled(ctx context.Context, mode Mode, exclude []string) (string, error) {
	security := mode == ModeSecurity
	if err := m.begin(security); err != nil {
		return "", err
	}
	defer m.end()

	pending, err := m.Check(ctx)
	if err != nil {
		return "", err
	}
	waiting := waitingLine(pending)
	switch {
	case mode == ModeDisabled:
		return waiting + "; this router installs nothing on its own", nil
	case mode == ModeManual:
		return waiting + "; this router installs them by hand", nil
	case len(pending.Packages) == 0:
		return "nothing to install", nil
	case security && pending.Security == 0 && pending.OwnRepo == 0:
		return waiting + "; nothing installed", nil
	}
	return m.install(ctx, security, exclude, pending)
}

// install runs the upgrade and records how it went. A router with
// repositories Ostiole added runs more than one command: the main upgrade,
// then one for each repository whose updates it must not leave to the main
// one. Every command runs, and every output and error is kept.
func (m *Manager) install(ctx context.Context, security bool, exclude []string, pending Pending) (string, error) {
	mode := string(ModeAll)
	if security {
		mode = string(ModeSecurity)
	}
	mainExclude, mainWork := exclude, true
	var own ownRepoDriver
	if d, ok := m.Driver.(ownRepoDriver); ok {
		own = d
		mainExclude = withExcludes(exclude, d.ownExcludes(d.ownIDs(addedRepos())))
		mainWork = d.mainHasWork(security, pending)
	}
	var cmds [][]string
	if argv := m.Driver.UpgradeArgv(security, mainExclude, pending); mainWork && len(argv) > 0 {
		cmds = append(cmds, argv)
	}
	if own != nil {
		cmds = append(cmds, own.OwnRepoArgvs(security, exclude, pending)...)
	}
	if len(cmds) == 0 {
		out := "nothing to install"
		m.record(mode, out, "", nil)
		return out, nil
	}

	out, inv, err := m.runAll(ctx, cmds)
	m.record(mode, out, inv, err)
	if errors.Is(err, ErrUnitUnreadable) || errors.Is(err, ErrManagerBusy) {
		// Whether the transaction ended is not known, or a guarded unit holds
		// the package manager, so nothing runs after it: not the hook, which
		// would restart a service in the middle of it, and not a re-check,
		// which reads its database.
		return out, err
	}
	m.installed(ctx)
	// What is waiting and whether the router wants a reboot have both
	// changed, and the page should not have to be told twice.
	if _, checkErr := m.Check(context.WithoutCancel(ctx)); checkErr != nil {
		m.Log.Debug("could not re-check after an update", "err", checkErr)
	}
	return out, err
}

// afterInstallTimeout bounds the hook, which runs with the router claimed.
const afterInstallTimeout = 2 * time.Minute

// installed runs the AfterInstall hook. It runs whether or not the install
// succeeded, since a failed transaction may still have replaced a binary.
func (m *Manager) installed(ctx context.Context) {
	if m.afterInstall == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterInstallTimeout)
	defer cancel()
	m.afterInstall(ctx)
}

// runAll runs each command in turn, whatever became of the one before, except
// that it stops where systemd cannot be asked about a unit or a guarded unit
// has the package manager, since the next command would meet it still running.
// With more than one command, each output is headed by the command that made
// it.
func (m *Manager) runAll(ctx context.Context, cmds [][]string) (string, string, error) {
	var outs []string
	var errs []error
	var lastInv string
	for _, argv := range cmds {
		out, inv, err := m.run(ctx, argv)
		if inv != "" {
			lastInv = inv
		}
		if len(cmds) > 1 {
			out = "$ " + strings.Join(argv, " ") + "\n" + out
		}
		outs = append(outs, out)
		if err != nil {
			errs = append(errs, err)
		}
		if errors.Is(err, ErrUnitUnreadable) || errors.Is(err, ErrManagerBusy) {
			break
		}
	}
	return strings.Join(outs, "\n\n"), lastInv, errors.Join(errs...)
}

// begin claims the router for one update or check at a time, here and in any
// other process of this router: the lock is held until end.
func (m *Manager) begin(security bool) error {
	if !m.Available() {
		return m.unavailable()
	}
	if security && !m.Driver.SecurityCapable() {
		return errors.New(SecurityUnavailable(m.Driver))
	}
	unlock, err := m.lockFor(ErrBusy)
	if err != nil {
		return err
	}
	guarded := m.guardActive(context.Background())
	updating := m.updateUnitActive(context.Background())
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.running || updating:
		unlock()
		return ErrBusy
	case guarded || len(m.jobs) > 0:
		unlock()
		return ErrManagerBusy
	}
	m.running, m.release = true, unlock
	return nil
}

// end lets go of the router. The lock goes first, so that a claim which finds
// it free also finds running cleared.
func (m *Manager) end() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.release != nil {
		m.release()
		m.release = nil
	}
	m.running = false
}

// Start begins an update in the background and returns once it is
// going, because the browser cannot wait an hour for a distro upgrade.
// The router is claimed before this returns, so the status the caller sends
// back already says an update is running.
func (m *Manager) Start(security bool, exclude []string) error {
	if err := m.begin(security); err != nil {
		return err
	}
	go func() {
		defer m.end()
		defer panics.Recover(m.Log, "system update")
		ctx, cancel := context.WithTimeout(context.Background(), UpgradeTimeout+2*CheckTimeout)
		defer cancel()
		if _, err := m.apply(ctx, security, exclude); err != nil {
			m.Log.Warn("a system update failed", "err", err)
		}
	}()
	return nil
}

// run puts the transaction in a unit of its own where it can outlive the
// daemon, falling back to a plain child where systemd cannot be reached.
func (m *Manager) run(ctx context.Context, argv []string) (string, string, error) {
	if !m.unit.supported() {
		// Not argv[0]: CodeQL taints the whole slice with the request's excludes.
		out, err := runDirect(ctx, m.Run, m.Driver.Name(), argv[1:], UpgradeTimeout)
		return out, "", err
	}
	// begin looked a check ago, which can take minutes.
	if m.guardActive(ctx) {
		return "", "", ErrManagerBusy
	}
	if err := m.unit.start(ctx, argv, UpgradeTimeout); err != nil {
		return "", "", err
	}
	m.Log.Info("system update started", "unit", m.unit.unit, "command", strings.Join(argv, " "))
	return m.collect(context.WithoutCancel(ctx))
}

// collect waits for the transient unit, reads its output and clears it. When
// ctx ends first, or systemd cannot be asked for as long as an upgrade may
// take, the unit is left as it is. A clear that runs out of time leaves it for
// the next start, which clears it again.
func (m *Manager) collect(ctx context.Context) (string, string, error) {
	res, err := m.unit.waitCollected(ctx)
	if err != nil {
		return "", "", err
	}
	octx, cancel := m.unit.afterRun(ctx, true)
	out := m.unit.output(octx, res.Invocation)
	cancel()
	if !res.Known {
		// Somebody stopped the unit, or cleared it, before it was done.
		return out, "", fmt.Errorf("%s ended without a result", m.unit.unit)
	}
	cctx, cancel := m.unit.afterRun(ctx, false)
	m.unit.clear(cctx)
	cancel()
	return out, res.Invocation, res.err()
}

// Reattach picks up a transaction that outlived the daemon, so an update
// that restarted Ostiole still reports how it ended. It returns without
// doing anything when no unit is there, or when another process holds the
// package manager lock and so owns the update.
func (m *Manager) Reattach(ctx context.Context) {
	if !m.unit.supported() {
		return
	}
	// A failed read at start attaches nothing, and the unit still counts as
	// running to begin and to start, which read it themselves.
	st := m.unit.state(ctx)
	if !st.Known {
		return
	}
	// The lock says who owns the unit: a process that holds it while the unit
	// is there started it, and collects it and runs the hook itself. Any other
	// lock error is not that, and the unit is collected without the lock.
	unlock, err := m.lockPackageManager()
	switch {
	case errors.Is(err, errLockHeld):
		m.Log.Info("another process holds the package manager lock and owns the update; leaving it", "unit", m.unit.unit)
		return
	case err != nil:
		m.Log.Debug("could not take the package manager lock to collect an update", "err", err)
	}
	// A shell that held the lock until now may have collected the unit since.
	if st = m.unit.state(ctx); !st.Known {
		if unlock != nil {
			unlock()
		}
		return
	}
	if !st.Active {
		// It finished while we were away: keep the result and tidy up.
		if unlock != nil {
			defer unlock()
		}
		if st.Invocation != "" && st.Invocation == m.State.Snapshot().LastInvocation {
			cctx, cancel := m.unit.afterRun(ctx, false)
			m.unit.clear(cctx)
			cancel()
			return
		}
		octx, cancel := m.unit.afterRun(ctx, true)
		out := m.unit.output(octx, st.Invocation)
		cancel()
		cctx, cancel := m.unit.afterRun(ctx, false)
		m.unit.clear(cctx)
		cancel()
		m.record("", out, st.Invocation, st.err())
		m.installed(ctx)
		return
	}
	// Where the lock was had, it is held until the re-check is in, as an
	// update's is.
	m.mu.Lock()
	m.running, m.release = true, unlock
	m.mu.Unlock()
	m.Log.Info("a system update was still running; reattaching", "unit", m.unit.unit)
	go func() {
		// Held until the re-check is in, as Start does: the page stops
		// polling at the first status that is not running.
		defer m.end()
		defer panics.Recover(m.Log, "system update")
		out, inv, err := m.collect(ctx)
		switch {
		case err != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()):
			// The daemon is stopping again: the update goes on in its unit
			// and the next daemon picks it up.
			return
		case errors.Is(err, ErrUnitUnreadable):
			// Whether it ended is not known, so nothing runs after it.
			m.record("", "", "", err)
			return
		}
		m.record("", out, inv, err)
		m.installed(ctx)
		if _, checkErr := m.Check(ctx); checkErr != nil {
			m.Log.Debug("could not re-check after an update", "err", checkErr)
		}
	}()
}

// RecheckReboot asks again whether the router wants a reboot when the last
// answer said so. The daemon starting may follow the reboot it wanted, and
// the answer on record would otherwise stand until the next check.
func (m *Manager) RecheckReboot(ctx context.Context) {
	if !m.Available() || !m.State.Snapshot().RebootRequired {
		return
	}
	m.mu.Lock()
	running := m.running
	m.rechecking = !running
	m.mu.Unlock()
	if running {
		// The re-check after the update answers it.
		return
	}
	go func() {
		defer panics.Recover(m.Log, "system update")
		defer func() {
			m.mu.Lock()
			m.rechecking = false
			m.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(ctx, CheckTimeout)
		defer cancel()
		need, why := m.Driver.RebootRequired(ctx, m.Run)
		m.State.Update(func(s *Snapshot) {
			s.RebootRequired, s.RebootReason = need, why
		})
	}()
}

// Reboot restarts the router. It is the one button on this page that is
// worse to press by accident than to forget.
func (m *Manager) Reboot(ctx context.Context) error {
	if _, err := m.Run.Run(ctx, "systemctl", "reboot"); err != nil {
		return err
	}
	return nil
}

func (m *Manager) record(mode, output, invocation string, err error) {
	m.State.Update(func(s *Snapshot) {
		s.LastRun = time.Now()
		if mode != "" {
			s.LastMode = mode
		}
		s.LastOutput = output
		s.LastInvocation = invocation
		s.LastError = ""
		if err != nil {
			s.LastError = err.Error()
		}
	})
}

func (m *Manager) unavailable() error {
	if m.Unavailable != "" {
		return errors.New(m.Unavailable)
	}
	return ErrNoManager
}

// osRelease is where the distro names itself.
var osRelease = "/etc/os-release"

// distroName reads PRETTY_NAME, so the page can say "Rocky Linux 10.0"
// rather than only "dnf".
func distroName() string {
	raw, err := os.ReadFile(osRelease)
	if err != nil {
		return ""
	}
	fields := map[string]string{}
	for _, line := range lines(raw) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		fields[key] = strings.Trim(value, `"'`)
	}
	if name := fields["PRETTY_NAME"]; name != "" {
		return name
	}
	return strings.TrimSpace(fields["NAME"] + " " + fields["VERSION_ID"])
}

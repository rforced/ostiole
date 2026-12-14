// Package engine applies configuration to the kernel with a commit-confirmed
// safety net: an apply is provisional until confirmed, and reverts to the
// previous ruleset automatically when the confirmation window expires.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/journald"
	"ostiole/internal/logging"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/notify"
	"ostiole/internal/sshd"
	"ostiole/internal/store"
	"ostiole/internal/sysctl"
	"ostiole/internal/timezone"
)

// Errors returned by the engine.
var (
	ErrPending        = errors.New("an apply is awaiting confirmation; confirm or revert it first")
	ErrNothingPending = errors.New("no apply is awaiting confirmation")
	ErrStale          = errors.New("the configuration changed since this draft was read")
	ErrNoRuleset      = errors.New("no confirmed ruleset to load")
	// ErrUnknownInterface says the name is not in the running configuration.
	ErrUnknownInterface = errors.New("interface is not in the configuration")
	// ErrNotDynamic says the interface holds no lease to renew.
	ErrNotDynamic = errors.New("interface has no dynamic addressing")
	// ErrNoNetwork says no backend manages the interfaces here.
	ErrNoNetwork = errors.New("network management is not enabled")
	// ErrUndone says the apply being confirmed was undone first.
	ErrUndone = errors.New("the apply was undone before it was confirmed")
)

// applyTimeout bounds the part of an apply that changes the router. It is
// not the caller's to cut short, so something has to.
const applyTimeout = 5 * time.Minute

// fallbackSSHTimeout bounds how long building a fallback ruleset waits for
// sshd to report its listening ports.
const fallbackSSHTimeout = 2 * time.Second

// Engine coordinates the store and the nft runner. One Engine per process
// holds the pending state in memory; the record in the store keeps another
// process from applying over it and lets the daemon undo it within seconds.
type Engine struct {
	store  *store.Store
	nft    nft.Runner
	net    network.Backend  // nil when network management is disabled
	svc    network.Backend  // dnsmasq services; nil when not managed
	shape  network.Backend  // traffic shaping; nil when not managed
	sysctl sysctl.Applier   // nil in tests without a kernel
	clock  timezone.Applier // sets the router's zone; nil leaves it alone
	// journal bounds the system journal; nil leaves it alone.
	journal journald.Applier
	// logging caps what each daemon writes; nil leaves them alone.
	logging logging.Applier
	// ssh sets sshd's password logins and reads its ports for a
	// fallback; nil leaves both alone.
	ssh        sshd.Applier
	sshTimeout time.Duration
	// feeds supplies the contents of aliases fetched from a URL or a
	// country list; nil renders them empty.
	feeds  FeedSource
	log    *slog.Logger
	revert time.Duration // time budget for putting the previous state back
	// defaultPorts are what the fallback ruleset opens when there is no
	// configuration to read the management ports from.
	defaultPorts []uint16
	// alive reports whether a PID with start time is a live owner process.
	alive func(pid int, start uint64) bool
	// removeRecord removes the pending record; nil removes store.PendingFile.
	removeRecord func() error
	// watchNow returns the current time for Watch; nil uses time.Now.
	watchNow func() time.Time
	// watchWait sleeps d or until ctx ends for Watch; nil uses time.NewTimer.
	watchWait func(ctx context.Context, d time.Duration) bool
	// notifier hears of an apply undone because nobody confirmed it; nil
	// tells nobody.
	notifier Notifier
	// audit keeps who applied, confirmed and reverted; nil keeps nothing.
	audit *audit.Log
	// MemTotal is the router's memory in bytes, which the logs' settings
	// must fit; nil or 0 refuses nothing.
	MemTotal func() uint64

	mu      sync.Mutex
	pending *pendingApply
	// pendingRef mirrors pending for Glance, which reads it without mu.
	// setPending is the only writer.
	pendingRef atomic.Pointer[pendingApply]
	// expiry is how the last window to run out ended: nil once undone, or
	// ErrUndone when another apply took over.
	expiry error
	// recovered is set when Recover undid an apply, until the next commit.
	recovered *Recovered
	// unrecovered is the last failed undo of an unconfirmed apply.
	unrecovered *Unrecovered
	// sshErr is why sshd does not do what the last apply or revert asked of
	// it, for the dashboard.
	sshErr string
	// sysctlErr is what the last apply or hourly check could not write
	// into the kernel, for the dashboard.
	sysctlErr string
	// retimed is the offset Retime last loaded the ruleset at, until the
	// next load: were the offset not to be noted, it would load again
	// every hour.
	retimed atomic.Pointer[int]
	// kernelErr is why the kernel last refused the offset, so that it is
	// logged once rather than at every look.
	kernelErr atomic.Pointer[string]
	// copyReadErr and configReadErr deduplicate Warn logs from activeConfig and Confirmed.
	copyReadErr   atomic.Pointer[string]
	configReadErr atomic.Pointer[string]
	// retimeSkipWarned deduplicates the unapplied no-copy Retime skip warning.
	retimeSkipWarned string
	// drifted is what an apply would change, as last worked out.
	drifted *driftState
	// refused holds, by backend, the render it last refused to follow, so
	// that the same files are not tried again.
	refused map[string]network.Files
	// onCommit is told after each commit and each settled record.
	onCommit func()
	// onRestore is told after an undo has loaded the previous ruleset.
	onRestore func()
	// applying counts the calls that make, confirm or undo an apply, each of
	// which holds mu for as long as it takes. It is only set while mu is held.
	applying atomic.Int32

	// applied.json is not in CommitStamp, so a write that changes only it must call invalidateUnapplied.
	unappliedMu    sync.Mutex
	unappliedStamp string
	unappliedVal   *UnappliedStatus
	unappliedOK    bool
	// readUnapplied replaces readStoreUnapplied in tests.
	readUnapplied func() (*UnappliedStatus, error)
}

// setPending sets the apply awaiting its confirm, with mu held. Glance reads
// its configuration without mu, which is never replaced once the apply is
// made.
func (e *Engine) setPending(p *pendingApply) {
	e.pending = p
	e.pendingRef.Store(p)
}

type pendingApply struct {
	id                 string
	cfg                *model.Config
	plan               *Plan
	previous           string
	previousCfg        *model.Config
	skipHost           bool
	foreignRollback    bool
	noFirewallRollback bool
	previousNet        network.Files
	previousSvc        network.Files
	previousShape      network.Files
	// previousKernel is the conntrack ceiling before the apply, when it
	// could be read.
	previousKernel *sysctl.Settings
	since          time.Time
	recordSince    time.Time
	baseStamp      string
	deadline       time.Time
	timer          *time.Timer
	// by is who applied it.
	by audit.Actor
	// tag is the caller's name for it.
	tag string
}

// rollbackPlan is what begin decides an undo of this apply puts back.
type rollbackPlan struct {
	ruleset            string
	cfg                *model.Config
	skipHost           bool
	foreign            bool
	storeUnapplied     bool
	noFirewallRollback bool
}

// New returns an engine over st and runner. net may be nil to leave
// network configuration alone (firewall only).
func New(st *store.Store, runner nft.Runner, net network.Backend, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	// A minute to put things back: restoring services restarts daemons,
	// and the proxy alone may take fifteen seconds to settle.
	return &Engine{
		store: st, nft: runner, net: net, log: log, revert: time.Minute, sshTimeout: fallbackSSHTimeout,
		defaultPorts: []uint16{model.DefaultWebPort, model.DefaultSSHPort}, alive: ownerAlive,
	}
}

// WithAudit has applies, confirms and reverts recorded in l, and who
// made them.
func (e *Engine) WithAudit(l *audit.Log) *Engine {
	e.audit = l
	return e
}

// Notifier is told what the engine did that nobody asked it to.
type Notifier interface {
	Notify(notify.Event)
}

// WithNotifier has n told when an apply's window runs out.
func (e *Engine) WithNotifier(n Notifier) *Engine {
	e.notifier = n
	return e
}

// WithDefaultPorts sets the management ports the fallback ruleset opens
// when no configuration names them: where the daemon really listens.
func (e *Engine) WithDefaultPorts(ports ...uint16) *Engine {
	e.defaultPorts = ports
	return e
}

// WithServices adds the DHCP/DNS backend, applied after the network and
// reverted with it.
func (e *Engine) WithServices(b network.Backend) *Engine {
	e.svc = b
	return e
}

// WithShaping adds the traffic shaping backend. It goes last, because the
// queues hang off links that the network and the dialled sessions have to
// have brought up first, and it is inside the confirmation window like
// everything else: a line told it runs at 8 kbit/s is a line nobody can
// reach the UI over.
func (e *Engine) WithShaping(b network.Backend) *Engine {
	e.shape = b
	return e
}

// Preflighter is a backend that can refuse a plan before anything has
// been applied. Shaping uses it to say that the command it drives is not
// installed, and Tailscale that its daemon is not on the router, which is
// better learned now than after the configuration has been saved and the
// work has quietly not happened.
type Preflighter interface {
	Preflight(ctx context.Context, files network.Files) error
}

// Committer is a services backend that is told when an apply was committed:
// by a confirm, or at once when it had no window. before is what the backend
// held when that apply began, after what the apply gave it. It is never
// called for an apply that is pending, reverted, expired, failed or undone,
// nor for a configuration saved without an apply. Declared like Preflighter:
// the bundle satisfies it without importing the engine.
type Committer interface {
	Committed(before, after network.Files, c network.Commit) error
}

// OnCommit sets a function the engine calls after each commit and each
// settled record, outside the store's lock. It runs with the engine's own
// lock held, so it must only signal. The daemon passes the runner's Wake.
func (e *Engine) OnCommit(fn func()) *Engine {
	e.onCommit = fn
	return e
}

func (e *Engine) wake() {
	if e.onCommit != nil {
		e.onCommit()
	}
}

// FeedSource supplies the entries of aliases that are fetched rather than
// written out, as cfg asks for them.
type FeedSource interface {
	For(cfg *model.Config) map[string][]string
}

// WithFeeds supplies fetched alias contents to every render.
func (e *Engine) WithFeeds(f FeedSource) *Engine {
	e.feeds = f
	return e
}

// FeedEntries is what the renderer is given for cfg's fetched aliases.
func (e *Engine) FeedEntries(cfg *model.Config) map[string][]string {
	if e.feeds == nil {
		return nil
	}
	return e.feeds.For(cfg)
}

// WithSysctl makes every apply and load also turn on router kernel
// settings (IP forwarding and friends).
func (e *Engine) WithSysctl(a sysctl.Applier) *Engine {
	e.sysctl = a
	return e
}

// applySysctl turns on the router settings and, where the configuration
// asks for one, the ceiling on tracked connections. It runs after the
// ruleset has been loaded: the ruleset is what pulls in nf_conntrack, so
// that is the first moment the ceiling can be written at all. before is
// what the kernel had ahead of an apply being undone: a ceiling the kernel
// was left to choose goes back to what it chose, since nothing else would
// lower one the apply raised. The idle time of a connection has a default
// of its own, so it follows the configuration, or the default without one,
// as the hourly heal holds it. Undoing an apply that leaves no
// configuration puts back the pickup rule the kernel had.
func (e *Engine) applySysctl(cfg *model.Config, before *sysctl.Settings) {
	if e.sysctl == nil {
		return
	}
	s := KernelSettings(cfg)
	if before != nil {
		if s.ConntrackMax == 0 {
			s.ConntrackMax, s.ConntrackBuckets = before.ConntrackMax, before.ConntrackBuckets
		}
		if cfg == nil {
			s.TCPLoose = before.TCPLoose
		}
	}
	err := e.sysctl.Apply(s)
	e.noteSysctl(err)
	if err != nil {
		e.log.Warn("could not set router sysctls; forwarding may not work", "err", err)
	}
}

// HealSysctl puts back the kernel settings something else moved since the
// start or the last apply wrote them, and says which. While they hold it
// writes nothing. A configuration it cannot read heals nothing, rather
// than take the router for an unconfigured one. It holds the apply lock
// and the store's, so a ceiling an apply is changing is not taken for one
// that moved.
func (e *Engine) HealSysctl() ([]sysctl.Drift, error) {
	h, ok := e.sysctl.(sysctl.Healer)
	if !ok {
		return nil, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	unlock, err := e.store.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	var s sysctl.Settings
	if e.pending != nil {
		s = KernelSettings(e.pending.cfg)
	} else {
		r, err := e.readRecord()
		if err != nil {
			return nil, err
		}
		if r != nil && !e.committed(r) {
			return nil, nil
		}
		cfg, _, _, _, err := e.activeConfig()
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		s = KernelSettings(cfg)
	}
	moved, err := h.Heal(s)
	e.noteSysctl(err)
	return moved, err
}

// KernelSettings is what cfg asks of the kernel. With none the router is
// not configured, which leaves picking up TCP connections midway as the
// kernel has it.
func KernelSettings(cfg *model.Config) sysctl.Settings {
	if cfg == nil {
		return sysctl.Settings{}
	}
	return sysctl.Settings{
		ConntrackMax:   cfg.System.ConntrackMax,
		TCPEstablished: cfg.System.ConntrackTCPEstablished,
		Configured:     true,
	}
}

// noteSysctl keeps what the kernel refused for the dashboard, on one line.
func (e *Engine) noteSysctl(err error) {
	e.sysctlErr = ""
	if err != nil {
		e.sysctlErr = strings.ReplaceAll(err.Error(), "\n", "; ")
	}
}

// system is the part of a configuration the router's own settings come
// from. With nothing confirmed yet they are the defaults.
func system(cfg *model.Config) model.System {
	if cfg == nil {
		return model.System{}
	}
	return cfg.System
}

// applyHost sets the router's own settings from cfg: the kernel's, the
// clock's zone, the journal, the log levels and sshd. before is the
// conntrack ceiling to put back where cfg leaves it to the kernel.
func (e *Engine) applyHost(ctx context.Context, cfg *model.Config, before *sysctl.Settings) {
	e.applySysctl(cfg, before)
	e.applyTimezone(ctx, cfg)
	e.applyJournal(ctx, cfg)
	e.applyLogging(ctx, cfg)
	e.applySSH(ctx, cfg)
}

// WithTimezone makes every apply set the router's clock to the zone in the
// configuration.
func (e *Engine) WithTimezone(a timezone.Applier) *Engine {
	e.clock = a
	return e
}

// WithJournal makes every apply bound the router's system journal to the
// ceiling in the configuration.
func (e *Engine) WithJournal(a journald.Applier) *Engine {
	e.journal = a
	return e
}

// WithLogging makes every apply cap what the daemons Ostiole runs write
// to the journal.
func (e *Engine) WithLogging(a logging.Applier) *Engine {
	e.logging = a
	return e
}

// applyLogging writes the per-unit level caps.
func (e *Engine) applyLogging(ctx context.Context, cfg *model.Config) {
	if e.logging == nil {
		return
	}
	level := system(cfg).Logging.EffectiveLevel()
	if err := e.logging.Apply(ctx, level); err != nil {
		e.log.Warn("could not cap what the daemons log; they write as much as they did before",
			"level", level, "err", err)
	}
}

// WithSSH makes every apply set whether sshd accepts a password.
func (e *Engine) WithSSH(a sshd.Applier) *Engine {
	e.ssh = a
	return e
}

// applySSH writes sshd's drop-in. With nothing confirmed yet there is no
// setting to hold sshd to, so the drop-in goes and sshd takes its own.
func (e *Engine) applySSH(ctx context.Context, cfg *model.Config) {
	if e.ssh == nil {
		return
	}
	passwords := cfg == nil || cfg.System.Management.SSHPasswords
	e.sshErr = ""
	if err := e.ssh.Apply(ctx, passwords); err != nil {
		e.sshErr = err.Error()
		e.log.Warn("could not set how sshd lets people in",
			"passwords", passwords, "err", err)
	}
}

// applyJournal writes the journal ceiling.
func (e *Engine) applyJournal(ctx context.Context, cfg *model.Config) {
	if e.journal == nil {
		return
	}
	log := system(cfg).Logging
	if err := e.journal.Apply(ctx, log.MaxUse(), log.Retention()); err != nil {
		e.log.Warn("could not bound the system journal; it keeps what journald's own defaults allow",
			"gb", log.MaxUse(), "days", log.Retention(), "err", err)
	}
}

// applyTimezone puts the router in the configured zone. A new zone moves
// the offset nft read the schedules of the ruleset in at, which retime
// sees to.
func (e *Engine) applyTimezone(ctx context.Context, cfg *model.Config) {
	if e.clock == nil {
		return
	}
	zone := system(cfg).Zone()
	if err := e.clock.Apply(ctx, zone); err != nil {
		e.log.Warn("could not set the router's timezone; its clock still reads in the old one",
			"zone", zone, "err", err)
	}
}

// Plan is everything rendered from a configuration.
type Plan struct {
	Ruleset  string        `json:"ruleset"`
	Network  network.Files `json:"network,omitempty"`
	Services network.Files `json:"services,omitempty"`
	Shaping  network.Files `json:"shaping,omitempty"`
}

// Store exposes the underlying store for read-only callers.
func (e *Engine) Store() *store.Store { return e.store }

// Check validates cfg, refuses logs the router's memory cannot hold,
// renders the ruleset and network units, and has nft dry-run the ruleset.
func (e *Engine) Check(ctx context.Context, cfg *model.Config) (*Plan, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if issues := e.budget().Check(cfg); len(issues) > 0 {
		return nil, &model.ValidationError{Issues: issues}
	}
	ruleset, err := nft.RenderWithFeeds(cfg, e.FeedEntries(cfg))
	if err != nil {
		return nil, err
	}
	plan := &Plan{Ruleset: ruleset}
	if e.net != nil {
		files, err := e.net.Render(cfg)
		if err != nil {
			return nil, fmt.Errorf("network: %w", err)
		}
		plan.Network = files
	}
	if e.svc != nil {
		files, err := e.svc.Render(cfg)
		if err != nil {
			return nil, fmt.Errorf("services: %w", err)
		}
		plan.Services = files
		if p, ok := e.svc.(Preflighter); ok {
			if err := p.Preflight(ctx, files); err != nil {
				return nil, preflightErr(ctx, "services", err)
			}
		}
	}
	if e.shape != nil {
		files, err := e.shape.Render(cfg)
		if err != nil {
			return nil, fmt.Errorf("shaping: %w", err)
		}
		plan.Shaping = files
		if p, ok := e.shape.(Preflighter); ok {
			if err := p.Preflight(ctx, files); err != nil {
				return nil, preflightErr(ctx, "shaping", err)
			}
		}
	}
	if err := e.nft.Check(ctx, ruleset); err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}
	return plan, nil
}

// preflightErr is what a failed preflight says. A caller that has gone
// makes a probe fail, as `systemctl cat` does when it is killed, and
// "not on this router" would send the reader after a package that is
// there, so the cancellation is the answer then.
func preflightErr(ctx context.Context, what string, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	return fmt.Errorf("%s: %w", what, err)
}

// budget is the router's memory as the logs see it, unknown without
// MemTotal.
func (e *Engine) budget() model.MemoryBudget {
	if e.MemTotal == nil {
		return model.MemoryBudget{}
	}
	n := e.MemTotal()
	if n > math.MaxInt64 {
		return model.MemoryBudget{Total: math.MaxInt64}
	}
	return model.MemoryBudget{Total: int64(n)}
}

// ApplyOptions tunes Apply.
type ApplyOptions struct {
	// ConfirmTimeout is how long to wait for Confirm before reverting.
	// Zero commits immediately with no safety window.
	ConfirmTimeout time.Duration
	// Base is the store's sum of the configuration the draft was read
	// from; an apply over a different one fails with ErrStale. Empty
	// skips the check.
	Base string
	// By is who asked for the apply.
	By audit.Actor
	// Tag is the caller's own name for the apply, which Status repeats
	// while it awaits confirmation. A browser that lost the reply reads
	// it there to learn whether its apply was made.
	Tag string
}

// ApplyResult describes what Apply did.
type ApplyResult struct {
	Plan
	Pending            bool            `json:"pending"`
	Deadline           time.Time       `json:"deadline,omitzero"`
	Archived           *store.Revision `json:"archived,omitempty"`
	StoreUnapplied     bool            `json:"storeUnapplied,omitempty"`
	NoFirewallRollback bool            `json:"noFirewallRollback,omitempty"`
}

// Apply loads cfg into the kernel and, when a network backend is present,
// installs the network units. With a confirm timeout the change stays
// provisional until Confirm; otherwise it is committed to the store at once.
//
// The caller's context bounds the check, and an apply whose caller has
// gone by then changes nothing. Once the router is being changed, the apply
// finishes or goes back to where it started whatever the caller does: a
// browser tab closed halfway must not leave half a configuration.
func (e *Engine) Apply(ctx context.Context, cfg *model.Config, opts ApplyOptions) (*ApplyResult, error) {
	defer e.working()()
	if e.pending != nil {
		return nil, ErrPending
	}

	plan, err := e.Check(ctx, cfg)
	if err != nil {
		return nil, err
	}
	// Nothing has changed yet. A caller that has gone since the check
	// leaves the router as it is; once the ruleset goes in, the apply
	// finishes.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rec, base, baseStamp, rb, err := e.begin(ctx, cfg, opts.Base, opts.By)
	if err != nil {
		return nil, err
	}
	// begin looks as well, so this is only for a caller that leaves in the
	// instant after the record is written, when only the record has been.
	if err := ctx.Err(); err != nil {
		e.keep(base)
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()

	if err := e.load(ctx, cfg, plan.Ruleset); err != nil {
		// One transaction, so nothing changed.
		e.keep(base)
		return nil, err
	}
	e.applyHost(ctx, cfg, nil)
	e.retime(ctx, cfg, plan.Ruleset)
	rollback := &pendingApply{
		id: rec.ID, previous: rb.ruleset, previousCfg: rb.cfg,
		skipHost: rb.skipHost, foreignRollback: rb.foreign, noFirewallRollback: rb.noFirewallRollback,
		previousNet: rec.Network, previousSvc: rec.Services, previousShape: rec.Shaping,
		previousKernel: rec.Kernel, baseStamp: baseStamp,
	}
	if e.net != nil {
		// The units were written and networkd told before the failure,
		// so the previous ones go back too, or the router would run a
		// network nobody confirmed.
		if err := e.net.Apply(ctx, plan.Network); err != nil {
			return nil, e.rollbackApply(ctx, rollback, "network apply", "firewall and network", err)
		}
	}
	if e.svc != nil {
		if err := e.svc.Apply(ctx, plan.Services); err != nil {
			return nil, e.rollbackApply(ctx, rollback, "services apply", "firewall and network", err)
		}
	}
	// Shaping comes last: its queues hang off links that the network and
	// the dialled sessions have only just brought up.
	if e.shape != nil {
		if err := e.shape.Apply(ctx, plan.Shaping); err != nil {
			return nil, e.rollbackApply(ctx, rollback, "traffic shaping", "everything else", err)
		}
	}
	e.log.Info("configuration applied", "rules", len(cfg.Rules), "networkUnits", len(plan.Network), "confirmTimeout", opts.ConfirmTimeout)

	if opts.ConfirmTimeout <= 0 {
		archived, told, err := e.commit(ctx, cfg, plan, rollback, store.Author{By: opts.By})
		if err != nil {
			if errors.Is(err, ErrUndone) {
				return nil, err
			}
			// The record stays, so the daemon undoes it within seconds, as a
			// reboot does the firewall.
			return nil, fmt.Errorf("the apply was confirmed but could not be saved, so the daemon undoes it: %w", err)
		}
		e.audit.Add(audit.Event{Action: audit.Apply, By: opts.By, Detail: told})
		return &ApplyResult{Plan: *plan, Archived: archived}, nil
	}

	now := time.Now()
	p := &pendingApply{
		id:                 rec.ID,
		cfg:                cfg,
		plan:               plan,
		previous:           rb.ruleset,
		previousCfg:        rb.cfg,
		skipHost:           rb.skipHost,
		foreignRollback:    rb.foreign,
		noFirewallRollback: rb.noFirewallRollback,
		previousNet:        rec.Network,
		previousSvc:        rec.Services,
		previousShape:      rec.Shaping,
		previousKernel:     rec.Kernel,
		since:              now,
		recordSince:        rec.Since,
		baseStamp:          baseStamp,
		deadline:           now.Add(opts.ConfirmTimeout),
		by:                 opts.By,
		tag:                opts.Tag,
	}
	id := p.id
	p.timer = time.AfterFunc(opts.ConfirmTimeout, func() { e.expire(id) })
	e.setPending(p)
	e.expiry = nil
	e.audit.Add(audit.Event{Action: audit.Apply, By: opts.By, Detail: audit.Seconds(opts.ConfirmTimeout)})
	return &ApplyResult{
		Plan:               *plan,
		Pending:            true,
		Deadline:           p.deadline,
		StoreUnapplied:     rb.storeUnapplied,
		NoFirewallRollback: rb.noFirewallRollback,
	}, nil
}

// begin writes the record of an apply before it changes anything. It takes
// the store lock so that two processes cannot both find no record and both
// apply. It returns the record, and the one an unfinished earlier apply
// left, whose "before" this apply inherits. A caller that left while it
// waited for the lock, or while the snapshots were taken, has nothing
// written for it: ctx is looked at once the lock is held and again just
// before the record goes down.
func (e *Engine) begin(ctx context.Context, cfg *model.Config, from string, by audit.Actor) (rec, base *record, stamp string, rb rollbackPlan, err error) {
	unlock, err := e.store.Lock()
	if err != nil {
		return nil, nil, "", rollbackPlan{}, err
	}
	var settled bool
	defer func() {
		unlock()
		if settled {
			e.wake()
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, nil, "", rollbackPlan{}, err
	}
	if base, settled, err = e.leftover(); err != nil {
		return nil, nil, "", rollbackPlan{}, err
	}
	if err = e.fresh(from); err != nil {
		return nil, nil, "", rollbackPlan{}, err
	}
	_, unapplied, uerr := e.storeUnapplied()
	trustStore := !unapplied && uerr == nil
	rb.storeUnapplied = unapplied || uerr != nil

	_, _, start, _ := procStat(os.Getpid())
	rec = &record{ID: newID(), PID: os.Getpid(), Boot: bootID(), Start: start, Since: time.Now(), Config: digest(cfg), By: by}
	if base != nil {
		rec.Network, rec.Services, rec.Shaping, rec.Kernel, rec.RollbackSum = base.Network, base.Services, base.Shaping, base.Kernel, base.RollbackSum
		if base.RollbackSum != "" {
			prevCfg, skipHost, foreign, rs, err := e.loadRollback(base.RollbackSum)
			if err != nil {
				return nil, nil, "", rollbackPlan{}, err
			}
			rb.ruleset = rs
			rb.cfg = prevCfg
			rb.skipHost = skipHost
			rb.foreign = foreign
		} else {
			rs, err := e.previousRuleset(ctx)
			if err != nil {
				return nil, nil, "", rollbackPlan{}, fmt.Errorf("load previous ruleset: %w", err)
			}
			rb.ruleset = rs
			rb.noFirewallRollback = !trustStore && e.store.Exists()
		}
	} else {
		switch {
		case !e.store.Exists():
			rs, err := e.previousRuleset(ctx)
			if err != nil {
				return nil, nil, "", rollbackPlan{}, fmt.Errorf("load previous ruleset: %w", err)
			}
			rb.ruleset = rs
		case trustStore:
			storeCfg, sum, err := e.store.LoadSum()
			if err != nil {
				return nil, nil, "", rollbackPlan{}, fmt.Errorf("load saved configuration: %w", err)
			}
			// Guard against a hand edit landing between storeUnapplied and LoadSum.
			a, err := e.store.Applied()
			if err != nil {
				return nil, nil, "", rollbackPlan{}, err
			}
			if (a != nil && (a.Unapplied || a.Outside || a.Sum != sum)) || (a == nil && errors.Is(e.store.RulesetMatchesConfig(), store.ErrStaleRuleset)) {
				e.invalidateUnapplied()
				return nil, nil, "", rollbackPlan{}, ErrStale
			}
			// LoadRuleset, not LoadRulesetFor: an un-noted ruleset (the
			// install's bootstrap) is what runs and what an undo goes back to.
			rs, err := e.store.LoadRuleset()
			switch {
			case errors.Is(err, store.ErrNotFound):
				ports := e.fallbackPorts(ctx)
				if p := storeCfg.System.Management.SSHPort; p != 0 {
					ports = append(ports, p)
				}
				rs = nft.Fallback(nil, ports)
			case errors.Is(err, store.ErrStaleRuleset):
				rs, err = nft.RenderWithFeeds(storeCfg, e.FeedEntries(storeCfg))
				if err != nil {
					return nil, nil, "", rollbackPlan{}, fmt.Errorf("render previous ruleset: %w", err)
				}
			case err != nil:
				return nil, nil, "", rollbackPlan{}, fmt.Errorf("load previous ruleset: %w", err)
			}
			rec.RollbackSum = sum
			rb.ruleset = rs
			rb.cfg = storeCfg
		default:
			if confCfg, confSum, err := e.store.LoadConfirmed(); err == nil {
				rs, err := nft.RenderWithFeeds(confCfg, e.FeedEntries(confCfg))
				if err != nil {
					return nil, nil, "", rollbackPlan{}, fmt.Errorf("render confirmed ruleset: %w", err)
				}
				rec.RollbackSum = confSum
				rb.ruleset = rs
				rb.cfg = confCfg
				rb.foreign = true
			} else {
				rs, err := e.previousRuleset(ctx)
				if err != nil {
					return nil, nil, "", rollbackPlan{}, fmt.Errorf("load previous ruleset: %w", err)
				}
				rb.ruleset = rs
				rb.noFirewallRollback = true
			}
		}
	}
	if err := e.snapshot(rec); err != nil {
		return nil, nil, "", rollbackPlan{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, "", rollbackPlan{}, err
	}
	if err := e.writeRecord(rec); err != nil {
		return nil, nil, "", rollbackPlan{}, fmt.Errorf("record the apply before making it: %w", err)
	}
	return rec, base, e.store.CommitStamp(), rb, nil
}

// SeedConfirmed refreshes ConfirmedFile under the store's lock when the store
// reads committed and the copy is missing or differs from config.json.
func (e *Engine) SeedConfirmed() error {
	unlock, err := e.store.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	return e.store.RefreshConfirmed()
}

func (e *Engine) invalidateUnapplied() {
	e.unappliedMu.Lock()
	e.unappliedOK = false
	e.unappliedMu.Unlock()
}

func (e *Engine) storeUnapplied() (*UnappliedStatus, bool, error) {
	stamp := e.store.CommitStamp()
	e.unappliedMu.Lock()
	if e.unappliedOK && e.unappliedStamp == stamp {
		v := e.unappliedVal
		e.unappliedMu.Unlock()
		if v == nil {
			return nil, false, nil
		}
		cp := *v
		return &cp, true, nil
	}
	e.unappliedMu.Unlock()

	read := e.readUnapplied
	if read == nil {
		read = e.readStoreUnapplied
	}
	st, err := read()
	if err != nil {
		return nil, false, err
	}
	e.unappliedMu.Lock()
	if e.store.CommitStamp() == stamp {
		e.unappliedStamp = stamp
		e.unappliedVal = st
		e.unappliedOK = true
	}
	e.unappliedMu.Unlock()
	if st == nil {
		return nil, false, nil
	}
	cp := *st
	return &cp, true, nil
}

func (e *Engine) readStoreUnapplied() (*UnappliedStatus, error) {
	a, err := e.store.Applied()
	if err != nil {
		return nil, err
	}
	if a != nil {
		if a.Unapplied {
			return &UnappliedStatus{Reason: "init", Time: a.Time}, nil
		}
		if a.Outside {
			return &UnappliedStatus{Reason: "outside", Time: a.Time}, nil
		}
		return nil, nil
	}
	info, err := os.Stat(filepath.Join(e.store.Dir, store.ConfigFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := e.store.RulesetMatchesConfig(); errors.Is(err, store.ErrStaleRuleset) {
		return &UnappliedStatus{Reason: "outside", Time: info.ModTime().UTC()}, nil
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	return nil, nil
}

func (e *Engine) unappliedAuditNote() string {
	if _, unapplied, err := e.storeUnapplied(); unapplied || err != nil {
		return audit.UnappliedNote
	}
	return ""
}

func (e *Engine) loadRollback(sum string) (cfg *model.Config, skipHost, foreign bool, ruleset string, err error) {
	if rs, err := e.store.LoadRulesetFor(sum); err == nil {
		if storeCfg, storeSum, err := e.store.LoadSum(); err == nil && storeSum == sum {
			return storeCfg, false, false, rs, nil
		}
		if confCfg, err := e.store.LoadConfirmedFor(sum); err == nil {
			return confCfg, false, true, rs, nil
		}
		return nil, true, true, rs, nil
	}
	if storeCfg, storeSum, err := e.store.LoadSum(); err == nil && storeSum == sum {
		rendered, err := nft.RenderWithFeeds(storeCfg, e.FeedEntries(storeCfg))
		if err != nil {
			return nil, false, false, "", fmt.Errorf("render rollback ruleset: %w", err)
		}
		return storeCfg, false, false, rendered, nil
	}
	if confCfg, err := e.store.LoadConfirmedFor(sum); err == nil {
		rendered, err := nft.RenderWithFeeds(confCfg, e.FeedEntries(confCfg))
		if err != nil {
			return nil, false, false, "", fmt.Errorf("render rollback ruleset: %w", err)
		}
		return confCfg, false, true, rendered, nil
	}
	return nil, false, false, "", errors.New("cannot undo apply: the configuration it rolled back to is no longer in the store or confirmed copy (remove pending.json to keep the current state and apply a valid configuration)")
}

// fresh refuses a draft read from another configuration than the saved one.
func (e *Engine) fresh(from string) error {
	if from == "" {
		return nil
	}
	sum, err := e.store.Sum()
	if err != nil {
		return err
	}
	if sum != from {
		return ErrStale
	}
	return nil
}

// Confirm commits the pending apply, confirmed by by.
func (e *Engine) Confirm(ctx context.Context, by audit.Actor) (*store.Revision, error) {
	defer e.working()()
	p := e.pending
	if p == nil {
		return nil, ErrNothingPending
	}
	p.timer.Stop()
	e.setPending(nil)
	author := store.Author{By: p.by}
	if !by.Same(p.by) {
		author.ConfirmedBy = &by
	}
	archived, told, err := e.commit(ctx, p.cfg, p.plan, p, author)
	if err != nil {
		if errors.Is(err, ErrUndone) {
			return nil, err
		}
		// Kernel has the new ruleset but the store does not. Leave it: a
		// reboot loads the old one and the record has the daemon undo it
		// within seconds, which is the safer failure.
		return nil, fmt.Errorf("the apply was confirmed but could not be saved, so the daemon undoes it: %w", err)
	}
	e.log.Info("apply confirmed")
	e.audit.Add(audit.Event{Action: audit.Confirm, By: by, Target: p.by.Name, Detail: told})
	return archived, nil
}

// restoreUndone puts back p without touching any record on disk, because the
// apply's own record is already gone.
func (e *Engine) restoreUndone(ctx context.Context, p *pendingApply) error {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.revert)
	defer cancel()
	if err := e.restore(rctx, p); err != nil {
		e.log.Error("the apply was undone before it was confirmed and putting the previous state back failed", "err", err)
		return err
	}
	return nil
}

type skippedRollbackError struct {
	what  string
	stage error
}

func (e skippedRollbackError) Error() string {
	return fmt.Sprintf("%s failed (%s); another apply has taken over the router since, so nothing was put back", e.what, e.stage)
}

func (e skippedRollbackError) Unwrap() []error {
	return []error{e.stage, ErrUndone}
}

func (e *Engine) rollbackApply(ctx context.Context, rollback *pendingApply, what, reverted string, err error) error {
	rerr := e.undo(ctx, rollback)
	if errors.Is(rerr, ErrUndone) {
		e.log.Warn("apply stage failed; another apply has taken over the router since, so nothing was put back", "stage", what, "err", err)
		return skippedRollbackError{what: what, stage: err}
	}
	if rerr != nil {
		e.log.Error("apply stage failed and rollback failed too", "stage", what, "stageErr", err, "err", rerr)
		return fmt.Errorf("%s failed (%w) and rollback failed (%w)", what, err, rerr)
	}
	if rollback.noFirewallRollback {
		reverted = "network, services and shaping files"
	}
	return fmt.Errorf("%s failed, %s reverted: %w", what, reverted, err)
}

// Revert cancels the pending apply and restores the previous ruleset, at
// the asking of by. It runs to the end even when the caller goes away.
func (e *Engine) Revert(ctx context.Context, by audit.Actor) error {
	defer e.working()()
	p := e.pending
	if p == nil {
		return ErrNothingPending
	}
	p.timer.Stop()
	e.setPending(nil)
	if err := e.undo(ctx, p); err != nil {
		if errors.Is(err, ErrUndone) {
			return err
		}
		return fmt.Errorf("revert: %w", err)
	}
	e.log.Info("apply reverted by request")
	e.audit.Add(audit.Event{Action: audit.Revert, By: by, Target: p.by.Name, Detail: e.unappliedAuditNote()})
	return nil
}

func (e *Engine) fallbackPorts(ctx context.Context) []uint16 {
	ports := slices.Clone(e.defaultPorts)
	r, ok := e.ssh.(sshd.Reader)
	if !ok {
		return ports
	}
	// Detach from caller cancellation so a shutting-down daemon still reads
	// sshd's ports before undoRecord loads the fallback.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.sshTimeout)
	defer cancel()
	eff := r.Read(rctx)
	if !eff.Readable {
		e.log.Warn("could not read sshd ports for fallback ruleset; using defaults", "ports", ports)
		return ports
	}
	return append(ports, eff.Ports...)
}

// previousRuleset is what going back puts in the kernel: the last
// confirmed ruleset, or the fallback when nothing has been confirmed.
// Never an empty table: a router without one is wide open.
func (e *Engine) previousRuleset(ctx context.Context) (string, error) {
	ruleset, err := e.store.LoadRuleset()
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nft.Fallback(nil, e.fallbackPorts(ctx)), nil
	case errors.Is(err, store.ErrStaleRuleset):
		// A crash split the last save; the configuration is the half to go
		// back to.
		cfg, err := e.store.Load()
		if errors.Is(err, store.ErrNotFound) {
			return nft.Fallback(nil, e.fallbackPorts(ctx)), nil
		}
		if err != nil {
			return "", err
		}
		return nft.RenderWithFeeds(cfg, e.FeedEntries(cfg))
	}
	return ruleset, err
}

// restore puts the previous state back: the firewall, the network, and the
// router's own settings as the confirmed configuration has them. A backend
// with no "before" was not driven when it was taken and is left alone.
func (e *Engine) restore(ctx context.Context, p *pendingApply) error {
	var errs []error
	if err := e.load(ctx, p.previousCfg, p.previous); err != nil {
		errs = append(errs, fmt.Errorf("firewall: %w", err))
	} else if e.onRestore != nil && !p.foreignRollback {
		// Skipped when restoring a configuration other than the store's:
		// the render already carries its feed entries, and the hook would push the store's sets.
		e.onRestore()
	}
	if e.net != nil && p.previousNet != nil {
		if err := e.net.Apply(ctx, p.previousNet); err != nil {
			errs = append(errs, fmt.Errorf("network: %w", err))
		}
	}
	if e.svc != nil && p.previousSvc != nil {
		if err := e.svc.Apply(ctx, p.previousSvc); err != nil {
			errs = append(errs, fmt.Errorf("services: %w", err))
		}
	}
	if e.shape != nil && p.previousShape != nil {
		if err := e.shape.Apply(ctx, p.previousShape); err != nil {
			errs = append(errs, fmt.Errorf("shaping: %w", err))
		}
	}
	// After the firewall, which a slow clock or sshd must not hold up.
	if !p.skipHost {
		var confirmed *model.Config
		ok := true
		if p.previousCfg != nil {
			confirmed = p.previousCfg
		} else {
			confirmed, ok = e.confirmed()
		}
		if ok {
			before := p.previousKernel
			if confirmed == nil && before == nil {
				// nf_conntrack was not loaded before the apply, so Current could
				// not read tcp_loose; restoring it puts back the kernel default.
				before = &sysctl.Settings{TCPLoose: "1"}
			}
			e.applyHost(ctx, confirmed, before)
			e.retime(ctx, confirmed, p.previous)
		}
	}
	return errors.Join(errs...)
}

// confirmed is the configuration last committed, nil before the first.
// ok is false when it cannot be read: the router's own settings are then
// left as they are rather than set to defaults, which would, for one, let
// passwords back into sshd.
func (e *Engine) confirmed() (cfg *model.Config, ok bool) {
	cfg, err := e.store.Load()
	switch {
	case err == nil:
		return cfg, true
	case errors.Is(err, store.ErrNotFound):
		return nil, true
	}
	e.log.Warn("could not read the confirmed configuration; the router's own settings stay as they are", "err", err)
	return nil, false
}

func (e *Engine) expire(id string) {
	// The notifier reads the configuration in force through Effective,
	// which takes the lock, so it is told once the lock is let go.
	if ev, ok := e.undoExpired(id); ok {
		e.tell(ev)
	}
}

// Lapse ends the confirmation window now, as its deadline does, and returns
// once the apply is undone, with the error if undoing it failed or ErrUndone
// if another apply took over. The timer
// undoes on a goroutine of its own, so a process that waits out its window
// calls this before it exits: exiting under the timer's undo leaves the
// apply half undone. An expiry already under way is waited for.
func (e *Engine) Lapse() error {
	e.mu.Lock()
	p := e.pending
	e.mu.Unlock()
	if p != nil {
		p.timer.Stop()
		e.expire(p.id)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.expiry
}

// undoExpired puts back the apply whose window ran out, and says what to
// tell of it.
func (e *Engine) undoExpired(id string) (notify.Event, bool) {
	defer e.working()()
	p := e.pending
	if p == nil || p.id != id {
		return notify.Event{}, false
	}
	e.setPending(nil)
	window := p.deadline.Sub(p.since)
	err := e.undo(context.Background(), p)
	if errors.Is(err, ErrUndone) {
		e.expiry = ErrUndone
		return notify.Event{}, false
	}
	e.expiry = err
	if err != nil {
		e.unrecovered = &Unrecovered{ID: p.id, Since: p.recordSince, Error: err.Error()}
		e.log.Error("automatic revert failed; system may still have the unconfirmed configuration", "err", err)
		return notify.Event{}, false
	}
	e.log.Warn("apply not confirmed in time; reverted to previous ruleset", "window", window)
	e.audit.Add(audit.Event{Action: audit.Expire, Target: p.by.Name, Detail: joinNotes(audit.Seconds(window), e.unappliedAuditNote())})
	detail := "Nobody confirmed it within " + minutes(window) + ". The configuration before it is back."
	if p.noFirewallRollback {
		detail = "Nobody confirmed it within " + minutes(window) + ". Its network, services and shaping files are back, but not the firewall or the router's own settings."
	}
	return notify.Event{
		Kind: notify.KindApplyReverted, Title: "An apply was not confirmed and was undone",
		Detail: detail,
	}, true
}

func (e *Engine) tell(ev notify.Event) {
	if e.notifier != nil {
		e.notifier.Notify(ev)
	}
}

// minutes says how long a window was the way a person would.
func minutes(d time.Duration) string {
	switch m := d.Round(time.Minute) / time.Minute; {
	case d < time.Minute:
		return d.Round(time.Second).String()
	case m == 1:
		return "a minute"
	default:
		return strconv.Itoa(int(m)) + " minutes"
	}
}

// commit saves cfg as the confirmed configuration of p. told is what an audit
// event says of services that could not be told of the commit, which does not
// undo it.
func (e *Engine) commit(ctx context.Context, cfg *model.Config, plan *Plan, p *pendingApply, author store.Author) (*store.Revision, string, error) {
	archived, told, err := e.save(ctx, cfg, plan, p, author)
	if err == nil {
		e.wake()
	}
	return archived, told, err
}

// save is commit under the store's lock. The mark that this apply was
// confirmed goes onto its record first: a record without it was never
// confirmed, whatever the saved configuration says. Once the services are
// told, the record goes.
func (e *Engine) save(ctx context.Context, cfg *model.Config, plan *Plan, p *pendingApply, author store.Author) (*store.Revision, string, error) {
	unlock, err := e.store.Lock()
	if err != nil {
		return nil, "", err
	}
	defer unlock()
	switch e.markConfirmed(p.id) {
	case markOther:
		return nil, "", ErrUndone
	case markGone:
		if e.store.CommitStamp() == p.baseStamp {
			if err := e.restoreUndone(ctx, p); err != nil {
				return nil, "", errors.Join(ErrUndone, err)
			}
		}
		return nil, "", ErrUndone
	}
	archived, err := e.store.Save(cfg, plan.Ruleset, author)
	e.invalidateUnapplied()
	pruned := ""
	if err != nil {
		if !errors.Is(err, store.ErrPruneFailed) {
			e.unmarkConfirmed(p.id)
			if rerr := e.store.RefreshConfirmed(); rerr != nil {
				e.log.Warn("could not refresh the confirmed configuration copy after a failed save", "err", rerr)
			}
			return archived, "", err
		}
		// The configuration is saved and its record says it was confirmed,
		// so this is a commit, as the next look at the record finds: only
		// the history could not be pruned. Answering that nothing was saved
		// would be wrong, and a removal ordered by the commit would follow.
		e.log.Warn("the configuration is saved, but its history could not be pruned", "err", err)
		pruned = err.Error()
	}
	if rerr := e.store.RefreshConfirmed(); rerr != nil {
		e.log.Warn("could not refresh the confirmed configuration copy", "err", rerr)
	}
	e.saveRendered(plan)
	// The kernel runs a confirmed ruleset again, so neither note applies.
	e.clearFallback()
	e.recovered = nil
	e.retimeSkipWarned = ""
	// What was just rendered is what runs, so nothing differs.
	e.drifted = &driftState{at: time.Now(), stamp: e.store.Stamp()}
	told := e.tellServices(p.previousSvc, plan.Services, author.By.Name)
	// Under the store's lock too, as settle does it: a record left for
	// somebody else to find after the services were told would have them
	// told again, and another process's apply could begin while it is
	// still there.
	e.clearRecord()
	return archived, joinNotes(pruned, told), nil
}

// joinNotes joins what an audit event says, leaving out what is empty.
func joinNotes(notes ...string) string {
	return strings.Join(slices.DeleteFunc(notes, func(n string) bool { return n == "" }), "; ")
}

func (e *Engine) warnOnce(slot *atomic.Pointer[string], key, msg string, err error) {
	if last := slot.Swap(&key); last == nil || *last != key {
		e.log.Warn(msg, "err", err)
	}
}

// activeConfig resolves the baseline configuration outside a pending apply:
// the verified confirmed copy while the store is unapplied and a copy exists,
// otherwise the saved configuration.
func (e *Engine) activeConfig() (cfg *model.Config, sum string, isCopy, unapplied bool, err error) {
	u, _, err := e.storeUnapplied()
	if err != nil {
		return nil, "", false, false, err
	}
	if u != nil {
		unapplied = true
		confCfg, confSum, cerr := e.store.LoadConfirmed()
		if cerr == nil {
			e.copyReadErr.Store(nil)
			return confCfg, confSum, true, true, nil
		}
		if errors.Is(cerr, store.ErrNotFound) {
			e.copyReadErr.Store(nil)
		} else {
			e.warnOnce(&e.copyReadErr, cerr.Error(),
				"could not read the confirmed configuration copy; falling back to the saved configuration", cerr)
		}
	} else {
		e.copyReadErr.Store(nil)
	}
	cfg, err = e.store.Load()
	return cfg, "", false, unapplied, err
}

// Confirmed returns the verified copy while the store is unapplied and a copy
// exists, otherwise the saved configuration.
func (e *Engine) Confirmed() *model.Config {
	cfg, _, _, _, err := e.activeConfig()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			e.configReadErr.Store(nil)
			return nil
		}
		e.warnOnce(&e.configReadErr, err.Error(),
			"could not read the confirmed configuration", err)
		// The unapplied check itself can fail; the saved configuration is
		// still what runs then, as before the copy existed.
		cfg, err = e.store.Load()
		if err != nil {
			return nil
		}
		return cfg
	}
	e.configReadErr.Store(nil)
	return cfg
}

// CheckUnappliedRuleset reports whether the kernel appears to run the unapplied
// saved ruleset while a verified confirmed copy exists.
func (e *Engine) CheckUnappliedRuleset() bool {
	u, _, err := e.storeUnapplied()
	if err != nil || u == nil {
		return false
	}
	confCfg, confSum, cerr := e.store.LoadConfirmed()
	if cerr != nil {
		return false
	}
	at, known := e.readLoad()
	if !known || (at.Ruleset == "" && at.Static == "") {
		return false
	}
	if rs, err := e.store.LoadRulesetFor(confSum); err == nil && matchesLoad(at, confCfg, rs) {
		return false
	}
	if confCfg.Validate() == nil {
		if rs, err := nft.RenderWithFeeds(confCfg, e.FeedEntries(confCfg)); err == nil && matchesLoad(at, confCfg, rs) {
			return false
		}
	}
	storeCfg, storeErr := e.store.Load()
	if rs, err := e.store.LoadRuleset(); err == nil && matchesLoad(at, storeCfg, rs) {
		return true
	}
	if storeErr == nil && storeCfg.Validate() == nil {
		if rs, err := nft.RenderWithFeeds(storeCfg, e.FeedEntries(storeCfg)); err == nil && matchesLoad(at, storeCfg, rs) {
			return true
		}
	}
	return false
}

// Effective returns the configuration the router is running: the pending one
// while an apply awaits confirmation, else the verified confirmed copy when
// the store is unapplied and a copy exists, else the saved configuration.
// Watchers like the gateway monitor follow it, so a change can be judged inside
// the confirmation window instead of only after it, and an expiry puts the old
// one back on the next pass.
func (e *Engine) Effective() *model.Config {
	e.mu.Lock()
	pending := e.pending
	e.mu.Unlock()
	if pending != nil {
		return pending.cfg
	}
	return e.Confirmed()
}

// RenewLease asks the network backend for a fresh lease on a configured
// dynamic interface. Release drops the lease first and starts over,
// which is the button to press when a modem has stopped answering.
func (e *Engine) RenewLease(ctx context.Context, name string, release bool) error {
	r, ok := e.net.(network.Renewer)
	if !ok {
		return ErrNoNetwork
	}
	cfg := e.Effective()
	if cfg == nil {
		return ErrUnknownInterface
	}
	in, found := cfg.Interface(name)
	if !found {
		return ErrUnknownInterface
	}
	if !in.DynamicAddressing() {
		return fmt.Errorf("%s: %w", name, ErrNotDynamic)
	}
	if err := r.Renew(ctx, name, release); err != nil {
		return err
	}
	e.log.Info("lease renewal requested", "interface", name, "release", release)
	return nil
}

// LoadSource says which ruleset Load put in the kernel.
type LoadSource string

// What Load can put in.
const (
	// LoadedSaved is the last confirmed ruleset, as saved.
	LoadedSaved LoadSource = "saved"
	// LoadedConfirmed is the verified confirmed copy loaded because the saved configuration is unapplied.
	LoadedConfirmed LoadSource = "confirmed"
	// LoadedRendered is the saved configuration rendered again, because
	// the saved ruleset was missing or would not load.
	LoadedRendered LoadSource = "rendered"
	// LoadedFallback accepts the management ports and forwards nothing.
	LoadedFallback LoadSource = "fallback"
)

// LoadResult says what Load put in and, when it was not the saved
// ruleset, why.
type LoadResult struct {
	Source LoadSource
	Reason error
}

// Load puts the last confirmed ruleset in the kernel without touching the
// configuration. It is the early-boot path, so it never leaves the router
// without a firewall: a saved ruleset that is missing or that nft refuses
// is rendered again from the saved configuration, and when that will not
// load either, the fallback goes in, and when the kernel refuses that, the
// fallback without the configuration. The error is set only when not even
// that loaded.
func (e *Engine) Load(ctx context.Context) (LoadResult, error) {
	// Best effort: early boot still loads a firewall if locking fails.
	if unlock, err := e.store.Lock(); err == nil {
		defer unlock()
	}
	var (
		cfg      *model.Config
		ruleset  string
		why      error
		fromCopy bool
	)
	if u, _, uerr := e.storeUnapplied(); uerr != nil {
		e.log.Warn("could not check whether the saved configuration is applied; loading the saved ruleset", "err", uerr)
	} else if u != nil {
		confCfg, confSum, cerr := e.store.LoadConfirmed()
		if cerr == nil {
			fromCopy = true
			if verr := confCfg.Validate(); verr != nil {
				why = verr
			} else {
				cfg = confCfg
				ruleset, why = e.store.LoadRulesetFor(confSum)
				if errors.Is(why, store.ErrNotFound) {
					why = ErrNoRuleset
				}
			}
		} else if !errors.Is(cerr, store.ErrNotFound) {
			e.log.Warn("could not read the confirmed configuration copy; falling back to the saved configuration", "err", cerr)
		}
	}
	if !fromCopy {
		var err error
		cfg, err = e.store.Load()
		if err != nil || cfg.Validate() != nil {
			cfg = nil
		}
		ruleset, why = e.store.LoadRuleset()
		if errors.Is(why, store.ErrNotFound) {
			why = ErrNoRuleset
		}
	}
	if why == nil {
		if why = e.load(ctx, cfg, ruleset); why == nil {
			src := LoadedSaved
			if fromCopy {
				src = LoadedConfirmed
			}
			return e.loaded(cfg, LoadResult{Source: src}), nil
		}
	}
	if cfg != nil {
		rendered, rerr := nft.RenderWithFeeds(cfg, e.FeedEntries(cfg))
		if rerr == nil && rendered != ruleset {
			lerr := e.load(ctx, cfg, rendered)
			if lerr == nil {
				if fromCopy {
					var reason error
					if !errors.Is(why, store.ErrStaleRuleset) && !errors.Is(why, ErrNoRuleset) {
						reason = why
					}
					return e.loaded(cfg, LoadResult{Source: LoadedConfirmed, Reason: reason}), nil
				}
				return e.loaded(cfg, LoadResult{Source: LoadedRendered, Reason: why}), nil
			}
			if fromCopy {
				why = lerr
			}
		} else if fromCopy && rerr != nil {
			why = rerr
		}
	}
	var defaultPorts []uint16
	var resolved bool
	// Mirrors nft.Fallback's port check so sshd is not read when cfg names
	// its own management ports and loads on the first try.
	if cfg == nil || (cfg.System.Management.WebPort == 0 && cfg.System.Management.SSHPort == 0) {
		defaultPorts = e.fallbackPorts(ctx)
		resolved = true
	}
	err := e.load(ctx, nil, nft.Fallback(cfg, defaultPorts))
	if err == nil {
		return e.loaded(cfg, LoadResult{Source: LoadedFallback, Reason: why}), nil
	}
	if cfg != nil {
		// The fallback takes its ports and zones from the configuration,
		// and the kernel may refuse what they add. Without them it is fixed
		// text with the default ports, sshd's and the configured SSH port.
		if !resolved {
			defaultPorts = e.fallbackPorts(ctx)
		}
		if p := cfg.System.Management.SSHPort; p != 0 {
			defaultPorts = append(defaultPorts, p)
		}
		bare := e.load(ctx, nil, nft.Fallback(nil, defaultPorts))
		if bare == nil {
			e.log.Error("the fallback for the saved configuration did not load; a minimal one did",
				"saved", why, "fallback", err)
			why = fmt.Errorf("%w; the fallback for the saved configuration did not load either: %w", why, err)
			return e.loaded(cfg, LoadResult{Source: LoadedFallback, Reason: why}), nil
		}
		err = fmt.Errorf("%w; nor did the minimal one: %w", err, bare)
	}
	return LoadResult{}, fmt.Errorf("the saved ruleset did not load (%w) and neither did the fallback: %w", why, err)
}

// loaded finishes a Load that put a ruleset in: it notes or clears the
// fallback and turns the router settings on. Those are best effort: a
// ruleset that loads is worth more than the settings that go with it, so
// an unreadable configuration still leaves the router forwarding on the
// kernel's own limits.
func (e *Engine) loaded(cfg *model.Config, res LoadResult) LoadResult {
	if res.Source == LoadedFallback {
		e.noteFallback(res.Reason)
	} else {
		e.clearFallback()
	}
	e.applySysctl(cfg, nil)
	return res
}

// PendingStatus describes an unconfirmed apply.
type PendingStatus struct {
	Since              time.Time     `json:"since"`
	Deadline           time.Time     `json:"deadline"`
	Remaining          time.Duration `json:"remaining"`
	Tag                string        `json:"tag,omitempty"`
	NoFirewallRollback bool          `json:"noFirewallRollback,omitempty"`
}

// UnappliedStatus reports that the saved configuration was not written by an engine commit.
// Deliberately carries no config.json hash so viewers cannot test guesses against secrets.
type UnappliedStatus struct {
	Reason       string    `json:"reason"`
	Time         time.Time `json:"time"`
	HasConfirmed bool      `json:"hasConfirmed,omitempty"`
}

// Status is a point-in-time view of the engine and kernel.
type Status struct {
	Configured  bool           `json:"configured"`
	TableLoaded bool           `json:"tableLoaded"`
	Network     string         `json:"network"` // backend name or "none"
	Pending     *PendingStatus `json:"pending,omitempty"`
	// Fallback is set while the kernel runs the fallback ruleset because
	// the saved one would not load.
	Fallback *FallbackStatus `json:"fallback,omitempty"`
	// Recovered is set when this daemon undid an apply that a crash or a
	// reboot left unconfirmed, until the next commit.
	Recovered *Recovered `json:"recovered,omitempty"`
	// Unrecovered is the last undo of an unconfirmed apply that failed,
	// while its record stays on disk and nothing is pending here.
	Unrecovered *Unrecovered `json:"unrecovered,omitempty"`
	// SSH is why sshd does not let people in the way the last apply or
	// revert asked.
	SSH string `json:"ssh,omitempty"`
	// Sysctl is what the last apply or hourly check could not write into
	// the kernel.
	Sysctl string `json:"sysctl,omitempty"`
	// Unapplied is set when the saved configuration was not written by an engine commit.
	Unapplied *UnappliedStatus `json:"unapplied,omitempty"`
}

// Status reports whether configuration exists, whether the table is in the
// kernel, and any pending apply.
func (e *Engine) Status(ctx context.Context) (Status, error) {
	e.mu.Lock()
	var pending *PendingStatus
	if p := e.pending; p != nil {
		pending = &PendingStatus{
			Since:              p.since,
			Deadline:           p.deadline,
			Remaining:          time.Until(p.deadline).Truncate(time.Second),
			Tag:                p.tag,
			NoFirewallRollback: p.noFirewallRollback,
		}
	}
	recovered, unrecovered, sshErr, sysctlErr := e.recovered, e.unrecovered, e.sshErr, e.sysctlErr
	e.mu.Unlock()

	if pending != nil || (unrecovered != nil && !e.recordHasID(unrecovered.ID)) {
		unrecovered = nil
	}

	unapplied, _, _ := e.storeUnapplied()
	if unapplied != nil {
		unapplied.HasConfirmed = e.store.HasConfirmed()
	}
	st := Status{
		Configured: e.store.Exists(), Pending: pending, Network: "none", Fallback: e.readFallback(),
		Recovered: recovered, Unrecovered: unrecovered, SSH: sshErr, Sysctl: sysctlErr, Unapplied: unapplied,
	}
	if e.net != nil {
		st.Network = e.net.Name()
	}
	loaded, err := e.nft.HasTable(ctx)
	if err != nil {
		return st, err
	}
	st.TableLoaded = loaded
	return st, nil
}

// Counters reads live rule counters from the kernel. They are on the
// rules, so the listing leaves the sets' elements out.
func (e *Engine) Counters(ctx context.Context) (nft.Counters, error) {
	raw, err := e.nft.ListTableTerseJSON(ctx)
	if err != nil {
		return nil, err
	}
	return nft.ParseCounters(raw)
}

// SystemRules lists the rules cfg makes Ostiole add on its own, for showing
// next to the operator's. It only renders: nothing is checked or applied,
// so it is cheap enough to call as the draft is edited.
func (e *Engine) SystemRules(cfg *model.Config) ([]nft.SystemRule, error) {
	return nft.SystemRules(cfg, e.FeedEntries(cfg))
}

// SystemNAT lists the outbound NAT rules cfg makes Ostiole write on its
// own, as cheaply as SystemRules.
func (e *Engine) SystemNAT(cfg *model.Config) ([]nft.SystemNAT, error) {
	out, err := nft.Build(cfg, e.FeedEntries(cfg))
	if err != nil {
		return nil, err
	}
	return out.NAT, nil
}

// Mappings reads the port mappings clients have opened for themselves. They
// come from the ruleset because that is where they are: the daemon that
// answers the mapping protocols writes into a chain of ours.
func (e *Engine) Mappings(ctx context.Context) ([]nft.Mapping, error) {
	return nft.ReadMappings(ctx, e.nft)
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

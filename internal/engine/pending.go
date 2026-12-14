package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/store"
	"ostiole/internal/sysctl"
)

// record is written before an apply changes anything and removed once it
// is committed or undone. The pending state lives in memory, so without it
// a daemon that died inside the confirmation window, or a router that
// rebooted in it, would keep a configuration nobody confirmed. It holds
// the network, services and shaping files from before the apply, and the
// conntrack ceiling; the firewall's half is the saved ruleset and the rest
// of the router's own settings the saved configuration, which only a
// commit replaces.
type record struct {
	ID string `json:"id"`
	// PID and Boot say whose apply it is. One whose process is gone, or
	// that an earlier boot wrote, was left unfinished.
	PID   int       `json:"pid"`
	Boot  string    `json:"boot"`
	Start uint64    `json:"start,omitempty"` // the owner's start time, /proc/<pid>/stat field 22
	Since time.Time `json:"since"`
	// Config is the SHA-256 of the configuration being applied. Finding it
	// saved, with Confirmed set, means the apply was committed and only the
	// record was left behind. Not the ruleset: many changes leave that as
	// it was.
	Config string `json:"config"`
	// The files before the apply. Null and empty differ: null is a backend
	// the engine that wrote this did not drive, empty is one with no files.
	Network  network.Files `json:"network"`
	Services network.Files `json:"services"`
	Shaping  network.Files `json:"shaping"`
	// Kernel is the conntrack ceiling before the apply; nil when the
	// kernel had none to read.
	Kernel *sysctl.Settings `json:"kernel,omitempty"`
	// By is who made the apply.
	By audit.Actor `json:"by,omitzero"`
	// Confirmed is set by commit, under the store's lock, before it saves.
	// A record without it was never confirmed, whatever the saved
	// configuration says.
	Confirmed bool `json:"confirmed,omitempty"`
	// RollbackSum is the config.json or confirmed.json SHA-256 to roll back to,
	// decided at begin. Empty on empty-store applies, unapplied applies with no
	// verified confirmed.json, and records written by an older binary.
	RollbackSum string `json:"rollbackSum,omitempty"`
}

// Recovered describes an apply that Recover undid.
type Recovered struct {
	// Since is when the unfinished apply started, At when it was undone.
	Since time.Time `json:"since"`
	At    time.Time `json:"at"`
}

// Unrecovered is the last undo of an unconfirmed apply that failed.
type Unrecovered struct {
	ID    string    `json:"id"`    // the record's
	Since time.Time `json:"since"` // the record's
	Error string    `json:"error"`
}

// digest identifies a configuration. JSON is what the store keeps, and the
// model round-trips through it unchanged.
func digest(cfg *model.Config) string {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func bootID() string {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// procStat reads a process's name, state and start time from one read of
// /proc/<pid>/stat.
func procStat(pid int) (name, state string, start uint64, ok bool) {
	if pid <= 0 {
		return "", "", 0, false
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", "", 0, false
	}
	return parseProcStat(string(raw))
}

// parseProcStat parses the name, state and start time (field 22 in
// proc_pid_stat(5)) out of a /proc/<pid>/stat line.
func parseProcStat(line string) (name, state string, start uint64, ok bool) {
	l := strings.IndexByte(line, '(')
	r := strings.LastIndexByte(line, ')')
	if l < 0 || r <= l {
		return "", "", 0, false
	}
	fields := strings.Fields(line[r+1:])
	if len(fields) < 20 {
		return "", "", 0, false
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return "", "", 0, false
	}
	return line[l+1 : r], fields[0], start, true
}

// ownerAlive reports whether pid is a live process matching the record's
// owner. A zombie is dead. With a start time, matching start times identify
// the process whatever its name; without one (an older binary), it falls back
// to the name check.
func ownerAlive(pid int, start uint64) bool {
	return processAlive(pid, start, procStat)
}

func processAlive(pid int, start uint64, stat func(int) (string, string, uint64, bool)) bool {
	name, state, got, ok := stat(pid)
	if !ok {
		return false
	}
	switch state {
	case "Z", "X", "x":
		return false
	}
	if start != 0 {
		return got == start
	}
	return strings.HasPrefix(name, "ostiole")
}

func (e *Engine) readRecord() (*record, error) {
	raw, err := e.store.ReadState(store.PendingFile)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		// Written atomically, so this is damage from outside, and there is
		// nothing in it to put back.
		e.log.Warn("the record of an unfinished apply is unreadable; dropping it", "err", err)
		e.clearRecord()
		return nil, nil
	}
	return &r, nil
}

func (e *Engine) writeRecord(r *record) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return e.store.WriteState(store.PendingFile, raw)
}

func (e *Engine) clearRecord() {
	remove := e.removeRecord
	if remove == nil {
		remove = func() error { return e.store.RemoveState(store.PendingFile) }
	}
	if err := remove(); err != nil {
		e.log.Warn("could not remove the record of the last apply; the daemon looks at it again", "err", err)
	}
}

// clearRecordIf removes the pending record only when id is non-empty and the
// file on disk still carries id. The caller holds the store's lock.
func (e *Engine) clearRecordIf(id string) {
	if id == "" || !e.recordHasID(id) {
		return
	}
	e.clearRecord()
}

// keep puts back the record an apply inherited, or removes the one it
// wrote, when it stops before changing anything.
func (e *Engine) keep(base *record) {
	if base == nil {
		e.clearRecord()
		return
	}
	if err := e.writeRecord(base); err != nil {
		e.log.Warn("could not keep the record of an earlier unfinished apply", "err", err)
	}
}

// elsewhere reports whether the record belongs to another Ostiole process
// that is still running, such as `ostiole apply` waiting at a terminal.
func (e *Engine) elsewhere(r *record) bool {
	return r.Boot == bootID() && r.PID != os.Getpid() && e.alive(r.PID, r.Start)
}

// sameBootForeign reports whether r belongs to another process of this boot.
func sameBootForeign(r *record) bool {
	b := bootID()
	return b != "" && r.Boot == b && r.PID != os.Getpid()
}

// recordHasID reports whether the record on disk parses and carries id,
// without touching the file.
func (e *Engine) recordHasID(id string) bool {
	raw, err := e.store.ReadState(store.PendingFile)
	if err != nil {
		return false
	}
	var r record
	return json.Unmarshal(raw, &r) == nil && r.ID == id
}

// leftover returns the record an earlier apply left unfinished. It was
// never confirmed, so what it holds as "before" is still the last
// confirmed state, and the next apply keeps it as its own. An apply
// another process is still making is ErrPending. A record that was
// committed is settled instead, and the next apply starts from what the
// router holds now; settled says so, for the caller to wake the OnCommit
// function once it lets go of the store's lock.
func (e *Engine) leftover() (r *record, settled bool, err error) {
	r, err = e.readRecord()
	if err != nil || r == nil {
		return nil, false, err
	}
	if e.elsewhere(r) {
		return nil, false, fmt.Errorf("%w (ostiole process %d is applying)", ErrPending, r.PID)
	}
	if e.settle(r) {
		return nil, true, nil
	}
	if e.awaitsDaemon(r) {
		// Beginning would write the next record over it.
		return nil, false, fmt.Errorf("%w (the last apply was committed and the daemon has yet to finish it)", ErrPending)
	}
	return r, false, nil
}

type markState int

const (
	markOK markState = iota
	markGone
	markOther
)

// markConfirmed puts the mark of a confirm on the record of the apply id that
// is being committed, and reports whether that record was marked, is gone
// (missing or dropped as unparseable), or belongs to another apply. A read or
// write error counts as marked so the commit goes on. unmarkConfirmed takes
// the mark off again when the save that followed did not land, so that a
// marked record is always one whose apply was confirmed and saved, or whose
// process died in between. The caller holds the store's lock.
func (e *Engine) markConfirmed(id string) markState { return e.setMark(id, true) }

func (e *Engine) unmarkConfirmed(id string) { _ = e.setMark(id, false) }

func (e *Engine) setMark(id string, on bool) markState {
	r, err := e.readRecord()
	if err != nil {
		e.log.Warn("could not read the record of the apply to change its mark", "err", err)
		return markOK
	}
	if r == nil {
		return markGone
	}
	if r.ID != id {
		e.log.Warn("the record on disk is not the committing apply's; its mark is left as it was", "record", r.ID, "apply", id)
		return markOther
	}
	if r.Confirmed == on {
		return markOK
	}
	r.Confirmed = on
	if err := e.writeRecord(r); err != nil {
		e.log.Warn("could not change the mark on the record of the apply", "err", err)
	}
	return markOK
}

// committed reports whether r records an apply that somebody confirmed and
// whose configuration is the committed saved one (not unapplied or unreadable),
// so that only its clean-up was left undone.
func (e *Engine) committed(r *record) bool {
	if !r.Confirmed {
		return false
	}
	if _, unapplied, err := e.storeUnapplied(); unapplied || err != nil {
		return false
	}
	saved, err := e.store.Load()
	return err == nil && digest(saved) == r.Config
}

// awaitsDaemon reports whether r is a committed record that this engine
// cannot finish: it has no services to tell, and the record holds the files
// of an engine that had. The daemon, which has them, settles it.
func (e *Engine) awaitsDaemon(r *record) bool {
	return r.Services != nil && e.svc == nil && e.committed(r)
}

// settle finishes a committed record found on disk: the services are told,
// with what the record held as before and what they hold now, which after a
// finished apply is that apply's files, and the record goes. It reports
// whether the record was committed and finished; an uncommitted one is left
// to the caller, and so is one that awaitsDaemon. The caller holds the
// engine's lock and the store's, and calls wake once it lets go of the
// store's.
func (e *Engine) settle(r *record) bool {
	if !e.committed(r) || e.awaitsDaemon(r) {
		return false
	}
	if err := e.store.RefreshConfirmed(); err != nil {
		e.log.Warn("could not refresh the confirmed configuration copy", "err", err)
	}
	if _, ok := e.svc.(Committer); ok && r.Services != nil {
		if after, err := e.svc.Snapshot(); err != nil {
			e.log.Warn("could not read the services to tell them of a committed apply", "err", err)
		} else if told := e.tellServices(r.Services, after, r.By.Name); told != "" {
			// Nobody is there to say it to: whoever made the apply is gone.
			e.audit.Add(audit.Event{Action: audit.Confirm, Target: r.By.Name, Detail: told})
		}
	}
	if e.unrecovered != nil && e.unrecovered.ID == r.ID {
		e.unrecovered = nil
	}
	e.drifted = nil
	e.clearRecord()
	return true
}

// tellServices hands the services backend what a commit changed, when it
// wants to know and has a "before". It says what an audit event should
// carry when the backend refused, which does not undo the commit.
func (e *Engine) tellServices(before, after network.Files, by string) string {
	c, ok := e.svc.(Committer)
	if !ok || before == nil {
		return ""
	}
	sum, _ := e.store.Sum()
	err := c.Committed(before, after, network.Commit{Sum: sum, At: time.Now(), By: by})
	if err == nil {
		return ""
	}
	e.log.Error("the services could not be told that an apply was committed", "err", err)
	return "the services were not told of it: " + err.Error()
}

// snapshot fills in the "before" of every backend this engine drives that
// the record does not already carry.
func (e *Engine) snapshot(r *record) error {
	take := func(b network.Backend, into *network.Files, what string) error {
		if b == nil || *into != nil {
			return nil
		}
		files, err := b.Snapshot()
		if err != nil {
			return fmt.Errorf("%s snapshot: %w", what, err)
		}
		// Nil stays nil: it is a backend that was not running, which a
		// revert leaves alone, where an empty set would have it delete
		// every file it owns. The others return an empty set, never nil.
		*into = files
		return nil
	}
	if err := take(e.net, &r.Network, "network"); err != nil {
		return err
	}
	if err := take(e.svc, &r.Services, "services"); err != nil {
		return err
	}
	if err := take(e.shape, &r.Shaping, "shaping"); err != nil {
		return err
	}
	// Only a kernel with nf_conntrack loaded has a ceiling, and one
	// without had nothing an apply could raise.
	if kernel, ok := e.sysctl.(sysctl.Reader); ok && r.Kernel == nil {
		if s, err := kernel.Current(); err == nil {
			r.Kernel = &s
		}
	}
	return nil
}

// Recover undoes an apply that an earlier boot or this process left
// unfinished: one being made when it died, or one waiting for confirmation
// when it died or the router rebooted. Either way nobody confirmed it. The
// daemon calls this at start before anything reads the configuration; it
// leaves an apply another process is making, or a dead foreign owner of this
// boot, to the watcher, which undoes a dead owner's apply within seconds,
// and reports whether it put anything back.
func (e *Engine) Recover(ctx context.Context) (bool, error) {
	return e.recover(ctx, "", false)
}

func (e *Engine) recoverRecord(ctx context.Context, id string) (bool, error) {
	return e.recover(ctx, id, true)
}

func (e *Engine) recover(ctx context.Context, id string, matchID bool) (bool, error) {
	defer e.working()()
	if e.pending != nil {
		return false, nil
	}
	unlock, err := e.store.Lock()
	if err != nil {
		return false, err
	}
	var settled bool
	defer func() {
		unlock()
		if settled {
			e.wake()
		}
	}()
	r, err := e.readRecord()
	if err != nil || r == nil {
		return false, err
	}
	if matchID && r.ID != id {
		return false, nil
	}
	if e.elsewhere(r) {
		return false, nil
	}
	if !matchID && sameBootForeign(r) {
		return false, nil
	}
	if r.Confirmed {
		if _, err := e.store.Load(); err != nil && !errors.Is(err, store.ErrNotFound) {
			e.log.Error("could not load the saved configuration to check a confirmed apply record", "id", r.ID, "err", err)
			return false, err
		}
		if e.committed(r) {
			if e.awaitsDaemon(r) {
				return false, nil
			}
			settled = e.settle(r)
			return false, nil
		}
	}
	p, err := e.pendingFromRecord(ctx, r)
	if err != nil {
		e.unrecovered = &Unrecovered{ID: r.ID, Since: r.Since, Error: err.Error()}
		return false, err
	}
	if err := e.undoRecord(ctx, p, true); err != nil {
		e.unrecovered = &Unrecovered{ID: r.ID, Since: r.Since, Error: err.Error()}
		return false, fmt.Errorf("undo the apply started %s: %w", r.Since.Format(time.RFC3339), err)
	}
	if r.RollbackSum != "" {
		if err := e.store.RepointCommitted(r.RollbackSum); err != nil {
			e.log.Warn("could not re-point the confirmed configuration sum after recovery", "err", err)
		} else {
			e.invalidateUnapplied()
		}
	}
	if e.unrecovered != nil && e.unrecovered.ID == r.ID {
		e.unrecovered = nil
	}
	e.recovered = &Recovered{Since: r.Since, At: time.Now()}
	e.drifted = nil
	e.log.Warn("undid an apply that was never confirmed; the process making it stopped or the router restarted",
		"started", r.Since)
	e.audit.Add(audit.Event{Action: audit.Recover, Target: r.By.Name, Detail: e.unappliedAuditNote()})
	return true, nil
}

func (e *Engine) pendingFromRecord(ctx context.Context, r *record) (*pendingApply, error) {
	p := &pendingApply{
		id:             r.ID,
		previousNet:    r.Network,
		previousSvc:    r.Services,
		previousShape:  r.Shaping,
		previousKernel: r.Kernel,
	}
	if r.RollbackSum == "" {
		previous, err := e.previousRuleset(ctx)
		if err != nil {
			return nil, err
		}
		p.previous = previous
		return p, nil
	}
	cfg, skipHost, foreign, rs, err := e.loadRollback(r.RollbackSum)
	if err != nil {
		return nil, err
	}
	p.previous = rs
	p.previousCfg = cfg
	p.skipHost = skipHost
	p.foreignRollback = foreign
	return p, nil
}

// Idle says whether WhileIdle ran its function, and why not.
type Idle int

const (
	// IdleRan means the function ran.
	IdleRan Idle = iota
	// IdlePending means an apply awaits confirmation, here or in a live CLI
	// process.
	IdlePending
	// IdleUnfinished means an uncommitted record is on disk with nothing
	// pending and no live owner, waiting for the daemon to undo it within
	// seconds.
	IdleUnfinished
)

// WhileIdle runs fn with no apply being made, pending or left unfinished,
// under the engine's lock and the store's. A committed record left behind is
// settled first, which is how an `apply --yes` that died between its save
// and its clean-up is finished by the daemon.
func (e *Engine) WhileIdle(fn func() error) (Idle, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending != nil {
		return IdlePending, nil
	}
	unlock, err := e.store.Lock()
	if err != nil {
		return IdleRan, err
	}
	var settled bool
	defer func() {
		unlock()
		if settled {
			e.wake()
		}
	}()
	r, err := e.readRecord()
	if err != nil {
		return IdleRan, err
	}
	if r != nil {
		if e.elsewhere(r) {
			return IdlePending, nil
		}
		if settled = e.settle(r); !settled {
			return IdleUnfinished, nil
		}
	}
	return IdleRan, fn()
}

// glanceWait is how long a glance waits for the engine's lock when something
// other than an apply holds it, and glancePoll how often it tries.
const (
	glanceWait = 300 * time.Millisecond
	glancePoll = 2 * time.Millisecond
)

// working takes the engine's lock for a call that makes an apply, confirms
// one or puts one back, which can hold it for minutes, and has a glance say
// so while it does. Whatever else takes the lock is short.
func (e *Engine) working() (done func()) {
	e.mu.Lock()
	e.applying.Add(1)
	return func() {
		e.applying.Add(-1)
		e.mu.Unlock()
	}
}

// Glance is a look at the engine that never waits long.
type Glance struct {
	// Busy says an apply is being made, confirmed or undone right now. Only
	// Saved was read.
	Busy bool
	// Idle is what WhileIdle would answer, except that a committed record
	// left behind reads as idle: the next WhileIdle settles it, a look does
	// not. One this engine cannot settle is unfinished, as for WhileIdle.
	Idle Idle
	// Config is the configuration in force: the pending one while an apply
	// awaits its confirm, else the verified confirmed copy when the store is
	// unapplied and a copy exists, else the saved one, nil when there is none.
	Config *model.Config
	// Saved is the confirmed baseline configuration as the same look read it:
	// the verified copy when unapplied with a copy, else the saved one, nil
	// when there is none or it cannot be read.
	Saved *model.Config
	// Unapplied reports whether the saved configuration was not written by an
	// engine commit or could not be checked.
	Unapplied bool
}

// Glance reads what a status page needs in one look, and writes nothing. It
// answers Busy at once while an apply is being made, confirmed or undone, and
// never takes the store's lock, so one that runs for minutes does not hold it
// up. Anything else holds the engine's lock for a moment, which a glance
// waits out. When one holds it for longer, the answer is read from the files
// and from the apply awaiting its confirm, which is kept apart from the lock
// for this.
func (e *Engine) Glance() Glance {
	timeout := time.NewTimer(glanceWait)
	defer timeout.Stop()
	for !e.mu.TryLock() {
		if e.applying.Load() > 0 {
			return Glance{Busy: true, Saved: e.saved()}
		}
		select {
		case <-timeout.C:
			return e.look(e.pendingRef.Load())
		case <-time.After(glancePoll):
		}
	}
	defer e.mu.Unlock()
	return e.look(e.pending)
}

// Reader is a Glance for a process that makes no apply, such as a command run
// from the shell, which has no engine and takes no lock. It reads the record
// on disk, so an apply another Ostiole process is making or holds pending
// reads as IdlePending. A record whose process is gone reads as idle: nothing
// is applying, and the daemon settles or undoes it within seconds, which
// must not hold up whoever asks. A record that cannot be read says nothing
// about its owner, and stays unfinished.
type Reader struct{ e *Engine }

// NewReader returns a Reader over st.
func NewReader(st *store.Store) *Reader { return &Reader{New(st, nil, nil, nil)} }

// Glance reads the files alone and writes nothing.
func (r *Reader) Glance() Glance {
	g, unreadable := r.e.lookRecord(nil)
	if g.Idle == IdleUnfinished && !unreadable {
		g.Idle = IdleRan
	}
	return g
}

func (e *Engine) saved() *model.Config {
	return e.Confirmed()
}

// look reads the files for a glance, with p as the apply awaiting its
// confirm, if any.
func (e *Engine) look(p *pendingApply) Glance {
	g, _ := e.lookRecord(p)
	return g
}

// lookRecord is look, and says whether the record on disk could not be read.
func (e *Engine) lookRecord(p *pendingApply) (g Glance, unreadable bool) {
	_, unapplied, uerr := e.storeUnapplied()
	g = Glance{Saved: e.saved(), Unapplied: unapplied || uerr != nil}
	if p != nil {
		g.Idle, g.Config = IdlePending, p.cfg
		return g, false
	}
	g.Config = g.Saved
	raw, err := e.store.ReadState(store.PendingFile)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		g.Idle, unreadable = IdleUnfinished, true
	default:
		var r record
		if json.Unmarshal(raw, &r) != nil {
			// Damaged: the next read drops it, as WhileIdle's does.
			break
		}
		switch {
		case e.elsewhere(&r):
			g.Idle = IdlePending
		case !e.committed(&r), e.awaitsDaemon(&r):
			g.Idle = IdleUnfinished
		}
	}
	return g, unreadable
}

// undo puts back what p recorded, on a context of its own: the one the
// apply ran on may be what ran out. The record goes once it has worked, if
// it still carries p's id.
func (e *Engine) undo(ctx context.Context, p *pendingApply) error {
	return e.undoRecord(ctx, p, false)
}

func (e *Engine) undoRecord(ctx context.Context, p *pendingApply, locked bool) error {
	if !locked {
		unlock, err := e.store.Lock()
		if err != nil {
			e.log.Warn("could not lock the store to undo the apply; restoring without removing the record", "err", err)
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.revert)
			defer cancel()
			if rerr := e.restore(rctx, p); rerr != nil {
				return errors.Join(err, rerr)
			}
			return nil
		}
		defer unlock()
		r, err := e.readRecord()
		switch {
		case err != nil:
			// A read error is not proof another apply took over: restore.
		case r == nil:
			if e.store.CommitStamp() != p.baseStamp {
				e.log.Warn("another apply has committed since; skipping undo", "apply", p.id, "found", "none")
				return ErrUndone
			}
		case r.ID != p.id:
			e.log.Warn("another apply holds the record; skipping undo", "apply", p.id, "found", r.ID)
			return ErrUndone
		}
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.revert)
	defer cancel()
	if err := e.restore(rctx, p); err != nil {
		return err
	}
	if locked {
		e.clearRecord()
	} else {
		e.clearRecordIf(p.id)
	}
	return nil
}

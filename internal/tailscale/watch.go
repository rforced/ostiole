package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Link states the watcher reports for tailscaled's connection to its
// coordination server.
const (
	LinkOff        = "off" // turned off for good
	LinkOK         = "ok"
	LinkCutOff     = "cut-off"
	LinkRemoved    = "removed"
	LinkNeedsLogin = "needs-login"
)

const (
	pollEvery    = 10 * time.Second
	execTimeout  = 5 * time.Second
	cutOffGrace  = 30 * time.Second
	backAfter    = 60 * time.Second
	journalEvery = 30 * time.Second
	evidenceFor  = 90 * time.Second
	journalLimit = 1<<20 + 1
)

// Link is the watcher's current verdict on the node's link to control.
type Link struct {
	State string     // "" when there is nothing to say
	Since *time.Time // in the three trouble states: the first poll of the run
}

// Expect says whether Tailscale is expected to be running.
type Expect int

// Values of Expect.
const (
	ExpectHold Expect = iota
	ExpectYes
	ExpectNo
)

// Pending records an admin-initiated relogin for one tailscaled run and node
// key so it outlives an Ostiole restart.
type Pending struct {
	Invocation string `json:"invocation"`
	Key        string `json:"key"`
}

// PendingStore keeps the pending relogin across a restart of Ostiole.
type PendingStore interface {
	Load() (Pending, bool)
	Save(Pending) error
	Forget() error
}

// Watcher polls tailscaled's local status and checks cursor-scoped journal
// lines during an offline stretch to notice a node cut off or removed from
// its tailnet.
type Watcher struct {
	Client  *Client
	Config  func() Expect
	Package func(ctx context.Context) Expect
	Unit    string       // services.TailscaleUnit, passed in
	Cmd     Runner       // systemctl and journalctl; nil execs
	Pending PendingStore // nil keeps it in memory only
	Now     func() time.Time
	Log     *slog.Logger

	// cmdTimeout overrides execTimeout in tests; zero uses execTimeout.
	cmdTimeout time.Duration

	loadOnce sync.Once
	// Lock order: storeMu before mu. Link only takes mu.
	storeMu sync.Mutex
	mu      sync.Mutex
	link    Link
	state   watchState
}

type watchState struct {
	inRun      bool
	runSince   time.Time
	onlineAt   time.Time
	beforeRun  Link
	lastKey    string
	pkgNoCount int

	stretch stretch

	pending    Pending
	pendingID  uint64
	pendingSet bool
}

type stretch struct {
	active     bool
	invocation string
	mark       string
	read       string
	lastRead   time.Time
	failStreak int
	proof      time.Time
}

type pollClass int

const (
	classQuiet pollClass = iota
	classOffline
	classLogin
	classDown
)

type msgClass int

const (
	msgIgnore msgClass = iota
	msgRemoved
	msgOther
	msgLogin
)

type journalEntry struct {
	cursor  string
	message string
	hasMsg  bool
}

type journalOutcomeKind int

const (
	journalNone journalOutcomeKind = iota
	journalMark
	journalPass
	journalOverCap
	journalTimeout
	journalError
)

type journalOutcome struct {
	kind    journalOutcomeKind
	inv     string
	cursor  string
	entries []journalEntry
}

type pollInput struct {
	cfg       Expect
	pkg       Expect
	status    *Status
	statusErr error
	inv       string
	invOK     bool
	journal   journalOutcome
}

// classify maps one tailscaled journal MESSAGE to its rule class by exact
// prefix.
func classify(message string) msgClass {
	switch {
	case strings.HasPrefix(message, "Received error: PollNetMap: initial fetch failed 404: node not found"):
		return msgRemoved
	case strings.HasPrefix(message, "Received error: PollNetMap:"):
		return msgOther
	case strings.HasPrefix(message, "health(warnable=not-in-map-poll): ok"):
		return msgOther
	case strings.HasPrefix(message, "control: RegisterReq:"):
		return msgLogin
	case strings.HasPrefix(message, "Switching ipn state "):
		return msgLogin
	case strings.HasPrefix(message, "active login:"):
		return msgLogin
	default:
		return msgIgnore
	}
}

func (w *Watcher) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Watcher) cmd() Runner {
	if w.Cmd != nil {
		return w.Cmd
	}
	return execRunner{}
}

func (w *Watcher) log() *slog.Logger {
	if w.Log != nil {
		return w.Log
	}
	return slog.Default()
}

func (w *Watcher) timeout() time.Duration {
	if w.cmdTimeout > 0 {
		return w.cmdTimeout
	}
	return execTimeout
}

func (w *Watcher) loadPending() {
	if w.Pending == nil {
		return
	}
	p, ok := w.Pending.Load()
	if !ok || p.Invocation == "" {
		return
	}
	w.mu.Lock()
	if w.state.pending.Invocation == "" {
		w.state.pending = p
		w.state.pendingID++
		w.state.pendingSet = true
	}
	w.mu.Unlock()
}

// Run polls tailscaled until ctx is cancelled.
func (w *Watcher) Run(ctx context.Context) {
	w.loadOnce.Do(w.loadPending)
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		w.poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Link returns the current link verdict without blocking on execs or disk I/O.
func (w *Watcher) Link() Link {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.link
}

// Relogin answers whether the link reads removed and, if so, takes pending in
// memory in one locked step. settle(true) keeps and stores it; settle(false)
// drops a pending that this call took.
func (w *Watcher) Relogin() (settle func(started bool), ok bool) {
	w.mu.Lock()
	if w.link.State != LinkRemoved {
		w.mu.Unlock()
		return nil, false
	}
	tookNew := false
	p := w.state.pending
	if p.Invocation == "" {
		if w.state.stretch.invocation == "" {
			w.mu.Unlock()
			return nil, false
		}
		p = Pending{Invocation: w.state.stretch.invocation, Key: w.state.lastKey}
		w.state.pending = p
		w.state.pendingID++
		tookNew = true
	}
	id := w.state.pendingID
	w.mu.Unlock()

	var once sync.Once
	return func(started bool) {
		once.Do(func() {
			if !started {
				var (
					downgraded bool
					since      time.Time
				)
				w.mu.Lock()
				if tookNew && w.state.pendingID == id {
					w.state.pending = Pending{}
					w.state.pendingID++
					if !w.state.proofValid(w.now()) && w.link.State == LinkRemoved {
						since = w.state.runSince
						s := since
						w.link = Link{State: LinkCutOff, Since: &s}
						downgraded = true
					}
				}
				w.mu.Unlock()
				if downgraded {
					w.log().Warn("tailscale link", "state", LinkCutOff, "since", since.UTC().Format(time.RFC3339))
				}
				return
			}
			w.storeMu.Lock()
			defer w.storeMu.Unlock()
			w.mu.Lock()
			current := w.state.pendingID == id && w.state.pending == p
			if current {
				w.state.pendingSet = true
			}
			w.mu.Unlock()
			if !current || w.Pending == nil {
				return
			}
			if err := w.Pending.Save(p); err != nil {
				w.log().Warn("could not save pending Tailscale relogin", "err", err)
			}
		})
	}, true
}

func (w *Watcher) forgetPendingFile() {
	if w.Pending == nil {
		return
	}
	w.storeMu.Lock()
	defer w.storeMu.Unlock()
	w.mu.Lock()
	empty := w.state.pending.Invocation == ""
	w.mu.Unlock()
	if !empty {
		return
	}
	if err := w.Pending.Forget(); err != nil {
		w.log().Warn("could not remove pending Tailscale relogin", "err", err)
	}
}

func (w *Watcher) poll(ctx context.Context) {
	w.loadOnce.Do(w.loadPending)
	now := w.now()

	cfg := ExpectYes
	if w.Config != nil {
		cfg = w.Config()
	}
	switch cfg {
	case ExpectHold:
		return
	case ExpectNo:
		w.apply(pollInput{cfg: ExpectNo}, now)
		return
	}

	var st *Status
	var err error
	if w.Client == nil {
		err = errors.New("no tailscale client")
	} else {
		sctx, cancel := context.WithTimeout(ctx, w.timeout())
		st, err = w.Client.SelfStatus(sctx)
		cancel()
	}
	if ctx.Err() != nil {
		return
	}
	if isOnline(st, err) {
		w.apply(pollInput{cfg: ExpectYes, status: st}, now)
		return
	}

	pkg := ExpectYes
	if w.Package != nil {
		pctx, cancel := context.WithTimeout(ctx, w.timeout())
		pkg = w.Package(pctx)
		cancel()
	}
	if ctx.Err() != nil {
		return
	}

	in := pollInput{
		cfg:       ExpectYes,
		pkg:       pkg,
		status:    st,
		statusErr: err,
	}

	w.mu.Lock()
	snap := w.state
	w.mu.Unlock()

	// Two consecutive ExpectNo polls clear everything with no further execs.
	if pkg == ExpectNo && snap.pkgNoCount >= 1 {
		w.apply(in, now)
		return
	}

	effPkg := pkg
	if pkg == ExpectNo {
		effPkg = ExpectHold
	}
	class := classifyPoll(st, err, effPkg)
	willBeInRun := snap.inRun || class != classQuiet
	isOffline := err == nil && st != nil && st.BackendState == StateRunning
	polledKey := peerKey(st, err)
	keyChanged := polledKey != "" && snap.lastKey != "" && polledKey != snap.lastKey
	needPendingInv := snap.pending.Invocation != "" && (err != nil || st == nil || st.BackendState != StateNeedsLogin)
	needMark := isOffline && willBeInRun && (!snap.stretch.active || keyChanged || snap.stretch.mark == "")
	needPass := isOffline && willBeInRun && !needMark && now.Sub(snap.stretch.lastRead) >= journalEvery

	if needPendingInv || needMark || needPass {
		inv, invOK, invTimeout := w.readInvocation(ctx)
		if ctx.Err() != nil {
			return
		}
		in.inv, in.invOK = inv, invOK

		switch {
		case needMark:
			if invOK {
				in.journal = w.takeMark(ctx, inv)
			}
		case needPass:
			switch {
			case !invOK && invTimeout:
				in.journal = journalOutcome{kind: journalTimeout}
			case !invOK:
				in.journal = journalOutcome{kind: journalError}
			case inv != snap.stretch.invocation:
				in.journal = w.takeMark(ctx, inv)
			default:
				in.journal = w.readPass(ctx, inv, snap.stretch.read)
			}
		case isOffline && willBeInRun && invOK && inv != snap.stretch.invocation:
			in.journal = w.takeMark(ctx, inv)
		}
	}
	if ctx.Err() != nil {
		return
	}

	w.apply(in, now)
}

func (w *Watcher) apply(in pollInput, now time.Time) {
	w.mu.Lock()
	prev := w.link
	next, forget := w.state.step(prev, in, now)
	w.link = next
	w.mu.Unlock()

	if forget {
		w.forgetPendingFile()
	}
	if next.State != prev.State && (isTrouble(next.State) || isTrouble(prev.State)) {
		if next.Since != nil {
			w.log().Warn("tailscale link", "state", next.State, "since", next.Since.UTC().Format(time.RFC3339))
		} else {
			w.log().Warn("tailscale link", "state", next.State)
		}
	}
}

func (w *Watcher) readInvocation(ctx context.Context) (inv string, ok bool, timedOut bool) {
	if w.Unit == "" {
		return "", false, false
	}
	sctx, cancel := context.WithTimeout(ctx, w.timeout())
	defer cancel()
	out, err := w.cmd().Run(sctx, "systemctl", "show", w.Unit, "-p", "InvocationID", "--value")
	if err != nil {
		return "", false, isTimeout(sctx, err)
	}
	id := strings.TrimSpace(string(out))
	if id == "" || strings.ContainsAny(id, " \t\r\n") {
		return "", false, false
	}
	return id, true, false
}

func (w *Watcher) takeMark(ctx context.Context, inv string) journalOutcome {
	entries, overCap, _, err := w.readJournal(ctx,
		"_SYSTEMD_UNIT="+w.Unit,
		"_SYSTEMD_INVOCATION_ID="+inv,
		"--lines=1",
		"--output=json",
		"--output-fields=MESSAGE",
		"--no-pager",
		"--quiet",
	)
	if err != nil || overCap || len(entries) == 0 {
		return journalOutcome{kind: journalMark, inv: inv}
	}
	return journalOutcome{kind: journalMark, inv: inv, cursor: entries[len(entries)-1].cursor}
}

func (w *Watcher) readPass(ctx context.Context, inv, after string) journalOutcome {
	entries, overCap, timedOut, err := w.readJournal(ctx,
		"_SYSTEMD_UNIT="+w.Unit,
		"_SYSTEMD_INVOCATION_ID="+inv,
		"--after-cursor="+after,
		"--output=json",
		"--output-fields=MESSAGE",
		"--no-pager",
		"--quiet",
	)
	switch {
	case overCap:
		fresh := w.takeMark(ctx, inv)
		return journalOutcome{kind: journalOverCap, inv: inv, cursor: fresh.cursor}
	case timedOut:
		return journalOutcome{kind: journalTimeout}
	case err != nil:
		return journalOutcome{kind: journalError}
	default:
		return journalOutcome{kind: journalPass, inv: inv, entries: entries}
	}
}

func (w *Watcher) readJournal(ctx context.Context, args ...string) (entries []journalEntry, overCap, timedOut bool, err error) {
	pctx, cancel := context.WithTimeout(ctx, w.timeout())
	defer cancel()
	stdout, wait, err := w.cmd().Stream(pctx, "journalctl", args...)
	if err != nil {
		return nil, false, isTimeout(pctx, err), err
	}
	defer stdout.Close()

	raw, readErr := io.ReadAll(io.LimitReader(stdout, journalLimit))
	if len(raw) >= journalLimit {
		cancel()
		_, _ = io.Copy(io.Discard, stdout)
		_ = wait()
		return nil, true, false, nil
	}
	waitErr := wait()
	if readErr != nil {
		return nil, false, isTimeout(pctx, readErr), readErr
	}
	if waitErr != nil {
		return nil, false, isTimeout(pctx, waitErr), waitErr
	}
	return parseJournal(raw), false, false, nil
}

func parseJournal(raw []byte) []journalEntry {
	var out []journalEntry
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var obj struct {
			Cursor  string          `json:"__CURSOR"`
			Message json.RawMessage `json:"MESSAGE"`
		}
		if json.Unmarshal(line, &obj) != nil || obj.Cursor == "" {
			continue
		}
		e := journalEntry{cursor: obj.Cursor}
		if msg := bytes.TrimSpace(obj.Message); len(msg) > 0 && msg[0] == '"' {
			if json.Unmarshal(msg, &e.message) == nil {
				e.hasMsg = true
			}
		}
		out = append(out, e)
	}
	return out
}

func isTimeout(ctx context.Context, err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
}

func isOnline(st *Status, err error) bool {
	return err == nil && st != nil && st.BackendState == StateRunning && st.Self != nil && st.Self.Online
}

func peerKey(st *Status, err error) string {
	if err != nil || st == nil || st.Self == nil {
		return ""
	}
	return st.Self.PublicKey
}

func isTrouble(state string) bool {
	return state == LinkCutOff || state == LinkRemoved || state == LinkNeedsLogin
}

func classifyPoll(st *Status, err error, pkg Expect) pollClass {
	if pkg == ExpectHold {
		return classQuiet
	}
	if err != nil || st == nil {
		return classDown
	}
	switch st.BackendState {
	case StateRunning:
		return classOffline
	case StateNeedsLogin:
		return classLogin
	case StateStopped, StateNeedsMachineAuth:
		return classQuiet
	default:
		return classDown
	}
}

func (s *watchState) clearPending() bool {
	if s.pending.Invocation == "" && !s.pendingSet {
		return false
	}
	forget := s.pendingSet
	s.pending = Pending{}
	s.pendingID++
	s.pendingSet = false
	return forget
}

func (s *watchState) clearAll() bool {
	forget := s.clearPending()
	id := s.pendingID
	*s = watchState{pendingID: id}
	return forget
}

func (s *watchState) proofValid(now time.Time) bool {
	return s.stretch.active && !s.stretch.proof.IsZero() && now.Sub(s.stretch.proof) <= evidenceFor
}

// step advances the watcher state machine by one poll and returns the new Link
// and whether a stored pending relogin file should be removed.
func (s *watchState) step(prev Link, in pollInput, now time.Time) (Link, bool) {
	switch in.cfg {
	case ExpectHold:
		return prev, false
	case ExpectNo:
		forget := s.clearAll()
		return Link{State: LinkOff}, forget
	}

	if isOnline(in.status, in.statusErr) {
		s.pkgNoCount = 0
		s.stretch = stretch{}
		forget := s.clearPending()
		if s.inRun {
			if s.onlineAt.IsZero() {
				s.onlineAt = now
			}
			if now.Sub(s.onlineAt) >= backAfter {
				s.inRun = false
				s.runSince = time.Time{}
				s.onlineAt = time.Time{}
				s.beforeRun = Link{}
				s.lastKey = ""
			}
		}
		return Link{State: LinkOK}, forget
	}

	s.onlineAt = time.Time{}
	effPkg := in.pkg
	if in.pkg == ExpectNo {
		s.pkgNoCount++
		if s.pkgNoCount >= 2 {
			forget := s.clearAll()
			return Link{State: LinkOff}, forget
		}
		effPkg = ExpectHold
	} else {
		s.pkgNoCount = 0
	}

	polledKey := peerKey(in.status, in.statusErr)
	keyChanged := polledKey != "" && s.lastKey != "" && polledKey != s.lastKey

	// Evaluate pending relogin clear rules (3.2.1).
	forget := false
	if s.pending.Invocation != "" {
		switch {
		case in.statusErr == nil && in.status != nil && in.status.BackendState == StateNeedsLogin:
			forget = s.clearPending()
		case polledKey != "" && polledKey != s.pending.Key:
			forget = s.clearPending()
		case in.invOK && in.inv != s.pending.Invocation:
			forget = s.clearPending()
		}
	}

	class := classifyPoll(in.status, in.statusErr, effPkg)
	if !s.inRun {
		if class == classQuiet {
			s.stretch = stretch{}
			return Link{}, forget
		}
		s.inRun = true
		s.runSince = now
		if prev.State == LinkOff {
			s.beforeRun = Link{}
		} else {
			s.beforeRun = prev
		}
	}
	if polledKey != "" {
		s.lastKey = polledKey
	}

	isOffline := in.statusErr == nil && in.status != nil && in.status.BackendState == StateRunning
	if !isOffline {
		s.stretch = stretch{}
	} else {
		if keyChanged || (s.stretch.active && s.stretch.invocation != "" && in.invOK && in.inv != s.stretch.invocation) {
			s.stretch = stretch{}
		}
		s.applyJournal(in.journal, now)
	}

	pendingHolds := s.pending.Invocation != "" &&
		in.statusErr == nil && in.status != nil &&
		(in.status.BackendState == StateRunning || in.status.BackendState == StateStarting || in.status.BackendState == StateNoState) &&
		in.invOK && in.inv == s.pending.Invocation &&
		(polledKey == "" || polledKey == s.pending.Key)

	if pendingHolds {
		since := s.runSince
		return Link{State: LinkRemoved, Since: &since}, forget
	}
	if now.Sub(s.runSince) < cutOffGrace {
		return s.beforeRun, forget
	}
	since := s.runSince
	if class == classLogin {
		return Link{State: LinkNeedsLogin, Since: &since}, forget
	}
	if s.proofValid(now) {
		return Link{State: LinkRemoved, Since: &since}, forget
	}
	return Link{State: LinkCutOff, Since: &since}, forget
}

func (s *watchState) applyJournal(j journalOutcome, now time.Time) {
	switch j.kind {
	case journalNone:
		if !s.stretch.active {
			s.stretch = stretch{active: true}
		}
	case journalMark:
		sameInv := s.stretch.active && s.stretch.invocation == j.inv && j.inv != ""
		var proof time.Time
		if sameInv {
			proof = s.stretch.proof
		}
		if j.cursor == "" {
			s.stretch = stretch{active: true, invocation: j.inv, proof: proof}
			return
		}
		s.stretch = stretch{
			active:     true,
			invocation: j.inv,
			mark:       j.cursor,
			read:       j.cursor,
			lastRead:   now,
			proof:      proof,
		}
	case journalPass:
		s.stretch.lastRead = now
		s.stretch.failStreak = 0
		for _, e := range j.entries {
			s.stretch.read = e.cursor
			if !e.hasMsg {
				continue
			}
			switch classify(e.message) {
			case msgRemoved:
				s.stretch.proof = now
			case msgOther, msgLogin:
				s.stretch.proof = time.Time{}
			}
		}
	case journalOverCap:
		s.stretch.proof = time.Time{}
		s.stretch.failStreak = 0
		if j.cursor == "" {
			s.stretch.mark = ""
			s.stretch.read = ""
			return
		}
		s.stretch.invocation = j.inv
		s.stretch.mark = j.cursor
		s.stretch.read = j.cursor
		s.stretch.lastRead = now
	case journalTimeout:
		s.stretch.lastRead = now
		s.stretch.failStreak++
		if s.stretch.failStreak >= 2 {
			s.stretch.mark = ""
			s.stretch.read = ""
			s.stretch.failStreak = 0
		}
	case journalError:
		s.stretch.mark = ""
		s.stretch.read = ""
		s.stretch.failStreak = 0
	}
}

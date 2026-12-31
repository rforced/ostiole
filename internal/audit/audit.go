// Package audit keeps who did what on the router: applies and what became
// of them, sign-ins, accounts and tokens, Clears and the other actions an
// admin answers for. The log lives beside the configuration, outlasts
// restarts and updates, and is written by the daemon and the command line
// alike.
package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ostiole/internal/atomicfile"
	"ostiole/internal/logsearch"
)

// FileName is the log's file in the configuration directory.
const FileName = "audit.jsonl"

// Name is the log among the logs a Clear takes.
const Name = "audit"

const lockFile = ".audit.lock"

// Keep is how long an entry is kept, and MaxEntries how many at most.
const (
	Keep       = 365 * 24 * time.Hour
	MaxEntries = 10000
)

// Kinds of actor. The router itself, undoing an apply nobody confirmed,
// has none.
const (
	Account = "account"
	Token   = "token"
	Shell   = "shell"
)

// Actor is who did something: an account signed in to the UI, an API
// token, or someone at a shell on the router.
type Actor struct {
	Name string `json:"name,omitempty"`
	Kind string `json:"kind,omitempty"`
	// Role is the account's or the token's role at the time.
	Role string `json:"role,omitempty"`
	// Address is where the request came from, or a shell's SSH client.
	Address string `json:"address,omitempty"`
}

// Same reports whether a and b are one account, token or shell user.
func (a Actor) Same(b Actor) bool { return a.Kind == b.Kind && a.Name == b.Name }

// Who names the actor as a page shows it.
func (a Actor) Who() string {
	if a.Name == "" {
		return "Router"
	}
	return a.Name
}

// Actions, with what Target and Detail hold for each.
const (
	Apply             = "apply"   // Detail: the confirm window in seconds, empty for none; for one made at once, why the services were not told of the commit, if they were not
	Confirm           = "confirm" // Target: who applied; Detail: why the services were not told of the commit, if they were not
	Revert            = "revert"  // Target: who applied
	Expire            = "expire"  // Target: who applied; Detail: the window in seconds
	Recover           = "recover" // Target: who applied
	Init              = "init"
	SignIn            = "sign-in" // Detail: "passkey" for a sign-in with a passkey alone
	Password          = "password"
	Setup             = "setup"
	AccountCreate     = "account-create" // Target: the account; Detail: its role
	AccountDelete     = "account-delete" // Target: the account
	AccountRole       = "account-role"   // Target: the account; Detail: the new role
	AccountRename     = "account-rename" // Target: the old name; Detail: the new one
	TokensRevoked     = "tokens-revoked" // Target: the account, whose delete failed after this
	TokensMoved       = "tokens-moved"   // Target: the old name, whose rename failed after this; Detail: the name the tokens went to
	AccountPassword   = "account-password"
	TokenCreate       = "token-create" // Target: the token; Detail: its role, "metrics" or "certificates"
	TokenDelete       = "token-delete"
	LogClear          = "log-clear" // Target: the log as a sentence names it
	LogsClear         = "logs-clear"
	Reboot            = "reboot"
	Update            = "update" // Detail: the version
	OSUpdate          = "os-update"
	Backup            = "backup"        // Detail: "with accounts" or "without secrets"
	RemoteDelete      = "remote-delete" // Target: the copy
	RemoteDeleteAll   = "remote-delete-all"
	Capture           = "capture"           // Target: the interface
	TailscaleLogin    = "tailscale-login"   // Detail: empty once signed in, or "error: " and why not; a login that needs a browser is recorded when it ends
	TailscaleRelogin  = "tailscale-relogin" // Detail: as TailscaleLogin
	TailscaleLogout   = "tailscale-logout"
	TailscaleInstall  = "tailscale-install"    // Actor: the router; Target: who made the apply that ordered it; Detail: "ok", or "error: " and why not
	TailscaleRemove   = "tailscale-remove"     // Actor: the router; Target: as above; Detail: the logout's word ("ok", "skipped", "not attempted", "failed: " and why), or "error: " and why the removal failed
	TailscaleRetry    = "tailscale-retry"      // Actor: the administrator who pressed the button; Detail: "install" when it ordered the install of a package that went missing
	CronRun           = "cron-run"             // Target: the job
	ServiceRestart    = "service-restart"      // Target: the service; Detail: "failed" when it did not come back
	ServiceStart      = "service-start"        // Target: the service; Detail: "failed" when it did not start
	CertificateExport = "certificate-export"   // Target: the certificate
	LeftoversClear    = "leftovers-clear"      // Detail: the tables
	NetworkdRemove    = "networkd-unit-remove" // Target: the file name
	BlocklistImport   = "blocklist-import"     // Target: the list
	AISettings        = "ai.settings"          // Detail: AIDetail, never the key
	AIAsk             = "ai.ask"               // the actor and the time, nothing of the question or the answer
	ReportSummary     = "report.summary"       // the actor and the time, nothing of the digest or the reply
	AIExplain         = "ai.explain"           // the actor and the time, no target: nothing of the rule, the draft or the reply
	AIExplainLog      = "ai.explain.log"       // the actor and the time, no target: nothing of the log entry or the reply
	AILogAnalysis     = "ai.log-analysis"      // the actor and the time, no target: nothing of the digest or the reply

	MFATOTP         = "mfa-totp"
	MFAClear        = "mfa-clear"
	PasskeyAdd      = "passkey-add"       // Target: the passkey's name
	PasskeyRemove   = "passkey-remove"    // Target: the passkey's name
	PasskeyRename   = "passkey-rename"    // Target: the old name; Detail: the new one
	MFAPasskeyLogin = "mfa-passkey-login" //nolint:gosec // an action name, not a credential; only in old logs, Detail: "on" or "off"
	AccountMFAClear = "account-mfa-clear" // Target: the account
	MFABypass       = "mfa-bypass"        // Detail: how long, as a duration or in seconds
	MFABypassEnd    = "mfa-bypass-end"    //nolint:gosec // an action name, not a credential
)

// The actions of a restore of the accounts.
const (
	AccountsRestore       = "accounts-restore"        // Detail: RestoreDetail
	AccountsRestoreFailed = "accounts-restore-failed" // Detail: RestoreFailedDetail, what the failed restore left revoked
)

// What an AI settings event says of the key.
const (
	AIKeySet     = "key set"
	AIKeyRemoved = "key removed"
	AINoKey      = "no key"
)

// AIKeyState says whether a key is saved, as an AI settings event words it.
func AIKeyState(set bool) string {
	if set {
		return AIKeySet
	}
	return AINoKey
}

// AIDetail is the Detail of an AI settings event: an optional note, the
// switch, the report, log lines and log analysis switches when on, the
// endpoint's host, the model and what became of the key, left out when key is
// empty because it could not be told. Neither the key nor the endpoint's path
// is in it.
func AIDetail(note string, enabled, report, logs, analysis bool, host, model, key string) string {
	state := "off"
	if enabled {
		state = "on"
	}
	parts := []string{state}
	if report {
		parts = append(parts, "report summaries on")
	}
	if logs {
		parts = append(parts, "log lines on")
	}
	if analysis {
		parts = append(parts, "log analysis on")
	}
	if host != "" {
		parts = append(parts, "endpoint "+host)
	}
	if model == "" {
		model = "no model"
	} else {
		model = "model " + model
	}
	parts = append(parts, model)
	if key != "" {
		parts = append(parts, key)
	}
	if note != "" {
		parts = append([]string{note}, parts...)
	}
	return strings.Join(parts, ", ")
}

// RestoreDetail is the Detail of AccountsRestore: how many accounts a restore
// brought back and how many owned tokens it revoked.
func RestoreDetail(accounts, tokens int) string {
	return count(accounts, "account") + ", " + count(tokens, "owned token") + " revoked"
}

// RestoreFailedDetail is the Detail of AccountsRestoreFailed: the owned tokens
// a restore that failed could not put back.
func RestoreFailedDetail(tokens int) string { return count(tokens, "owned token") }

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// Event is one thing someone did.
type Event struct {
	Seq    uint64    `json:"seq"`
	Time   time.Time `json:"time"`
	Action string    `json:"action"`
	By     Actor     `json:"by"`
	Target string    `json:"target,omitempty"`
	Detail string    `json:"detail,omitempty"`
	// Text is the entry as a sentence, filled in when it is read, never
	// kept.
	Text string `json:"text,omitempty"`
}

// Search adds what the row shows, as a search of the log matches it: the
// same values as auditValues in web/src/lib/audit.ts.
func (e *Event) Search(a logsearch.Adder) {
	a.Add(e.Sentence())
	a.Add(e.By.Who())
	if e.By.Kind != Account {
		a.Add(e.By.Kind)
	}
	a.Add(e.By.Role)
	a.Add(e.By.Address)
}

// Sentence is the entry as the UI and the command line say it.
func (e *Event) Sentence() string {
	t, d := e.Target, e.Detail
	switch e.Action {
	case Apply:
		if w := window(d); w != "" {
			return "Applied the configuration, to be confirmed within " + w
		}
		return "Applied the configuration"
	case Confirm:
		return "Confirmed " + e.whose()
	case Revert:
		return "Reverted " + e.whose() + unappliedSuffix(d)
	case Expire:
		s := "Undid " + e.whose()
		if w := window(d); w != "" {
			s += ", not confirmed within " + w
		}
		return s + unappliedSuffix(d)
	case Recover:
		s := "Undid an unfinished apply"
		if t != "" {
			s = "Undid " + t + "'s unfinished apply"
		}
		return s + unappliedSuffix(d)
	case Init:
		return "Wrote a starter configuration"
	case SignIn:
		if d == "passkey" {
			return "Signed in with a passkey"
		}
		return "Signed in"
	case Password:
		return "Changed their password"
	case Setup:
		return "Created the first account"
	case AccountCreate:
		return "Created the account " + t + as(d)
	case AccountDelete:
		return "Deleted the account " + t
	case AccountRole:
		return "Changed " + t + "'s role to " + d
	case AccountRename:
		return "Renamed the account " + t + " to " + d
	case TokensRevoked:
		return "Revoked the tokens of the account " + t + ", which could not be deleted"
	case AccountsRestore:
		return "Restored the accounts from a backup: " + d
	case AccountsRestoreFailed:
		return "Could not restore the accounts from a backup; they are unchanged, but " + d + " could not be put back"
	case TokensMoved:
		return "Moved the tokens of the account " + t + " to " + d + ", but could not rename the account"
	case AccountPassword:
		return "Set a new password for " + t
	case TokenCreate:
		switch d {
		case "metrics":
			return "Created the token " + t + " for the metrics"
		case "certificates":
			return "Created the token " + t + " for certificates"
		}
		return "Created the token " + t + as(d)
	case TokenDelete:
		return "Deleted the token " + t
	case LogClear:
		return "Cleared the " + t
	case LogsClear:
		return "Cleared every log"
	case Reboot:
		return "Rebooted the router"
	case Update:
		if d == "" {
			return "Started updating Ostiole"
		}
		return "Started updating Ostiole to " + d
	case OSUpdate:
		return "Started installing operating system updates"
	case Backup:
		if d == "" {
			return "Downloaded a backup"
		}
		return "Downloaded a backup " + d
	case RemoteDelete:
		return "Deleted the copy " + t + " from the bucket"
	case RemoteDeleteAll:
		return "Deleted all copies from the bucket"
	case Capture:
		return "Captured packets on " + t
	case TailscaleLogin:
		if why, failed := strings.CutPrefix(d, "error: "); failed {
			return "Could not sign the router in to Tailscale: " + why
		}
		return "Signed the router in to Tailscale"
	case TailscaleRelogin:
		if why, failed := strings.CutPrefix(d, "error: "); failed {
			return "Could not sign the router in to Tailscale again: " + why
		}
		return "Signed the router in to Tailscale again"
	case TailscaleLogout:
		return "Signed the router out of Tailscale"
	case TailscaleInstall:
		if why, failed := strings.CutPrefix(d, "error: "); failed {
			return "Could not install Tailscale's package: " + why
		}
		return "Installed Tailscale's package" + orderedBy(t)
	case TailscaleRemove:
		if why, failed := strings.CutPrefix(d, "error: "); failed {
			return "Could not remove Tailscale's package: " + why
		}
		return "Removed Tailscale's package" + orderedBy(t) + logoutWord(d)
	case TailscaleRetry:
		if d == "install" {
			return "Asked for Tailscale's package to be installed"
		}
		return "Asked for Tailscale's package job to be tried again"
	case CronRun:
		return "Ran the cron job " + t
	case ServiceRestart:
		if d == "failed" {
			return "Restarted " + t + ", which did not come back"
		}
		return "Restarted " + t
	case ServiceStart:
		if d == "failed" {
			return "Tried to start " + t + ", which did not start"
		}
		return "Started " + t
	case CertificateExport:
		return "Downloaded the certificate " + t + " with its key"
	case LeftoversClear:
		if d == "" {
			return "Cleared leftover rules"
		}
		return "Cleared leftover rules: " + d
	case NetworkdRemove:
		return "Removed the networkd file " + t
	case BlocklistImport:
		return "Imported the blocklist " + t
	case AISettings:
		if d == "" {
			return "Changed the AI assistant settings"
		}
		return "Changed the AI assistant settings: " + d
	case AIAsk:
		return "Asked the AI assistant"
	case ReportSummary:
		return "Asked the AI assistant to summarise a status report"
	case AIExplain:
		return "Asked the AI assistant to explain part of the configuration"
	case AIExplainLog:
		return "Asked the AI assistant to explain a firewall log entry"
	case AILogAnalysis:
		return "Asked the AI assistant to analyse the logs"
	case MFATOTP:
		return "Set up an authenticator app"
	case MFAClear:
		return "Turned off multi-factor authentication"
	case PasskeyAdd:
		return "Added the passkey " + t
	case PasskeyRemove:
		return "Removed the passkey " + t
	case PasskeyRename:
		return "Renamed the passkey " + t + " to " + d
	case MFAPasskeyLogin:
		if d == "on" {
			return "Turned on passkey sign-in"
		}
		return "Turned off passkey sign-in"
	case AccountMFAClear:
		return "Turned off multi-factor authentication for " + t
	case MFABypass:
		if s := span(d); s != "" {
			return "Bypassed MFA for " + s
		}
		return "Bypassed MFA"
	case MFABypassEnd:
		return "Ended the MFA bypass"
	}
	return e.Action
}

// whose names the apply a confirm, revert or expiry was about.
func (e *Event) whose() string {
	switch e.Target {
	case "":
		return "an apply"
	case e.By.Name:
		return "their apply"
	}
	return e.Target + "'s apply"
}

func orderedBy(name string) string {
	if name == "" {
		return ""
	}
	return ", ordered by " + name
}

// logoutWord says how a removal left the node, from the word the removal
// job recorded.
func logoutWord(word string) string {
	switch {
	case word == "ok":
		return ", after signing the router out"
	case word == "skipped":
		return ", which had no sign-in to end"
	case word == "not attempted":
		return ", without telling the tailnet: remove the machine in its admin console"
	case strings.HasPrefix(word, "failed: "):
		return ", but could not sign the router out (" + strings.TrimPrefix(word, "failed: ") + "): remove the machine in the tailnet's admin console"
	}
	return ""
}

func as(role string) string {
	if role == "" {
		return ""
	}
	return " as " + role
}

// UnappliedNote is appended to Revert, Expire, and Recover details when the
// saved configuration remains unapplied.
const UnappliedNote = "saved configuration remains unapplied"

func unappliedSuffix(detail string) string {
	if strings.Contains(detail, UnappliedNote) {
		return ", " + UnappliedNote
	}
	return ""
}

// window says a confirm window given in seconds the way a person would.
func window(seconds string) string {
	seconds, _, _ = strings.Cut(seconds, "; ")
	n, err := strconv.Atoi(seconds)
	switch {
	case err != nil || n <= 0:
		return ""
	case n < 60:
		return strconv.Itoa(n) + " seconds"
	case n < 90:
		return "a minute"
	}
	return strconv.Itoa((n+30)/60) + " minutes"
}

// span says a duration the way a person would, from a Detail written as a
// duration ("15m0s") or in seconds ("900"). Anything else comes back as it
// is, and a span of nothing as an empty string.
func span(detail string) string {
	d, err := time.ParseDuration(detail)
	if err != nil {
		n, convErr := strconv.Atoi(detail)
		if convErr != nil {
			return detail
		}
		d = time.Duration(n) * time.Second
	}
	switch {
	case d <= 0:
		return ""
	case d < time.Minute:
		return units(int(d/time.Second), "second")
	case d%time.Hour == 0:
		return units(int(d/time.Hour), "hour")
	}
	return units(int((d+30*time.Second)/time.Minute), "minute")
}

func units(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}

// Seconds writes a confirm window as an apply's Detail.
func Seconds(d time.Duration) string {
	n := int(d.Round(time.Second) / time.Second)
	if n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// Log is the audit log of one configuration directory.
type Log struct {
	dir   string
	now   func() time.Time
	limit int

	mu   sync.Mutex
	subs map[chan Event]struct{}
}

// Open returns the log kept in dir. Nothing is read until asked.
func Open(dir string) *Log {
	return &Log{dir: dir, now: time.Now, limit: MaxEntries, subs: map[chan Event]struct{}{}}
}

// line is a line of the file: an entry, or the mark a Clear leaves of
// where the numbering got to.
type line struct {
	Event
	Next uint64 `json:"next,omitempty"`
}

// Add records what someone did, numbered after the newest entry and
// stamped now unless it has a time. A failure is logged, not returned: the
// action has happened either way. A nil log records nothing.
func (l *Log) Add(ev Event) {
	if l == nil {
		return
	}
	ev, err := l.add(ev)
	if err != nil {
		slog.Warn("could not write to the audit log", "action", ev.Action, "err", err)
		return
	}
	ev.Text = ev.Sentence()
	l.mu.Lock()
	defer l.mu.Unlock()
	for ch := range l.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (l *Log) add(ev Event) (Event, error) {
	unlock, err := l.lock()
	if err != nil {
		return ev, err
	}
	defer unlock()
	if ev.Time.IsZero() {
		ev.Time = l.now()
	}
	ev.Time = ev.Time.UTC()
	ev.Text = ""
	events, next, dropped, err := l.read()
	if err != nil {
		return ev, err
	}
	ev.Seq = next
	if dropped || len(events) >= l.limit {
		events = append(events[max(0, len(events)-l.limit+1):], ev)
		return ev, l.write(events, 0)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return ev, err
	}
	f, err := os.OpenFile(l.path(), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return ev, err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return ev, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return ev, err
	}
	return ev, f.Close()
}

// Events reads the log, oldest first, without the entries past Keep.
func (l *Log) Events() ([]Event, error) {
	events, _, _, err := l.read()
	return events, err
}

// Query reads a page of the log, newest first: the entries before the
// one numbered before, or from the newest when it is zero, that q matches,
// limit at most. held and oldest say what the log holds.
func (l *Log) Query(ctx context.Context, q logsearch.Query, before uint64, limit int) (page logsearch.Page[Event], held int, oldest time.Time, err error) {
	events, err := l.Events()
	if err != nil {
		return page, 0, time.Time{}, err
	}
	row := q.Row()
	match := func(e *Event) bool {
		if q.Empty() {
			return true
		}
		row.Reset()
		e.Search(&row)
		return row.Match()
	}
	page, err = logsearch.Walk(ctx, entries(events), before, limit, logsearch.DefaultBudget,
		func(e *Event) uint64 { return e.Seq }, func(e *Event) time.Time { return e.Time }, match)
	for i := range page.Entries {
		page.Entries[i].Text = page.Entries[i].Sentence()
	}
	if len(events) > 0 {
		oldest = events[0].Time
	}
	return page, len(events), oldest, err
}

// entries is the log as a walk reads it.
type entries []Event

func (s entries) Before(seq uint64, buf []Event) (int, bool) {
	end := len(s)
	if seq != 0 {
		end = sort.Search(len(s), func(i int) bool { return s[i].Seq >= seq })
	}
	n := 0
	for i := end - 1; i >= 0 && n < len(buf); i-- {
		buf[n] = s[i]
		n++
	}
	return n, end > n
}

// Clear empties the log. The numbering carries on, so what is recorded
// next, the Clear itself among it, comes after every entry a page showed.
func (l *Log) Clear() error {
	if l == nil {
		return nil
	}
	unlock, err := l.lock()
	if err != nil {
		return err
	}
	defer unlock()
	_, next, _, err := l.read()
	if err != nil {
		return err
	}
	return l.write(nil, next)
}

// Subscribe hands over what this process records from now on, until
// cancel. What another process records shows at the next read.
func (l *Log) Subscribe(buffer int) (<-chan Event, func()) {
	ch := make(chan Event, buffer)
	l.mu.Lock()
	l.subs[ch] = struct{}{}
	l.mu.Unlock()
	return ch, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if _, ok := l.subs[ch]; ok {
			delete(l.subs, ch)
			close(ch)
		}
	}
}

func (l *Log) path() string { return filepath.Join(l.dir, FileName) }

// read parses the file: the entries within Keep, oldest first, the number
// the next one takes, and whether any were past Keep. A line cut short by
// a crash is skipped.
func (l *Log) read() (events []Event, next uint64, dropped bool, err error) {
	raw, err := os.ReadFile(l.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, 1, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	cutoff := l.now().Add(-Keep)
	next = 1
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var ln line
		if err := json.Unmarshal(sc.Bytes(), &ln); err != nil {
			continue
		}
		if ln.Action == "" {
			next = max(next, ln.Next)
			continue
		}
		next = max(next, ln.Seq+1)
		if ln.Time.Before(cutoff) {
			dropped = true
			continue
		}
		events = append(events, ln.Event)
	}
	if err := sc.Err(); err != nil {
		return nil, 0, false, fmt.Errorf("read %s: %w", l.path(), err)
	}
	return events, next, dropped, nil
}

// write replaces the file with events, led by a mark of the numbering when
// mark is set.
func (l *Log) write(events []Event, mark uint64) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	if mark > 0 {
		if err := enc.Encode(line{Next: mark}); err != nil {
			return err
		}
	}
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return atomicfile.Write(l.path(), b.Bytes(), 0o600)
}

// lock takes the log's lock, which the daemon and the command line share.
func (l *Log) lock() (func(), error) {
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(l.dir, lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock the audit log: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

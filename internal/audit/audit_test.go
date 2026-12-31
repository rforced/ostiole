package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"ostiole/internal/logsearch"
	"ostiole/internal/logsearch/logsearchtest"
)

var (
	alice = Actor{Name: "alice", Kind: Account, Role: "admin", Address: "192.0.2.5"}
	bob   = Actor{Name: "bob", Kind: Account, Role: "operator", Address: "192.0.2.6"}
)

func seqs(events []Event) []uint64 {
	out := make([]uint64, len(events))
	for i, e := range events {
		out[i] = e.Seq
	}
	return out
}

func equal(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestEntriesAreNumberedAndKeptInOrder(t *testing.T) {
	l := Open(t.TempDir())
	l.Add(Event{Action: SignIn, By: alice})
	l.Add(Event{Action: Apply, By: alice})
	l.Add(Event{Action: Confirm, By: bob, Target: "alice"})
	got, err := l.Events()
	if err != nil {
		t.Fatal(err)
	}
	if !equal(seqs(got), []uint64{1, 2, 3}) {
		t.Fatalf("seqs = %v", seqs(got))
	}
	if got[2].By != bob || got[2].Target != "alice" || got[2].Time.IsZero() {
		t.Errorf("last = %+v", got[2])
	}
	if got[0].Text != "" {
		t.Errorf("the sentence was kept in the file: %q", got[0].Text)
	}
}

func TestAReopenedLogNumbersOn(t *testing.T) {
	dir := t.TempDir()
	Open(dir).Add(Event{Action: SignIn, By: alice})
	Open(dir).Add(Event{Action: SignIn, By: bob})
	got, err := Open(dir).Events()
	if err != nil {
		t.Fatal(err)
	}
	if !equal(seqs(got), []uint64{1, 2}) {
		t.Fatalf("seqs = %v", seqs(got))
	}
}

func TestTwoWritersNeverShareANumber(t *testing.T) {
	dir := t.TempDir()
	daemon, shell := Open(dir), Open(dir)
	var wg sync.WaitGroup
	for _, l := range []*Log{daemon, shell} {
		wg.Go(func() {
			for range 20 {
				l.Add(Event{Action: SignIn, By: alice})
			}
		})
	}
	wg.Wait()
	got, err := daemon.Events()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 40 {
		t.Fatalf("%d entries, want 40", len(got))
	}
	for i, e := range got {
		if e.Seq != uint64(i+1) {
			t.Fatalf("entry %d numbered %d", i, e.Seq)
		}
	}
}

func TestQueryPagesNewestFirstAndSearches(t *testing.T) {
	l := Open(t.TempDir())
	for range 3 {
		l.Add(Event{Action: SignIn, By: alice})
	}
	l.Add(Event{Action: AccountRole, By: alice, Target: "bob", Detail: "viewer"})
	l.Add(Event{Action: SignIn, By: bob})
	ctx := context.Background()

	page, held, oldest, err := l.Query(ctx, logsearch.Parse(""), 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if held != 5 || oldest.IsZero() || !equal(seqs(page.Entries), []uint64{5, 4}) || !page.More {
		t.Fatalf("first page = %v more %v, held %d", seqs(page.Entries), page.More, held)
	}
	if page.Entries[1].Text != "Changed bob's role to viewer" {
		t.Errorf("text = %q", page.Entries[1].Text)
	}
	page, _, _, err = l.Query(ctx, logsearch.Parse(""), page.Next, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !equal(seqs(page.Entries), []uint64{3, 2}) {
		t.Fatalf("second page = %v", seqs(page.Entries))
	}

	for q, want := range map[string][]uint64{
		"192.0.2.6":    {5},
		"role viewer":  {4},
		"signed alice": {3, 2, 1},
		"operator":     {5},
		"nobody":       {},
	} {
		page, _, _, err := l.Query(ctx, logsearch.Parse(q), 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if !equal(seqs(page.Entries), want) {
			t.Errorf("%q found %v, want %v", q, seqs(page.Entries), want)
		}
	}
}

func TestClearKeepsTheNumbering(t *testing.T) {
	l := Open(t.TempDir())
	l.Add(Event{Action: SignIn, By: alice})
	l.Add(Event{Action: SignIn, By: bob})
	if err := l.Clear(); err != nil {
		t.Fatal(err)
	}
	if got, _ := l.Events(); len(got) != 0 {
		t.Fatalf("after Clear: %v", got)
	}
	l.Add(Event{Action: LogClear, By: alice, Target: "audit log"})
	got, err := Open(l.dir).Events()
	if err != nil {
		t.Fatal(err)
	}
	if !equal(seqs(got), []uint64{3}) {
		t.Fatalf("seqs = %v, want [3]", seqs(got))
	}
}

func TestEntriesPastAYearGo(t *testing.T) {
	l := Open(t.TempDir())
	now := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	l.Add(Event{Action: SignIn, By: alice, Time: now.Add(-Keep - time.Hour)})
	l.Add(Event{Action: SignIn, By: bob, Time: now.Add(-time.Hour)})
	got, err := l.Events()
	if err != nil {
		t.Fatal(err)
	}
	if !equal(seqs(got), []uint64{2}) {
		t.Fatalf("seqs = %v", seqs(got))
	}
	l.Add(Event{Action: SignIn, By: bob})
	raw, err := os.ReadFile(filepath.Join(l.dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if n := countLines(raw); n != 2 {
		t.Errorf("the file kept %d lines, want 2:\n%s", n, raw)
	}
}

func TestTheOldestGoPastTheCap(t *testing.T) {
	l := Open(t.TempDir())
	l.limit = 3
	for range 5 {
		l.Add(Event{Action: SignIn, By: alice})
	}
	got, err := l.Events()
	if err != nil {
		t.Fatal(err)
	}
	if !equal(seqs(got), []uint64{3, 4, 5}) {
		t.Fatalf("seqs = %v", seqs(got))
	}
}

func TestALineCutShortIsSkipped(t *testing.T) {
	l := Open(t.TempDir())
	l.Add(Event{Action: SignIn, By: alice})
	f, err := os.OpenFile(filepath.Join(l.dir, FileName), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":2,"time":"2026-10`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := l.Events()
	if err != nil {
		t.Fatal(err)
	}
	if !equal(seqs(got), []uint64{1}) {
		t.Fatalf("seqs = %v", seqs(got))
	}
}

func TestSubscribersHearWhatIsRecorded(t *testing.T) {
	l := Open(t.TempDir())
	ch, cancel := l.Subscribe(4)
	defer cancel()
	l.Add(Event{Action: Reboot, By: alice})
	select {
	case e := <-ch:
		if e.Seq != 1 || e.Text != "Rebooted the router" {
			t.Errorf("heard %+v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("heard nothing")
	}
}

func TestANilLogRecordsNothing(t *testing.T) {
	var l *Log
	l.Add(Event{Action: SignIn, By: alice})
	if err := l.Clear(); err != nil {
		t.Fatal(err)
	}
}

func TestSearchMatchesWhatThePageShows(t *testing.T) {
	for _, c := range logsearchtest.Cases(t, "audit") {
		var e Event
		if err := json.Unmarshal(c.Entry, &e); err != nil {
			t.Fatal(err)
		}
		var got logsearchtest.Recorder
		e.Search(&got)
		if len(got) != len(c.Values) {
			t.Errorf("%s: values %q, want %q", c.Why, got, c.Values)
			continue
		}
		for i := range got {
			if got[i] != c.Values[i] {
				t.Errorf("%s: values %q, want %q", c.Why, got, c.Values)
				break
			}
		}
	}
}

func TestShellActorIsWhoLoggedIn(t *testing.T) {
	names := map[string]string{"0": "root", "1000": "carol"}
	lookup := func(uid string) string {
		if n, ok := names[uid]; ok {
			return n
		}
		return uid
	}
	env := func(vars map[string]string) func(string) string {
		return func(k string) string { return vars[k] }
	}
	cases := []struct {
		why      string
		loginUID string
		env      map[string]string
		uid      int
		want     Actor
	}{
		{"sudo after an SSH login", "1000", map[string]string{"SUDO_USER": "carol"}, 0,
			Actor{Name: "carol", Kind: Shell}},
		{"root over SSH", "0", map[string]string{"SSH_CONNECTION": "192.0.2.7 50000 192.0.2.1 22"}, 0,
			Actor{Name: "root", Kind: Shell, Address: "192.0.2.7"}},
		{"no login recorded, sudo", unsetLoginUID, map[string]string{"SUDO_USER": "carol"}, 0,
			Actor{Name: "carol", Kind: Shell}},
		{"no login recorded", "", map[string]string{"SSH_CLIENT": "2001:db8::7 50000 22"}, 1000,
			Actor{Name: "carol", Kind: Shell, Address: "2001:db8::7"}},
		{"a user ID with no name", unsetLoginUID, nil, 4242, Actor{Name: "4242", Kind: Shell}},
	}
	for _, c := range cases {
		got := shellActor(func() string { return c.loginUID }, env(c.env), lookup, c.uid)
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", c.why, got, c.want)
		}
	}
}

func countLines(raw []byte) int {
	n := 0
	for _, b := range raw {
		if b == '\n' {
			n++
		}
	}
	return n
}

func TestAIEventsNeverCarryAKey(t *testing.T) {
	detail := AIDetail("", true, false, false, false, "api.example.com", "example-org/model-1", AIKeySet)
	if detail != "on, endpoint api.example.com, model example-org/model-1, key set" {
		t.Errorf("detail = %q", detail)
	}
	// Each boolean's position is pinned on its own.
	if got := AIDetail("", false, true, false, false, "api.example.com", "example-org/model-1", AIKeySet); got != "off, report summaries on, endpoint api.example.com, model example-org/model-1, key set" {
		t.Errorf("report alone = %q", got)
	}
	if got := AIDetail("", false, false, true, false, "api.example.com", "example-org/model-1", AIKeySet); got != "off, log lines on, endpoint api.example.com, model example-org/model-1, key set" {
		t.Errorf("logs alone = %q", got)
	}
	if got := AIDetail("", false, false, false, true, "api.example.com", "example-org/model-1", AIKeySet); got != "off, log analysis on, endpoint api.example.com, model example-org/model-1, key set" {
		t.Errorf("analysis alone = %q", got)
	}
	if got := AIDetail("", true, true, false, false, "api.example.com", "example-org/model-1", AIKeySet); got != "on, report summaries on, endpoint api.example.com, model example-org/model-1, key set" {
		t.Errorf("detail with the report switch = %q", got)
	}
	if got := AIDetail("", true, false, true, false, "api.example.com", "example-org/model-1", AIKeySet); got != "on, log lines on, endpoint api.example.com, model example-org/model-1, key set" {
		t.Errorf("detail with the logs switch = %q", got)
	}
	if got := AIDetail("", true, true, true, true, "api.example.com", "example-org/model-1", AIKeySet); got != "on, report summaries on, log lines on, log analysis on, endpoint api.example.com, model example-org/model-1, key set" {
		t.Errorf("detail with all switches = %q", got)
	}
	if got := AIDetail("restored from a backup", false, true, false, false, "192.0.2.7:11434", "m", AINoKey); got != "restored from a backup, off, report summaries on, endpoint 192.0.2.7:11434, model m, no key" {
		t.Errorf("restore detail = %q", got)
	}
	if got := AIDetail("restored from a backup", false, false, true, false, "192.0.2.7:11434", "m", AINoKey); got != "restored from a backup, off, log lines on, endpoint 192.0.2.7:11434, model m, no key" {
		t.Errorf("restore detail with logs = %q", got)
	}
	if got := AIDetail("restored from a backup", false, false, false, true, "192.0.2.7:11434", "m", AINoKey); got != "restored from a backup, off, log analysis on, endpoint 192.0.2.7:11434, model m, no key" {
		t.Errorf("restore detail with analysis = %q", got)
	}
	if got := AIDetail("", false, false, false, false, "api.example.com", "", AIKeyRemoved); got != "off, endpoint api.example.com, no model, key removed" {
		t.Errorf("detail without a model = %q", got)
	}
	if got := AIDetail("unreadable settings cleared", false, false, false, false, "", "", ""); got != "unreadable settings cleared, off, no model" {
		t.Errorf("detail with no word on the key = %q", got)
	}
	for _, c := range []struct {
		ev   Event
		want string
	}{
		{Event{Action: AISettings, Detail: detail}, "Changed the AI assistant settings: on, endpoint api.example.com, model example-org/model-1, key set"},
		{Event{Action: AISettings}, "Changed the AI assistant settings"},
		{Event{Action: AIAsk}, "Asked the AI assistant"},
		{Event{Action: ReportSummary}, "Asked the AI assistant to summarise a status report"},
		{Event{Action: AIExplain}, "Asked the AI assistant to explain part of the configuration"},
		{Event{Action: AIExplain, Target: "r-1", Detail: "rule"}, "Asked the AI assistant to explain part of the configuration"},
		{Event{Action: AIExplainLog}, "Asked the AI assistant to explain a firewall log entry"},
		{Event{Action: AIExplainLog, Target: "42", Detail: "log"}, "Asked the AI assistant to explain a firewall log entry"},
		{Event{Action: AILogAnalysis}, "Asked the AI assistant to analyse the logs"},
		{Event{Action: AILogAnalysis, Target: "abc", Detail: "log"}, "Asked the AI assistant to analyse the logs"},
		{Event{Action: NetworkdRemove, Target: "05-eth0.network"}, "Removed the networkd file 05-eth0.network"},
	} {
		if got := c.ev.Sentence(); got != c.want {
			t.Errorf("%s: %q, want %q", c.ev.Action, got, c.want)
		}
	}
}

// A delete or rename that failed after its tokens changed must not read as
// done.
func TestAccountSentencesNeverReadAFailureAsDone(t *testing.T) {
	for _, c := range []struct {
		ev   Event
		want string
	}{
		{Event{Action: AccountDelete, Target: "bob"}, "Deleted the account bob"},
		{Event{Action: AccountRename, Target: "bob", Detail: "carol"}, "Renamed the account bob to carol"},
		{Event{Action: TokensRevoked, Target: "bob"}, "Revoked the tokens of the account bob, which could not be deleted"},
		{Event{Action: TokensMoved, Target: "bob", Detail: "carol"}, "Moved the tokens of the account bob to carol, but could not rename the account"},
		{Event{Action: AccountsRestore, Detail: RestoreDetail(3, 1)}, "Restored the accounts from a backup: 3 accounts, 1 owned token revoked"},
		{Event{Action: AccountsRestoreFailed, Detail: RestoreFailedDetail(2)}, "Could not restore the accounts from a backup; they are unchanged, but 2 owned tokens could not be put back"},
		{Event{Action: AccountsRestoreFailed, Detail: RestoreFailedDetail(1)}, "Could not restore the accounts from a backup; they are unchanged, but 1 owned token could not be put back"},
	} {
		if got := c.ev.Sentence(); got != c.want {
			t.Errorf("%s: %q, want %q", c.ev.Action, got, c.want)
		}
	}
}

// The package jobs are the router's own, so the sentence names who made the
// apply that ordered them, and a failure never reads as done.
func TestTailscalePackageSentences(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		ev   Event
		want string
	}{
		{Event{Action: TailscaleInstall, Target: "alice", Detail: "ok"}, "Installed Tailscale's package, ordered by alice"},
		{Event{Action: TailscaleInstall, Detail: "ok"}, "Installed Tailscale's package"},
		{Event{Action: TailscaleInstall, Target: "alice", Detail: "error: the repository could not be read"}, "Could not install Tailscale's package: the repository could not be read"},
		{Event{Action: TailscaleRemove, Target: "alice", Detail: "ok"}, "Removed Tailscale's package, ordered by alice, after signing the router out"},
		{Event{Action: TailscaleRemove, Target: "alice", Detail: "skipped"}, "Removed Tailscale's package, ordered by alice, which had no sign-in to end"},
		{Event{Action: TailscaleRemove, Detail: "not attempted"}, "Removed Tailscale's package, without telling the tailnet: remove the machine in its admin console"},
		{Event{Action: TailscaleRemove, Target: "alice", Detail: "failed: no route to host"}, "Removed Tailscale's package, ordered by alice, but could not sign the router out (no route to host): remove the machine in the tailnet's admin console"},
		{Event{Action: TailscaleRemove, Target: "alice", Detail: "error: the package manager refused"}, "Could not remove Tailscale's package: the package manager refused"},
		{Event{Action: TailscaleLogin}, "Signed the router in to Tailscale"},
		{Event{Action: TailscaleLogin, Detail: "error: invalid key: not found"}, "Could not sign the router in to Tailscale: invalid key: not found"},
		{Event{Action: TailscaleRelogin}, "Signed the router in to Tailscale again"},
		{Event{Action: TailscaleRelogin, Detail: "error: invalid key: not found"}, "Could not sign the router in to Tailscale again: invalid key: not found"},
		{Event{Action: TailscaleRetry, By: Actor{Name: "alice", Kind: Account}}, "Asked for Tailscale's package job to be tried again"},
		{Event{Action: TailscaleRetry, By: Actor{Name: "alice", Kind: Account}, Detail: "install"}, "Asked for Tailscale's package to be installed"},
	} {
		if got := c.ev.Sentence(); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.ev.Action, c.ev.Detail, got, c.want)
		}
	}
}

func TestRecoverSentenceDropsAtStart(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		ev   Event
		want string
	}{
		{Event{Action: Recover}, "Undid an unfinished apply"},
		{Event{Action: Recover, Target: "alice"}, "Undid alice's unfinished apply"},
	} {
		if got := c.ev.Sentence(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.ev, got, c.want)
		}
	}
}

func TestAuditSentencesRenderUnappliedNoteAndExpireWindow(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		ev   Event
		want string
	}{
		{
			Event{Action: Revert, By: bob, Target: "alice", Detail: "saved configuration remains unapplied"},
			"Reverted alice's apply, saved configuration remains unapplied",
		},
		{
			Event{Action: Revert, By: alice, Target: "alice"},
			"Reverted their apply",
		},
		{
			Event{Action: Expire, Target: "alice", Detail: "60; saved configuration remains unapplied"},
			"Undid alice's apply, not confirmed within a minute, saved configuration remains unapplied",
		},
		{
			Event{Action: Expire, Target: "alice", Detail: "saved configuration remains unapplied"},
			"Undid alice's apply, saved configuration remains unapplied",
		},
		{
			Event{Action: Expire, Target: "alice", Detail: "60"},
			"Undid alice's apply, not confirmed within a minute",
		},
		{
			Event{Action: Recover, Detail: "saved configuration remains unapplied"},
			"Undid an unfinished apply, saved configuration remains unapplied",
		},
		{
			Event{Action: Recover, Target: "alice", Detail: "saved configuration remains unapplied"},
			"Undid alice's unfinished apply, saved configuration remains unapplied",
		},
	} {
		if got := c.ev.Sentence(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.ev, got, c.want)
		}
	}
}

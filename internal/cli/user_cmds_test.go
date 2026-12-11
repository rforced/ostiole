package cli

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
)

func runUsers(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := newUsersCmd(&globals{configDir: dir})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// accountWithToken is an administrator and watcher, who owns a token.
func accountWithToken(t *testing.T) (dir string, tokens *auth.Tokens) {
	t.Helper()
	dir = t.TempDir()
	svc, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Setup("admin", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if err := svc.CreateUser("watcher", "correct horse battery", auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	tokens, err = auth.NewTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tokens.Create("kept", auth.RoleViewer, 0, "admin", "watcher", auth.Limits{}); err != nil {
		t.Fatal(err)
	}
	return dir, tokens
}

// An account and its tokens part together, from the console as from the API.
func TestUsersDeleteAndRenameTakeTheTokensAlong(t *testing.T) {
	t.Parallel()
	dir, tokens := accountWithToken(t)

	if out, err := runUsers(t, dir, "rename", "watcher", "observer"); err != nil {
		t.Fatalf("rename: %v %q", err, out)
	}
	if n := len(tokens.ListOwned("observer")); n != 1 {
		t.Errorf("%d tokens followed the rename, want 1", n)
	}
	if out, err := runUsers(t, dir, "delete", "observer"); err != nil {
		t.Fatalf("delete: %v %q", err, out)
	}
	if n := len(tokens.ListOwned("observer")); n != 0 {
		t.Errorf("%d tokens left for a deleted account", n)
	}
}

// A delete the accounts refuse leaves the tokens.
func TestUsersDeleteThatIsRefusedKeepsTheTokens(t *testing.T) {
	t.Parallel()
	dir, tokens := accountWithToken(t)
	if _, _, err := tokens.Create("mine", auth.RoleAdmin, 0, "admin", "admin", auth.Limits{}); err != nil {
		t.Fatal(err)
	}
	if out, err := runUsers(t, dir, "delete", "admin"); !errors.Is(err, auth.ErrLastAdmin) {
		t.Fatalf("delete the last administrator: %v %q, want ErrLastAdmin", err, out)
	}
	if n := len(tokens.ListOwned("admin")); n != 1 {
		t.Errorf("%d tokens left, want 1", n)
	}
}

func eventsOf(t *testing.T, dir string) []audit.Event {
	t.Helper()
	events, err := audit.Open(dir).Events()
	if err != nil {
		t.Fatal(err)
	}
	return events
}

// The console records what it did, and says what is left when a change
// failed after its tokens changed and they could not be put back. The store
// does not fail on cue, so the change is swapped for one that does; the
// swap also pins that the commands use the shared change and not their own.
// These tests are not parallel because they swap variables.
func TestUsersChangeThatCouldNotBeUndoneIsRecordedAsItHappened(t *testing.T) {
	undone := errors.Join(errors.New("rename /secret/dir/users.json: file exists"), fmt.Errorf("%w: rename /secret/dir/tokens.json: file exists", auth.ErrUndoFailed))
	cases := []struct {
		name   string
		args   []string
		action string
		detail string
		says   []string
	}{
		{"delete", []string{"delete", "watcher"}, audit.TokensRevoked, "", []string{"deleting watcher failed", "still there", "tokens are revoked"}},
		{"rename", []string{"rename", "watcher", "observer"}, audit.TokensMoved, "observer", []string{"renaming watcher failed", "keeps its name", "owned by observer"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wasDelete, wasRename := deleteAccount, renameAccount
			t.Cleanup(func() { deleteAccount, renameAccount = wasDelete, wasRename })
			deleteAccount = func(*auth.Service, *auth.Tokens, string) error { return undone }
			renameAccount = func(*auth.Service, *auth.Tokens, string, string) error { return undone }
			dir, _ := accountWithToken(t)

			out, err := runUsers(t, dir, c.args...)
			if err == nil || !errors.Is(err, auth.ErrUndoFailed) {
				t.Fatalf("%v %q, want an error that is ErrUndoFailed", err, out)
			}
			for _, want := range c.says {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error %q lacks %q", err, want)
				}
			}
			events := eventsOf(t, dir)
			if len(events) != 1 {
				t.Fatalf("recorded %+v, want one %s on watcher %q", events, c.action, c.detail)
			}
			if events[0].Action != c.action || events[0].Target != "watcher" || events[0].Detail != c.detail {
				t.Errorf("recorded %+v, want one %s on watcher %q", events, c.action, c.detail)
			}
			if s := events[0].Sentence(); strings.Contains(s, "Deleted the") || strings.Contains(s, "Renamed the") {
				t.Errorf("the entry reads as done: %q", s)
			}
		})
	}
}

// A change that was refused records nothing, and neither does a rename to
// the same name.
func TestUsersChangesThatChangedNothingRecordNothing(t *testing.T) {
	dir, _ := accountWithToken(t)
	for _, args := range [][]string{
		{"rename", "watcher", "watcher"},
		{"rename", "watcher", "admin"},
		{"delete", "ghost"},
		{"delete", "admin"},
	} {
		_, _ = runUsers(t, dir, args...)
	}
	if events := eventsOf(t, dir); len(events) != 0 {
		t.Errorf("recorded %+v", events)
	}
}

// A change that failed and was undone, as a save error that left the tokens
// where they were, records nothing: the console is not to say it undid
// something it did not leave undone. The change is swapped for one that fails
// so; these tests are not parallel because they swap variables.
func TestUsersChangeThatFailedAndWasUndoneRecordsNothing(t *testing.T) {
	wasDelete, wasRename := deleteAccount, renameAccount
	t.Cleanup(func() { deleteAccount, renameAccount = wasDelete, wasRename })
	failed := errors.New("no space left on device")
	deleteAccount = func(*auth.Service, *auth.Tokens, string) error { return failed }
	renameAccount = func(*auth.Service, *auth.Tokens, string, string) error { return failed }
	dir, _ := accountWithToken(t)
	for _, args := range [][]string{{"delete", "watcher"}, {"rename", "watcher", "observer"}} {
		out, err := runUsers(t, dir, args...)
		if !errors.Is(err, failed) || errors.Is(err, auth.ErrUndoFailed) {
			t.Errorf("%v: %v %q, want the save's error alone", args, err, out)
		}
	}
	if events := eventsOf(t, dir); len(events) != 0 {
		t.Errorf("recorded %+v", events)
	}
}

// What the console did is on the record, as the change it was.
func TestUsersRecordWhatTheyDid(t *testing.T) {
	dir, _ := accountWithToken(t)
	if out, err := runUsers(t, dir, "rename", "watcher", "observer"); err != nil {
		t.Fatalf("%v %q", err, out)
	}
	if out, err := runUsers(t, dir, "delete", "observer"); err != nil {
		t.Fatalf("%v %q", err, out)
	}
	events := eventsOf(t, dir)
	if len(events) != 2 || events[0].Action != audit.AccountRename || events[0].Detail != "observer" || events[1].Action != audit.AccountDelete || events[1].Target != "observer" || events[1].Detail != "" {
		t.Errorf("recorded %+v", events)
	}
}

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
)

// ownedByWatcher makes an account with a token of its own, then breaks
// tokens.json. It returns the path and the good bytes to mend it with.
func ownedByWatcher(t *testing.T, as *auth.Service, tokens *auth.Tokens) (path string, good []byte) {
	t.Helper()
	if err := as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tokens.Create("kept", auth.RoleViewer, 0, "admin", "watcher", auth.Limits{}); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(as.Dir(), auth.TokensFile)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{\"tokens\": [oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, good
}

// An account and its tokens go together: while tokens.json cannot be read, a
// delete leaves both, and once it can be read the delete takes both.
func TestDeleteAccountKeepsItsTokensWhileTheTokensFileCannotBeRead(t *testing.T) {
	t.Parallel()
	srv, as, tokens := roleServer(t)
	path, good := ownedByWatcher(t, as, tokens)

	resp, raw := do(t, srv, http.MethodDelete, "/api/v1/users/watcher", nil)
	unreadableAnswer(t, resp, raw, as.Dir(), auth.TokensFile)
	if _, ok := as.Account("watcher"); !ok {
		t.Error("the account was deleted though its tokens could not be")
	}

	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if resp, raw := do(t, srv, http.MethodDelete, "/api/v1/users/watcher", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("delete after the file was mended: %d %s", resp.StatusCode, raw)
	}
	if _, ok := as.Account("watcher"); ok {
		t.Error("the account is still there")
	}
	if n := len(tokens.ListOwned("watcher")); n != 0 {
		t.Errorf("%d tokens left for a deleted account", n)
	}
}

// A rename moves the account's tokens with it, or neither moves.
func TestRenameAccountKeepsItsTokensWhileTheTokensFileCannotBeRead(t *testing.T) {
	t.Parallel()
	srv, as, tokens := roleServer(t)
	path, good := ownedByWatcher(t, as, tokens)

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/users/watcher/username", map[string]string{"username": "observer"})
	unreadableAnswer(t, resp, raw, as.Dir(), auth.TokensFile)
	if _, ok := as.Account("watcher"); !ok {
		t.Error("the account was renamed though its tokens could not be")
	}
	if _, ok := as.Account("observer"); ok {
		t.Error("the new name was left behind")
	}

	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/users/watcher/username", map[string]string{"username": "observer"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("rename after the file was mended: %d %s", resp.StatusCode, raw)
	}
	if n := len(tokens.ListOwned("observer")); n != 1 {
		t.Errorf("%d tokens followed the account, want 1", n)
	}
	if n := len(tokens.ListOwned("watcher")); n != 0 {
		t.Errorf("%d tokens left under the old name", n)
	}
}

// A delete the accounts refuse revokes nothing: not for the last account,
// not for the last administrator. A bearer token can ask, where a session
// cannot ask to delete its own account.
func TestRefusedDeleteKeepsTheAccountsTokens(t *testing.T) {
	t.Parallel()
	srv, as, tokens := roleServer(t)
	_, secret, err := tokens.Create("mine", auth.RoleAdmin, 0, "admin", "admin", auth.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tokens.Create("second", auth.RoleViewer, 0, "admin", "admin", auth.Limits{}); err != nil {
		t.Fatal(err)
	}

	if resp, raw := withToken(t, srv, http.MethodDelete, "/api/v1/users/admin", secret); resp.StatusCode != http.StatusConflict {
		t.Fatalf("delete the last account: %d %s, want 409", resp.StatusCode, raw)
	}
	if n := len(tokens.ListOwned("admin")); n != 2 {
		t.Errorf("%d tokens left after the last account was refused, want 2", n)
	}

	if err := as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if resp, raw := withToken(t, srv, http.MethodDelete, "/api/v1/users/admin", secret); resp.StatusCode != http.StatusConflict {
		t.Fatalf("delete the last administrator: %d %s, want 409", resp.StatusCode, raw)
	}
	if n := len(tokens.ListOwned("admin")); n != 2 {
		t.Errorf("%d tokens left after the last administrator was refused, want 2", n)
	}
}

// With users.json unreadable, a delete or a rename touches no token.
func TestAccountChangesLeaveTheTokensAloneWhileTheAccountsFileCannotBeRead(t *testing.T) {
	t.Parallel()
	srv, as, tokens := roleServer(t)
	if err := as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tokens.Create("kept", auth.RoleViewer, 0, "admin", "watcher", auth.Limits{}); err != nil {
		t.Fatal(err)
	}
	tokensFile := filepath.Join(as.Dir(), auth.TokensFile)
	before, err := os.ReadFile(tokensFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(as.Dir(), auth.UsersFile), brokenUsers, 0o600); err != nil {
		t.Fatal(err)
	}

	resp, raw := do(t, srv, http.MethodDelete, "/api/v1/users/watcher", nil)
	unreadableAnswer(t, resp, raw, as.Dir(), auth.UsersFile)
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/users/watcher/username", map[string]string{"username": "observer"})
	unreadableAnswer(t, resp, raw, as.Dir(), auth.UsersFile)
	if after, _ := os.ReadFile(tokensFile); string(after) != string(before) {
		t.Errorf("tokens.json was written: %s", after)
	}
	if n := len(tokens.ListOwned("watcher")); n != 1 {
		t.Errorf("%d tokens under the old name, want 1", n)
	}
}

// A delete or a rename that failed after its tokens changed, and could not
// put them back, is answered and recorded as what happened: the account is as
// it was, and the tokens are not. The store does not fail on cue, so the
// change is swapped for one that does; these tests are not parallel because
// they swap a variable.
func TestAccountChangeThatCouldNotBeUndoneIsAnsweredAndRecordedAsItHappened(t *testing.T) {
	undone := func() error {
		return errors.Join(errors.New("rename /secret/dir/users.json: file exists"), fmt.Errorf("%w: rename /secret/dir/tokens.json: file exists", auth.ErrUndoFailed))
	}
	swap := func(t *testing.T) {
		t.Helper()
		wasDelete, wasRename := deleteAccount, renameAccount
		t.Cleanup(func() { deleteAccount, renameAccount = wasDelete, wasRename })
		deleteAccount = func(*auth.Service, *auth.Tokens, string) error { return undone() }
		renameAccount = func(*auth.Service, *auth.Tokens, string, string) error { return undone() }
	}
	cases := []struct {
		name, method, path string
		body               any
		action, detail     string
		says               []string
	}{
		{"delete", http.MethodDelete, "/api/v1/users/bob", nil, audit.TokensRevoked, "",
			[]string{`deleting "bob" failed`, "still there", "tokens are revoked"}},
		{"rename", http.MethodPost, "/api/v1/users/bob/username", map[string]string{"username": "carol"}, audit.TokensMoved, "carol",
			[]string{`renaming "bob" failed`, "keeps its name", `owned by "carol"`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := recordServer(t)
			admin := recordCookie(s.alice)
			if rec := s.do(t, http.MethodPost, "/api/v1/users", map[string]string{"username": "bob", "password": testPassword, "role": "viewer"}, "192.0.2.1", admin); rec.Code != http.StatusCreated {
				t.Fatalf("create: %d %s", rec.Code, rec.Body)
			}
			swap(t)
			var logged bytes.Buffer
			wasLog := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
			t.Cleanup(func() { slog.SetDefault(wasLog) })
			rec := s.do(t, c.method, c.path, c.body, "192.0.2.1", admin)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("%d %s, want 500", rec.Code, rec.Body)
			}
			var answer struct{ Error string }
			if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
				t.Fatal(err)
			}
			for _, want := range c.says {
				if !strings.Contains(answer.Error, want) {
					t.Errorf("the answer %q lacks %q", answer.Error, want)
				}
			}
			if strings.Contains(answer.Error, "/secret") {
				t.Errorf("the answer carries a path: %q", answer.Error)
			}
			// The answer keeps the paths out; the log keeps what the operator needs.
			for _, want := range []string{"account=bob", "/secret/dir/users.json", "/secret/dir/tokens.json"} {
				if !strings.Contains(logged.String(), want) {
					t.Errorf("the log lacks %q: %s", want, logged.String())
				}
			}
			e := s.last(t, c.action)
			if e.Target != "bob" || e.Detail != c.detail || e.By.Name != "alice" {
				t.Errorf("recorded %+v, want %s on bob %q by alice", e, c.action, c.detail)
			}
			events := s.events(t)
			if n := recordCount(events, audit.AccountDelete) + recordCount(events, audit.AccountRename); n != 0 {
				t.Errorf("a change that did not happen was recorded as done: %+v", events)
			}
			if got := e.Sentence(); strings.Contains(got, "Deleted the") || strings.Contains(got, "Renamed the") {
				t.Errorf("the entry reads as done: %q", got)
			}
		})
	}
}

// Any other failure of the change records nothing: nothing was left changed.
func TestAccountChangeThatFailedAndWasUndoneIsNotRecorded(t *testing.T) {
	s := recordServer(t)
	admin := recordCookie(s.alice)
	if rec := s.do(t, http.MethodPost, "/api/v1/users", map[string]string{"username": "bob", "password": testPassword, "role": "viewer"}, "192.0.2.1", admin); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	wasDelete, wasRename := deleteAccount, renameAccount
	t.Cleanup(func() { deleteAccount, renameAccount = wasDelete, wasRename })
	failed := errors.New("no space left on device")
	deleteAccount = func(*auth.Service, *auth.Tokens, string) error { return failed }
	renameAccount = func(*auth.Service, *auth.Tokens, string, string) error { return failed }
	before := len(s.events(t))
	for _, rec := range []*httptest.ResponseRecorder{
		s.do(t, http.MethodDelete, "/api/v1/users/bob", nil, "192.0.2.1", admin),
		s.do(t, http.MethodPost, "/api/v1/users/bob/username", map[string]string{"username": "carol"}, "192.0.2.1", admin),
	} {
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("%d %s, want 500", rec.Code, rec.Body)
		}
	}
	if after := len(s.events(t)); after != before {
		t.Errorf("%d entries recorded for changes that left nothing changed", after-before)
	}
}

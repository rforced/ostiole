package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// tokenFixture is an administrator and watcher, who owns a token.
func tokenFixture(t *testing.T) (*Service, *Tokens, string) {
	t.Helper()
	s, _ := newService(t)
	if err := s.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser("watcher", goodPassword, RoleViewer); err != nil {
		t.Fatal(err)
	}
	dir := s.Dir()
	tk, err := NewTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tk.Create("kept", RoleViewer, 0, "admin", "watcher", Limits{}); err != nil {
		t.Fatal(err)
	}
	return s, tk, dir
}

// A delete the accounts refuse revokes nothing, whichever rule refuses it.
func TestRefusedDeleteKeepsTheTokens(t *testing.T) {
	t.Parallel()
	t.Run("the last account", func(t *testing.T) {
		t.Parallel()
		s, _ := newService(t)
		if err := s.Setup("admin", goodPassword); err != nil {
			t.Fatal(err)
		}
		tk, err := NewTokens(s.Dir())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := tk.Create("mine", RoleAdmin, 0, "admin", "admin", Limits{}); err != nil {
			t.Fatal(err)
		}
		if err := DeleteAccount(s, tk, "admin"); !errors.Is(err, ErrLastAccount) {
			t.Fatalf("= %v, want ErrLastAccount", err)
		}
		if n := len(tk.ListOwned("admin")); n != 1 {
			t.Errorf("%d tokens left, want 1", n)
		}
	})
	t.Run("the last administrator", func(t *testing.T) {
		t.Parallel()
		s, tk, _ := tokenFixture(t)
		if _, _, err := tk.Create("mine", RoleAdmin, 0, "admin", "admin", Limits{}); err != nil {
			t.Fatal(err)
		}
		if err := DeleteAccount(s, tk, "admin"); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("= %v, want ErrLastAdmin", err)
		}
		if n := len(tk.ListOwned("admin")); n != 1 {
			t.Errorf("%d tokens left, want 1", n)
		}
	})
	t.Run("no such account", func(t *testing.T) {
		t.Parallel()
		s, tk, _ := tokenFixture(t)
		if err := DeleteAccount(s, tk, "ghost"); !errors.Is(err, ErrNoSuchUser) {
			t.Fatalf("= %v, want ErrNoSuchUser", err)
		}
		if n := len(tk.ListOwned("watcher")); n != 1 {
			t.Errorf("%d tokens left, want 1", n)
		}
	})
	t.Run("users.json cannot be read", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		if err := os.WriteFile(filepath.Join(dir, UsersFile), []byte("{\"users\": [oops"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := DeleteAccount(s, tk, "watcher"); !errors.Is(err, ErrStoreUnreadable) {
			t.Fatalf("= %v, want ErrStoreUnreadable", err)
		}
		if n := len(tk.ListOwned("watcher")); n != 1 {
			t.Errorf("%d tokens left, want 1", n)
		}
	})
}

// With tokens.json unreadable, a delete leaves the account and its tokens.
func TestDeleteWithUnreadableTokensKeepsTheAccount(t *testing.T) {
	t.Parallel()
	s, tk, dir := tokenFixture(t)
	if err := os.WriteFile(filepath.Join(dir, TokensFile), []byte("{\"tokens\": [oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := DeleteAccount(s, tk, "watcher"); !errors.Is(err, ErrStoreUnreadable) {
		t.Fatalf("= %v, want ErrStoreUnreadable", err)
	}
	if _, ok := s.Account("watcher"); !ok {
		t.Error("the account was deleted")
	}
}

// A rename moves the tokens with it, or neither moves.
func TestRenameAccountMovesItsTokens(t *testing.T) {
	t.Parallel()
	t.Run("both move", func(t *testing.T) {
		t.Parallel()
		s, tk, _ := tokenFixture(t)
		if err := RenameAccount(s, tk, "watcher", "observer"); err != nil {
			t.Fatal(err)
		}
		if n := len(tk.ListOwned("observer")); n != 1 {
			t.Errorf("%d tokens followed, want 1", n)
		}
		if n := len(tk.ListOwned("watcher")); n != 0 {
			t.Errorf("%d tokens left under the old name", n)
		}
	})
	t.Run("a name that is taken moves nothing", func(t *testing.T) {
		t.Parallel()
		s, tk, _ := tokenFixture(t)
		if err := RenameAccount(s, tk, "watcher", "admin"); !errors.Is(err, ErrUserExists) {
			t.Fatalf("= %v, want ErrUserExists", err)
		}
		if n := len(tk.ListOwned("watcher")); n != 1 {
			t.Errorf("%d tokens under the old name, want 1", n)
		}
	})
	t.Run("tokens.json cannot be read", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		if err := os.WriteFile(filepath.Join(dir, TokensFile), []byte("{\"tokens\": [oops"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := RenameAccount(s, tk, "watcher", "observer"); !errors.Is(err, ErrStoreUnreadable) {
			t.Fatalf("= %v, want ErrStoreUnreadable", err)
		}
		if _, ok := s.Account("watcher"); !ok {
			t.Error("the account was renamed")
		}
		if _, ok := s.Account("observer"); ok {
			t.Error("the new name was left behind")
		}
	})
}

// breakAtUsersSave has the saves of the named files fail from the moment the
// accounts are about to be written, which is after the tokens were saved: a
// directory in a file's place cannot be renamed over. It returns what each
// file held then, filled in when the save is reached.
func breakAtUsersSave(t *testing.T, s *Service, dir string, files ...string) map[string]string {
	t.Helper()
	held := map[string]string{}
	s.beforeSave = func() {
		for _, name := range files {
			path := filepath.Join(dir, name)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Error(err)
			}
			held[name] = string(raw)
			if err := os.Remove(path); err != nil {
				t.Error(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Error(err)
			}
		}
	}
	return held
}

// ownership is the names of the tokens each owner has.
func ownership(tokens []Token) map[string][]string {
	out := map[string][]string{}
	for _, tok := range tokens {
		out[tok.Owner] = append(out[tok.Owner], tok.Name)
	}
	for _, names := range out {
		sort.Strings(names)
	}
	return out
}

// onDisk is the ownership a fresh read of the tokens file shows.
func onDisk(t *testing.T, dir string) map[string][]string {
	t.Helper()
	fresh, err := NewTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	return ownership(fresh.List())
}

// inFile is the ownership in the text of a tokens file.
func inFile(t *testing.T, text string) map[string][]string {
	t.Helper()
	var f tokensFile
	if err := json.Unmarshal([]byte(text), &f); err != nil {
		t.Fatalf("%v in %q", err, text)
	}
	return ownership(f.Tokens)
}

// withStrays adds a token owned by a name no account has, which a rename to
// that name would meet, and one owned by another account.
func withStrays(t *testing.T, tk *Tokens) {
	t.Helper()
	if _, _, err := tk.Create("orphan", RoleViewer, 0, "admin", "observer", Limits{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tk.Create("admins", RoleViewer, 0, "admin", "admin", Limits{}); err != nil {
		t.Fatal(err)
	}
}

func wantOwners(t *testing.T, where string, got, want map[string][]string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: tokens by owner %v, want %v", where, got, want)
	}
}

// An account that cannot be saved after its tokens moved puts them back; if
// they cannot be put back the error says so. Either way the account keeps its
// name, memory holds what the file does, and only the account's own tokens
// move back: a token owned by someone else stays, and a stray owned by the new
// name stays revoked, since that name had no account to own it.
func TestRenameThatCannotBeSavedMovesTheTokensBack(t *testing.T) {
	t.Parallel()
	t.Run("the tokens move back", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		withStrays(t, tk)
		breakAtUsersSave(t, s, dir, UsersFile)
		err := RenameAccount(s, tk, "watcher", "observer")
		if err == nil || errors.Is(err, ErrUndoFailed) {
			t.Fatalf("= %v, want the save's error alone", err)
		}
		want := map[string][]string{"watcher": {"kept"}, "admin": {"admins"}}
		wantOwners(t, "memory", ownership(tk.List()), want)
		wantOwners(t, "disk", onDisk(t, dir), want)
		if _, ok := s.Account("watcher"); !ok {
			t.Error("the account lost its name")
		}
	})
	t.Run("the tokens cannot move back", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		withStrays(t, tk)
		held := breakAtUsersSave(t, s, dir, UsersFile, TokensFile)
		err := RenameAccount(s, tk, "watcher", "observer")
		if !errors.Is(err, ErrUndoFailed) {
			t.Fatalf("= %v, want ErrUndoFailed", err)
		}
		want := map[string][]string{"observer": {"kept"}, "admin": {"admins"}}
		wantOwners(t, "the file when the accounts failed to save", inFile(t, held[TokensFile]), want)
		wantOwners(t, "memory, which must hold what the file does", ownership(tk.List()), want)
		if _, ok := s.Account("watcher"); !ok {
			t.Error("the account lost its name")
		}
		if _, ok := s.Account("observer"); ok {
			t.Error("the new name was left behind")
		}
	})
	t.Run("no tokens of its own, a stray under the new name", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		withStrays(t, tk)
		if err := s.CreateUser("idle", goodPassword, RoleViewer); err != nil {
			t.Fatal(err)
		}
		breakAtUsersSave(t, s, dir, UsersFile)
		err := RenameAccount(s, tk, "idle", "observer")
		if err == nil || errors.Is(err, ErrUndoFailed) {
			t.Fatalf("= %v, want the save's error alone", err)
		}
		want := map[string][]string{"watcher": {"kept"}, "admin": {"admins"}}
		wantOwners(t, "memory", ownership(tk.List()), want)
		wantOwners(t, "disk", onDisk(t, dir), want)
		if _, ok := s.Account("idle"); !ok {
			t.Error("the account lost its name")
		}
	})
	t.Run("no tokens, nothing to undo", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		breakAtUsersSave(t, s, dir, UsersFile, TokensFile)
		err := RenameAccount(s, tk, "admin", "root")
		if err == nil || errors.Is(err, ErrUndoFailed) {
			t.Fatalf("= %v, want the save's error alone", err)
		}
	})
}

// A delete that cannot be saved puts the tokens back, or says they stay
// revoked, and the account stays either way. Another account's tokens are
// never touched.
func TestDeleteThatCannotBeSavedPutsTheTokensBack(t *testing.T) {
	t.Parallel()
	t.Run("the tokens come back", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		withStrays(t, tk)
		breakAtUsersSave(t, s, dir, UsersFile)
		err := DeleteAccount(s, tk, "watcher")
		if err == nil || errors.Is(err, ErrUndoFailed) {
			t.Fatalf("= %v, want the save's error alone", err)
		}
		want := map[string][]string{"watcher": {"kept"}, "observer": {"orphan"}, "admin": {"admins"}}
		wantOwners(t, "memory", ownership(tk.List()), want)
		wantOwners(t, "disk", onDisk(t, dir), want)
		if _, ok := s.Account("watcher"); !ok {
			t.Error("the account is gone from memory though it was not deleted")
		}
	})
	t.Run("the tokens cannot come back", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		withStrays(t, tk)
		held := breakAtUsersSave(t, s, dir, UsersFile, TokensFile)
		err := DeleteAccount(s, tk, "watcher")
		if !errors.Is(err, ErrUndoFailed) {
			t.Fatalf("= %v, want ErrUndoFailed", err)
		}
		want := map[string][]string{"observer": {"orphan"}, "admin": {"admins"}}
		wantOwners(t, "the file when the accounts failed to save", inFile(t, held[TokensFile]), want)
		wantOwners(t, "memory, which must hold what the file does", ownership(tk.List()), want)
		if _, ok := s.Account("watcher"); !ok {
			t.Error("the account is gone from memory though it was not deleted")
		}
	})
	t.Run("no tokens, nothing to undo", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		if err := s.CreateUser("idle", goodPassword, RoleViewer); err != nil {
			t.Fatal(err)
		}
		breakAtUsersSave(t, s, dir, UsersFile, TokensFile)
		err := DeleteAccount(s, tk, "idle")
		if err == nil || errors.Is(err, ErrUndoFailed) {
			t.Fatalf("= %v, want the save's error alone", err)
		}
	})
}

// bothLocksHeld fails the test unless another handle is refused both file
// locks at this moment, and says how many it checked.
func bothLocksHeld(t *testing.T, dir, while string) int {
	t.Helper()
	checked := 0
	for _, name := range []string{tokensLockFile, usersLockFile} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDONLY, 0o600)
		if err != nil {
			t.Error(err)
			continue
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Errorf("%s: a second handle got the lock (%v) while %s", name, err, while)
		}
		_ = f.Close()
		checked++
	}
	return checked
}

// Both file locks are still held when the accounts are saved, so nothing can
// make a token for the account between the tokens' save and the accounts'.
func TestBothFileLocksAreHeldWhileTheAccountsAreSaved(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"delete", "rename"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			s, tk, dir := tokenFixture(t)
			checked := 0
			s.beforeSave = func() { checked += bothLocksHeld(t, dir, "the accounts were saved") }
			var err error
			if change == "delete" {
				err = DeleteAccount(s, tk, "watcher")
			} else {
				err = RenameAccount(s, tk, "watcher", "observer")
			}
			if err != nil {
				t.Fatal(err)
			}
			if checked != 2 {
				t.Errorf("checked %d locks, want both", checked)
			}
		})
	}
}

// An owned token is saved in the same hold of both file locks as its owner was
// checked in, so no change to the account lands between the two.
func TestBothFileLocksAreHeldWhileAnOwnedTokenIsSaved(t *testing.T) {
	t.Parallel()
	s, tk, dir := tokenFixture(t)
	checked := 0
	tk.beforeSave = func() { checked += bothLocksHeld(t, dir, "the token was saved") }
	if _, _, err := CreateOwnedToken(s, tk, "made", RoleViewer, 0, "watcher", "watcher", Limits{}); err != nil {
		t.Fatal(err)
	}
	if checked != 2 {
		t.Errorf("checked %d locks, want both", checked)
	}
}

// holdsFor runs fn in the background and says whether it was still running
// after a short wait.
func holdsFor(t *testing.T, fn func() error) (running func() bool, result func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	time.Sleep(200 * time.Millisecond)
	var got error
	var finished bool
	running = func() bool {
		select {
		case got = <-done:
			finished = true
		default:
		}
		return !finished
	}
	result = func() error {
		if !finished {
			select {
			case got = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the change did not finish after the lock was let go")
			}
			finished = true
		}
		return got
	}
	return running, result
}

// within fails the test when fn takes long: a request must not wait on a
// change that is waiting for another process.
func within(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		fn()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s waited", what)
	}
}

// Another process holds the tokens lock and a delete waits for it. The
// accounts stay in use: nothing holds a mutex or the users lock while waiting.
func TestSignInsDoNotWaitWhileADeleteWaitsForTheTokensLock(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"delete", "rename"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			s, tk, dir := tokenFixture(t)
			release := holdTokensLock(t, dir)
			running, result := holdsFor(t, func() error {
				if change == "delete" {
					return DeleteAccount(s, tk, "watcher")
				}
				return RenameAccount(s, tk, "watcher", "observer")
			})
			if !running() {
				t.Fatal("the change did not wait for the tokens lock")
			}
			within(t, "an account lookup", func() { _, _ = s.Account("admin") })
			within(t, "a sign-in", func() {
				sess, _, err := s.PasswordSignIn("admin", goodPassword, Client{Address: "192.0.2.1"})
				if err != nil || sess == nil {
					t.Errorf("sign-in = %v, %v", sess, err)
					return
				}
				if _, ok := s.Session(sess.ID); !ok {
					t.Error("the session is not there")
				}
			})
			within(t, "an account write", func() {
				if err := s.CreateUser("newcomer", goodPassword, RoleViewer); err != nil {
					t.Errorf("create = %v", err)
				}
			})
			release()
			if err := result(); err != nil {
				t.Fatalf("%s = %v", change, err)
			}
		})
	}
}

// Another process holds the users lock, and a delete holds the tokens lock
// while it waits for it. A request with a token goes through: no mutex is
// held across the wait.
func TestTokenRequestsDoNotWaitWhileADeleteWaitsForTheUsersLock(t *testing.T) {
	t.Parallel()
	s, tk, dir := tokenFixture(t)
	_, secret, err := tk.Create("another", RoleViewer, 0, "admin", "watcher", Limits{})
	if err != nil {
		t.Fatal(err)
	}
	release := holdUsersLock(t, dir)
	running, result := holdsFor(t, func() error { return DeleteAccount(s, tk, "watcher") })
	if !running() {
		t.Fatal("the delete did not wait for the users lock")
	}
	if err := authenticateInTime(t, tk, secret); err != nil {
		t.Errorf("authenticate = %v", err)
	}
	within(t, "a token list", func() { _ = tk.List() })
	release()
	if err := result(); err != nil {
		t.Fatalf("delete = %v", err)
	}
}

// Changes that take the locks in the one order do not deadlock whatever mix
// of them runs together.
func TestAccountAndTokenChangesTogetherDoNotDeadlock(t *testing.T) {
	t.Parallel()
	s, tk, _ := tokenFixture(t)
	limit := 30 * time.Second
	done := make(chan struct{})
	var wg sync.WaitGroup
	run := func(fn func(i int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 15 {
				fn(i)
			}
		}()
	}
	run(func(i int) {
		from, to := "watcher", "observer"
		if i%2 == 1 {
			from, to = to, from
		}
		_ = RenameAccount(s, tk, from, to)
	})
	run(func(_ int) { _, _, _ = tk.Create("made", RoleViewer, 0, "admin", "admin", Limits{}) })
	run(func(i int) {
		_, _, _ = CreateOwnedToken(s, tk, fmt.Sprintf("owned-%d", i), RoleViewer, 0, "watcher", "watcher", Limits{})
		_, _, _ = CreateOwnedToken(s, tk, fmt.Sprintf("owned-%d", i), RoleViewer, 0, "observer", "observer", Limits{})
	})
	run(func(_ int) { _ = tk.DeleteOwned("admin") })
	run(func(_ int) { _ = s.SetRole("watcher", RoleViewer); _ = s.SetRole("observer", RoleViewer) })
	run(func(_ int) { _, _ = s.Account("watcher"); _ = tk.List() })
	run(func(_ int) {
		_ = DeleteAccount(s, tk, "ghost")
		_, _, _ = s.PasswordSignIn("admin", goodPassword, Client{Address: "192.0.2.2"})
	})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatal("the changes deadlocked")
	}
}

// Adopt asks the accounts under the tokens' mutex, so the mutexes are taken
// tokens first, as DeleteAccount takes them. With the other order Adopt waits
// for the accounts' mutex that the delete holds while it waits for Adopt.
func TestAdoptAndADeleteDoNotDeadlock(t *testing.T) {
	t.Parallel()
	s, tk, _ := tokenFixture(t)
	if _, _, err := tk.Create("legacy", RoleViewer, 0, "admin", "", Limits{}); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	gate := make(chan struct{})
	var first atomic.Bool
	adopted := make(chan error, 1)
	go func() {
		adopted <- tk.Adopt(func(name string) bool {
			if first.CompareAndSwap(false, true) {
				close(entered)
				<-gate
			}
			_, ok := s.Account(name)
			return ok
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Adopt did not ask the accounts")
	}
	deleted := make(chan error, 1)
	go func() { deleted <- DeleteAccount(s, tk, "watcher") }()
	// Long enough for the delete to take its locks and wait for Adopt.
	time.Sleep(200 * time.Millisecond)
	close(gate)
	for name, done := range map[string]chan error{"Adopt": adopted, "the delete": deleted} {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s = %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not finish: the two wait for each other", name)
		}
	}
	if got := ownership(tk.List()); !reflect.DeepEqual(got, map[string][]string{"admin": {"legacy"}}) {
		t.Errorf("tokens by owner %v, want legacy adopted by admin and watcher's revoked", got)
	}
}

// An owned token is refused when its owner is gone or may not have it, with an
// error that says which, and nothing is saved. One the owner may have is saved
// as theirs and works.
func TestOwnedTokenNeedsAnOwnerThatAllowsIt(t *testing.T) {
	t.Parallel()
	s, tk, dir := tokenFixture(t)
	if err := s.CreateUser("editor", goodPassword, RoleOperator); err != nil {
		t.Fatal(err)
	}
	web := Limits{Certificates: []string{"web"}}
	for _, c := range []struct {
		owner  string
		role   Role
		limits Limits
		want   error
	}{
		{"ghost", RoleViewer, Limits{}, ErrNoSuchUser},
		{"watcher", RoleOperator, Limits{}, ErrTokenAboveOwner},
		{"editor", RoleAdmin, Limits{}, ErrTokenAboveOwner},
		{"watcher", RoleViewer, web, ErrCertificateOwner},
		{"editor", RoleViewer, web, ErrCertificateOwner},
	} {
		tok, secret, err := CreateOwnedToken(s, tk, "refused", c.role, 0, "admin", c.owner, c.limits)
		if !errors.Is(err, c.want) || tok.ID != "" || secret != "" {
			t.Errorf("%s, %s %+v: %+v %q %v, want %v", c.owner, c.role, c.limits, tok, secret, err, c.want)
		}
	}
	if err := func() error {
		_, _, err := CreateOwnedToken(s, tk, "refused", RoleViewer, 0, "admin", "ghost", Limits{})
		return err
	}(); err == nil || err.Error() != `no such account "ghost"` {
		t.Errorf("= %v, want it to name the account", err)
	}

	tok, secret, err := CreateOwnedToken(s, tk, "fetch", RoleViewer, 0, "admin", "admin", web)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Owner != "admin" || tok.CreatedBy != "admin" || tok.Hash != "" || len(tok.Certificates) != 1 {
		t.Errorf("token = %+v", tok)
	}
	if got, err := tk.Authenticate(secret); err != nil || got.ID != tok.ID {
		t.Errorf("authenticate = %+v, %v", got, err)
	}
	if _, _, err := CreateOwnedToken(s, tk, "deploy", RoleOperator, 0, "editor", "editor", Limits{}); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"admin": {"fetch"}, "editor": {"deploy"}, "watcher": {"kept"}}
	wantOwners(t, "memory", ownership(tk.List()), want)
	wantOwners(t, "disk", onDisk(t, dir), want)
}

// The owner is read under both file locks, as the token is saved: a change
// another process makes to the account while it holds the users lock is what
// the token is checked against.
func TestOwnedTokenIsCheckedAgainstTheAccountAsSaved(t *testing.T) {
	t.Parallel()
	demote := func(to Role) func(o *Service) error {
		return func(o *Service) error {
			u := o.users["watcher"]
			u.Role = to
			o.users["watcher"] = u
			return o.save()
		}
	}
	for _, c := range []struct {
		name   string
		had    Role
		ask    Role
		limits Limits
		change func(o *Service) error
		want   error
	}{
		{"deleted", RoleViewer, RoleViewer, Limits{}, func(o *Service) error { return o.deleteLocked("watcher", nil) }, ErrNoSuchUser},
		{"renamed", RoleViewer, RoleViewer, Limits{}, func(o *Service) error { return o.renameLocked("watcher", "observer", nil) }, ErrNoSuchUser},
		{"demoted", RoleOperator, RoleOperator, Limits{}, demote(RoleViewer), ErrTokenAboveOwner},
		{"no longer an administrator", RoleAdmin, RoleViewer, Limits{Certificates: []string{"web"}}, demote(RoleOperator), ErrCertificateOwner},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s, tk, dir := tokenFixture(t)
			if err := s.SetRole("watcher", c.had); err != nil {
				t.Fatal(err)
			}
			other, err := NewService(dir)
			if err != nil {
				t.Fatal(err)
			}
			release := holdUsersLock(t, dir)
			running, result := holdsFor(t, func() error {
				_, _, err := CreateOwnedToken(s, tk, "made", c.ask, 0, "watcher", "watcher", c.limits)
				return err
			})
			if !running() {
				t.Fatal("the token was made without waiting for the users lock")
			}
			if err := other.exclusiveHeld(func() error { return c.change(other) }); err != nil {
				t.Fatal(err)
			}
			release()
			if err := result(); !errors.Is(err, c.want) {
				t.Fatalf("= %v, want %v", err, c.want)
			}
			for where, owners := range map[string]map[string][]string{"memory": ownership(tk.List()), "disk": onDisk(t, dir)} {
				for owner, names := range owners {
					if slices.Contains(names, "made") {
						t.Errorf("%s: %s has the refused token", where, owner)
					}
				}
			}
		})
	}
}

// An owned token made while its owner is deleted is saved and then revoked
// with the account, or refused: none is ever left for an account that is gone.
func TestOwnedTokenRacingADeleteIsNotLeftBehind(t *testing.T) {
	t.Parallel()
	s, tk, dir := tokenFixture(t)
	for i := range 20 {
		if i > 0 {
			if err := s.CreateUser("watcher", goodPassword, RoleViewer); err != nil {
				t.Fatal(err)
			}
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			_, _, err := CreateOwnedToken(s, tk, fmt.Sprintf("made-%d", i), RoleViewer, 0, "watcher", "watcher", Limits{})
			if err != nil && !errors.Is(err, ErrNoSuchUser) {
				t.Errorf("create = %v", err)
			}
		})
		wg.Go(func() {
			<-start
			if err := DeleteAccount(s, tk, "watcher"); err != nil {
				t.Errorf("delete = %v", err)
			}
		})
		close(start)
		wg.Wait()
		for where, owners := range map[string]map[string][]string{"memory": ownership(tk.List()), "disk": onDisk(t, dir)} {
			for owner, names := range owners {
				if _, ok := s.Account(owner); !ok && owner != "" {
					t.Fatalf("round %d, %s: %v left for %s, who is gone", i, where, names, owner)
				}
			}
		}
	}
}

// leftover is what a name with no account can have left behind: a token that
// names it as owner, a session and a pending step.
type leftover struct{ secret, session, step string }

// leaveStrays makes the leftovers of the name "ghost", the token through a
// second Tokens as another process would, and a token for a name that stays
// without an account, which a birth must leave alone.
func leaveStrays(t *testing.T, s *Service) leftover {
	t.Helper()
	const name = "ghost"
	other, err := NewTokens(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := other.Create("stray", RoleViewer, 0, "admin", name, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := other.Create("bystander", RoleViewer, 0, "admin", "elsewhere", Limits{}); err != nil {
		t.Fatal(err)
	}
	return leftover{
		secret:  secret,
		session: s.sessions.create(name).ID,
		step:    s.openPending(pendingSignIn{username: name, hash: "stale", role: RoleViewer}),
	}
}

// stepHeld says whether the pending step is still held, with no look at the
// account behind it.
func stepHeld(s *Service, token string) bool {
	s.mfa.mu.Lock()
	defer s.mfa.mu.Unlock()
	_, ok := s.mfa.pending[token]
	return ok
}

// birthSetup, birthCreate and birthRename give a name its birth in the three
// places a name comes to exist outside a restore.
func birthSetup(s *Service, tk *Tokens, name string) error {
	return setupWithCode(s, tk, name)
}

// setupWithCode makes the first account through SetupAccount with a code it
// has just made.
func setupWithCode(s *Service, tk *Tokens, name string) error {
	code, err := newSetupCode(filepath.Dir(s.path), s.now())
	if err != nil {
		return err
	}
	return SetupAccount(s, tk, name, goodPassword, code, "192.0.2.1")
}

func birthCreate(s *Service, tk *Tokens, name string) error {
	return CreateAccount(s, tk, name, goodPassword, RoleViewer)
}

func birthRename(s *Service, tk *Tokens, name string) error {
	return RenameAccount(s, tk, "watcher", name)
}

// A name is born with nothing under it: the tokens, sessions and pending steps
// an earlier life of the name left are gone, whichever way the name comes to
// exist, and what belongs to another name is not touched.
func TestANameIsBornEmpty(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T) (*Service, *Tokens)
		born    func(s *Service, tk *Tokens, name string) error
		// carried is what the new name owns after the birth.
		carried map[string][]string
	}{
		{"setup", func(t *testing.T) (*Service, *Tokens) {
			s, _ := newService(t)
			tk, err := NewTokens(s.Dir())
			if err != nil {
				t.Fatal(err)
			}
			return s, tk
		}, birthSetup, map[string][]string{"elsewhere": {"bystander"}}},
		{"create", func(t *testing.T) (*Service, *Tokens) {
			s, tk, _ := tokenFixture(t)
			return s, tk
		}, birthCreate, map[string][]string{"watcher": {"kept"}, "elsewhere": {"bystander"}}},
		{"the new name of a rename", func(t *testing.T) (*Service, *Tokens) {
			s, tk, _ := tokenFixture(t)
			return s, tk
		}, birthRename, map[string][]string{"ghost": {"kept"}, "elsewhere": {"bystander"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, tk := tc.prepare(t)
			dir := s.Dir()
			left := leaveStrays(t, s)
			var carriedSession string
			if tc.name == "the new name of a rename" {
				carriedSession = s.sessions.create("watcher").ID
			}

			if err := tc.born(s, tk, "ghost"); err != nil {
				t.Fatal(err)
			}

			if _, err := tk.Authenticate(left.secret); !errors.Is(err, ErrInvalidToken) {
				t.Errorf("the stray token authenticates: %v", err)
			}
			wantOwners(t, "memory", ownership(tk.List()), tc.carried)
			wantOwners(t, "disk", onDisk(t, dir), tc.carried)
			if _, _, ok := s.Resolve(left.session, false); ok {
				t.Error("a session made under the name before it was born resolves")
			}
			if stepHeld(s, left.step) {
				t.Error("a pending step made under the name before it was born is still held")
			}
			if carriedSession != "" {
				if sess, _, ok := s.Resolve(carriedSession, false); !ok || sess.Username != "ghost" {
					t.Errorf("the renamed account's own session = %v, %v; want it kept under the new name", sess, ok)
				}
			}
		})
	}
}

// A rename ends the pending steps of both names: the old name's, as always,
// and those of the new name that an earlier account of that name left.
func TestRenameDropsThePendingStepsOfBothNames(t *testing.T) {
	t.Parallel()
	s, tk, _ := tokenFixture(t)
	old := s.openPending(pendingSignIn{username: "watcher", hash: "stale", role: RoleViewer})
	gone := s.openPending(pendingSignIn{username: "ghost", hash: "stale", role: RoleViewer})
	if err := RenameAccount(s, tk, "watcher", "ghost"); err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"the old name's": old, "the new name's": gone} {
		if stepHeld(s, token) {
			t.Errorf("%s pending step is still held", name)
		}
	}
}

// A birth that is refused, because the name is taken or an account exists,
// touches no token: the checks come before the carry, so not even the tokens
// of the name asked for are revoked.
func TestRefusedBirthLeavesTheTokens(t *testing.T) {
	t.Parallel()
	t.Run("create of a name that is taken", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		if err := birthCreate(s, tk, "watcher"); !errors.Is(err, ErrUserExists) {
			t.Fatalf("= %v, want ErrUserExists", err)
		}
		want := map[string][]string{"watcher": {"kept"}}
		wantOwners(t, "memory", ownership(tk.List()), want)
		wantOwners(t, "disk", onDisk(t, dir), want)
	})
	t.Run("setup when an account exists", func(t *testing.T) {
		t.Parallel()
		s, tk, dir := tokenFixture(t)
		hashed := false
		s.afterNewHash = func() { hashed = true }
		leaveStrays(t, s)
		if err := birthSetup(s, tk, "ghost"); !errors.Is(err, ErrSetupDone) {
			t.Fatalf("= %v, want ErrSetupDone", err)
		}
		if hashed {
			t.Error("a setup after setup was hashed")
		}
		want := map[string][]string{"watcher": {"kept"}, "ghost": {"stray"}, "elsewhere": {"bystander"}}
		wantOwners(t, "memory", ownership(tk.List()), want)
		wantOwners(t, "disk", onDisk(t, dir), want)
	})
	t.Run("setup that lost the race while it hashed", func(t *testing.T) {
		t.Parallel()
		s, _ := newService(t)
		tk, err := NewTokens(s.Dir())
		if err != nil {
			t.Fatal(err)
		}
		leaveStrays(t, s)
		s.afterNewHash = func() {
			other, err := NewService(s.Dir())
			if err != nil {
				t.Error(err)
				return
			}
			if err := other.Setup("first", goodPassword); err != nil {
				t.Error(err)
			}
		}
		if err := birthSetup(s, tk, "ghost"); !errors.Is(err, ErrSetupDone) {
			t.Fatalf("= %v, want ErrSetupDone", err)
		}
		want := map[string][]string{"ghost": {"stray"}, "elsewhere": {"bystander"}}
		wantOwners(t, "memory", ownership(tk.List()), want)
		wantOwners(t, "disk", onDisk(t, s.Dir()), want)
	})
}

// The strays of a name stay revoked when the accounts then fail to save: that
// name had no account to own them, so nothing puts them back.
func TestBirthThatCannotBeSavedLeavesTheStraysRevoked(t *testing.T) {
	t.Parallel()
	s, tk, dir := tokenFixture(t)
	left := leaveStrays(t, s)
	breakAtUsersSave(t, s, dir, UsersFile)
	err := birthCreate(s, tk, "ghost")
	if err == nil || errors.Is(err, ErrUndoFailed) {
		t.Fatalf("= %v, want the save's error alone", err)
	}
	if _, ok := s.Account("ghost"); ok {
		t.Error("the account was made")
	}
	if _, err := tk.Authenticate(left.secret); err == nil {
		t.Error("the stray token was put back")
	}
	want := map[string][]string{"watcher": {"kept"}, "elsewhere": {"bystander"}}
	wantOwners(t, "memory", ownership(tk.List()), want)
	wantOwners(t, "disk", onDisk(t, dir), want)
}

// A birth with tokens.json unreadable is refused with the accounts as they
// were, whichever way the name would have come to exist.
func TestBirthWithUnreadableTokensIsRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		born func(s *Service, tk *Tokens, name string) error
	}{
		{"create", birthCreate},
		{"rename", birthRename},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, tk, dir := tokenFixture(t)
			if err := os.WriteFile(filepath.Join(dir, TokensFile), []byte("{\"tokens\": [oops"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := tc.born(s, tk, "ghost"); !errors.Is(err, ErrStoreUnreadable) {
				t.Fatalf("= %v, want ErrStoreUnreadable", err)
			}
			if _, ok := s.Account("ghost"); ok {
				t.Error("the account was made")
			}
		})
	}
	t.Run("setup", func(t *testing.T) {
		t.Parallel()
		s, _ := newService(t)
		tk, err := NewTokens(s.Dir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.Dir(), TokensFile), []byte("{\"tokens\": [oops"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := birthSetup(s, tk, "ghost"); !errors.Is(err, ErrStoreUnreadable) {
			t.Fatalf("= %v, want ErrStoreUnreadable", err)
		}
		if !s.NeedsSetup() {
			t.Error("the account was made")
		}
	})
}

// With no tokens to look at, a birth is the Service's own.
func TestBirthWithoutTokensIsTheServices(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	if err := birthSetup(s, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := birthCreate(s, nil, "watcher"); err != nil {
		t.Fatal(err)
	}
	if err := birthSetup(s, nil, "other"); !errors.Is(err, ErrSetupDone) {
		t.Errorf("setup after setup = %v, want ErrSetupDone", err)
	}
	if err := birthCreate(s, nil, "watcher"); !errors.Is(err, ErrUserExists) {
		t.Errorf("create of a taken name = %v, want ErrUserExists", err)
	}
}

// A command's birth edits sessions.json as it is: a session an earlier account
// of the name left is ended in the file, so a restart does not give it to the
// new account, and the daemon's other sessions stay.
func TestBirthFromACommandEndsTheStraySessionsInTheFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		born func(s *Service, tk *Tokens) error
	}{
		{"create", func(s *Service, tk *Tokens) error { return birthCreate(s, tk, "ghost") }},
		{"the new name of a rename", func(s *Service, tk *Tokens) error { return RenameAccount(s, tk, "bob", "ghost") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newOfflineRig(t)
			stray := r.daemon.sessions.create("ghost").ID
			aliceID := r.signIn(t, "alice")
			tk, err := NewTokens(r.dir)
			if err != nil {
				t.Fatal(err)
			}

			if err := tc.born(commandSide(t, r.dir), tk); err != nil {
				t.Fatal(err)
			}

			restarted := r.restart(t)
			if resolves(restarted, stray) {
				t.Error("the stray session came back to the new account after a restart")
			}
			if !resolves(restarted, aliceID) {
				t.Error("another account's session was ended")
			}
		})
	}
}

// resetUnderTest is the console reset as these tests call it.
func resetUnderTest(s *Service, tk *Tokens, name, password string) (created bool, kept, err error) {
	return ResetOrCreateAdminAccount(s, tk, name, password)
}

// shortWait sets how long a reset waits for the tokens lock. A test that calls
// it is not parallel.
func shortWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := tokensLockWait
	tokensLockWait = d
	t.Cleanup(func() { tokensLockWait = old })
}

// inStack waits until one goroutine is inside the named function and asleep in
// time.Sleep, which lockTokensWithin reaches only after a try at the lock that
// would have blocked. It says whether one was.
func inStack(frame string, limit time.Duration) bool {
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		for _, stack := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(stack, frame) && strings.Contains(stack, "time.Sleep") {
				return true
			}
		}
	}
	return false
}

// tokensAsDirectory leaves a directory where tokens.json was, and returns what
// the file held.
func tokensAsDirectory(t *testing.T, dir string) []byte {
	t.Helper()
	path := filepath.Join(dir, TokensFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return raw
}

// Resetting an account that exists looks at no token and takes no tokens lock,
// so it does not wait for another process and does not mind a file it cannot
// read. Not parallel: it sets the wait.
func TestResetOfAnAccountThatExistsAsksNothingOfTheTokens(t *testing.T) {
	for _, tc := range []struct {
		name  string
		spoil func(t *testing.T, dir string)
	}{
		{"the tokens lock is held", func(t *testing.T, dir string) { holdTokensLock(t, dir) }},
		{"tokens.json is a directory", func(t *testing.T, dir string) { tokensAsDirectory(t, dir) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shortWait(t, time.Minute)
			s, _, dir := tokenFixture(t)
			sess, err := s.SignIn("watcher")
			if err != nil {
				t.Fatal(err)
			}
			tc.spoil(t, dir)

			var created bool
			var kept error
			within(t, "the reset", func() { created, kept, err = resetUnderTest(s, OpenTokens(dir), "watcher", nextPassword) })

			if err != nil || kept != nil || created {
				t.Fatalf("= %v, %v, %v; want a reset with no warning", created, kept, err)
			}
			if got := s.Role("watcher"); got != RoleViewer {
				t.Errorf("role = %q, want it left alone", got)
			}
			if _, ok := s.Session(sess.ID); ok {
				t.Error("the old session survived")
			}
			if _, err := s.Login("watcher", goodPassword, "192.0.2.77"); !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("old password: %v", err)
			}
			if _, err := s.Login("watcher", nextPassword, "192.0.2.77"); err != nil {
				t.Errorf("new password: %v", err)
			}
		})
	}
}

// A reset that makes an account while tokens.json cannot be read makes it and
// says the tokens were not revoked; the strays stay in the file.
func TestResetThatCreatesWithUnreadableTokensStillMakesTheAccount(t *testing.T) {
	t.Parallel()
	s, _, dir := tokenFixture(t)
	left := leaveStrays(t, s)
	raw := tokensAsDirectory(t, dir)

	created, kept, err := resetUnderTest(s, OpenTokens(dir), "ghost", goodPassword)

	if err != nil || !created {
		t.Fatalf("= %v, %v, %v; want the account made", created, kept, err)
	}
	if !errors.Is(kept, ErrTokensNotRevoked) {
		t.Errorf("kept = %v, want ErrTokensNotRevoked", kept)
	}
	if got := s.Role("ghost"); got != RoleAdmin {
		t.Errorf("role = %q, want administrator", got)
	}
	if _, err := s.Login("ghost", goodPassword, "192.0.2.77"); err != nil {
		t.Errorf("sign-in: %v", err)
	}
	if _, _, ok := s.Resolve(left.session, false); ok {
		t.Error("a session the name left resolves")
	}
	if err := os.Remove(filepath.Join(dir, TokensFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, TokensFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, err := NewTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Authenticate(left.secret); err != nil {
		t.Errorf("the stray token was revoked after all: %v", err)
	}
}

// A tokens lock another process keeps past the wait does not stop the account:
// it is made after the wait, with the warning. Not parallel.
func TestResetThatCreatesWithTheTokensLockHeldPastTheWaitMakesTheAccount(t *testing.T) {
	const wait = 150 * time.Millisecond
	shortWait(t, wait)
	s, _, dir := tokenFixture(t)
	left := leaveStrays(t, s)
	release := holdTokensLock(t, dir)

	start := time.Now()
	created, kept, err := resetUnderTest(s, OpenTokens(dir), "ghost", goodPassword)
	elapsed := time.Since(start)

	if err != nil || !created {
		t.Fatalf("= %v, %v, %v; want the account made", created, kept, err)
	}
	if !errors.Is(kept, ErrTokensNotRevoked) {
		t.Errorf("kept = %v, want ErrTokensNotRevoked", kept)
	}
	if elapsed < wait {
		t.Errorf("took %v, less than the wait of %v", elapsed, wait)
	}
	if _, err := s.Login("ghost", goodPassword, "192.0.2.77"); err != nil {
		t.Errorf("sign-in: %v", err)
	}
	release()
	fresh, err := NewTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Authenticate(left.secret); err != nil {
		t.Errorf("the stray token was revoked without the lock: %v", err)
	}
}

// A holder that lets go inside the wait does not cost the revoke.
func TestResetThatCreatesGetsTheTokensLockWhenItIsLetGoInsideTheWait(t *testing.T) {
	shortWait(t, 20*time.Second)
	s, _, dir := tokenFixture(t)
	left := leaveStrays(t, s)
	release := holdTokensLock(t, dir)
	let := make(chan struct{})
	go func() {
		defer close(let)
		if !inStack("auth.lockTokensWithin", 10*time.Second) {
			t.Error("the reset never waited for the tokens lock")
		}
		release()
	}()
	t.Cleanup(func() { <-let })
	tk := OpenTokens(dir)

	created, kept, err := resetUnderTest(s, tk, "ghost", goodPassword)
	<-let

	if err != nil || !created || kept != nil {
		t.Fatalf("= %v, %v, %v; want the account made and no warning", created, kept, err)
	}
	want := map[string][]string{"watcher": {"kept"}, "elsewhere": {"bystander"}}
	wantOwners(t, "memory", ownership(tk.List()), want)
	wantOwners(t, "disk", onDisk(t, dir), want)
	if _, err := s.Login("ghost", goodPassword, "192.0.2.77"); err != nil {
		t.Errorf("sign-in: %v", err)
	}
	if _, _, ok := s.Resolve(left.session, false); ok {
		t.Error("a session the name left resolves")
	}
}

// With everything readable, a reset that makes an account revokes the tokens
// its name owned, ends the sessions and steps it left, and touches no other
// account's.
func TestResetThatCreatesStartsTheNameEmpty(t *testing.T) {
	t.Parallel()
	s, tk, dir := tokenFixture(t)
	left := leaveStrays(t, s)
	handle := OpenTokens(dir)

	created, kept, err := resetUnderTest(s, handle, "ghost", goodPassword)

	if err != nil || !created || kept != nil {
		t.Fatalf("= %v, %v, %v; want the account made and no warning", created, kept, err)
	}
	if _, err := tk.Authenticate(left.secret); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("the stray token authenticates: %v", err)
	}
	want := map[string][]string{"watcher": {"kept"}, "elsewhere": {"bystander"}}
	wantOwners(t, "memory", ownership(handle.List()), want)
	wantOwners(t, "disk", onDisk(t, dir), want)
	if _, _, ok := s.Resolve(left.session, false); ok {
		t.Error("a session the name left resolves")
	}
	if stepHeld(s, left.step) {
		t.Error("a pending step the name left is still held")
	}
	if got := s.Role("ghost"); got != RoleAdmin {
		t.Errorf("role = %q, want administrator", got)
	}
}

// An account made while the reset waits for the tokens lock is reset, and
// nothing else is done: its role stays, no token is revoked, no warning.
func TestResetThatLostTheNameWhileItWaitedResetsTheAccountAndNothingElse(t *testing.T) {
	shortWait(t, 20*time.Second)
	s, _, dir := tokenFixture(t)
	left := leaveStrays(t, s)
	release := holdTokensLock(t, dir)
	type outcome struct {
		created bool
		kept    error
		err     error
	}
	var o outcome
	done := make(chan struct{})
	go func() {
		defer close(done)
		created, kept, err := resetUnderTest(s, OpenTokens(dir), "ghost", goodPassword)
		o = outcome{created, kept, err}
	}()
	t.Cleanup(func() {
		release()
		<-done
	})
	if !inStack("auth.lockTokensWithin", 10*time.Second) {
		t.Fatal("the reset never waited for the tokens lock")
	}
	other, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.CreateUser("ghost", nextPassword, RoleViewer); err != nil {
		t.Fatal(err)
	}
	release()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the reset did not finish after the lock was let go")
	}
	if o.err != nil || o.created || o.kept != nil {
		t.Fatalf("= %v, %v, %v; want a reset and no warning", o.created, o.kept, o.err)
	}
	if got := s.Role("ghost"); got != RoleViewer {
		t.Errorf("role = %q, want it left alone", got)
	}
	if _, err := s.Login("ghost", goodPassword, "192.0.2.77"); err != nil {
		t.Errorf("the reset password: %v", err)
	}
	fresh, err := NewTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Authenticate(left.secret); err != nil {
		t.Errorf("a token was revoked by a reset: %v", err)
	}
}

// A reset whose users save fails changes nothing the operator could see: the
// error comes back, the old password still signs in, and no account is made.
func TestResetThatCannotBeSavedChangesNothing(t *testing.T) {
	t.Parallel()
	t.Run("an account that exists", func(t *testing.T) {
		t.Parallel()
		s, _, dir := tokenFixture(t)
		mend, reached := failSaveAt(t, filepath.Join(dir, UsersFile), &s.beforeSave)

		created, kept, err := resetUnderTest(s, OpenTokens(dir), "watcher", nextPassword)
		mend()

		if err == nil || created || kept != nil {
			t.Fatalf("= %v, %v, %v; want the save's error", created, kept, err)
		}
		if !reached() {
			t.Error("the save was never reached")
		}
		if _, err := s.Login("watcher", goodPassword, "192.0.2.77"); err != nil {
			t.Errorf("old password: %v", err)
		}
		if _, err := s.Login("watcher", nextPassword, "192.0.2.77"); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("new password: %v", err)
		}
	})
	t.Run("a name with no account", func(t *testing.T) {
		t.Parallel()
		s, _, dir := tokenFixture(t)
		left := leaveStrays(t, s)
		mend, reached := failSaveAt(t, filepath.Join(dir, UsersFile), &s.beforeSave)

		created, kept, err := resetUnderTest(s, OpenTokens(dir), "ghost", goodPassword)
		mend()

		if err == nil || created || kept != nil {
			t.Fatalf("= %v, %v, %v; want the save's error and no warning", created, kept, err)
		}
		if !reached() {
			t.Error("the save was never reached")
		}
		if _, ok := s.Account("ghost"); ok {
			t.Error("the account was made")
		}
		fresh, err := NewTokens(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fresh.Authenticate(left.secret); err == nil {
			t.Error("the stray was put back")
		}
	})
}

// With no tokens, the reset is the Service's own.
func TestResetWithoutTokensIsTheServices(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	created, kept, err := resetUnderTest(s, nil, "admin", goodPassword)
	if err != nil || !created || kept != nil {
		t.Fatalf("= %v, %v, %v; want the account made", created, kept, err)
	}
}

// restoreUnderTest is the restore as these tests call it.
func restoreUnderTest(s *Service, tk *Tokens, users []User) (revoked int, cleared, err error) {
	return RestoreAccounts(s, tk, users)
}

// fileEpoch is the epoch the users file holds, empty when it has none.
func fileEpoch(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, UsersFile))
	if err != nil {
		t.Fatal(err)
	}
	return epochIn(t, raw)
}

func epochIn(t *testing.T, raw []byte) string {
	t.Helper()
	var f struct {
		Epoch string `json:"epoch"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%v in %q", err, raw)
	}
	return f.Epoch
}

// restoreRig is the offline rig with an owned token for bob and a router token
// that has no owner.
type restoreRig struct {
	*offlineRig
	tk            *Tokens
	owned, router string
}

func newRestoreRig(t *testing.T) *restoreRig {
	t.Helper()
	r := &restoreRig{offlineRig: newOfflineRig(t)}
	tk, err := NewTokens(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	r.tk = tk
	if _, r.owned, err = tk.Create("owned", RoleViewer, 0, "alice", "bob", Limits{}); err != nil {
		t.Fatal(err)
	}
	if _, r.router, err = tk.Create("router", RoleViewer, 0, "alice", "", Limits{}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *restoreRig) authenticates(secret string) bool {
	_, err := r.tk.Authenticate(secret)
	return err == nil
}

// A restore ends every session, in a running daemon whose account kept its
// hash and in a store nothing is running on, and takes the held steps and
// challenges with them. The owned tokens go, the router's stay.
func TestRestoreEndsEverySessionAndStep(t *testing.T) {
	t.Run("a daemon beside the command", func(t *testing.T) {
		r := newRestoreRig(t)
		id := r.signIn(t, "alice")
		step := r.daemon.openPending(pendingSignIn{username: "alice", hash: r.daemon.Users()[0].Hash, role: RoleAdmin})
		r.daemon.SetChallenge("a-challenge", []byte("x"))
		cmd := commandSide(t, r.dir)

		revoked, cleared, err := restoreUnderTest(cmd, r.tk, cmd.Users())
		if err != nil || cleared != nil {
			t.Fatalf("restore = %v, %v", cleared, err)
		}

		if resolves(r.daemon, id) {
			t.Error("the daemon kept a session of an account whose hash did not change")
		}
		if stepHeld(r.daemon, step) {
			t.Error("the daemon kept a pending step")
		}
		if _, ok := r.daemon.TakeChallenge("a-challenge"); ok {
			t.Error("the daemon kept a challenge")
		}
		if revoked != 1 || r.authenticates(r.owned) || !r.authenticates(r.router) {
			t.Errorf("revoked %d, owned token ok %v, router token ok %v; want 1, false, true", revoked, r.authenticates(r.owned), r.authenticates(r.router))
		}
	})
	t.Run("no daemon", func(t *testing.T) {
		r := newRestoreRig(t)
		id := r.signIn(t, "alice")
		cmd := commandSide(t, r.dir)

		if _, cleared, err := restoreUnderTest(cmd, r.tk, cmd.Users()); err != nil || cleared != nil {
			t.Fatalf("restore = %v, %v", cleared, err)
		}

		if resolves(r.restart(t), id) {
			t.Error("a session came back after a restart")
		}
	})
	t.Run("a sessions file that cannot be read is replaced", func(t *testing.T) {
		r := newRestoreRig(t)
		path := filepath.Join(r.dir, SessionsFile)
		if err := os.WriteFile(path, []byte("{oops"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := commandSide(t, r.dir)

		if _, cleared, err := restoreUnderTest(cmd, r.tk, cmd.Users()); err != nil || cleared != nil {
			t.Fatalf("restore = %v, %v", cleared, err)
		}

		raw, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(raw), "oops") {
			t.Errorf("sessions.json = %q, %v; want an empty store", raw, err)
		}
	})
}

// A running store that holds no session of its own still empties the sessions
// file in a restore, since what is in it is another process's, or a file it
// could not read; it makes no file where there is none.
func TestRestoreEmptiesTheSessionsFileOfAStoreHoldingNoSession(t *testing.T) {
	t.Run("sessions another process wrote", func(t *testing.T) {
		r := newRestoreRig(t)
		online := r.restart(t)
		id := r.signIn(t, "alice")

		if _, cleared, err := restoreUnderTest(online, r.tk, online.Users()); err != nil || cleared != nil {
			t.Fatalf("restore = %v, %v", cleared, err)
		}

		if resolves(r.restart(t), id) {
			t.Error("a session came back after a restart")
		}
	})
	t.Run("a file that cannot be read", func(t *testing.T) {
		r := newRestoreRig(t)
		path := filepath.Join(r.dir, SessionsFile)
		if err := os.WriteFile(path, []byte("{oops"), 0o600); err != nil {
			t.Fatal(err)
		}
		online := r.restart(t)
		if online.SessionLoadError == nil {
			t.Fatal("the file was read")
		}

		if _, cleared, err := restoreUnderTest(online, r.tk, online.Users()); err != nil || cleared != nil {
			t.Fatalf("restore = %v, %v", cleared, err)
		}

		if raw, err := os.ReadFile(path); err != nil || strings.Contains(string(raw), "oops") {
			t.Errorf("sessions.json = %q, %v; want an empty store", raw, err)
		}
	})
	t.Run("no file", func(t *testing.T) {
		r := newRestoreRig(t)
		path := filepath.Join(r.dir, SessionsFile)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		online := r.restart(t)

		if _, cleared, err := restoreUnderTest(online, r.tk, online.Users()); err != nil || cleared != nil {
			t.Fatalf("restore = %v, %v", cleared, err)
		}

		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("sessions.json: %v, want none made", err)
		}
	})
}

// A session made after a restore survives a restart: the restart only adopts
// the epoch the file holds.
func TestSessionAfterARestoreSurvivesARestart(t *testing.T) {
	r := newRestoreRig(t)
	cmd := commandSide(t, r.dir)
	if _, _, err := restoreUnderTest(cmd, r.tk, cmd.Users()); err != nil {
		t.Fatal(err)
	}
	r.daemon.Accounts()
	id := r.signIn(t, "alice")

	if !resolves(r.restart(t), id) {
		t.Error("a session made after the restore did not survive a restart")
	}
}

// Opening the accounts and listing them is no write to the sessions, even when
// another process restored meanwhile and the epoch the file holds moved.
func TestOfflineStoreLeavesTheSessionsFileAloneOnAnEpochChange(t *testing.T) {
	r := newRestoreRig(t)
	first := commandSide(t, r.dir)
	if _, _, err := restoreUnderTest(first, r.tk, first.Users()); err != nil {
		t.Fatal(err)
	}
	listing := commandSide(t, r.dir)
	other := commandSide(t, r.dir)
	if _, _, err := restoreUnderTest(other, r.tk, other.Users()); err != nil {
		t.Fatal(err)
	}
	r.daemon.Accounts()
	r.signIn(t, "alice")
	before := r.sessionsFile(t)

	listing.Accounts()
	listing.Users()

	if after := r.sessionsFile(t); !bytes.Equal(after, before) {
		t.Errorf("sessions.json changed from %s to %s", before, after)
	}
}

// A restore whose users cannot be saved changes nothing: the owned tokens
// authenticate, the old accounts and the old epoch stand, and no session ends.
func TestRestoreThatCannotBeSavedChangesNothing(t *testing.T) {
	r := newRestoreRig(t)
	cmd := commandSide(t, r.dir)
	if _, _, err := restoreUnderTest(cmd, r.tk, cmd.Users()); err != nil {
		t.Fatal(err)
	}
	if _, r.owned, _ = r.tk.Create("owned-again", RoleViewer, 0, "alice", "bob", Limits{}); r.owned == "" {
		t.Fatal("no token")
	}
	r.daemon.Accounts()
	id := r.signIn(t, "alice")
	epoch := cmd.epoch
	if epoch == "" || epoch != fileEpoch(t, r.dir) {
		t.Fatalf("epoch in memory %q, in the file %q", epoch, fileEpoch(t, r.dir))
	}
	held := breakAtUsersSave(t, cmd, r.dir, UsersFile)

	revoked, _, err := restoreUnderTest(cmd, r.tk, cmd.Users()[:1])

	if err == nil || errors.Is(err, ErrUndoFailed) {
		t.Fatalf("restore = %v, want the save's error alone", err)
	}
	if revoked != 0 {
		t.Errorf("revoked = %d, want 0", revoked)
	}
	if !r.authenticates(r.owned) {
		t.Error("the owned token no longer authenticates")
	}
	wantOwners(t, "disk", onDisk(t, r.dir), map[string][]string{"bob": {"owned-again"}, "": {"router"}})
	if _, ok := cmd.Account("bob"); !ok {
		t.Error("the old accounts do not stand")
	}
	if cmd.epoch != epoch {
		t.Errorf("epoch = %q, want the old %q", cmd.epoch, epoch)
	}
	if got := epochIn(t, []byte(held[UsersFile])); got != epoch {
		t.Errorf("the file's epoch = %q, want %q", got, epoch)
	}
	if !resolves(r.daemon, id) {
		t.Error("a session ended though nothing was restored")
	}
}

// When the owned tokens cannot be put back either, the error says so, the
// tokens are revoked, and memory holds what the file does.
func TestRestoreThatCannotBeUndoneSaysSo(t *testing.T) {
	r := newRestoreRig(t)
	cmd := commandSide(t, r.dir)
	held := breakAtUsersSave(t, cmd, r.dir, UsersFile, TokensFile)

	revoked, _, err := restoreUnderTest(cmd, r.tk, cmd.Users()[:1])

	if !errors.Is(err, ErrUndoFailed) {
		t.Fatalf("restore = %v, want ErrUndoFailed", err)
	}
	if revoked != 1 {
		t.Errorf("revoked = %d, want the 1 token left revoked", revoked)
	}
	want := map[string][]string{"": {"router"}}
	wantOwners(t, "the file when the accounts failed to save", inFile(t, held[TokensFile]), want)
	wantOwners(t, "memory, which must hold what the file does", ownership(r.tk.List()), want)
	if _, ok := cmd.Account("bob"); !ok {
		t.Error("the old accounts do not stand")
	}
}

// A sessions file that cannot be written is removed, so no restart brings the
// sessions back; when it cannot be removed either, the restore stands and the
// error comes back.
func TestRestoreWithSessionsThatCannotBeWritten(t *testing.T) {
	t.Run("removed", func(t *testing.T) {
		r := newRestoreRig(t)
		id := r.signIn(t, "alice")
		path := filepath.Join(r.dir, SessionsFile)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := commandSide(t, r.dir)

		_, cleared, err := restoreUnderTest(cmd, r.tk, cmd.Users())

		if err != nil || cleared != nil {
			t.Fatalf("restore = %v, %v; want it to remove the file", cleared, err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("sessions.json: %v, want it gone", err)
		}
		if resolves(r.restart(t), id) {
			t.Error("a session came back after a restart")
		}
	})
	t.Run("the error comes back", func(t *testing.T) {
		r := newRestoreRig(t)
		r.signIn(t, "alice")
		path := filepath.Join(r.dir, SessionsFile)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(path, "in"), 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := commandSide(t, r.dir)

		revoked, cleared, err := restoreUnderTest(cmd, r.tk, cmd.Users())

		if err != nil {
			t.Fatalf("restore = %v, want it to stand", err)
		}
		if cleared == nil {
			t.Error("no error for a sessions file that could not be cleared")
		}
		if revoked != 1 || r.authenticates(r.owned) {
			t.Errorf("revoked %d, owned token ok %v", revoked, r.authenticates(r.owned))
		}
		if cmd.epoch == "" || cmd.epoch != fileEpoch(t, r.dir) {
			t.Errorf("the restore did not stand: epoch %q, file %q", cmd.epoch, fileEpoch(t, r.dir))
		}
	})
}

// A users file that is gone ends every session, step and challenge of a
// running daemon, and the account made next starts with no epoch, not the old
// file's.
func TestSetupAfterTheUsersFileWasRemovedStartsWithoutAnEpoch(t *testing.T) {
	r := newRestoreRig(t)
	if _, _, err := restoreUnderTest(r.daemon, r.tk, r.daemon.Users()); err != nil {
		t.Fatal(err)
	}
	if fileEpoch(t, r.dir) == "" {
		t.Fatal("the restore left no epoch")
	}
	id := r.signIn(t, "alice")
	r.daemon.SetChallenge("a-challenge", []byte("x"))
	if err := os.Remove(filepath.Join(r.dir, UsersFile)); err != nil {
		t.Fatal(err)
	}

	if err := setupWithCode(r.daemon, r.tk, "carol"); err != nil {
		t.Fatal(err)
	}

	if got := fileEpoch(t, r.dir); got != "" {
		t.Errorf("the new file's epoch = %q, want none", got)
	}
	if resolves(r.daemon, id) {
		t.Error("a session outlived the users file")
	}
	if _, ok := r.daemon.TakeChallenge("a-challenge"); ok {
		t.Error("a challenge outlived the users file")
	}
}

// A password change that was hashing while a restore of the same accounts
// landed answers as a wrong password, whichever of its two hashes the restore
// met: the restored hash stands and no session is made.
func TestChangePasswordDuringARestoreOfTheSameHashes(t *testing.T) {
	rows := []struct {
		name string
		hook func(s *Service, change func())
	}{
		{"the current password's hash", duringHash},
		{"the new password's hash", duringNewHash},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := signInFixture(t)
			tk, err := NewTokens(s.Dir())
			if err != nil {
				t.Fatal(err)
			}
			row.hook(s, func() {
				if _, _, err := restoreUnderTest(s, tk, s.Users()); err != nil {
					t.Errorf("restore: %v", err)
				}
			})
			var sess *Session
			finishes(t, func() { sess, err = changeBobs(s, goodPassword, nextPassword) })

			if !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("change = %v, %v; want ErrInvalidCredentials", sess, err)
			}
			if n := len(s.sessions.list("bob")); n != 0 {
				t.Errorf("%d sessions for bob", n)
			}
			if _, err := s.Login("bob", nextPassword, "192.0.2.77"); !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("bob with the new password: %v", err)
			}
			if _, err := s.Login("bob", goodPassword, "192.0.2.77"); err != nil {
				t.Errorf("bob with the restored password: %v", err)
			}
		})
	}
}

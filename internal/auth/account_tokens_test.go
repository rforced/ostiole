package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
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
// moved: a token owned by the new name already, or by someone else, stays.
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
		want := map[string][]string{"watcher": {"kept"}, "observer": {"orphan"}, "admin": {"admins"}}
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
		want := map[string][]string{"observer": {"kept", "orphan"}, "admin": {"admins"}}
		wantOwners(t, "the file when the accounts failed to save", inFile(t, held[TokensFile]), want)
		wantOwners(t, "memory, which must hold what the file does", ownership(tk.List()), want)
		if _, ok := s.Account("watcher"); !ok {
			t.Error("the account lost its name")
		}
		if _, ok := s.Account("observer"); ok {
			t.Error("the new name was left behind")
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

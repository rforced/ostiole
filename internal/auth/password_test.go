package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const nextPassword = "the password after the change"

// duringNewHash runs change once, from inside the next hash of a new
// password, when it has returned.
func duringNewHash(s *Service, change func()) {
	var fired atomic.Bool
	s.afterNewHash = func() {
		if fired.CompareAndSwap(false, true) {
			change()
		}
	}
}

// changeBobs is bob's password change from the test address.
func changeBobs(s *Service, current, next string) (*Session, error) {
	asker, err := s.SignIn("bob")
	if err != nil {
		return nil, err
	}
	return s.ChangePassword("bob", asker.ID, current, next, Client{Address: signInAddr})
}

// A password change whose account was deleted while the new password hashed
// must not bring the account back.
func TestChangePasswordDeletedDuringTheNewHash(t *testing.T) {
	t.Parallel()
	s := signInFixture(t)
	duringNewHash(s, func() {
		if err := s.DeleteUser("bob"); err != nil {
			t.Errorf("delete: %v", err)
		}
	})
	var sess *Session
	var err error
	finishes(t, func() { sess, err = changeBobs(s, goodPassword, nextPassword) })
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("change = %v, %v; want ErrInvalidCredentials", sess, err)
	}
	if _, ok := s.Account("bob"); ok {
		t.Error("bob is back")
	}
	if n := len(s.sessions.list("bob")); n != 0 {
		t.Errorf("%d sessions for bob", n)
	}
	if got := failuresOf(s); got != 0 {
		t.Errorf("counted failures = %d, want 0", got)
	}
}

func TestChangePasswordRenamedDuringTheNewHash(t *testing.T) {
	t.Parallel()
	s := signInFixture(t)
	duringNewHash(s, func() {
		if err := s.Rename("bob", "robert"); err != nil {
			t.Errorf("rename: %v", err)
		}
	})
	var sess *Session
	var err error
	finishes(t, func() { sess, err = changeBobs(s, goodPassword, nextPassword) })
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("change = %v, %v; want ErrInvalidCredentials", sess, err)
	}
	if _, ok := s.Account("bob"); ok {
		t.Error("bob is back")
	}
	if _, err := s.Login("robert", nextPassword, "192.0.2.77"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("robert with the new password: %v", err)
	}
	if _, err := s.Login("robert", goodPassword, "192.0.2.77"); err != nil {
		t.Errorf("robert with the old password: %v", err)
	}
	if got := failuresOf(s); got != 0 {
		t.Errorf("counted failures = %d, want 0", got)
	}
}

func TestChangePasswordResetDuringTheNewHash(t *testing.T) {
	t.Parallel()
	s := signInFixture(t)
	other, err := NewService(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	const reset = "reset by an administrator"
	duringNewHash(s, func() {
		if err := other.SetPassword("bob", reset); err != nil {
			t.Errorf("reset: %v", err)
		}
	})
	var sess *Session
	finishes(t, func() { sess, err = changeBobs(s, goodPassword, nextPassword) })
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("change = %v, %v; want ErrInvalidCredentials", sess, err)
	}
	if n := len(s.sessions.list("bob")); n != 0 {
		t.Errorf("%d sessions for bob from the change", n)
	}
	if _, err := s.Login("bob", nextPassword, "192.0.2.77"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("bob with the new password: %v", err)
	}
	if _, err := s.Login("bob", reset, "192.0.2.77"); err != nil {
		t.Errorf("bob with the reset password: %v", err)
	}
	if got := failuresOf(s); got != 0 {
		t.Errorf("counted failures = %d, want 0", got)
	}
}

// A demotion made while the new password hashes stays: the change writes
// the account as it is then, not as it was when the current password was
// checked.
func TestChangePasswordKeepsADemotionMadeDuringTheNewHash(t *testing.T) {
	t.Parallel()
	s := signInFixture(t)
	duringNewHash(s, func() {
		if err := s.SetRole("bob", RoleViewer); err != nil {
			t.Errorf("set role: %v", err)
		}
	})
	var sess *Session
	var err error
	finishes(t, func() { sess, err = changeBobs(s, goodPassword, nextPassword) })
	if err != nil {
		t.Fatalf("change = %v, %v", sess, err)
	}
	s.mu.RLock()
	role := s.users["bob"].RoleOf()
	s.mu.RUnlock()
	if role != RoleViewer {
		t.Errorf("role = %q after the change, want %q", role, RoleViewer)
	}
	if _, err := s.Login("bob", nextPassword, "192.0.2.77"); err != nil {
		t.Errorf("new password: %v", err)
	}
}

func TestChangePassword(t *testing.T) {
	t.Parallel()
	s := signInFixture(t)
	if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
		t.Fatal(err)
	}
	_, token, err := s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr})
	if err != nil || token == "" {
		t.Fatalf("first step: %q, %v", token, err)
	}
	old, err := s.SignIn("bob")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.SignIn("bob")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := changeBobs(s, "not the password", "another new password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong current password: %v", err)
	}
	if got := failuresOf(s); got != 1 {
		t.Fatalf("counted failures = %d after a wrong current password, want 1", got)
	}

	sess, err := s.ChangePassword("bob", old.ID, goodPassword, nextPassword, Client{Address: signInAddr, Agent: "Testbrowser/1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if got := failuresOf(s); got != 0 {
		t.Errorf("counted failures = %d after the change, want it to forgive them", got)
	}
	if sess.Username != "bob" || sess.Agent != "Testbrowser/1.0" {
		t.Errorf("session = %+v", sess)
	}
	if _, ok := s.Session(sess.ID); !ok {
		t.Error("the fresh session is refused")
	}
	for name, id := range map[string]string{"first": old.ID, "second": other.ID} {
		if _, ok := s.Session(id); ok {
			t.Errorf("the %s session survived the change", name)
		}
	}
	if n := len(s.sessions.list("bob")); n != 1 {
		t.Errorf("%d sessions for bob, want only the fresh one", n)
	}
	if _, _, ok := s.PendingUser(token); ok {
		t.Error("the pending step survived the change")
	}
	if _, err := s.Login("bob", goodPassword, "192.0.2.77"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("old password: %v", err)
	}
	if _, err := s.Login("bob", nextPassword, "192.0.2.77"); err != nil {
		t.Errorf("new password: %v", err)
	}
}

// A new password that is too weak is refused before the current one is
// looked at: the answer must not tell a right guess from a wrong one, and
// neither costs a counted failure.
func TestChangePasswordChecksTheNewPasswordFirst(t *testing.T) {
	t.Parallel()
	s := signInFixture(t)
	for _, current := range []string{goodPassword, "not the password"} {
		if _, err := changeBobs(s, current, "short"); !errors.Is(err, ErrWeakPassword) {
			t.Errorf("current %q: %v, want ErrWeakPassword", current, err)
		}
	}
	if got := failuresOf(s); got != 0 {
		t.Errorf("counted failures = %d, want none", got)
	}
}

// A password change is a write like any other: while users.json cannot be
// read it refuses and saves nothing.
func TestChangePasswordRefusesWhileTheFileCannotBeRead(t *testing.T) {
	t.Parallel()
	for _, way := range brokenFile {
		t.Run(way.name, func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			path := filepath.Join(s.Dir(), UsersFile)
			way.mangle(t, path)
			raw, _ := os.ReadFile(path)
			_, err := changeBobs(s, goodPassword, nextPassword)
			if !errors.Is(err, ErrStoreUnreadable) || !strings.Contains(err.Error(), UsersFile) {
				t.Fatalf("= %v, want ErrStoreUnreadable naming the file", err)
			}
			way.intact(t, path, raw)
			if n := len(s.sessions.list("bob")); n != 1 {
				t.Errorf("%d sessions for bob, want only the one that asked", n)
			}
			if _, err := s.Login("bob", goodPassword, "192.0.2.77"); err != nil {
				t.Errorf("the old password from memory: %v", err)
			}
		})
	}
}

// SetPassword changes an account's password and makes no account.
func TestSetPasswordNeverMakesAnAccount(t *testing.T) {
	t.Parallel()
	t.Run("no such account", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		if err := s.SetPassword("ghost", goodPassword); !errors.Is(err, ErrNoSuchUser) {
			t.Errorf("= %v, want ErrNoSuchUser", err)
		}
		if _, ok := s.Account("ghost"); ok {
			t.Error("ghost was made")
		}
	})
	t.Run("deleted during the hash", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		duringNewHash(s, func() {
			if err := s.DeleteUser("bob"); err != nil {
				t.Errorf("delete: %v", err)
			}
		})
		var err error
		finishes(t, func() { err = s.SetPassword("bob", nextPassword) })
		if !errors.Is(err, ErrNoSuchUser) {
			t.Errorf("= %v, want ErrNoSuchUser", err)
		}
		if _, ok := s.Account("bob"); ok {
			t.Error("bob is back")
		}
	})
}

// The console's recovery makes an administrator when there is no account,
// and sets the password of one that exists, leaving its role.
func TestResetOrCreateAdmin(t *testing.T) {
	t.Parallel()
	t.Run("empty directory", func(t *testing.T) {
		t.Parallel()
		s, _ := newService(t)
		created, err := s.ResetOrCreateAdmin("admin", goodPassword)
		if err != nil || !created {
			t.Fatalf("= %v, %v; want created", created, err)
		}
		if got := s.Role("admin"); got != RoleAdmin {
			t.Errorf("role = %q, want %q", got, RoleAdmin)
		}
		if _, err := s.Login("admin", goodPassword, "192.0.2.77"); err != nil {
			t.Errorf("sign-in: %v", err)
		}
	})
	t.Run("existing viewer", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		if err := s.SetRole("bob", RoleViewer); err != nil {
			t.Fatal(err)
		}
		sess, err := s.SignIn("bob")
		if err != nil {
			t.Fatal(err)
		}
		created, err := s.ResetOrCreateAdmin("bob", nextPassword)
		if err != nil || created {
			t.Fatalf("= %v, %v; want not created", created, err)
		}
		if got := s.Role("bob"); got != RoleViewer {
			t.Errorf("role = %q, want %q", got, RoleViewer)
		}
		if _, ok := s.Session(sess.ID); ok {
			t.Error("the old session survived")
		}
		if _, err := s.Login("bob", goodPassword, "192.0.2.77"); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("old password: %v", err)
		}
		if _, err := s.Login("bob", nextPassword, "192.0.2.77"); err != nil {
			t.Errorf("new password: %v", err)
		}
	})
}

// The console's recovery refuses to write over a users file it cannot read,
// too: making an administrator from a stale map would undo whatever the file
// holds.
func TestResetOrCreateAdminRefusesWhileTheFileCannotBeRead(t *testing.T) {
	t.Parallel()
	for _, way := range brokenFile {
		t.Run(way.name, func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			path := filepath.Join(s.Dir(), UsersFile)
			way.mangle(t, path)
			raw, _ := os.ReadFile(path)
			created, err := s.ResetOrCreateAdmin("bob", nextPassword)
			if !errors.Is(err, ErrStoreUnreadable) || !strings.Contains(err.Error(), UsersFile) || created {
				t.Fatalf("= %v, %v; want ErrStoreUnreadable naming the file", created, err)
			}
			way.intact(t, path, raw)
		})
	}
}

// A password change belongs to the session that asked for it. When that
// session ends before the change is written, whether by a restore (which ends
// every session, even one that left the same hashes) or by its own sign-out, the
// change reads as a wrong current password: nothing is written and no session
// is made.
func TestChangePasswordNeedsTheSessionThatAskedToStillBeLive(t *testing.T) {
	t.Parallel()
	restoreBy := func(open func(t *testing.T, s *Service) *Service) func(t *testing.T, s *Service, id string) {
		return func(t *testing.T, s *Service, _ string) {
			t.Helper()
			by := open(t, s)
			tk, err := NewTokens(s.Dir())
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := RestoreAccounts(by, tk, by.Users()); err != nil {
				t.Errorf("restore: %v", err)
			}
		}
	}
	rows := []struct {
		name string
		// hook runs end inside a hash; nil runs it before the call.
		hook func(s *Service, change func())
		end  func(t *testing.T, s *Service, id string)
	}{
		{"restored here before the call", nil,
			restoreBy(func(_ *testing.T, s *Service) *Service { return s })},
		{"restored by the command line before the call", nil,
			restoreBy(func(t *testing.T, s *Service) *Service {
				other, err := NewService(s.Dir())
				if err != nil {
					t.Fatal(err)
				}
				return other
			})},
		{"signed out before the call", nil, func(_ *testing.T, s *Service, id string) { s.Logout(id) }},
		{"signed out during the current password's hash", duringHash, func(_ *testing.T, s *Service, id string) { s.Logout(id) }},
		{"signed out during the new password's hash", duringNewHash, func(_ *testing.T, s *Service, id string) { s.Logout(id) }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			asker, err := s.SignIn("bob")
			if err != nil {
				t.Fatal(err)
			}
			end := func() { row.end(t, s, asker.ID) }
			if row.hook == nil {
				end()
			} else {
				row.hook(s, end)
			}
			var sess *Session
			finishes(t, func() {
				sess, err = s.ChangePassword("bob", asker.ID, goodPassword, nextPassword, Client{Address: signInAddr})
			})

			if !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("change = %v, %v; want ErrInvalidCredentials", sess, err)
			}
			if n := len(s.sessions.list("bob")); n != 0 {
				t.Errorf("%d sessions for bob, want none", n)
			}
			if got := failuresOf(s); got != 0 {
				t.Errorf("counted failures = %d, want 0", got)
			}
			if _, err := s.Login("bob", nextPassword, "192.0.2.77"); !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("bob with the new password: %v", err)
			}
			if _, err := s.Login("bob", goodPassword, "192.0.2.77"); err != nil {
				t.Errorf("bob with the old password: %v", err)
			}
		})
	}
}

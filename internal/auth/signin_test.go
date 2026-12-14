package auth

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

const signInAddr = "192.0.2.10"

// signIns are the two calls that check a password and start a session.
var signIns = []struct {
	name string
	call func(s *Service, username, password string) (*Session, error)
}{
	{"LoginFrom", func(s *Service, username, password string) (*Session, error) {
		return s.LoginFrom(username, password, Client{Address: signInAddr})
	}},
	{"PasswordSignIn", func(s *Service, username, password string) (*Session, error) {
		sess, pending, err := s.PasswordSignIn(username, password, Client{Address: signInAddr})
		if err == nil && sess == nil {
			return nil, fmt.Errorf("a pending step %q instead of a session", pending)
		}
		return sess, err
	}},
}

// signInFixture is an administrator and bob, an operator.
func signInFixture(t *testing.T) *Service {
	t.Helper()
	s, _ := newService(t)
	if err := s.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser("bob", goodPassword, RoleOperator); err != nil {
		t.Fatal(err)
	}
	return s
}

// finishes runs call and fails the test when it does not return in a few
// seconds.
func finishes(t *testing.T, call func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the call did not return")
	}
}

// duringHash runs change once, from inside the next password check, when its
// hash has returned.
func duringHash(s *Service, change func()) {
	var fired atomic.Bool
	s.afterHash = func() {
		if fired.CompareAndSwap(false, true) {
			change()
		}
	}
}

// change is something that happens to bob while a sign-in is hashing.
type change struct {
	name string
	// make returns what runs inside the hash, and may set up before it.
	make func(t *testing.T, s *Service) func()
}

var (
	passwordByCLI = change{"password set by another process", func(t *testing.T, s *Service) func() {
		other, err := NewService(s.Dir())
		if err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := other.SetPassword("bob", "changed by the cli!"); err != nil {
				t.Errorf("set password: %v", err)
			}
		}
	}}
	deleted = change{"deleted", func(t *testing.T, s *Service) func() {
		return func() {
			if err := s.DeleteUser("bob"); err != nil {
				t.Errorf("delete: %v", err)
			}
		}
	}}
	demoted = change{"role changed", func(t *testing.T, s *Service) func() {
		return func() {
			if err := s.SetRole("bob", RoleViewer); err != nil {
				t.Errorf("set role: %v", err)
			}
		}
	}}
)

// failuresOf is how many failed sign-ins the limiter counts for the test
// address.
func failuresOf(s *Service) int {
	s.limiter.mu.Lock()
	defer s.limiter.mu.Unlock()
	if b, ok := s.limiter.hits[limitKey(signInAddr)]; ok {
		return b.failures
	}
	return 0
}

// refusedWhenChanged runs each sign-in with the change landing during its
// hash: it must read as a wrong password and leave no session.
func refusedWhenChanged(t *testing.T, c change) {
	t.Helper()
	for _, in := range signIns {
		t.Run(in.name, func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			duringHash(s, c.make(t, s))
			var sess *Session
			var err error
			finishes(t, func() { sess, err = in.call(s, "bob", goodPassword) })
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("sign-in = %v, %v; want ErrInvalidCredentials", sess, err)
			}
			if n := len(s.sessions.list("bob")); n != 0 {
				t.Errorf("%d sessions for bob after the change", n)
			}
		})
	}
}

func TestSignInRefusedWhenPasswordChangesDuringHash(t *testing.T) {
	refusedWhenChanged(t, passwordByCLI)
}

func TestSignInRefusedWhenAccountDeletedDuringHash(t *testing.T) { refusedWhenChanged(t, deleted) }

func TestSignInRefusedWhenRoleChangesDuringHash(t *testing.T) { refusedWhenChanged(t, demoted) }

func TestSignInWithMFARefusedWhenAccountChangesDuringHash(t *testing.T) {
	t.Parallel()
	for _, c := range []change{passwordByCLI, deleted, demoted} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
				t.Fatal(err)
			}
			duringHash(s, c.make(t, s))
			var sess *Session
			var pending string
			var err error
			finishes(t, func() { sess, pending, err = s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr}) })
			if !errors.Is(err, ErrInvalidCredentials) || sess != nil || pending != "" {
				t.Errorf("sign-in = %v, %q, %v; want ErrInvalidCredentials", sess, pending, err)
			}
			s.mfa.mu.Lock()
			defer s.mfa.mu.Unlock()
			if n := len(s.mfa.pending); n != 0 {
				t.Errorf("%d pending steps after the change", n)
			}
		})
	}
}

// A step that is open when its account changes must not finish, whether the
// change was made here or by another process.
func TestPendingStepEndsWhenAccountChanges(t *testing.T) {
	t.Parallel()
	changes := []struct {
		name  string
		apply func(t *testing.T, s *Service)
	}{
		{"SetPassword", func(t *testing.T, s *Service) {
			if err := s.SetPassword("bob", "changed on this store"); err != nil {
				t.Fatal(err)
			}
		}},
		{"SetRole", func(t *testing.T, s *Service) {
			if err := s.SetRole("bob", RoleViewer); err != nil {
				t.Fatal(err)
			}
		}},
		{"DeleteUser", func(t *testing.T, s *Service) {
			if err := s.DeleteUser("bob"); err != nil {
				t.Fatal(err)
			}
		}},
		{"Rename", func(t *testing.T, s *Service) {
			if err := s.Rename("bob", "robert"); err != nil {
				t.Fatal(err)
			}
		}},
		{"SetPassword through another store", func(t *testing.T, s *Service) {
			other, err := NewService(s.Dir())
			if err != nil {
				t.Fatal(err)
			}
			if err := other.SetPassword("bob", "changed by the cli!"); err != nil {
				t.Fatal(err)
			}
		}},
	}
	// Check both BeginPending after the change (with and without a prior
	// PendingUser refresh) and Resolve after an already-begun attempt.
	for _, c := range changes {
		for _, mode := range []string{"look first", "begin after change", "begin before change"} {
			t.Run(fmt.Sprintf("%s, %s", c.name, mode), func(t *testing.T) {
				t.Parallel()
				s := signInFixture(t)
				if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
					t.Fatal(err)
				}
				sess, token, err := s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr})
				if err != nil || sess != nil || token == "" {
					t.Fatalf("first step = %v, %q, %v; want a pending step", sess, token, err)
				}
				if _, _, ok := s.PendingUser(token); !ok {
					t.Fatal("the step was not open before the change")
				}
				var attempt *PendingAttempt
				if mode == "begin before change" {
					attempt, err = s.BeginPending(token, signInAddr)
					if err != nil {
						t.Fatalf("begin before change: %v", err)
					}
					defer attempt.Fail()
				}
				c.apply(t, s)
				if mode == "look first" {
					if _, _, ok := s.PendingUser(token); ok {
						t.Error("PendingUser still knows the step")
					}
				}
				if mode == "begin before change" {
					if _, err := attempt.Resolve(""); !errors.Is(err, ErrPendingGone) {
						t.Errorf("resolve = %v, want ErrPendingGone", err)
					}
				} else {
					if _, err := s.BeginPending(token, signInAddr); !errors.Is(err, ErrPendingGone) {
						t.Errorf("begin = %v, want ErrPendingGone", err)
					}
				}
				if _, _, ok := s.PendingUser(token); ok {
					t.Error("PendingUser knows the step after the change")
				}
				if got := failuresOf(s); got != 0 {
					t.Errorf("counted failures = %d, want 0", got)
				}
				for _, name := range []string{"bob", "robert"} {
					if n := len(s.sessions.list(name)); n != 0 {
						t.Errorf("%d sessions for %s", n, name)
					}
				}
			})
		}
	}
}

// A step that records another hash or role than the account has is refused
// by the check alone, whatever dropped or kept the step.
func TestPendingStepOfAnotherPasswordOrRoleIsRefused(t *testing.T) {
	t.Parallel()
	steps := []struct {
		name string
		step func(cur User) pendingSignIn
		ends bool
	}{
		{"as the account is", func(cur User) pendingSignIn {
			return pendingSignIn{username: cur.Username, hash: cur.Hash, role: cur.RoleOf()}
		}, false},
		{"another password", func(cur User) pendingSignIn {
			return pendingSignIn{username: cur.Username, hash: cur.Hash + "x", role: cur.RoleOf()}
		}, true},
		{"another role", func(cur User) pendingSignIn {
			return pendingSignIn{username: cur.Username, hash: cur.Hash, role: RoleAdmin}
		}, true},
		{"no password recorded", func(cur User) pendingSignIn {
			return pendingSignIn{username: cur.Username, role: cur.RoleOf()}
		}, true},
	}
	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			cur, _ := s.lookup("bob")
			token := s.openPending(st.step(cur))
			if _, _, ok := s.PendingUser(token); ok == st.ends {
				t.Errorf("PendingUser knows the step = %v, want %v", ok, !st.ends)
			}
			attempt, err := s.BeginPending(token, signInAddr)
			if st.ends {
				if !errors.Is(err, ErrPendingGone) || attempt != nil {
					t.Errorf("begin = %v, %v; want ErrPendingGone", attempt, err)
				}
			} else {
				if err != nil {
					t.Fatalf("begin: %v", err)
				}
				defer attempt.Fail()
				if _, err := attempt.Resolve(""); err != nil {
					t.Errorf("resolve: %v", err)
				}
			}
			if n, want := len(s.sessions.list("bob")), map[bool]int{true: 0, false: 1}[st.ends]; n != want {
				t.Errorf("%d sessions for bob, want %d", n, want)
			}
		})
	}
}

// A passkey alone signs in as the account that held it, not as whatever
// holds the name by the time the step ends.
func TestPasskeySignInEndsWhenAccountChanges(t *testing.T) {
	t.Parallel()
	changes := []struct {
		name  string
		apply func(t *testing.T, other *Service)
		ends  bool
		want  error
	}{
		{"unchanged", func(*testing.T, *Service) {}, false, nil},
		{"deleted", func(t *testing.T, other *Service) {
			if err := other.DeleteUser("bob"); err != nil {
				t.Fatal(err)
			}
		}, true, ErrNoSuchUser},
		{"deleted and made again", func(t *testing.T, other *Service) {
			if err := other.DeleteUser("bob"); err != nil {
				t.Fatal(err)
			}
			if err := other.CreateUser("bob", goodPassword, RoleOperator); err != nil {
				t.Fatal(err)
			}
		}, true, ErrPendingGone},
		{"deleted and made again with the same passkey", func(t *testing.T, other *Service) {
			if err := other.DeleteUser("bob"); err != nil {
				t.Fatal(err)
			}
			if err := other.CreateUser("bob", goodPassword, RoleOperator); err != nil {
				t.Fatal(err)
			}
			if err := other.EnableTOTP("bob", testSecret, other.now()); err != nil {
				t.Fatal(err)
			}
			if err := other.AddPasskey("bob", testPasskey("phone")); err != nil {
				t.Fatal(err)
			}
		}, true, ErrPendingGone},
		{"passkey removed", func(t *testing.T, other *Service) {
			if err := other.RemovePasskey("bob", "id-phone"); err != nil {
				t.Fatal(err)
			}
		}, true, ErrPendingGone},
	}
	for _, c := range changes {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			phone := testPasskey("phone")
			if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
				t.Fatal(err)
			}
			if err := s.AddPasskey("bob", phone); err != nil {
				t.Fatal(err)
			}
			handle, err := s.UserID("bob")
			if err != nil {
				t.Fatal(err)
			}
			token := s.StartPasskeyLogin(signInAddr)
			s.SetChallenge(token, []byte("challenge"))
			attempt, _, err := s.BeginPasskey(token, signInAddr)
			if err != nil {
				t.Fatalf("begin passkey: %v", err)
			}
			defer attempt.Fail()
			other, err := NewService(s.Dir())
			if err != nil {
				t.Fatal(err)
			}
			c.apply(t, other)

			sess, err := attempt.ResolvePasskey("bob", handle, phone.ID, "")
			switch {
			case c.ends && !errors.Is(err, c.want):
				t.Errorf("resolve = %v, %v; want %v", sess, err, c.want)
			case !c.ends && err != nil:
				t.Errorf("resolve: %v", err)
			}
			if got := failuresOf(s); got != 0 {
				t.Errorf("counted failures = %d, want 0", got)
			}
			if n, want := len(s.sessions.list("bob")), map[bool]int{true: 0, false: 1}[c.ends]; n != want {
				t.Errorf("%d sessions for bob, want %d", n, want)
			}
		})
	}
}

// A session that is not an account's is no session, whatever put it in the
// store. Each of the two looks gets a ghost of its own: the first to ask
// ends it.
func TestSessionOfNoAccountIsRefused(t *testing.T) {
	t.Parallel()
	for _, look := range []struct {
		name string
		call func(s *Service, id string) (*Session, bool)
	}{
		{"Peek", (*Service).Peek},
		{"Session", (*Service).Session},
	} {
		t.Run(look.name, func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			ghost := s.sessions.create("ghost")
			if _, ok := look.call(s, ghost.ID); ok {
				t.Error("resolved a session with no account")
			}
			if _, ok := s.sessions.peek(ghost.ID); ok {
				t.Error("the session was not ended")
			}
			if n := len(s.sessions.list("ghost")); n != 0 {
				t.Errorf("%d sessions left for ghost", n)
			}
		})
	}
}

// A sign-in refused for a change during its hash is counted like a wrong
// password.
func TestChangedAccountCountsLikeAWrongPassword(t *testing.T) {
	t.Parallel()
	for _, in := range signIns {
		t.Run(in.name, func(t *testing.T) {
			t.Parallel()
			wrong := signInFixture(t)
			if _, err := in.call(wrong, "bob", "not the password"); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("wrong password: %v", err)
			}
			want := failuresOf(wrong)

			s := signInFixture(t)
			duringHash(s, passwordByCLI.make(t, s))
			finishes(t, func() { _, _ = in.call(s, "bob", goodPassword) })
			if got := failuresOf(s); got != want || want != 1 {
				t.Errorf("counted failures = %d after the change, %d after a wrong password; want 1 each", got, want)
			}
		})
	}
}

// PasswordSignIn answers with a session, or with a pending step when the
// account owes MFA and no bypass is running.
func TestPasswordSignInResult(t *testing.T) {
	t.Parallel()
	t.Run("no MFA", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		sess, token, err := s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr, Agent: "Testbrowser/1.0"})
		if err != nil || sess == nil || token != "" || sess.Username != "bob" || sess.Agent != "Testbrowser/1.0" {
			t.Fatalf("= %+v, %q, %v", sess, token, err)
		}
	})
	t.Run("MFA", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
			t.Fatal(err)
		}
		sess, token, err := s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr})
		if err != nil || sess != nil || token == "" {
			t.Fatalf("= %+v, %q, %v", sess, token, err)
		}
		if user, checked, ok := s.PendingUser(token); !ok || user != "bob" || !checked {
			t.Errorf("PendingUser = %q, %v, %v", user, checked, ok)
		}
		if n := len(s.sessions.list("bob")); n != 0 {
			t.Errorf("%d sessions before the second step", n)
		}
	})
	t.Run("MFA added during the hash", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		duringHash(s, func() {
			if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
				t.Errorf("enable: %v", err)
			}
		})
		var sess *Session
		var token string
		var err error
		finishes(t, func() { sess, token, err = s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr}) })
		if err != nil || sess != nil || token == "" {
			t.Fatalf("= %+v, %q, %v; want a pending step", sess, token, err)
		}
	})
	t.Run("bypass", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
			t.Fatal(err)
		}
		if err := WriteBypass(s.Dir(), Bypass{Until: s.now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		sess, token, err := s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr})
		if err != nil || sess == nil || token != "" {
			t.Fatalf("= %+v, %q, %v; want a session", sess, token, err)
		}
	})
	// The bypass is read after the hash: one that ends while the password is
	// checked must not skip the second step.
	for _, end := range []struct {
		name string
		do   func(t *testing.T, s *Service)
	}{
		{"ended", func(t *testing.T, s *Service) {
			if err := ClearBypass(s.Dir()); err != nil {
				t.Errorf("clear: %v", err)
			}
		}},
		{"expired", func(_ *testing.T, s *Service) {
			at := s.now().Add(2 * time.Hour)
			s.now = func() time.Time { return at }
		}},
	} {
		t.Run("bypass "+end.name+" during the hash", func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
				t.Fatal(err)
			}
			if err := WriteBypass(s.Dir(), Bypass{Until: s.now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			duringHash(s, func() { end.do(t, s) })
			var sess *Session
			var token string
			var err error
			finishes(t, func() { sess, token, err = s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr}) })
			if err != nil || sess != nil || token == "" {
				t.Fatalf("= %+v, %q, %v; want a pending step", sess, token, err)
			}
			if n := len(s.sessions.list("bob")); n != 0 {
				t.Errorf("%d sessions without the second step", n)
			}
		})
	}
	t.Run("wrong password", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		sess, token, err := s.PasswordSignIn("bob", "not the password", Client{Address: signInAddr})
		if !errors.Is(err, ErrInvalidCredentials) || sess != nil || token != "" {
			t.Fatalf("= %+v, %q, %v", sess, token, err)
		}
	})
}

package auth

import (
	"errors"
	"testing"
	"time"
)

// blockSignInAddr shuts signInAddr out of signing in.
func blockSignInAddr(s *Service) {
	for range MaxFailures {
		s.limiter.failure(signInAddr, "")
	}
}

// resolveBlockedRow is one way to finish a second step: it opens the step and
// returns its token, the begin call that reserves it, and the finish call that
// resolves an attempt.
type resolveBlockedRow struct {
	name string
	open func(t *testing.T, s *Service) (token string, begin func(token string) (*PendingAttempt, error), finish func(*PendingAttempt) (*Session, error))
}

func resolveBlockedRows() []resolveBlockedRow {
	return []resolveBlockedRow{
		{"after the password", func(t *testing.T, s *Service) (string, func(string) (*PendingAttempt, error), func(*PendingAttempt) (*Session, error)) {
			if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
				t.Fatal(err)
			}
			_, token, err := s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr})
			if err != nil || token == "" {
				t.Fatalf("first step: %q, %v", token, err)
			}
			begin := func(token string) (*PendingAttempt, error) {
				return s.BeginPending(token, signInAddr)
			}
			finish := func(attempt *PendingAttempt) (*Session, error) {
				return attempt.Resolve("")
			}
			return token, begin, finish
		}},
		{"passkey alone", func(t *testing.T, s *Service) (string, func(string) (*PendingAttempt, error), func(*PendingAttempt) (*Session, error)) {
			if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
				t.Fatal(err)
			}
			phone := testPasskey("phone")
			if err := s.AddPasskey("bob", phone); err != nil {
				t.Fatal(err)
			}
			handle, err := s.UserID("bob")
			if err != nil {
				t.Fatal(err)
			}
			token := s.StartPasskeyLogin(signInAddr)
			s.SetChallenge(token, []byte("challenge"))
			begin := func(token string) (*PendingAttempt, error) {
				attempt, _, err := s.BeginPasskey(token, signInAddr)
				return attempt, err
			}
			finish := func(attempt *PendingAttempt) (*Session, error) {
				return attempt.ResolvePasskey("bob", handle, phone.ID, "")
			}
			return token, begin, finish
		}},
	}
}

// A right answer from a blocked address makes no session and does not lift
// the block, whatever token it brings.
func TestResolvingFromABlockedAddressMakesNoSession(t *testing.T) {
	t.Parallel()
	for _, row := range resolveBlockedRows() {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			token, begin, _ := row.open(t, s)
			blockSignInAddr(s)

			for _, given := range []string{token, "no-such-token"} {
				if attempt, err := begin(given); !errors.Is(err, ErrRateLimited) || attempt != nil {
					t.Errorf("begin(%q) = %v, %v; want ErrRateLimited and no attempt", given, attempt, err)
				}
			}
			if !s.Blocked(signInAddr) {
				t.Error("the block was lifted")
			}
			if len(s.limiter.trusted) != 0 {
				t.Error("the address was trusted")
			}
			if n := len(s.sessions.list("bob")); n != 0 {
				t.Errorf("%d sessions for bob, want none", n)
			}
			if _, _, ok := s.PendingUser(token); !ok {
				t.Error("the refused answer spent the step")
			}
		})
	}
}

// A block that lands after the answer got past its first look, while the
// step is being taken, still holds: the answer is refused, not forgiven.
func TestABlockThatLandsWhileAStepIsResolvedHolds(t *testing.T) {
	t.Parallel()
	for _, row := range resolveBlockedRows() {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s := signInFixture(t)
			token, begin, finish := row.open(t, s)
			attempt, err := begin(token)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer attempt.Fail()
			at := s.now()
			fired := false
			s.now = func() time.Time {
				// The first read outside the limiter is the step's, after
				// the first look at the address.
				if !fired && s.limiter.mu.TryLock() {
					s.limiter.mu.Unlock()
					fired = true
					blockSignInAddr(s)
				}
				return at
			}

			sess, err := finish(attempt)
			if !fired {
				t.Fatal("the clock was not read while the step was taken")
			}
			if !errors.Is(err, ErrRateLimited) || sess != nil {
				t.Errorf("resolve = %v, %v; want ErrRateLimited and no session", sess, err)
			}
			if _, _, ok := s.PendingUser(token); ok {
				t.Error("the step was not taken, so the block landed before the first look")
			}
			if !s.Blocked(signInAddr) {
				t.Error("the block was lifted")
			}
			if len(s.limiter.trusted) != 0 {
				t.Error("the address was trusted")
			}
			if n := len(s.sessions.list("bob")); n != 0 {
				t.Errorf("%d sessions for bob, want none", n)
			}
		})
	}
}

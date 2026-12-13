package auth

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A host picks its IPv6 addresses from a /64, so walking through them is
// one client failing, not many.
func TestLimiterCountsAnIPv6ClientByItsPrefix(t *testing.T) {
	t.Parallel()
	now := time.Now()
	l := newLimiter("", func() time.Time { return now })
	for i := range MaxFailures {
		l.failure(fmt.Sprintf("2001:db8:1:2::%x", i+1), "admin")
	}
	if !l.blocked("2001:db8:1:2:ffff::1") {
		t.Error("another address in the same /64 may still try")
	}
	if l.blocked("2001:db8:1:3::1") {
		t.Error("the next /64 is blocked too")
	}
	for range MaxFailures {
		l.failure("::ffff:192.0.2.7", "admin")
	}
	if !l.blocked("192.0.2.7") {
		t.Error("an IPv4 address written as IPv6 is counted apart from itself")
	}
}

// Failures from everywhere at once shut out every address from every name that
// has not signed in from it lately, for the rest of the window.
func TestLimiterShutsOutStrangersDuringAFlood(t *testing.T) {
	t.Parallel()
	now := time.Now()
	l := newLimiter("", func() time.Time { return now })
	l.admit("192.0.2.1", "admin")
	for i := range MaxFailuresAll {
		l.failure(fmt.Sprintf("2001:db8:%x::1", i), "admin")
	}
	if !l.blocked("198.51.100.1") {
		t.Error("an address that never signed in may still try")
	}
	if l.blocked("192.0.2.1") || l.blockedFor("192.0.2.1", "admin") {
		t.Error("the address that signed in is shut out with the rest")
	}
	if !l.blockedFor("192.0.2.1", "viewer") {
		t.Error("the address may try a name that never signed in from it")
	}
	if l.admit("192.0.2.1", "viewer") {
		t.Error("admit trusted the address for a name that never signed in from it")
	}
	now = now.Add(FailureWindow + time.Second)
	if l.blocked("198.51.100.1") {
		t.Error("still shut out after the window")
	}
}

// The addresses that signed in outlive a restart, so a flood that runs
// across one, or an update in the middle of one, still lets them in.
func TestLimiterTrustOutlivesARestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Now()
	clock := func() time.Time { return now }
	newLimiter(dir, clock).admit("192.0.2.1", "admin")
	newLimiter(dir, clock).admit("2001:db8:1:2::7", "admin")
	info, err := os.Stat(filepath.Join(dir, SignInsFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v, %v", info, err)
	}

	now = now.Add(time.Hour)
	l := newLimiter(dir, clock)
	for i := range MaxFailuresAll {
		l.failure(fmt.Sprintf("2001:db8:%x::1", i+100), "admin")
	}
	if l.blockedFor("192.0.2.1", "admin") || l.blockedFor("2001:db8:1:2::8", "admin") {
		t.Error("an address that signed in before the restart is shut out")
	}
	if !l.blockedFor("192.0.2.1", "viewer") {
		t.Error("the restart trusted the address for a name that never signed in from it")
	}
	if !l.blocked("198.51.100.1") {
		t.Error("a stranger may still try")
	}

	// Trust lapses as it would have without the restart.
	now = now.Add(TrustedFor)
	l = newLimiter(dir, clock)
	for i := range MaxFailuresAll {
		l.failure(fmt.Sprintf("2001:db8:%x::1", i+200), "admin")
	}
	if !l.blocked("192.0.2.1") {
		t.Error("trust from more than TrustedFor ago survived a restart")
	}
}

// The file of older releases named no account, so its addresses are
// strangers until their next sign-in.
func TestLimiterDropsTheOldSignInsFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Now()
	old := fmt.Sprintf(`{"addresses":{"192.0.2.1":%q}}`, now.Format(time.RFC3339Nano))
	if err := os.WriteFile(filepath.Join(dir, SignInsFile), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	l := newLimiter(dir, func() time.Time { return now })
	for i := range MaxFailuresAll {
		l.failure(fmt.Sprintf("2001:db8:%x::1", i), "admin")
	}
	if !l.blocked("192.0.2.1") {
		t.Error("an address from the old file is trusted")
	}
}

// Signing in as yourself between guesses at another account forgives none of
// the guesses, and a blocked address is not forgiven at all.
func TestLimiterAdmitForgivesOnlyItsOwnName(t *testing.T) {
	t.Parallel()
	now := time.Now()
	l := newLimiter("", func() time.Time { return now })
	const addr = "192.0.2.20"
	for range MaxFailures - 2 {
		l.failure(addr, "admin")
	}
	l.failure(addr, "viewer")
	if !l.admit(addr, "viewer") {
		t.Fatal("admit refused an address that is not blocked")
	}
	if l.failure(addr, "admin") {
		t.Fatal("blocked before the fifth guess at admin")
	}
	if !l.failure(addr, "admin") || !l.blocked(addr) {
		t.Error("a sign-in as viewer forgave guesses at admin")
	}
	if l.admit(addr, "viewer") || l.admit(addr, "admin") {
		t.Error("admit forgave a blocked address")
	}
	if !l.blocked(addr) {
		t.Error("a refused admit lifted the block")
	}
}

func TestLimiterAdmitForgivesANameOnce(t *testing.T) {
	t.Parallel()
	now := time.Now()
	l := newLimiter("", func() time.Time { return now })
	const addr = "192.0.2.23"
	l.failure(addr, "admin")
	l.failure(addr, "admin")
	l.failure(addr, "viewer")
	l.admit(addr, "viewer")
	l.admit(addr, "viewer")
	if got := l.hits[addr]; got == nil || got.failures != 2 {
		t.Errorf("failures left: %+v, want admin's 2", got)
	}
}

func TestLimiterAdmitForgivesYourOwnTypos(t *testing.T) {
	t.Parallel()
	now := time.Now()
	l := newLimiter("", func() time.Time { return now })
	const addr = "192.0.2.21"
	for range MaxFailures - 1 {
		l.failure(addr, "admin")
	}
	if !l.admit(addr, "admin") {
		t.Fatal("admit refused an address that is not blocked")
	}
	for range MaxFailures - 1 {
		l.failure(addr, "admin")
	}
	if l.blocked(addr) {
		t.Error("failures from before the sign-in still count")
	}
}

// Failures no account can claim stay: names usernameRe refuses, the empty
// name, and names past the first MaxFailures.
func TestLimiterKeepsFailuresNoAccountCanClaim(t *testing.T) {
	t.Parallel()
	now := time.Now()
	l := newLimiter("", func() time.Time { return now })
	const addr = "192.0.2.22"
	l.failure(addr, "Admin")
	l.failure(addr, "")
	l.admit(addr, "Admin")
	l.admit(addr, "")
	if got := l.hits[addr]; got == nil || got.failures != 2 || len(got.names) != 0 || len(l.trusted) != 0 {
		t.Fatalf("after admitting names no account holds: %+v and trust %v, want 2 failures, no names, no trust", got, l.trusted)
	}
	for i := range MaxFailures + 1 {
		l.failure(addr, fmt.Sprintf("user%d", i))
	}
	want := map[string]int{"user0": 1, "user1": 1, "user2": 1, "user3": 1, "user4": 1}
	if got := l.hits[addr]; !maps.Equal(got.names, want) || got.failures != MaxFailures+3 {
		t.Errorf("kept %d failures by %v, want %d by %v", got.failures, got.names, MaxFailures+3, want)
	}
}

// The hole the limiter closes, end to end: an account holder alternates
// guesses at admin, by password and by a second step, with sign-ins of their
// own.
func TestSigningInAsYourselfBuysNoGuessesAtAnother(t *testing.T) {
	t.Parallel()
	s, now := newService(t)
	hash, err := HashPassword(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	users := []User{
		{Username: "admin", Hash: hash, Role: RoleAdmin, CreatedAt: *now, UpdatedAt: *now},
		{Username: "viewer", Hash: hash, Role: RoleViewer, CreatedAt: *now, UpdatedAt: *now},
	}
	if err := s.Restore(users); err != nil {
		t.Fatal(err)
	}
	const addr = "192.0.2.30"
	for range MaxFailures - 2 {
		if _, err := s.Login("admin", "wrong guess", addr); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("guess: %v", err)
		}
	}
	s.FailPending(openPending(t, s, "admin"), addr)
	if _, err := s.Login("viewer", goodPassword, addr); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolvePending(openPending(t, s, "viewer"), addr); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Login("admin", "wrong guess", addr); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("last guess: %v", err)
	}
	if _, err := s.Login("admin", goodPassword, addr); !errors.Is(err, ErrRateLimited) {
		t.Errorf("sign-in after five guesses at admin: %v, want ErrRateLimited", err)
	}
}

// Each way to finish a sign-in forgives the failures, by password and by a
// second step, that the address typed against that account.
func TestEverySignInForgivesItsOwnFailures(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name   string
		signIn func(t *testing.T, s *Service) error
	}{
		{"Authenticate", func(_ *testing.T, s *Service) error {
			return s.Authenticate("bob", goodPassword, signInAddr)
		}},
		{"LoginFrom", func(_ *testing.T, s *Service) error {
			_, err := s.LoginFrom("bob", goodPassword, Client{Address: signInAddr})
			return err
		}},
		{"PasswordSignIn", func(_ *testing.T, s *Service) error {
			_, _, err := s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr})
			return err
		}},
		{"ResolvePendingFrom", func(t *testing.T, s *Service) error {
			_, err := s.ResolvePendingFrom(openPending(t, s, "bob"), Client{Address: signInAddr})
			return err
		}},
		{"ChangePassword", func(t *testing.T, s *Service) error {
			asker, err := s.SignIn("bob")
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.ChangePassword("bob", asker.ID, goodPassword, "a brand new passphrase", Client{Address: signInAddr})
			return err
		}},
		{"ResolvePasskeyFrom", func(t *testing.T, s *Service) error {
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
			_, err = s.ResolvePasskeyFrom(s.StartPasskeyLogin(signInAddr), "bob", handle, phone.ID, Client{Address: signInAddr})
			return err
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s, now := newService(t)
			hash, err := HashPassword(goodPassword)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Restore([]User{{Username: "bob", Hash: hash, Role: RoleAdmin, CreatedAt: *now, UpdatedAt: *now}}); err != nil {
				t.Fatal(err)
			}
			fail := func() {
				t.Helper()
				if _, err := s.Login("bob", "wrong guess", signInAddr); !errors.Is(err, ErrInvalidCredentials) {
					t.Fatalf("typo: %v", err)
				}
			}
			for range MaxFailures - 2 {
				fail()
			}
			s.FailPending(openPending(t, s, "bob"), signInAddr)
			if err := row.signIn(t, s); err != nil {
				t.Fatal(err)
			}
			for range MaxFailures - 1 {
				fail()
			}
			if s.Blocked(signInAddr) {
				t.Error("failures from before the sign-in still count")
			}
		})
	}
}

// A block that lands while a right password is being hashed wins: no session,
// no new password, and no trust for the address.
func TestABlockDuringTheHashRefusesTheSignIn(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name   string
		mfa    bool
		signIn func(s *Service, asker string) error
	}{
		{"Authenticate", false, func(s *Service, _ string) error {
			return s.Authenticate("bob", goodPassword, signInAddr)
		}},
		{"Authenticate with MFA due", true, func(s *Service, _ string) error {
			return s.Authenticate("bob", goodPassword, signInAddr)
		}},
		{"PasswordSignIn with MFA due", true, func(s *Service, _ string) error {
			_, pending, err := s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr})
			if pending != "" {
				t.Error("a pending step came back")
			}
			return err
		}},
		{"LoginFrom", false, func(s *Service, _ string) error {
			_, err := s.LoginFrom("bob", goodPassword, Client{Address: signInAddr})
			return err
		}},
		{"PasswordSignIn", false, func(s *Service, _ string) error {
			_, _, err := s.PasswordSignIn("bob", goodPassword, Client{Address: signInAddr})
			return err
		}},
		{"ChangePassword", false, func(s *Service, asker string) error {
			_, err := s.ChangePassword("bob", asker, goodPassword, "a brand new passphrase", Client{Address: signInAddr})
			return err
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s, now := newService(t)
			hash, err := HashPassword(goodPassword)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Restore([]User{{Username: "bob", Hash: hash, Role: RoleAdmin, CreatedAt: *now, UpdatedAt: *now}}); err != nil {
				t.Fatal(err)
			}
			if row.mfa {
				if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
					t.Fatal(err)
				}
			}
			asker, err := s.SignIn("bob")
			if err != nil {
				t.Fatal(err)
			}
			before := len(s.sessions.list("bob"))
			s.afterHash = func() {
				for range MaxFailures {
					s.limiter.failure(signInAddr, "admin")
				}
			}
			if err := row.signIn(s, asker.ID); !errors.Is(err, ErrRateLimited) {
				t.Errorf("sign-in: %v, want ErrRateLimited", err)
			}
			if u, _ := s.lookup("bob"); u.Hash != hash {
				t.Error("the password changed")
			}
			if after := len(s.sessions.list("bob")); after > before {
				t.Errorf("%d sessions, want no new one", after)
			}
			if _, trusted := s.limiter.trusted[signInAddr]; trusted {
				t.Error("the address is trusted")
			}
		})
	}
}

// One account signed in from many addresses buys none of them guesses at
// another account once the flood gate shuts.
func TestTrustFromOneAccountOpensNoOtherDuringAFlood(t *testing.T) {
	t.Parallel()
	s, now := newService(t)
	hash, err := HashPassword(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	users := []User{
		{Username: "admin", Hash: hash, Role: RoleAdmin, CreatedAt: *now, UpdatedAt: *now},
		{Username: "viewer", Hash: hash, Role: RoleViewer, CreatedAt: *now, UpdatedAt: *now},
	}
	if err := s.Restore(users); err != nil {
		t.Fatal(err)
	}
	const addr = "192.0.2.40"
	if _, err := s.Login("viewer", goodPassword, addr); err != nil {
		t.Fatal(err)
	}
	for i := range MaxFailuresAll {
		s.limiter.failure(fmt.Sprintf("2001:db8:%x::1", i), "admin")
	}
	for _, try := range []struct{ name, password string }{
		{"admin", goodPassword}, {"admin", "wrong guess"}, {"", "wrong guess"},
	} {
		if _, err := s.Login(try.name, try.password, addr); !errors.Is(err, ErrRateLimited) {
			t.Errorf("%q from an address trusted for viewer: %v, want ErrRateLimited", try.name, err)
		}
	}
	step := openPending(t, s, "admin")
	if _, err := s.ResolvePending(step, addr); !errors.Is(err, ErrRateLimited) {
		t.Errorf("admin's second step: %v, want ErrRateLimited", err)
	}
	if _, _, ok := s.PendingUser(step); !ok {
		t.Error("the refused second step was spent")
	}
	if err := s.EnableTOTP("admin", testSecret, s.now()); err != nil {
		t.Fatal(err)
	}
	phone := testPasskey("phone")
	if err := s.AddPasskey("admin", phone); err != nil {
		t.Fatal(err)
	}
	handle, err := s.UserID("admin")
	if err != nil {
		t.Fatal(err)
	}
	alone := s.StartPasskeyLogin(addr)
	if _, err := s.ResolvePasskeyFrom(alone, "admin", handle, phone.ID, Client{Address: addr}); !errors.Is(err, ErrRateLimited) {
		t.Errorf("admin's passkey alone: %v, want ErrRateLimited", err)
	}
	if _, _, ok := s.PendingUser(alone); !ok {
		t.Error("the refused passkey step was spent")
	}
	if _, err := s.Login("viewer", goodPassword, addr); err != nil {
		t.Errorf("viewer from its own address: %v", err)
	}
}

// Trust follows a rename, and a name that is renamed onto, deleted or made
// again starts with none.
func TestTrustFollowsTheAccountNotTheName(t *testing.T) {
	t.Parallel()
	s, now := newService(t)
	hash, err := HashPassword(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	users := []User{
		{Username: "admin", Hash: hash, Role: RoleAdmin, CreatedAt: *now, UpdatedAt: *now},
		{Username: "viewer", Hash: hash, Role: RoleViewer, CreatedAt: *now, UpdatedAt: *now},
	}
	if err := s.Restore(users); err != nil {
		t.Fatal(err)
	}
	const addr = "192.0.2.50"
	for _, name := range []string{"admin", "viewer"} {
		if _, err := s.Login(name, goodPassword, addr); err != nil {
			t.Fatal(err)
		}
	}
	s.limiter.admit("192.0.2.51", "alice")
	if err := s.Rename("admin", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.limiter.trusted["192.0.2.51"]; ok {
		t.Error("a name renamed onto kept the trust it had before")
	}
	if err := s.DeleteUser("viewer"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.limiter.trusted[addr]["viewer"]; ok {
		t.Error("a deleted name kept its trust")
	}
	s.limiter.admit(addr, "viewer")
	if err := s.CreateUser("viewer", goodPassword, RoleViewer); err != nil {
		t.Fatal(err)
	}
	for i := range MaxFailuresAll {
		s.limiter.failure(fmt.Sprintf("2001:db8:%x::1", i), "admin")
	}
	if s.BlockedFor(addr, "alice") {
		t.Error("the renamed account lost its trust")
	}
	if !s.BlockedFor(addr, "admin") || !s.BlockedFor(addr, "viewer") {
		t.Errorf("trust stayed with a name: admin %v, viewer %v", !s.BlockedFor(addr, "admin"), !s.BlockedFor(addr, "viewer"))
	}
	reloaded := newLimiter(filepath.Dir(s.path), s.now)
	if _, ok := reloaded.trusted[addr]["alice"]; !ok || len(reloaded.trusted[addr]) != 1 {
		t.Errorf("signins.json holds %v, want alice only", reloaded.trusted[addr])
	}
}

// A step that expired counts its failure under no name, so no sign-in
// forgives it.
func TestAFailureOnAnExpiredStepIsNeverForgiven(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	step := openPending(t, s, "admin")
	*now = now.Add(time.Hour)
	s.FailPending(step, signInAddr)
	b := s.limiter.hits[signInAddr]
	if b == nil || b.failures != 1 || len(b.names) != 0 {
		t.Errorf("bucket %+v, want 1 failure under no name", b)
	}
}

// A process that is not the daemon keeps its sign-ins in memory, so it cannot
// put back an older signins.json over the daemon's.
func TestOfflineAccountsLeaveTheSignInsFileAlone(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, err := OpenAccounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.limiter.admit("192.0.2.60", "carol")
	s.limiter.moveName("carol", "dave")
	if _, err := os.Stat(filepath.Join(dir, SignInsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("signins.json: %v, want none written", err)
	}
}

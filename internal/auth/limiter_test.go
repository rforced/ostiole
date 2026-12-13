package auth

import (
	"encoding/json"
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

func TestLimiterHitsCapAndFloodGuard(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	l := newLimiter("", func() time.Time { return now })
	l.maxHits = 8

	for i := range 200 {
		l.failure(fmt.Sprintf("2001:db8:1:%x::1", i), "admin")
	}
	if len(l.hits) > l.maxHits {
		t.Errorf("hits len = %d, want <= %d", len(l.hits), l.maxHits)
	}
	if l.hitsOrder.Len() != len(l.hits) || l.open.Len() != len(l.hits) {
		t.Errorf("list lengths out of sync: hits=%d order=%d open=%d", len(l.hits), l.hitsOrder.Len(), l.open.Len())
	}
	if !l.blocked("198.51.100.1") {
		t.Error("flood guard did not block a stranger after bounded-table flood")
	}
}

func TestLimiterBlockedKeySurvivesFlood(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	l := newLimiter("", func() time.Time { return now })
	l.maxHits = 4

	const attacker = "192.0.2.10"
	for range MaxFailures {
		l.failure(attacker, "admin")
	}
	for i := range 50 {
		l.failure(fmt.Sprintf("2001:db8:2:%x::1", i), "admin")
	}
	if len(l.hits) != l.maxHits {
		t.Errorf("hits len = %d, want %d", len(l.hits), l.maxHits)
	}
	// Trust attacker for admin so only its own bucket can block it.
	l.mu.Lock()
	l.trustLocked(attacker, "admin", now)
	l.mu.Unlock()
	if !l.blockedFor(attacker, "admin") {
		t.Error("blocked key was evicted by a flood of new keys")
	}

	blockedKeys := []string{attacker, "192.0.2.11", "192.0.2.12", "192.0.2.13"}
	for _, k := range blockedKeys[1:] {
		for range MaxFailures {
			l.failure(k, "admin")
		}
		l.mu.Lock()
		l.trustLocked(k, "admin", now)
		l.mu.Unlock()
	}
	if l.open.Len() != 0 {
		t.Fatalf("open len = %d, want 0 when all slots are blocked", l.open.Len())
	}
	allBefore := l.all.failures
	l.failure("192.0.2.99", "admin")
	if len(l.hits) != l.maxHits {
		t.Errorf("hits len = %d, want %d", len(l.hits), l.maxHits)
	}
	if _, tracked := l.hits["192.0.2.99"]; tracked {
		t.Error("new key was tracked when every slot held a live block")
	}
	if l.all.failures != allBefore+1 {
		t.Errorf("l.all.failures = %d, want %d", l.all.failures, allBefore+1)
	}
	for _, k := range blockedKeys {
		if !l.blockedFor(k, "admin") {
			t.Errorf("blocked key %s lost its block", k)
		}
	}
}

func TestLimiterSweepsExpiredHits(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	l := newLimiter("", func() time.Time { return now })
	l.maxHits = 10

	for range MaxFailures {
		l.failure("192.0.2.1", "admin")
	}
	l.failure("192.0.2.2", "admin")

	now = now.Add(2 * time.Minute)
	l.failure("192.0.2.3", "admin")

	now = now.Add(FailureWindow - time.Minute)
	l.failure("192.0.2.4", "admin")
	if len(l.hits) != 2 || l.hitsOrder.Len() != 2 || l.open.Len() != 2 {
		t.Fatalf("after first sweep: hits=%d order=%d open=%d, want 2", len(l.hits), l.hitsOrder.Len(), l.open.Len())
	}
	if _, ok := l.hits["192.0.2.1"]; ok {
		t.Error("expired blocked key was not swept")
	}
	if _, ok := l.hits["192.0.2.2"]; ok {
		t.Error("expired unblocked key was not swept")
	}

	t0 := time.Date(2026, 6, 1, 13, 0, 0, 0, time.UTC)
	clock := t0
	l2 := newLimiter("", func() time.Time { return clock })
	l2.failure("198.51.100.1", "admin")
	clock = t0.Add(FailureWindow - 30*time.Second)
	l2.failure("198.51.100.2", "admin")
	clock = t0.Add(FailureWindow + 10*time.Second)
	l2.failure("198.51.100.3", "admin")
	if _, ok := l2.hits["198.51.100.1"]; !ok {
		t.Error("sweep ran before limiterSweepEvery elapsed")
	}
	clock = t0.Add(FailureWindow + 40*time.Second)
	l2.failure("198.51.100.4", "admin")
	if _, ok := l2.hits["198.51.100.1"]; ok {
		t.Error("expired entry survived after limiterSweepEvery elapsed")
	}
}

func TestLimiterTrustedPerNameCap(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	l := newLimiter("", func() time.Time { return now })

	const adminAddr = "192.0.2.1"
	l.admit(adminAddr, "admin")
	for i := range 1000 {
		now = now.Add(time.Second)
		l.admit(fmt.Sprintf("2001:db8:1:%x::1", i), "viewer")
	}
	if len(l.trustedByName["viewer"]) != trustedPerNameMax {
		t.Fatalf("viewer trusted len = %d, want %d", len(l.trustedByName["viewer"]), trustedPerNameMax)
	}
	if _, ok := l.trusted[adminAddr]["admin"]; !ok {
		t.Fatal("viewer sign-ins evicted admin's trusted address")
	}
	for i := range MaxFailuresAll {
		l.failure(fmt.Sprintf("2001:db8:2:%x::1", i), "admin")
	}
	if l.blockedFor(adminAddr, "admin") {
		t.Error("admin was blocked during a flood after viewer sign-ins")
	}

	l2 := newLimiter("", func() time.Time { return now })
	t0 := now
	for i := range trustedPerNameMax {
		now = t0.Add(time.Duration(i) * time.Second)
		l2.admit(fmt.Sprintf("2001:db8:3:%x::1", i), "alice")
	}
	now = t0.Add(time.Duration(trustedPerNameMax) * time.Second)
	l2.admit("2001:db8:3:0::1", "alice")
	now = now.Add(time.Second)
	l2.admit("2001:db8:3:ffff::1", "alice")
	if len(l2.trustedByName["alice"]) != trustedPerNameMax || len(l2.trusted) != trustedPerNameMax {
		t.Fatalf("alice trusted len=%d map=%d, want %d", len(l2.trustedByName["alice"]), len(l2.trusted), trustedPerNameMax)
	}
	if _, ok := l2.trusted["2001:db8:3:1::/64"]; ok {
		t.Error("alice's oldest address 2001:db8:3:1::/64 was not evicted")
	}
	if _, ok := l2.trusted["2001:db8:3::/64"]; !ok {
		t.Error("alice's refreshed address 2001:db8:3::/64 was evicted")
	}

	now = now.Add(TrustedFor + time.Second)
	l2.admit("192.0.2.5", "alice")
	if len(l2.trusted) != 1 || len(l2.trustedByName["alice"]) != 1 {
		t.Errorf("expired trusted entries were not pruned: map=%d byName=%d", len(l2.trusted), len(l2.trustedByName["alice"]))
	}

	dir := t.TempDir()
	signIns := make(map[string]map[string]time.Time, trustedPerNameMax+10)
	for i := range trustedPerNameMax + 5 {
		key := fmt.Sprintf("2001:db8:9:%x::/64", i)
		signIns[key] = map[string]time.Time{
			"admin":  now.Add(-time.Duration(trustedPerNameMax+5-i) * time.Second),
			"viewer": now.Add(-time.Duration(trustedPerNameMax+5-i) * time.Second),
		}
	}
	raw, err := json.Marshal(signInsFile{SignIns: signIns})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SignInsFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded := newLimiter(dir, func() time.Time { return now })
	for _, name := range []string{"admin", "viewer"} {
		if len(reloaded.trustedByName[name]) != trustedPerNameMax {
			t.Fatalf("reloaded %s len = %d, want %d", name, len(reloaded.trustedByName[name]), trustedPerNameMax)
		}
		if _, ok := reloaded.trusted["2001:db8:9:0::/64"][name]; ok {
			t.Errorf("oldest loaded key survived cap for %s", name)
		}
		newestKey := fmt.Sprintf("2001:db8:9:%x::/64", trustedPerNameMax+4)
		if _, ok := reloaded.trusted[newestKey][name]; !ok {
			t.Errorf("newest loaded key %s was dropped for %s", newestKey, name)
		}
	}

	l3 := newLimiter("", func() time.Time { return now })
	for i := range 5 {
		now = now.Add(time.Second)
		l3.admit(fmt.Sprintf("2001:db8:a:%x::1", i), "bob")
	}
	l3.admit("198.51.100.9", "carol")
	l3.maxTrustedPerName = 3
	l3.moveName("bob", "carol")
	if len(l3.trustedByName["bob"]) != 0 {
		t.Errorf("bob kept trust after rename: %v", l3.trustedByName["bob"])
	}
	if _, ok := l3.trusted["198.51.100.9"]; ok {
		t.Error("carol kept its pre-rename trust")
	}
	if len(l3.trustedByName["carol"]) != 3 || len(l3.trusted) != 3 {
		t.Fatalf("carol trusted len=%d map=%d, want 3", len(l3.trustedByName["carol"]), len(l3.trusted))
	}
	for _, dropped := range []string{"2001:db8:a:0::/64", "2001:db8:a:1::/64"} {
		if _, ok := l3.trusted[dropped]; ok {
			t.Errorf("oldest moved key %s survived cap", dropped)
		}
	}
	for _, kept := range []string{"2001:db8:a:2::/64", "2001:db8:a:3::/64", "2001:db8:a:4::/64"} {
		if _, ok := l3.trusted[kept]["carol"]; !ok {
			t.Errorf("newest moved key %s missing after rename", kept)
		}
	}
}

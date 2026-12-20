package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// failure seeds a confirmed failure in tests and reports whether confirmed
// failures now block remote.
func (l *limiter) failure(remote, username string) bool {
	key := limitKey(remote)
	l.mu.Lock()
	logFlood, count := l.recordFailureLocked(key, username, l.now())
	shut := l.confirmedBlockedLocked(key)
	l.mu.Unlock()
	if logFlood {
		l.warnFlood(count)
	}
	return shut
}

func admitTest(l *limiter, remote, username string) bool {
	persist, err := l.admitMemory(nil, remote, username)
	if persist {
		l.persist()
	}
	return err == nil
}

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

// Failures from many addresses activate flood mode and log once per window,
// without locking out an owner on a brand-new address.
func TestLimiterFloodLogsOnceAndDoesNotLockOutNewAddress(t *testing.T) {
	t.Parallel()
	now := time.Now()
	l := newLimiter("", func() time.Time { return now })
	var warnings []int
	l.onFlood = func(count int) { warnings = append(warnings, count) }
	admitTest(l, "192.0.2.1", "admin")

	for i := range MaxFailuresAll + 5 {
		l.failure(fmt.Sprintf("2001:db8:%x::1", i), "admin")
	}
	if !l.inFlood() {
		t.Error("inFlood = false after MaxFailuresAll failures")
	}
	if len(warnings) != 1 || warnings[0] != MaxFailuresAll {
		t.Errorf("flood warnings = %v, want [%d]", warnings, MaxFailuresAll)
	}
	if l.blocked("198.51.100.1") || l.blockedFor("198.51.100.1", "admin") {
		t.Error("new address was locked out by other addresses' failures")
	}
	if flood, trusted := l.floodAndTrust("192.0.2.1", "admin"); !flood || !trusted {
		t.Errorf("trusted owner floodAndTrust = (%v, %v), want (true, true)", flood, trusted)
	}
	if flood, trusted := l.floodAndTrust("192.0.2.1", "viewer"); !flood || trusted {
		t.Errorf("untrusted name floodAndTrust = (%v, %v), want (true, false)", flood, trusted)
	}
	if flood, trusted := l.floodAndTrust("198.51.100.1", "admin"); !flood || trusted {
		t.Errorf("new address floodAndTrust = (%v, %v), want (true, false)", flood, trusted)
	}
	if !admitTest(l, "198.51.100.1", "admin") {
		t.Error("admit refused a new address during a flood")
	}

	now = now.Add(FailureWindow + time.Second)
	if l.inFlood() {
		t.Error("still in flood after FailureWindow")
	}
	for i := range MaxFailuresAll {
		l.failure(fmt.Sprintf("2001:db8:1:%x::1", i), "admin")
	}
	if len(warnings) != 2 || warnings[1] != MaxFailuresAll {
		t.Errorf("flood warnings across second window = %v, want [%d %d]", warnings, MaxFailuresAll, MaxFailuresAll)
	}
}

// The addresses that signed in outlive a restart, so a flood that runs
// across one, or an update in the middle of one, still gives them trust for
// the reserved hash slot.
func TestLimiterTrustOutlivesARestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Now()
	clock := func() time.Time { return now }
	admitTest(newLimiter(dir, clock), "192.0.2.1", "admin")
	admitTest(newLimiter(dir, clock), "2001:db8:1:2::7", "admin")
	info, err := os.Stat(filepath.Join(dir, SignInsFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v, %v", info, err)
	}

	now = now.Add(time.Hour)
	l := newLimiter(dir, clock)
	l.onFlood = func(int) {}
	for i := range MaxFailuresAll {
		l.failure(fmt.Sprintf("2001:db8:%x::1", i+100), "admin")
	}
	if flood, trusted := l.floodAndTrust("192.0.2.1", "admin"); !flood || !trusted {
		t.Errorf("192.0.2.1 after restart = (%v, %v), want (true, true)", flood, trusted)
	}
	if flood, trusted := l.floodAndTrust("2001:db8:1:2::8", "admin"); !flood || !trusted {
		t.Errorf("IPv6 /64 after restart = (%v, %v), want (true, true)", flood, trusted)
	}
	if _, trusted := l.floodAndTrust("192.0.2.1", "viewer"); trusted {
		t.Error("the restart trusted the address for a name that never signed in from it")
	}
	if _, trusted := l.floodAndTrust("198.51.100.1", "admin"); trusted {
		t.Error("a stranger is trusted after restart")
	}

	// Trust lapses as it would have without the restart.
	now = now.Add(TrustedFor)
	l = newLimiter(dir, clock)
	l.onFlood = func(int) {}
	for i := range MaxFailuresAll {
		l.failure(fmt.Sprintf("2001:db8:%x::1", i+200), "admin")
	}
	if _, trusted := l.floodAndTrust("192.0.2.1", "admin"); trusted {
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
	l.onFlood = func(int) {}
	for i := range MaxFailuresAll {
		l.failure(fmt.Sprintf("2001:db8:%x::1", i), "admin")
	}
	if _, trusted := l.floodAndTrust("192.0.2.1", "admin"); trusted {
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
	if !admitTest(l, addr, "viewer") {
		t.Fatal("admit refused an address that is not blocked")
	}
	if l.failure(addr, "admin") {
		t.Fatal("blocked before the fifth guess at admin")
	}
	if !l.failure(addr, "admin") || !l.blocked(addr) {
		t.Error("a sign-in as viewer forgave guesses at admin")
	}
	if admitTest(l, addr, "viewer") || admitTest(l, addr, "admin") {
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
	admitTest(l, addr, "viewer")
	admitTest(l, addr, "viewer")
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
	if !admitTest(l, addr, "admin") {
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
	admitTest(l, addr, "Admin")
	admitTest(l, addr, "")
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
	failPendingAttempt(t, s, openPending(t, s, "admin"), addr)
	if _, err := s.Login("viewer", goodPassword, addr); err != nil {
		t.Fatal(err)
	}
	viewerAttempt, err := s.BeginPending(openPending(t, s, "viewer"), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer viewerAttempt.Fail()
	if _, err := viewerAttempt.Resolve(""); err != nil {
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
		{"BeginPending and Resolve", func(t *testing.T, s *Service) error {
			attempt, err := s.BeginPending(openPending(t, s, "bob"), signInAddr)
			if err != nil {
				return err
			}
			defer attempt.Fail()
			_, err = attempt.Resolve("")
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
		{"BeginPasskey and ResolvePasskey", func(t *testing.T, s *Service) error {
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
			attempt, _, err := s.BeginPasskey(startPasskey(s, signInAddr), signInAddr)
			if err != nil {
				return err
			}
			defer attempt.Fail()
			_, err = attempt.ResolvePasskey("bob", handle, phone.ID, "")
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
			failPendingAttempt(t, s, openPending(t, s, "bob"), signInAddr)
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

// During a flood, reservedSlot is open only to trusted (address, name) pairs:
// holding viewer trust buys no reserved slot for admin, and untrusted callers
// are held to sharedSlot while an owner on a new address can still sign in once
// sharedSlot is free.
func TestFloodReservesAnArgon2SlotForTrustedAccountOnly(t *testing.T) {
	t.Parallel()
	s, now := newService(t)
	s.limiter.onFlood = func(int) {}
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
	const trustedAddr = "192.0.2.40"
	const newAddr = "198.51.100.40"
	if _, err := s.Login("viewer", goodPassword, trustedAddr); err != nil {
		t.Fatal(err)
	}

	// Without a flood, an untrusted sign-in may use reservedSlot while sharedSlot is busy.
	s.hashWait = 20 * time.Millisecond
	s.sharedSlot <- struct{}{}
	if _, err := s.Login("admin", goodPassword, newAddr); err != nil {
		t.Errorf("untrusted login with no flood and sharedSlot busy: %v", err)
	}
	<-s.sharedSlot

	// Start a flood from other addresses.
	for i := range MaxFailuresAll {
		s.limiter.failure(fmt.Sprintf("2001:db8:%x::1", i), "admin")
	}

	// Hold sharedSlot (simulating an untrusted flood keeping it saturated).
	s.sharedSlot <- struct{}{}
	// Untrusted address cannot touch reservedSlot.
	if _, err := s.Login("admin", goodPassword, "198.51.100.41"); !errors.Is(err, ErrBusy) {
		t.Errorf("new address while sharedSlot busy in flood: %v, want ErrBusy", err)
	}
	// Address trusted for viewer cannot use reservedSlot for admin.
	if _, err := s.Login("admin", goodPassword, trustedAddr); !errors.Is(err, ErrBusy) {
		t.Errorf("viewer-trusted address trying admin while sharedSlot busy in flood: %v, want ErrBusy", err)
	}
	// Address trusted for viewer claims reservedSlot immediately.
	if _, err := s.Login("viewer", goodPassword, trustedAddr); err != nil {
		t.Errorf("trusted viewer login while sharedSlot busy in flood: %v", err)
	}
	// Authenticated password write also uses reservedSlot immediately.
	if err := s.SetPassword("viewer", goodPassword+"!"); err != nil {
		t.Errorf("SetPassword while sharedSlot busy in flood: %v", err)
	}
	<-s.sharedSlot

	// Once sharedSlot is free, an owner on a brand-new address signs in during the flood.
	if _, err := s.Login("admin", goodPassword, "198.51.100.42"); err != nil {
		t.Errorf("owner on new address during flood with sharedSlot free: %v", err)
	}
	// Per-address cap still applies during the flood.
	for range MaxFailures {
		_, _ = s.Login("admin", "wrong password", "198.51.100.43")
	}
	if _, err := s.Login("admin", goodPassword, "198.51.100.43"); !errors.Is(err, ErrRateLimited) {
		t.Errorf("address over per-IP limit during flood: %v, want ErrRateLimited", err)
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
	admitTest(s.limiter, "192.0.2.51", "alice")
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
	admitTest(s.limiter, addr, "viewer")
	if err := s.CreateUser("viewer", goodPassword, RoleViewer); err != nil {
		t.Fatal(err)
	}
	s.limiter.onFlood = func(int) {}
	for i := range MaxFailuresAll {
		s.limiter.failure(fmt.Sprintf("2001:db8:%x::1", i), "admin")
	}
	if _, trusted := s.limiter.floodAndTrust(addr, "alice"); !trusted {
		t.Error("the renamed account lost its trust")
	}
	_, adminTrusted := s.limiter.floodAndTrust(addr, "admin")
	_, viewerTrusted := s.limiter.floodAndTrust(addr, "viewer")
	if adminTrusted || viewerTrusted {
		t.Errorf("trust stayed with a name: admin %v, viewer %v", adminTrusted, viewerTrusted)
	}
	reloaded := newLimiter(filepath.Dir(s.path), s.now)
	if _, ok := reloaded.trusted[addr]["alice"]; !ok || len(reloaded.trusted[addr]) != 1 {
		t.Errorf("signins.json holds %v, want alice only", reloaded.trusted[addr])
	}
}

// An expired step cannot begin a reservation and counts nothing; a failed
// passwordless passkey step counts under no name so no sign-in forgives it.
func TestAFailureOnAnExpiredStepIsNeverForgiven(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	step := openPending(t, s, "admin")
	*now = now.Add(time.Hour)
	if _, err := s.BeginPending(step, signInAddr); !errors.Is(err, ErrPendingGone) {
		t.Errorf("BeginPending on expired step = %v, want ErrPendingGone", err)
	}
	if b := s.limiter.hits[signInAddr]; b != nil {
		t.Errorf("expired step created bucket %+v, want none", b)
	}
	attempt, _, err := s.BeginPasskey(startPasskey(s, signInAddr), signInAddr)
	if err != nil {
		t.Fatalf("BeginPasskey: %v", err)
	}
	attempt.Fail()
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
	admitTest(s.limiter, "192.0.2.60", "carol")
	s.limiter.moveName("carol", "dave")
	if _, err := os.Stat(filepath.Join(dir, SignInsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("signins.json: %v, want none written", err)
	}
}

func TestLimiterHitsCapAndFloodGuard(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	l := newLimiter("", func() time.Time { return now })
	l.onFlood = func(int) {}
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
	if !l.inFlood() {
		t.Error("flood mode did not engage after bounded-table flood")
	}
	if l.blocked("198.51.100.1") {
		t.Error("bounded-table flood locked out an unrelated address")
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
	admitTest(l, adminAddr, "admin")
	for i := range 1000 {
		now = now.Add(time.Second)
		admitTest(l, fmt.Sprintf("2001:db8:1:%x::1", i), "viewer")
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
		admitTest(l2, fmt.Sprintf("2001:db8:3:%x::1", i), "alice")
	}
	now = t0.Add(time.Duration(trustedPerNameMax) * time.Second)
	admitTest(l2, "2001:db8:3:0::1", "alice")
	now = now.Add(time.Second)
	admitTest(l2, "2001:db8:3:ffff::1", "alice")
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
	admitTest(l2, "192.0.2.5", "alice")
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
		admitTest(l3, fmt.Sprintf("2001:db8:a:%x::1", i), "bob")
	}
	admitTest(l3, "198.51.100.9", "carol")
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

func TestLimiterReserveCommitReleaseCancelAndAdmit(t *testing.T) {
	t.Parallel()

	t.Run("reserve cap and settle", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		l := newLimiter("", func() time.Time { return now })
		const addr = "192.0.2.70"

		held := make([]reservation, 0, MaxFailures)
		for range MaxFailures {
			res, ok := l.reserve(addr, "admin")
			if !ok {
				t.Fatalf("reserve refused at %d", len(held))
			}
			held = append(held, res)
		}
		if _, ok := l.reserve(addr, "admin"); ok {
			t.Fatal("sixth reserve succeeded")
		}
		if !l.blocked(addr) || !l.blockedFor(addr, "admin") {
			t.Error("full in-flight bucket did not report blocked")
		}
		if l.confirmedBlockedFor(addr, "admin") {
			t.Error("in-flight only bucket reported confirmed blocked")
		}

		l.cancel(&held[0])
		res, ok := l.reserve(addr, "admin")
		if !ok {
			t.Fatal("cancel did not reopen a slot")
		}
		held[0] = res

		if shut, committed := l.commit(&held[1]); shut || !committed {
			t.Errorf("first commit = (%v, %v), want (false, true)", shut, committed)
		}
		if shut, committed := l.commit(&held[1]); shut || committed {
			t.Errorf("second commit = (%v, %v), want (false, false)", shut, committed)
		}
		if !l.release(&held[2], addr, "admin") {
			t.Error("release refused an unblocked address")
		}
		if _, committed := l.commit(&held[2]); committed {
			t.Error("commit succeeded after release")
		}

		for _, i := range []int{0, 3, 4} {
			l.cancel(&held[i])
		}
		b := l.hits[addr]
		if b == nil || b.failures != 1 || b.inflight != 0 {
			t.Errorf("bucket = %+v, want 1 failure and 0 inflight", b)
		}
	})

	t.Run("admitMemory and release settle reservation before deferred commit", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		l := newLimiter("", func() time.Time { return now })
		const addr = "192.0.2.71"

		res, ok := l.reserve(addr, "admin")
		if !ok {
			t.Fatal("reserve failed")
		}
		if _, err := l.admitMemory(&res, addr, "admin"); err != nil {
			t.Fatalf("admitMemory: %v", err)
		}
		if _, committed := l.commit(&res); committed {
			t.Error("deferred commit counted a failure after admitMemory")
		}
		if b := l.hits[addr]; b != nil {
			t.Errorf("bucket after admitMemory + commit = %+v, want nil (0 failures, 0 inflight)", b)
		}

		res, ok = l.reserve(addr, "admin")
		if !ok {
			t.Fatal("second reserve failed")
		}
		if !l.release(&res, addr, "admin") {
			t.Fatal("release refused")
		}
		if _, committed := l.commit(&res); committed {
			t.Error("deferred commit counted a failure after release")
		}
		if b := l.hits[addr]; b != nil {
			t.Errorf("bucket after release + commit = %+v, want nil (0 failures, 0 inflight)", b)
		}

		if _, err := l.admitMemory(nil, addr, "admin"); err != nil {
			t.Errorf("admitMemory(nil): %v", err)
		}
		if !l.release(nil, addr, "admin") {
			t.Error("release(nil) refused")
		}
	})

	t.Run("admitMemory refuses a settled non-nil reservation", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		l := newLimiter("", func() time.Time { return now })
		const addr = "192.0.2.74"

		res, ok := l.reserve(addr, "admin")
		if !ok {
			t.Fatal("reserve failed")
		}
		l.commit(&res)
		if persist, err := l.admitMemory(&res, addr, "admin"); !errors.Is(err, errReservationSettled) || persist {
			t.Errorf("admitMemory after commit = (%v, %v), want (false, errReservationSettled)", persist, err)
		}
		if b := l.hits[addr]; b == nil || b.failures != 1 || b.inflight != 0 {
			t.Errorf("bucket after refused admitMemory = %+v, want 1 failure and 0 inflight", b)
		}
		if len(l.trusted) != 0 {
			t.Errorf("trusted = %v, want empty", l.trusted)
		}

		res2, ok := l.reserve(addr, "admin")
		if !ok {
			t.Fatal("second reserve failed")
		}
		l.cancel(&res2)
		if persist, err := l.admitMemory(&res2, addr, "admin"); !errors.Is(err, errReservationSettled) || persist {
			t.Errorf("admitMemory after cancel = (%v, %v), want (false, errReservationSettled)", persist, err)
		}
		if len(l.trusted) != 0 {
			t.Errorf("trusted after cancel = %v, want empty", l.trusted)
		}
	})

	t.Run("in-flight reservations trip flood mode without blocking new addresses", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		l := newLimiter("", func() time.Time { return now })
		l.onFlood = func(int) {}
		const trustedAddr = "192.0.2.72"
		admitTest(l, trustedAddr, "alice")

		for i := range MaxFailuresAll - 1 {
			l.failure(fmt.Sprintf("2001:db8:b:%x::1", i), "bob")
		}
		if l.inFlood() {
			t.Fatal("inFlood before slot 30")
		}
		otherRes, ok := l.reserve("198.51.100.1", "bob")
		if !ok {
			t.Fatal("expected other address to reserve slot 30")
		}
		defer l.cancel(&otherRes)

		if !l.inFlood() {
			t.Error("in-flight reservation 30 did not engage flood mode")
		}
		res, ok := l.reserveAny("198.51.100.99")
		if !ok {
			t.Error("new address was refused reserveAny during in-flight flood")
		}
		l.cancel(&res)
		res2, ok := l.reserve(trustedAddr, "bob")
		if !ok {
			t.Error("address was refused reserve for another name during in-flight flood")
		}
		l.cancel(&res2)
		if b := l.hits[trustedAddr]; b != nil {
			t.Errorf("bucket after cancel = %+v, want nil", b)
		}
	})

	t.Run("confirmed-only settle when in-flight fills bucket", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		l := newLimiter("", func() time.Time { return now })
		const addr = "192.0.2.73"

		held := make([]reservation, 0, MaxFailures)
		for range MaxFailures {
			res, ok := l.reserve(addr, "admin")
			if !ok {
				t.Fatal("reserve failed")
			}
			held = append(held, res)
		}
		if _, err := l.admitMemory(&held[0], addr, "admin"); err != nil {
			t.Fatalf("admitMemory refused an address with only in-flight reservations: %v", err)
		}
		if b := l.hits[addr]; b == nil || b.inflight != MaxFailures-1 || b.failures != 0 {
			t.Errorf("bucket = %+v, want 0 failures and %d inflight", b, MaxFailures-1)
		}
		for i := 1; i < len(held); i++ {
			l.cancel(&held[i])
		}
		if b := l.hits[addr]; b != nil {
			t.Errorf("bucket after cancelling rest = %+v, want nil", b)
		}
	})

	t.Run("pointer and start identity survive eviction under frozen clock", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		l := newLimiter("", func() time.Time { return now })
		l.maxHits = 2

		oldRes, ok := l.reserve("192.0.2.80", "admin")
		if !ok {
			t.Fatal("first reserve failed")
		}
		l.failure("192.0.2.81", "admin")
		l.failure("192.0.2.82", "admin")
		if _, still := l.hits["192.0.2.80"]; still {
			t.Fatal("expected unblocked in-flight bucket to be evicted")
		}
		newRes, ok := l.reserve("192.0.2.80", "admin")
		if !ok {
			t.Fatal("re-reserve failed")
		}
		l.cancel(&oldRes)
		if b := l.hits["192.0.2.80"]; b == nil || b.inflight != 1 {
			t.Fatalf("old evicted reservation decremented new bucket: %+v", b)
		}
		l.cancel(&newRes)
		if b := l.hits["192.0.2.80"]; b != nil {
			t.Errorf("bucket after cancelling new reservation = %+v, want nil", b)
		}
	})

	t.Run("open list tracks confirmed blocks only", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		l := newLimiter("", func() time.Time { return now })
		l.maxHits = 2

		for range MaxFailures {
			l.failure("192.0.2.85", "admin")
		}
		held := make([]reservation, 0, MaxFailures)
		for range MaxFailures {
			res, ok := l.reserve("192.0.2.86", "admin")
			if !ok {
				t.Fatal("reserve failed")
			}
			held = append(held, res)
		}
		l.failure("192.0.2.87", "admin")
		if _, ok := l.hits["192.0.2.85"]; !ok {
			t.Error("confirmed blocked key was evicted")
		}
		if _, ok := l.hits["192.0.2.86"]; ok {
			t.Error("in-flight-only key was not evicted from open list")
		}
		for i := range held {
			l.cancel(&held[i])
		}
	})

	t.Run("concurrent stress leaves zero inflight", func(t *testing.T) {
		t.Parallel()
		l := newLimiter("", time.Now)
		const workers = 32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				addr := fmt.Sprintf("192.0.2.%d", 100+(i%4))
				res, ok := l.reserve(addr, "admin")
				if !ok {
					return
				}
				switch i % 4 {
				case 0:
					l.cancel(&res)
				case 1:
					l.release(&res, addr, "admin")
				case 2:
					_, _ = l.admitMemory(&res, addr, "admin")
				case 3:
					l.commit(&res)
				}
			}()
		}
		close(start)
		wg.Wait()

		l.mu.Lock()
		defer l.mu.Unlock()
		if l.all.inflight != 0 {
			t.Errorf("l.all.inflight = %d, want 0", l.all.inflight)
		}
		for k, b := range l.hits {
			if b.inflight != 0 {
				t.Errorf("bucket %s inflight = %d, want 0", k, b.inflight)
			}
		}
	})
}

func TestLimiterConcurrentPasswordGuessesStopAtMaxFailures(t *testing.T) {
	t.Parallel()

	t.Run("deterministic barrier at MaxFailures-1", func(t *testing.T) {
		t.Parallel()
		rows := []struct {
			name string
			mfa  bool
			call func(s *Service, asker, password, addr string) error
		}{
			{"LoginFrom", false, func(s *Service, _, password, addr string) error {
				_, err := s.LoginFrom("bob", password, Client{Address: addr})
				return err
			}},
			{"PasswordSignIn", false, func(s *Service, _, password, addr string) error {
				_, _, err := s.PasswordSignIn("bob", password, Client{Address: addr})
				return err
			}},
			{"PasswordSignIn with MFA due", true, func(s *Service, _, password, addr string) error {
				_, _, err := s.PasswordSignIn("bob", password, Client{Address: addr})
				return err
			}},
			{"Authenticate", false, func(s *Service, _, password, addr string) error {
				return s.Authenticate("bob", password, addr)
			}},
			{"ChangePassword", false, func(s *Service, asker, password, addr string) error {
				_, err := s.ChangePassword("bob", asker, password, "a brand new passphrase", Client{Address: addr})
				return err
			}},
		}
		for _, row := range rows {
			t.Run(row.name, func(t *testing.T) {
				t.Parallel()
				s := signInFixture(t)
				if row.mfa {
					if err := s.EnableTOTP("bob", testSecret, s.now()); err != nil {
						t.Fatal(err)
					}
				}
				asker, err := s.SignIn("bob")
				if err != nil {
					t.Fatal(err)
				}
				const addr = "192.0.2.90"
				for range MaxFailures - 1 {
					s.limiter.failure(addr, "bob")
				}

				var checks atomic.Int32
				arrived := make(chan struct{}, hashSlots)
				release := make(chan struct{})
				s.afterHash = func() {
					checks.Add(1)
					arrived <- struct{}{}
					<-release
				}

				start := make(chan struct{})
				doneCh := make(chan error, hashSlots)
				for range hashSlots {
					go func() {
						<-start
						doneCh <- row.call(s, asker.ID, "wrong password", addr)
					}()
				}
				close(start)

				errs := make([]error, 0, hashSlots)
				arrivedCount := 0
				released := false
				releaseAll := func() {
					if !released {
						released = true
						close(release)
					}
				}
				deadline := time.After(5 * time.Second)
				for len(errs) < hashSlots {
					select {
					case <-arrived:
						arrivedCount++
						if arrivedCount == hashSlots {
							releaseAll()
						}
					case err := <-doneCh:
						errs = append(errs, err)
						releaseAll()
					case <-deadline:
						releaseAll()
						t.Fatal("timed out waiting for concurrent password checks")
					}
				}

				if got := checks.Load(); got != 1 {
					t.Errorf("checks at MaxFailures-1 = %d (total %d), want 1 (total %d)", got, MaxFailures-1+int(got), MaxFailures)
				}
				invalid, limited := 0, 0
				for _, e := range errs {
					switch {
					case errors.Is(e, ErrInvalidCredentials):
						invalid++
					case errors.Is(e, ErrRateLimited):
						limited++
					default:
						t.Errorf("unexpected error: %v", e)
					}
				}
				if invalid != 1 || limited != 1 {
					t.Errorf("invalid=%d limited=%d, want 1 and 1", invalid, limited)
				}
				s.afterHash = func() { checks.Add(1) }
				if err := row.call(s, asker.ID, goodPassword, addr); !errors.Is(err, ErrRateLimited) {
					t.Errorf("right password once blocked = %v, want ErrRateLimited", err)
				}
				if got := checks.Load(); got != 1 {
					t.Errorf("right password after block ran a check: checks=%d", got)
				}
				s.limiter.mu.Lock()
				b := s.limiter.hits[limitKey(addr)]
				s.limiter.mu.Unlock()
				if b == nil || b.failures != MaxFailures || b.inflight != 0 {
					t.Errorf("bucket = %+v, want failures=%d inflight=0", b, MaxFailures)
				}
			})
		}
	})

	t.Run("smoke burst from zero", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		const addr = "192.0.2.91"
		var checks atomic.Int32
		s.afterHash = func() { checks.Add(1) }

		const total = 8
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range total {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, _ = s.LoginFrom("bob", "wrong password", Client{Address: addr})
			}()
		}
		close(start)
		wg.Wait()

		if got := checks.Load(); got > MaxFailures {
			t.Errorf("checks = %d, want <= %d", got, MaxFailures)
		}
		if _, err := s.LoginFrom("bob", goodPassword, Client{Address: addr}); !errors.Is(err, ErrRateLimited) {
			t.Errorf("right password after burst = %v, want ErrRateLimited", err)
		}
	})

	t.Run("valid fifth try after four failures succeeds", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		const addr = "192.0.2.92"
		for range MaxFailures - 1 {
			s.limiter.failure(addr, "bob")
		}
		if sess, err := s.LoginFrom("bob", goodPassword, Client{Address: addr}); err != nil || sess == nil {
			t.Fatalf("fifth try = %v, %v; want session", sess, err)
		}
		s.limiter.mu.Lock()
		b := s.limiter.hits[limitKey(addr)]
		s.limiter.mu.Unlock()
		if b != nil {
			t.Errorf("bucket after valid fifth try = %+v, want nil", b)
		}
	})

	t.Run("panic in afterHash commits failure and frees hash slot", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		const addr = "192.0.2.93"
		panicked := false
		s.afterHash = func() {
			if !panicked {
				panicked = true
				panic("hash hook panic")
			}
		}
		func() {
			defer func() { _ = recover() }()
			_, _ = s.LoginFrom("bob", "wrong password", Client{Address: addr})
		}()
		s.limiter.mu.Lock()
		b := s.limiter.hits[limitKey(addr)]
		s.limiter.mu.Unlock()
		if b == nil || b.failures != 1 || b.inflight != 0 {
			t.Fatalf("bucket after panic = %+v, want failures=1 inflight=0", b)
		}
		if got := s.busySlots(); got != 0 {
			t.Errorf("hash slots still held after panic: %d", got)
		}
	})

	t.Run("ChangePassword refunded on ErrBusy during new hash", func(t *testing.T) {
		t.Parallel()
		s := signInFixture(t)
		const addr = "192.0.2.94"
		asker, err := s.SignIn("bob")
		if err != nil {
			t.Fatal(err)
		}
		s.afterHash = func() {
			fullShared := make(chan struct{}, 1)
			fullShared <- struct{}{}
			fullReserved := make(chan struct{}, 1)
			fullReserved <- struct{}{}
			s.sharedSlot = fullShared
			s.reservedSlot = fullReserved
			s.hashWait = 20 * time.Millisecond
		}
		if _, err := s.ChangePassword("bob", asker.ID, goodPassword, "a brand new passphrase", Client{Address: addr}); !errors.Is(err, ErrBusy) {
			t.Fatalf("ChangePassword = %v, want ErrBusy", err)
		}
		s.limiter.mu.Lock()
		b := s.limiter.hits[limitKey(addr)]
		s.limiter.mu.Unlock()
		if b != nil {
			t.Errorf("bucket after ErrBusy on new hash = %+v, want nil (0 failures, 0 inflight)", b)
		}
	})
}

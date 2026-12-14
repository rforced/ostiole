package auth

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

// withAccounts makes administrators without hashing a password for each, so
// none of them can sign in with one.
func withAccounts(t *testing.T, names ...string) (*Service, *time.Time) {
	t.Helper()
	s, now := newService(t)
	users := make([]User, len(names))
	for i, name := range names {
		users[i] = User{Username: name, Hash: "no password", Role: RoleAdmin, CreatedAt: *now, UpdatedAt: *now}
	}
	if err := s.Restore(users); err != nil {
		t.Fatal(err)
	}
	return s, now
}

// openPending opens the step PasswordSignIn would after a right password.
func openPending(t *testing.T, s *Service, username string) string {
	t.Helper()
	u, ok := s.lookup(username)
	if !ok {
		t.Fatalf("no account %q", username)
	}
	return s.pendingFor(u)
}

func startPasskey(s *Service, addr string) string {
	token := s.StartPasskeyLogin(addr)
	s.SetChallenge(token, []byte("challenge"))
	return token
}

func failPendingAttempt(t *testing.T, s *Service, token, addr string) {
	t.Helper()
	attempt, err := s.BeginPending(token, addr)
	if err != nil {
		t.Fatalf("BeginPending(%q): %v", addr, err)
	}
	attempt.Fail()
}

func testPasskey(name string) Passkey {
	return Passkey{
		ID: "id-" + name, Name: name, PublicKey: "key-" + name,
		RPID: "router.example.test", Transports: []string{"internal"},
	}
}

// A code on the screen works once, or whoever watched it typed could sign in
// with it a moment later.
func TestTOTPCodesWorkOnce(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin", "watcher")
	if s.HasMFA("admin") {
		t.Fatal("a new account has MFA")
	}
	if _, ok := s.TOTPSecret("admin"); ok {
		t.Error("a secret for an account that never set one up")
	}
	if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
		t.Fatal(err)
	}
	if !s.HasMFA("admin") || s.HasMFA("watcher") || s.HasMFA("ghost") {
		t.Errorf("HasMFA: admin %v, watcher %v, ghost %v",
			s.HasMFA("admin"), s.HasMFA("watcher"), s.HasMFA("ghost"))
	}
	if secret, ok := s.TOTPSecret("admin"); !ok || secret != testSecret {
		t.Errorf("TOTPSecret = %q, %v", secret, ok)
	}
	if totp, keys := s.MFAOf("admin"); totp == nil || totp.Secret != "" || !totp.EnabledAt.Equal(*now) || len(keys) != 0 {
		t.Errorf("MFAOf = %+v, %v", totp, keys)
	}

	if err := s.UseTOTPStep("admin", testSecret, 100); err != nil {
		t.Fatal(err)
	}
	for _, step := range []int64{100, 99} {
		if err := s.UseTOTPStep("admin", testSecret, step); !errors.Is(err, ErrCodeUsed) {
			t.Errorf("step %d after 100: %v, want ErrCodeUsed", step, err)
		}
	}
	if err := s.UseTOTPStep("admin", testSecret, 101); err != nil {
		t.Errorf("the next step: %v", err)
	}
	if totp, _ := s.MFAOf("admin"); totp == nil || totp.LastStep != 101 {
		t.Errorf("MFAOf after step 101 = %+v", totp)
	}
	if err := s.UseTOTPStep("watcher", testSecret, 1); !errors.Is(err, ErrNoMFA) {
		t.Errorf("step for an account with no app: %v, want ErrNoMFA", err)
	}
	if err := s.UseTOTPStep("ghost", testSecret, 1); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("step for an unknown account: %v, want ErrNoSuchUser", err)
	}

	// A restart does not hand the used codes back.
	restarted, err := NewService(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.UseTOTPStep("admin", testSecret, 101); !errors.Is(err, ErrCodeUsed) {
		t.Errorf("a used step after a restart: %v, want ErrCodeUsed", err)
	}
}

// Setting the app up again replaces the old one outright: its codes stop
// working and the new one starts with a clean slate. A secret that is no
// secret is refused and leaves the old one in place.
func TestSettingUpTheAppAgain(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
		t.Fatal(err)
	}
	if err := s.UseTOTPStep("admin", testSecret, 5000); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"", "====", "not base32 at all", "0189"} {
		if err := s.EnableTOTP("admin", bad, *now); err == nil {
			t.Errorf("EnableTOTP(%q) took a secret that cannot be decoded", bad)
		}
	}
	if secret, _ := s.TOTPSecret("admin"); secret != testSecret {
		t.Errorf("a refused secret replaced the old one with %q", secret)
	}
	if err := s.EnableTOTP("ghost", testSecret, *now); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("EnableTOTP for an unknown account: %v", err)
	}

	// Lower case and padding are what some apps and people write.
	fresh := "gezdgnbvgy3tqojqgezdgnbvgy3tqojq======"
	if err := s.EnableTOTP("admin", fresh, *now); err != nil {
		t.Fatal(err)
	}
	if secret, _ := s.TOTPSecret("admin"); secret != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Errorf("stored secret = %q", secret)
	}
	if err := s.UseTOTPStep("admin", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 4000); err != nil {
		t.Errorf("the new app inherited the old app's last step: %v", err)
	}
}

// A step is spent against the secret that verified its code. An app replaced
// or removed since the secret was read refuses the spend, and the new app's
// last step stays where it was. Setting an app up ends the account's steps
// that were open before.
func TestASpentStepBelongsToItsSecret(t *testing.T) {
	t.Parallel()
	const second = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	lastStep := func(t *testing.T, s *Service) int64 {
		t.Helper()
		totp, _ := s.MFAOf("admin")
		if totp == nil {
			t.Fatal("no app")
		}
		return totp.LastStep
	}

	t.Run("replaced", func(t *testing.T) {
		t.Parallel()
		s, now := withAccounts(t, "admin")
		if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
			t.Fatal(err)
		}
		old, _ := s.TOTPSecret("admin")
		pending := openPending(t, s, "admin")
		if err := s.ConfirmTOTP("admin", second, 50, *now); err != nil {
			t.Fatal(err)
		}
		current, _ := s.TOTPSecret("admin")
		if _, _, ok := s.PendingUser(pending); ok {
			t.Error("a sign-in step opened before the replacement is still open")
		}
		if err := s.UseTOTPStep("admin", old, 100); !errors.Is(err, ErrNoMFA) {
			t.Errorf("a step spent for the old secret: %v, want ErrNoMFA", err)
		}
		if got := lastStep(t, s); got != 50 {
			t.Errorf("the new app's last step moved to %d, want 50", got)
		}
		if err := s.UseTOTPStep("admin", current, 100); err != nil {
			t.Errorf("a step spent for the current secret: %v", err)
		}
		if err := s.UseTOTPStep("admin", current, 100); !errors.Is(err, ErrCodeUsed) {
			t.Errorf("a replay: %v, want ErrCodeUsed", err)
		}
	})

	t.Run("removed", func(t *testing.T) {
		t.Parallel()
		s, now := withAccounts(t, "admin")
		if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
			t.Fatal(err)
		}
		old, _ := s.TOTPSecret("admin")
		if err := s.ClearMFA("admin"); err != nil {
			t.Fatal(err)
		}
		if err := s.UseTOTPStep("admin", old, 100); !errors.Is(err, ErrNoMFA) {
			t.Errorf("a step spent after the app was removed: %v, want ErrNoMFA", err)
		}
		if s.HasMFA("admin") {
			t.Error("the spend brought an app back")
		}
	})

	t.Run("the first app", func(t *testing.T) {
		t.Parallel()
		s, now := withAccounts(t, "admin", "watcher")
		pending, other := openPending(t, s, "admin"), openPending(t, s, "watcher")
		if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := s.PendingUser(pending); ok {
			t.Error("a sign-in step opened before the app was set up is still open")
		}
		if _, _, ok := s.PendingUser(other); !ok {
			t.Error("another account's step ended")
		}
	})
}

// A passkey is bound to the name it was made on and a router is often opened
// by address, so the authenticator app, which works anywhere, comes first.
func TestAPasskeyNeedsTheAuthenticatorAppFirst(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	if err := s.AddPasskey("admin", testPasskey("desk")); !errors.Is(err, ErrTOTPFirst) {
		t.Fatalf("passkey before the app: %v, want ErrTOTPFirst", err)
	}
	if s.HasMFA("admin") {
		t.Error("a refused passkey was kept")
	}
	if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey("admin", testPasskey("desk")); err != nil {
		t.Errorf("passkey after the app: %v", err)
	}
}

func TestPasskeysAreAddedListedUsedAndRemoved(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
		t.Fatal(err)
	}
	desk, phone := testPasskey("desk"), testPasskey("phone")
	for _, k := range []Passkey{desk, phone} {
		if err := s.AddPasskey("admin", k); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddPasskey("admin", desk); !errors.Is(err, ErrPasskeyExists) {
		t.Errorf("the same passkey twice: %v, want ErrPasskeyExists", err)
	}
	if err := s.AddPasskey("ghost", phone); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("passkey for an unknown account: %v, want ErrNoSuchUser", err)
	}

	totp, listed := s.MFAOf("admin")
	if totp == nil || len(listed) != 2 || listed[0].Name != "desk" || listed[1].Name != "phone" {
		t.Fatalf("MFAOf = %+v, %+v", totp, listed)
	}
	for _, k := range listed {
		if k.PublicKey != "" {
			t.Errorf("MFAOf handed out the public key of %s", k.Name)
		}
	}
	kept := s.Passkeys("admin")
	if len(kept) != 2 || kept[0].PublicKey != desk.PublicKey || kept[1].PublicKey != phone.PublicKey {
		t.Fatalf("Passkeys = %+v", kept)
	}
	if !kept[0].CreatedAt.Equal(*now) {
		t.Errorf("CreatedAt = %v, want the time it was added, %v", kept[0].CreatedAt, *now)
	}

	// What the lists hand out is a copy.
	listed[0].Name, kept[0].Name, kept[0].Transports[0] = "changed", "changed", "changed"
	if got := s.Passkeys("admin"); got[0].Name != "desk" || got[0].Transports[0] != "internal" {
		t.Errorf("editing a list changed the account: %+v", got[0])
	}

	*now = now.Add(time.Hour)
	if err := s.PasskeyUsed("admin", desk.ID, 7, *now); err != nil {
		t.Fatal(err)
	}
	if err := s.PasskeyUsed("admin", "no-such", 1, *now); !errors.Is(err, ErrNoSuchPasskey) {
		t.Errorf("use of an unknown passkey: %v, want ErrNoSuchPasskey", err)
	}
	got := s.Passkeys("admin")
	if got[0].SignCount != 7 || !got[0].LastUsed.Equal(*now) || got[1].SignCount != 0 || !got[1].LastUsed.IsZero() {
		t.Errorf("after use: %+v, %+v", got[0], got[1])
	}

	restarted, err := NewService(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	again := restarted.Passkeys("admin")
	if len(again) != 2 || again[0].ID != desk.ID || again[0].PublicKey != desk.PublicKey || again[0].SignCount != 7 ||
		!again[0].LastUsed.Equal(*now) || again[0].RPID != desk.RPID || again[0].Transports[0] != "internal" {
		t.Errorf("after a restart: %+v", again)
	}

	if err := s.RemovePasskey("admin", desk.ID); err != nil {
		t.Fatal(err)
	}
	if _, left := s.MFAOf("admin"); len(left) != 1 || left[0].ID != phone.ID {
		t.Errorf("after removing the desk key: %+v", left)
	}
	if err := s.RemovePasskey("admin", desk.ID); !errors.Is(err, ErrNoSuchPasskey) {
		t.Errorf("removing it twice: %v, want ErrNoSuchPasskey", err)
	}
	if err := s.RemovePasskey("admin", phone.ID); err != nil {
		t.Fatal(err)
	}
	if totp, left := s.MFAOf("admin"); totp == nil || len(left) != 0 {
		t.Errorf("with every passkey gone: %v, %+v", totp, left)
	}
}

// A sign count that does not rise is a copy of the passkey, as in
// webauthn.VerifyAssertion; the store checks it again under its lock, since
// the handler read the stored count before. A key that counts nothing passes.
func TestAPasskeyCountMustRise(t *testing.T) {
	t.Parallel()
	type use struct {
		count   uint32
		refused bool
		stored  uint32
	}
	rows := []struct {
		name string
		uses []use
	}{
		{"rising", []use{{5, false, 5}, {7, false, 7}}},
		{"lower than the stored one", []use{{5, false, 5}, {7, false, 7}, {6, true, 7}}},
		{"equal to the stored one", []use{{7, false, 7}, {7, true, 7}}},
		{"a key that counts nothing", []use{{0, false, 0}, {0, false, 0}}},
		{"back to zero", []use{{3, false, 3}, {0, true, 3}}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s, now := withAccounts(t, "admin")
			if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
				t.Fatal(err)
			}
			desk := testPasskey("desk")
			if err := s.AddPasskey("admin", desk); err != nil {
				t.Fatal(err)
			}
			for i, u := range row.uses {
				before := s.Passkeys("admin")[0]
				*now = now.Add(time.Minute)
				err := s.PasskeyUsed("admin", desk.ID, u.count, *now)
				if u.refused != errors.Is(err, ErrPasskeyCounter) || (!u.refused && err != nil) {
					t.Errorf("use %d, count %d: %v, refused want %v", i+1, u.count, err, u.refused)
				}
				got := s.Passkeys("admin")[0]
				if got.SignCount != u.stored {
					t.Errorf("use %d, count %d: stored %d, want %d", i+1, u.count, got.SignCount, u.stored)
				}
				if u.refused && !got.LastUsed.Equal(before.LastUsed) {
					t.Errorf("use %d: a refused count moved LastUsed to %v", i+1, got.LastUsed)
				}
			}
		})
	}
}

func TestClearingMFA(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin", "watcher")
	if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey("admin", testPasskey("desk")); err != nil {
		t.Fatal(err)
	}
	handle, err := s.UserID("admin")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := s.SignIn("admin")
	if err != nil {
		t.Fatal(err)
	}

	if err := s.ClearMFA("admin"); err != nil {
		t.Fatal(err)
	}
	if s.HasMFA("admin") {
		t.Error("the account still has MFA")
	}
	if _, ok := s.TOTPSecret("admin"); ok {
		t.Error("the secret survived")
	}
	if keys := s.Passkeys("admin"); len(keys) != 0 {
		t.Errorf("passkeys survived: %+v", keys)
	}
	if raw, err := os.ReadFile(filepath.Join(s.Dir(), UsersFile)); err != nil || strings.Contains(string(raw), testSecret) {
		t.Errorf("the secret is still on disk (read error %v)", err)
	}
	if got, err := s.UserID("admin"); err != nil || got != handle {
		t.Errorf("user handle after clearing = %q, %v; want %q", got, err, handle)
	}
	if _, ok := s.Session(sess.ID); !ok {
		t.Error("clearing MFA ended a session that was open")
	}

	if err := s.ClearMFA("admin"); err != nil {
		t.Errorf("clearing twice: %v", err)
	}
	if err := s.ClearMFA("watcher"); err != nil {
		t.Errorf("clearing an account that has none: %v", err)
	}
	if err := s.ClearMFA("ghost"); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("clearing an unknown account: %v, want ErrNoSuchUser", err)
	}
}

// The command line resets an account while the daemon runs; the daemon must
// not go on asking for MFA the file no longer has.
func TestTheDaemonSeesAResetFromTheCommandLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	daemon, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Restore([]User{{Username: "admin", Hash: "no password", Role: RoleAdmin}}); err != nil {
		t.Fatal(err)
	}
	if err := daemon.EnableTOTP("admin", testSecret, time.Now()); err != nil {
		t.Fatal(err)
	}
	cli, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !cli.HasMFA("admin") {
		t.Fatal("the command line does not see the app the daemon saved")
	}
	if err := cli.ClearMFA("admin"); err != nil {
		t.Fatal(err)
	}
	if daemon.HasMFA("admin") {
		t.Error("the daemon still asks for MFA after a reset")
	}
	if _, ok := daemon.TOTPSecret("admin"); ok {
		t.Error("the daemon still holds the secret after a reset")
	}
}

// Lists the page shows must not carry what signs people in, and building
// them must not blank what the account keeps.
func TestAccountsCarryNoSecrets(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	desk := testPasskey("desk")
	desk.PublicKey = "c2VjcmV0LWtleS1ieXRlcw"
	if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey("admin", desk); err != nil {
		t.Fatal(err)
	}

	list := s.Accounts()
	one, _ := s.Account("admin")
	for what, shown := range map[string]any{"Accounts": list, "Account": one} {
		raw, err := json.Marshal(shown)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{testSecret, desk.PublicKey, "no password"} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s shows %q: %s", what, secret, raw)
			}
		}
	}
	if len(list) != 1 || list[0].TOTP == nil || list[0].TOTP.Secret != "" ||
		len(list[0].Passkeys) != 1 || list[0].Passkeys[0].Name != "desk" || list[0].Passkeys[0].PublicKey != "" {
		t.Errorf("Accounts()[0] = %+v", list[0])
	}

	if secret, ok := s.TOTPSecret("admin"); !ok || secret != testSecret {
		t.Errorf("listing the accounts changed the secret to %q", secret)
	}
	if keys := s.Passkeys("admin"); len(keys) != 1 || keys[0].PublicKey != desk.PublicKey {
		t.Errorf("listing the accounts changed the passkeys to %+v", keys)
	}
}

// A backup has to bring MFA back with the accounts, or
// restoring one locks people out of an account they could not reset.
func TestBackupKeepsMFA(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	desk := testPasskey("desk")
	if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey("admin", desk); err != nil {
		t.Fatal(err)
	}
	handle, err := s.UserID("admin")
	if err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(s.Users())
	if err != nil {
		t.Fatal(err)
	}
	var archived []User
	if err := json.Unmarshal(raw, &archived); err != nil {
		t.Fatal(err)
	}
	rebuilt, _ := newService(t)
	if err := rebuilt.Restore(archived); err != nil {
		t.Fatal(err)
	}
	if secret, ok := rebuilt.TOTPSecret("admin"); !ok || secret != testSecret {
		t.Errorf("restored secret = %q, %v", secret, ok)
	}
	if keys := rebuilt.Passkeys("admin"); len(keys) != 1 || keys[0].PublicKey != desk.PublicKey {
		t.Errorf("restored passkeys = %+v", keys)
	}
	if got, err := rebuilt.UserID("admin"); err != nil || got != handle {
		t.Errorf("restored user handle = %q, %v; want %q", got, err, handle)
	}
}

func TestUserIDIsAssignedOnceAndKept(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	users := []User{{Username: "admin", Hash: "no password"}, {Username: "watcher", Hash: "no password"}}
	if err := s.Restore(users); err != nil {
		t.Fatal(err)
	}
	if got := s.Users()[0].ID; got != "" {
		t.Errorf("an account got a handle before it needed one: %q", got)
	}

	id, err := s.UserID("admin")
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := hex.DecodeString(id); err != nil || len(raw) != 16 {
		t.Fatalf("handle %q is not 16 bytes of hex (%v)", id, err)
	}
	if again, _ := s.UserID("admin"); again != id {
		t.Errorf("a second call made a new handle: %q, then %q", id, again)
	}
	if other, _ := s.UserID("watcher"); other == id {
		t.Error("two accounts share a handle")
	}

	restarted, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := restarted.UserID("admin"); got != id {
		t.Errorf("handle after a restart = %q, want %q", got, id)
	}
	if err := s.Rename("admin", "root"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.UserID("root"); got != id {
		t.Errorf("handle after a rename = %q, want %q", got, id)
	}
	if _, err := s.UserID("ghost"); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("handle of an unknown account: %v, want ErrNoSuchUser", err)
	}
}

// The daemon and the command line may both need an account's handle for the
// first time at once; they must agree on one.
func TestTwoProcessesAgreeOnTheUserID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Restore([]User{{Username: "admin", Hash: "no password"}}); err != nil {
		t.Fatal(err)
	}
	second, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	services := []*Service{first, second}
	ids := make(chan string, 8)
	start := make(chan struct{})
	for i := range cap(ids) {
		go func() {
			<-start
			id, err := services[i%2].UserID("admin")
			if err != nil {
				t.Error(err)
			}
			ids <- id
		}()
	}
	close(start)
	want := <-ids
	for range cap(ids) - 1 {
		if got := <-ids; got != want {
			t.Errorf("handles %q and %q for one account", want, got)
		}
	}
	if got, _ := first.UserID("admin"); got != want {
		t.Errorf("saved handle %q differs from %q", got, want)
	}
}

func TestPendingSignInResolvesOnce(t *testing.T) {
	t.Parallel()
	s, _ := withAccounts(t, "admin", "temp")
	token := openPending(t, s, "admin")
	if raw, err := base64.RawURLEncoding.DecodeString(token); err != nil || len(raw) != 32 {
		t.Fatalf("token %q is not 32 bytes of base64url (%v)", token, err)
	}
	if other := openPending(t, s, "admin"); other == token {
		t.Error("two sign-ins share a token")
	}
	if user, checked, ok := s.PendingUser(token); !ok || user != "admin" || !checked {
		t.Errorf("PendingUser = %q, %v, %v", user, checked, ok)
	}
	for _, bogus := range []string{"", "nope"} {
		if _, _, ok := s.PendingUser(bogus); ok {
			t.Errorf("PendingUser(%q) found a sign-in", bogus)
		}
	}

	attempt, err := s.BeginPending(token, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.Fail()
	sess, err := attempt.Resolve("")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Session(sess.ID); !ok || got.Username != "admin" {
		t.Errorf("the session Resolve made: %+v, %v", got, ok)
	}
	if _, _, ok := s.PendingUser(token); ok {
		t.Error("the sign-in outlived its session")
	}
	if _, err := s.BeginPending(token, "192.0.2.1"); !errors.Is(err, ErrPendingGone) {
		t.Errorf("resolving twice: %v, want ErrPendingGone", err)
	}
	if _, err := s.BeginPending("", "192.0.2.1"); !errors.Is(err, ErrPendingGone) {
		t.Errorf("resolving no token: %v, want ErrPendingGone", err)
	}

	// An account deleted while its owner was typing the code gets no session.
	gone := openPending(t, s, "temp")
	if err := s.DeleteUser("temp"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginPending(gone, "192.0.2.1"); !errors.Is(err, ErrPendingGone) {
		t.Errorf("resolving for a deleted account: %v, want ErrPendingGone", err)
	}
}

func TestPendingSignInsExpire(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	late, early := openPending(t, s, "admin"), ""
	*now = now.Add(time.Minute)
	early = openPending(t, s, "admin")

	*now = now.Add(pendingLife - time.Minute - time.Second)
	if _, _, ok := s.PendingUser(late); !ok {
		t.Fatal("a sign-in ended before its five minutes were up")
	}
	*now = now.Add(2 * time.Second)
	if _, _, ok := s.PendingUser(late); ok {
		t.Error("a sign-in outlived its five minutes")
	}
	if _, err := s.BeginPending(late, "192.0.2.1"); !errors.Is(err, ErrPendingGone) {
		t.Errorf("resolving an expired sign-in: %v, want ErrPendingGone", err)
	}
	if _, _, ok := s.PendingUser(early); !ok {
		t.Error("expiry of one sign-in ended another")
	}
}

// Five wrong codes end a sign-in however many addresses they come from, and
// from one address they also count against it like bad passwords.
func TestFiveWrongCodesEndASignIn(t *testing.T) {
	t.Parallel()
	s, _ := withAccounts(t, "admin")

	many := openPending(t, s, "admin")
	for i := range pendingFailures {
		if _, _, ok := s.PendingUser(many); !ok {
			t.Fatalf("sign-in ended after %d wrong codes", i)
		}
		failPendingAttempt(t, s, many, fmt.Sprintf("198.51.100.%d", i+1))
	}
	if _, _, ok := s.PendingUser(many); ok {
		t.Error("sign-in still open after five wrong codes")
	}
	if _, err := s.BeginPending(many, "192.0.2.1"); !errors.Is(err, ErrPendingGone) {
		t.Errorf("resolving it: %v, want ErrPendingGone", err)
	}
	if s.limiter.blocked("198.51.100.1") {
		t.Error("one wrong code shut an address out")
	}

	const addr = "192.0.2.5"
	one := openPending(t, s, "admin")
	for i := range pendingFailures {
		if _, _, ok := s.PendingUser(one); !ok {
			t.Fatalf("sign-in ended after %d wrong codes", i)
		}
		failPendingAttempt(t, s, one, addr)
	}
	if _, _, ok := s.PendingUser(one); ok {
		t.Error("sign-in still open after five wrong codes from one address")
	}
	if err := s.Authenticate("admin", goodPassword, addr); !errors.Is(err, ErrRateLimited) {
		t.Errorf("password from the address that guessed: %v, want ErrRateLimited", err)
	}
	if s.limiter.blocked("192.0.2.6") {
		t.Error("another address was shut out with it")
	}
}

// A stolen password can open as many sign-ins as it likes before the first
// wrong code. Once the address is shut out they all go, or each would give
// five more tries.
func TestAShutOutAddressEndsTheAccountsSignIns(t *testing.T) {
	t.Parallel()
	s, _ := withAccounts(t, "admin", "watcher")
	const addr = "192.0.2.5"
	open := []string{openPending(t, s, "admin"), openPending(t, s, "admin"), openPending(t, s, "admin")}
	bystander := openPending(t, s, "watcher")

	for i := range MaxFailures - 1 {
		failPendingAttempt(t, s, open[i%len(open)], addr)
	}
	for i, token := range open {
		if _, _, ok := s.PendingUser(token); !ok {
			t.Fatalf("sign-in %d ended with tries left", i)
		}
	}
	failPendingAttempt(t, s, open[0], addr)
	for i, token := range open {
		if _, _, ok := s.PendingUser(token); ok {
			t.Errorf("sign-in %d outlived the shut-out address", i)
		}
	}
	if _, _, ok := s.PendingUser(bystander); !ok {
		t.Error("another account's sign-in ended with it")
	}
}

// MFA has to hold against someone who knows the password.
// Were each password check to forgive the address its wrong codes, that
// someone would get fresh tries every time, for ever.
func TestAPasswordCheckDoesNotForgiveWrongCodes(t *testing.T) {
	t.Parallel()
	s, now := newService(t)
	if err := s.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
		t.Fatal(err)
	}
	const addr = "192.0.2.7"
	for range MaxFailures {
		if err := s.Authenticate("admin", goodPassword, addr); err != nil {
			t.Fatal(err)
		}
		failPendingAttempt(t, s, openPending(t, s, "admin"), addr)
	}
	if err := s.Authenticate("admin", goodPassword, addr); !errors.Is(err, ErrRateLimited) {
		t.Errorf("password after %d wrong codes: %v, want ErrRateLimited", MaxFailures, err)
	}
}

func TestAuthenticateChecksThePasswordAndMakesNoSession(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	if err := s.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	const addr = "192.0.2.8"
	if err := s.Authenticate("admin", goodPassword, addr); err != nil {
		t.Fatal(err)
	}
	if n := len(s.sessions.sessions); n != 0 {
		t.Errorf("%d sessions after Authenticate", n)
	}
	for range MaxFailures {
		if err := s.Authenticate("admin", "wrong password here", addr); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("wrong password: %v, want ErrInvalidCredentials", err)
		}
	}
	if err := s.Authenticate("admin", goodPassword, addr); !errors.Is(err, ErrRateLimited) {
		t.Errorf("after %d wrong passwords: %v, want ErrRateLimited", MaxFailures, err)
	}
}

func TestChallengesAreTakenOnce(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	s.SetChallenge("pending-token", []byte("first"))
	s.SetChallenge("pending-token", []byte("second"))
	s.SetChallenge("session-id", []byte("other"))
	if got, ok := s.TakeChallenge("pending-token"); !ok || string(got) != "second" {
		t.Errorf("TakeChallenge = %q, %v; want the latest, second", got, ok)
	}
	if _, ok := s.TakeChallenge("pending-token"); ok {
		t.Error("a challenge was handed out twice")
	}
	if got, ok := s.TakeChallenge("session-id"); !ok || string(got) != "other" {
		t.Errorf("taking one challenge disturbed another: %q, %v", got, ok)
	}
	if _, ok := s.TakeChallenge("never-set"); ok {
		t.Error("a challenge nobody set")
	}

	s.SetChallenge("early", []byte("x"))
	*now = now.Add(challengeLife - time.Second)
	s.SetChallenge("late", []byte("y"))
	*now = now.Add(2 * time.Second)
	if _, ok := s.TakeChallenge("early"); ok {
		t.Error("a challenge outlived its two minutes")
	}
	if _, ok := s.TakeChallenge("late"); !ok {
		t.Error("a challenge ended before its two minutes")
	}
}

// Scanning a QR code takes longer than answering a prompt: installing the
// app first can take minutes.
func TestTheSecretBehindAQRCodeIsKeptLonger(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	s.SetChallenge("totp:session-id", []byte("secret"))
	*now = now.Add(challengeLife + time.Minute)
	if got, ok := s.TakeChallenge("totp:session-id"); !ok || string(got) != "secret" {
		t.Fatalf("after %v: %q, %v", challengeLife+time.Minute, got, ok)
	}
	s.SetChallenge("totp:session-id", []byte("secret"))
	*now = now.Add(totpSetupLife + time.Second)
	if _, ok := s.TakeChallenge("totp:session-id"); ok {
		t.Error("the secret was kept for ever")
	}
}

func TestBypassFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, BypassFile)
	if _, ok := ReadBypass(dir); ok {
		t.Error("a bypass in an empty directory")
	}

	until := time.Now().Add(time.Hour)
	if err := WriteBypass(dir, Bypass{Until: until, By: "root"}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("bypass file: %v, %v", info, err)
	}
	if got, ok := ReadBypass(dir); !ok || got.By != "root" || !got.Until.Equal(until) {
		t.Errorf("ReadBypass = %+v, %v", got, ok)
	}

	if err := WriteBypass(dir, Bypass{Until: time.Now().Add(-time.Second), By: "root"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadBypass(dir); ok {
		t.Error("a bypass that has ended still counts")
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadBypass(dir); ok {
		t.Error("a bypass file nobody can read still counts")
	}

	if err := WriteBypass(dir, Bypass{Until: until}); err != nil {
		t.Fatal(err)
	}
	if err := ClearBypass(dir); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadBypass(dir); ok {
		t.Error("a bypass that was cleared still counts")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("bypass file after clearing: %v", err)
	}
	if err := ClearBypass(dir); err != nil {
		t.Errorf("clearing none: %v", err)
	}
}

// The command line starts and ends a bypass while the daemon runs, and the
// daemon's own clock decides when one has ended.
func TestTheServiceFollowsTheBypassFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	if s.Dir() != dir {
		t.Errorf("Dir = %q, want %q", s.Dir(), dir)
	}
	if _, ok := s.Bypass(); ok {
		t.Fatal("a bypass nobody started")
	}

	if err := WriteBypass(dir, Bypass{Until: now.Add(10 * time.Minute), By: "root"}); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Bypass(); !ok || got.By != "root" {
		t.Errorf("Bypass = %+v, %v", got, ok)
	}
	now = now.Add(11 * time.Minute)
	if _, ok := s.Bypass(); ok {
		t.Error("the bypass outlived its end")
	}

	if err := WriteBypass(dir, Bypass{Until: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Bypass(); !ok {
		t.Error("a bypass started later is not seen")
	}
	if err := ClearBypass(dir); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Bypass(); ok {
		t.Error("a bypass ended from the command line is still seen")
	}
}

// A credential belongs to one account: were two to hold it, one device
// would sign in as either.
func TestAPasskeyBelongsToOneAccount(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin", "watcher")
	for _, name := range []string{"admin", "watcher"} {
		if err := s.EnableTOTP(name, testSecret, *now); err != nil {
			t.Fatal(err)
		}
	}
	desk := testPasskey("desk")
	if err := s.AddPasskey("admin", desk); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey("watcher", desk); !errors.Is(err, ErrPasskeyExists) {
		t.Errorf("another account's passkey: %v, want ErrPasskeyExists", err)
	}
	if keys := s.Passkeys("watcher"); len(keys) != 0 {
		t.Errorf("the refused passkey was kept: %+v", keys)
	}
}

func TestRenamingAPasskey(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin", "watcher")
	if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
		t.Fatal(err)
	}
	desk, phone := testPasskey("desk"), testPasskey("phone")
	for _, k := range []Passkey{desk, phone} {
		if err := s.AddPasskey("admin", k); err != nil {
			t.Fatal(err)
		}
	}
	held := s.Passkeys("admin")

	*now = now.Add(time.Hour)
	if err := s.RenamePasskey("admin", desk.ID, "office"); err != nil {
		t.Fatal(err)
	}
	got := s.Passkeys("admin")
	if got[0].Name != "office" || got[1].Name != "phone" || got[0].PublicKey != desk.PublicKey {
		t.Errorf("after the rename: %+v", got)
	}
	if held[0].Name != "desk" {
		t.Error("the rename changed a list handed out before it")
	}
	if u, _ := s.Account("admin"); !u.UpdatedAt.Equal(*now) {
		t.Errorf("UpdatedAt = %v, want %v", u.UpdatedAt, *now)
	}
	if err := s.RenamePasskey("admin", desk.ID, "office"); err != nil {
		t.Errorf("the same name again: %v", err)
	}
	if err := s.RenamePasskey("admin", "no-such", "x"); !errors.Is(err, ErrNoSuchPasskey) {
		t.Errorf("an unknown passkey: %v, want ErrNoSuchPasskey", err)
	}
	if err := s.RenamePasskey("watcher", desk.ID, "x"); !errors.Is(err, ErrNoSuchPasskey) {
		t.Errorf("another account's passkey: %v, want ErrNoSuchPasskey", err)
	}
	if err := s.RenamePasskey("ghost", desk.ID, "x"); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("an unknown account: %v, want ErrNoSuchUser", err)
	}

	restarted, err := NewService(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if again := restarted.Passkeys("admin"); again[0].Name != "office" {
		t.Errorf("after a restart: %+v", again)
	}
}

// A sign-in that named no account learns it from the passkey, so a passkey
// has to lead back to its account, under any name the account takes.
func TestThePasskeyNamesItsAccount(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin", "watcher")
	for _, name := range []string{"admin", "watcher"} {
		if err := s.EnableTOTP(name, testSecret, *now); err != nil {
			t.Fatal(err)
		}
	}
	desk, phone := testPasskey("desk"), testPasskey("phone")
	phone.RPID = "elsewhere.example.test"
	if err := s.AddPasskey("admin", desk); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey("watcher", phone); err != nil {
		t.Fatal(err)
	}
	handle, err := s.UserID("admin")
	if err != nil {
		t.Fatal(err)
	}

	user, got, key, ok := s.PasskeyOwner(desk.ID)
	if !ok || user != "admin" || got != handle || key.PublicKey != desk.PublicKey || key.RPID != desk.RPID {
		t.Errorf("PasskeyOwner(desk) = %q, %q, %+v, %v", user, got, key, ok)
	}
	key.Transports[0] = "changed"
	if s.Passkeys("admin")[0].Transports[0] != "internal" {
		t.Error("editing what PasskeyOwner handed out changed the account")
	}
	if user, _, _, ok := s.PasskeyOwner(phone.ID); !ok || user != "watcher" {
		t.Errorf("PasskeyOwner(phone) = %q, %v", user, ok)
	}
	if _, _, _, ok := s.PasskeyOwner("no-such"); ok {
		t.Error("an unknown passkey has an owner")
	}

	if err := s.Rename("admin", "keeper"); err != nil {
		t.Fatal(err)
	}
	if user, got, _, ok := s.PasskeyOwner(desk.ID); !ok || user != "keeper" || got != handle {
		t.Errorf("after a rename, PasskeyOwner(desk) = %q, %q, %v", user, got, ok)
	}

	if !s.PasskeysOn(desk.RPID) || !s.PasskeysOn(phone.RPID) {
		t.Error("a host name with a passkey has none")
	}
	if s.PasskeysOn("other.example.test") || s.PasskeysOn("") {
		t.Error("a host name with no passkey has one")
	}
	if err := s.ClearMFA("keeper"); err != nil {
		t.Fatal(err)
	}
	if s.PasskeysOn(desk.RPID) {
		t.Error("the host name kept a passkey its account cleared")
	}
}

// A sign-in with a passkey alone names no account until the passkey answers,
// and has not passed the password: the routes that finish one need to tell.
func TestPasswordlessSignIns(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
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
	token := startPasskey(s, "192.0.2.9")
	if raw, err := base64.RawURLEncoding.DecodeString(token); err != nil || len(raw) != 32 {
		t.Fatalf("token %q is not 32 bytes of base64url (%v)", token, err)
	}
	if user, checked, ok := s.PendingUser(token); !ok || user != "" || checked {
		t.Errorf("PendingUser = %q, %v, %v; want no name, not checked", user, checked, ok)
	}

	// Neither kind of sign-in finishes as the other.
	afterPassword := openPending(t, s, "admin")
	if _, err := s.BeginPending(token, "192.0.2.9"); !errors.Is(err, ErrPendingGone) {
		t.Errorf("beginning passwordless token as a step after the password: %v, want ErrPendingGone", err)
	}
	s.SetChallenge(afterPassword, []byte("challenge"))
	wrongKind, _, err := s.BeginPasskey(afterPassword, "192.0.2.9")
	if err != nil {
		t.Fatalf("BeginPasskey(afterPassword): %v", err)
	}
	if _, err := wrongKind.ResolvePasskey("admin", handle, phone.ID, ""); !errors.Is(err, ErrPendingGone) {
		t.Errorf("resolving a step after the password as a passkey alone: %v, want ErrPendingGone", err)
	}
	wrongKind.Fail()
	if _, _, ok := s.PendingUser(afterPassword); !ok {
		t.Error("resolving it as the wrong kind ended the sign-in")
	}

	attempt, _, err := s.BeginPasskey(token, "192.0.2.9")
	if err != nil {
		t.Fatalf("BeginPasskey: %v", err)
	}
	defer attempt.Fail()
	sess, err := attempt.ResolvePasskey("admin", handle, phone.ID, "Testbrowser/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if sess.Username != "admin" || sess.Address != "192.0.2.9" || sess.Agent != "Testbrowser/1.0" {
		t.Errorf("the session is %q from %q, %q", sess.Username, sess.Address, sess.Agent)
	}
	if _, _, err := s.BeginPasskey(token, "192.0.2.9"); !errors.Is(err, ErrPendingGone) {
		t.Errorf("resolving twice: %v, want ErrPendingGone", err)
	}
	ghostAttempt, _, err := s.BeginPasskey(startPasskey(s, "192.0.2.9"), "192.0.2.9")
	if err != nil {
		t.Fatalf("BeginPasskey(ghost): %v", err)
	}
	defer ghostAttempt.Fail()
	if _, err := ghostAttempt.ResolvePasskey("ghost", handle, phone.ID, ""); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("resolving for an account that is gone: %v, want ErrNoSuchUser", err)
	}
}

// A passkey alone gets one try a sign-in, its challenge being spent either
// way. The failure counts against the address and ends no other sign-in.
func TestAPasswordlessSignInEndsAtItsFirstFailure(t *testing.T) {
	t.Parallel()
	s, _ := withAccounts(t, "admin")
	const addr = "192.0.2.7"
	failed, beside, elsewhere := startPasskey(s, addr), s.StartPasskeyLogin(addr), s.StartPasskeyLogin("192.0.2.8")
	afterPassword := openPending(t, s, "admin")

	first, _, err := s.BeginPasskey(failed, addr)
	if err != nil {
		t.Fatalf("BeginPasskey(failed): %v", err)
	}
	first.Fail()
	if _, _, ok := s.PendingUser(failed); ok {
		t.Error("the sign-in outlived its failure")
	}
	for range MaxFailures - 1 {
		attempt, _, err := s.BeginPasskey(startPasskey(s, addr), addr)
		if err != nil {
			t.Fatalf("BeginPasskey: %v", err)
		}
		attempt.Fail()
	}
	if !s.Blocked(addr) {
		t.Error("failed passkeys did not shut the address out")
	}
	for name, token := range map[string]string{"one beside it": beside, "another address's": elsewhere, "one past the password": afterPassword} {
		if _, _, ok := s.PendingUser(token); !ok {
			t.Errorf("%s sign-in ended with it", name)
		}
	}
}

// Anyone can open a passwordless sign-in, so an address holds a few at most,
// and reaching that costs other addresses nothing.
func TestPasswordlessSignInsAreCappedForAnAddress(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	const addr = "2001:db8:0:1::1"
	elsewhere := s.StartPasskeyLogin("192.0.2.1")
	first := s.StartPasskeyLogin(addr)
	*now = now.Add(time.Second)
	// One host picks its addresses from a /64.
	second := s.StartPasskeyLogin("2001:db8:0:1::2")
	*now = now.Add(time.Second)
	for range maxPasswordlessFrom - 2 {
		s.StartPasskeyLogin(addr)
	}
	if _, _, ok := s.PendingUser(first); !ok {
		t.Fatal("a sign-in went before the address reached its ceiling")
	}
	s.StartPasskeyLogin(addr)
	if _, _, ok := s.PendingUser(first); ok {
		t.Error("the address's oldest sign-in outlived the ceiling")
	}
	if _, _, ok := s.PendingUser(second); !ok {
		t.Error("more than the oldest went")
	}
	if _, _, ok := s.PendingUser(elsewhere); !ok {
		t.Error("another address's sign-in went to make room")
	}
}

// Many addresses together have a ceiling too, and reaching it costs no
// sign-in after the password.
func TestPasswordlessSignInsAreCapped(t *testing.T) {
	t.Parallel()
	s, now := withAccounts(t, "admin")
	from := func(i int) string { return fmt.Sprintf("2001:db8:%x::1", i) }
	afterPassword := openPending(t, s, "admin")
	first := s.StartPasskeyLogin(from(0))
	*now = now.Add(time.Second)
	second := s.StartPasskeyLogin(from(1))
	*now = now.Add(time.Second)
	for i := range maxPasswordless - 2 {
		s.StartPasskeyLogin(from(i + 2))
	}
	if _, _, ok := s.PendingUser(first); !ok {
		t.Fatal("a sign-in went before the ceiling was reached")
	}
	s.StartPasskeyLogin(from(maxPasswordless))
	if _, _, ok := s.PendingUser(first); ok {
		t.Error("the oldest sign-in outlived the ceiling")
	}
	if _, _, ok := s.PendingUser(second); !ok {
		t.Error("more than the oldest went")
	}
	if _, _, ok := s.PendingUser(afterPassword); !ok {
		t.Error("a sign-in past the password went to make room")
	}
	held := 0
	for _, p := range s.mfa.pending {
		if p.passwordless {
			held++
		}
	}
	if held != maxPasswordless {
		t.Errorf("%d passwordless sign-ins held, want %d", held, maxPasswordless)
	}
}

// Finishing a sign-in forgives the address as a right password does.
func TestResolvingASignInForgivesTheAddress(t *testing.T) {
	t.Parallel()
	s, _ := withAccounts(t, "admin")
	const addr = "192.0.2.10"
	for range MaxFailures - 1 {
		s.limiter.failure(addr, "admin")
	}
	attempt, err := s.BeginPending(openPending(t, s, "admin"), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.Fail()
	if _, err := attempt.Resolve(""); err != nil {
		t.Fatal(err)
	}
	for range MaxFailures - 1 {
		s.limiter.failure(addr, "admin")
	}
	if s.Blocked(addr) {
		t.Error("failures from before the sign-in still count")
	}
	s.limiter.failure(addr, "admin")
	if !s.Blocked(addr) || s.Blocked("192.0.2.11") {
		t.Errorf("Blocked: %v for the address, %v for another", s.Blocked(addr), s.Blocked("192.0.2.11"))
	}
}

func TestLoginKeepsTheClient(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	if err := s.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	sess, err := s.LoginFrom("admin", goodPassword, Client{Address: "198.51.100.4", Agent: "Testbrowser/2.0"})
	if err != nil {
		t.Fatal(err)
	}
	if sess.Address != "198.51.100.4" || sess.Agent != "Testbrowser/2.0" {
		t.Errorf("LoginFrom kept %q, %q", sess.Address, sess.Agent)
	}
	sess, err = s.Login("admin", goodPassword, "198.51.100.5")
	if err != nil {
		t.Fatal(err)
	}
	if sess.Address != "198.51.100.5" || sess.Agent != "" {
		t.Errorf("Login kept %q, %q", sess.Address, sess.Agent)
	}
	if _, err := s.LoginFrom("admin", "wrong password here", Client{Address: "198.51.100.6"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("a wrong password: %v, want ErrInvalidCredentials", err)
	}
}

func TestBeginPendingCapsConcurrentAttemptsPerAddress(t *testing.T) {
	t.Parallel()
	bucketCounts := func(s *Service, addr string) (failures, inflight int) {
		s.limiter.mu.Lock()
		defer s.limiter.mu.Unlock()
		if b, ok := s.limiter.hits[limitKey(addr)]; ok {
			return b.failures, b.inflight
		}
		return 0, 0
	}

	t.Run("cap and resolve fifth", func(t *testing.T) {
		t.Parallel()
		s, _ := withAccounts(t, "admin")
		const addr = "192.0.2.21"
		token := openPending(t, s, "admin")

		const total = 12
		start := make(chan struct{})
		var mu sync.Mutex
		var held []*PendingAttempt
		limited := 0
		var wg sync.WaitGroup
		for range total {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				attempt, err := s.BeginPending(token, addr)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					held = append(held, attempt)
				case errors.Is(err, ErrRateLimited):
					limited++
				default:
					t.Errorf("BeginPending: %v", err)
				}
			}()
		}
		close(start)
		wg.Wait()

		if len(held) != MaxFailures || limited != total-MaxFailures {
			t.Fatalf("held=%d limited=%d, want %d and %d", len(held), limited, MaxFailures, total-MaxFailures)
		}
		for _, a := range held[:MaxFailures-1] {
			a.Fail()
		}
		if _, _, ok := s.PendingUser(token); !ok {
			t.Fatal("token dropped with one try left")
		}
		sess, err := held[MaxFailures-1].Resolve("Testbrowser/1.0")
		if err != nil || sess == nil {
			t.Fatalf("fifth attempt Resolve = %v, %v", sess, err)
		}
		held[MaxFailures-1].Fail()
		if f, in := bucketCounts(s, addr); f != 0 || in != 0 {
			t.Errorf("after resolve: failures=%d inflight=%d, want 0, 0", f, in)
		}
	})

	t.Run("all five fail drops account tokens", func(t *testing.T) {
		t.Parallel()
		s, _ := withAccounts(t, "admin")
		const addr = "192.0.2.22"
		first := openPending(t, s, "admin")
		second := openPending(t, s, "admin")
		held := make([]*PendingAttempt, 0, MaxFailures)
		for range MaxFailures {
			attempt, err := s.BeginPending(first, addr)
			if err != nil {
				t.Fatalf("BeginPending: %v", err)
			}
			held = append(held, attempt)
		}
		if _, err := s.BeginPending(second, addr); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("sixth attempt across second token: %v, want ErrRateLimited", err)
		}
		for _, a := range held {
			a.Fail()
		}
		if _, _, ok := s.PendingUser(first); ok {
			t.Error("first token survived fifth failure")
		}
		if _, _, ok := s.PendingUser(second); ok {
			t.Error("second token survived shut-out")
		}
		if f, in := bucketCounts(s, addr); f != MaxFailures || in != 0 {
			t.Errorf("after five failures: failures=%d inflight=%d, want %d, 0", f, in, MaxFailures)
		}
	})

	t.Run("second resolve refunds inflight", func(t *testing.T) {
		t.Parallel()
		s, _ := withAccounts(t, "admin")
		const addr = "192.0.2.23"
		token := openPending(t, s, "admin")
		a1, err := s.BeginPending(token, addr)
		if err != nil {
			t.Fatal(err)
		}
		a2, err := s.BeginPending(token, addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a1.Resolve(""); err != nil {
			t.Fatalf("first Resolve: %v", err)
		}
		a1.Fail()
		if _, err := a2.Resolve(""); !errors.Is(err, ErrPendingGone) {
			t.Errorf("second Resolve = %v, want ErrPendingGone", err)
		}
		a2.Fail()
		if f, in := bucketCounts(s, addr); f != 0 || in != 0 {
			t.Errorf("after losing race to first Resolve: failures=%d inflight=%d, want 0, 0", f, in)
		}
	})

	t.Run("panic commits reservation via defer", func(t *testing.T) {
		t.Parallel()
		s, _ := withAccounts(t, "admin")
		const addr = "192.0.2.24"
		token := openPending(t, s, "admin")
		func() {
			defer func() { _ = recover() }()
			attempt, err := s.BeginPending(token, addr)
			if err != nil {
				t.Fatalf("BeginPending: %v", err)
			}
			defer attempt.Fail()
			panic("boom")
		}()
		if f, in := bucketCounts(s, addr); f != 1 || in != 0 {
			t.Errorf("after panic: failures=%d inflight=%d, want 1, 0", f, in)
		}
	})

	t.Run("resolve after fail or cancel returns ErrPendingGone", func(t *testing.T) {
		t.Parallel()
		s, now := withAccounts(t, "admin")
		if err := s.EnableTOTP("admin", testSecret, *now); err != nil {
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
		const addr = "192.0.2.25"
		token := openPending(t, s, "admin")

		failed, err := s.BeginPending(token, addr)
		if err != nil {
			t.Fatal(err)
		}
		failed.Fail()
		if sess, err := failed.Resolve("Testbrowser/1.0"); !errors.Is(err, ErrPendingGone) || sess != nil {
			t.Errorf("Resolve after Fail = %v, %v; want nil, ErrPendingGone", sess, err)
		}
		if f, in := bucketCounts(s, addr); f != 1 || in != 0 {
			t.Errorf("after Resolve following Fail: failures=%d inflight=%d, want 1, 0", f, in)
		}
		if len(s.limiter.trusted) != 0 {
			t.Errorf("trusted = %v, want empty", s.limiter.trusted)
		}
		if n := len(s.sessions.list("admin")); n != 0 {
			t.Errorf("%d sessions for admin, want 0", n)
		}
		if _, _, ok := s.PendingUser(token); !ok {
			t.Error("Resolve after Fail spent the live pending token")
		}
		s.mfa.mu.Lock()
		step := s.mfa.pending[token]
		s.mfa.mu.Unlock()
		if step == nil {
			t.Fatal("the pending step is gone")
		}
		if stepFailures := step.failures; stepFailures != 1 {
			t.Errorf("pending step failures = %d, want 1", stepFailures)
		}

		cancelled, err := s.BeginPending(token, addr)
		if err != nil {
			t.Fatal(err)
		}
		cancelled.Cancel()
		if sess, err := cancelled.Resolve("Testbrowser/1.0"); !errors.Is(err, ErrPendingGone) || sess != nil {
			t.Errorf("Resolve after Cancel = %v, %v; want nil, ErrPendingGone", sess, err)
		}
		if f, in := bucketCounts(s, addr); f != 1 || in != 0 {
			t.Errorf("after Resolve following Cancel: failures=%d inflight=%d, want 1, 0", f, in)
		}
		if len(s.limiter.trusted) != 0 {
			t.Errorf("trusted after Cancel = %v, want empty", s.limiter.trusted)
		}

		pkTok := startPasskey(s, addr)
		pkCancelled, _, err := s.BeginPasskey(pkTok, addr)
		if err != nil {
			t.Fatal(err)
		}
		pkCancelled.Cancel()
		if sess, err := pkCancelled.ResolvePasskey("admin", handle, phone.ID, "Testbrowser/1.0"); !errors.Is(err, ErrPendingGone) || sess != nil {
			t.Errorf("ResolvePasskey after Cancel = %v, %v; want nil, ErrPendingGone", sess, err)
		}
		if _, _, ok := s.PendingUser(pkTok); !ok {
			t.Error("ResolvePasskey after Cancel spent the live passkey token")
		}

		pkFailed, _, err := s.BeginPasskey(startPasskey(s, addr), addr)
		if err != nil {
			t.Fatal(err)
		}
		pkFailed.Fail()
		if sess, err := pkFailed.ResolvePasskey("admin", handle, phone.ID, "Testbrowser/1.0"); !errors.Is(err, ErrPendingGone) || sess != nil {
			t.Errorf("ResolvePasskey after Fail = %v, %v; want nil, ErrPendingGone", sess, err)
		}
		if f, in := bucketCounts(s, addr); f != 2 || in != 0 {
			t.Errorf("after ResolvePasskey following Fail: failures=%d inflight=%d, want 2, 0", f, in)
		}
		if len(s.limiter.trusted) != 0 || len(s.sessions.list("admin")) != 0 {
			t.Errorf("trusted=%v sessions=%d, want none", s.limiter.trusted, len(s.sessions.list("admin")))
		}
	})
}

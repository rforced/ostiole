package auth

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

const (
	totpSecret   = "JBSWY3DPEHPK3PXP"
	newPassword  = "another correct horse"
	signInSource = "192.0.2.1"
)

// failSaveAt makes the writes of path fail from the moment a save reaches it:
// a directory takes the file's place, and a rename cannot replace one. A file
// that is not there yet is fine. seam is the store's beforeSave. mend puts
// back what the file held; reached says whether a save got that far.
func failSaveAt(t *testing.T, path string, seam *func()) (mend func(), reached func() bool) {
	t.Helper()
	var held []byte
	var existed, fired bool
	*seam = func() {
		fired = true
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			return
		}
		raw, err := os.ReadFile(path)
		switch {
		case err == nil:
			held, existed = raw, true
			if err := os.Remove(path); err != nil {
				t.Error(err)
			}
		case !errors.Is(err, os.ErrNotExist):
			t.Error(err)
			return
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Error(err)
		}
	}
	mend = func() {
		t.Helper()
		*seam = nil
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			return
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if existed {
			if err := os.WriteFile(path, held, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return mend, func() bool { return fired }
}

// usersText is the accounts in memory as text, so a snapshot shares nothing
// with the map it was taken from.
func usersText(t *testing.T, s *Service) string {
	t.Helper()
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, err := json.MarshalIndent(s.users, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func tokensText(t *testing.T, tk *Tokens) string {
	t.Helper()
	tk.mu.RLock()
	defer tk.mu.RUnlock()
	raw, err := json.MarshalIndent(tk.tokens, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func laptopKey() Passkey {
	return Passkey{ID: "key-one", Name: "laptop", PublicKey: "cHVibGlj", RPID: "router.example.com", Transports: []string{"usb"}}
}

// withApp gives watcher an authenticator app, which a passkey needs first.
func withApp(t *testing.T, s *Service) {
	t.Helper()
	must(t, s.EnableTOTP("watcher", totpSecret, time.Time{}))
}

// withKey gives watcher an app and a passkey.
func withKey(t *testing.T, s *Service) {
	t.Helper()
	withApp(t, s)
	must(t, s.AddPasskey("watcher", laptopKey()))
}

// A write whose save fails changes nothing: the accounts read as they did, the
// sessions live, the passwords as before, and the file once mended says the
// same.
func TestAFailedSaveLeavesTheAccountsAsTheyWere(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	rows := []struct {
		name string
		// bare starts with no account at all.
		bare    bool
		arrange func(t *testing.T, s *Service)
		act     func(s *Service) error
		check   func(t *testing.T, s *Service)
		// guard rows were rolled back before this change.
		guard bool
	}{
		{name: "Setup", bare: true,
			act: func(s *Service) error { return s.Setup("admin", goodPassword) },
			check: func(t *testing.T, s *Service) {
				if !s.NeedsSetup() {
					t.Error("a first setup that failed left an account")
				}
			}},
		{name: "CreateUser",
			act: func(s *Service) error { return s.CreateUser("newbie", goodPassword, RoleViewer) },
			check: func(t *testing.T, s *Service) {
				if _, ok := s.Account("newbie"); ok {
					t.Error("the account was left behind")
				}
			}},
		{name: "SetPassword",
			act: func(s *Service) error { return s.SetPassword("watcher", newPassword) }},
		{name: "ResetOrCreateAdmin of an account",
			act: func(s *Service) error { _, err := s.ResetOrCreateAdmin("watcher", newPassword); return err }},
		{name: "ResetOrCreateAdmin that creates",
			act: func(s *Service) error { _, err := s.ResetOrCreateAdmin("rescue", newPassword); return err },
			check: func(t *testing.T, s *Service) {
				if _, ok := s.Account("rescue"); ok {
					t.Error("the account was left behind")
				}
			}},
		{name: "ChangePassword",
			act: func(s *Service) error {
				asker, err := s.SignIn("watcher")
				if err != nil {
					return err
				}
				_, err = s.ChangePassword("watcher", asker.ID, goodPassword, newPassword, Client{Address: signInSource})
				return err
			}},
		{name: "SetRole promote",
			act: func(s *Service) error { return s.SetRole("watcher", RoleAdmin) }},
		{name: "SetRole demote with two administrators",
			arrange: func(t *testing.T, s *Service) { must(t, s.SetRole("watcher", RoleAdmin)) },
			act:     func(s *Service) error { return s.SetRole("watcher", RoleViewer) },
			check: func(t *testing.T, s *Service) {
				s.mu.RLock()
				defer s.mu.RUnlock()
				if n := s.countAdmins(); n != 2 {
					t.Errorf("%d administrators, want 2", n)
				}
			}},
		{name: "EnableTOTP",
			act: func(s *Service) error { return s.EnableTOTP("watcher", totpSecret, at) }},
		{name: "ConfirmTOTP",
			act: func(s *Service) error { return s.ConfirmTOTP("watcher", totpSecret, 5, at) }},
		{name: "UserID",
			act: func(s *Service) error { _, err := s.UserID("watcher"); return err }},
		{name: "UseTOTPStep",
			arrange: withApp,
			act:     func(s *Service) error { return s.UseTOTPStep("watcher", totpSecret, 7) }},
		{name: "AddPasskey",
			arrange: withApp,
			act:     func(s *Service) error { return s.AddPasskey("watcher", laptopKey()) }},
		{name: "RemovePasskey",
			arrange: withKey,
			act:     func(s *Service) error { return s.RemovePasskey("watcher", "key-one") }},
		{name: "RenamePasskey",
			arrange: withKey,
			act:     func(s *Service) error { return s.RenamePasskey("watcher", "key-one", "desk") }},
		{name: "PasskeyUsed",
			arrange: withKey,
			act:     func(s *Service) error { return s.PasskeyUsed("watcher", "key-one", 9, at) }},
		{name: "ClearMFA",
			arrange: withKey,
			act:     func(s *Service) error { return s.ClearMFA("watcher") }},
		{name: "Restore",
			act: func(s *Service) error { return s.Restore(s.Users()[:1]) }},
		{name: "Rename (guard)", guard: true,
			act: func(s *Service) error { return s.Rename("watcher", "observer") }},
		{name: "DeleteUser (guard)", guard: true,
			act: func(s *Service) error { return s.DeleteUser("watcher") }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s, _ := newService(t)
			if !row.bare {
				must(t, s.Setup("admin", goodPassword))
				must(t, s.CreateUser("watcher", goodPassword, RoleViewer))
			}
			if row.arrange != nil {
				row.arrange(t, s)
			}
			names := s.Usernames()
			sessions := map[string]string{}
			for _, name := range names {
				sess, err := s.Login(name, goodPassword, signInSource)
				must(t, err)
				sessions[name] = sess.ID
			}
			before := usersText(t, s)

			mend, reached := failSaveAt(t, s.path, &s.beforeSave)
			err := row.act(s)
			if !reached() {
				t.Fatal("the call never reached its save")
			}
			if err == nil {
				t.Error("the call answered nil though the file could not be written")
			}
			verify := func(when string) {
				t.Helper()
				s.refresh()
				if got := usersText(t, s); got != before {
					t.Errorf("%s: the accounts changed\n got %s\nwant %s", when, got, before)
				}
				for name, id := range sessions {
					if _, ok := s.Session(id); !ok {
						t.Errorf("%s: the session of %s ended", when, name)
					}
				}
				for _, name := range names {
					if err := s.Authenticate(name, goodPassword, signInSource); err != nil {
						t.Errorf("%s: the old password of %s is refused: %v", when, name, err)
					}
				}
				if row.check != nil {
					row.check(t, s)
				}
			}
			verify("after the failed save")
			mend()
			verify("after the file is back")
		})
	}
}

// tokenRows share one set of tokens: kept (watcher's, which each row aims at),
// other (admin's) and legacy (made before owners, by watcher).
func TestAFailedSaveLeavesTheTokensAsTheyWere(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name string
		act  func(tk *Tokens, secrets map[string]string) error
		// unused leaves the tokens never used, so the call is the first use.
		unused  bool
		wantErr bool
	}{
		{name: "Delete", wantErr: true,
			act: func(tk *Tokens, _ map[string]string) error { return tk.Delete("kept") }},
		{name: "DeleteOf", wantErr: true,
			act: func(tk *Tokens, _ map[string]string) error { return tk.DeleteOf("watcher", "kept") }},
		{name: "DeleteOwned", wantErr: true,
			act: func(tk *Tokens, _ map[string]string) error { return tk.DeleteOwned("watcher") }},
		{name: "Rename", wantErr: true,
			act: func(tk *Tokens, _ map[string]string) error { return tk.Rename("watcher", "observer") }},
		{name: "Adopt", wantErr: true,
			act: func(tk *Tokens, _ map[string]string) error { return tk.Adopt(func(string) bool { return true }) }},
		{name: "recordUse", unused: true,
			act: func(tk *Tokens, secrets map[string]string) error {
				_, err := tk.Authenticate(secrets["kept"])
				return err
			}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			tk, err := NewTokens(dir)
			must(t, err)
			now := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
			tk.now = func() time.Time { return now }
			secrets := map[string]string{}
			for _, m := range []struct{ name, createdBy, owner string }{
				{"kept", "admin", "watcher"}, {"other", "admin", "admin"}, {"legacy", "watcher", ""},
			} {
				_, secret, err := tk.Create(m.name, RoleViewer, 0, m.createdBy, m.owner, Limits{})
				must(t, err)
				secrets[m.name] = secret
			}
			if !row.unused {
				for _, secret := range secrets {
					_, err := tk.Authenticate(secret)
					must(t, err)
				}
			}
			before, listed := tokensText(t, tk), tk.List()

			mend, reached := failSaveAt(t, tk.path, &tk.beforeSave)
			err = row.act(tk, secrets)
			if !reached() {
				t.Fatal("the call never reached its save")
			}
			if row.wantErr && err == nil {
				t.Error("the call answered nil though the file could not be written")
			}
			verify := func(when string) {
				t.Helper()
				tk.refresh()
				if got := tokensText(t, tk); got != before {
					t.Errorf("%s: the tokens changed\n got %s\nwant %s", when, got, before)
				}
				got, want := tk.List(), listed
				if a, b := mustJSON(t, got), mustJSON(t, want); a != b {
					t.Errorf("%s: List changed\n got %s\nwant %s", when, a, b)
				}
				for name, secret := range secrets {
					if _, err := tk.Authenticate(secret); err != nil {
						t.Errorf("%s: %s no longer authenticates: %v", when, name, err)
					}
				}
			}
			verify("after the failed save")
			mend()
			verify("after the file is back")
		})
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// A patch that replaces a token it was not given the old entry of still puts
// that entry back when the save fails, and deletes one that was not there.
func TestPatchLockedPutsBackWhatItFound(t *testing.T) {
	t.Parallel()
	tk, err := NewTokens(t.TempDir())
	must(t, err)
	tok, _, err := tk.Create("kept", RoleViewer, 0, "admin", "watcher", Limits{})
	must(t, err)
	before := tokensText(t, tk)

	_, _ = failSaveAt(t, tk.path, &tk.beforeSave)
	edited := tok
	edited.Owner = "observer"
	tk.mu.Lock()
	err = tk.patchLocked(nil, map[string]Token{tok.ID: edited, "ffffffff": {ID: "ffffffff", Name: "fresh"}})
	tk.mu.Unlock()
	if err == nil {
		t.Fatal("the save did not fail")
	}
	if got := tokensText(t, tk); got != before {
		t.Errorf("the tokens changed\n got %s\nwant %s", got, before)
	}
}

// Setting an app up ends the account's open sign-in steps only once its save
// worked: a refused setup changes nothing, steps included.
func TestAFailedAppSetupKeepsTheOpenSteps(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	must(t, s.Setup("admin", goodPassword))
	must(t, s.CreateUser("watcher", goodPassword, RoleViewer))
	pending := openPending(t, s, "watcher")

	mend, reached := failSaveAt(t, s.path, &s.beforeSave)
	if err := s.ConfirmTOTP("watcher", totpSecret, 5, time.Time{}); err == nil {
		t.Error("the setup answered nil though the file could not be written")
	}
	if !reached() {
		t.Fatal("the setup never reached its save")
	}
	if _, _, ok := s.PendingUser(pending); !ok {
		t.Error("a setup that failed ended the account's open step")
	}
	mend()
	must(t, s.ConfirmTOTP("watcher", totpSecret, 5, time.Time{}))
	if _, _, ok := s.PendingUser(pending); ok {
		t.Error("a setup that worked left the open step")
	}
}

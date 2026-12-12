package auth

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/atomicfile"
)

// brokenFile is a way for users.json to be unreadable. A directory in its
// place gives a read error that root cannot get round, where a mode of 000
// would not stop it.
var brokenFile = []struct {
	name   string
	mangle func(t *testing.T, path string)
	// intact says what is still true of the file after a refused write.
	intact func(t *testing.T, path string, raw []byte)
}{
	{"does not parse",
		func(t *testing.T, path string) {
			if err := atomicfile.Write(path, []byte("{\"users\": [oops"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		func(t *testing.T, path string, raw []byte) {
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, raw) {
				t.Errorf("the broken file was written over: %q, %v", got, err)
			}
		}},
	{"cannot be read",
		func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		func(t *testing.T, path string, _ []byte) {
			if info, err := os.Stat(path); err != nil || !info.IsDir() {
				t.Errorf("the file in its place was replaced: %v, %v", info, err)
			}
		}},
}

// While users.json cannot be read, the accounts in memory may be older than
// it. Every account write refuses and saves nothing, and sign-ins go on from
// memory.
func TestAccountWritesRefuseWhileTheFileCannotBeRead(t *testing.T) {
	t.Parallel()
	writers := []struct {
		name string
		call func(s *Service) error
	}{
		{"CreateUser", func(s *Service) error { return s.CreateUser("carol", goodPassword, RoleViewer) }},
		{"SetRole", func(s *Service) error { return s.SetRole("bob", RoleViewer) }},
		{"Rename", func(s *Service) error { return s.Rename("bob", "robert") }},
		{"DeleteUser", func(s *Service) error { return s.DeleteUser("bob") }},
		{"SetPassword", func(s *Service) error { return s.SetPassword("bob", "another good password") }},
		{"Restore", func(s *Service) error { return s.Restore([]User{{Username: "root", Hash: "x"}}) }},
		{"EnableTOTP", func(s *Service) error { return s.EnableTOTP("bob", testSecret, s.now()) }},
	}
	for _, way := range brokenFile {
		for _, w := range writers {
			t.Run(way.name+"/"+w.name, func(t *testing.T) {
				t.Parallel()
				s, _ := newService(t)
				if err := s.Setup("admin", goodPassword); err != nil {
					t.Fatal(err)
				}
				if err := s.CreateUser("bob", goodPassword, RoleOperator); err != nil {
					t.Fatal(err)
				}
				sess, err := s.SignIn("bob")
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(s.Dir(), UsersFile)
				good, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				way.mangle(t, path)
				raw, _ := os.ReadFile(path)

				err = w.call(s)
				if !errors.Is(err, ErrStoreUnreadable) {
					t.Fatalf("= %v, want ErrStoreUnreadable", err)
				}
				if !strings.Contains(err.Error(), UsersFile) {
					t.Errorf("the error does not name the file: %v", err)
				}
				way.intact(t, path, raw)
				s.mu.RLock()
				names := len(s.users)
				s.mu.RUnlock()
				if names != 2 {
					t.Errorf("%d accounts in memory, want 2", names)
				}

				if _, ok := s.Session(sess.ID); !ok {
					t.Error("a session was refused from memory")
				}
				if _, err := s.Login("bob", goodPassword, "192.0.2.77"); err != nil {
					t.Errorf("a sign-in was refused from memory: %v", err)
				}

				// Mended, the same write goes through.
				if err := os.RemoveAll(path); err != nil {
					t.Fatal(err)
				}
				if err := atomicfile.Write(path, good, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := s.CreateUser("carol", goodPassword, RoleViewer); err != nil {
					t.Errorf("after the file was mended: %v", err)
				}
			})
		}
	}
}

// Turning an authenticator app on spends the code that proved it in the same
// write: with two writes, a failure between them leaves the app on and the
// code live.
func TestConfirmTOTPSpendsItsCodeInTheSameWrite(t *testing.T) {
	t.Parallel()
	s, now := newService(t)
	if err := s.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	const step = 100
	// Every write reloads the file under its lock, so the reloads count the
	// writes.
	writes := 0
	s.beforeApply = func() { writes++ }
	if err := s.ConfirmTOTP("admin", testSecret, step, *now); err != nil {
		t.Fatal(err)
	}
	if writes != 1 {
		t.Errorf("%d writes, want 1", writes)
	}
	s.beforeApply = nil
	fresh, err := NewService(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if secret, ok := fresh.TOTPSecret("admin"); !ok || secret != testSecret {
		t.Errorf("the saved app = %q, %v", secret, ok)
	}
	if err := fresh.UseTOTPStep("admin", testSecret, step); !errors.Is(err, ErrCodeUsed) {
		t.Errorf("the code that proved the setup: %v, want ErrCodeUsed", err)
	}
	if err := fresh.UseTOTPStep("admin", testSecret, step+1); err != nil {
		t.Errorf("the next code: %v", err)
	}
	if err := s.ConfirmTOTP("ghost", testSecret, step, *now); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("for an account that is not there: %v", err)
	}
	if err := s.ConfirmTOTP("admin", "not base32!", step, *now); err == nil {
		t.Error("a secret that is not base32 was accepted")
	}
}

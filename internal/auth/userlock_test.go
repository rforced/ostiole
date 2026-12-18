package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/atomicfile"
)

// holdUsersLock takes the lock file the way another process would, and
// returns what lets it go.
func holdUsersLock(t *testing.T, dir string) (release func()) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, ".users.lock"), os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	release = sync.OnceFunc(func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	})
	t.Cleanup(release)
	return release
}

func TestLockFileReleasesWithInheritedFD(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	release, err := lockFile(dir, usersLockFile)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	dupOpenFD(t, filepath.Join(dir, usersLockFile))

	release()
	f, err := os.OpenFile(filepath.Join(dir, usersLockFile), os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("re-locking users file while duplicated fd is open failed: %v", err)
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

// addByHand puts an account into the users file the way an outside edit
// would, without asking the service.
func addByHand(t *testing.T, dir, name string) {
	t.Helper()
	path := filepath.Join(dir, UsersFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f usersFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	f.Users = append(f.Users, User{Username: name, Hash: f.Users[0].Hash, Role: RoleViewer})
	raw, err = json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicfile.Write(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAccountWritersWaitForTheFileLock(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		call func(s *Service) error
		// replaces is set for a call that makes the file what it says,
		// whatever was in it.
		replaces bool
		check    func(t *testing.T, fresh *Service)
	}{
		{name: "SetRole", call: func(s *Service) error { return s.SetRole("alice", RoleViewer) },
			check: func(t *testing.T, fresh *Service) {
				if got := fresh.Role("alice"); got != RoleViewer {
					t.Errorf("role of alice = %q, want %q", got, RoleViewer)
				}
			}},
		{name: "Rename", call: func(s *Service) error { return s.Rename("alice", "alicia") },
			check: func(t *testing.T, fresh *Service) {
				if _, ok := fresh.Account("alicia"); !ok {
					t.Error("alicia is missing")
				}
				if _, ok := fresh.Account("alice"); ok {
					t.Error("alice is still there")
				}
			}},
		{name: "DeleteUser", call: func(s *Service) error { return s.DeleteUser("alice") },
			check: func(t *testing.T, fresh *Service) {
				if _, ok := fresh.Account("alice"); ok {
					t.Error("alice is still there")
				}
			}},
		{name: "Restore", replaces: true,
			call: func(s *Service) error {
				admin := s.Users()[0]
				other := admin
				other.Username = "restored"
				return s.Restore([]User{admin, other})
			},
			check: func(t *testing.T, fresh *Service) {
				if got := fresh.Usernames(); len(got) != 2 || got[0] != "admin" || got[1] != "restored" {
					t.Errorf("accounts after the restore = %v", got)
				}
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			s, err := NewService(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Setup("admin", goodPassword); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateUser("alice", goodPassword, RoleOperator); err != nil {
				t.Fatal(err)
			}

			release := holdUsersLock(t, dir)
			done := make(chan error, 1)
			go func() { done <- tc.call(s) }()
			select {
			case err := <-done:
				t.Fatalf("returned while another process held the lock: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			addByHand(t, dir, "handmade")
			release()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the call never returned after the lock was let go")
			}

			fresh, err := NewService(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := fresh.Account("handmade"); ok == tc.replaces {
				t.Errorf("the account added by hand is there = %v, want %v", ok, !tc.replaces)
			}
			tc.check(t, fresh)
		})
	}
}

package auth

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// padAccounts makes s hold n more accounts than it has, so each reload's
// read and parse take long enough to be caught in the act.
func padAccounts(t *testing.T, s *Service, n int) {
	t.Helper()
	me := s.Users()[0]
	users := []User{me}
	for i := range n {
		u := me
		u.Username = fmt.Sprintf("pad-%03d", i)
		users = append(users, u)
	}
	if err := s.Restore(users); err != nil {
		t.Fatal(err)
	}
}

// reloadWhile forces a reload of s and runs act in a goroutine from inside
// it, between its read of the file and its apply, then waits for act to
// end. A reload that holds the store's lock over that window blocks act for
// the 100 ms the seam waits; one that does not lets act finish.
func reloadWhile(t *testing.T, s *Service, act func()) {
	t.Helper()
	info, err := os.Stat(s.path)
	if err != nil {
		t.Fatal(err)
	}
	earlier := info.ModTime().Add(-time.Hour)
	if err := os.Chtimes(s.path, earlier, earlier); err != nil {
		t.Fatal(err)
	}
	var fired atomic.Bool
	done := make(chan struct{})
	s.beforeApply = func() {
		if !fired.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer close(done)
			act()
		}()
		select {
		case <-done:
		case <-time.After(100 * time.Millisecond):
		}
	}
	s.refresh()
	if !fired.Load() {
		t.Fatal("the reload never reached the seam")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the call started from the seam never returned")
	}
}

func TestReloadsNeverUndoSaves(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Setup("busy", goodPassword); err != nil {
		t.Fatal(err)
	}
	const pad = 80
	padAccounts(t, s, pad)
	busy, err := s.SignIn("busy")
	if err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var busyRefused atomic.Int64
	for range min(4, runtime.GOMAXPROCS(0)) {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, ok := s.Session(busy.ID); !ok {
					busyRefused.Add(1)
				}
			}
		})
	}

	const rounds = 20
	var failed []string
	for i := range rounds {
		name := fmt.Sprintf("new-%02d", i)
		if err := s.CreateUser(name, goodPassword, RoleOperator); err != nil {
			failed = append(failed, fmt.Sprintf("%s: create: %v", name, err))
			continue
		}
		sess, err := s.SignIn(name)
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: sign in: %v", name, err))
			continue
		}
		if _, ok := s.Session(sess.ID); !ok {
			failed = append(failed, name+": session refused")
		}
	}
	close(stop)
	wg.Wait()
	if len(failed) > 0 || busyRefused.Load() > 0 {
		t.Errorf("%d of %d rounds failed, busy session refused %d times: %v", len(failed), rounds, busyRefused.Load(), failed)
	}

	fresh, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if n, want := len(fresh.Users()), 1+pad+rounds; n != want {
		t.Errorf("%d accounts on disk, want %d", n, want)
	}
}

func TestReloadKeepsAnAccountMadeDuringIt(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	if err := s.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	var sess *Session
	var errs [2]error
	reloadWhile(t, s, func() {
		errs[0] = s.CreateUser("newbie", goodPassword, RoleOperator)
		if errs[0] == nil {
			sess, errs[1] = s.SignIn("newbie")
		}
	})
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("create: %v, sign in: %v", errs[0], errs[1])
	}
	s.mu.RLock()
	_, known := s.users["newbie"]
	s.mu.RUnlock()
	if !known {
		t.Error("the account made during the reload is gone from memory")
	}
	if _, ok := s.Session(sess.ID); !ok {
		t.Error("the new account's session was refused")
	}
}

func TestReloadKeepsAPasswordChangedDuringIt(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	if err := s.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser("alice", goodPassword, RoleOperator); err != nil {
		t.Fatal(err)
	}
	const next = "the password after it"
	var sess *Session
	var errs [2]error
	reloadWhile(t, s, func() {
		errs[0] = s.SetPassword("alice", next)
		if errs[0] == nil {
			sess, errs[1] = s.SignIn("alice")
		}
	})
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("set password: %v, sign in: %v", errs[0], errs[1])
	}
	s.mu.RLock()
	hash := s.users["alice"].Hash
	s.mu.RUnlock()
	if ok, _ := VerifyPassword(hash, next); !ok {
		t.Error("the hash in memory is not the one set during the reload")
	}
	if _, ok := s.Session(sess.ID); !ok {
		t.Error("the session made after the password change was refused")
	}
}

func TestReloadKeepsARoleChangedDuringIt(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	if err := s.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser("alice", goodPassword, RoleOperator); err != nil {
		t.Fatal(err)
	}
	var err error
	reloadWhile(t, s, func() { err = s.SetRole("alice", RoleViewer) })
	if err != nil {
		t.Fatal(err)
	}
	s.mu.RLock()
	got := s.users["alice"].RoleOf()
	s.mu.RUnlock()
	if got != RoleViewer {
		t.Errorf("role in memory = %q after the demotion made during the reload, want %q", got, RoleViewer)
	}
}

package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/atomicfile"
)

// holdTokensLock takes the lock file the way another process would, and
// returns what lets it go.
func holdTokensLock(t *testing.T, dir string) (release func()) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, ".tokens.lock"), os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	var released bool
	release = func() {
		if !released {
			released = true
			_ = f.Close()
		}
	}
	t.Cleanup(release)
	return release
}

// addTokenByHand puts a token into the tokens file the way an outside edit
// would, without asking the store.
func addTokenByHand(t *testing.T, dir, name, owner string) {
	t.Helper()
	path := filepath.Join(dir, TokensFile)
	var f tokensFile
	if err := json.Unmarshal(bytesOf(t, path), &f); err != nil {
		t.Fatal(err)
	}
	f.Tokens = append(f.Tokens, Token{ID: "hand0001", Name: name, Owner: owner, Role: RoleViewer, Hash: hashToken(name), CreatedAt: time.Now().UTC().Truncate(time.Second)})
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicfile.Write(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// bytesOf reads a file whole, for a check that nothing wrote it.
func bytesOf(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// authenticateInTime fails the test when Authenticate waits, as a request
// must never wait on another process.
func authenticateInTime(t *testing.T, tk *Tokens, secret string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := tk.Authenticate(secret)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("Authenticate did not return")
		return nil
	}
}

func tokenNamed(list []Token, name string) (Token, bool) {
	for _, tok := range list {
		if tok.Name == name {
			return tok, true
		}
	}
	return Token{}, false
}

func TestTokenWritersWaitForTheFileLock(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		call  func(tk *Tokens) error
		check func(t *testing.T, list []Token)
	}{
		{name: "Create",
			call: func(tk *Tokens) error {
				_, _, err := tk.Create("made", RoleViewer, 0, "", "", Limits{})
				return err
			},
			check: func(t *testing.T, list []Token) {
				if _, ok := tokenNamed(list, "made"); !ok {
					t.Error("the new token is missing")
				}
			}},
		{name: "Delete", call: func(tk *Tokens) error { return tk.Delete("victim") },
			check: func(t *testing.T, list []Token) {
				if _, ok := tokenNamed(list, "victim"); ok {
					t.Error("the token is still there")
				}
			}},
		{name: "DeleteOf", call: func(tk *Tokens) error { return tk.DeleteOf("mira", "victim") },
			check: func(t *testing.T, list []Token) {
				if _, ok := tokenNamed(list, "victim"); ok {
					t.Error("the token is still there")
				}
			}},
		{name: "DeleteOwned", call: func(tk *Tokens) error { return tk.DeleteOwned("mira") },
			check: func(t *testing.T, list []Token) {
				if _, ok := tokenNamed(list, "victim"); ok {
					t.Error("the token is still there")
				}
			}},
		{name: "Rename", call: func(tk *Tokens) error { return tk.Rename("mira", "miri") },
			check: func(t *testing.T, list []Token) {
				if tok, _ := tokenNamed(list, "victim"); tok.Owner != "miri" {
					t.Errorf("the owner is %q, want miri", tok.Owner)
				}
			}},
		{name: "Adopt", call: func(tk *Tokens) error { return tk.Adopt(func(name string) bool { return name == "otto" }) },
			check: func(t *testing.T, list []Token) {
				if tok, _ := tokenNamed(list, "orphan"); tok.Owner != "otto" {
					t.Errorf("the owner is %q, want otto", tok.Owner)
				}
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tk := tokens(t)
			dir := filepath.Dir(tk.path)
			if _, _, err := tk.Create("victim", RoleViewer, 0, "mira", "mira", Limits{}); err != nil {
				t.Fatal(err)
			}
			if _, _, err := tk.Create("orphan", RoleViewer, 0, "otto", "", Limits{}); err != nil {
				t.Fatal(err)
			}

			release := holdTokensLock(t, dir)
			done := make(chan error, 1)
			go func() { done <- tc.call(tk) }()
			select {
			case err := <-done:
				t.Fatalf("returned while another process held the lock: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			addTokenByHand(t, dir, "handmade", "")
			release()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the call never returned after the lock was let go")
			}

			fresh, err := NewTokens(dir)
			if err != nil {
				t.Fatal(err)
			}
			list := fresh.List()
			if _, ok := tokenNamed(list, "handmade"); !ok {
				t.Error("the token added by hand is gone")
			}
			tc.check(t, list)
		})
	}

	t.Run("Adopt with nothing to adopt", func(t *testing.T) {
		t.Parallel()
		tk := tokens(t)
		if _, _, err := tk.Create("kept", RoleViewer, 0, "otto", "otto", Limits{}); err != nil {
			t.Fatal(err)
		}
		holdTokensLock(t, filepath.Dir(tk.path))
		done := make(chan error, 1)
		go func() { done <- tk.Adopt(func(string) bool { return true }) }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Adopt waited for the lock with nothing to change")
		}
	})
}

// A token another process adds under the lock is the owner's like any other:
// DeleteOwned and Rename wait for the lock even when memory has no token of
// that owner, and act on what they find after it.
func TestOwnerWritersWaitEvenWhenMemoryHasNothingToChange(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		call  func(tk *Tokens) error
		check func(t *testing.T, got Token, found bool)
	}{
		{"DeleteOwned", func(tk *Tokens) error { return tk.DeleteOwned("mira") },
			func(t *testing.T, _ Token, found bool) {
				if found {
					t.Error("the token another process added for the owner is still there")
				}
			}},
		{"Rename", func(tk *Tokens) error { return tk.Rename("mira", "miri") },
			func(t *testing.T, got Token, found bool) {
				if !found || got.Owner != "miri" {
					t.Errorf("the token another process added has owner %q (found %v), want miri", got.Owner, found)
				}
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tk := tokens(t)
			dir := filepath.Dir(tk.path)
			if _, _, err := tk.Create("unrelated", RoleViewer, 0, "otto", "otto", Limits{}); err != nil {
				t.Fatal(err)
			}

			release := holdTokensLock(t, dir)
			done := make(chan error, 1)
			go func() { done <- tc.call(tk) }()
			select {
			case err := <-done:
				t.Fatalf("returned while another process held the lock: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			addTokenByHand(t, dir, "handmade", "mira")
			release()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the call never returned after the lock was let go")
			}

			fresh, err := NewTokens(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, found := tokenNamed(fresh.List(), "handmade")
			tc.check(t, got, found)
			if _, ok := tokenNamed(fresh.List(), "unrelated"); !ok {
				t.Error("an unrelated token is gone")
			}
		})
	}
}

func TestTheLastUsedWriteNeverWaitsForAnotherProcess(t *testing.T) {
	t.Parallel()

	t.Run("a busy lock skips the write", func(t *testing.T) {
		t.Parallel()
		tk := tokens(t)
		dir := filepath.Dir(tk.path)
		at := time.Now()
		tk.now = func() time.Time { return at }
		_, secret, err := tk.Create("scraper", RoleViewer, 0, "", "", Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tk.Authenticate(secret); err != nil {
			t.Fatal(err)
		}
		written := bytesOf(t, tk.path)

		at = at.Add(2 * time.Minute)
		release := holdTokensLock(t, dir)
		if err := authenticateInTime(t, tk, secret); err != nil {
			t.Errorf("Authenticate with the lock busy: %v", err)
		}
		if !bytes.Equal(bytesOf(t, tk.path), written) {
			t.Error("the last-used time was written while another process held the lock")
		}

		release()
		if err := authenticateInTime(t, tk, secret); err != nil {
			t.Errorf("Authenticate after the lock was let go: %v", err)
		}
		fresh, err := NewTokens(dir)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := tokenNamed(fresh.List(), "scraper")
		if want := at.UTC().Truncate(time.Second); got.LastUsedAt == nil || !got.LastUsedAt.Equal(want) {
			t.Errorf("last used on disk = %v, want %v", got.LastUsedAt, want)
		}
	})

	t.Run("a revoke between the check and the write wins", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		first, err := NewTokens(dir)
		if err != nil {
			t.Fatal(err)
		}
		at := time.Now()
		first.now = func() time.Time { return at }
		_, secret, err := first.Create("scraper", RoleViewer, 0, "", "", Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := first.Authenticate(secret); err != nil {
			t.Fatal(err)
		}
		cli, err := NewTokens(dir)
		if err != nil {
			t.Fatal(err)
		}

		at = at.Add(2 * time.Minute)
		info, err := os.Stat(first.path)
		if err != nil {
			t.Fatal(err)
		}
		earlier := info.ModTime().Add(-time.Hour)
		if err := os.Chtimes(first.path, earlier, earlier); err != nil {
			t.Fatal(err)
		}
		var fired atomic.Bool
		var revoked []byte
		first.beforeApply = func() {
			if !fired.CompareAndSwap(false, true) {
				return
			}
			if err := cli.Delete("scraper"); err != nil {
				t.Error(err)
			}
			revoked = bytesOf(t, first.path)
		}
		err = authenticateInTime(t, first, secret)
		if !fired.Load() {
			t.Fatal("the reload never reached the seam")
		}
		if !errors.Is(err, ErrInvalidToken) {
			t.Errorf("Authenticate = %v, want %v", err, ErrInvalidToken)
		}
		if !bytes.Equal(bytesOf(t, first.path), revoked) {
			t.Error("the last-used write put the revoked token back")
		}
		fresh, err := NewTokens(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fresh.Authenticate(secret); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("a fresh store gives %v for the revoked token, want %v", err, ErrInvalidToken)
		}
	})

	t.Run("a hand edit that will not parse is left alone", func(t *testing.T) {
		t.Parallel()
		tk := tokens(t)
		at := time.Now()
		tk.now = func() time.Time { return at }
		_, secret, err := tk.Create("scraper", RoleViewer, 0, "", "", Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tk.Authenticate(secret); err != nil {
			t.Fatal(err)
		}
		broken := []byte("{\"tokens\": [\n")
		if err := os.WriteFile(tk.path, broken, 0o600); err != nil {
			t.Fatal(err)
		}

		at = at.Add(2 * time.Minute)
		if err := authenticateInTime(t, tk, secret); err != nil {
			t.Errorf("Authenticate with a broken file: %v", err)
		}
		if !bytes.Equal(bytesOf(t, tk.path), broken) {
			t.Error("a request overwrote the hand-edited file")
		}
	})
}

package auth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// padTokens makes tk hold n more tokens than it has, so each reload's read
// and parse take long enough to be caught in the act.
func padTokens(t *testing.T, tk *Tokens, n int) {
	t.Helper()
	tk.mu.Lock()
	defer tk.mu.Unlock()
	at := time.Now().UTC().Truncate(time.Second)
	for i := range n {
		id := fmt.Sprintf("pad%05d", i)
		tk.tokens[id] = Token{ID: id, Name: "pad-" + id, Role: RoleViewer, Hash: hashToken(id), CreatedAt: at}
	}
	if err := tk.save(); err != nil {
		t.Fatal(err)
	}
}

// reloadTokensWhile forces a reload of tk and runs act in a goroutine from
// inside it, between its read of the file and its apply, then waits for act
// to end. A reload that holds the store's lock over that window blocks act
// for the 100 ms the seam waits; one that does not lets act finish.
func reloadTokensWhile(t *testing.T, tk *Tokens, act func()) {
	t.Helper()
	info, err := os.Stat(tk.path)
	if err != nil {
		t.Fatal(err)
	}
	earlier := info.ModTime().Add(-time.Hour)
	if err := os.Chtimes(tk.path, earlier, earlier); err != nil {
		t.Fatal(err)
	}
	var fired atomic.Bool
	done := make(chan struct{})
	tk.beforeApply = func() {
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
	tk.refresh()
	if !fired.Load() {
		t.Fatal("the reload never reached the seam")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the call started from the seam never returned")
	}
}

func TestTokenReloadsNeverUndoSaves(t *testing.T) {
	t.Parallel()
	tk := tokens(t)
	dir := filepath.Dir(tk.path)
	_, busy, err := tk.Create("busy", RoleViewer, 0, "", "", Limits{})
	if err != nil {
		t.Fatal(err)
	}
	padTokens(t, tk, 80)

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
				if _, err := tk.Authenticate(busy); err != nil {
					busyRefused.Add(1)
				}
			}
		})
	}

	const rounds = 30
	var failed []string
	kept := map[string]string{}
	var revoked []string
	for i := range rounds {
		name := fmt.Sprintf("new-%03d", i)
		_, secret, err := tk.Create(name, RoleViewer, 0, "", "", Limits{})
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: create: %v", name, err))
			continue
		}
		if _, err := tk.Authenticate(secret); err != nil {
			failed = append(failed, fmt.Sprintf("%s: authenticate: %v", name, err))
		}
		if i%2 == 0 {
			kept[name] = secret
			continue
		}
		if err := tk.Delete(name); err != nil {
			failed = append(failed, fmt.Sprintf("%s: delete: %v", name, err))
		}
		if _, err := tk.Authenticate(secret); !errors.Is(err, ErrInvalidToken) {
			failed = append(failed, fmt.Sprintf("%s: authenticate after delete: %v", name, err))
		}
		revoked = append(revoked, secret)
	}
	close(stop)
	wg.Wait()

	fresh, err := NewTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, secret := range kept {
		if _, err := tk.Authenticate(secret); err != nil {
			failed = append(failed, fmt.Sprintf("%s: kept, in memory: %v", name, err))
		}
		if _, err := fresh.Authenticate(secret); err != nil {
			failed = append(failed, fmt.Sprintf("%s: kept, on disk: %v", name, err))
		}
	}
	for _, secret := range revoked {
		if _, err := tk.Authenticate(secret); !errors.Is(err, ErrInvalidToken) {
			failed = append(failed, "a revoked token still works in memory")
		}
		if _, err := fresh.Authenticate(secret); !errors.Is(err, ErrInvalidToken) {
			failed = append(failed, "a revoked token is back on disk")
		}
	}
	if len(failed) > 0 || busyRefused.Load() > 0 {
		n := len(failed)
		failed = failed[:min(n, 8)]
		t.Errorf("%d checks failed (first %v), busy token refused %d times", n, failed, busyRefused.Load())
	}
}

func TestTokenReloadKeepsARevokeMadeDuringIt(t *testing.T) {
	t.Parallel()
	tk := tokens(t)
	_, secret, err := tk.Create("victim", RoleAdmin, 0, "", "", Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var deleted error
	reloadTokensWhile(t, tk, func() { deleted = tk.Delete("victim") })
	if deleted != nil {
		t.Fatal(deleted)
	}
	if _, err := tk.Authenticate(secret); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("the revoked token gives %v, want %v", err, ErrInvalidToken)
	}
	fresh, err := NewTokens(filepath.Dir(tk.path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Authenticate(secret); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("the revoked token on disk gives %v, want %v", err, ErrInvalidToken)
	}
}

func TestTokenReloadKeepsATokenMadeDuringIt(t *testing.T) {
	t.Parallel()
	tk := tokens(t)
	if _, _, err := tk.Create("older", RoleViewer, 0, "", "", Limits{}); err != nil {
		t.Fatal(err)
	}
	var secret string
	var made error
	reloadTokensWhile(t, tk, func() { _, secret, made = tk.Create("newer", RoleOperator, 0, "", "", Limits{}) })
	if made != nil {
		t.Fatal(made)
	}
	if _, err := tk.Authenticate(secret); err != nil {
		t.Errorf("the token made during the reload gives %v", err)
	}
	fresh, err := NewTokens(filepath.Dir(tk.path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Authenticate(secret); err != nil {
		t.Errorf("the token made during the reload gives %v on disk", err)
	}
}

// An outside write that keeps the size and puts the old mtime back is seen.
func TestTokensSeeAnOutsideWriteOfTheSameSize(t *testing.T) {
	t.Parallel()
	first := tokens(t)
	if _, _, err := first.Create("scrape", RoleViewer, 0, "mira", "mira", Limits{}); err != nil {
		t.Fatal(err)
	}
	if got := first.ListOwned("mira"); len(got) != 1 {
		t.Fatalf("mira has %+v", got)
	}
	second, err := NewTokens(filepath.Dir(first.path))
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(first.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Rename("mira", "miri"); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(first.path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != before.Size() {
		t.Fatalf("the file went from %d to %d bytes; the test needs the same size", before.Size(), after.Size())
	}
	if err := os.Chtimes(first.path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got := first.ListOwned("miri"); len(got) != 1 {
		t.Errorf("the first store does not see the rename: miri has %+v", got)
	}
}

// A file that is gone revokes every token, and nothing writes the old ones
// back. Only a new token makes the file again, and it holds that token alone.
func TestARemovedTokensFileStaysRemoved(t *testing.T) {
	t.Parallel()
	type fixture struct {
		tk      *Tokens
		dir     string
		secrets []string
		at      *time.Time
	}
	setup := func(t *testing.T) fixture {
		t.Helper()
		tk := tokens(t)
		at := time.Now()
		tk.now = func() time.Time { return at }
		var secrets []string
		for _, c := range []struct{ name, by, owner string }{{"owned", "mira", "mira"}, {"orphan", "otto", ""}} {
			_, secret, err := tk.Create(c.name, RoleViewer, 0, c.by, c.owner, Limits{})
			if err != nil {
				t.Fatal(err)
			}
			secrets = append(secrets, secret)
		}
		if _, err := tk.Authenticate(secrets[0]); err != nil {
			t.Fatal(err)
		}
		at = at.Add(2 * time.Minute)
		if err := os.Remove(tk.path); err != nil {
			t.Fatal(err)
		}
		return fixture{tk: tk, dir: filepath.Dir(tk.path), secrets: secrets, at: &at}
	}

	cases := []struct {
		name string
		call func(f fixture) error
		want error
	}{
		{"Authenticate", func(f fixture) error { _, err := f.tk.Authenticate(f.secrets[0]); return err }, ErrInvalidToken},
		{"Delete", func(f fixture) error { return f.tk.Delete("owned") }, ErrTokenNotFound},
		{"DeleteOf", func(f fixture) error { return f.tk.DeleteOf("mira", "owned") }, ErrTokenNotFound},
		{"DeleteOwned", func(f fixture) error { return f.tk.DeleteOwned("mira") }, nil},
		{"Rename", func(f fixture) error { return f.tk.Rename("mira", "miri") }, nil},
		{"Adopt", func(f fixture) error { return f.tk.Adopt(func(name string) bool { return name == "otto" }) }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			if err := tc.call(f); !errors.Is(err, tc.want) {
				t.Errorf("the call gave %v, want %v", err, tc.want)
			}
			if _, err := os.Stat(f.tk.path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the tokens file is back after the call (stat: %v)", err)
			}
			for _, secret := range f.secrets {
				if _, err := f.tk.Authenticate(secret); !errors.Is(err, ErrInvalidToken) {
					t.Errorf("a token of the removed file gives %v, want %v", err, ErrInvalidToken)
				}
			}
			if got := f.tk.List(); len(got) != 0 {
				t.Errorf("the list after the removal is %+v", got)
			}
			if _, err := os.Stat(f.tk.path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the tokens file is back after the checks (stat: %v)", err)
			}
		})
	}

	t.Run("Create", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		if _, _, err := f.tk.Create("after", RoleViewer, 0, "", "", Limits{}); err != nil {
			t.Fatal(err)
		}
		fresh, err := NewTokens(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := fresh.List(); len(got) != 1 || got[0].Name != "after" {
			t.Errorf("the new file lists %+v, want the new token alone", got)
		}
		for _, secret := range f.secrets {
			if _, err := fresh.Authenticate(secret); !errors.Is(err, ErrInvalidToken) {
				t.Errorf("a token of the removed file gives %v on disk, want %v", err, ErrInvalidToken)
			}
		}
	})
}

package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// unsavedStore is one stored file, opened in dir, with the two things the
// failures of a write come from: the save, and the lock taken before it.
type unsavedStore struct {
	file string
	open func(t *testing.T, dir string) (save, lock func() error)
}

var unsavedStores = []unsavedStore{
	{UsersFile, func(t *testing.T, dir string) (func() error, func() error) {
		s, err := NewService(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Setup("admin", goodPassword); err != nil {
			t.Fatal(err)
		}
		return s.save, func() error { return s.exclusive(func() error { return nil }) }
	}},
	{TokensFile, func(t *testing.T, dir string) (func() error, func() error) {
		tk, err := NewTokens(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := tk.Create("kept", RoleViewer, 0, "admin", "", Limits{}); err != nil {
			t.Fatal(err)
		}
		return tk.save, func() error { return tk.exclusive(func() error { return nil }) }
	}},
}

// unsavedAnswer checks an error from a write that failed: it names file,
// matches ErrStoreUnsaved, and keeps the cause and its text.
func unsavedAnswer(t *testing.T, err error, file string) {
	t.Helper()
	if err == nil {
		t.Fatal("the write worked")
	}
	if !errors.Is(err, ErrStoreUnsaved) {
		t.Fatalf("%v does not match ErrStoreUnsaved", err)
	}
	ue, ok := errors.AsType[*UnsavedError](err)
	if !ok {
		t.Fatalf("%v (%T) is not an *UnsavedError", err, err)
	}
	if ue.File != file {
		t.Errorf("File = %q, want %q", ue.File, file)
	}
	if ue.Err == nil || errors.Unwrap(ue) == nil {
		t.Fatalf("%v has no cause to unwrap to", err)
	}
	if !strings.Contains(err.Error(), ue.Err.Error()) {
		t.Errorf("Error() = %q does not keep the cause's text %q", err.Error(), ue.Err)
	}
	if _, nested := errors.AsType[*UnsavedError](ue.Err); nested {
		t.Errorf("%v is wrapped twice", err)
	}
}

// A directory in the file's place cannot be renamed over, so the save fails
// after the temporary file was made.
func TestSaveFailureNamesItsFile(t *testing.T) {
	t.Parallel()
	for _, st := range unsavedStores {
		t.Run(st.file, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			save, _ := st.open(t, dir)
			path := filepath.Join(dir, st.file)
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			unsavedAnswer(t, save(), st.file)
		})
	}
}

// The store's directory is a file, so the directory cannot be made: the
// save and the lock both fail with ENOTDIR, as root too.
func TestMissingStoreDirectoryNamesItsFile(t *testing.T) {
	t.Parallel()
	for _, st := range unsavedStores {
		for _, step := range []string{"save", "lock"} {
			t.Run(st.file+" "+step, func(t *testing.T) {
				t.Parallel()
				dir := filepath.Join(t.TempDir(), "store")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				save, lock := st.open(t, dir)
				swapForFile(t, dir)
				call := save
				if step == "lock" {
					call = lock
				}
				err := call()
				unsavedAnswer(t, err, st.file)
				if !errors.Is(err, syscall.ENOTDIR) {
					t.Errorf("%v does not unwrap to ENOTDIR", err)
				}
				if pe, ok := errors.AsType[*os.PathError](err); !ok || pe.Path != dir {
					t.Errorf("cause = %v, want a path error naming %s", err, dir)
				}
			})
		}
	}
}

// swapForFile puts a regular file where the directory dir was.
func swapForFile(t *testing.T, dir string) {
	t.Helper()
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// lockBoth takes the tokens' lock first, so the failure names the file of the
// store whose directory is gone: tokens.json when both are, users.json when
// only the accounts' is.
func TestLockBothFailureNamesTheStoreThatFailed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		users, toks bool
		file        string
	}{
		{"both gone", true, true, TokensFile},
		{"tokens gone", false, true, TokensFile},
		{"accounts gone", true, false, UsersFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			usersDir, tokensDir := filepath.Join(root, "users"), filepath.Join(root, "tokens")
			for _, d := range []string{usersDir, tokensDir} {
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			s, err := NewService(usersDir)
			if err != nil {
				t.Fatal(err)
			}
			tk, err := NewTokens(tokensDir)
			if err != nil {
				t.Fatal(err)
			}
			if tc.users {
				swapForFile(t, usersDir)
			}
			if tc.toks {
				swapForFile(t, tokensDir)
			}
			err = lockBoth(s, tk, func() error {
				t.Error("fn ran without the locks")
				return nil
			})
			unsavedAnswer(t, err, tc.file)
		})
	}
}

// A change made through the public methods fails the same way, whichever
// store takes it, and the answer is what the server tells the two apart by.
func TestFailedChangeNamesItsFile(t *testing.T) {
	t.Parallel()
	t.Run("accounts", func(t *testing.T) {
		t.Parallel()
		s, _ := newService(t)
		if err := s.Setup("admin", goodPassword); err != nil {
			t.Fatal(err)
		}
		breakAtUsersSave(t, s, s.Dir(), UsersFile)
		unsavedAnswer(t, s.CreateUser("watcher", goodPassword, RoleViewer), UsersFile)
	})
	t.Run("tokens", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		tk, err := NewTokens(dir)
		if err != nil {
			t.Fatal(err)
		}
		tk.beforeSave = func() {
			if err := os.Mkdir(filepath.Join(dir, TokensFile), 0o700); err != nil {
				t.Error(err)
			}
		}
		_, _, err = tk.Create("late", RoleViewer, 0, "admin", "", Limits{})
		unsavedAnswer(t, err, TokensFile)
	})
}

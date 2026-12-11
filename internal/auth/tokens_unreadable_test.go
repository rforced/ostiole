package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ostiole/internal/atomicfile"
)

// While tokens.json cannot be read, the tokens in memory may be older than
// it. Every token write refuses and saves nothing, and the checks go on from
// memory.
func TestTokenWritesRefuseWhileTheFileCannotBeRead(t *testing.T) {
	t.Parallel()
	writers := []struct {
		name string
		call func(tk *Tokens) error
	}{
		{"Create", func(tk *Tokens) error {
			_, _, err := tk.Create("made", RoleViewer, 0, "", "", Limits{})
			return err
		}},
		{"Delete", func(tk *Tokens) error { return tk.Delete("victim") }},
		{"DeleteOf", func(tk *Tokens) error { return tk.DeleteOf("mira", "victim") }},
		{"DeleteOwned", func(tk *Tokens) error { return tk.DeleteOwned("mira") }},
		{"Rename", func(tk *Tokens) error { return tk.Rename("mira", "miri") }},
		{"Adopt", func(tk *Tokens) error { return tk.Adopt(func(name string) bool { return name == "otto" }) }},
	}
	for _, way := range brokenFile {
		for _, w := range writers {
			t.Run(way.name+"/"+w.name, func(t *testing.T) {
				t.Parallel()
				tk := tokens(t)
				at := time.Now()
				tk.now = func() time.Time { return at }
				_, secret, err := tk.Create("victim", RoleViewer, 0, "mira", "mira", Limits{})
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := tk.Create("orphan", RoleViewer, 0, "otto", "", Limits{}); err != nil {
					t.Fatal(err)
				}
				good := bytesOf(t, tk.path)
				way.mangle(t, tk.path)
				raw, _ := os.ReadFile(tk.path)

				err = w.call(tk)
				if !errors.Is(err, ErrStoreUnreadable) {
					t.Fatalf("= %v, want ErrStoreUnreadable", err)
				}
				if !strings.Contains(err.Error(), TokensFile) {
					t.Errorf("the error does not name the file: %v", err)
				}
				way.intact(t, tk.path, raw)
				tk.mu.RLock()
				held := len(tk.tokens)
				tk.mu.RUnlock()
				if held != 2 {
					t.Errorf("%d tokens in memory, want 2", held)
				}

				// A check goes on from memory, and its last-used write is skipped.
				at = at.Add(2 * time.Minute)
				if _, err := tk.Authenticate(secret); err != nil {
					t.Errorf("a token was refused from memory: %v", err)
				}
				way.intact(t, tk.path, raw)

				// Mended, the same write goes through.
				if err := os.RemoveAll(tk.path); err != nil {
					t.Fatal(err)
				}
				if err := atomicfile.Write(tk.path, good, 0o600); err != nil {
					t.Fatal(err)
				}
				if _, _, err := tk.Create("after", RoleViewer, 0, "", "", Limits{}); err != nil {
					t.Errorf("after the file was mended: %v", err)
				}
			})
		}
	}
}

// Adopt with nothing to adopt writes nothing, so a file that cannot be read
// does not stop it.
func TestAdoptWithNothingToDoIgnoresAFileThatCannotBeRead(t *testing.T) {
	t.Parallel()
	for _, way := range brokenFile {
		t.Run(way.name, func(t *testing.T) {
			t.Parallel()
			tk := tokens(t)
			if _, _, err := tk.Create("kept", RoleViewer, 0, "otto", "otto", Limits{}); err != nil {
				t.Fatal(err)
			}
			way.mangle(t, filepath.Join(filepath.Dir(tk.path), TokensFile))
			if err := tk.Adopt(func(string) bool { return true }); err != nil {
				t.Errorf("Adopt with nothing to adopt = %v", err)
			}
		})
	}
}

package auth

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A write of the same size in the same clock tick, with the old mtime put
// back, must still be seen: the file is a new inode.
func TestReloadSeesAWriteThatKeepsSizeAndMtime(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	open := func() *Service {
		t.Helper()
		s, err := NewService(dir)
		if err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return at }
		return s
	}
	daemon := open()
	if err := daemon.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	sess, err := daemon.Login("admin", goodPassword, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, UsersFile)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	cli := open()
	if err := cli.SetPassword("admin", "replaced by the cli!"); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != before.Size() {
		t.Fatalf("size changed from %d to %d: the test needs equal sizes", before.Size(), after.Size())
	}
	if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); !info.ModTime().Equal(before.ModTime()) {
		t.Fatal("mtime was not put back")
	}

	if _, ok := daemon.Session(sess.ID); ok {
		t.Error("the daemon kept a session across a password change it could not see")
	}
	if _, err := daemon.Login("admin", goodPassword, "192.0.2.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("old password still accepted by the daemon: %v", err)
	}
}

package cli

import (
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/auth"
)

// waitAtPrompt returns once a command is blocked reading its password.
func waitAtPrompt(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if strings.Contains(string(buf[:runtime.Stack(buf, true)]), "cli.readPassword") {
			return
		}
	}
	t.Fatal("the command never reached its password prompt")
}

// A session the daemon ends while reset-password waits for the password stays
// ended after the reset, and after a restart. Not parallel: it swaps os.Stdin.
func TestResetPasswordLeavesAnEndedSessionEnded(t *testing.T) {
	dir := t.TempDir()
	daemon, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Setup("alice", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if err := daemon.CreateUser("bob", "correct horse battery", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	alice, err := daemon.SignIn("alice")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := daemon.SignIn("bob")
	if err != nil {
		t.Fatal(err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = r
	done := make(chan error, 1)
	finished := sync.OnceValue(func() error { return <-done })
	t.Cleanup(func() {
		_ = w.Close()
		_ = finished()
		os.Stdin = old
		_ = r.Close()
	})
	go func() {
		cmd := newResetPasswordCmd(&globals{configDir: dir})
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"-u", "alice", "--password-stdin"})
		done <- cmd.Execute()
	}()
	waitAtPrompt(t)
	daemon.Logout(bob.ID)
	if _, err := w.WriteString("a new password for alice\n"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if err := finished(); err != nil {
		t.Fatal(err)
	}

	restarted, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{"alice": alice.ID, "bob": bob.ID} {
		if _, _, ok := restarted.Resolve(id, false); ok {
			t.Errorf("%s's ended session resolves after the reset and a restart", name)
		}
	}
}

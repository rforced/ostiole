package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// commandSide opens the accounts the way a command of the command line does.
func commandSide(t *testing.T, dir string) *Service {
	t.Helper()
	s, err := OpenAccounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// offlineRig is a daemon with two administrators, alice and bob.
type offlineRig struct {
	dir    string
	daemon *Service
}

func newOfflineRig(t *testing.T) *offlineRig {
	t.Helper()
	r := &offlineRig{dir: t.TempDir()}
	r.daemon = r.restart(t)
	if err := r.daemon.Setup("alice", goodPassword); err != nil {
		t.Fatal(err)
	}
	if err := r.daemon.CreateUser("bob", goodPassword, RoleAdmin); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *offlineRig) signIn(t *testing.T, name string) string {
	t.Helper()
	sess, err := r.daemon.SignIn(name)
	if err != nil {
		t.Fatal(err)
	}
	return sess.ID
}

// restart is a daemon starting up on the directory.
func (r *offlineRig) restart(t *testing.T) *Service {
	t.Helper()
	s, err := NewService(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (r *offlineRig) sessionsFile(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.dir, SessionsFile))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func resolves(s *Service, id string) bool {
	_, _, ok := s.Resolve(id, false)
	return ok
}

// commandWrites are the bulk changes a command makes to the sessions.
var commandWrites = []struct {
	name string
	do   func(*Service) error
	// aliceAs is the name alice's session carries afterwards, empty when it
	// is ended.
	aliceAs string
}{
	{"reset", func(s *Service) error { return s.SetPassword("alice", nextPassword) }, ""},
	{"rename", func(s *Service) error { return s.Rename("alice", "alicia") }, "alicia"},
	{"delete", func(s *Service) error { return s.DeleteUser("alice") }, ""},
}

// A command holds the sessions it loaded while it waits. What it writes back
// must not undo what the daemon ended in the meantime.
func TestCommandsDoNotBringBackSessionsTheDaemonEnded(t *testing.T) {
	for _, tc := range commandWrites {
		t.Run(tc.name, func(t *testing.T) {
			r := newOfflineRig(t)
			aliceID, bobID := r.signIn(t, "alice"), r.signIn(t, "bob")
			command := commandSide(t, r.dir)
			r.daemon.Logout(bobID)

			if err := tc.do(command); err != nil {
				t.Fatal(err)
			}

			restarted := r.restart(t)
			if resolves(restarted, bobID) {
				t.Error("bob's session, ended by the daemon, came back after a restart")
			}
			sess, _, ok := restarted.Resolve(aliceID, false)
			switch {
			case tc.aliceAs == "" && ok:
				t.Error("alice's session survived the change")
			case tc.aliceAs != "" && (!ok || sess.Username != tc.aliceAs):
				t.Errorf("alice's session = %+v, %v, want one for %q", sess, ok, tc.aliceAs)
			}
		})
	}
}

// The daemon ends bob's sessions and gives him a new one while the command
// waits. The command's reload sees bob's password change; it is not the
// command's to end sessions for it.
func TestCommandKeepsTheSessionTheDaemonMadeMeanwhile(t *testing.T) {
	r := newOfflineRig(t)
	r.signIn(t, "alice")
	oldBob := r.signIn(t, "bob")
	command := commandSide(t, r.dir)

	if err := r.daemon.SetPassword("bob", nextPassword); err != nil {
		t.Fatal(err)
	}
	freshBob := r.signIn(t, "bob")

	if err := command.SetPassword("alice", nextPassword); err != nil {
		t.Fatal(err)
	}

	restarted := r.restart(t)
	if !resolves(restarted, freshBob) {
		t.Error("bob's new session was lost to the command's write")
	}
	if resolves(restarted, oldBob) {
		t.Error("bob's session from before his password change came back")
	}
}

// A sessions.json that cannot be parsed counts as empty. The command still
// works and writes nothing over it.
func TestCommandsLeaveAnUnreadableSessionsFileAlone(t *testing.T) {
	for _, tc := range commandWrites {
		t.Run(tc.name, func(t *testing.T) {
			r := newOfflineRig(t)
			garbage := []byte("{not json")
			if err := os.WriteFile(filepath.Join(r.dir, SessionsFile), garbage, 0o600); err != nil {
				t.Fatal(err)
			}
			command := commandSide(t, r.dir)

			if err := tc.do(command); err != nil {
				t.Fatalf("with a broken sessions.json: %v", err)
			}
			if got := r.sessionsFile(t); !bytes.Equal(got, garbage) {
				t.Errorf("sessions.json is now %q, want it left as it was", got)
			}
		})
	}
}

// Opening the accounts and reading them never writes sessions.json, even when
// it holds a session of an account that is gone.
func TestReadOnlyCommandLeavesSessionsFileAlone(t *testing.T) {
	r := newOfflineRig(t)
	r.signIn(t, "alice")
	var f sessionsFile
	if err := json.Unmarshal(r.sessionsFile(t), &f); err != nil {
		t.Fatal(err)
	}
	orphan := f.Sessions[0]
	orphan.Hash, orphan.Username = sessionKey("orphan"), "ghost"
	f.Sessions = append(f.Sessions, orphan)
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, SessionsFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	command := commandSide(t, r.dir)
	if n := len(command.Users()); n != 2 {
		t.Fatalf("listed %d accounts, want 2", n)
	}
	_ = command.Sessions("alice")

	if got := r.sessionsFile(t); !bytes.Equal(got, raw) {
		t.Errorf("sessions.json changed: %q", got)
	}
}

func TestReadOnlyCommandCreatesNoSessionsFile(t *testing.T) {
	dir := t.TempDir()
	daemon, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Setup("alice", goodPassword); err != nil {
		t.Fatal(err)
	}
	command := commandSide(t, dir)
	_ = command.Users()
	if _, err := os.Stat(filepath.Join(dir, SessionsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stat sessions.json: %v, want it absent", err)
	}
}

// A store that holds nothing must not write that nothing over the file, which
// is what a per-session method called by mistake would do.
func TestCommandSideStoreHoldsAndWritesNothing(t *testing.T) {
	r := newOfflineRig(t)
	aliceID := r.signIn(t, "alice")
	before := r.sessionsFile(t)
	command := commandSide(t, r.dir)

	if resolves(command, aliceID) {
		t.Error("the command side loaded the daemon's session")
	}
	made := command.sessions.create("bob")
	command.sessions.deleteOthers("bob", made.ID)
	command.sessions.delete(made.ID)
	command.sessions.persist()

	if got := r.sessionsFile(t); !bytes.Equal(got, before) {
		t.Errorf("sessions.json changed: %q", got)
	}
}

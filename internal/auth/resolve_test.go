package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// resolveRig is a daemon whose clock the test owns, with a second Service on
// the same directory standing for the command line.
type resolveRig struct {
	dir    string
	daemon *Service
	at     time.Time
	// hook runs once, the next time the daemon reads its clock.
	hook func()
}

func newResolveRig(t *testing.T) *resolveRig {
	t.Helper()
	r := &resolveRig{dir: t.TempDir(), at: time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)}
	r.daemon = r.open(t)
	r.daemon.now = func() time.Time {
		if h := r.hook; h != nil {
			r.hook = nil
			h()
		}
		return r.at
	}
	if err := r.daemon.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	if err := r.daemon.CreateUser("spare", goodPassword, RoleAdmin); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *resolveRig) open(t *testing.T) *Service {
	t.Helper()
	s, err := NewService(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (r *resolveRig) signIn(t *testing.T, name string) string {
	t.Helper()
	sess, err := r.daemon.SignIn(name)
	if err != nil {
		t.Fatal(err)
	}
	return sess.ID
}

// stored is the LastSeen sessions.json holds for the session, and whether it
// holds it at all.
func (r *resolveRig) stored(t *testing.T, id string) (time.Time, bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.dir, SessionsFile))
	if err != nil {
		t.Fatal(err)
	}
	var f sessionsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, st := range f.Sessions {
		if st.Hash == sessionKey(id) {
			return st.LastSeen, true
		}
	}
	return time.Time{}, false
}

func (r *resolveRig) lastSeen(id string) time.Time {
	r.daemon.sessions.mu.Lock()
	defer r.daemon.sessions.mu.Unlock()
	return r.daemon.sessions.sessions[sessionKey(id)].LastSeen
}

// resolveUnderTest is the lookup the tests hold to the rule that a session and
// its role are read together.
func resolveUnderTest(s *Service, id string, touch bool) (*Session, Role, bool) {
	return s.Resolve(id, touch)
}

// An account the command line deletes while the lookup is under way is never
// read as a viewer: the session answers as the administrator it was, or not
// at all, and the next look refuses it.
func TestASessionOfAnAccountDeletedMidLookupIsNeverAViewer(t *testing.T) {
	t.Parallel()
	for _, touch := range []bool{true, false} {
		name := "peek"
		if touch {
			name = "touch"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newResolveRig(t)
			id := r.signIn(t, "admin")
			cli := r.open(t)
			r.hook = func() {
				if err := cli.DeleteUser("admin"); err != nil {
					t.Error(err)
				}
			}
			sess, role, ok := resolveUnderTest(r.daemon, id, touch)
			if r.hook != nil {
				t.Fatal("the clock was not read inside the lookup")
			}
			if ok && (role != RoleAdmin || sess.Username != "admin") {
				t.Errorf("resolved as %q for %q, want administrator or refused", role, sess.Username)
			}
			if _, _, ok := resolveUnderTest(r.daemon, id, touch); ok {
				t.Error("the session of a deleted account resolved on the next look")
			}
		})
	}
}

// A rename moves the session to the new name, and the role goes with the
// account.
func TestResolveFollowsARename(t *testing.T) {
	t.Parallel()
	r := newResolveRig(t)
	if err := r.daemon.CreateUser("otto", goodPassword, RoleOperator); err != nil {
		t.Fatal(err)
	}
	id := r.signIn(t, "otto")
	if err := r.daemon.Rename("otto", "ottilie"); err != nil {
		t.Fatal(err)
	}
	sess, role, ok := resolveUnderTest(r.daemon, id, true)
	if !ok || sess.Username != "ottilie" || role != RoleOperator {
		t.Errorf("after the rename: %+v %q %v", sess, role, ok)
	}
}

// A deleted account's session is refused, and so is one the store holds for a
// name no account has, which the lookup ends and the file forgets.
func TestResolveRefusesASessionOfNoAccount(t *testing.T) {
	t.Parallel()
	r := newResolveRig(t)
	if err := r.daemon.CreateUser("otto", goodPassword, RoleOperator); err != nil {
		t.Fatal(err)
	}
	gone := r.signIn(t, "otto")
	if err := r.daemon.DeleteUser("otto"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := resolveUnderTest(r.daemon, gone, true); ok {
		t.Error("the session of a deleted account resolved")
	}

	for _, touch := range []bool{false, true} {
		stray := r.daemon.sessions.createFrom("ghost", Client{}).ID
		if _, ok := r.stored(t, stray); !ok {
			t.Fatal("the stray session was not written")
		}
		if _, _, ok := resolveUnderTest(r.daemon, stray, touch); ok {
			t.Fatalf("touch=%v: the session of no account resolved", touch)
		}
		if _, ok := r.daemon.sessions.peek(stray); ok {
			t.Errorf("touch=%v: the session of no account was not ended", touch)
		}
		if _, ok := r.stored(t, stray); ok {
			t.Errorf("touch=%v: sessions.json still holds the session of no account", touch)
		}
	}
}

// A peek leaves the idle timer alone, a touch moves it, and a touch writes
// sessions.json only once a minute of drift is due.
func TestResolveTouchesOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	r := newResolveRig(t)
	start := r.at
	id := r.signIn(t, "admin")

	r.at = start.Add(30 * time.Minute)
	if _, role, ok := resolveUnderTest(r.daemon, id, false); !ok || role != RoleAdmin {
		t.Fatalf("peek: %q %v", role, ok)
	}
	if got := r.lastSeen(id); !got.Equal(start) {
		t.Errorf("a peek moved LastSeen to %v", got)
	}

	if _, _, ok := resolveUnderTest(r.daemon, id, true); !ok {
		t.Fatal("touch refused")
	}
	if got := r.lastSeen(id); !got.Equal(r.at) {
		t.Errorf("LastSeen = %v, want %v", got, r.at)
	}
	if got, _ := r.stored(t, id); !got.Equal(r.at) {
		t.Errorf("a due touch left sessions.json at %v, want %v", got, r.at)
	}

	written := r.at
	r.at = r.at.Add(30 * time.Second)
	if _, _, ok := resolveUnderTest(r.daemon, id, true); !ok {
		t.Fatal("second touch refused")
	}
	if got := r.lastSeen(id); !got.Equal(r.at) {
		t.Errorf("LastSeen = %v, want %v", got, r.at)
	}
	if got, _ := r.stored(t, id); !got.Equal(written) {
		t.Errorf("a touch inside the minute wrote %v", got)
	}
}

// An idle session is ended by a touch and kept by a peek, as before.
func TestResolveOfAnIdleSession(t *testing.T) {
	t.Parallel()
	r := newResolveRig(t)
	id := r.signIn(t, "admin")
	r.at = r.at.Add(SessionIdleTimeout + time.Minute)

	if _, _, ok := resolveUnderTest(r.daemon, id, false); ok {
		t.Error("a peek resolved an idle session")
	}
	if _, ok := r.stored(t, id); !ok {
		t.Error("a peek ended the session")
	}
	if _, _, ok := resolveUnderTest(r.daemon, id, true); ok {
		t.Error("a touch resolved an idle session")
	}
	if _, ok := r.stored(t, id); ok {
		t.Error("sessions.json still holds the idle session")
	}
}

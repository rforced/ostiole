package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"ostiole/internal/atomicfile"
)

// Session lifetimes. A tab in the background stops polling, so a day idle
// keeps a browser left open overnight signed in; the cap ends even a
// session in daily use once a week.
const (
	SessionIdleTimeout = 24 * time.Hour
	SessionMaxLifetime = 7 * 24 * time.Hour
)

// SessionsFile holds the sessions across a restart, so an update does not
// log everybody out.
const SessionsFile = "sessions.json"

// persistIdle is how far LastSeen may drift before the file is rewritten.
// Writing on every request would put a disk write in front of every API
// call; a minute of drift only ever shortens the idle window, never
// lengthens it.
const persistIdle = time.Minute

// maxAgent is how much of a user agent a session keeps.
const maxAgent = 200

// refLen is how many hex characters of a session key name it in a listing.
const refLen = 16

// Client is where a sign-in came from.
type Client struct {
	Address string
	Agent   string
}

// Session is a logged-in browser or API client.
type Session struct {
	ID       string    `json:"-"`
	Username string    `json:"username"`
	Created  time.Time `json:"created"`
	LastSeen time.Time `json:"lastSeen"`
	Expires  time.Time `json:"expires"`
	Address  string    `json:"address,omitempty"`
	Agent    string    `json:"agent,omitempty"`
}

// SessionInfo describes a session without its ID. Ref names it safely.
type SessionInfo struct {
	Ref      string
	Created  time.Time
	LastSeen time.Time
	Expires  time.Time
	Address  string
	Agent    string
}

// storedSession is a session on disk. The session ID itself is never
// written: only its hash, so the file cannot be replayed as a set of live
// cookies by anyone who gets a copy of it.
type storedSession struct {
	Hash     string    `json:"hash"`
	Username string    `json:"username"`
	Created  time.Time `json:"created"`
	LastSeen time.Time `json:"lastSeen"`
	Expires  time.Time `json:"expires"`
	Address  string    `json:"address,omitempty"`
	Agent    string    `json:"agent,omitempty"`
}

type sessionsFile struct {
	Sessions []storedSession `json:"sessions"`
}

// sessionStore keys sessions by the hash of their ID, which is what the
// file holds too, so a session survives a restart without the store ever
// keeping the secret it was created with.
type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]*Session
	now      func() time.Time
	path     string
	// persisted is the LastSeen written for each session, so a refresh
	// only reaches the disk once it has drifted by persistIdle.
	persisted map[string]time.Time
	// offline marks the store of a process that is not the daemon. It loads
	// nothing and never writes the store out: deleteUser and rename edit the
	// file as it is, so they cannot undo what the daemon wrote meanwhile.
	offline bool
}

func newSessionStore(dir string, now func() time.Time) *sessionStore {
	s := &sessionStore{
		sessions:  map[string]*Session{},
		persisted: map[string]time.Time{},
		now:       now,
	}
	if dir != "" {
		s.path = filepath.Join(dir, SessionsFile)
	}
	return s
}

func sessionKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

func sessionRef(key string) string {
	if len(key) < refLen {
		return key
	}
	return key[:refLen]
}

func cleanAgent(agent string) string {
	agent = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(agent, "")))
	if len(agent) <= maxAgent {
		return agent
	}
	cut := maxAgent
	for cut > 0 && !utf8.RuneStart(agent[cut]) {
		cut--
	}
	return strings.TrimSpace(agent[:cut])
}

func (s *sessionStore) create(username string) *Session {
	return s.createFrom(username, Client{})
}

func (s *sessionStore) createFrom(username string, from Client) *Session {
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	now := s.now()
	sess := &Session{
		ID:       base64.RawURLEncoding.EncodeToString(id),
		Username: username,
		Created:  now,
		LastSeen: now,
		Expires:  now.Add(SessionMaxLifetime),
		Address:  from.Address,
		Agent:    cleanAgent(from.Agent),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(now)
	key := sessionKey(sess.ID)
	stored := *sess
	stored.ID = ""
	s.sessions[key] = &stored
	s.persisted[key] = now
	s.persist()
	return sess
}

// lookup finds a live session and, when touch is set, moves its idle timer. It
// changes memory only and says whether sessions.json is due a write: a touch a
// minute of drift old, or an expired session it dropped. The caller writes,
// with flush, after it lets go of any lock it holds, so no file is written
// under one. A peek (no touch) leaves an expired session where it is.
func (s *sessionStore) lookup(id string, touch bool) (sess *Session, ok, due bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := sessionKey(id)
	found, ok := s.sessions[key]
	if !ok {
		return nil, false, false
	}
	now := s.now()
	if !sessionLive(found, now) {
		if !touch {
			return nil, false, false
		}
		delete(s.sessions, key)
		delete(s.persisted, key)
		return nil, false, true
	}
	if touch {
		found.LastSeen = now
		if now.Sub(s.persisted[key]) >= persistIdle {
			s.persisted[key] = now
			due = true
		}
	}
	cp := *found
	cp.ID = id
	return &cp, true, due
}

// drop ends a session in memory only; flush writes the change.
func (s *sessionStore) drop(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := sessionKey(id)
	delete(s.sessions, key)
	delete(s.persisted, key)
}

// flush writes the store as it is now, so what it puts in the file is never
// older than what another caller ended meanwhile.
func (s *sessionStore) flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persist()
}

// get returns a live session and refreshes its idle timer.
func (s *sessionStore) get(id string) (*Session, bool) {
	sess, ok, due := s.lookup(id, true)
	if due {
		s.flush()
	}
	return sess, ok
}

// peek returns a live session without refreshing its idle timer.
func (s *sessionStore) peek(id string) (*Session, bool) {
	sess, ok, _ := s.lookup(id, false)
	return sess, ok
}

func (s *sessionStore) delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := sessionKey(id)
	delete(s.sessions, key)
	delete(s.persisted, key)
	s.persist()
}

func sessionLive(sess *Session, now time.Time) bool {
	return !now.After(sess.Expires) && now.Sub(sess.LastSeen) <= SessionIdleTimeout
}

// list returns the user's live sessions, most recently used first.
func (s *sessionStore) list(username string) []SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var out []SessionInfo
	for key, sess := range s.sessions {
		if sess.Username != username || !sessionLive(sess, now) {
			continue
		}
		out = append(out, SessionInfo{
			Ref:      sessionRef(key),
			Created:  sess.Created,
			LastSeen: sess.LastSeen,
			Expires:  sess.Expires,
			Address:  sess.Address,
			Agent:    sess.Agent,
		})
	}
	slices.SortFunc(out, func(a, b SessionInfo) int {
		if c := b.LastSeen.Compare(a.LastSeen); c != 0 {
			return c
		}
		if c := b.Created.Compare(a.Created); c != 0 {
			return c
		}
		return strings.Compare(a.Ref, b.Ref)
	})
	return out
}

// deleteRef ends the user's live session named by ref, reporting whether
// there was one.
func (s *sessionStore) deleteRef(username, ref string) bool {
	if len(ref) != refLen {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for key, sess := range s.sessions {
		if sess.Username == username && sessionLive(sess, now) && sessionRef(key) == ref {
			delete(s.sessions, key)
			delete(s.persisted, key)
			s.persist()
			return true
		}
	}
	return false
}

// deleteOthers ends every session of the user except the one with keepID.
func (s *sessionStore) deleteOthers(username, keepID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := sessionKey(keepID)
	changed := false
	for key, sess := range s.sessions {
		if sess.Username == username && key != keep {
			delete(s.sessions, key)
			delete(s.persisted, key)
			changed = true
		}
	}
	if changed {
		s.persist()
	}
}

func (s *sessionStore) deleteUser(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offline {
		s.edit(func(stored []storedSession) ([]storedSession, bool) {
			n := len(stored)
			stored = slices.DeleteFunc(stored, func(st storedSession) bool { return st.Username == username })
			return stored, len(stored) != n
		})
		return
	}
	changed := false
	for key, sess := range s.sessions {
		if sess.Username == username {
			delete(s.sessions, key)
			delete(s.persisted, key)
			changed = true
		}
	}
	if changed {
		s.persist()
	}
}

// rename moves an account's sessions to its new name, so renaming an
// account does not sign out whoever is using it at the time. The sessions the
// new name had end in the same write: it had no account, so they are not its
// own.
func (s *sessionStore) rename(username, next string) {
	if username == next {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offline {
		s.edit(func(stored []storedSession) ([]storedSession, bool) {
			n := len(stored)
			stored = slices.DeleteFunc(stored, func(st storedSession) bool { return st.Username == next })
			changed := len(stored) != n
			for i := range stored {
				if stored[i].Username == username {
					stored[i].Username = next
					changed = true
				}
			}
			return stored, changed
		})
		return
	}
	changed := false
	for key, sess := range s.sessions {
		switch sess.Username {
		case next:
			delete(s.sessions, key)
			delete(s.persisted, key)
			changed = true
		case username:
			sess.Username = next
			changed = true
		}
	}
	if changed {
		s.persist()
	}
}

// clear ends every session and writes the store out empty. A file that cannot
// be written is removed, and a file that is not there counts as removed; the
// error is the removal's. An offline store writes even over a file it could not
// read, since the restore that calls it owns what the file holds from now on;
// an online one does the same for a file that is there, and makes none.
func (s *sessionStore) clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	had := len(s.sessions) > 0
	clear(s.sessions)
	clear(s.persisted)
	if s.path == "" {
		return nil
	}
	if !had && !s.offline {
		// What the file holds is another process's, or unreadable to this one,
		// so only a file that is not there needs no write.
		if _, err := os.Lstat(s.path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	raw, err := json.Marshal(sessionsFile{Sessions: []storedSession{}})
	if err == nil {
		if err = atomicfile.Write(s.path, raw, 0o600); err == nil {
			return nil
		}
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// endAfterReload ends a name's sessions because users.json changed under the
// process. An offline store leaves them: whoever changed the file ended the
// sessions it meant to, and the daemon's are not this process's to write.
func (s *sessionStore) endAfterReload(username string) {
	if !s.offline {
		s.deleteUser(username)
	}
}

// keepOnly drops sessions belonging to accounts that no longer exist,
// which is how a restored or hand-edited users file is honoured on start.
func (s *sessionStore) keepOnly(usernames map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for key, sess := range s.sessions {
		if !usernames[sess.Username] {
			delete(s.sessions, key)
			delete(s.persisted, key)
			changed = true
		}
	}
	if changed {
		s.persist()
	}
}

// sweep drops expired sessions; called with the lock held.
func (s *sessionStore) sweep(now time.Time) {
	for key, sess := range s.sessions {
		if now.After(sess.Expires) || now.Sub(sess.LastSeen) > SessionIdleTimeout {
			delete(s.sessions, key)
			delete(s.persisted, key)
		}
	}
}

// load reads the sessions file, dropping anything that has already run
// out. A file that cannot be read or parsed leaves the store empty and is
// reported: the daemon still starts, everyone simply logs in again.
func (s *sessionStore) load() error {
	if s.path == "" {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f sessionsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range f.Sessions {
		if st.Hash == "" || now.After(st.Expires) || now.Sub(st.LastSeen) > SessionIdleTimeout {
			continue
		}
		s.sessions[st.Hash] = &Session{
			Username: st.Username,
			Created:  st.Created,
			LastSeen: st.LastSeen,
			Expires:  st.Expires,
			Address:  st.Address,
			Agent:    st.Agent,
		}
		s.persisted[st.Hash] = st.LastSeen
	}
	return nil
}

// persist writes the store out. Called with the lock held, and best
// effort: a login must not fail because the disk is full or read-only, and
// the only consequence is that the session does not outlive a restart.
func (s *sessionStore) persist() {
	if s.path == "" || s.offline {
		return
	}
	f := sessionsFile{Sessions: make([]storedSession, 0, len(s.sessions))}
	for key, sess := range s.sessions {
		f.Sessions = append(f.Sessions, storedSession{
			Hash:     key,
			Username: sess.Username,
			Created:  sess.Created,
			LastSeen: sess.LastSeen,
			Expires:  sess.Expires,
			Address:  sess.Address,
			Agent:    sess.Agent,
		})
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return
	}
	_ = atomicfile.Write(s.path, raw, 0o600)
}

// edit reads sessions.json as it is now, lets change alter its entries and
// writes it back only when change says it altered any. The result is not kept
// in memory. A file that cannot be read or parsed counts as empty, as it does
// when the daemon starts, so nothing is written for it. Called with s.mu held.
func (s *sessionStore) edit(change func([]storedSession) ([]storedSession, bool)) {
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var f sessionsFile
	if json.Unmarshal(raw, &f) != nil {
		return
	}
	var changed bool
	if f.Sessions, changed = change(f.Sessions); !changed {
		return
	}
	if out, err := json.Marshal(f); err == nil {
		_ = atomicfile.Write(s.path, out, 0o600)
	}
}

package auth

import (
	"errors"
	"fmt"
)

// ErrNoSuchSession is returned when a session to end is not one of the account's.
var ErrNoSuchSession = errors.New("no such session")

func (s *Service) accountExists(username string) bool {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.users[username]
	return ok
}

// SignInFrom is SignIn for a client whose address and user agent the
// session keeps.
func (s *Service) SignInFrom(username string, from Client) (*Session, error) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.signInLocked(username, from)
}

// signInLocked checks the account and makes the session in the one hold of
// s.mu, so a delete cannot land between them; called with s.mu held.
func (s *Service) signInLocked(username string, from Client) (*Session, error) {
	if _, ok := s.users[username]; !ok {
		return nil, fmt.Errorf("%w %q", ErrNoSuchUser, username)
	}
	return s.sessions.createFrom(username, from), nil
}

// Resolve looks a session up with the role of its account, both in one hold of
// the accounts lock, so a change to the account cannot land between them and
// leave the session with a role it never had. A session of no account is
// ended and refused. A touch moves the session's idle timer; without one the
// lookup counts as no use of it.
func (s *Service) Resolve(id string, touch bool) (*Session, Role, bool) {
	if id == "" {
		return nil, "", false
	}
	s.refresh()
	sess, role, ok, due := s.resolveLocked(id, touch)
	if due {
		s.sessions.flush()
	}
	return sess, role, ok
}

// resolveLocked is Resolve's lookup, which holds s.mu for reading, and says
// whether sessions.json is due a write.
func (s *Service) resolveLocked(id string, touch bool) (sess *Session, role Role, ok, due bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok, due = s.sessions.lookup(id, touch)
	if !ok {
		return nil, "", false, due
	}
	u, known := s.users[sess.Username]
	if !known {
		s.sessions.drop(id)
		return nil, "", false, true
	}
	return sess, u.RoleOf(), true, due
}

// Sessions lists the account's live sessions, most recently used first.
func (s *Service) Sessions(username string) []SessionInfo {
	if !s.accountExists(username) {
		return nil
	}
	return s.sessions.list(username)
}

// EndSession ends the account's session named by ref.
func (s *Service) EndSession(username, ref string) error {
	if !s.accountExists(username) || !s.sessions.deleteRef(username, ref) {
		return ErrNoSuchSession
	}
	return nil
}

// EndOtherSessions ends every session of the account but the one with keepID.
func (s *Service) EndOtherSessions(username, keepID string) {
	if !s.accountExists(username) {
		return
	}
	s.sessions.deleteOthers(username, keepID)
}

// RefOf returns the ref a listing gives the session with this ID.
func (s *Service) RefOf(id string) string {
	if id == "" {
		return ""
	}
	return sessionRef(sessionKey(id))
}

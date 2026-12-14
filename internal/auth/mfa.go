package auth

import (
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"ostiole/internal/atomicfile"
)

// TOTP is an authenticator app an account has set up.
type TOTP struct {
	// Secret is base32, upper case, without padding.
	Secret    string    `json:"secret"`
	EnabledAt time.Time `json:"enabledAt"`
	// LastStep is the last 30 second step accepted, so a code works once.
	LastStep int64 `json:"lastStep,omitempty"`
}

// Passkey is a WebAuthn credential an account can sign in with.
type Passkey struct {
	// ID is the credential id, base64url without padding.
	ID   string `json:"id"`
	Name string `json:"name"`
	// PublicKey is the COSE key, base64url without padding.
	PublicKey string `json:"publicKey"`
	SignCount uint32 `json:"signCount"`
	// RPID is the host name the passkey was made on, and the only one it works on.
	RPID       string    `json:"rpId"`
	CreatedAt  time.Time `json:"createdAt"`
	LastUsed   time.Time `json:"lastUsed,omitzero"`
	Transports []string  `json:"transports,omitempty"`
}

// Errors MFA can produce.
var (
	ErrTOTPFirst      = errors.New("set up an authenticator app before adding a passkey")
	ErrCodeUsed       = errors.New("that code was used already")
	ErrNoSuchPasskey  = errors.New("no such passkey")
	ErrNoMFA          = errors.New("this account has no multi-factor authentication")
	ErrPasskeyExists  = errors.New("that passkey is already registered")
	ErrPasskeyCounter = errors.New("the passkey's sign count did not increase")
	ErrPendingGone    = errors.New("that sign-in timed out; enter the password again")
	ErrNoChallenge    = errors.New("that passkey request timed out; try again")
	errNoPending      = errors.New("could not start the second step of the sign-in")
)

var (
	errUnchanged = errors.New("nothing to change")
	errBadSecret = errors.New("the authenticator secret is not base32")
)

// How long a sign-in waits for its second step, how many wrong codes it
// allows, and how long a challenge is kept. The secret behind a QR code is
// kept under a "totp:" token and outlasts a challenge: installing an
// authenticator app takes minutes. Sign-ins with a passkey alone are held
// up to 8 for an address and 1024 in all.
const (
	pendingLife         = 5 * time.Minute
	pendingFailures     = 5
	challengeLife       = 2 * time.Minute
	totpSetupLife       = 10 * time.Minute
	totpSetupPrefix     = "totp:"
	maxPasswordless     = 1024
	maxPasswordlessFrom = 8
)

// mfa is what the second step of a sign-in keeps in memory: the
// sign-ins waiting for it and the challenges handed out. A restart loses
// them, which costs a sign-in its second step and nothing more.
type mfa struct {
	mu         sync.Mutex
	pending    map[string]*pendingSignIn
	challenges map[string]heldChallenge
}

type pendingSignIn struct {
	username string
	// hash and role are the account's when the step opened. A step that got
	// past the password only finishes while the account is still so.
	hash     string
	role     Role
	expires  time.Time
	failures int
	// passwordless is a sign-in a passkey finishes on its own, opened with
	// no name and no password from the address in from.
	passwordless bool
	from         string
}

type heldChallenge struct {
	data    []byte
	expires time.Time
}

func newMFA() *mfa {
	return &mfa{pending: map[string]*pendingSignIn{}, challenges: map[string]heldChallenge{}}
}

// sweep drops what has run out; called with the lock held.
func (f *mfa) sweep(now time.Time) {
	for token, p := range f.pending {
		if now.After(p.expires) {
			delete(f.pending, token)
		}
	}
	for token, c := range f.challenges {
		if now.After(c.expires) {
			delete(f.challenges, token)
		}
	}
}

func hasMFA(u User) bool { return u.TOTP != nil || len(u.Passkeys) > 0 }

// withoutSecrets is the account as a list shows it: no password hash, no
// authenticator secret, no passkey public keys. Copies from Users share the
// stored TOTP and Passkeys, so these are replaced and never blanked in place.
func (u User) withoutSecrets() User {
	u.Hash = ""
	if u.TOTP != nil {
		t := *u.TOTP
		t.Secret = ""
		u.TOTP = &t
	}
	u.Passkeys = copyPasskeys(u.Passkeys)
	for i := range u.Passkeys {
		u.Passkeys[i].PublicKey = ""
	}
	return u
}

// copyPasskeys copies the list and each passkey's transports, so what a
// caller gets back can be changed without touching the account.
func copyPasskeys(keys []Passkey) []Passkey {
	out := slices.Clone(keys)
	for i := range out {
		out[i].Transports = slices.Clone(out[i].Transports)
	}
	return out
}

// lookup returns the stored account, secrets included.
func (s *Service) lookup(username string) (User, bool) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[username]
	return u, ok
}

// edit changes one account under the file lock and saves it. fn must replace
// u.TOTP and u.Passkeys rather than edit them, because copies handed out by
// Users share them. It may return errUnchanged to save nothing.
func (s *Service) edit(username string, fn func(u *User) error) error {
	return s.exclusive(func() error {
		u, ok := s.users[username]
		if !ok {
			return fmt.Errorf("%w %q", ErrNoSuchUser, username)
		}
		switch err := fn(&u); {
		case errors.Is(err, errUnchanged):
			return nil
		case err != nil:
			return err
		}
		return s.putLocked(nil, u)
	})
}

// HasMFA reports whether the account has an authenticator app or
// a passkey.
func (s *Service) HasMFA(username string) bool {
	u, ok := s.lookup(username)
	return ok && hasMFA(u)
}

// MFAOf lists what an account has, never the secrets: its authenticator
// app and its passkeys.
func (s *Service) MFAOf(username string) (totp *TOTP, passkeys []Passkey) {
	u, ok := s.lookup(username)
	if !ok {
		return nil, nil
	}
	u = u.withoutSecrets()
	return u.TOTP, u.Passkeys
}

// UserID returns the account's WebAuthn user handle, making and saving
// one the first time.
func (s *Service) UserID(username string) (string, error) {
	known, ok := s.lookup(username)
	if !ok {
		return "", fmt.Errorf("%w %q", ErrNoSuchUser, username)
	}
	if known.ID != "" {
		return known.ID, nil
	}
	var id string
	err := s.edit(username, func(u *User) error {
		if u.ID != "" {
			id = u.ID
			return errUnchanged
		}
		made, err := randomHex(16)
		if err != nil {
			return err
		}
		u.ID, id = made, made
		return nil
	})
	return id, err
}

// EnableTOTP sets up an authenticator app for the account, replacing any
// it had.
func (s *Service) EnableTOTP(username, secret string, at time.Time) error {
	return s.setTOTP(username, secret, 0, at)
}

// ConfirmTOTP turns on an authenticator app that has just shown the code of
// step, and marks that step spent in the same write. Two writes would leave
// the app on, with a code that still signs in, when the second one fails.
func (s *Service) ConfirmTOTP(username, secret string, step int64, at time.Time) error {
	return s.setTOTP(username, secret, step, at)
}

func (s *Service) setTOTP(username, secret string, step int64, at time.Time) error {
	secret = strings.ToUpper(strings.TrimRight(secret, "="))
	if raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret); err != nil || len(raw) == 0 {
		return errBadSecret
	}
	if at.IsZero() {
		at = s.now()
	}
	return s.exclusive(func() error {
		u, ok := s.users[username]
		if !ok {
			return fmt.Errorf("%w %q", ErrNoSuchUser, username)
		}
		u.TOTP = &TOTP{Secret: secret, EnabledAt: at, LastStep: step}
		u.UpdatedAt = s.now()
		if err := s.putLocked(nil, u); err != nil {
			return err
		}
		s.mfa.dropFor(username)
		return nil
	})
}

// UseTOTPStep records an accepted step and refuses one at or before the
// last (replay). secret is the one TOTPSecret gave when the code was
// checked: an app removed or replaced since is ErrNoMFA, and the new app's
// last step stays.
func (s *Service) UseTOTPStep(username, secret string, step int64) error {
	return s.edit(username, func(u *User) error {
		if u.TOTP == nil || u.TOTP.Secret != secret {
			return ErrNoMFA
		}
		if step <= u.TOTP.LastStep {
			return ErrCodeUsed
		}
		t := *u.TOTP
		t.LastStep = step
		u.TOTP = &t
		return nil
	})
}

// TOTPSecret returns the authenticator secret, for checking a code and
// nothing else.
func (s *Service) TOTPSecret(username string) (string, bool) {
	u, ok := s.lookup(username)
	if !ok || u.TOTP == nil {
		return "", false
	}
	return u.TOTP.Secret, true
}

// AddPasskey adds a passkey; the account needs an authenticator app first.
// A credential another account holds is refused too.
func (s *Service) AddPasskey(username string, p Passkey) error {
	return s.edit(username, func(u *User) error {
		if u.TOTP == nil {
			return ErrTOTPFirst
		}
		for _, other := range s.users {
			if slices.ContainsFunc(other.Passkeys, func(k Passkey) bool { return k.ID == p.ID }) {
				return ErrPasskeyExists
			}
		}
		if p.CreatedAt.IsZero() {
			p.CreatedAt = s.now()
		}
		p.Transports = slices.Clone(p.Transports)
		u.Passkeys = append(slices.Clone(u.Passkeys), p)
		u.UpdatedAt = s.now()
		return nil
	})
}

// RemovePasskey removes one of the account's passkeys.
func (s *Service) RemovePasskey(username, id string) error {
	return s.edit(username, func(u *User) error {
		i := slices.IndexFunc(u.Passkeys, func(k Passkey) bool { return k.ID == id })
		if i < 0 {
			return ErrNoSuchPasskey
		}
		u.Passkeys = slices.Delete(slices.Clone(u.Passkeys), i, i+1)
		u.UpdatedAt = s.now()
		return nil
	})
}

// RenamePasskey gives one of the account's passkeys a new name.
func (s *Service) RenamePasskey(username, id, name string) error {
	return s.edit(username, func(u *User) error {
		i := slices.IndexFunc(u.Passkeys, func(k Passkey) bool { return k.ID == id })
		if i < 0 {
			return ErrNoSuchPasskey
		}
		if u.Passkeys[i].Name == name {
			return errUnchanged
		}
		keys := copyPasskeys(u.Passkeys)
		keys[i].Name = name
		u.Passkeys, u.UpdatedAt = keys, s.now()
		return nil
	})
}

// Passkeys lists the account's passkeys with their public keys, for
// checking a sign-in.
func (s *Service) Passkeys(username string) []Passkey {
	u, _ := s.lookup(username)
	return copyPasskeys(u.Passkeys)
}

// PasskeyOwner finds the account holding the passkey with this credential
// id, which no two accounts share: a sign-in that named no account learns it
// from the passkey. It returns the account's name and WebAuthn user handle,
// and the passkey with its public key.
func (s *Service) PasskeyOwner(id string) (username, handle string, key Passkey, ok bool) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for name, u := range s.users {
		if i := slices.IndexFunc(u.Passkeys, func(k Passkey) bool { return k.ID == id }); i >= 0 {
			return name, u.ID, copyPasskeys(u.Passkeys[i : i+1])[0], true
		}
	}
	return "", "", Passkey{}, false
}

// PasskeysOn reports whether any account has a passkey made on the host
// name.
func (s *Service) PasskeysOn(rpID string) bool {
	if rpID == "" {
		return false
	}
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.users {
		if slices.ContainsFunc(u.Passkeys, func(k Passkey) bool { return k.RPID == rpID }) {
			return true
		}
	}
	return false
}

// PasskeyUsed records a sign-in with a passkey: its new sign count and when.
// The count must rise above the stored one unless both are zero, which is
// webauthn.VerifyAssertion's rule checked again under the lock.
func (s *Service) PasskeyUsed(username, id string, signCount uint32, at time.Time) error {
	return s.edit(username, func(u *User) error {
		i := slices.IndexFunc(u.Passkeys, func(k Passkey) bool { return k.ID == id })
		if i < 0 {
			return ErrNoSuchPasskey
		}
		if stored := u.Passkeys[i].SignCount; (stored != 0 || signCount != 0) && signCount <= stored {
			return ErrPasskeyCounter
		}
		keys := slices.Clone(u.Passkeys)
		keys[i].SignCount, keys[i].LastUsed = signCount, at
		u.Passkeys = keys
		return nil
	})
}

// ClearMFA removes the authenticator app and every passkey. Open sessions
// stay; an account with nothing to clear is not an error.
func (s *Service) ClearMFA(username string) error {
	return s.edit(username, func(u *User) error {
		if !hasMFA(*u) {
			return errUnchanged
		}
		u.TOTP, u.Passkeys, u.UpdatedAt = nil, nil, s.now()
		return nil
	})
}

// pendingFor opens a pending sign-in for an account whose password was right
// and returns its token (32 random bytes, base64url), or "" when none could
// be made. It lasts 5 minutes. It runs under the lock PasswordSignIn holds, so
// it looks nothing up.
func (s *Service) pendingFor(cur User) string {
	return s.openPending(pendingSignIn{username: cur.Username, hash: cur.Hash, role: cur.RoleOf()})
}

// dropAll ends every pending step and every held challenge.
func (f *mfa) dropAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.pending)
	clear(f.challenges)
}

// dropFor ends the account's pending sign-ins that got past the password.
func (f *mfa) dropFor(username string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for token, p := range f.pending {
		if !p.passwordless && p.username == username {
			delete(f.pending, token)
			delete(f.challenges, token)
		}
	}
}

// pendingHolds reports whether the account behind a step that got past the
// password is as it was when the step opened; called with s.mu held.
func (s *Service) pendingHolds(p *pendingSignIn) bool {
	cur, ok := s.users[p.username]
	return ok && cur.Hash == p.hash && cur.RoleOf() == p.role
}

// StartPasskeyLogin opens a pending sign-in that a passkey finishes without
// the password, naming no account: the passkey tells whose it is. When the
// address or all addresses hold as many as they may, their oldest goes to
// make room.
func (s *Service) StartPasskeyLogin(remote string) string {
	return s.openPending(pendingSignIn{passwordless: true, from: limitKey(remote)})
}

func (s *Service) openPending(p pendingSignIn) string {
	token, err := randomSecret()
	if err != nil {
		return ""
	}
	now := s.now()
	p.expires = now.Add(pendingLife)
	f := s.mfa
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweep(now)
	if p.passwordless {
		f.evictPasswordless(maxPasswordlessFrom-1, func(q *pendingSignIn) bool { return q.from == p.from })
		f.evictPasswordless(maxPasswordless-1, func(*pendingSignIn) bool { return true })
	}
	f.pending[token] = &p
	return token
}

// evictPasswordless drops the oldest passwordless sign-ins match picks until
// at most keep of them are left; called with the lock held.
func (f *mfa) evictPasswordless(keep int, match func(*pendingSignIn) bool) {
	var held []string
	for token, p := range f.pending {
		if p.passwordless && match(p) {
			held = append(held, token)
		}
	}
	if len(held) <= keep {
		return
	}
	slices.SortFunc(held, func(a, b string) int { return f.pending[a].expires.Compare(f.pending[b].expires) })
	for _, token := range held[:len(held)-keep] {
		delete(f.pending, token)
		delete(f.challenges, token)
	}
}

// PendingUser names the account behind a live token, and says whether its
// sign-in got past the password.
func (s *Service) PendingUser(token string) (username string, passwordChecked bool, ok bool) {
	s.refresh()
	return s.peekPending(token)
}

func (s *Service) peekPending(token string) (username string, passwordChecked, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f := s.mfa
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweep(s.now())
	p, ok := f.pending[token]
	if !ok || (!p.passwordless && !s.pendingHolds(p)) {
		return "", false, false
	}
	return p.username, !p.passwordless, true
}

// PendingAttempt holds a rate-limit reservation for one pending MFA or
// passkey sign-in check until it is resolved, failed, or cancelled.
type PendingAttempt struct {
	s               *Service
	token           string
	remote          string
	username        string
	passwordChecked bool
	res             reservation
}

// BeginPending reserves one guess for a password-checked pending step before
// any secret is read or checked.
func (s *Service) BeginPending(token, remote string) (*PendingAttempt, error) {
	s.refresh()
	if s.limiter.blocked(remote) {
		return nil, ErrRateLimited
	}
	user, checked, ok := s.peekPending(token)
	if !ok || !checked {
		return nil, ErrPendingGone
	}
	res, ok := s.limiter.reserve(remote, user)
	if !ok {
		return nil, ErrRateLimited
	}
	return &PendingAttempt{
		s:               s,
		token:           token,
		remote:          remote,
		username:        user,
		passwordChecked: true,
		res:             res,
	}, nil
}

// BeginPasskey reserves one guess for a named or passwordless passkey step and
// takes its held challenge only after the reservation succeeds.
func (s *Service) BeginPasskey(token, remote string) (*PendingAttempt, []byte, error) {
	s.refresh()
	if s.limiter.blocked(remote) {
		return nil, nil, ErrRateLimited
	}
	user, checked, ok := s.peekPending(token)
	if !ok {
		return nil, nil, ErrPendingGone
	}
	var res reservation
	if checked {
		res, ok = s.limiter.reserve(remote, user)
	} else {
		res, ok = s.limiter.reserveAny(remote)
	}
	if !ok {
		return nil, nil, ErrRateLimited
	}
	challenge, ok := s.TakeChallenge(token)
	if !ok {
		s.limiter.cancel(&res)
		return nil, nil, ErrNoChallenge
	}
	return &PendingAttempt{
		s:               s,
		token:           token,
		remote:          remote,
		username:        user,
		passwordChecked: checked,
		res:             res,
	}, challenge, nil
}

// Username returns the account name for a password-checked step, or empty for
// a passwordless passkey step.
func (a *PendingAttempt) Username() string { return a.username }

// PasswordChecked reports whether the step already passed a password check.
func (a *PendingAttempt) PasswordChecked() bool { return a.passwordChecked }

// BlockedFor reports whether the address is shut out of trying username,
// including an in-flight flood observed when a passwordless step began.
func (a *PendingAttempt) BlockedFor(username string) bool {
	return a.s.limiter.blockedForReserved(&a.res, a.remote, username)
}

// Cancel refunds the attempt's reservation without counting a failure.
func (a *PendingAttempt) Cancel() {
	a.s.limiter.cancel(&a.res)
}

// Fail commits the attempt's reservation as a failure and updates the pending
// step's failure count. It is a no-op once the attempt has settled.
func (a *PendingAttempt) Fail() {
	shut, committed := a.s.limiter.commit(&a.res)
	if !committed {
		return
	}
	a.s.failPending(a.token, shut)
}

// Resolve ends a pending sign-in that got past the password with a session and
// forgives the address its failures against the account. The token works once.
func (a *PendingAttempt) Resolve(agent string) (*Session, error) {
	s := a.s
	if !s.limiter.isActive(&a.res) {
		return nil, ErrPendingGone
	}
	// Before any lock, so a change by another process counts at once.
	s.refresh()
	if s.limiter.confirmedBlockedFor(a.remote, a.username) {
		s.limiter.cancel(&a.res)
		return nil, ErrRateLimited
	}
	from := Client{Address: a.remote, Agent: agent}
	var sess *Session
	var persist bool
	err := ErrPendingGone
	s.mu.RLock()
	if p, ok := s.mfa.take(a.token, false, s.now()); ok && s.pendingHolds(p) {
		needPersist, admitErr := s.limiter.admitMemory(&a.res, a.remote, p.username)
		switch {
		case admitErr == nil:
			sess = s.sessions.createFrom(p.username, from)
			persist = needPersist
		case errors.Is(admitErr, errReservationSettled):
			err = ErrPendingGone
		default:
			err = admitErr
		}
	} else {
		s.limiter.cancel(&a.res)
	}
	s.mu.RUnlock()
	if persist {
		s.limiter.persist()
	}
	if sess == nil {
		return nil, err
	}
	return sess, nil
}

// ResolvePasskey ends a sign-in from StartPasskeyLogin as the account whose
// passkey answered it, forgiving the address its failures against username.
// The account must still hold the same user handle and passkey.
func (a *PendingAttempt) ResolvePasskey(username, handle, keyID, agent string) (*Session, error) {
	s := a.s
	if !s.limiter.isActive(&a.res) {
		return nil, ErrPendingGone
	}
	s.refresh()
	if s.limiter.blockedForReserved(&a.res, a.remote, username) {
		s.limiter.cancel(&a.res)
		return nil, ErrRateLimited
	}
	from := Client{Address: a.remote, Agent: agent}
	var sess *Session
	var persist bool
	var err error
	s.mu.RLock()
	_, taken := s.mfa.take(a.token, true, s.now())
	cur, known := s.users[username]
	switch {
	case !taken:
		s.limiter.cancel(&a.res)
		err = ErrPendingGone
	case !known:
		s.limiter.cancel(&a.res)
		err = fmt.Errorf("%w %q", ErrNoSuchUser, username)
	case cur.ID != handle || !slices.ContainsFunc(cur.Passkeys, func(k Passkey) bool { return k.ID == keyID }):
		s.limiter.cancel(&a.res)
		err = ErrPendingGone
	default:
		needPersist, admitErr := s.limiter.admitMemory(&a.res, a.remote, username)
		switch {
		case admitErr == nil:
			sess = s.sessions.createFrom(username, from)
			persist = needPersist
		case errors.Is(admitErr, errReservationSettled):
			err = ErrPendingGone
		default:
			err = admitErr
		}
	}
	s.mu.RUnlock()
	if persist {
		s.limiter.persist()
	}
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// take removes the live pending sign-in behind token and returns it, when it
// is passwordless or not as asked.
func (f *mfa) take(token string, passwordless bool, now time.Time) (*pendingSignIn, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweep(now)
	p, ok := f.pending[token]
	if !ok || p.passwordless != passwordless {
		return nil, false
	}
	delete(f.pending, token)
	return p, true
}

// failPending updates a pending step's failure count after its reservation has
// committed. Once the address is shut out the account's other pending steps
// end too; a passwordless step ends at its first failure.
func (s *Service) failPending(token string, shut bool) {
	f := s.mfa
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweep(s.now())
	p, ok := f.pending[token]
	if !ok {
		return
	}
	p.failures++
	switch {
	case p.passwordless:
		delete(f.pending, token)
		delete(f.challenges, token)
	case shut:
		for other, q := range f.pending {
			if !q.passwordless && q.username == p.username {
				delete(f.pending, other)
				delete(f.challenges, other)
			}
		}
	case p.failures >= pendingFailures:
		delete(f.pending, token)
		delete(f.challenges, token)
	}
}

// SetChallenge keeps a WebAuthn challenge against a token (a pending
// sign-in or a session id) for 2 minutes, or for 10 when the token starts
// with "totp:". It replaces any kept before.
func (s *Service) SetChallenge(token string, challenge []byte) {
	now := s.now()
	life := challengeLife
	if strings.HasPrefix(token, totpSetupPrefix) {
		life = totpSetupLife
	}
	f := s.mfa
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweep(now)
	f.challenges[token] = heldChallenge{data: slices.Clone(challenge), expires: now.Add(life)}
}

// TakeChallenge returns the challenge kept against the token and forgets it.
func (s *Service) TakeChallenge(token string) ([]byte, bool) {
	f := s.mfa
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweep(s.now())
	c, ok := f.challenges[token]
	delete(f.challenges, token)
	return c.data, ok
}

// BypassFile sits beside the users file. The command line writes it and the
// daemon reads it at every sign-in.
const BypassFile = "mfa-bypass.json" //nolint:gosec // a file name, not a credential

// Bypass is a stretch of time in which a sign-in skips MFA,
// started from the command line to get back into a router.
type Bypass struct {
	Until time.Time `json:"until"`
	// By is who started it, for the UI.
	By string `json:"by,omitempty"`
}

func readBypass(dir string, now time.Time) (Bypass, bool) {
	raw, err := os.ReadFile(filepath.Join(dir, BypassFile))
	if err != nil {
		return Bypass{}, false
	}
	var b Bypass
	if json.Unmarshal(raw, &b) != nil || !b.Until.After(now) {
		return Bypass{}, false
	}
	return b, true
}

// ReadBypass returns the bypass in dir; false when there is none, it
// cannot be read or it has ended.
func ReadBypass(dir string) (Bypass, bool) { return readBypass(dir, time.Now()) }

// WriteBypass starts a bypass in dir, replacing any other.
func WriteBypass(dir string, b Bypass) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, BypassFile), append(raw, '\n'), 0o600)
}

// ClearBypass ends the bypass in dir; none running is fine.
func ClearBypass(dir string) error {
	if err := os.Remove(filepath.Join(dir, BypassFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Bypass returns the bypass running now. It reads the file every time: the
// command line writes it while the daemon runs.
func (s *Service) Bypass() (Bypass, bool) { return readBypass(s.Dir(), s.now()) }

// Dir is the directory holding the users file and the bypass.
func (s *Service) Dir() string { return filepath.Dir(s.path) }

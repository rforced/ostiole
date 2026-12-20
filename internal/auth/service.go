package auth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"syscall"
	"time"

	"ostiole/internal/atomicfile"
)

// UsersFile is the account database inside the config directory. It is
// deliberately separate from config.json so credentials never end up in
// revisions or exports.
const UsersFile = "users.json"

var usernameRe = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,31}$`)

// Errors returned by Service.
var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrRateLimited        = errors.New("too many failed logins; try again later")
	ErrSetupDone          = errors.New("an account already exists")
	ErrInvalidUsername    = errors.New("username must be 1-32 lowercase letters, digits, '_', '.', or '-' and start with a letter")
	ErrUserExists         = errors.New("an account with that name already exists")
	ErrNoSuchUser         = errors.New("no such account")
	ErrLastAdmin          = errors.New("this is the only administrator; promote another account first")
	ErrLastAccount        = errors.New("cannot delete the last account")
	ErrUnknownRole        = errors.New("unknown role")
	ErrBusy               = errors.New("too many sign-ins at once; try again in a moment")
	// ErrStoreUnreadable is a write refused because the stored file it would
	// save over cannot be read or parsed.
	ErrStoreUnreadable = errors.New("a stored file cannot be read, so nothing was saved")
	// ErrStoreUnsaved is a change that could not be written to its stored
	// file. The error is an *UnsavedError, which names the file.
	ErrStoreUnsaved = errors.New("a stored file could not be saved, so nothing was changed")
	// ErrNoAdministrator is a restore of accounts none of which is an
	// administrator.
	ErrNoAdministrator = errors.New("the accounts include no administrator")
	// ErrUndoFailed is joined to the error of a change that failed and then
	// could not be taken back.
	ErrUndoFailed = errors.New("the change could not be undone")

	errChangeLost = errors.New("the account changed during a password change")
	errNamedTwice = errors.New("the restore names an account twice")
)

// UnsavedError is a write that failed on one stored file. File is the file's
// name, UsersFile or TokensFile, and Err is the cause, whose text Error
// keeps, paths included.
type UnsavedError struct {
	File string
	Err  error
}

func (e *UnsavedError) Error() string { return e.Err.Error() }
func (e *UnsavedError) Unwrap() error { return e.Err }

// Is matches ErrStoreUnsaved.
func (e *UnsavedError) Is(target error) bool { return target == ErrStoreUnsaved }

// hashSlots is how many passwords are hashed or checked at once (64 MiB each):
// sharedSlot is open to everyone, while reservedSlot stays reserved during a
// flood for trusted (address, name) sign-ins and password writes.
const hashSlots = 2

// hashWait is how long a sign-in waits for a slot before it is refused.
const hashWait = 5 * time.Second

// User is a local administrator.
type User struct {
	Username string `json:"username"`
	Hash     string `json:"hash"`
	// Role decides what this account may do. An account written before
	// roles existed has none, and is treated as an administrator: the router
	// had exactly one kind of user then.
	Role      Role      `json:"role,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
	// ID is the WebAuthn user handle, made the first time an account needs it.
	ID       string    `json:"id,omitempty"`
	TOTP     *TOTP     `json:"totp,omitempty"`
	Passkeys []Passkey `json:"passkeys,omitempty"`
}

// RoleOf returns the account's role, defaulting to administrator for an
// account that predates roles.
func (u User) RoleOf() Role {
	if u.Role.Valid() {
		return u.Role
	}
	return RoleAdmin
}

type usersFile struct {
	Version int `json:"version"`
	// Epoch changes when accounts are restored. A running daemon that sees it
	// change ends every session and pending step.
	Epoch string `json:"epoch,omitempty"`
	Users []User `json:"users"`
}

// Service is the authentication facade used by the API and CLI.
type Service struct {
	path     string
	now      func() time.Time
	sessions *sessionStore
	limiter  *limiter
	// setupLimit counts the wrong setup codes.
	setupLimit *setupLimiter
	// sharedSlot and reservedSlot cap concurrent argon2 computations at 2
	// (128 MiB). Untrusted sign-ins during a flood wait on sharedSlot alone
	// so trusted sign-ins and authenticated hashes keep reservedSlot.
	sharedSlot   chan struct{}
	reservedSlot chan struct{}
	hashWait     time.Duration

	// SessionLoadError says why the stored sessions could not be read, if
	// they could not. Everyone logs in again; nothing else breaks.
	SessionLoadError error

	// Lock order, for both stores: every file lock, then the mutexes, and the
	// tokens before the users in each. A mutex is never held while a file lock
	// is waited for, and nothing in Service calls Tokens. The sessions' and the
	// pending steps' mutexes are taken under mu, never one inside the other,
	// and nothing takes mu under either. The limiter's mutex is a leaf, taken
	// under mu or alone, and the limiter calls nothing. In sign-in paths, the
	// limiter's persistMu is taken only after mu and file locks are released.
	// Code that holds mu.RLock (verify's grant, a resolve) calls nothing that
	// takes mu again: a second read lock behind a waiting writer hangs.
	mu     sync.RWMutex
	users  map[string]User
	loaded stamp
	// epoch is the marker in users.json that a restore changes, and applied says
	// the first reload has run.
	epoch   string
	applied bool
	// failed is the stamp of a file that would not parse, so a broken file is
	// read once and not on every request.
	failed stamp

	mfa *mfa

	// beforeApply is a test seam: reloadLocked calls it after it has read the
	// file and before it applies it.
	beforeApply func()
	// beforeSave is a test seam: save calls it before it writes the file.
	beforeSave func()
	// afterHash is a test seam: verify calls it when the hash of the password
	// being checked returns.
	afterHash func()
	// afterNewHash is a test seam: hash calls it when the hash of a new
	// password returns.
	afterNewHash func()
}

// NewService loads (or lazily creates) the users file in dir, for the daemon.
func NewService(dir string) (*Service, error) { return openService(dir, false) }

// OpenAccounts opens the accounts in dir for a process that is not the daemon.
// Its session store is offline: nothing is loaded, a reload ends no sessions,
// and the changes it makes to them edit sessions.json as it is at that moment,
// so a command that waited cannot write back a session the daemon ended.
func OpenAccounts(dir string) (*Service, error) { return openService(dir, true) }

func openService(dir string, offline bool) (*Service, error) {
	s := &Service{
		path: filepath.Join(dir, UsersFile), now: time.Now, users: map[string]User{},
		sharedSlot: make(chan struct{}, 1), reservedSlot: make(chan struct{}, 1), hashWait: hashWait,
		mfa: newMFA(),
	}
	s.sessions = newSessionStore(dir, func() time.Time { return s.now() })
	s.sessions.offline = offline
	// Offline, the limiter keeps its sign-ins in memory: a write from here
	// would put back the daemon's file as it was when this process opened it.
	limits := dir
	if offline {
		limits = ""
	}
	s.limiter = newLimiter(limits, func() time.Time { return s.now() })
	s.setupLimit = newSetupLimiter(func() time.Time { return s.now() })
	s.mu.Lock()
	err := s.reloadLocked(true)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !offline {
		s.restoreSessions()
	}
	// Made now, so the first unknown-user sign-in is not the slow one.
	dummyHash()
	return s, nil
}

// restoreSessions brings the sessions back after a restart.
func (s *Service) restoreSessions() {
	// Sessions outlive a restart so an update does not log everybody out.
	// A file that will not load is not fatal: the worst it costs is a
	// round of logins, which is better than a daemon that will not start.
	if err := s.sessions.load(); err != nil {
		s.SessionLoadError = err
	}
	// Anyone whose account went away while the daemon was down loses their
	// session with it.
	s.mu.RLock()
	known := make(map[string]bool, len(s.users))
	for name := range s.users {
		known[name] = true
	}
	s.mu.RUnlock()
	s.sessions.keepOnly(known)
}

// reloadLocked reads the users file and applies it, with s.mu held, so a save
// cannot land between the read and the apply and be undone by it. Unless
// force is set it does nothing when the file is the one last read. When users
// changed on disk (e.g. `ostiole reset-password` while the daemon runs) their
// sessions are dropped, and when its epoch changed or the file went, every
// session is, unless the store is offline (see OpenAccounts).
func (s *Service) reloadLocked(force bool) error {
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		// Only a file that was there ends what it held; with none ever read,
		// a writer's own birth drops what its name had, after its save.
		if s.loaded != (stamp{}) || len(s.users) > 0 || s.epoch != "" {
			s.endAllLocked()
		}
		s.epoch = ""
		s.users = map[string]User{}
		s.loaded, s.failed = stamp{}, stamp{}
		s.applied = true
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	// The stamp comes from the descriptor the content is read from, so the two
	// belong to one file.
	st := stampOf(info)
	if !force && (st == s.loaded || st == s.failed) {
		return nil
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	var uf usersFile
	if err := json.Unmarshal(raw, &uf); err != nil {
		s.failed = st
		return fmt.Errorf("parse %s: %w", s.path, err)
	}
	if s.beforeApply != nil {
		s.beforeApply()
	}
	next := map[string]User{}
	for _, u := range uf.Users {
		next[u.Username] = u
	}
	if uf.Epoch != s.epoch {
		s.endAllLocked()
	}
	s.epoch = uf.Epoch
	for name, old := range s.users {
		nu, ok := next[name]
		if !ok || nu.Hash != old.Hash {
			s.sessions.endAfterReload(name)
		}
		if !ok || nu.Hash != old.Hash || nu.RoleOf() != old.RoleOf() {
			s.mfa.dropFor(name)
		}
	}
	s.users = next
	s.loaded, s.failed = st, stamp{}
	s.applied = true
	return nil
}

// endAllLocked ends every session and pending step, with s.mu held. It is for
// a file that changed in a way no account's own drop covers (a restore, a file
// that went and came back), and does nothing in the first apply of a process,
// which only adopts what is there, so a restart keeps the sessions made since a
// restore, and nothing in an offline store, whose process leaves the daemon's
// sessions to whoever changed the file.
func (s *Service) endAllLocked() {
	if s.applied && !s.sessions.offline {
		_ = s.sessions.clear()
		s.mfa.dropAll()
	}
}

// refresh reloads the file if it changed, logging nothing on failure so a
// transient error never locks admins out of a working in-memory state. The
// check for "unchanged" is a stat and a read lock: the read and the apply
// happen together under the write lock.
func (s *Service) refresh() {
	var st stamp
	if info, err := os.Stat(s.path); err == nil {
		st = stampOf(info)
	} else if !errors.Is(err, os.ErrNotExist) {
		return
	}
	s.mu.RLock()
	same := st == s.loaded || (st != stamp{} && st == s.failed)
	s.mu.RUnlock()
	if same {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
}

// putLocked takes out the accounts named in out and puts in the ones in in,
// then saves, with s.mu held. Memory is what the file holds: when the save
// fails every name it touched gets back the entry it had, or none.
func (s *Service) putLocked(out []string, in ...User) error {
	type prior struct {
		user User
		had  bool
	}
	was := make(map[string]prior, len(out)+len(in))
	note := func(name string) {
		if _, seen := was[name]; !seen {
			u, had := s.users[name]
			was[name] = prior{u, had}
		}
	}
	for _, name := range out {
		note(name)
	}
	for _, u := range in {
		note(u.Username)
	}
	for _, name := range out {
		delete(s.users, name)
	}
	for _, u := range in {
		s.users[u.Username] = u
	}
	if err := s.save(); err != nil {
		for name, p := range was {
			if p.had {
				s.users[name] = p.user
			} else {
				delete(s.users, name)
			}
		}
		return err
	}
	return nil
}

func (s *Service) save() (err error) {
	defer func() {
		if err != nil {
			err = &UnsavedError{File: UsersFile, Err: err}
		}
	}()
	if s.beforeSave != nil {
		s.beforeSave()
	}
	f := usersFile{Version: 1, Epoch: s.epoch}
	for _, u := range s.users {
		f.Users = append(f.Users, u)
	}
	sort.Slice(f.Users, func(i, j int) bool { return f.Users[i].Username < f.Users[j].Username })
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(s.path, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	if info, err := os.Stat(s.path); err == nil {
		s.loaded = stampOf(info)
	}
	return nil
}

// NeedsSetup reports whether no account exists yet.
func (s *Service) NeedsSetup() bool {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.users) == 0
}

// Role reports what an account may do; an unknown account gets the
// weakest role rather than an error, so a caller cannot be surprised into
// granting more than it meant to.
func (s *Service) Role(username string) Role {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[username]
	if !ok {
		return RoleViewer
	}
	return u.RoleOf()
}

// Account looks one account up, without its password hash or MFA
// secrets. The second result is false when there is no such account, which is how a caller
// tells a rename or a password reset for a name that does not exist from
// one that does.
func (s *Service) Account(username string) (User, bool) {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[username]
	if !ok {
		return User{}, false
	}
	u = u.withoutSecrets()
	u.Role = u.RoleOf()
	return u, true
}

// Accounts lists accounts with their roles, for the UI, without password
// hashes or MFA secrets.
func (s *Service) Accounts() []User {
	out := s.Users()
	for i := range out {
		out[i] = out[i].withoutSecrets()
		out[i].Role = out[i].RoleOf()
	}
	return out
}

// Usernames lists accounts.
func (s *Service) Usernames() []string {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.users))
	for n := range s.users {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Users returns every account, password hashes and MFA secrets
// included, sorted by name. It exists for backups; nothing that answers a
// request should use it.
func (s *Service) Users() []User {
	s.refresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// Restore replaces every account with the given set, which is how a
// backup brings its administrators back. A set that would lock everyone out
// is refused: an empty one, or one with no administrator. So is one with a
// name twice or a role that is not known; an account with no role is an
// administrator. Every session, pending step and challenge ends with it. It
// looks at no token; RestoreAccounts is the one to call where tokens are kept.
func (s *Service) Restore(users []User) error {
	if err := CheckRestore(users); err != nil {
		return err
	}
	return s.exclusive(func() error {
		_, err := s.restoreLocked(users, nil)
		return err
	})
}

// CheckRestore refuses a set of accounts that cannot replace the router's.
func CheckRestore(users []User) error {
	if len(users) == 0 {
		return errors.New("a restore needs at least one account")
	}
	seen := make(map[string]bool, len(users))
	admin := false
	for _, u := range users {
		if !usernameRe.MatchString(u.Username) {
			return ErrInvalidUsername
		}
		if seen[u.Username] {
			return fmt.Errorf("%w: %q", errNamedTwice, u.Username)
		}
		seen[u.Username] = true
		if u.Hash == "" {
			return fmt.Errorf("account %q has no password", u.Username)
		}
		if u.Role != "" && !u.Role.Valid() {
			return fmt.Errorf("%w %q on account %q", ErrUnknownRole, u.Role, u.Username)
		}
		admin = admin || u.RoleOf() == RoleAdmin
	}
	if !admin {
		return ErrNoAdministrator
	}
	return nil
}

// restoreLocked replaces the accounts with s.mu held, under a new epoch. carry
// is as for renameLocked: it runs before the save, and when the save fails what
// it returned runs, and the old accounts and the old epoch come back. After a
// save that worked every session, pending step and challenge ends; cleared is
// the error of ending the stored sessions, which does not undo the restore.
func (s *Service) restoreLocked(users []User, carry carry) (cleared, err error) {
	undo, err := runCarry(carry)
	if err != nil {
		return nil, err
	}
	old, oldEpoch := s.users, s.epoch
	s.users = make(map[string]User, len(users))
	for _, u := range users {
		s.users[u.Username] = u
	}
	s.epoch = newEpoch()
	if err := s.save(); err != nil {
		s.users, s.epoch = old, oldEpoch
		return nil, undone(err, undo)
	}
	removeSetupCode(filepath.Dir(s.path))
	cleared = s.sessions.clear()
	s.mfa.dropAll()
	return cleared, nil
}

// newEpoch is a random marker, with no meaning outside users.json.
func newEpoch() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// turn waits for an argon2 hashing slot; the caller gives it back.
// When allowReserved is false, only sharedSlot may be taken. Otherwise both
// slots are eligible, checking the preferred slot first without blocking.
func (s *Service) turn(preferReserved, allowReserved bool) (func(), error) {
	shared, reserved := s.sharedSlot, s.reservedSlot
	if !allowReserved {
		select {
		case shared <- struct{}{}:
			return func() { <-shared }, nil
		default:
		}
		t := time.NewTimer(s.hashWait)
		defer t.Stop()
		select {
		case shared <- struct{}{}:
			return func() { <-shared }, nil
		case <-t.C:
			return nil, ErrBusy
		}
	}
	first, second := shared, reserved
	if preferReserved {
		first, second = reserved, shared
	}
	select {
	case first <- struct{}{}:
		return func() { <-first }, nil
	default:
	}
	select {
	case second <- struct{}{}:
		return func() { <-second }, nil
	default:
	}
	t := time.NewTimer(s.hashWait)
	defer t.Stop()
	select {
	case first <- struct{}{}:
		return func() { <-first }, nil
	case second <- struct{}{}:
		return func() { <-second }, nil
	case <-t.C:
		return nil, ErrBusy
	}
}

// turnFor picks a hashing slot for a sign-in check. During a flood only an
// address trusted for username may claim reservedSlot.
func (s *Service) turnFor(remote, username string) (func(), error) {
	flood, trusted := s.limiter.floodAndTrust(remote, username)
	return s.turn(flood && trusted, !flood || trusted)
}

func (s *Service) busySlots() int {
	return len(s.sharedSlot) + len(s.reservedSlot)
}

// hash is HashPassword in its turn.
func (s *Service) hash(password string) (string, error) {
	if err := checkPassword(password); err != nil {
		return "", err
	}
	done, err := s.turn(true, true)
	if err != nil {
		return "", err
	}
	defer done()
	h, err := HashPassword(password)
	if s.afterNewHash != nil {
		s.afterNewHash()
	}
	return h, err
}

// Setup creates the first account, as an administrator: the operator
// running first-run setup has to be able to manage everything afterwards.
// It fails once any account exists. The check is made again under the
// lock the write takes, so two setups racing each other, or one racing
// `ostiole reset-password`, leave one account rather than two. It asks for no
// setup code and counts nothing against an address, so it is not for a request
// from outside, and it looks at no token. SetupAccount is the one to call where
// a client sends the code and where tokens are kept.
func (s *Service) Setup(username, password string) error {
	hash, err := s.setupHash(username, password)
	if err != nil {
		return err
	}
	return s.exclusive(func() error { return s.setupLocked(username, hash, nil, nil) })
}

// setupHash is what Setup does before it takes a lock: the cheap checks first,
// so a request after setup never costs a hash, then the hash.
func (s *Service) setupHash(username, password string) (string, error) {
	if !s.NeedsSetup() {
		return "", ErrSetupDone
	}
	if !usernameRe.MatchString(username) {
		return "", ErrInvalidUsername
	}
	return s.hash(password)
}

// setupLocked makes the first account with s.mu held. carry is as for
// renameLocked, except that what it did is never undone. admit, when set, runs
// after the check that no account exists and decides whether to go on.
func (s *Service) setupLocked(username, hash string, carry carry, admit func() error) error {
	if len(s.users) > 0 {
		return ErrSetupDone
	}
	if admit != nil {
		if err := admit(); err != nil {
			return err
		}
	}
	return s.bornLocked(User{Username: username, Hash: hash, Role: RoleAdmin}, carry)
}

// bornLocked saves a new account with s.mu held, and ends whatever sessions
// and pending steps the name had before, so the account does not inherit them.
// carry runs after the caller's checks and before the save.
func (s *Service) bornLocked(u User, carry carry) error {
	if _, err := runCarry(carry); err != nil {
		return err
	}
	u.CreatedAt = s.now()
	u.UpdatedAt = u.CreatedAt
	if err := s.putLocked(nil, u); err != nil {
		return err
	}
	removeSetupCode(filepath.Dir(s.path))
	s.endAccessLocked(u.Username)
	s.limiter.moveName(u.Username, "")
	return nil
}

// endAccessLocked ends the sessions and the pending steps of a name, with s.mu
// held and after the save that made the change they answer to.
func (s *Service) endAccessLocked(username string) {
	s.sessions.deleteUser(username)
	s.mfa.dropFor(username)
}

// exclusive runs fn with the users file locked against other processes and
// read fresh, and the accounts locked against this one, so what fn checks
// is still true when it writes.
func (s *Service) exclusive(fn func() error) error {
	release, err := lockFile(filepath.Dir(s.path), usersLockFile)
	if err != nil {
		return &UnsavedError{File: UsersFile, Err: err}
	}
	defer release()
	return s.exclusiveHeld(fn)
}

// exclusiveHeld is the part of exclusive after the file lock, which the caller
// holds. It takes the mutex and reads the file fresh.
func (s *Service) exclusiveHeld(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Read every time, whatever the stamp says: what fn checks must be what
	// is in the file at this moment, and the stamp cannot promise that. A file
	// that cannot be read stops the write: the map in memory may be older than
	// the file, and saving it would bring back what an outside write removed.
	if err := s.reloadLocked(true); err != nil {
		return fmt.Errorf("%w: %w", ErrStoreUnreadable, err)
	}
	return fn()
}

// usersLockFile is the lock the writers of the users file take, beside it.
const usersLockFile = ".users.lock"

// lockFile takes the exclusive lock of the file called name in dir, waiting
// for it, and returns what releases it.
func lockFile(dir, name string) (release func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	// Unlock explicitly before Close so an inherited copy in a concurrently
	// forked child pre-exec cannot keep the flock held.
	return sync.OnceFunc(func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}), nil
}

// CreateUser adds an account. It is separate from SetPassword so that
// creating an account is never something a typo does: a name that is
// already taken is an error here, not a silent password reset. It looks at no
// token; CreateAccount is the one to call where tokens are kept.
func (s *Service) CreateUser(username, password string, role Role) error {
	hash, err := s.createHash(username, password, role)
	if err != nil {
		return err
	}
	return s.exclusive(func() error { return s.createLocked(username, hash, role, nil) })
}

// createHash is what CreateUser does before it takes a lock: the checks, then
// the hash.
func (s *Service) createHash(username, password string, role Role) (string, error) {
	if !usernameRe.MatchString(username) {
		return "", ErrInvalidUsername
	}
	if !role.Valid() {
		return "", fmt.Errorf("%w %q", ErrUnknownRole, role)
	}
	return s.hash(password)
}

// createLocked adds the account with s.mu held. carry is as for setupLocked.
func (s *Service) createLocked(username, hash string, role Role, carry carry) error {
	if _, taken := s.users[username]; taken {
		return ErrUserExists
	}
	return s.bornLocked(User{Username: username, Hash: hash, Role: role}, carry)
}

// setHashLocked gives the account a new password hash, saves, and ends its
// sessions and pending steps; called inside exclusive.
func (s *Service) setHashLocked(u User, hash string) error {
	u.Hash = hash
	u.UpdatedAt = s.now()
	if err := s.putLocked(nil, u); err != nil {
		return err
	}
	s.endAccessLocked(u.Username)
	return nil
}

// SetPassword sets an existing account's password and ends its sessions. It
// never makes an account: a reset that lost to a delete must not bring the
// account back.
func (s *Service) SetPassword(username, password string) error {
	if !usernameRe.MatchString(username) {
		return ErrInvalidUsername
	}
	hash, err := s.hash(password)
	if err != nil {
		return err
	}
	return s.exclusive(func() error {
		u, ok := s.users[username]
		if !ok {
			return fmt.Errorf("%w %q", ErrNoSuchUser, username)
		}
		return s.setHashLocked(u, hash)
	})
}

// ResetOrCreateAdmin is the console's recovery, for a router nobody can sign
// in to: it sets the password of an account that exists and leaves its role,
// or makes the account as an administrator when there is none. It says which.
// It looks at no token; ResetOrCreateAdminAccount is the one to call where
// tokens are kept.
func (s *Service) ResetOrCreateAdmin(username, password string) (created bool, err error) {
	if !usernameRe.MatchString(username) {
		return false, ErrInvalidUsername
	}
	hash, err := s.hash(password)
	if err != nil {
		return false, err
	}
	err = s.exclusive(func() error {
		found, err := s.resetLocked(username, hash)
		if err != nil || found {
			return err
		}
		created = true
		return s.bornLocked(User{Username: username, Hash: hash, Role: RoleAdmin}, nil)
	})
	return created && err == nil, err
}

// resetLocked gives an account that exists a new password hash, with s.mu held.
// It says whether the account was there; when it was not, nothing is written.
func (s *Service) resetLocked(username, hash string) (found bool, err error) {
	u, ok := s.users[username]
	if !ok {
		return false, nil
	}
	return true, s.setHashLocked(u, hash)
}

// Rename changes an account's username, keeping its password, its role,
// and its sessions. Sessions follow the name because renaming yourself is
// the one change an administrator may make to their own account, and it
// would be a poor one if it logged them out.
func (s *Service) Rename(username, next string) error {
	if !usernameRe.MatchString(next) {
		return ErrInvalidUsername
	}
	return s.exclusive(func() error { return s.renameLocked(username, next, nil) })
}

// carry changes what belongs to an account (its tokens) along with the
// account, with the locks of both stores held. It returns what puts that
// back, or nil when it changed nothing.
type carry func() (undo func() error, err error)

// renameLocked renames the account with s.mu held. carry runs after every
// check has passed and before the save, so a rename that is refused moves
// nothing; when the save then fails, what it returned runs, and if that fails
// too the error joins ErrUndoFailed.
func (s *Service) renameLocked(username, next string, carry carry) error {
	was, ok := s.users[username]
	if !ok {
		return fmt.Errorf("%w %q", ErrNoSuchUser, username)
	}
	if next == username {
		return nil
	}
	if _, taken := s.users[next]; taken {
		return ErrUserExists
	}
	undo, err := runCarry(carry)
	if err != nil {
		return err
	}
	renamed := was
	renamed.Username = next
	renamed.UpdatedAt = s.now()
	if err := s.putLocked([]string{username}, renamed); err != nil {
		return undone(err, undo)
	}
	// The new name had no account, so what it left is not the account's: its
	// sessions end as the old name's move onto it, and its steps with them.
	s.sessions.rename(username, next)
	s.mfa.dropFor(username)
	s.mfa.dropFor(next)
	s.limiter.moveName(username, next)
	return nil
}

func runCarry(c carry) (undo func() error, err error) {
	if c == nil {
		return nil, nil
	}
	return c()
}

// undone is err, joined with ErrUndoFailed when undo is set and fails.
func undone(err error, undo func() error) error {
	if undo == nil {
		return err
	}
	if uerr := undo(); uerr != nil {
		return errors.Join(err, fmt.Errorf("%w: %w", ErrUndoFailed, uerr))
	}
	return err
}

// SetRole changes what an account may do. The last administrator keeps
// the role: a router with nobody who can manage accounts is a router you have
// to rebuild.
func (s *Service) SetRole(username string, role Role) error {
	if !role.Valid() {
		return fmt.Errorf("%w %q", ErrUnknownRole, role)
	}
	return s.exclusive(func() error {
		u, ok := s.users[username]
		if !ok {
			return fmt.Errorf("%w %q", ErrNoSuchUser, username)
		}
		if u.RoleOf() == RoleAdmin && role != RoleAdmin && s.countAdmins() == 1 {
			return ErrLastAdmin
		}
		u.Role = role
		u.UpdatedAt = s.now()
		if err := s.putLocked(nil, u); err != nil {
			return err
		}
		s.mfa.dropFor(username)
		return nil
	})
}

// countAdmins is called with the lock held.
func (s *Service) countAdmins() int {
	n := 0
	for _, u := range s.users {
		if u.RoleOf() == RoleAdmin {
			n++
		}
	}
	return n
}

// DeleteUser removes an account and its sessions. The last account cannot
// be removed.
func (s *Service) DeleteUser(username string) error {
	return s.exclusive(func() error { return s.deleteLocked(username, nil) })
}

// deleteLocked deletes the account with s.mu held. carry is as for
// renameLocked.
func (s *Service) deleteLocked(username string, carry carry) error {
	gone, ok := s.users[username]
	if !ok {
		return fmt.Errorf("%w %q", ErrNoSuchUser, username)
	}
	if len(s.users) == 1 {
		return ErrLastAccount
	}
	if gone.RoleOf() == RoleAdmin && s.countAdmins() == 1 {
		return ErrLastAdmin
	}
	undo, err := runCarry(carry)
	if err != nil {
		return err
	}
	if err := s.putLocked([]string{username}); err != nil {
		return undone(err, undo)
	}
	s.endAccessLocked(username)
	s.limiter.moveName(username, "")
	return nil
}

// dummyHash keeps unknown-user logins as slow as wrong-password logins.
var dummyHash = sync.OnceValue(func() string {
	h, _ := HashPassword("not-a-real-password-just-for-timing")
	return h
})

// verify checks a password under the sign-in limiter. It counts a failure
// against remote and leaves a success to the caller, which knows whether the
// sign-in is done.
//
// When the hash returns it refreshes on every path, so a wrong guess and an
// unknown name cost what a match does, and runs afterRefresh (when there is
// one) outside any lock, for what a caller must read at that moment and
// cannot read under the lock. After a match it takes s.mu.RLock and
// runs grant (when there is one) under it, only if the account still has the
// hash and role the check began with. Every writer and every reload changes
// the accounts under the write lock, so a change lands wholly before this
// look or wholly after the grant, and the writer's own drop ends what grant
// made. An account that changed during the hash reads as a wrong password.
func (s *Service) verify(username, password, remote string, afterRefresh func(), grant func(cur User, res *reservation) (persist bool)) (User, error) {
	if s.limiter.blockedFor(remote, username) {
		return User{}, ErrRateLimited
	}
	done, err := s.turnFor(remote, username)
	if err != nil {
		return User{}, err
	}
	// The slot goes back once this one is counted, so the next sign-in from
	// the same address to get it sees the failure.
	defer done()
	// Reserve before reading the account so concurrent checks cannot pass the
	// limit together. The deferred commit runs before done().
	res, ok := s.limiter.reserve(remote, username)
	if !ok {
		return User{}, ErrRateLimited
	}
	defer s.limiter.commit(&res)
	s.refresh()
	s.mu.RLock()
	u, ok := s.users[username]
	s.mu.RUnlock()
	hash := dummyHash()
	if ok {
		hash = u.Hash
	}
	match, err := VerifyPassword(hash, password)
	if s.afterHash != nil {
		s.afterHash()
	}
	s.refresh()
	if afterRefresh != nil {
		afterRefresh()
	}
	if err == nil && match && ok {
		s.mu.RLock()
		cur, still := s.users[username]
		if still && cur.Hash == u.Hash && cur.RoleOf() == u.RoleOf() {
			var persist bool
			if grant != nil {
				persist = grant(cur, &res)
			} else {
				s.limiter.cancel(&res)
			}
			s.mu.RUnlock()
			if persist {
				s.limiter.persist()
			}
			return cur, nil
		}
		s.mu.RUnlock()
	}
	return User{}, ErrInvalidCredentials
}

// Authenticate checks the password under the sign-in limiter and makes no
// session. While the account still owes MFA the address is not forgiven its
// earlier failures against the account: a stolen password would otherwise
// buy fresh tries at the code each time it was entered.
func (s *Service) Authenticate(username, password, remote string) error {
	var bypassed, limited bool
	readBypass := func() { _, bypassed = s.Bypass() }
	_, err := s.verify(username, password, remote, readBypass, func(cur User, res *reservation) bool {
		if hasMFA(cur) && !bypassed {
			limited = !s.limiter.release(res, remote, username)
			return false
		}
		persist, admitErr := s.limiter.admitMemory(res, remote, username)
		limited = admitErr != nil
		return persist
	})
	if err != nil {
		return err
	}
	if limited {
		return ErrRateLimited
	}
	return nil
}

// Login checks credentials, applying per-address rate limiting, and
// returns a new session on success. remote should be the client IP.
func (s *Service) Login(username, password, remote string) (*Session, error) {
	return s.LoginFrom(username, password, Client{Address: remote})
}

// LoginFrom is Login for a client whose address and user agent the
// session keeps.
func (s *Service) LoginFrom(username, password string, from Client) (*Session, error) {
	var sess *Session
	_, err := s.verify(username, password, from.Address, nil, func(cur User, res *reservation) bool {
		persist, admitErr := s.limiter.admitMemory(res, from.Address, username)
		if admitErr == nil {
			sess = s.sessions.createFrom(cur.Username, from)
		}
		return persist
	})
	switch {
	case err != nil:
		return nil, err
	case sess == nil:
		return nil, ErrRateLimited
	}
	return sess, nil
}

// PasswordSignIn ends the first step of a sign-in: a session, or the token of
// a pending MFA step when the account owes one and no bypass is running.
// Exactly one of the two comes back with a nil error. The address is forgiven
// its failures against the account only when no MFA is due, as Authenticate
// does.
func (s *Service) PasswordSignIn(username, password string, from Client) (sess *Session, pending string, err error) {
	// Read when the hash has returned, so a bypass that ends meanwhile counts,
	// and outside the lock, which a grant must not take a file under.
	var bypassed, limited bool
	readBypass := func() { _, bypassed = s.Bypass() }
	_, err = s.verify(username, password, from.Address, readBypass, func(cur User, res *reservation) bool {
		if hasMFA(cur) && !bypassed {
			if !s.limiter.release(res, from.Address, username) {
				limited = true
				return false
			}
			pending = s.pendingFor(cur)
			return false
		}
		persist, admitErr := s.limiter.admitMemory(res, from.Address, username)
		if admitErr != nil {
			limited = true
			return false
		}
		sess = s.sessions.createFrom(cur.Username, from)
		return persist
	})
	switch {
	case err != nil:
		return nil, "", err
	case limited:
		return nil, "", ErrRateLimited
	case sess != nil:
		return sess, "", nil
	case pending == "":
		return nil, "", errNoPending
	}
	return nil, pending, nil
}

// ChangePassword sets the account's password on its current one and returns a
// fresh session, the account's other sessions and pending steps ended. The
// new password is hashed before the lock is taken, so the account is looked
// at again inside it: it must still exist with the hash the current password
// matched, or the change lost to a rename, a reset or a delete and reads as a
// wrong current password. So does a restore, even of the same hashes: the look
// compares the epoch read before the current password was checked, so a
// restore during either hash loses the change. The second look compares no
// role, so a demotion during the new hash does not stop the change; the check
// of the current password compares hash and role, so one during that first
// hash does, as it does for any sign-in. The change is also the session's that
// asked: one that ended before the write, by a restore, a sign-out or its own
// expiry, loses it the same way, since the handler looked at the session
// before it read the body.
func (s *Service) ChangePassword(username, sessionID, current, next string, from Client) (*Session, error) {
	// First, so the answer for a new password that is too weak never depends
	// on whether the current one was right.
	if err := checkPassword(next); err != nil {
		return nil, err
	}
	s.refresh()
	s.mu.RLock()
	epoch := s.epoch
	s.mu.RUnlock()
	var limited bool
	matched, err := s.verify(username, current, from.Address, nil, func(cur User, res *reservation) bool {
		limited = !s.limiter.release(res, from.Address, cur.Username)
		return false
	})
	if err != nil {
		return nil, err
	}
	if limited {
		return nil, ErrRateLimited
	}
	hash, err := s.hash(next)
	if err != nil {
		return nil, err
	}
	var sess *Session
	var needPersist bool
	err = s.exclusive(func() error {
		u, ok := s.users[username]
		if !ok || u.Hash != matched.Hash || s.epoch != epoch {
			return errChangeLost
		}
		if asker, live := s.sessions.peek(sessionID); !live || asker.Username != username {
			return errChangeLost
		}
		persist, admitErr := s.limiter.admitMemory(nil, from.Address, username)
		if admitErr != nil {
			return admitErr
		}
		needPersist = persist
		if err := s.setHashLocked(u, hash); err != nil {
			return err
		}
		sess = s.sessions.createFrom(username, from)
		return nil
	})
	if needPersist {
		s.limiter.persist()
	}
	switch {
	case errors.Is(err, errChangeLost):
		return nil, ErrInvalidCredentials
	case err != nil:
		return nil, err
	}
	return sess, nil
}

// Blocked reports whether the address has reached its failure limit.
func (s *Service) Blocked(remote string) bool { return s.limiter.blocked(remote) }

// BlockedFor reports whether the address has reached its failure limit.
func (s *Service) BlockedFor(remote, username string) bool {
	return s.limiter.blockedFor(remote, username)
}

// Session resolves a session ID, refreshing its idle timer.
func (s *Service) Session(id string) (*Session, bool) {
	sess, _, ok := s.Resolve(id, true)
	return sess, ok
}

// SignIn starts a session for an account the caller has just created.
// Checking the password again would cost a second hash, and could be
// refused for want of a slot after the account was made.
func (s *Service) SignIn(username string) (*Session, error) {
	return s.SignInFrom(username, Client{})
}

// Peek resolves a session ID without counting as use of it: a response
// that stays open, like a log stream, checks it is still wanted this way,
// and must not keep the session from idling out.
func (s *Service) Peek(id string) (*Session, bool) {
	sess, _, ok := s.Resolve(id, false)
	return sess, ok
}

// Logout ends a session.
func (s *Service) Logout(id string) {
	s.sessions.delete(id)
}

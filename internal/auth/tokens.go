package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"ostiole/internal/atomicfile"
)

// Role decides what an account or a token may do. There are three
// because an appliance has three kinds of user: whoever owns the router,
// whoever changes the rules, and whatever is reading the dashboard.
type Role string

// Roles, from most to least.
const (
	// RoleAdmin can do everything, including managing accounts, tokens,
	// certificates, and updates.
	RoleAdmin Role = "admin"
	// RoleOperator can change and apply the configuration, but not the
	// things that decide who gets in or what the router runs.
	RoleOperator Role = "operator"
	// RoleViewer can look, and nothing else.
	RoleViewer Role = "viewer"
)

var roleRank = map[Role]int{RoleAdmin: 3, RoleOperator: 2, RoleViewer: 1}

// Allows reports whether this role is at least as strong as need.
func (r Role) Allows(need Role) bool { return roleRank[r] >= roleRank[need] }

// Valid reports whether the role is one of the three.
func (r Role) Valid() bool { _, ok := roleRank[r]; return ok }

// TokenPrefix marks an Ostiole API token, so one that leaks into a log
// or a repository is recognisable for what it is.
const TokenPrefix = "ost_"

// TokensFile holds the API tokens, beside the users file.
const TokensFile = "tokens.json"

// Errors tokens can produce.
var (
	ErrTokenNotFound = errors.New("no such token")
	ErrInvalidToken  = errors.New("invalid API token")
	ErrTokenExpired  = errors.New("this API token has expired")
)

// Token is an API credential. Only its hash is kept: the secret is shown
// once, when it is created, and cannot be recovered afterwards.
type Token struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Role      Role      `json:"role"`
	Hash      string    `json:"hash"`
	CreatedAt time.Time `json:"createdAt"`
	CreatedBy string    `json:"createdBy,omitempty"`
	// Owner is the account the token belongs to; empty for a router token.
	Owner       string     `json:"owner,omitempty"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt  *time.Time `json:"lastUsedAt,omitempty"`
	Description string     `json:"description,omitempty"`
	// Certificates the token may fetch, and nothing else.
	Certificates []string `json:"certificates,omitempty"`
	// Metrics has the token read the metrics, and nothing else: what a
	// monitoring system scrapes with needs no logs or configuration.
	Metrics bool `json:"metrics,omitempty"`
}

// Limits narrows what a token may do below its role.
type Limits struct {
	// Certificates the token may fetch, and nothing else.
	Certificates []string
	// Metrics has the token read the metrics, and nothing else.
	Metrics bool
}

// Expired reports whether the token is past its expiry.
func (t Token) Expired(now time.Time) bool {
	return t.ExpiresAt != nil && now.After(*t.ExpiresAt)
}

type tokensFile struct {
	Version int     `json:"version"`
	Tokens  []Token `json:"tokens"`
}

// Tokens stores API tokens. It is separate from the users file so that
// the two can be backed up and restored apart.
type Tokens struct {
	path string
	now  func() time.Time

	// Lock order: every file lock before any mutex, and tokens before users in
	// each, so both file locks, then mu, then the accounts' mutex (lockBoth).
	// Nothing takes a file lock while holding mu. Adopt calls into the
	// accounts under mu, and nothing in Service may call Tokens.
	mu     sync.RWMutex
	tokens map[string]Token
	loaded stamp
	// failed is the stamp of a file that would not parse, so a broken file is
	// read once and not on every request.
	failed stamp

	// beforeApply is a test seam: reloadLocked calls it after it has read the
	// file and before it applies it.
	beforeApply func()
	// beforeSave is a test seam: save calls it before it writes the file.
	beforeSave func()
}

var tokenNameRe = regexp.MustCompile(`^[\w][\w .-]{0,63}$`)

// certIDRe is what a certificate is called. It is the configuration's
// pattern, repeated here so that a restricted token cannot name
// something that could never exist.
var certIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// MaxTokenCertificates bounds the list a restricted token carries.
const MaxTokenCertificates = 32

// OpenTokens is the tokens in dir, with nothing read: for the console reset,
// which must work when tokens.json cannot be read. NewTokens is the one for
// every command that has no reason to go on without it.
func OpenTokens(dir string) *Tokens {
	return &Tokens{path: filepath.Join(dir, TokensFile), now: time.Now, tokens: map[string]Token{}}
}

// NewTokens opens (or lazily creates) the tokens file in dir.
func NewTokens(dir string) (*Tokens, error) {
	t := OpenTokens(dir)
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.reloadLocked(true); err != nil {
		return nil, err
	}
	return t, nil
}

// reloadLocked reads the tokens file and applies it, with t.mu held, so a
// save cannot land between the read and the apply and be undone by it. Unless
// force is set it does nothing when the file is the one last read. A file
// that is gone has no tokens: nothing saves the ones in memory back.
func (t *Tokens) reloadLocked(force bool) error {
	f, err := os.Open(t.path)
	if errors.Is(err, os.ErrNotExist) {
		t.tokens = map[string]Token{}
		t.loaded, t.failed = stamp{}, stamp{}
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
	if !force && (st == t.loaded || st == t.failed) {
		return nil
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	var tf tokensFile
	if err := json.Unmarshal(raw, &tf); err != nil {
		t.failed = st
		return fmt.Errorf("%s: %w", t.path, err)
	}
	if t.beforeApply != nil {
		t.beforeApply()
	}
	t.tokens = make(map[string]Token, len(tf.Tokens))
	for _, tok := range tf.Tokens {
		t.tokens[tok.ID] = tok
	}
	t.sweep(t.now())
	t.loaded, t.failed = st, stamp{}
	return nil
}

// pruneAfter is how long an expired token stays in the file. It is
// refused from the moment it expires; the wait is for a clock that is
// ahead at boot, before chrony steps it, which would prune live tokens.
const pruneAfter = 30 * 24 * time.Hour

// sweep drops tokens expired for longer than pruneAfter; called with the
// lock held. Only save takes that to the file: a read that wrote could put
// back a token another process had just deleted.
func (t *Tokens) sweep(now time.Time) {
	maps.DeleteFunc(t.tokens, func(_ string, tok Token) bool { return tok.Expired(now.Add(-pruneAfter)) })
}

// refresh re-reads the file when something else has changed it, so the
// CLI and the daemon agree without talking to each other. The check for
// "unchanged" is a stat and a read lock: the read and the apply happen
// together under the write lock.
func (t *Tokens) refresh() {
	var st stamp
	if info, err := os.Stat(t.path); err == nil {
		st = stampOf(info)
	} else if !errors.Is(err, os.ErrNotExist) {
		return
	}
	t.mu.RLock()
	same := st == t.loaded || (st != stamp{} && st == t.failed)
	t.mu.RUnlock()
	if same {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.reloadLocked(false)
}

// tokensLockFile is the lock the writers of the tokens file take, beside it.
// A writer that needs both takes it before the users file's lock.
const tokensLockFile = ".tokens.lock"

// exclusive runs fn with the tokens file locked against other processes and
// read fresh, and the tokens locked against this one, so what fn checks is
// still true when it writes.
func (t *Tokens) exclusive(fn func() error) error {
	release, err := lockFile(filepath.Dir(t.path), tokensLockFile)
	if err != nil {
		return &UnsavedError{File: TokensFile, Err: err}
	}
	defer release()
	return t.exclusiveHeld(fn)
}

// exclusiveHeld is exclusive for a caller that holds the file lock already.
func (t *Tokens) exclusiveHeld(fn func() error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	// Read every time, whatever the stamp says: what fn checks must be what
	// is in the file at this moment, and the stamp cannot promise that. A file
	// that cannot be read stops the write: the map in memory may be older than
	// the file, and saving it would bring back what an outside write removed.
	if err := t.reloadLocked(true); err != nil {
		return fmt.Errorf("%w: %w", ErrStoreUnreadable, err)
	}
	return fn()
}

// errTokensLockBusy is what lockTokensWithin returns when the lock was still
// held when the wait ran out.
var errTokensLockBusy = errors.New("the tokens lock is held by another process")

// lockTokensWithin takes the tokens lock in dir as lockFile does, but polls
// with LOCK_NB and gives up after wait. Only "would block" is polled: an error
// opening the lock file, or any other flock error, ends it at once.
func lockTokensWithin(dir string, wait time.Duration) (release func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, tokensLockFile)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// Unlock explicitly before Close so an inherited copy in a concurrently
			// forked child pre-exec cannot keep the flock held.
			return sync.OnceFunc(func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}), nil
		}
		busy := errors.Is(err, syscall.EWOULDBLOCK)
		if !busy || !time.Now().Before(deadline) {
			_ = f.Close()
			if busy {
				return nil, errTokensLockBusy
			}
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (t *Tokens) save() (err error) {
	defer func() {
		if err != nil {
			err = &UnsavedError{File: TokensFile, Err: err}
		}
	}()
	if t.beforeSave != nil {
		t.beforeSave()
	}
	t.sweep(t.now())
	f := tokensFile{Version: 1}
	for _, tok := range t.tokens {
		f.Tokens = append(f.Tokens, tok)
	}
	sort.Slice(f.Tokens, func(i, j int) bool { return earlier(f.Tokens[i], f.Tokens[j]) })
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(t.path), 0o700); err != nil {
		return err
	}
	// 0600: these hashes are the only thing between a copy of the file and
	// an authenticated request.
	if err := atomicfile.Write(t.path, raw, 0o600); err != nil {
		return err
	}
	if info, err := os.Stat(t.path); err == nil {
		t.loaded = stampOf(info)
	}
	return nil
}

// List reports the tokens, oldest first, less those expired for longer
// than pruneAfter. The hashes are cleared: nothing outside this package
// needs them.
func (t *Tokens) List() []Token {
	t.refresh()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweep(t.now())
	out := make([]Token, 0, len(t.tokens))
	for _, tok := range t.tokens {
		tok.Hash = ""
		out = append(out, tok)
	}
	sort.Slice(out, func(i, j int) bool { return earlier(out[i], out[j]) })
	return out
}

// earlier orders tokens oldest first; two made in the same second by name.
func earlier(a, b Token) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return a.Name < b.Name
}

// Create mints a token and returns it with the secret filled in. That is
// the only time the secret exists outside the caller's hands. A token
// given certificates fetches those and can do nothing else, whatever its
// role says, and one limited to the metrics reads them and nothing else.
// An owned token goes through CreateOwnedToken, which checks the owner under
// both stores' locks.
func (t *Tokens) Create(name string, role Role, ttl time.Duration, createdBy, owner string, limits Limits) (Token, string, error) {
	tok, full, err := t.mint(name, role, ttl, createdBy, owner, limits)
	if err != nil {
		return Token{}, "", err
	}
	if err := t.exclusive(func() error { return t.insertLocked(tok) }); err != nil {
		return Token{}, "", err
	}
	return withoutHash(tok), full, nil
}

// mint checks what a token is asked to be and makes it, with its secret, ready
// to insert.
func (t *Tokens) mint(name string, role Role, ttl time.Duration, createdBy, owner string, limits Limits) (Token, string, error) {
	certificates := limits.Certificates
	if !tokenNameRe.MatchString(name) {
		return Token{}, "", errors.New("a token name is 1-64 characters of letters, digits, spaces, dots, or dashes")
	}
	if !role.Valid() {
		return Token{}, "", fmt.Errorf("unknown role %q", role)
	}
	if len(certificates) > MaxTokenCertificates {
		return Token{}, "", fmt.Errorf("a token is limited to at most %d certificates", MaxTokenCertificates)
	}
	for _, id := range certificates {
		if !certIDRe.MatchString(id) {
			return Token{}, "", fmt.Errorf("%q is not a certificate name", id)
		}
	}
	if limits.Metrics && len(certificates) > 0 {
		return Token{}, "", errors.New("a token reads the metrics or fetches certificates, not both")
	}
	if limits.Metrics && role != RoleViewer {
		return Token{}, "", errors.New("a token that reads the metrics is a viewer")
	}
	id, err := randomHex(4)
	if err != nil {
		return Token{}, "", err
	}
	secret, err := randomSecret()
	if err != nil {
		return Token{}, "", err
	}
	full := TokenPrefix + id + "_" + secret
	tok := Token{
		ID:           id,
		Name:         name,
		Role:         role,
		Hash:         hashToken(full),
		CreatedAt:    t.now().UTC().Truncate(time.Second),
		CreatedBy:    createdBy,
		Owner:        owner,
		Certificates: certificates,
		Metrics:      limits.Metrics,
	}
	if ttl > 0 {
		expires := tok.CreatedAt.Add(ttl)
		tok.ExpiresAt = &expires
	}
	return tok, full, nil
}

// insertLocked adds a minted token and saves, with t.mu held and the file read
// fresh. A name already taken, in any case, refuses it.
func (t *Tokens) insertLocked(tok Token) error {
	for _, existing := range t.tokens {
		if strings.EqualFold(existing.Name, tok.Name) {
			return fmt.Errorf("a token called %q already exists", tok.Name)
		}
	}
	return t.patchLocked(nil, map[string]Token{tok.ID: tok})
}

// Delete removes a token by id or by name.
func (t *Tokens) Delete(ref string) error {
	return t.exclusive(func() error {
		for id, tok := range t.tokens {
			if id == ref || strings.EqualFold(tok.Name, ref) {
				return t.patchLocked(map[string]Token{id: tok}, nil)
			}
		}
		return ErrTokenNotFound
	})
}

// ListOwned reports the owner's tokens as List does.
func (t *Tokens) ListOwned(owner string) []Token {
	out := []Token{}
	for _, tok := range t.List() {
		if owner != "" && tok.Owner == owner {
			out = append(out, tok)
		}
	}
	return out
}

// DeleteOf removes a token by id or by name when owner owns it.
func (t *Tokens) DeleteOf(owner, ref string) error {
	return t.exclusive(func() error {
		for id, tok := range t.tokens {
			if owner != "" && tok.Owner == owner && (id == ref || strings.EqualFold(tok.Name, ref)) {
				return t.patchLocked(map[string]Token{id: tok}, nil)
			}
		}
		return ErrTokenNotFound
	})
}

// DeleteOwned removes every token the owner has. Deleting an account goes
// through DeleteAccount, which keeps the account and its tokens together.
func (t *Tokens) DeleteOwned(owner string) error {
	return t.change(false, func(tok *Token) bool { return owner != "" && tok.Owner == owner }, nil)
}

// Rename moves the owner's tokens to the account's new name. Renaming an
// account goes through RenameAccount, which keeps the account and its tokens
// together.
func (t *Tokens) Rename(owner, next string) error {
	if owner == next {
		return nil
	}
	return t.change(false, nil, func(tok *Token) bool {
		if owner == "" || tok.Owner != owner {
			return false
		}
		tok.Owner = next
		return true
	})
}

// Adopt gives a token made before owners existed to the account that made
// it, when that account is still there.
func (t *Tokens) Adopt(exists func(username string) bool) error {
	return t.change(true, nil, func(tok *Token) bool {
		if tok.Owner != "" || tok.CreatedBy == "" || tok.CreatedBy == "cli" || !exists(tok.CreatedBy) {
			return false
		}
		tok.Owner = tok.CreatedBy
		return true
	})
}

// change drops the tokens drop reports and edits the rest with edit, and
// saves only when either did something. With lookFirst it looks before it
// takes the file lock and does nothing when there is nothing to do, so a call
// that almost never has anything (Adopt, at every start) never waits on
// another process; both callbacks then run twice, and only touch the copy of
// the token they are given. The others always take the lock: memory may be
// older than the file, and what another process just added is theirs to act on.
func (t *Tokens) change(lookFirst bool, drop, edit func(tok *Token) bool) error {
	if lookFirst {
		t.refresh()
		t.mu.RLock()
		due := false
		for _, tok := range t.tokens {
			if (drop != nil && drop(&tok)) || (edit != nil && edit(&tok)) {
				due = true
				break
			}
		}
		t.mu.RUnlock()
		if !due {
			return nil
		}
	}
	return t.exclusive(func() error {
		out, in := map[string]Token{}, map[string]Token{}
		for id, tok := range t.tokens {
			if drop != nil && drop(&tok) {
				out[id] = tok
				continue
			}
			if edit != nil && edit(&tok) {
				in[id] = tok
			}
		}
		if len(out) == 0 && len(in) == 0 {
			return nil
		}
		return t.patchLocked(out, in)
	})
}

// Authenticate checks a presented token and returns it. A token that is
// recognised has its last use recorded, which is how an unused one is
// spotted and removed.
func (t *Tokens) Authenticate(presented string) (Token, error) {
	return t.AuthenticateIf(presented, nil)
}

// AuthenticateIf is Authenticate for a caller with a further test of its own
// (does the owner still have the role the token needs?). A token that accept
// refuses is not valid and its use is not recorded, so a blocked token does not
// look like one in use. A nil accept takes every token.
func (t *Tokens) AuthenticateIf(presented string, accept func(Token) bool) (Token, error) {
	presented = strings.TrimSpace(presented)
	if !strings.HasPrefix(presented, TokenPrefix) {
		return Token{}, ErrInvalidToken
	}
	id := tokenID(presented)
	sum := hashToken(presented)
	t.refresh()
	t.mu.RLock()
	tok, now, err := t.check(id, sum)
	t.mu.RUnlock()
	if err != nil {
		return Token{}, err
	}
	if accept != nil && !accept(withoutHash(tok)) {
		return Token{}, ErrInvalidToken
	}
	// Recording every request would write the file constantly; a minute's
	// resolution is enough to answer "is this still used".
	if !lastUsedDue(tok, now) {
		return withoutHash(tok), nil
	}
	return t.recordUse(id, sum, tok)
}

// check finds the presented token and tests it, with t.mu held.
func (t *Tokens) check(id, sum string) (Token, time.Time, error) {
	tok, ok := t.tokens[id]
	if !ok || subtle.ConstantTimeCompare([]byte(tok.Hash), []byte(sum)) != 1 {
		return Token{}, time.Time{}, ErrInvalidToken
	}
	now := t.now().UTC()
	if tok.Expired(now) {
		return Token{}, time.Time{}, ErrTokenExpired
	}
	return tok, now, nil
}

func lastUsedDue(tok Token, now time.Time) bool {
	return tok.LastUsedAt == nil || now.Sub(*tok.LastUsedAt) > time.Minute
}

func withoutHash(tok Token) Token {
	tok.Hash = ""
	return tok
}

// recordUse writes the time of a token's use. A request never waits for it: if
// another process holds the file lock, or the file cannot be read as it is, the
// write is skipped and a later request tries again, and the token seen before
// is returned. A token revoked since then is refused, and nothing is saved.
func (t *Tokens) recordUse(id, sum string, seen Token) (Token, error) {
	f, err := os.OpenFile(filepath.Join(filepath.Dir(t.path), tokensLockFile), os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return withoutHash(seen), nil
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return withoutHash(seen), nil
	}
	// Unlock explicitly before Close so an inherited copy in a concurrently
	// forked child pre-exec cannot keep the flock held.
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	t.mu.Lock()
	defer t.mu.Unlock()
	// A file that will not parse is a hand edit in progress: saving from
	// memory would overwrite it.
	if err := t.reloadLocked(true); err != nil {
		return withoutHash(seen), nil
	}
	tok, now, err := t.check(id, sum)
	if err != nil {
		return Token{}, err
	}
	if lastUsedDue(tok, now) {
		used := now.Truncate(time.Second)
		tok.LastUsedAt = &used
		_ = t.patchLocked(nil, map[string]Token{id: tok})
	}
	return withoutHash(tok), nil
}

// tokenID pulls the visible id out of a presented token. It is only a
// lookup key; the hash decides whether the token is real.
func tokenID(full string) string {
	rest := strings.TrimPrefix(full, TokenPrefix)
	if i := strings.IndexByte(rest, '_'); i > 0 {
		return rest[:i]
	}
	return ""
}

func hashToken(full string) string {
	sum := sha256.Sum256([]byte(full))
	return hex.EncodeToString(sum[:])
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

package auth

import (
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"ostiole/internal/atomicfile"
	"ostiole/internal/logging"
)

// SetupCodeFile is the hash of the setup code, in the configuration directory.
const SetupCodeFile = "setup-code.json"

// SetupCodeLife is how long a setup code works.
const SetupCodeLife = 7 * 24 * time.Hour

// Errors the first account's setup returns for its code.
var (
	// ErrSetupCode is one answer for a code that is wrong, missing, expired or
	// not on file.
	ErrSetupCode = errors.New("setup code is wrong or missing")
	// ErrSetupLimited is an address that sent too many wrong setup codes. It is
	// an ErrRateLimited.
	ErrSetupLimited error = setupLimited{}
)

type setupLimited struct{}

func (setupLimited) Error() string {
	return "too many wrong setup codes from this address; try again later"
}

func (setupLimited) Is(target error) bool { return target == ErrRateLimited }

const (
	// setupCodeChars is Crockford's base32: no I, L, O or U.
	setupCodeChars = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	setupCodeLen   = 12
	// setupCodeMaxInput is the longest code a request may send, in bytes. A
	// code is 14 with its hyphens; a longer one is wrong without being read.
	setupCodeMaxInput = 64
	// setupTableMax bounds the setup limiter's table.
	setupTableMax = 10000
	// setupSweepEvery is the least time between two sweeps of expired entries.
	setupSweepEvery = time.Minute
	// setupGuardAt is how many wrong codes from everywhere in one window make
	// the guard log.
	setupGuardAt = 10000
)

type setupCodeRecord struct {
	Hash    string    `json:"hash"`
	Created time.Time `json:"created"`
}

// IssueSetupCode makes a new setup code, replacing the one on file, and returns
// it as XXXX-XXXX-XXXX. Only its hash is kept. It runs under the accounts' lock
// with the accounts read fresh: a setup that is saving an account finishes
// first, so a code is never made beside an account and never replaces the one a
// setup is using. It is ErrSetupDone once an account exists.
func (s *Service) IssueSetupCode() (string, error) {
	var code string
	err := s.exclusive(func() (err error) {
		if len(s.users) > 0 {
			return ErrSetupDone
		}
		code, err = newSetupCode(filepath.Dir(s.path), s.now())
		return err
	})
	return code, err
}

func newSetupCode(dir string, now time.Time) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	bits := binary.BigEndian.Uint64(raw[:])
	var code [setupCodeLen]byte
	for i := range code {
		code[i] = setupCodeChars[bits&31]
		bits >>= 5
	}
	plain := string(code[:])
	sum := sha256.Sum256([]byte(plain))
	rec, err := json.Marshal(setupCodeRecord{Hash: hex.EncodeToString(sum[:]), Created: now.UTC()})
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := atomicfile.Write(filepath.Join(dir, SetupCodeFile), append(rec, '\n'), 0o600); err != nil {
		return "", err
	}
	return plain[0:4] + "-" + plain[4:8] + "-" + plain[8:12], nil
}

// removeSetupCode deletes the code once an account exists. A failure is
// harmless: with an account, setup is refused before the code is read.
func removeSetupCode(dir string) {
	_ = os.Remove(filepath.Join(dir, SetupCodeFile))
}

// normalizeSetupCode is the code as typed, read as Crockford writes it: upper
// case, with spaces of any kind and hyphens dropped, O as 0, and I and L as 1.
// The setup page counts a code's length the same way, with its \s, except for
// U+0085: it is dropped here as a space and counted there. U+FEFF is dropped
// here because the page's \s drops it.
func normalizeSetupCode(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	for _, r := range strings.ToUpper(code) {
		switch {
		case r == '-', r == '\ufeff', unicode.IsSpace(r):
			continue
		case r == 'O':
			r = '0'
		case r == 'I', r == 'L':
			r = '1'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// typedSetupCode is a code as a request sent it, read once and outside any
// lock.
type typedSetupCode struct {
	sum [sha256.Size]byte
	// missing is a code with nothing in it, once spaces and hyphens are gone.
	// Nothing was guessed, so it is not counted.
	missing bool
	// long is a code over setupCodeMaxInput bytes. It is not read: it is
	// never hashed and never matches, and it counts as a wrong code.
	long bool
}

func readTypedSetupCode(code string) typedSetupCode {
	if len(code) > setupCodeMaxInput {
		return typedSetupCode{long: true}
	}
	plain := normalizeSetupCode(code)
	return typedSetupCode{sum: sha256.Sum256([]byte(plain)), missing: plain == ""}
}

// matches is a constant-time compare with the hash on file.
func (c typedSetupCode) matches(hash []byte) bool {
	return !c.long && !c.missing && subtle.ConstantTimeCompare(c.sum[:], hash) == 1
}

// storedSetupCode is the hash on file, and false when there is no code that
// works now: none, one that does not read, one older than SetupCodeLife and
// one made in the future.
func storedSetupCode(dir string, now time.Time) (hash []byte, ok bool) {
	raw, err := os.ReadFile(filepath.Join(dir, SetupCodeFile))
	if err != nil {
		return nil, false
	}
	var rec setupCodeRecord
	if json.Unmarshal(raw, &rec) != nil {
		return nil, false
	}
	hash, err = hex.DecodeString(rec.Hash)
	if err != nil || len(hash) != sha256.Size {
		return nil, false
	}
	if rec.Created.After(now) || now.Sub(rec.Created) > SetupCodeLife {
		return nil, false
	}
	return hash, true
}

// SetupCodeReady reports whether a setup code is on file and has not expired.
func (s *Service) SetupCodeReady() bool {
	_, ok := storedSetupCode(filepath.Dir(s.path), s.now())
	return ok
}

// admitSetup checks code for a setup from remote. A wrong code is counted
// against the address, and the limit, the code and the count are one step. The
// code is read before that step, which holds the limiter's mutex for a compare
// and no more. Nothing is counted while no code works on file, or for a request
// with no code in it.
func (s *Service) admitSetup(code, remote string) error {
	hash, ok := storedSetupCode(filepath.Dir(s.path), s.now())
	return s.setupLimit.attempt(remote, hash, ok, readTypedSetupCode(code))
}

// setupCodeHolds is admitSetup's check again, under the lock that saves the
// account and with no count: a code rotated since is dead.
func (s *Service) setupCodeHolds(code string) error {
	hash, ok := storedSetupCode(filepath.Dir(s.path), s.now())
	if !ok || !readTypedSetupCode(code).matches(hash) {
		return ErrSetupCode
	}
	return nil
}

// setupLimiter counts wrong setup codes per address, as the sign-in limiter
// counts failures, in a table of bounded size.
type setupLimiter struct {
	mu  sync.Mutex
	now func() time.Time
	max int
	// byKey holds the elements of order. order is kept by window start, the
	// oldest first, so a sweep and an eviction both start at the front.
	byKey map[string]*list.Element
	order *list.List
	swept time.Time
	// all is the wrong codes from every address in the window, for the guard.
	all bucket
}

type setupHits struct {
	key      string
	failures int
	start    time.Time
}

func newSetupLimiter(now func() time.Time) *setupLimiter {
	return &setupLimiter{now: now, max: setupTableMax, byKey: map[string]*list.Element{}, order: list.New()}
}

// attempt is one try from remote. An address over its limit is refused without
// looking at the code.
func (l *setupLimiter) attempt(remote string, hash []byte, ok bool, code typedSetupCode) error {
	key := limitKey(remote)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if el, found := l.byKey[key]; found {
		h := el.Value.(*setupHits)
		if now.Sub(h.start) <= FailureWindow && h.failures >= MaxFailures {
			return ErrSetupLimited
		}
	}
	if !ok || code.missing {
		return ErrSetupCode
	}
	if code.matches(hash) {
		return nil
	}
	l.countLocked(key, now)
	return ErrSetupCode
}

func (l *setupLimiter) countLocked(key string, now time.Time) {
	if now.Sub(l.all.start) > FailureWindow {
		l.all = bucket{start: now}
	}
	l.all.failures++
	if l.all.failures == setupGuardAt+1 {
		slog.WarnContext(logging.Always(context.Background()), "many wrong setup codes from many addresses",
			"count", l.all.failures, "window", FailureWindow.String())
	}
	if el, found := l.byKey[key]; found {
		h := el.Value.(*setupHits)
		if now.Sub(h.start) <= FailureWindow {
			h.failures++
			return
		}
		h.failures, h.start = 1, now
		l.order.MoveToBack(el)
		return
	}
	l.sweepLocked(now)
	if l.order.Len() >= l.max {
		l.dropLocked(l.order.Front())
	}
	l.byKey[key] = l.order.PushBack(&setupHits{key: key, failures: 1, start: now})
}

// sweepLocked drops the entries whose window has passed, at most once in
// setupSweepEvery.
func (l *setupLimiter) sweepLocked(now time.Time) {
	if now.Sub(l.swept) < setupSweepEvery {
		return
	}
	l.swept = now
	for el := l.order.Front(); el != nil; el = l.order.Front() {
		if now.Sub(el.Value.(*setupHits).start) <= FailureWindow {
			return
		}
		l.dropLocked(el)
	}
}

func (l *setupLimiter) dropLocked(el *list.Element) {
	delete(l.byKey, el.Value.(*setupHits).key)
	l.order.Remove(el)
}

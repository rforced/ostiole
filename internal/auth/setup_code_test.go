package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/logging"
)

var setupCodeShape = regexp.MustCompile(`^[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{4}$`)

// setupRig is a service with a setup code on file, its clock the test's.
func setupRig(t *testing.T) (s *Service, dir, code string, now *time.Time) {
	t.Helper()
	s, now = newService(t)
	dir = filepath.Dir(s.path)
	code, err := newSetupCode(dir, *now)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir, code, now
}

func TestIssueSetupCodeShapeAndFile(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	dir := filepath.Dir(s.path)
	code, err := s.IssueSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	if !setupCodeShape.MatchString(code) {
		t.Errorf("code %q is not XXXX-XXXX-XXXX in Crockford base32", code)
	}
	path := filepath.Join(dir, SetupCodeFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("setup-code.json is %v, want 0600", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), strings.ReplaceAll(code, "-", "")) {
		t.Error("the file holds the code, not its hash")
	}
	var rec struct {
		Hash    string    `json:"hash"`
		Created time.Time `json:"created"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil || len(rec.Hash) != 64 || rec.Created.IsZero() {
		t.Errorf("file %s: %+v, %v", raw, rec, err)
	}
	if again, _ := s.IssueSetupCode(); again == code {
		t.Error("two codes are the same")
	}
}

// writeSetupCode puts the hash of plain on file, as the commands do.
func writeSetupCode(t *testing.T, dir, plain string, created time.Time) {
	t.Helper()
	sum := sha256.Sum256([]byte(plain))
	rec, err := json.Marshal(setupCodeRecord{Hash: hex.EncodeToString(sum[:]), Created: created})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SetupCodeFile), rec, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeSetupCode(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"0123456789AB":              "0123456789AB",
		"0123-4567-89AB":            "0123456789AB",
		" 0123 4567 89AB ":          "0123456789AB",
		"abcd-efgh-jkmn":            "ABCDEFGHJKMN",
		"o":                         "0",
		"O":                         "0",
		"i":                         "1",
		"I":                         "1",
		"l":                         "1",
		"L":                         "1",
		"0o0O":                      "0000",
		"1iIlL":                     "11111",
		"oOiIlL-0-1":                "00111101",
		"\t01\n23\r\v\f45":          "012345",
		"\u00a001\u200323\u3000-45": "012345",
		"\u00850123":                "0123",
		"\ufeff0123":                "0123",
		"\u2028\u202f0123\u205f":    "0123",
		"":                          "",
		" - -\t":                    "",
		"U":                         "U",
	} {
		if got := normalizeSetupCode(in); got != want {
			t.Errorf("normalizeSetupCode(%q) = %q, want %q", in, got, want)
		}
	}
}

// A code typed or pasted in any of the ways the page allows opens setup, and
// the same code with one character changed does not.
func TestSetupCodeIsReadAsTyped(t *testing.T) {
	t.Parallel()
	s, now := newService(t)
	dir := filepath.Dir(s.path)
	writeSetupCode(t, dir, "0123456789AB", *now)
	for _, typed := range []string{
		"0123456789AB", "0123-4567-89AB", "0123 4567 89AB", "  0123456789AB\n", "0123456789ab",
		"o123456789AB", "O123456789AB", "0I23456789AB", "0i23456789AB", "0l23456789AB", "0L23456789AB",
		"oi23-4567-89ab", "OL23 4567 89AB", "0123\t4567\u00a089AB", "\ufeff0123456789AB", "0123\u20034567\u30008 9AB",
	} {
		if err := s.setupCodeHolds(typed); err != nil {
			t.Errorf("code %q: %v", typed, err)
		}
	}
	for _, typed := range []string{
		"", "0123456789A", "0123456789ABC", "0123456789AC", "0123456789A8", "0I23456789AC", "U123456789AB",
	} {
		if err := s.setupCodeHolds(typed); !errors.Is(err, ErrSetupCode) {
			t.Errorf("code %q = %v, want ErrSetupCode", typed, err)
		}
	}
}

func TestSetupNeedsTheCodeFromEverySource(t *testing.T) {
	t.Parallel()
	for _, tokens := range []bool{false, true} {
		s, dir, code, _ := setupRig(t)
		var tk *Tokens
		if tokens {
			var err error
			if tk, err = NewTokens(dir); err != nil {
				t.Fatal(err)
			}
		}
		for _, remote := range []string{"127.0.0.1", "::1", "192.0.2.9", "2001:db8::9"} {
			if err := SetupAccount(s, tk, "admin", goodPassword, "", remote); !errors.Is(err, ErrSetupCode) {
				t.Errorf("tokens %v, %s, no code: %v, want ErrSetupCode", tokens, remote, err)
			}
		}
		if !s.NeedsSetup() {
			t.Fatalf("tokens %v: an account was made without a code", tokens)
		}
		if err := SetupAccount(s, tk, "admin", goodPassword, code, "127.0.0.1"); err != nil {
			t.Errorf("tokens %v, the code: %v", tokens, err)
		}
		if s.NeedsSetup() {
			t.Errorf("tokens %v: no account after the right code", tokens)
		}
	}
}

func TestSetupCodeThatDoesNotWorkIsRefusedAndNotCounted(t *testing.T) {
	t.Parallel()
	s, dir, code, now := setupRig(t)
	path := filepath.Join(dir, SetupCodeFile)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(){
		"none":        func() { _ = os.Remove(path) },
		"expired":     func() { *now = now.Add(SetupCodeLife + time.Second) },
		"in future":   func() { *now = now.Add(-time.Second) },
		"not json":    func() { _ = os.WriteFile(path, []byte("{"), 0o600) },
		"short hash":  func() { _ = os.WriteFile(path, []byte(`{"hash":"ab","created":"2026-09-15T12:00:00Z"}`), 0o600) },
		"not a hash":  func() { _ = os.WriteFile(path, []byte(`{"hash":"zz","created":"2026-09-15T12:00:00Z"}`), 0o600) },
		"no creation": func() { _ = os.WriteFile(path, []byte(`{"hash":"`+strings.Repeat("0", 64)+`"}`), 0o600) },
	}
	for name, spoil := range cases {
		then := *now
		spoil()
		if s.SetupCodeReady() {
			t.Errorf("%s: SetupCodeReady is true", name)
		}
		for range 3 * MaxFailures {
			if err := s.admitSetup(code, "192.0.2.1"); !errors.Is(err, ErrSetupCode) {
				t.Fatalf("%s: %v, want ErrSetupCode and never the limit", name, err)
			}
		}
		*now = then
		if err := os.WriteFile(path, good, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.admitSetup(code, "192.0.2.1"); err != nil {
			t.Errorf("%s: the address was counted, and now: %v", name, err)
		}
	}
}

// A request with no code in it guessed nothing, so it is refused and not
// counted, however often it comes.
func TestSetupWithNoCodeInTheRequestIsRefusedAndNotCounted(t *testing.T) {
	t.Parallel()
	s, _, code, _ := setupRig(t)
	for _, typed := range []string{"", " ", "-", " - -", "\t\n", "\u00a0"} {
		for range 2 * MaxFailures {
			if err := s.admitSetup(typed, "192.0.2.1"); !errors.Is(err, ErrSetupCode) {
				t.Fatalf("code %q: %v, want ErrSetupCode and never the limit", typed, err)
			}
		}
	}
	if got := s.setupLimit.failuresOf("192.0.2.1"); got != 0 {
		t.Errorf("%d counted for requests with no code", got)
	}
	if err := SetupAccount(s, nil, "admin", goodPassword, "", "192.0.2.1"); !errors.Is(err, ErrSetupCode) {
		t.Errorf("setup with no code: %v", err)
	}
	if err := s.admitSetup(code, "192.0.2.1"); err != nil {
		t.Errorf("the right code after requests with none: %v", err)
	}
}

// A code over setupCodeMaxInput bytes is wrong without being read, and is
// counted as a wrong one.
func TestSetupCodeOverTheLengthLimitIsWrongAndNotRead(t *testing.T) {
	t.Parallel()
	s, _, code, _ := setupRig(t)
	if c := readTypedSetupCode(strings.Repeat("A", setupCodeMaxInput+1)); !c.long || c.missing || c.sum != [sha256.Size]byte{} {
		t.Errorf("a code over the limit was read: %+v", c)
	}
	if c := readTypedSetupCode(strings.Repeat("A", setupCodeMaxInput)); c.long {
		t.Error("a code at the limit was not read")
	}
	padded := func(n int) string { return strings.Repeat(" ", n-len(code)) + code }
	if err := s.admitSetup(padded(setupCodeMaxInput), "192.0.2.1"); err != nil {
		t.Errorf("the right code padded to the limit: %v", err)
	}
	if err := s.admitSetup(padded(setupCodeMaxInput+1), "192.0.2.1"); !errors.Is(err, ErrSetupCode) {
		t.Errorf("the right code padded past the limit: %v, want ErrSetupCode", err)
	}
	if err := s.admitSetup(strings.Repeat("A", 1<<20), "192.0.2.1"); !errors.Is(err, ErrSetupCode) {
		t.Errorf("a megabyte of A: %v, want ErrSetupCode", err)
	}
	if got := s.setupLimit.failuresOf("192.0.2.1"); got != 2 {
		t.Errorf("%d counted, want 2: the two over the limit", got)
	}
	if err := s.setupCodeHolds(padded(setupCodeMaxInput + 1)); !errors.Is(err, ErrSetupCode) {
		t.Errorf("under the lock, the right code padded past the limit: %v", err)
	}
}

func TestSetupCodeIsCheckedBeforeThePasswordIsHashed(t *testing.T) {
	t.Parallel()
	s, _, code, _ := setupRig(t)
	var hashed atomic.Int32
	s.afterNewHash = func() { hashed.Add(1) }
	if err := SetupAccount(s, nil, "admin", goodPassword, "AAAA-AAAA-AAAA", "192.0.2.1"); !errors.Is(err, ErrSetupCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if err := SetupAccount(s, nil, "admin", goodPassword, "", "192.0.2.1"); !errors.Is(err, ErrSetupCode) {
		t.Fatalf("no code: %v", err)
	}
	if n := hashed.Load(); n != 0 {
		t.Errorf("%d passwords hashed for requests with no good code", n)
	}
	if err := SetupAccount(s, nil, "admin", goodPassword, code, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if n := hashed.Load(); n != 1 {
		t.Errorf("%d hashes for the one good request", n)
	}
}

func TestSetupAfterSetupCostsNothing(t *testing.T) {
	t.Parallel()
	s, _, code, _ := setupRig(t)
	if err := SetupAccount(s, nil, "admin", goodPassword, code, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	var hashed atomic.Int32
	s.afterNewHash = func() { hashed.Add(1) }
	for range 2 * MaxFailures {
		if err := SetupAccount(s, nil, "other", goodPassword, "AAAA-AAAA-AAAA", "192.0.2.1"); !errors.Is(err, ErrSetupDone) {
			t.Fatalf("after setup: %v, want ErrSetupDone", err)
		}
	}
	if hashed.Load() != 0 {
		t.Error("a setup after setup was hashed")
	}
}

// A code rotated with `ostiole setup-code` while a request hashes its password
// is dead when the account is saved.
func TestSetupCodeRotatedDuringTheHashIsDead(t *testing.T) {
	t.Parallel()
	for _, tokens := range []bool{false, true} {
		s, dir, code, now := setupRig(t)
		var tk *Tokens
		if tokens {
			var err error
			if tk, err = NewTokens(dir); err != nil {
				t.Fatal(err)
			}
		}
		var fresh string
		s.afterNewHash = func() {
			var err error
			if fresh, err = newSetupCode(dir, *now); err != nil {
				t.Error(err)
			}
		}
		if err := SetupAccount(s, tk, "admin", goodPassword, code, "192.0.2.1"); !errors.Is(err, ErrSetupCode) {
			t.Fatalf("tokens %v: %v, want ErrSetupCode", tokens, err)
		}
		if !s.NeedsSetup() {
			t.Fatalf("tokens %v: an account was made with a dead code", tokens)
		}
		s.afterNewHash = nil
		if err := SetupAccount(s, tk, "admin", goodPassword, fresh, "192.0.2.1"); err != nil {
			t.Errorf("tokens %v: the new code: %v", tokens, err)
		}
	}
}

func TestSetupCountsTwentyConcurrentWrongCodesAsFive(t *testing.T) {
	t.Parallel()
	s, _, code, _ := setupRig(t)
	const tries = 20
	var wrong, limited atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range tries {
		wg.Go(func() {
			<-start
			switch err := s.admitSetup("AAAA-AAAA-AAAA", "192.0.2.1"); {
			case errors.Is(err, ErrSetupLimited):
				limited.Add(1)
			case errors.Is(err, ErrSetupCode):
				wrong.Add(1)
			default:
				t.Errorf("admit: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	if wrong.Load() != MaxFailures || limited.Load() != tries-MaxFailures {
		t.Errorf("%d wrong and %d limited, want %d and %d", wrong.Load(), limited.Load(), MaxFailures, tries-MaxFailures)
	}
	if got := s.setupLimit.failuresOf("192.0.2.1"); got != MaxFailures {
		t.Errorf("%d counted, want %d", got, MaxFailures)
	}
	if err := s.admitSetup(code, "192.0.2.1"); !errors.Is(err, ErrSetupLimited) || !errors.Is(err, ErrRateLimited) {
		t.Errorf("the right code from a limited address: %v, want the limit", err)
	}
	if err := s.admitSetup(code, "192.0.2.2"); err != nil {
		t.Errorf("another address: %v", err)
	}
}

func TestSetupLimitIsPerPrefixAndForTheWindow(t *testing.T) {
	t.Parallel()
	s, _, code, now := setupRig(t)
	for i := range MaxFailures {
		_ = s.admitSetup("nope", fmt.Sprintf("2001:db8:1:2::%x", i+1))
	}
	for _, remote := range []string{"2001:db8:1:2:ffff::1", "2001:db8:1:2::9"} {
		if err := s.admitSetup(code, remote); !errors.Is(err, ErrSetupLimited) {
			t.Errorf("%s: %v, want the limit of its /64", remote, err)
		}
	}
	if err := s.admitSetup(code, "2001:db8:1:3::1"); err != nil {
		t.Errorf("the next /64: %v", err)
	}
	for range MaxFailures {
		_ = s.admitSetup("nope", "::ffff:192.0.2.7")
	}
	if err := s.admitSetup(code, "192.0.2.7"); !errors.Is(err, ErrSetupLimited) {
		t.Errorf("a mapped address is counted apart from itself: %v", err)
	}
	*now = now.Add(FailureWindow + time.Second)
	if err := s.admitSetup(code, "192.0.2.7"); err != nil {
		t.Errorf("after the window: %v", err)
	}
	if err := s.admitSetup(code, "2001:db8:1:2::1"); err != nil {
		t.Errorf("after the window, the /64: %v", err)
	}
}

func TestSetupLimiterTableIsBounded(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	l := newSetupLimiter(func() time.Time { return now })
	l.max = 3
	hash := bytes.Repeat([]byte{1}, 32)
	wrong := func(addr string) {
		t.Helper()
		if err := l.attempt(addr, hash, true, readTypedSetupCode("nope")); !errors.Is(err, ErrSetupCode) {
			t.Fatalf("%s: %v, want a wrong code and never the limit or a lack of room", addr, err)
		}
	}
	for i, addr := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"} {
		now = now.Add(time.Second)
		wrong(addr)
		if n := l.order.Len(); n != min(i+1, 3) || len(l.byKey) != n {
			t.Fatalf("after %s: %d in the list, %d in the map", addr, n, len(l.byKey))
		}
	}
	for _, gone := range []string{"192.0.2.1", "192.0.2.2"} {
		if l.failuresOf(gone) != 0 {
			t.Errorf("%s was not evicted, the oldest go first", gone)
		}
	}
	for _, kept := range []string{"192.0.2.3", "192.0.2.4", "192.0.2.5"} {
		if l.failuresOf(kept) != 1 {
			t.Errorf("%s was evicted", kept)
		}
	}
	// An evicted address starts again at one, and is never refused for room.
	wrong("192.0.2.1")
	if l.failuresOf("192.0.2.1") != 1 {
		t.Error("an evicted address did not start again")
	}
	if l.failuresOf("192.0.2.3") != 0 {
		t.Error("the oldest was not the one to go")
	}
}

func TestSetupLimiterRestartedWindowMovesToTheBack(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	l := newSetupLimiter(func() time.Time { return now })
	l.max = 2
	hash := bytes.Repeat([]byte{1}, 32)
	_ = l.attempt("192.0.2.1", hash, true, readTypedSetupCode("nope"))
	now = now.Add(time.Second)
	_ = l.attempt("192.0.2.2", hash, true, readTypedSetupCode("nope"))
	now = now.Add(FailureWindow)
	// The first address starts a new window, so it is the newer of the two.
	_ = l.attempt("192.0.2.1", hash, true, readTypedSetupCode("nope"))
	_ = l.attempt("192.0.2.3", hash, true, readTypedSetupCode("nope"))
	if l.failuresOf("192.0.2.2") != 0 || l.failuresOf("192.0.2.1") != 1 || l.failuresOf("192.0.2.3") != 1 {
		t.Errorf("the evicted one is not the oldest window: %d, %d, %d",
			l.failuresOf("192.0.2.1"), l.failuresOf("192.0.2.2"), l.failuresOf("192.0.2.3"))
	}
}

func TestSetupLimiterSweepsAtMostOnceAMinute(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	now := t0
	l := newSetupLimiter(func() time.Time { return now })
	hash := bytes.Repeat([]byte{1}, 32)
	wrong := func(addr string) { _ = l.attempt(addr, hash, true, readTypedSetupCode("nope")) }
	wrong("192.0.2.1")
	now = t0.Add(time.Second)
	wrong("192.0.2.2")
	now = t0.Add(FailureWindow)
	wrong("192.0.2.3") // sweeps: nothing has expired yet
	now = t0.Add(FailureWindow + 30*time.Second)
	wrong("192.0.2.4") // expired entries stay, a sweep ran 30 seconds ago
	if n := l.order.Len(); n != 4 {
		t.Fatalf("%d entries, the sweep ran twice inside a minute", n)
	}
	now = t0.Add(FailureWindow + time.Minute + time.Second)
	wrong("192.0.2.5")
	if n := l.order.Len(); n != 3 || len(l.byKey) != 3 {
		t.Errorf("%d entries, %d in the map; the expired two should be gone", n, len(l.byKey))
	}
	if l.failuresOf("192.0.2.1") != 0 || l.failuresOf("192.0.2.2") != 0 {
		t.Error("expired entries still count")
	}
}

// Not parallel: it takes the default logger.
func TestSetupLimiterGuardLogsOncePerWindowAtEveryLevelAndRefusesNothing(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(logging.Handler(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))))
	t.Cleanup(func() { slog.SetDefault(old) })
	warned := func() int { return strings.Count(buf.String(), "many wrong setup codes from many addresses") }
	now := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	l := newSetupLimiter(func() time.Time { return now })
	hash := bytes.Repeat([]byte{1}, 32)
	l.all = bucket{failures: setupGuardAt - 1, start: now}
	for i := range 5 {
		if err := l.attempt(fmt.Sprintf("192.0.2.%d", i+1), hash, true, readTypedSetupCode("nope")); !errors.Is(err, ErrSetupCode) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if n := warned(); n != 1 {
		t.Errorf("%d warnings in one window with the level at error, want 1: %s", n, buf.String())
	}
	now = now.Add(FailureWindow + time.Second)
	l.all = bucket{failures: setupGuardAt, start: now}
	_ = l.attempt("192.0.2.9", hash, true, readTypedSetupCode("nope"))
	if n := warned(); n != 2 {
		t.Errorf("%d warnings over two windows, want 2", n)
	}
}

func TestTwoRacingSetupsWithOneCodeLeaveOneAccount(t *testing.T) {
	t.Parallel()
	s, dir, code, _ := setupRig(t)
	tk, err := NewTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	var ok atomic.Int32
	for _, name := range []string{"alice", "bob", "carol", "dave"} {
		wg.Go(func() {
			<-start
			switch err := SetupAccount(s, tk, name, goodPassword, code, "192.0.2.1"); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrSetupDone), errors.Is(err, ErrSetupCode):
			default:
				t.Errorf("setup %s: %v", name, err)
			}
		})
	}
	close(start)
	wg.Wait()
	if ok.Load() != 1 {
		t.Errorf("%d setups succeeded, want 1", ok.Load())
	}
	fresh, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(fresh.Users()); n != 1 {
		t.Errorf("%d accounts on disk, want 1", n)
	}
}

func TestSetupCodeFileGoesWhenAnAccountIsSaved(t *testing.T) {
	t.Parallel()
	gone := func(t *testing.T, dir, how string) {
		t.Helper()
		if _, err := os.Stat(filepath.Join(dir, SetupCodeFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left the setup code: %v", how, err)
		}
	}
	t.Run("web setup", func(t *testing.T) {
		t.Parallel()
		s, dir, code, _ := setupRig(t)
		if err := SetupAccount(s, nil, "admin", goodPassword, code, "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		gone(t, dir, "web setup")
		if s.SetupCodeReady() {
			t.Error("a code is ready after setup")
		}
	})
	t.Run("a refused setup keeps it", func(t *testing.T) {
		t.Parallel()
		s, dir, code, _ := setupRig(t)
		if err := SetupAccount(s, nil, "Bad Name", goodPassword, code, "192.0.2.1"); !errors.Is(err, ErrInvalidUsername) {
			t.Fatalf("setup: %v", err)
		}
		if !s.SetupCodeReady() {
			t.Errorf("a setup that failed on the name used the code up: %s", dir)
		}
	})
	t.Run("reset-password creating", func(t *testing.T) {
		t.Parallel()
		s, dir, _, _ := setupRig(t)
		tk, err := NewTokens(dir)
		if err != nil {
			t.Fatal(err)
		}
		if created, _, err := ResetOrCreateAdminAccount(s, tk, "admin", goodPassword); err != nil || !created {
			t.Fatalf("reset: %v %v", created, err)
		}
		gone(t, dir, "reset-password")
	})
	t.Run("reset-password without tokens", func(t *testing.T) {
		t.Parallel()
		s, dir, _, _ := setupRig(t)
		if created, err := s.ResetOrCreateAdmin("admin", goodPassword); err != nil || !created {
			t.Fatalf("reset: %v %v", created, err)
		}
		gone(t, dir, "reset-password without tokens")
	})
	t.Run("users create", func(t *testing.T) {
		t.Parallel()
		s, dir, _, _ := setupRig(t)
		if err := s.CreateUser("admin", goodPassword, RoleAdmin); err != nil {
			t.Fatal(err)
		}
		gone(t, dir, "users create")
	})
	t.Run("restore", func(t *testing.T) {
		t.Parallel()
		s, dir, _, _ := setupRig(t)
		hash, err := HashPassword(goodPassword)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Restore([]User{{Username: "admin", Hash: hash, Role: RoleAdmin}}); err != nil {
			t.Fatal(err)
		}
		gone(t, dir, "restore")
	})
}

func (l *setupLimiter) failuresOf(remote string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if el, ok := l.byKey[limitKey(remote)]; ok {
		return el.Value.(*setupHits).failures
	}
	return 0
}

// A setup that holds the accounts' lock finishes before a new code is made, and
// the code is then refused rather than written beside the account.
func TestIssueSetupCodeWaitsForASetupAndLeavesNoCodeBeside(t *testing.T) {
	t.Parallel()
	s, dir, code, _ := setupRig(t)
	// The command is another process, with a service of its own.
	cli, err := OpenAccounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	type issued struct {
		code string
		err  error
	}
	got := make(chan issued, 1)
	var once sync.Once
	s.beforeSave = func() {
		once.Do(func() {
			go func() {
				c, err := cli.IssueSetupCode()
				got <- issued{c, err}
			}()
			// Time to reach the lock; with no lock it would be done by now.
			time.Sleep(100 * time.Millisecond)
		})
	}
	if err := SetupAccount(s, nil, "admin", goodPassword, code, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-got:
		if !errors.Is(r.err, ErrSetupDone) || r.code != "" {
			t.Errorf("a code made during setup: %q, %v; want ErrSetupDone", r.code, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("IssueSetupCode never returned")
	}
	if _, err := os.Stat(filepath.Join(dir, SetupCodeFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a setup code is on file beside the account: %v", err)
	}
	if s.SetupCodeReady() {
		t.Error("a code is ready with an account")
	}
}

// An account made by another process since this one read the file is seen
// before a code is written.
func TestIssueSetupCodeSeesAnAccountAnotherProcessMade(t *testing.T) {
	t.Parallel()
	s, now := newService(t)
	dir := filepath.Dir(s.path)
	other, err := NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	other.now = func() time.Time { return *now }
	if err := other.Setup("admin", goodPassword); err != nil {
		t.Fatal(err)
	}
	if code, err := s.IssueSetupCode(); !errors.Is(err, ErrSetupDone) || code != "" {
		t.Errorf("IssueSetupCode = %q, %v; want ErrSetupDone", code, err)
	}
	if _, err := os.Stat(filepath.Join(dir, SetupCodeFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a code was written beside an account: %v", err)
	}
}

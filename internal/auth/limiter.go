package auth

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"ostiole/internal/atomicfile"
)

// Login rate limiting: after MaxFailures failed attempts from one address
// within FailureWindow, that address is refused until the window passes.
// An IPv6 client is its /64, which is what one host can pick addresses
// from. Once MaxFailuresAll attempts have failed within the window from
// anywhere, an address may try only the names that signed in from it within
// TrustedFor. A sign-in forgives the address only the failures typed against
// the account that signed in. Holding one account buys no extra guesses at
// another, from one address or from many.
const (
	MaxFailures    = 5
	MaxFailuresAll = 30
	FailureWindow  = 15 * time.Minute
	TrustedFor     = 30 * 24 * time.Hour
)

// SignInsFile keeps when each name last signed in from each address, so a
// restart in the middle of a flood of failed logins does not shut the owner
// out with everybody else.
const SignInsFile = "signins.json"

type limiter struct {
	mu   sync.Mutex
	hits map[string]*bucket
	all  bucket
	// trusted is when each name last signed in, by address.
	trusted map[string]map[string]time.Time
	now     func() time.Time
	// path keeps trusted across a restart; empty keeps it in memory.
	path string
}

// signInsFile drops the "addresses" of older releases, which named no
// account: those addresses are strangers until their next sign-in.
type signInsFile struct {
	SignIns map[string]map[string]time.Time `json:"signIns"`
}

type bucket struct {
	failures int
	start    time.Time
	// names counts failures by the name typed, for the first MaxFailures
	// names an account could hold. A failure it leaves out stays in failures
	// and is never forgiven.
	names map[string]int
}

// newLimiter keeps its sign-ins in dir, or in memory when dir is empty.
func newLimiter(dir string, now func() time.Time) *limiter {
	l := &limiter{hits: map[string]*bucket{}, trusted: map[string]map[string]time.Time{}, now: now}
	if dir != "" {
		l.path = filepath.Join(dir, SignInsFile)
	}
	l.load()
	return l
}

// load reads the sign-ins from before a restart. A file that
// will not read costs only that: until they sign in again, they are
// strangers to a flood.
func (l *limiter) load() {
	if l.path == "" {
		return
	}
	raw, err := os.ReadFile(l.path)
	if err != nil {
		return
	}
	var f signInsFile
	if json.Unmarshal(raw, &f) != nil {
		return
	}
	now := l.now()
	for key, names := range f.SignIns {
		for name, last := range names {
			if usernameRe.MatchString(name) && now.Sub(last) <= TrustedFor {
				l.trust(key, name, last)
			}
		}
	}
}

func (l *limiter) trust(key, username string, at time.Time) {
	if l.trusted[key] == nil {
		l.trusted[key] = map[string]time.Time{}
	}
	l.trusted[key][username] = at
}

// persist writes the sign-ins out, with the lock held. Like the
// sessions it is best effort: a sign-in does not fail over a full disk.
func (l *limiter) persist() {
	if l.path == "" {
		return
	}
	raw, err := json.Marshal(signInsFile{SignIns: l.trusted})
	if err != nil {
		return
	}
	_ = atomicfile.Write(l.path, raw, 0o600)
}

// limitKey is what an address is counted as: itself, or its /64.
func limitKey(remote string) string {
	addr, err := netip.ParseAddr(remote)
	if err != nil {
		return remote
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return remote
	}
	return p.String()
}

// blocked reports whether remote may not try any name now.
func (l *limiter) blocked(remote string) bool {
	key := limitKey(remote)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.bucketFullLocked(key) {
		return true
	}
	if !l.floodLocked() {
		return false
	}
	now := l.now()
	for _, last := range l.trusted[key] {
		if now.Sub(last) <= TrustedFor {
			return false
		}
	}
	return true
}

// blockedFor reports whether remote may not try username now.
func (l *limiter) blockedFor(remote, username string) bool {
	key := limitKey(remote)
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.blockedLocked(key, username)
}

func (l *limiter) blockedLocked(key, username string) bool {
	if l.bucketFullLocked(key) {
		return true
	}
	if !l.floodLocked() {
		return false
	}
	last, ok := l.trusted[key][username]
	return !ok || l.now().Sub(last) > TrustedFor
}

func (l *limiter) bucketFullLocked(key string) bool {
	now := l.now()
	if b, ok := l.hits[key]; ok {
		if now.Sub(b.start) > FailureWindow {
			delete(l.hits, key)
		} else if b.failures >= MaxFailures {
			return true
		}
	}
	return false
}

func (l *limiter) floodLocked() bool {
	return l.now().Sub(l.all.start) <= FailureWindow && l.all.failures >= MaxFailuresAll
}

// failure counts a failed attempt and reports whether remote is now blocked
// from trying username.
func (l *limiter) failure(remote, username string) bool {
	key := limitKey(remote)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.all.start) > FailureWindow {
		l.all = bucket{start: now}
	}
	l.all.failures++
	if len(l.hits) > 10000 {
		for k, b := range l.hits {
			if now.Sub(b.start) > FailureWindow {
				delete(l.hits, k)
			}
		}
	}
	b, ok := l.hits[key]
	if !ok || now.Sub(b.start) > FailureWindow {
		b = &bucket{start: now, names: map[string]int{}}
		l.hits[key] = b
	}
	b.failures++
	if _, held := b.names[username]; usernameRe.MatchString(username) && (held || len(b.names) < MaxFailures) {
		b.names[username]++
	}
	return l.blockedLocked(key, username)
}

// admit records a sign-in by username from an address that is not blocked,
// in one hold, so a block that lands meanwhile is not lifted. It forgives
// the failures typed against username and trusts the address for it. It
// reports whether it admitted.
func (l *limiter) admit(remote, username string) bool {
	key := limitKey(remote)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.blockedLocked(key, username) {
		return false
	}
	now := l.now()
	if b, ok := l.hits[key]; ok && b.names[username] > 0 {
		b.failures -= b.names[username]
		delete(b.names, username)
		if b.failures <= 0 {
			delete(l.hits, key)
		}
	}
	if len(l.trusted) > 1000 {
		for k, names := range l.trusted {
			for name, last := range names {
				if now.Sub(last) > TrustedFor {
					delete(names, name)
				}
			}
			if len(names) == 0 {
				delete(l.trusted, k)
			}
		}
	}
	if usernameRe.MatchString(username) {
		l.trust(key, username, now)
		l.persist()
	}
	return true
}

// moveName moves the address trust of from onto to, which loses any it had,
// or drops it when to is empty: a name that is made, renamed onto or deleted
// starts with no trust of its own.
func (l *limiter) moveName(from, to string) {
	if from == to {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	changed := false
	for key, names := range l.trusted {
		last, had := names[from]
		_, stale := names[to]
		if !had && !stale {
			continue
		}
		changed = true
		delete(names, from)
		delete(names, to)
		if had && to != "" {
			names[to] = last
		}
		if len(names) == 0 {
			delete(l.trusted, key)
		}
	}
	if changed {
		l.persist()
	}
}

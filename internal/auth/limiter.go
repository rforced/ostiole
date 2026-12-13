package auth

import (
	"container/list"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	MaxFailures       = 5
	MaxFailuresAll    = 30
	FailureWindow     = 15 * time.Minute
	TrustedFor        = 30 * 24 * time.Hour
	hitsTableMax      = 10000
	trustedPerNameMax = 64
	limiterSweepEvery = time.Minute
)

// SignInsFile keeps when each name last signed in from each address, so a
// restart in the middle of a flood of failed logins does not shut the owner
// out with everybody else.
const SignInsFile = "signins.json"

type limiter struct {
	mu   sync.Mutex
	hits map[string]*bucket
	// hitsOrder holds all buckets in hits by window start, oldest first;
	// open holds only the unblocked ones in the same order so eviction
	// never lifts a block.
	hitsOrder *list.List
	open      *list.List
	hitsSwept time.Time
	maxHits   int
	all       bucket
	// trusted is when each name last signed in, by address; trustedByName
	// indexes the same entries by name so each account's cap is enforced
	// without evicting another account's trust.
	trusted           map[string]map[string]time.Time
	trustedByName     map[string]map[string]time.Time
	trustedSwept      time.Time
	maxTrustedPerName int
	now               func() time.Time
	// path keeps trusted across a restart; empty keeps it in memory.
	path      string
	persistMu sync.Mutex
}

// signInsFile drops the "addresses" of older releases, which named no
// account: those addresses are strangers until their next sign-in.
type signInsFile struct {
	SignIns map[string]map[string]time.Time `json:"signIns"`
}

type bucket struct {
	key      string
	failures int
	start    time.Time
	// names counts failures by the name typed, for the first MaxFailures
	// names an account could hold. A failure it leaves out stays in failures
	// and is never forgiven.
	names     map[string]int
	orderElem *list.Element
	openElem  *list.Element
}

// newLimiter keeps its sign-ins in dir, or in memory when dir is empty.
func newLimiter(dir string, now func() time.Time) *limiter {
	l := &limiter{
		hits:              map[string]*bucket{},
		hitsOrder:         list.New(),
		open:              list.New(),
		maxHits:           hitsTableMax,
		trusted:           map[string]map[string]time.Time{},
		trustedByName:     map[string]map[string]time.Time{},
		maxTrustedPerName: trustedPerNameMax,
		now:               now,
	}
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
	type pair struct {
		key string
		at  time.Time
	}
	byName := map[string][]pair{}
	for key, names := range f.SignIns {
		for name, at := range names {
			if usernameRe.MatchString(name) && now.Sub(at) <= TrustedFor {
				byName[name] = append(byName[name], pair{key: key, at: at})
			}
		}
	}
	for name, entries := range byName {
		slices.SortFunc(entries, func(a, b pair) int {
			if c := a.at.Compare(b.at); c != 0 {
				return c
			}
			return strings.Compare(a.key, b.key)
		})
		if l.maxTrustedPerName > 0 && len(entries) > l.maxTrustedPerName {
			entries = entries[len(entries)-l.maxTrustedPerName:]
		}
		keys := make(map[string]time.Time, len(entries))
		for _, e := range entries {
			if l.trusted[e.key] == nil {
				l.trusted[e.key] = map[string]time.Time{}
			}
			l.trusted[e.key][name] = e.at
			keys[e.key] = e.at
		}
		l.trustedByName[name] = keys
	}
}

func (l *limiter) trustLocked(key, username string, at time.Time) {
	l.pruneTrustedLocked(at)
	if l.trusted[key] == nil {
		l.trusted[key] = map[string]time.Time{}
	}
	l.trusted[key][username] = at
	if l.trustedByName[username] == nil {
		l.trustedByName[username] = map[string]time.Time{}
	}
	l.trustedByName[username][key] = at
	l.trimNameLocked(username, at)
}

func (l *limiter) trimNameLocked(name string, now time.Time) {
	keys := l.trustedByName[name]
	if l.maxTrustedPerName <= 0 || len(keys) <= l.maxTrustedPerName {
		return
	}
	for k, at := range keys {
		if now.Sub(at) > TrustedFor {
			l.dropTrustPairLocked(k, name)
		}
	}
	for len(keys) > l.maxTrustedPerName {
		var oldestKey string
		var oldestAt time.Time
		first := true
		for k, at := range keys {
			if first || at.Before(oldestAt) || (at.Equal(oldestAt) && k < oldestKey) {
				oldestKey, oldestAt, first = k, at, false
			}
		}
		l.dropTrustPairLocked(oldestKey, name)
	}
}

func (l *limiter) pruneTrustedLocked(now time.Time) {
	if !l.trustedSwept.IsZero() && now.Sub(l.trustedSwept) < limiterSweepEvery {
		return
	}
	l.trustedSwept = now
	for key, names := range l.trusted {
		for name, last := range names {
			if now.Sub(last) > TrustedFor {
				l.dropTrustPairLocked(key, name)
			}
		}
	}
}

func (l *limiter) dropTrustPairLocked(key, name string) {
	if names := l.trusted[key]; names != nil {
		delete(names, name)
		if len(names) == 0 {
			delete(l.trusted, key)
		}
	}
	if keys := l.trustedByName[name]; keys != nil {
		delete(keys, key)
		if len(keys) == 0 {
			delete(l.trustedByName, name)
		}
	}
}

// persist writes the sign-ins out. persistMu serialises disk writes so a slower
// write cannot overwrite a newer state, while l.mu is held only to marshal.
func (l *limiter) persist() {
	if l.path == "" {
		return
	}
	l.persistMu.Lock()
	defer l.persistMu.Unlock()
	l.mu.Lock()
	raw, err := json.Marshal(signInsFile{SignIns: l.trusted})
	l.mu.Unlock()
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
			l.dropHitLocked(b)
		} else if b.failures >= MaxFailures {
			return true
		}
	}
	return false
}

func (l *limiter) dropHitLocked(b *bucket) {
	delete(l.hits, b.key)
	if b.orderElem != nil {
		l.hitsOrder.Remove(b.orderElem)
		b.orderElem = nil
	}
	if b.openElem != nil {
		l.open.Remove(b.openElem)
		b.openElem = nil
	}
}

func (l *limiter) sweepHitsLocked(now time.Time) {
	if !l.hitsSwept.IsZero() && now.Sub(l.hitsSwept) < limiterSweepEvery {
		return
	}
	l.hitsSwept = now
	for el := l.hitsOrder.Front(); el != nil; el = l.hitsOrder.Front() {
		b := el.Value.(*bucket)
		if now.Sub(b.start) <= FailureWindow {
			return
		}
		l.dropHitLocked(b)
	}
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

	b, ok := l.hits[key]
	switch {
	case ok && now.Sub(b.start) <= FailureWindow:
		b.failures++
		if b.failures >= MaxFailures && b.openElem != nil {
			l.open.Remove(b.openElem)
			b.openElem = nil
		}
	case ok:
		b.failures = 1
		b.start = now
		b.names = map[string]int{}
		l.hitsOrder.MoveToBack(b.orderElem)
		if b.openElem != nil {
			l.open.MoveToBack(b.openElem)
		} else {
			b.openElem = l.open.PushBack(b)
		}
	default:
		l.sweepHitsLocked(now)
		if l.maxHits > 0 && len(l.hits) >= l.maxHits {
			if front := l.hitsOrder.Front(); front != nil && now.Sub(front.Value.(*bucket).start) > FailureWindow {
				l.dropHitLocked(front.Value.(*bucket))
			} else if open := l.open.Front(); open != nil {
				l.dropHitLocked(open.Value.(*bucket))
			} else {
				// Every slot holds a live block; refuse to track the new key
				// rather than lifting an existing block. l.all still counts it
				// for the flood guard.
				return l.blockedLocked(key, username)
			}
		}
		b = &bucket{key: key, failures: 1, start: now, names: map[string]int{}}
		b.orderElem = l.hitsOrder.PushBack(b)
		b.openElem = l.open.PushBack(b)
		l.hits[key] = b
	}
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
	if l.blockedLocked(key, username) {
		l.mu.Unlock()
		return false
	}
	now := l.now()
	if b, ok := l.hits[key]; ok && b.names[username] > 0 {
		b.failures -= b.names[username]
		delete(b.names, username)
		if b.failures <= 0 {
			l.dropHitLocked(b)
		}
	}
	persist := false
	if usernameRe.MatchString(username) {
		l.trustLocked(key, username, now)
		persist = true
	}
	l.mu.Unlock()
	if persist {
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
	changed := false
	if to != "" {
		if stale := l.trustedByName[to]; len(stale) > 0 {
			changed = true
			delete(l.trustedByName, to)
			for k := range stale {
				if names := l.trusted[k]; names != nil {
					delete(names, to)
					if len(names) == 0 {
						delete(l.trusted, k)
					}
				}
			}
		}
	}
	if carried := l.trustedByName[from]; len(carried) > 0 {
		changed = true
		delete(l.trustedByName, from)
		for k, last := range carried {
			if names := l.trusted[k]; names != nil {
				delete(names, from)
				if to != "" {
					names[to] = last
				} else if len(names) == 0 {
					delete(l.trusted, k)
				}
			}
		}
		if to != "" {
			l.trustedByName[to] = carried
			l.trimNameLocked(to, l.now())
		}
	}
	l.mu.Unlock()
	if changed {
		l.persist()
	}
}

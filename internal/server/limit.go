package server

import (
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
)

// rateLimited is a call over its limit. It carries the wait, which the
// error writer sends as Retry-After.
type rateLimited struct{ wait time.Duration }

func (e *rateLimited) Error() string {
	return fmt.Sprintf("too many requests; try again in %d seconds", e.seconds())
}

func (e *rateLimited) seconds() int {
	return max(1, int(math.Ceil(e.wait.Seconds())))
}

type window struct {
	n    int
	span time.Duration
}

// aiLimits are what one account or token may do, per bucket. Every window of
// a bucket has to have room.
var aiLimits = map[string][]window{
	"ask":     {{6, time.Minute}, {60, time.Hour}},
	"preview": {{30, time.Minute}},
	"refresh": {{30, time.Hour}},
	"test":    {{6, time.Minute}},
}

// limiter counts the calls of each caller in sliding windows. The zero value
// is ready; now is the clock, time.Now when nil.
type limiter struct {
	now func() time.Time

	mu    sync.Mutex
	hits  map[string][]time.Time
	busy  map[string]bool
	swept time.Time
}

func (l *limiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// take counts a call by who against bucket, or says how long to wait.
func (l *limiter) take(bucket, who string) error {
	ws := aiLimits[bucket]
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	l.sweep(now)
	key := bucket + "|" + who
	h := l.hits[key]
	for cut := now.Add(-longest(ws)); len(h) > 0 && !h[0].After(cut); {
		h = h[1:]
	}
	var wait time.Duration
	for _, w := range ws {
		if len(h) < w.n {
			continue
		}
		if until := h[len(h)-w.n].Add(w.span).Sub(now); until > wait {
			wait = until
		}
	}
	if wait > 0 {
		l.hits[key] = h
		return &rateLimited{wait}
	}
	if l.hits == nil {
		l.hits = map[string][]time.Time{}
	}
	l.hits[key] = append(h, now)
	return nil
}

func longest(ws []window) time.Duration {
	var d time.Duration
	for _, w := range ws {
		d = max(d, w.span)
	}
	return d
}

// sweep drops the callers whose last call is older than their longest
// window, at most once a minute. Called with mu held.
func (l *limiter) sweep(now time.Time) {
	if now.Sub(l.swept) < time.Minute {
		return
	}
	l.swept = now
	for key, h := range l.hits {
		bucket, _, _ := strings.Cut(key, "|")
		if len(h) == 0 || !h[len(h)-1].After(now.Add(-longest(aiLimits[bucket]))) {
			delete(l.hits, key)
		}
	}
}

// hold lets one ask by who through at a time; the release gives the place
// back.
func (l *limiter) hold(who string) (func(), error) {
	key := "ask|" + who
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.busy[key] {
		return nil, &rateLimited{wait: time.Second}
	}
	if l.busy == nil {
		l.busy = map[string]bool{}
	}
	l.busy[key] = true
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			delete(l.busy, key)
		})
	}, nil
}

// limiterKey names the caller. A personal token counts as its owner, so
// minting tokens gains nothing; a router token has no owner and its name is
// unique.
func (a *api) limiterKey(r *http.Request) string {
	p, ok := a.caller(r)
	switch {
	case !ok:
		return "addr:" + remoteIP(r)
	case p.Token && p.Owner != "":
		return "user:" + p.Owner
	case p.Token:
		return "token:" + p.Name
	}
	return "user:" + p.Name
}

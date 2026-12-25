package server

import (
	"cmp"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
)

// rateLimited is a call over its limit. It carries the wait, which the
// error writer sends as Retry-After, and for a busy answer the code and text
// the page words itself.
type rateLimited struct {
	wait      time.Duration
	code, msg string
}

func (e *rateLimited) Error() string {
	if e.msg != "" {
		return e.msg
	}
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
	"ask":                {{6, time.Minute}, {60, time.Hour}},
	"gateway-suggest":    {{6, time.Minute}},
	"log-analysis":       {{6, time.Minute}, {30, time.Hour}},
	"log-analysis-build": {{10, time.Minute}},
	"preview":            {{30, time.Minute}},
	"refresh":            {{30, time.Hour}},
	"report":             {{6, time.Minute}, {30, time.Hour}},
	"report-build":       {{10, time.Minute}},
	"review":             {{60, time.Minute}},
	"risks":              {{60, time.Minute}},
	"test":               {{6, time.Minute}},
}

// aiAsksInFlight is how many asks the daemon holds at once, whoever asks:
// each keeps a draft and a chat reply of up to 1 MiB in memory for as long as
// its deadline.
const aiAsksInFlight = 4

// logAnalysisBuildsInFlight caps concurrent plain log analysis scans daemon-wide
// so parallel viewer requests cannot spike memory or CPU on a 1 GB router.
const logAnalysisBuildsInFlight = 2

// aiBusyWait is the Retry-After of a busy answer. An ask can last minutes,
// so a second is no help.
const aiBusyWait = 5 * time.Second

// limiter counts the calls of each caller in sliding windows. The zero value
// is ready; now is the clock, time.Now when nil.
type limiter struct {
	now func() time.Time
	// inFlight is the daemon-wide count of asks; aiAsksInFlight when zero.
	inFlight int
	// analysisInFlight is the daemon-wide count of log analysis builds;
	// logAnalysisBuildsInFlight when zero.
	analysisInFlight int

	mu       sync.Mutex
	hits     map[string][]time.Time
	busy     map[string]bool
	asking   int
	building int
	listing  bool
	swept    time.Time
}

func (l *limiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// take counts a call by who against bucket, or says how long to wait. A bucket
// that is not in aiLimits is a bug, and answers a plain error, which is a 500:
// a typo must not read as "too many requests" or go without a limit.
func (l *limiter) take(bucket, who string) error {
	ws, ok := aiLimits[bucket]
	if !ok {
		return fmt.Errorf("no limit is set for %q", bucket)
	}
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
		return &rateLimited{wait: wait}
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

// hold lets one ask by who through at a time, and at most aiAsksInFlight in
// the daemon; the release gives both places back. The refusals are 429 with
// the code ask_busy (who has one waiting) or ask_busy_router (the daemon is
// full).
func (l *limiter) hold(who string) (func(), error) {
	key := "ask|" + who
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.busy[key] {
		return nil, &rateLimited{wait: aiBusyWait, code: "ask_busy", msg: "a question from this account is still waiting for its answer"}
	}
	if l.asking >= cmp.Or(l.inFlight, aiAsksInFlight) {
		return nil, &rateLimited{wait: aiBusyWait, code: "ask_busy_router", msg: "the assistant is busy with other questions; try again shortly"}
	}
	if l.busy == nil {
		l.busy = map[string]bool{}
	}
	l.busy[key] = true
	l.asking++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			delete(l.busy, key)
			l.asking--
		})
	}, nil
}

// holdList lets one fetch of a model list run in the daemon at a time, whoever
// asks; the release gives the place back. A second is 429 with the code
// models_busy.
func (l *limiter) holdList() (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listing {
		return nil, &rateLimited{wait: aiBusyWait, code: "models_busy", msg: "the model list is already being loaded; try again shortly"}
	}
	l.listing = true
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.listing = false
		})
	}, nil
}

// holdOne lets one call of kind by who run at a time; the release gives the
// place back. A second while the first is still running is 429 with code and
// msg.
func (l *limiter) holdOne(kind, who, code, msg string) (func(), error) {
	key := kind + "|" + who
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.busy[key] {
		return nil, &rateLimited{wait: aiBusyWait, code: code, msg: msg}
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

// holdReview lets one rule review by who run at a time; a second is 429 with
// the code review_busy.
func (l *limiter) holdReview(who string) (func(), error) {
	return l.holdOne("review", who, "review_busy", "a rule review from this account is already running; try again shortly")
}

// holdRisks lets one risk check by who run at a time; a second is 429 with
// the code risks_busy.
func (l *limiter) holdRisks(who string) (func(), error) {
	return l.holdOne("risks", who, "risks_busy", "a risk check from this account is already running; try again shortly")
}

// holdLogAnalysis lets one log analysis build by who run at a time, and at
// most logAnalysisBuildsInFlight across the daemon.
func (l *limiter) holdLogAnalysis(who string) (func(), error) {
	key := "log-analysis-build|" + who
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.busy[key] {
		return nil, &rateLimited{wait: aiBusyWait, code: "log_analysis_busy", msg: "a log analysis from this account is already running; try again shortly"}
	}
	if l.building >= cmp.Or(l.analysisInFlight, logAnalysisBuildsInFlight) {
		return nil, &rateLimited{wait: aiBusyWait, code: "log_analysis_busy_router", msg: "the router is busy with other log analyses; try again shortly"}
	}
	if l.busy == nil {
		l.busy = map[string]bool{}
	}
	l.busy[key] = true
	l.building++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			delete(l.busy, key)
			l.building--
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

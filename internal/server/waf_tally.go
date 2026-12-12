package server

import (
	"context"
	"sync"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/wafevent"
	"ostiole/internal/waflog"
)

// wafNoSite is the label an event with no site counts under.
const wafNoSite = "no site"

// wafTallyKeep is the longest the tally keeps an hour, whatever the logs keep.
const wafTallyKeep = 8 * 24 * time.Hour

// wafBucket is what the WAF did in one UTC hour, per site. It holds no
// address and no rule: those come from the log itself, so its retention and
// its Clear govern them.
type wafBucket struct {
	blocked, wouldBlock map[string]int
	// capped says the log had let go of some events of this hour before they
	// were counted, so the figures are a floor.
	capped bool
}

// wafTally is a running count of what the WAF blocked and would have
// blocked, per site and UTC hour. The log's ring rolls in a busy hour; the
// tally does not, so the daily notice and the status report read it.
type wafTally struct {
	log *waflog.Log
	// keep is how long the logs keep an entry in memory; nil is the default.
	keep func() time.Duration
	// ready closes once the log's files are read back, so the first read of
	// the log sees what they gave; nil starts at once.
	ready <-chan struct{}
	// clock is time.Now when nil.
	clock func() time.Time

	mu      sync.Mutex
	buckets map[int64]*wafBucket
	// last is the number of the newest entry counted: the tally follows the
	// log by number, so an entry that reaches it late, from the journal or a
	// file, is counted when it does, whatever time it carries.
	last uint64
	// seeded is set by the first read, which takes everything the ring holds.
	seeded bool
	// fedAt is when the log was last read.
	fedAt time.Time
	// begun is when the tally began to know the log's events: the figures are
	// complete from here on, and nothing before it is read. It is the start of
	// an hour, or the moment of the last Clear inside one, and moves earlier
	// when the log gives events from before it, such as a backfill, but never
	// before floor.
	begun time.Time
	// floor is the moment of the last Clear, or just past the newest entry it
	// took if that was logged later: what the log held up to it is gone, and an
	// entry logged before it is not counted.
	floor time.Time
}

// wafWindow is what the tally holds for a stretch of time.
type wafWindow struct {
	Blocked, WouldBlock map[string]int
	// Since is where the count starts: the start of the hour that holds the
	// start of the stretch, or later when the tally began to count after that,
	// as the moment of a Clear.
	Since time.Time
	// Last is the number of the newest log entry the counts hold.
	Last uint64
	// Short says the tally began to count after the stretch did.
	Short bool
	// Capped says some of the counted hours are a floor.
	Capped bool
}

func (t *wafTally) now() time.Time {
	if t.clock != nil {
		return t.clock()
	}
	return time.Now()
}

func hourIndex(at time.Time) int64 { return at.Unix() / 3600 }

func hourStart(h int64) time.Time { return time.Unix(h*3600, 0).UTC() }

// hourFloor is t at the start of its UTC hour, which is where the tally's
// hours begin.
func hourFloor(t time.Time) time.Time { return t.Truncate(time.Hour) }

// retention is how long an hour is kept: what the logs keep, at most eight days.
func (t *wafTally) retention() time.Duration {
	keep := model.Logging{}.MemoryKeep()
	if t.keep != nil {
		keep = t.keep()
	}
	return min(wafTallyKeep, keep)
}

// run reads the log every ten minutes until ctx ends, after the first read,
// which seeds the tally from everything the ring holds.
func (t *wafTally) run(ctx context.Context) {
	if t.ready != nil {
		select {
		case <-t.ready:
		case <-ctx.Done():
			return
		}
	}
	tick := time.NewTicker(wafEvery)
	defer tick.Stop()
	for {
		t.feed()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (t *wafTally) feed() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.feedLocked(t.now())
}

// readBack says the log's files have been read, so that a first read sees what
// they gave.
func (t *wafTally) readBack() bool {
	if t.ready == nil {
		return true
	}
	select {
	case <-t.ready:
		return true
	default:
		return false
	}
}

// feedLocked counts what the log took in since the last read, and drops the
// hours past their retention. The first read takes the whole ring, and waits
// for the files to be read back into it.
func (t *wafTally) feedLocked(now time.Time) {
	if t.log == nil || !t.readBack() {
		return
	}
	var oldest, firstAt time.Time
	seen := false
	next, whole := t.log.AfterEach(t.last, func(e *waflog.Entry) {
		if !seen {
			firstAt, seen = e.Logged, true
		}
		if oldest.IsZero() || e.Logged.Before(oldest) {
			oldest = e.Logged
		}
		t.add(e)
	})
	if t.begun.IsZero() {
		t.begun = hourFloor(now)
	}
	if seen && hourFloor(oldest).Before(t.begun) {
		t.begun = hourFloor(oldest)
	}
	if !whole {
		// What the log let go of lay just before the first entry it gave, and
		// after the last read, which a backfill may reach back across; with no
		// entry given, anywhere since the last read.
		lo, hi := hourIndex(now), hourIndex(now)
		if seen {
			lo, hi = hourIndex(firstAt), hourIndex(firstAt)
		}
		if t.seeded {
			lo, hi = min(lo, hourIndex(t.fedAt)), max(hi, hourIndex(t.fedAt))
		}
		for h := max(lo, hourIndex(now)-int64(wafTallyKeep/time.Hour)); h <= hi; h++ {
			t.bucket(h).capped = true
		}
	}
	t.last, t.seeded, t.fedAt = next, true, now
	cut := hourIndex(now.Add(-t.retention()))
	for h := range t.buckets {
		if h < cut {
			delete(t.buckets, h)
		}
	}
	for _, from := range []time.Time{t.floor, hourStart(cut)} {
		if t.begun.Before(from) {
			t.begun = from
		}
	}
}

func (t *wafTally) bucket(h int64) *wafBucket {
	b := t.buckets[h]
	if b == nil {
		b = &wafBucket{blocked: map[string]int{}, wouldBlock: map[string]int{}}
		if t.buckets == nil {
			t.buckets = map[int64]*wafBucket{}
		}
		t.buckets[h] = b
	}
	return b
}

// add counts one event under the hour it was logged. It runs under the log's
// lock, so it only counts.
func (t *wafTally) add(e *waflog.Entry) {
	if e.Logged.Before(t.floor) {
		return
	}
	if site, blocked, ok := wafKind(e); ok {
		b := t.bucket(hourIndex(e.Logged))
		if blocked {
			b.blocked[site]++
		} else {
			b.wouldBlock[site]++
		}
	}
}

// wafKind says what an event counts as: its site, and whether it was blocked
// rather than only matched in the mode that would have blocked it. Other
// verdicts are not counted.
func wafKind(e *waflog.Entry) (site string, blocked, ok bool) {
	switch e.Verdict {
	case wafevent.VerdictBlocked:
		blocked = true
	case wafevent.VerdictWouldBlock:
	default:
		return "", false, false
	}
	site = e.Site
	if site == "" {
		site = wafNoSite
	}
	return site, blocked, true
}

// window reads the hours that start in [floor_hour(from), to), after one more
// read of the log, so the open hour is current to the second. Two windows that
// meet at an hour's start neither overlap nor leave a gap; the count starts at
// the hour that holds from, and Since says which. Nothing before the hour the
// tally began in is read, so Short says the tally began after the window did.
func (t *wafTally) window(from, to time.Time) wafWindow {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.feedLocked(now)
	w := wafWindow{Blocked: map[string]int{}, WouldBlock: map[string]int{}, Last: t.last}
	if t.log != nil && !t.seeded {
		// The files are not read back yet: nothing is counted, and the count
		// starts now.
		w.Since, w.Short = now, true
		return w
	}
	start := hourFloor(from)
	w.Since = start
	if t.begun.After(start) {
		w.Since, w.Short = t.begun, true
	}
	first := hourFloor(w.Since)
	for h, b := range t.buckets {
		if at := hourStart(h); at.Before(first) || !at.Before(to) {
			continue
		}
		for site, n := range b.blocked {
			w.Blocked[site] += n
		}
		for site, n := range b.wouldBlock {
			w.WouldBlock[site] += n
		}
		w.Capped = w.Capped || b.capped
	}
	return w
}

// clear forgets every count. What it holds the log holds too, so a Clear of
// the log takes it; cleared is the number of the newest entry that Clear took,
// from which the tally goes on, so what came in after it is counted and what
// the Clear took is not read as events the log let go of, and lost is when the
// log's newest lost entry was logged. at is the moment of the Clear, taken
// before the log was emptied. The count begins again at that moment, or just
// after that entry if it was logged later, and nothing moves it earlier: an
// entry logged before it, however late it comes, is not counted. The hour of
// the Clear holds only what came after it.
func (t *wafTally) clear(cleared uint64, lost, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	floor := at
	if !lost.Before(floor) {
		floor = lost.Add(time.Nanosecond)
	}
	t.buckets = nil
	t.floor, t.begun = floor, floor
	if t.log != nil {
		t.last = cleared
	}
}

// memoryKeep is how long the logs keep an entry in memory, as the effective
// configuration says.
func (a *api) memoryKeep() time.Duration {
	if a.engine != nil {
		if cfg := a.engine.Effective(); cfg != nil {
			return cfg.System.Logging.MemoryKeep()
		}
	}
	return model.Logging{}.MemoryKeep()
}

// clearWAF is the Clear of the WAF events: the ring, and everything counted
// or kept from it.
func (a *api) clearWAF() {
	var (
		cleared uint64
		lost    time.Time
		at      time.Time
	)
	if a.waf != nil {
		at = a.waf.now()
	}
	if a.waflog != nil {
		cleared, lost = a.waflog.Empty()
	}
	if a.waf != nil {
		a.waf.clear(cleared, lost, at)
	}
}

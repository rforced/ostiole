package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"ostiole/internal/journalfeed"
	"ostiole/internal/model"
	"ostiole/internal/wafevent"
	"ostiole/internal/waflog"
)

// tallyAt is a tally over log whose clock the test moves.
func tallyAt(log *waflog.Log, now *time.Time) *wafTally {
	return &wafTally{log: log, clock: func() time.Time { return *now }}
}

// clearTally is the Clear of the log and of the tally, as the API does it, at now.
func clearTally(t *wafTally, l *waflog.Log, now time.Time) {
	cleared, lost := l.Empty()
	t.clear(cleared, lost, now)
}

func wafEvent(verdict, site, client string) wafevent.Event {
	return wafevent.Event{ID: "x", Site: site, Client: client, Verdict: verdict, Rules: []wafevent.Hit{{ID: 941100}}}
}

func eventsLog() *waflog.Log {
	l := waflog.New()
	l.Configure(1000, 0)
	return l
}

var tallyDay = time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)

func wafTime(h, m int) time.Time {
	return tallyDay.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
}

// The tally counts blocked and would-block apart, per site and under the hour
// each event was logged; other verdicts are not counted, and an event with no
// site has its label. Windows that meet at an hour neither overlap nor leave
// a gap.
func TestWAFTallyCountsBySiteAndHour(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	for _, e := range []struct {
		verdict, site string
		when          time.Time
	}{
		{wafevent.VerdictBlocked, "shop", wafTime(7, 10)},
		{wafevent.VerdictBlocked, "shop", wafTime(7, 50)},
		{wafevent.VerdictWouldBlock, "shop", wafTime(7, 20)},
		{wafevent.VerdictMatched, "shop", wafTime(7, 21)},
		{wafevent.VerdictBlocked, "", wafTime(8, 5)},
		{wafevent.VerdictBlocked, "wiki", wafTime(8, 6)},
	} {
		log.Add(e.when, wafEvent(e.verdict, e.site, "198.51.100.7"))
	}
	now := wafTime(8, 31)
	tally := tallyAt(log, &now)
	all := tally.window(wafTime(7, 0), wafTime(9, 0))
	if all.Blocked["shop"] != 2 || all.Blocked[wafNoSite] != 1 || all.Blocked["wiki"] != 1 || len(all.Blocked) != 3 ||
		all.WouldBlock["shop"] != 1 || len(all.WouldBlock) != 1 || all.Capped {
		t.Errorf("window = %+v", all)
	}
	first, second := tally.window(wafTime(7, 0), wafTime(8, 0)), tally.window(wafTime(8, 0), wafTime(9, 0))
	if first.Blocked["shop"] != 2 || len(first.Blocked) != 1 || second.Blocked["shop"] != 0 || second.Blocked[wafNoSite] != 1 || second.Blocked["wiki"] != 1 {
		t.Errorf("first %+v second %+v", first, second)
	}
	if !first.Since.Equal(wafTime(7, 0)) || !second.Since.Equal(wafTime(8, 0)) {
		t.Errorf("since %v and %v", first.Since, second.Since)
	}
	// A window that starts inside an hour counts from the start of that hour,
	// and says so.
	if w := tally.window(wafTime(7, 30), wafTime(9, 0)); w.Blocked["shop"] != 2 || w.Blocked["wiki"] != 1 || w.Blocked[wafNoSite] != 1 ||
		w.WouldBlock["shop"] != 1 || w.Capped || w.Short || !w.Since.Equal(wafTime(7, 0)) {
		t.Errorf("a window from 07:30 = %+v", w)
	}
	// The open hour counts to the second, whether the window ends in it or past it.
	if w := tally.window(wafTime(8, 0), wafTime(8, 31)); w.Blocked["wiki"] != 1 || w.Blocked[wafNoSite] != 1 {
		t.Errorf("a window ending now = %+v", w)
	}
	// A window that ends mid-hour keeps that hour out when it began before it.
	if w := tally.window(wafTime(7, 0), wafTime(7, 30)); w.Blocked["shop"] != 2 {
		t.Errorf("a window to 07:30 = %+v, want the hours that start before it", w)
	}
}

// Each read takes only what the log took in since the last, so a count is
// never added twice.
func TestWAFTallyReadsIncrementally(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(8, 0)
	tally := tallyAt(log, &now)
	tally.feed()
	log.Add(wafTime(8, 1), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	now = wafTime(8, 2)
	tally.feed()
	tally.feed()
	now = wafTime(8, 3)
	log.Add(wafTime(8, 3), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	now = wafTime(8, 4)
	if w := tally.window(wafTime(8, 0), wafTime(9, 0)); w.Blocked["shop"] != 2 {
		t.Errorf("blocked = %v, want 2 (the read at the window's start included the newest)", w.Blocked)
	}
}

// The first read takes everything the ring holds, bucketed by when each was
// logged, and the figures are complete from the first hour the ring holds.
func TestWAFTallySeedsFromTheRing(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	log.Add(wafTime(5, 30), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	log.Add(wafTime(6, 10), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	log.Add(wafTime(6, 40), wafEvent(wafevent.VerdictWouldBlock, "shop", ""))
	now := wafTime(7, 5)
	tally := tallyAt(log, &now)
	w := tally.window(wafTime(4, 0), wafTime(8, 0))
	if w.Blocked["shop"] != 2 || w.WouldBlock["shop"] != 1 || w.Capped {
		t.Errorf("window = %+v", w)
	}
	if !w.Short || !w.Since.Equal(wafTime(5, 0)) {
		t.Errorf("a window from 04:00 says since %v short %v, want 05:00 short", w.Since, w.Short)
	}
	if w := tally.window(wafTime(5, 0), wafTime(8, 0)); w.Short {
		t.Errorf("a window from 05:00 is short: %+v", w)
	}
	// With nothing in the ring, the figures are complete from the start.
	empty := tallyAt(eventsLog(), &now)
	if w := empty.window(wafTime(4, 0), wafTime(8, 0)); !w.Short || !w.Since.Equal(wafTime(7, 0)) {
		t.Errorf("an empty ring says since %v short %v, want 07:00", w.Since, w.Short)
	}
}

// A ring that let go of events makes the hours it touched a floor, at the
// seed and between two reads; the hours after it are exact.
func TestWAFTallyCapsWhatTheRingLetGo(t *testing.T) {
	t.Parallel()
	small := waflog.New()
	small.Configure(2, 0)
	for _, when := range []time.Time{wafTime(5, 10), wafTime(6, 10), wafTime(6, 20)} {
		small.Add(when, wafEvent(wafevent.VerdictBlocked, "shop", ""))
	}
	now := wafTime(7, 0)
	tally := tallyAt(small, &now)
	if w := tally.window(wafTime(6, 0), wafTime(7, 0)); !w.Capped || w.Blocked["shop"] != 2 {
		t.Errorf("the first hour the ring holds = %+v, want a floor of 2", w)
	}
	now = wafTime(7, 5)
	tally.feed()
	small.Add(wafTime(7, 6), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	small.Add(wafTime(7, 7), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	small.Add(wafTime(7, 8), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	now = wafTime(7, 10)
	if w := tally.window(wafTime(7, 0), wafTime(8, 0)); !w.Capped || w.Blocked["shop"] != 2 {
		t.Errorf("an hour the ring overran = %+v, want a floor of 2", w)
	}
	now = wafTime(9, 0)
	small.Add(wafTime(9, 1), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	now = wafTime(9, 5)
	if w := tally.window(wafTime(9, 0), wafTime(10, 0)); w.Capped || w.Blocked["shop"] != 1 {
		t.Errorf("a later hour = %+v, want it exact", w)
	}
}

// The tally keeps what the logs keep and at most eight days, and holds no
// address or rule.
func TestWAFTallyRetentionAndWhatItHolds(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(12, 0)
	keep := 24 * time.Hour
	log.Add(now.Add(-2*time.Hour), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.7"))
	log.Add(now.Add(-30*time.Hour), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.8"))
	tally := tallyAt(log, &now)
	tally.keep = func() time.Duration { return keep }
	tally.feed()
	if w := tally.window(now.Add(-48*time.Hour), now.Add(time.Hour)); w.Blocked["shop"] != 1 {
		t.Errorf("one day kept: %v", w.Blocked)
	}
	dump := fmt.Sprintf("%#v", tally.buckets)
	for h, b := range tally.buckets {
		dump += fmt.Sprintf("%d %#v", h, *b)
	}
	for _, leak := range []string{"198.51.100", "941100"} {
		if strings.Contains(dump, leak) {
			t.Errorf("the tally holds %q: %s", leak, dump)
		}
	}
	keep = 365 * 24 * time.Hour
	if got := tally.retention(); got != 8*24*time.Hour {
		t.Errorf("a year of memory keeps %v, want eight days", got)
	}
	keep = 3 * 24 * time.Hour
	if got := tally.retention(); got != 3*24*time.Hour {
		t.Errorf("three days of memory keeps %v", got)
	}
}

// A Clear of the log empties the tally, and what follows is not read as a ring
// that let events go: the count begins again at the moment of the Clear and
// says so, however the window is cut.
func TestWAFTallyClear(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(8, 0)
	tally := tallyAt(log, &now)
	tally.feed()
	now = wafTime(8, 20)
	log.Add(wafTime(8, 10), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	if w := tally.window(wafTime(8, 0), wafTime(9, 0)); w.Blocked["shop"] != 1 {
		t.Fatalf("before: %v", w.Blocked)
	}
	clearTally(tally, log, now)
	now = wafTime(8, 30)
	log.Add(wafTime(8, 25), wafEvent(wafevent.VerdictBlocked, "wiki", ""))
	for name, win := range map[string][2]time.Time{
		"on the hour":  {wafTime(8, 0), wafTime(9, 0)},
		"off the hour": {wafTime(8, 30).Add(-24 * time.Hour), wafTime(8, 30)},
	} {
		w := tally.window(win[0], win[1])
		if w.Blocked["shop"] != 0 || w.Blocked["wiki"] != 1 || w.Capped || !w.Short || !w.Since.Equal(wafTime(8, 20)) {
			t.Errorf("%s, after the Clear: %+v", name, w)
		}
	}
}

// An event that lands between the log's Clear and the tally's is counted: the
// tally goes on from the number the Clear took.
func TestWAFTallyKeepsAnEventAfterTheClear(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(8, 0)
	tally := tallyAt(log, &now)
	log.Add(wafTime(7, 50), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	tally.feed()
	cleared, lost := log.Empty()
	log.Add(wafTime(8, 1), wafEvent(wafevent.VerdictBlocked, "wiki", ""))
	tally.clear(cleared, lost, now)
	now = wafTime(8, 5)
	if w := tally.window(wafTime(8, 0), wafTime(9, 0)); w.Blocked["wiki"] != 1 || w.Blocked["shop"] != 0 || w.Capped {
		t.Errorf("window = %+v", w)
	}
}

// Both Clears of the WAF events take the tally with the ring.
func TestBothWAFClearsEmptyTheTally(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/api/v1/proxy/events", "/api/v1/system/logs"} {
		log := waflog.New()
		now := time.Now()
		log.Add(now, wafEvent(wafevent.VerdictBlocked, "shop", ""))
		h := newAIHarness(t, func(d *Deps) { d.WAFLog = log })
		h.api.waf.feed()
		if w := h.api.waf.window(now.Add(-time.Hour), now.Add(time.Hour)); w.Blocked["shop"] != 1 {
			t.Fatalf("%s: before = %v", path, w.Blocked)
		}
		if resp, raw := do(t, h.srv, http.MethodDelete, path, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("clear %s: %d %s", path, resp.StatusCode, raw)
		}
		if n, _ := log.Held(); n != 0 {
			t.Errorf("%s: the ring holds %d", path, n)
		}
		if w := h.api.waf.window(now.Add(-time.Hour), now.Add(time.Hour)); len(w.Blocked) != 0 {
			t.Errorf("%s: the tally holds %v after the Clear", path, w.Blocked)
		}
	}
}

func wafNoticeConfig() *model.Config {
	cfg := &model.Config{Notifications: model.Notifications{Enabled: true}}
	cfg.Services.Proxy = model.Proxy{Enabled: true, Sites: []model.ProxySite{{ID: "shop", Enabled: true, WAF: "standard"}}}
	return cfg
}

// The notice goes out once a day from nine, counts blocked requests only and
// the whole hours since the last one, whatever the 10-minute ticks.
func TestWAFNoticeFromTheTally(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(7, 55)
	tally := tallyAt(log, &now)
	n := wafNoticer{tally: tally}
	cfg := wafNoticeConfig()
	step := func(when time.Time) (string, bool) {
		now = when
		e, ok := n.step(cfg, when)
		return e.Title + " | " + e.Detail, ok
	}
	if _, ok := step(wafTime(7, 55)); ok {
		t.Fatal("the first look sent a count")
	}
	log.Add(wafTime(7, 58), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.7"))
	log.Add(wafTime(8, 10), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.7"))
	log.Add(wafTime(8, 12), wafEvent(wafevent.VerdictWouldBlock, "shop", "198.51.100.7"))
	log.Add(wafTime(8, 40), wafEvent(wafevent.VerdictBlocked, "", "198.51.100.8"))
	if _, ok := step(wafTime(8, 50)); ok {
		t.Error("a count before nine")
	}
	log.Add(wafTime(9, 5), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.9"))
	got, ok := step(wafTime(9, 10))
	want := "The web application firewall blocked 3 requests | Since 2026-12-11 07:00: 2 to shop, 1 to no site. The requests are under Services › Reverse proxy › Events."
	if !ok || got != want {
		t.Fatalf("notice = %q %v, want %q", got, ok, want)
	}
	if strings.Contains(got, "198.51.100") {
		t.Error("the notice names a client")
	}
	if _, ok := step(wafTime(9, 20)); ok {
		t.Error("a second count the same day")
	}

	// The next day's count starts at the hour this one stopped at: the event at
	// 09:05 is in it, once, and nothing before 09:00 is.
	log.Add(wafTime(23, 0), wafEvent(wafevent.VerdictBlocked, "wiki", ""))
	log.Add(wafTime(24+8, 0), wafEvent(wafevent.VerdictBlocked, "wiki", ""))
	got, ok = step(wafTime(24+9, 3))
	want = "The web application firewall blocked 3 requests | Since 2026-12-11 09:00: 2 to wiki, 1 to shop. The requests are under Services › Reverse proxy › Events."
	if !ok || got != want {
		t.Errorf("next day = %q %v, want %q", got, ok, want)
	}

	// Only would-block means nothing to say; so does a quiet day.
	log.Add(wafTime(48+8, 0), wafEvent(wafevent.VerdictWouldBlock, "shop", ""))
	if got, ok := step(wafTime(48+9, 0)); ok {
		t.Errorf("a day of would-blocks sent %q", got)
	}
	if got, ok := step(wafTime(72+9, 0)); ok {
		t.Errorf("a quiet day sent %q", got)
	}
}

// With notices or the WAF off the count is forgotten, and starts again at the
// hour they come back.
func TestWAFNoticeForgetsWhileOff(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(7, 0)
	n := wafNoticer{tally: tallyAt(log, &now)}
	cfg := wafNoticeConfig()
	n.step(cfg, wafTime(7, 0))
	log.Add(wafTime(7, 30), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	cfg.Notifications.Enabled = false
	n.step(cfg, wafTime(8, 0))
	cfg.Notifications.Enabled = true
	n.step(cfg, wafTime(8, 10))
	log.Add(wafTime(8, 20), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	now = wafTime(9, 30)
	e, ok := n.step(cfg, wafTime(9, 30))
	if !ok || !strings.Contains(e.Detail, "Since 2026-12-11 08:00: 1 to shop") {
		t.Errorf("after coming back: %+v %v", e, ok)
	}
}

// The tally starts apart from the notifier, waits for the log's files to be
// read back before its first read, and stops with its context.
func TestWAFTallyRunWaitsForTheReadBack(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(8, 30)
	ready := make(chan struct{})
	tally := tallyAt(log, &now)
	tally.ready = ready
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tally.run(ctx)
	}()
	seeded := func() bool {
		tally.mu.Lock()
		defer tally.mu.Unlock()
		return tally.seeded
	}
	time.Sleep(20 * time.Millisecond)
	if seeded() {
		t.Fatal("the tally read the log before its files were back")
	}
	log.Add(wafTime(7, 40), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	close(ready)
	waitUntil(t, seeded)
	if w := tally.window(wafTime(7, 0), wafTime(9, 0)); w.Blocked["shop"] != 1 {
		t.Errorf("the file's event was missed: %v", w.Blocked)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the tally outlived its context")
	}
}

// With no notifier the tally still runs, so a report has the day's count.
func TestWAFTallyRunsWithoutANotifier(t *testing.T) {
	t.Parallel()
	log := waflog.New()
	now := time.Now()
	log.Add(now, wafEvent(wafevent.VerdictBlocked, "shop", ""))
	h := newAIHarness(t, func(d *Deps) { d.WAFLog = log })
	if h.api.notifier != nil {
		t.Fatal("the harness has a notifier")
	}
	h.api.watch(t.Context(), slog.New(slog.DiscardHandler))
	waitUntil(t, func() bool {
		h.api.waf.mu.Lock()
		defer h.api.waf.mu.Unlock()
		return h.api.waf.seeded
	})
	if w := h.api.waf.window(now.Add(-time.Hour), now.Add(time.Hour)); w.Blocked["shop"] != 1 {
		t.Errorf("blocked = %v", w.Blocked)
	}
}

// A read before the files are back does not seed the tally: what the files
// give afterwards is counted, and the answer meanwhile says the count has not
// begun.
func TestWAFTallyWindowWaitsForTheReadBack(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(8, 30)
	ready := make(chan struct{})
	tally := tallyAt(log, &now)
	tally.ready = ready
	log.Add(wafTime(8, 10), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	w := tally.window(wafTime(7, 0), wafTime(9, 0))
	if len(w.Blocked) != 0 || !w.Short || !w.Since.Equal(now) {
		t.Errorf("before the read-back = %+v, want nothing counted since now", w)
	}
	log.Add(wafTime(7, 40), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	close(ready)
	if w := tally.window(wafTime(7, 0), wafTime(9, 0)); w.Blocked["shop"] != 2 || w.Capped || !w.Since.Equal(wafTime(7, 0)) {
		t.Errorf("after the read-back = %+v, want both events", w)
	}
}

// An event that reaches the log late, with a time from before the tally's last
// look, is counted at the next read: the tally follows the log by number.
func TestWAFTallyCountsAnEventThatArrivesLate(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(8, 0)
	tally := tallyAt(log, &now)
	tally.feed()
	now = wafTime(8, 30)
	log.Add(wafTime(8, 20), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	tally.feed()
	log.Add(wafTime(7, 55), wafEvent(wafevent.VerdictBlocked, "wiki", ""))
	log.Add(wafTime(8, 25), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	now = wafTime(8, 40)
	if w := tally.window(wafTime(7, 0), wafTime(9, 0)); w.Blocked["shop"] != 2 || w.Blocked["wiki"] != 1 || w.Capped {
		t.Errorf("window = %+v, want the late event counted", w)
	}
}

// A Clear before the first read leaves nothing for the first read to take as
// events the log let go of, and the first read cannot begin the count before
// the moment of the Clear, nor count a late entry logged before it.
func TestWAFTallyClearBeforeTheFirstRead(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(8, 20)
	log.Add(wafTime(7, 10), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	tally := tallyAt(log, &now)
	clearTally(tally, log, now)
	log.Add(wafTime(7, 58), wafEvent(wafevent.VerdictBlocked, "late", ""))
	log.Add(wafTime(8, 15), wafEvent(wafevent.VerdictBlocked, "late-same-hour", ""))
	now = wafTime(8, 30)
	log.Add(wafTime(8, 25), wafEvent(wafevent.VerdictBlocked, "wiki", ""))
	w := tally.window(wafTime(7, 0), wafTime(9, 0))
	if w.Blocked["wiki"] != 1 || len(w.Blocked) != 1 || w.Capped || !w.Short || !w.Since.Equal(wafTime(8, 20)) {
		t.Errorf("after the Clear = %+v, want the moment of the Clear and no earlier", w)
	}
}

// A journal backfill that fills the ring leaves a gap just before the oldest
// entry it gave: the hours from the last read to there are a floor, and the
// hours after it are exact.
func TestWAFTallyCapsTheHoursWhereAFullBackfillStopped(t *testing.T) {
	t.Parallel()
	small := waflog.New()
	small.Configure(3, 0)
	now := wafTime(10, 0)
	tally := tallyAt(small, &now)
	tally.feed()
	now = wafTime(12, 30)
	small.FillAt([]journalfeed.Item[wafevent.Event]{
		{At: wafTime(12, 20), E: wafEvent(wafevent.VerdictBlocked, "shop", "")},
		{At: wafTime(11, 10), E: wafEvent(wafevent.VerdictBlocked, "shop", "")},
		{At: wafTime(9, 10), E: wafEvent(wafevent.VerdictBlocked, "shop", "")},
	})
	for hour := 9; hour <= 10; hour++ {
		if w := tally.window(wafTime(hour, 0), wafTime(hour+1, 0)); !w.Capped {
			t.Errorf("hour %d = %+v, want a floor", hour, w)
		}
	}
	for hour := 11; hour <= 12; hour++ {
		if w := tally.window(wafTime(hour, 0), wafTime(hour+1, 0)); w.Capped || w.Blocked["shop"] != 1 {
			t.Errorf("hour %d = %+v, want one, exact", hour, w)
		}
	}
	if w := tally.window(wafTime(9, 0), wafTime(13, 0)); w.Blocked["shop"] != 3 || !w.Capped || !w.Since.Equal(wafTime(9, 0)) {
		t.Errorf("the whole stretch = %+v", w)
	}
}

// A late entry in the same read as an overrun does not move the floor away
// from the hour the overrun was in: it starts where the entries after the gap do.
func TestWAFTallyCapsTheOverrunHourWhenALateEntryComes(t *testing.T) {
	t.Parallel()
	small := waflog.New()
	small.Configure(3, 0)
	now := wafTime(10, 0)
	tally := tallyAt(small, &now)
	tally.feed()
	for _, m := range []int{1, 2, 3, 4, 5} {
		small.Add(wafTime(10, m), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	}
	small.Add(wafTime(9, 55), wafEvent(wafevent.VerdictBlocked, "late", ""))
	now = wafTime(10, 10)
	w := tally.window(wafTime(10, 0), wafTime(11, 0))
	if !w.Capped {
		t.Errorf("the hour of the overrun = %+v, want a floor", w)
	}
	if w := tally.window(wafTime(9, 0), wafTime(10, 0)); w.Blocked["late"] != 1 {
		t.Errorf("the late entry = %+v", w)
	}
}

// A Clear is named at its moment, even before the first read, and the count
// does not move up to the hour of a later read that finds nothing.
func TestWAFTallyClearKeepsItsMoment(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(8, 20)
	tally := tallyAt(log, &now)
	clearTally(tally, log, now)
	now = wafTime(9, 5)
	w := tally.window(wafTime(8, 0), wafTime(10, 0))
	if len(w.Blocked) != 0 || w.Capped || !w.Short || !w.Since.Equal(wafTime(8, 20)) {
		t.Errorf("a quiet stretch after the Clear = %+v, want since 08:20", w)
	}
}

// An entry the Clear took that was logged at or after the Clear's own time
// moves the count's start just past it, so the log's loss is not the count's.
func TestWAFTallyClearStepsPastALaterEntry(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(8, 20)
	tally := tallyAt(log, &now)
	tally.feed()
	log.Add(wafTime(8, 25), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	cleared, lost := log.Empty()
	tally.clear(cleared, lost, now)
	now = wafTime(8, 40)
	w := tally.window(wafTime(8, 0), wafTime(9, 0))
	if want := wafTime(8, 25).Add(time.Nanosecond); !w.Since.Equal(want) || len(w.Blocked) != 0 {
		t.Errorf("window = %+v, want it to start at %v", w, want)
	}
	if !log.Between(w.Since, wafTime(9, 0), func(*waflog.Entry) {}) {
		t.Error("the log reads as lossy from where the count starts")
	}
}

// A window starts at the hour that holds its start and a floor from a
// shortened ring marks the hours it touched.
func TestWAFTallyFloorFollowsTheRing(t *testing.T) {
	t.Parallel()
	small := waflog.New()
	small.Configure(2, 0)
	now := wafTime(9, 0)
	tally := tallyAt(small, &now)
	tally.feed()
	for _, when := range []time.Time{wafTime(9, 5), wafTime(9, 10), wafTime(9, 15)} {
		small.Add(when, wafEvent(wafevent.VerdictBlocked, "shop", ""))
		now = when
		tally.feed()
	}
	now = wafTime(10, 30)
	if w := tally.window(wafTime(9, 0), wafTime(10, 0)); w.Blocked["shop"] != 3 || w.Capped {
		t.Errorf("fed event by event = %+v, want the three, exact", w)
	}
	for i := range 3 {
		small.Add(wafTime(10, 31+i), wafEvent(wafevent.VerdictBlocked, "shop", ""))
	}
	now = wafTime(10, 40)
	if w := tally.window(wafTime(10, 0), wafTime(11, 0)); w.Blocked["shop"] != 2 || !w.Capped {
		t.Errorf("an hour the ring overran = %+v, want a floor of two", w)
	}
	if w := tally.window(wafTime(9, 0), wafTime(10, 0)); w.Capped {
		t.Errorf("the hour before = %+v, want it exact", w)
	}
}

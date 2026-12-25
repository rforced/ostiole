package server

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClock() (*limiter, *clock) {
	c := &clock{t: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	return &limiter{now: c.now}, c
}

func waitOf(t *testing.T, err error) time.Duration {
	t.Helper()
	rl, ok := errors.AsType[*rateLimited](err)
	if !ok {
		t.Fatalf("err = %v, want a rate limit", err)
	}
	return rl.wait
}

func TestLimitsMatchThePlan(t *testing.T) {
	t.Parallel()
	want := map[string][]window{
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
	if len(aiLimits) != len(want) {
		t.Fatalf("limits = %v", aiLimits)
	}
	for name, ws := range want {
		got := aiLimits[name]
		if len(got) != len(ws) {
			t.Errorf("%s = %v, want %v", name, got, ws)
			continue
		}
		for i := range ws {
			if got[i] != ws[i] {
				t.Errorf("%s = %v, want %v", name, got, ws)
			}
		}
	}
}

func TestLimiterSlidesAndSaysHowLong(t *testing.T) {
	t.Parallel()
	l, c := newClock()
	for i := range 6 {
		if err := l.take("ask", "user:a"); err != nil {
			t.Fatalf("ask %d: %v", i+1, err)
		}
		c.advance(5 * time.Second)
	}
	// The first call was 30 seconds ago, so it leaves the minute in 30.
	if w := waitOf(t, l.take("ask", "user:a")); w != 30*time.Second {
		t.Errorf("wait = %v, want 30s", w)
	}
	// A refused call is not counted.
	c.advance(30 * time.Second)
	if err := l.take("ask", "user:a"); err != nil {
		t.Errorf("after the wait: %v", err)
	}
	// Another caller, and another bucket, are not touched.
	if err := l.take("ask", "user:b"); err != nil {
		t.Errorf("another caller: %v", err)
	}
	if err := l.take("preview", "user:a"); err != nil {
		t.Errorf("another bucket: %v", err)
	}
}

func TestLimiterHourWindow(t *testing.T) {
	t.Parallel()
	l, c := newClock()
	// Six a minute for ten minutes is 60: the hour is spent while the minute
	// is clear.
	for range 10 {
		for range 6 {
			if err := l.take("ask", "user:a"); err != nil {
				t.Fatal(err)
			}
		}
		c.advance(time.Minute)
	}
	// 10 minutes in; the first call leaves the hour 50 minutes from now.
	if w := waitOf(t, l.take("ask", "user:a")); w != 50*time.Minute {
		t.Errorf("wait = %v, want 50m", w)
	}
	c.advance(50 * time.Minute)
	if err := l.take("ask", "user:a"); err != nil {
		t.Errorf("after the wait: %v", err)
	}
}

func TestLimiterBuckets(t *testing.T) {
	t.Parallel()
	for name, n := range map[string]int{"gateway-suggest": 6, "preview": 30, "refresh": 30, "test": 6, "report": 6, "report-build": 10, "review": 60, "risks": 60} {
		l, _ := newClock()
		for i := range n {
			if err := l.take(name, "user:a"); err != nil {
				t.Fatalf("%s %d: %v", name, i+1, err)
			}
		}
		waitOf(t, l.take(name, "user:a"))
	}
}

// A bucket nobody defined is a plain error, a 500, and never counts or limits.
func TestLimiterUnknownBucket(t *testing.T) {
	t.Parallel()
	l, _ := newClock()
	for range 100 {
		err := l.take("reprot", "user:a")
		if err == nil {
			t.Fatal("an unknown bucket let a call through")
		}
		if _, ok := errors.AsType[*rateLimited](err); ok || statusFor(err) != http.StatusInternalServerError {
			t.Fatalf("an unknown bucket = %v (%d), want a plain 500", err, statusFor(err))
		}
	}
}

// The report bucket also has an hourly window of 30, apart from the ask one.
func TestLimiterReportHour(t *testing.T) {
	t.Parallel()
	l, c := newClock()
	for i := range 30 {
		if i > 0 && i%6 == 0 {
			c.advance(time.Minute)
		}
		if err := l.take("report", "user:a"); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	c.advance(time.Minute)
	if w := waitOf(t, l.take("report", "user:a")); w <= 0 || w > time.Hour {
		t.Errorf("the 31st call in an hour waits %v", w)
	}
	if err := l.take("ask", "user:a"); err != nil {
		t.Errorf("the ask bucket after 30 reports: %v", err)
	}
}

func TestLimiterOneInFlight(t *testing.T) {
	t.Parallel()
	l, _ := newClock()
	release, err := l.hold("user:a")
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.hold("user:a")
	rl, ok := errors.AsType[*rateLimited](err)
	if !ok || rl.code != "ask_busy" || rl.wait != 5*time.Second || rl.seconds() != 5 {
		t.Errorf("a second ask by the same caller: %v", err)
	}
	if _, err := l.hold("user:b"); err != nil {
		t.Errorf("another caller: %v", err)
	}
	release()
	release()
	again, err := l.hold("user:a")
	if err != nil {
		t.Fatalf("after the release: %v", err)
	}
	again()
}

// The daemon holds four asks whoever asks. A release, however often it is
// called, gives back exactly one place.
func TestLimiterHoldsFourAsksInTheDaemon(t *testing.T) {
	t.Parallel()
	l, _ := newClock()
	var releases []func()
	for i := range aiAsksInFlight {
		release, err := l.hold(fmt.Sprintf("user:%d", i))
		if err != nil {
			t.Fatalf("ask %d: %v", i+1, err)
		}
		releases = append(releases, release)
	}
	_, err := l.hold("user:fifth")
	rl, ok := errors.AsType[*rateLimited](err)
	if !ok || rl.code != "ask_busy_router" || rl.wait != 5*time.Second {
		t.Fatalf("the fifth ask: %v", err)
	}
	// The caller's own slot is the first answer when both hold.
	if _, err := l.hold("user:0"); err == nil || func() string { rl, _ := errors.AsType[*rateLimited](err); return rl.code }() != "ask_busy" {
		t.Errorf("a caller with an ask waiting: %v", err)
	}
	releases[0]()
	releases[0]()
	if _, err := l.hold("user:fifth"); err != nil {
		t.Errorf("after one release: %v", err)
	}
	if _, err := l.hold("user:sixth"); err == nil {
		t.Error("a double release gave back two places")
	}
}

func TestLimiterForgetsCallersThatWentQuiet(t *testing.T) {
	t.Parallel()
	l, c := newClock()
	for i := range 50 {
		if err := l.take("test", fmt.Sprintf("token:%d", i)); err != nil {
			t.Fatal(err)
		}
		if err := l.take("ask", fmt.Sprintf("token:%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	// An hour of quiet clears a minute's bucket, two clear every bucket.
	c.advance(2 * time.Hour)
	if err := l.take("test", "user:a"); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	n := len(l.hits)
	l.mu.Unlock()
	if n != 1 {
		t.Errorf("%d callers are still counted after two quiet hours, want 1", n)
	}
	// A caller still inside its window is kept.
	c.advance(10 * time.Second)
	if err := l.take("ask", "user:b"); err != nil {
		t.Fatal(err)
	}
	c.advance(2 * time.Minute)
	if err := l.take("test", "user:c"); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	_, keptAsk := l.hits["ask|user:b"]
	_, droppedTest := l.hits["test|user:a"]
	l.mu.Unlock()
	if !keptAsk || droppedTest {
		t.Errorf("after two more minutes: ask kept %v, test dropped %v", keptAsk, !droppedTest)
	}
}

package server

import (
	"errors"
	"fmt"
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
		"ask":     {{6, time.Minute}, {60, time.Hour}},
		"preview": {{30, time.Minute}},
		"refresh": {{30, time.Hour}},
		"test":    {{6, time.Minute}},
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
	for name, n := range map[string]int{"preview": 30, "refresh": 30, "test": 6} {
		l, _ := newClock()
		for i := range n {
			if err := l.take(name, "user:a"); err != nil {
				t.Fatalf("%s %d: %v", name, i+1, err)
			}
		}
		waitOf(t, l.take(name, "user:a"))
	}
}

func TestLimiterOneInFlight(t *testing.T) {
	t.Parallel()
	l, _ := newClock()
	release, err := l.hold("user:a")
	if err != nil {
		t.Fatal(err)
	}
	if w := waitOf(t, func() error { _, err := l.hold("user:a"); return err }()); w < time.Second {
		t.Errorf("wait = %v", w)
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

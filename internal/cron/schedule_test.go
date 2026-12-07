package cron

import (
	"testing"
	"time"
)

func at(t *testing.T, s string) time.Time {
	t.Helper()
	when, err := time.Parse("2006-01-02 15:04", s)
	if err != nil {
		t.Fatal(err)
	}
	return when
}

func TestParseAndMatch(t *testing.T) {
	t.Parallel()
	cases := []struct {
		expr    string
		when    string
		matches bool
	}{
		{"* * * * *", "2026-09-16 13:37", true},
		{"0 4 * * *", "2026-09-16 04:00", true},
		{"0 4 * * *", "2026-09-16 04:01", false},
		{"@daily", "2026-09-16 00:00", true},
		{"@hourly", "2026-09-16 13:00", true},
		{"*/15 * * * *", "2026-09-16 13:30", true},
		{"*/15 * * * *", "2026-09-16 13:31", false},
		{"0 2-4 * * *", "2026-09-16 03:00", true},
		{"0 2-4 * * *", "2026-09-16 05:00", false},
		{"0 0 1 * *", "2026-09-01 00:00", true},
		{"0 0 1 * *", "2026-09-02 00:00", false},
		{"0 0 * * wed", "2026-09-16 00:00", true}, // a Wednesday
		{"0 0 * * 3", "2026-09-16 00:00", true},
		{"0 0 * * sun", "2026-09-16 00:00", false},
		{"0 0 * jan,sep *", "2026-09-16 00:00", true},
		{"0 0 * feb *", "2026-09-16 00:00", false},
		{"5,10,15 * * * *", "2026-09-16 13:10", true},
		{"0 0 * * 7", "2026-09-20 00:00", true}, // Sunday is 0 and 7
		// Day of month and weekday are ORed, as in every other cron.
		{"0 0 13 * fri", "2026-09-16 00:00", false},
		{"0 0 16 * fri", "2026-09-16 00:00", true},
		{"0 0 13 * wed", "2026-09-16 00:00", true},
	}
	for _, tc := range cases {
		t.Run(tc.expr+" at "+tc.when, func(t *testing.T) {
			t.Parallel()
			s, err := Parse(tc.expr)
			if err != nil {
				t.Fatalf("Parse(%q): %v", tc.expr, err)
			}
			if got := s.Matches(at(t, tc.when)); got != tc.matches {
				t.Errorf("Matches = %v, want %v", got, tc.matches)
			}
		})
	}
}

func TestParseRejectsNonsense(t *testing.T) {
	t.Parallel()
	for _, expr := range []string{
		"", "   ", "* * * *", "* * * * * *", "@never",
		"60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8",
		"*/0 * * * *", "5-1 * * * *", "abc * * * *", "* * * * mon-",
		",", "1,,2 * * * *",
	} {
		t.Run(expr, func(t *testing.T) {
			t.Parallel()
			if _, err := Parse(expr); err == nil {
				t.Errorf("Parse(%q) was accepted", expr)
			}
		})
	}
}

func TestNextFindsTheFollowingRun(t *testing.T) {
	t.Parallel()
	cases := map[string]struct{ expr, from, want string }{
		"tonight":     {"0 4 * * *", "2026-09-16 13:37", "2026-09-17 04:00"},
		"later today": {"0 22 * * *", "2026-09-16 13:37", "2026-09-16 22:00"},
		"next minute": {"* * * * *", "2026-09-16 13:37", "2026-09-16 13:38"},
		"next Sunday": {"30 3 * * sun", "2026-09-16 13:37", "2026-09-20 03:30"},
		"a leap day":  {"0 0 29 2 *", "2026-09-16 13:37", "2028-02-29 00:00"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, err := Parse(tc.expr)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := s.Next(at(t, tc.from))
			if !ok {
				t.Fatalf("Next(%q) found nothing", tc.expr)
			}
			if !got.Equal(at(t, tc.want)) {
				t.Errorf("Next = %s, want %s", got.Format("2006-01-02 15:04"), tc.want)
			}
		})
	}
}

// A schedule that can never happen should say so rather than loop.
func TestNextGivesUpOnTheImpossible(t *testing.T) {
	t.Parallel()
	s, err := Parse("0 0 30 2 *")
	if err != nil {
		t.Fatal(err)
	}
	if when, ok := s.Next(at(t, "2026-09-16 13:37")); ok {
		t.Errorf("Next = %s, but the 30th of February does not happen", when)
	}
}

// The longest wait counts the hour the clocks go back and the longest
// month, and a schedule that skips years waits years.
func TestLongestWaitBetweenRuns(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	for _, tc := range []struct {
		schedule, zone string
		want           time.Duration
	}{
		{"0 3 * * *", "UTC", day},
		{"0 3 * * *", "America/New_York", day + time.Hour},
		{"0 3,15 * * *", "UTC", 12 * time.Hour},
		{"0 3 * * 3", "UTC", 7 * day},
		{"0 3 * * 1-5", "UTC", 3 * day},
		{"0 3 1 * *", "UTC", 31 * day},
		// 1 October to 1 November 2026 crosses the night the clocks go back.
		{"0 3 1 * *", "America/New_York", 31*day + time.Hour},
		{"0 3 29 2 *", "UTC", 1461 * day},
	} {
		t.Run(tc.schedule+" "+tc.zone, func(t *testing.T) {
			t.Parallel()
			loc, err := time.LoadLocation(tc.zone)
			if err != nil {
				t.Fatal(err)
			}
			s, err := Parse(tc.schedule)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := s.LongestWait(time.Date(2026, 9, 16, 12, 0, 0, 0, loc))
			if !ok || got != tc.want {
				t.Errorf("longest wait = %v, %v, want %v", got, ok, tc.want)
			}
		})
	}
	never, err := Parse("0 3 30 2 *")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := never.LongestWait(at(t, "2026-11-28 12:00")); ok {
		t.Errorf("a schedule that never runs waits %v", got)
	}
}

// Cuba's clocks go forward at midnight, so 00:00 on 8 March 2026 does not
// exist. Looking for the next run from the day before once never returned,
// and the Monday after it has its 00:30 all the same.
func TestNextAfterAMidnightThatDoesNotExist(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("America/Havana")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		schedule string
		from     time.Time
		want     time.Time
	}{
		{"30 0 * * 1", time.Date(2026, 3, 7, 12, 0, 0, 0, loc), time.Date(2026, 3, 9, 0, 30, 0, 0, loc)},
		// The first hour of the day that has one.
		{"15 1 * * 0", time.Date(2026, 3, 7, 23, 30, 0, 0, loc), time.Date(2026, 3, 8, 1, 15, 0, 0, loc)},
		{"0 0 * * *", time.Date(2026, 3, 7, 12, 0, 0, 0, loc), time.Date(2026, 3, 9, 0, 0, 0, 0, loc)},
	} {
		s, err := Parse(tc.schedule)
		if err != nil {
			t.Fatal(err)
		}
		type answer struct {
			at time.Time
			ok bool
		}
		got := make(chan answer, 1)
		go func() {
			at, ok := s.Next(tc.from)
			got <- answer{at, ok}
		}()
		select {
		case a := <-got:
			if !a.ok || !a.at.Equal(tc.want) {
				t.Errorf("%q from %v: next = %v, %v, want %v", tc.schedule, tc.from, a.at, a.ok, tc.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%q from %v: never came back", tc.schedule, tc.from)
		}
	}
}

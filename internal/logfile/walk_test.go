package logfile

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ostiole/internal/logsearch"
)

func TestWalkStreamsMembersAndClampsSince(t *testing.T) {
	t.Parallel()
	g := written(t, 10, 4)
	since := g.clock.t.Add(2 * time.Minute)

	var seen []uint64
	walked, hitBudget, lastAt, err := Walk(t.Context(), g.w, "test", 1, 0, since, logsearch.DefaultBudget, parse, seqOf, func(e *entry, _ time.Time) bool {
		seen = append(seen, e.Seq)
		return true
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if hitBudget || walked != 8 || len(seen) != 8 {
		t.Errorf("walked=%d len=%d hitBudget=%v, want 8 and false", walked, len(seen), hitBudget)
	}
	if !lastAt.Equal(since) {
		t.Errorf("lastAt=%v, want clamped %v", lastAt, since)
	}

	// Respects before seq boundary.
	seen = nil
	walked, hitBudget, _, err = Walk(t.Context(), g.w, "test", 1, 6, time.Time{}, logsearch.DefaultBudget, parse, seqOf, func(e *entry, _ time.Time) bool {
		seen = append(seen, e.Seq)
		return true
	})
	if err != nil || hitBudget || walked != 5 {
		t.Errorf("before=6: walked=%d hitBudget=%v err=%v", walked, hitBudget, err)
	}
	for _, s := range seen {
		if s >= 6 {
			t.Errorf("saw seq %d >= before 6", s)
		}
	}
}

func TestWalkCarriesAcrossDaysNewestFirst(t *testing.T) {
	t.Parallel()
	g := newRig(t, 1000)
	times := []time.Time{
		time.Date(2026, 9, 25, 23, 0, 0, 0, time.UTC),
		time.Date(2026, 9, 26, 1, 0, 0, 0, time.UTC),
		time.Date(2026, 9, 26, 23, 0, 0, 0, time.UTC),
		time.Date(2026, 9, 27, 1, 0, 0, 0, time.UTC),
	}
	for i, at := range times {
		g.r.add(at, fmt.Sprint(i))
		g.w.writeDue(true)
	}
	var got []string
	walked, hitBudget, lastAt, err := Walk(t.Context(), g.w, "test", 1, 0, time.Date(2026, 9, 25, 0, 0, 0, 0, time.UTC), logsearch.DefaultBudget, parse, seqOf, func(e *entry, _ time.Time) bool {
		got = append(got, e.Word)
		return true
	})
	if err != nil || hitBudget || walked != 4 || fmt.Sprint(got) != "[3 2 1 0]" {
		t.Errorf("got=%v walked=%d hitBudget=%v err=%v", got, walked, hitBudget, err)
	}
	if !lastAt.Equal(times[0]) {
		t.Errorf("lastAt=%v, want %v", lastAt, times[0])
	}
}

// Entry budget is checked strictly between members so every opened member is
// atomic with no partial reads.
func TestWalkMemberAtomicityOnBudget(t *testing.T) {
	t.Parallel()
	// 10 entries split into members of sizes [4, 4, 2] (newest member has 2).
	g := written(t, 10, 4)

	// Budget 5 fits newest member (2), then refuses the 4-entry middle member (2+4 > 5).
	walked, hitBudget, lastAt, err := Walk(t.Context(), g.w, "test", 1, 0, time.Time{}, logsearch.Budget{Entries: 5, Time: time.Minute}, parse, seqOf, func(*entry, time.Time) bool {
		return true
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if !hitBudget || walked != 2 {
		t.Errorf("budget 5: walked=%d hitBudget=%v, want 2 and true", walked, hitBudget)
	}
	wantFrom := g.clock.t.Add(8 * time.Minute)
	if !lastAt.Equal(wantFrom) {
		t.Errorf("lastAt=%v, want %v", lastAt, wantFrom)
	}

	// Budget smaller than first member stops before opening it (walked=0, lastAt zero).
	walked, hitBudget, lastAt, err = Walk(t.Context(), g.w, "test", 1, 0, time.Time{}, logsearch.Budget{Entries: 1, Time: time.Minute}, parse, seqOf, func(*entry, time.Time) bool {
		return true
	})
	if err != nil || !hitBudget || walked != 0 || !lastAt.IsZero() {
		t.Errorf("budget 1: walked=%d hitBudget=%v lastAt=%v err=%v", walked, hitBudget, lastAt, err)
	}
}

func TestWalkSkipsOtherFormatAndRespectsCancel(t *testing.T) {
	t.Parallel()
	g := written(t, 6, 3)

	// Wrong format yields 0 without error.
	walked, hitBudget, _, err := Walk(t.Context(), g.w, "test", 99, 0, time.Time{}, logsearch.DefaultBudget, parse, seqOf, func(*entry, time.Time) bool {
		return true
	})
	if err != nil || hitBudget || walked != 0 {
		t.Errorf("wrong format: walked=%d hitBudget=%v err=%v", walked, hitBudget, err)
	}

	// Missing directory yields 0 without error.
	walked, hitBudget, _, err = Walk(t.Context(), g.w, "missing", 1, 0, time.Time{}, logsearch.DefaultBudget, parse, seqOf, func(*entry, time.Time) bool {
		return true
	})
	if err != nil || hitBudget || walked != 0 {
		t.Errorf("missing dir: walked=%d hitBudget=%v err=%v", walked, hitBudget, err)
	}

	// Cancelled context returns error immediately.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err := Walk(ctx, g.w, "test", 1, 0, time.Time{}, logsearch.DefaultBudget, parse, seqOf, func(*entry, time.Time) bool {
		return true
	}); err == nil {
		t.Error("expected error on cancelled context")
	}

	// Corrupt day file is skipped cleanly without failing Walk.
	corrupt := filepath.Join(g.w.Dir, "test", "2026-09-29.jsonl.gz")
	if err := os.WriteFile(corrupt, []byte("not-gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	walked, _, _, err = Walk(t.Context(), g.w, "test", 1, 0, time.Time{}, logsearch.DefaultBudget, parse, seqOf, func(*entry, time.Time) bool {
		return true
	})
	if err != nil || walked != 6 {
		t.Errorf("with corrupt file: walked=%d err=%v, want 6 nil", walked, err)
	}
}

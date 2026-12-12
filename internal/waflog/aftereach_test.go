package waflog

import (
	"fmt"
	"testing"
	"time"

	"ostiole/internal/journalfeed"
	"ostiole/internal/wafevent"
)

func eachID(l *Log, seq uint64) (ids []string, next uint64, whole bool) {
	next, whole = l.AfterEach(seq, func(e *Entry) { ids = append(ids, e.ID) })
	return ids, next, whole
}

// AfterEach follows the log by number: an entry that arrives later with an
// earlier time is still handed over once, in the order it arrived.
func TestAfterEachFollowsByNumber(t *testing.T) {
	t.Parallel()
	l := New()
	l.Configure(100, 0)
	now := time.Now()
	l.Add(now, event("a", now))
	l.Add(now.Add(time.Minute), event("b", now))
	ids, next, whole := eachID(l, 0)
	if fmt.Sprint(ids) != "[a b]" || next != 2 || !whole {
		t.Fatalf("first read = %v %d %v", ids, next, whole)
	}
	l.Add(now.Add(-time.Hour), event("late", now))
	ids, next, whole = eachID(l, next)
	if fmt.Sprint(ids) != "[late]" || next != 3 || !whole {
		t.Errorf("second read = %v %d %v", ids, next, whole)
	}
	if ids, next, whole = eachID(l, next); len(ids) != 0 || next != 3 || !whole {
		t.Errorf("a read with nothing new = %v %d %v", ids, next, whole)
	}
}

// Whole is false once an entry after the number was let go of, for the ceiling
// or for a Clear, and stays true for a reader that was past it.
func TestAfterEachSaysWhenEntriesWereLetGo(t *testing.T) {
	t.Parallel()
	l := New()
	l.Configure(2, 0)
	now := time.Now()
	l.Add(now, event("a", now))
	l.Add(now, event("b", now))
	_, next, whole := eachID(l, 0)
	if !whole || next != 2 {
		t.Fatalf("whole = %v next = %d", whole, next)
	}
	l.Add(now, event("c", now))
	l.Add(now, event("d", now))
	l.Add(now, event("e", now))
	if ids, _, whole := eachID(l, next); whole || fmt.Sprint(ids) != "[d e]" {
		t.Errorf("a reader behind the ceiling got %v whole %v", ids, whole)
	}
	if _, _, whole := eachID(l, 3); !whole {
		t.Error("a reader at the number of the last entry let go was told it missed some")
	}
	l.Clear()
	if _, _, whole := eachID(l, 3); whole {
		t.Error("a reader behind a Clear was told it missed none")
	}
	if ids, _, whole := eachID(l, l.Newest()); len(ids) != 0 || !whole {
		t.Errorf("a reader at the newest after a Clear = %v whole %v", ids, whole)
	}
}

// What the age takes is let go of too.
func TestAfterEachCountsWhatAgedOut(t *testing.T) {
	t.Parallel()
	l := New()
	l.Configure(100, time.Hour)
	now := time.Now()
	l.Add(now.Add(-2*time.Hour), event("old", now))
	l.Add(now, event("new", now))
	ids, _, whole := eachID(l, 0)
	if fmt.Sprint(ids) != "[new]" || whole {
		t.Errorf("read = %v whole %v, want the new one and a loss", ids, whole)
	}
}

// A backfill that fills the ring is a gap for a reader that follows by number,
// told once, and Clear says the number it took.
func TestAfterEachSeesAFullBackfillAsAGap(t *testing.T) {
	t.Parallel()
	l := New()
	l.Configure(3, 0)
	now := time.Now()
	l.Add(now, event("a", now))
	_, next, whole := eachID(l, 0)
	if !whole || next != 1 {
		t.Fatalf("whole = %v next = %d", whole, next)
	}
	l.FillAt([]journalfeed.Item[wafevent.Event]{
		{At: now, E: event("d", now)}, {At: now, E: event("c", now)}, {At: now, E: event("b", now)},
	})
	ids, next, whole := eachID(l, next)
	if whole || fmt.Sprint(ids) != "[b c d]" || next != 4 {
		t.Errorf("after the backfill = %v %d %v, want a gap", ids, next, whole)
	}
	if _, _, whole := eachID(l, next); !whole {
		t.Error("a reader past the backfill was told of a gap again")
	}
	if got, lost := l.Empty(); got != 4 || l.Newest() != 4 || !lost.Equal(now) {
		t.Errorf("Clear took %d, newest %d, want 4", got, l.Newest())
	}
}

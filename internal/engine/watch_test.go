package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"ostiole/internal/network"
	"ostiole/internal/store"
)

type watchClock struct {
	mu  sync.Mutex
	now time.Time
}

func newWatchClock() *watchClock {
	return &watchClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *watchClock) get() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *watchClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type countLogHandler struct {
	mu    sync.Mutex
	count int
}

func (h *countLogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *countLogHandler) Handle(context.Context, slog.Record) error {
	h.mu.Lock()
	h.count++
	h.mu.Unlock()
	return nil
}

func (h *countLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *countLogHandler) WithGroup(string) slog.Handler { return h }

func (h *countLogHandler) seen() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.count
}

func writeWatchRecord(t *testing.T, st *store.Store, r record) {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
}

// stepWhileEngineLocked runs w.step while holding e.mu, failing if step blocks
// on the engine lock (which Recover and recoverRecord always take).
func stepWhileEngineLocked(t *testing.T, e *Engine, w *watcher) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	done := make(chan struct{})
	go func() {
		w.step(t.Context())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watcher took the engine lock when it should have skipped")
	}
}

func TestWatchGraceAndIDChange(t *testing.T) {
	t.Parallel()
	const every = 5 * time.Second
	ctx := context.Background()

	t.Run("undone on second pass after grace, not first or early second", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		e.alive = func(int, uint64) bool { return false }
		clk := newWatchClock()
		e.watchNow = clk.get

		saved, err := e.Apply(ctx, cfg("saved"), ApplyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		writeWatchRecord(t, st, record{ID: "dead-1", PID: os.Getpid() + 1, Boot: bootID(), Since: clk.get(), Config: "other"})
		loads := fr.count()
		w := e.newWatcher(every)

		// First pass notes deadSince and skips.
		w.step(ctx)
		if fr.count() != loads {
			t.Fatal("undid on the first pass")
		}
		if _, err := st.ReadState(store.PendingFile); err != nil {
			t.Fatalf("record gone after first pass: %v", err)
		}

		// A pass less than every later does not satisfy the grace.
		clk.advance(every - time.Second)
		w.step(ctx)
		if fr.count() != loads {
			t.Fatal("undid before the grace elapsed")
		}

		// Once at least every has elapsed since the first dead look, it undoes.
		clk.advance(time.Second)
		w.step(ctx)
		if fr.count() != loads+1 || fr.last() != saved.Ruleset {
			t.Errorf("loads = %d, want saved ruleset loaded once", fr.count()-loads)
		}
		if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("record stayed: %v", err)
		}
	})

	t.Run("record turning into another id restarts grace", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		e.alive = func(int, uint64) bool { return false }
		clk := newWatchClock()
		e.watchNow = clk.get

		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		writeWatchRecord(t, st, record{ID: "first", PID: os.Getpid() + 1, Boot: bootID(), Since: clk.get(), Config: "other"})
		loads := fr.count()
		w := e.newWatcher(every)

		w.step(ctx)
		clk.advance(every)
		// Another id replaces the first before the second pass.
		writeWatchRecord(t, st, record{ID: "second", PID: os.Getpid() + 1, Boot: bootID(), Since: clk.get(), Config: "other"})
		w.step(ctx)
		if fr.count() != loads {
			t.Fatal("a new record id did not restart the grace")
		}

		clk.advance(every - time.Second)
		w.step(ctx)
		if fr.count() != loads {
			t.Fatal("undid new record id before its grace elapsed")
		}

		clk.advance(time.Second)
		w.step(ctx)
		if fr.count() != loads+1 {
			t.Errorf("loads = %d, want 1 after second id's grace", fr.count()-loads)
		}
	})
}

func TestWatchSkipsLiveElsewherePendingAndAwaitsDaemon(t *testing.T) {
	t.Parallel()
	const every = 5 * time.Second
	ctx := context.Background()

	t.Run("live owner elsewhere never calls Recover and Glance never says Busy", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		alive := true
		e.alive = func(int, uint64) bool { return alive }
		clk := newWatchClock()
		e.watchNow = clk.get

		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		writeWatchRecord(t, st, record{ID: "live", PID: os.Getpid() + 1, Boot: bootID(), Since: clk.get(), Config: "other"})
		loads := fr.count()
		w := e.newWatcher(every)

		stepWhileEngineLocked(t, e, w)
		clk.advance(every)
		stepWhileEngineLocked(t, e, w)
		if g := glanceWithin(t, e); g.Busy || g.Idle != IdlePending {
			t.Fatalf("Glance during live foreign window = %+v, want not Busy and IdlePending", g)
		}
		if fr.count() != loads {
			t.Errorf("loaded %d times for a live owner", fr.count()-loads)
		}

		// Seeing the owner alive resets a prior deadSince.
		alive = false
		w.step(ctx)
		clk.advance(every)
		alive = true
		stepWhileEngineLocked(t, e, w)
		alive = false
		clk.advance(every)
		w.step(ctx)
		if fr.count() != loads {
			t.Fatal("live look did not reset deadSince")
		}
		clk.advance(every)
		w.step(ctx)
		if fr.count() != loads+1 {
			t.Errorf("loads = %d, want 1 after grace", fr.count()-loads)
		}
	})

	t.Run("own pending apply and in-flight applying are skipped", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		e.alive = func(int, uint64) bool { return false }
		clk := newWatchClock()
		e.watchNow = clk.get

		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Apply(ctx, cfg("pending"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			e.mu.Lock()
			if e.pending != nil {
				e.pending.timer.Stop()
			}
			e.mu.Unlock()
		})
		loads := fr.count()
		w := e.newWatcher(every)
		stepWhileEngineLocked(t, e, w)
		clk.advance(every)
		stepWhileEngineLocked(t, e, w)
		if fr.count() != loads {
			t.Errorf("watcher touched own pending apply (%d loads)", fr.count()-loads)
		}
		if err := e.Revert(ctx, tester); err != nil {
			t.Fatal(err)
		}

		// While applying > 0, watcher skips without taking the lock and resets deadSince.
		writeWatchRecord(t, st, record{ID: "dead", PID: os.Getpid() + 1, Boot: bootID(), Since: clk.get(), Config: "other"})
		loads = fr.count()
		w.step(ctx) // notes deadSince
		e.applying.Add(1)
		clk.advance(every)
		stepWhileEngineLocked(t, e, w)
		e.applying.Add(-1)
		if fr.count() != loads {
			t.Fatal("watcher ran while applying > 0")
		}
		clk.advance(every)
		w.step(ctx)
		if fr.count() != loads {
			t.Fatal("applying > 0 did not reset deadSince")
		}
		clk.advance(every)
		w.step(ctx)
		if fr.count() != loads+1 {
			t.Errorf("loads = %d, want 1 after grace", fr.count()-loads)
		}
	})

	t.Run("awaitsDaemon record is never passed to Recover", func(t *testing.T) {
		t.Parallel()
		e, _, st := committingEngine(t)
		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		committedRecord(t, st, os.Getpid()+1, network.Files{"host": "older"})

		bare := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler))
		bare.alive = func(int, uint64) bool { return false }
		clk := newWatchClock()
		bare.watchNow = clk.get
		w := bare.newWatcher(every)

		stepWhileEngineLocked(t, bare, w)
		clk.advance(every)
		stepWhileEngineLocked(t, bare, w)
		if _, err := st.ReadState(store.PendingFile); err != nil {
			t.Errorf("awaitsDaemon record was removed: %v", err)
		}
	})
}

func TestWatchRetryScheduleOnFailingUndoAndUnremovableRecord(t *testing.T) {
	t.Parallel()
	const every = 5 * time.Second
	ctx := context.Background()

	t.Run("failing undo retries on D6 slots and resets after leaving disk", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		e.alive = func(int, uint64) bool { return false }
		clk := newWatchClock()
		e.watchNow = clk.get

		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		writeWatchRecord(t, st, record{ID: "fail-1", PID: os.Getpid() + 1, Boot: bootID(), Since: clk.get(), Config: "other"})
		var attempts int
		fr.applyErr = errors.New("nft failed")
		fr.onApply = func() { attempts++ }
		w := e.newWatcher(every)

		// Pass 1: grace starts.
		w.step(ctx)
		if attempts != 0 {
			t.Fatalf("attempts on pass 1 = %d, want 0", attempts)
		}
		// Pass 2 (+5s): first attempt at once after grace.
		clk.advance(every)
		w.step(ctx)
		if attempts != 1 {
			t.Fatalf("attempts after grace = %d, want 1", attempts)
		}

		// Subsequent attempts follow 30s, 2m, 10m, 30m, 30m.
		wantWaits := []time.Duration{
			30 * time.Second,
			2 * time.Minute,
			10 * time.Minute,
			30 * time.Minute,
			30 * time.Minute,
		}
		for i, wait := range wantWaits {
			clk.advance(wait - time.Second)
			w.step(ctx)
			if attempts != i+1 {
				t.Fatalf("slot %d fired early: attempts = %d, want %d", i+2, attempts, i+1)
			}
			clk.advance(time.Second)
			w.step(ctx)
			if attempts != i+2 {
				t.Fatalf("slot %d did not fire at +%v: attempts = %d, want %d", i+2, wait, attempts, i+2)
			}
		}

		// Leaving disk clears state so the same id starts fresh if seen again.
		if err := st.RemoveState(store.PendingFile); err != nil {
			t.Fatal(err)
		}
		clk.advance(every)
		w.step(ctx)
		writeWatchRecord(t, st, record{ID: "fail-1", PID: os.Getpid() + 1, Boot: bootID(), Since: clk.get(), Config: "other"})
		clk.advance(every)
		w.step(ctx) // grace pass 1
		if attempts != len(wantWaits)+1 {
			t.Fatalf("attempts after reappearing pass 1 = %d", attempts)
		}
		clk.advance(every)
		w.step(ctx) // grace pass 2 fires immediately, not waiting 30m
		if attempts != len(wantWaits)+2 {
			t.Errorf("attempts after backoff reset = %d, want %d", attempts, len(wantWaits)+2)
		}
	})

	t.Run("record whose removal fails is undone once per D6 slot", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		e.alive = func(int, uint64) bool { return false }
		e.removeRecord = func() error { return errors.New("read-only filesystem") }
		clk := newWatchClock()
		e.watchNow = clk.get

		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		writeWatchRecord(t, st, record{ID: "sticky", PID: os.Getpid() + 1, Boot: bootID(), Since: clk.get(), Config: "other"})
		loads := fr.count()
		w := e.newWatcher(every)

		w.step(ctx)
		clk.advance(every)
		w.step(ctx)
		if fr.count() != loads+1 {
			t.Fatalf("loads after grace = %d, want 1", fr.count()-loads)
		}
		clk.advance(25 * time.Second)
		w.step(ctx)
		if fr.count() != loads+1 {
			t.Fatalf("loads inside 30s backoff = %d, want 1", fr.count()-loads)
		}
		clk.advance(5 * time.Second)
		w.step(ctx)
		if fr.count() != loads+2 {
			t.Errorf("loads at +30s slot = %d, want 2", fr.count()-loads)
		}
	})
}

func TestWatchDamagedAndUnreadableRecords(t *testing.T) {
	t.Parallel()
	const every = 5 * time.Second
	ctx := context.Background()

	t.Run("damaged record is dropped at once", func(t *testing.T) {
		t.Parallel()
		e, _, st := newEngine(t)
		clk := newWatchClock()
		e.watchNow = clk.get
		if err := st.WriteState(store.PendingFile, []byte("{not json")); err != nil {
			t.Fatal(err)
		}
		w := e.newWatcher(every)
		w.step(ctx)
		if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("damaged record stayed: %v", err)
		}
	})

	t.Run("damaged record that cannot be removed is tried on D6 slots only", func(t *testing.T) {
		t.Parallel()
		e, _, st := newEngine(t)
		var removals int
		e.removeRecord = func() error {
			removals++
			return errors.New("read-only")
		}
		clk := newWatchClock()
		e.watchNow = clk.get
		if err := st.WriteState(store.PendingFile, []byte("{not json")); err != nil {
			t.Fatal(err)
		}
		w := e.newWatcher(every)

		w.step(ctx)
		if removals != 1 {
			t.Fatalf("removals on pass 1 = %d, want 1", removals)
		}
		clk.advance(25 * time.Second)
		w.step(ctx)
		if removals != 1 {
			t.Fatalf("removals inside 30s backoff = %d, want 1", removals)
		}
		clk.advance(5 * time.Second)
		w.step(ctx)
		if removals != 2 {
			t.Errorf("removals at +30s = %d, want 2", removals)
		}
	})

	t.Run("unreadable record logs on D6 slots and never calls Recover", func(t *testing.T) {
		t.Parallel()
		st := store.New(t.TempDir())
		logs := &countLogHandler{}
		e := New(st, &fakeRunner{}, nil, slog.New(logs))
		clk := newWatchClock()
		e.watchNow = clk.get
		if err := os.Mkdir(filepath.Join(st.Dir, store.PendingFile), 0o700); err != nil {
			t.Fatal(err)
		}
		w := e.newWatcher(every)

		stepWhileEngineLocked(t, e, w)
		if logs.seen() != 1 {
			t.Fatalf("logs on pass 1 = %d, want 1", logs.seen())
		}
		clk.advance(25 * time.Second)
		stepWhileEngineLocked(t, e, w)
		if logs.seen() != 1 {
			t.Fatalf("logs inside 30s backoff = %d, want 1", logs.seen())
		}
		clk.advance(5 * time.Second)
		stepWhileEngineLocked(t, e, w)
		if logs.seen() != 2 {
			t.Errorf("logs at +30s = %d, want 2", logs.seen())
		}
	})
}

func TestWatchUndoesDaemonsOwnRecordAfterFailedSave(t *testing.T) {
	t.Parallel()
	const every = 5 * time.Second
	ctx := context.Background()

	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	svc := newCommitting()
	e := New(st, fr, nil, slog.New(slog.DiscardHandler)).WithServices(svc)
	clk := newWatchClock()
	e.watchNow = clk.get

	saved, err := e.Apply(ctx, cfg("saved"), ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	e.pending.cfg.Version = 0 // store refuses save
	if _, err := e.Confirm(ctx, alice); err == nil {
		t.Fatal("Confirm with failing save succeeded")
	}

	w := e.newWatcher(every)
	w.step(ctx) // pass 1 notes deadSince
	if got, _ := svc.Snapshot(); !reflect.DeepEqual(got, network.Files{"host": "next"}) {
		t.Fatalf("undid before grace: services = %v", got)
	}
	clk.advance(every)
	w.step(ctx) // pass 2 undoes the daemon's own record
	if fr.last() != saved.Ruleset {
		t.Error("saved ruleset was not loaded")
	}
	if got, _ := svc.Snapshot(); !reflect.DeepEqual(got, network.Files{"host": "saved"}) {
		t.Errorf("services after watch undo = %v, want saved", got)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("record stayed: %v", err)
	}
}

func TestWatchLoopSpacesPassesAndStopsOnCancel(t *testing.T) {
	t.Parallel()
	const every = 5 * time.Second
	e, fr, st := newEngine(t)
	e.alive = func(int, uint64) bool { return false }
	clk := newWatchClock()
	e.watchNow = clk.get

	saved, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	writeWatchRecord(t, st, record{ID: "loop-1", PID: os.Getpid() + 1, Boot: bootID(), Since: clk.get(), Config: "other"})

	ctx, cancel := context.WithCancel(context.Background())
	var waits int
	e.watchWait = func(wctx context.Context, d time.Duration) bool {
		if d != every {
			t.Errorf("watchWait got %v, want %v", d, every)
		}
		waits++
		if waits >= 3 {
			cancel()
			return false
		}
		clk.advance(d)
		return wctx.Err() == nil
	}

	e.Watch(ctx, every)
	if fr.last() != saved.Ruleset {
		t.Error("Watch loop did not undo the record")
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("record stayed: %v", err)
	}

	// Default timer path stops promptly when cancelled.
	e2, _, _ := newEngine(t)
	reached := make(chan struct{})
	var once sync.Once
	e2.watchNow = func() time.Time {
		once.Do(func() { close(reached) })
		return time.Now()
	}
	realCtx, realCancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e2.Watch(realCtx, time.Hour)
		close(done)
	}()
	<-reached
	realCancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Watch did not stop when context ended")
	}
}

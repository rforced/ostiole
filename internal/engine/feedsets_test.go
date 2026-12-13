package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/store"
)

// fragmentOf names the configuration a fragment was built from.
func fragmentOf(cfg *model.Config) string { return "# fragment for " + cfg.System.Hostname + "\n" }

func TestLoadSetsBuildsFromTheConfigurationInForce(t *testing.T) {
	t.Parallel()
	e, fr, _ := newEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := e.LoadSets(ctx, fragmentOf); err != nil {
		t.Fatal(err)
	}
	if got := fr.last(); got != fragmentOf(cfg("saved")) {
		t.Errorf("loaded %q, want the saved configuration's fragment", got)
	}
	if _, err := e.Apply(ctx, cfg("pending"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	defer e.pending.timer.Stop()
	if err := e.LoadSets(ctx, fragmentOf); err != nil {
		t.Fatal(err)
	}
	if got := fr.last(); got != fragmentOf(cfg("pending")) {
		t.Errorf("loaded %q, want the pending configuration's fragment", got)
	}
}

// A push that starts while an apply runs waits for it, and is built from
// what the apply put in force.
func TestLoadSetsWaitsForAnApply(t *testing.T) {
	t.Parallel()
	e, fr, _ := newEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("old"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var once sync.Once
	var built atomic.Pointer[string]
	fr.onCheck = func() {
		once.Do(func() {
			wg.Go(func() {
				_ = e.LoadSets(ctx, func(c *model.Config) string {
					h := c.System.Hostname
					built.Store(&h)
					return fragmentOf(c)
				})
			})
			time.Sleep(50 * time.Millisecond)
		})
	}
	if _, err := e.Apply(ctx, cfg("new"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if h := built.Load(); h == nil || *h != "new" {
		t.Errorf("the fragment was built from %v, want the configuration the apply put in", h)
	}
	if got := fr.last(); got != fragmentOf(cfg("new")) {
		t.Errorf("the last load is %q, want the fragment after the apply", got)
	}
}

func TestLoadSetsLoadsNothingItShouldNot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("no table", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		if _, err := st.Save(cfg("saved"), "", store.Author{}); err != nil {
			t.Fatal(err)
		}
		if err := e.LoadSets(ctx, fragmentOf); !errors.Is(err, nft.ErrNoTable) || fr.count() != 0 {
			t.Errorf("err %v, loads %d", err, fr.count())
		}
	})
	t.Run("the fallback in force", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		e.noteFallback(errors.New("the saved ruleset would not load"))
		loads := fr.count()
		if err := e.LoadSets(ctx, fragmentOf); !errors.Is(err, nft.ErrNoTable) || fr.count() != loads {
			t.Errorf("err %v, loads %d", err, fr.count()-loads)
		}
	})
	t.Run("another process applying", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		e.alive = func(int, uint64) bool { return true }
		raw, _ := json.Marshal(record{ID: "x", PID: os.Getpid() + 1, Boot: bootID(), Config: "other"})
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
		loads := fr.count()
		if err := e.LoadSets(ctx, fragmentOf); !errors.Is(err, ErrPending) || fr.count() != loads {
			t.Errorf("err %v, loads %d", err, fr.count()-loads)
		}
	})
	t.Run("an apply a dead process left", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		e.alive = func(int, uint64) bool { return false }
		raw, _ := json.Marshal(record{ID: "x", PID: os.Getpid() + 1, Boot: bootID(), Config: "other"})
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
		loads := fr.count()
		if err := e.LoadSets(ctx, fragmentOf); !errors.Is(err, ErrPending) || fr.count() != loads {
			t.Errorf("err %v, loads %d", err, fr.count()-loads)
		}
	})
	t.Run("a committed apply a dead process left", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		saved, err := st.Load()
		if err != nil {
			t.Fatal(err)
		}
		e.alive = func(int, uint64) bool { return false }
		raw, _ := json.Marshal(record{ID: "x", PID: os.Getpid() + 1, Boot: bootID(), Config: digest(saved), Confirmed: true})
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
		loads := fr.count()
		if err := e.LoadSets(ctx, fragmentOf); err != nil || fr.count() != loads+1 {
			t.Errorf("err %v, loads %d", err, fr.count()-loads)
		}
	})
	t.Run("nothing saved yet", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		fr.table = true
		if err := e.LoadSets(ctx, fragmentOf); !errors.Is(err, nft.ErrNoTable) || fr.count() != 0 {
			t.Errorf("err %v, loads %d", err, fr.count())
		}
	})
	t.Run("a caller that leaves during the load", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		gone, cancel := context.WithCancel(ctx)
		fr.mu.Lock()
		fr.onApply = cancel
		fr.mu.Unlock()
		loads := fr.count()
		if err := e.LoadSets(gone, fragmentOf); err != nil || fr.count() != loads+1 {
			t.Errorf("err %v, loads %d", err, fr.count()-loads)
		}
		fr.mu.Lock()
		defer fr.mu.Unlock()
		if fr.cut {
			t.Error("the load stopped when its caller left")
		}
	})
	t.Run("an empty fragment", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		if _, err := st.Save(cfg("saved"), "", store.Author{}); err != nil {
			t.Fatal(err)
		}
		if err := e.LoadSets(ctx, func(*model.Config) string { return "" }); err != nil || fr.count() != 0 {
			t.Errorf("err %v, loads %d", err, fr.count())
		}
	})
	t.Run("a caller that already left", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		loads := fr.count()
		gone, cancel := context.WithCancel(ctx)
		cancel()
		if err := e.LoadSets(gone, fragmentOf); !errors.Is(err, context.Canceled) || fr.count() != loads {
			t.Errorf("err %v, loads %d", err, fr.count()-loads)
		}
	})
}

// A fragment is not the ruleset: what the last full load noted for the
// schedules stays as it was.
func TestLoadSetsLeavesTheLoadNoteAlone(t *testing.T) {
	t.Parallel()
	e, _, _, _ := offsetEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, scheduled("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	before, _ := e.readLoad()
	if err := e.LoadSets(ctx, fragmentOf); err != nil {
		t.Fatal(err)
	}
	if after, _ := e.readLoad(); after != before {
		t.Errorf("load note %+v, want %+v", after, before)
	}
}

func TestOnRestoreHearsOfEveryUndo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	counted := func(e *Engine) *atomic.Int32 {
		var n atomic.Int32
		e.OnRestore(func() { n.Add(1) })
		return &n
	}

	t.Run("a revert", func(t *testing.T) {
		t.Parallel()
		e, _, _ := newEngine(t)
		n := counted(e)
		if _, err := e.Apply(ctx, cfg("a"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if err := e.Revert(ctx, tester); err != nil {
			t.Fatal(err)
		}
		if n.Load() != 1 {
			t.Errorf("told %d times", n.Load())
		}
	})
	t.Run("an expiry", func(t *testing.T) {
		t.Parallel()
		e, _, _ := newEngine(t)
		n := counted(e)
		if _, err := e.Apply(ctx, cfg("a"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if err := e.Lapse(); err != nil {
			t.Fatal(err)
		}
		if n.Load() != 1 {
			t.Errorf("told %d times", n.Load())
		}
	})
	t.Run("an apply's own rollback", func(t *testing.T) {
		t.Parallel()
		e, _, fn := newEngineWithNet(t)
		n := counted(e)
		fn.applyOnceErr = errors.New("networkd would not take it")
		if _, err := e.Apply(ctx, cfg("a"), ApplyOptions{}); err == nil {
			t.Fatal("the apply went through")
		}
		if n.Load() != 1 {
			t.Errorf("told %d times", n.Load())
		}
	})
	t.Run("an undo whose firewall load fails", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		n := counted(e)
		if _, err := e.Apply(ctx, cfg("a"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		fr.applyErr = errors.New("nft killed")
		_ = e.Revert(ctx, tester)
		if n.Load() != 0 {
			t.Errorf("told %d times of a restore that loaded nothing", n.Load())
		}
	})
}

// Recover runs at start, before the daemon sets the hook; the refresher's
// first push covers what it loads. Set, the hook hears of it too.
func TestOnRestoreHearsOfARecovery(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	first := New(st, fr, nil, slog.New(slog.DiscardHandler))
	ctx := context.Background()
	if _, err := first.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Apply(ctx, cfg("unconfirmed"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	first.pending.timer.Stop()
	next := New(st, fr, nil, slog.New(slog.DiscardHandler))
	var n atomic.Int32
	next.OnRestore(func() { n.Add(1) })
	if undone, err := next.Recover(ctx); err != nil || !undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if n.Load() != 1 {
		t.Errorf("told %d times", n.Load())
	}
}

func TestLoadSetsDoesNotWaitOnStoreLockWhenRecordIsOnDisk(t *testing.T) {
	t.Parallel()
	e, fr, st := newEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(record{ID: "x", PID: os.Getpid() + 1, Boot: bootID(), Config: "other"})
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
	unlock, err := store.New(st.Dir).Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	loads := fr.count()
	done := make(chan error, 1)
	go func() { done <- e.LoadSets(ctx, fragmentOf) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrPending) || fr.count() != loads {
			t.Errorf("LoadSets = %v, loads = %d; want ErrPending and no loads", err, fr.count()-loads)
		}
	case <-time.After(time.Second):
		t.Fatal("LoadSets blocked on the store lock while a record was on disk")
	}
}

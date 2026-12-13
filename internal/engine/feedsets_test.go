package engine

import (
	"context"
	"encoding/json"
	"errors"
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
		e.alive = func(int) bool { return true }
		raw, _ := json.Marshal(record{ID: "x", PID: os.Getpid() + 1, Boot: bootID(), Config: "other"})
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
		loads := fr.count()
		if err := e.LoadSets(ctx, fragmentOf); !errors.Is(err, ErrPending) || fr.count() != loads {
			t.Errorf("err %v, loads %d", err, fr.count()-loads)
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

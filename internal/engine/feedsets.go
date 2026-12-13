package engine

import (
	"context"
	"errors"
	"fmt"

	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/store"
)

// LoadSets loads what build returns for the configuration in force, with
// no apply between the look and the load: a fragment built before an apply
// and loaded after it would put the older list, and a full gate, into the
// newer table. build runs with the engine's lock held and must read only
// its argument. An empty fragment loads nothing.
func (e *Engine) LoadSets(ctx context.Context, build func(cfg *model.Config) string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	unlock, err := e.store.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	var cfg *model.Config
	if e.pending != nil {
		cfg = e.pending.cfg
	} else {
		if e.readFallback() != nil {
			return nft.ErrNoTable
		}
		// A record is an apply in flight, or one a process left that the
		// next start undoes: the table may hold its ruleset, not the saved
		// one. Retime holds off for the same reason. A committed one only
		// awaits its clean-up.
		r, err := e.readRecord()
		if err != nil {
			return err
		}
		if r != nil && !e.committed(r) {
			return fmt.Errorf("%w (ostiole process %d holds an apply)", ErrPending, r.PID)
		}
		if cfg, err = e.store.Load(); errors.Is(err, store.ErrNotFound) {
			return nft.ErrNoTable
		} else if err != nil {
			return err
		}
	}
	fragment := build(cfg)
	if fragment == "" {
		return nil
	}
	if has, err := e.nft.HasTable(ctx); err != nil {
		return err
	} else if !has {
		return nft.ErrNoTable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The caller leaving does not stop a load nft has begun.
	run, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()
	return e.nft.Apply(run, fragment)
}

// OnRestore sets a function called after an undo has loaded the previous
// ruleset, whose fetched lists are as old as the last confirmed apply. It
// runs with the engine's lock held, so it must only signal.
func (e *Engine) OnRestore(fn func()) *Engine {
	e.onRestore = fn
	return e
}

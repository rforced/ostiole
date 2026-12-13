package engine

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"ostiole/internal/store"
)

// unreadableKey tracks backoff for records that cannot be read or parsed.
// Parsed record IDs are prefixed with "\x01" so no record ID can collide.
const unreadableKey = "\x00unreadable"

var watchRetries = []time.Duration{
	30 * time.Second,
	2 * time.Minute,
	10 * time.Minute,
	30 * time.Minute,
}

type watchSlot struct {
	deadSince time.Time
	calls     int
	nextTry   time.Time
}

func (s *watchSlot) due(now time.Time) bool {
	return s.calls == 0 || !now.Before(s.nextTry)
}

func (s *watchSlot) tried(now time.Time) {
	i := min(s.calls, len(watchRetries)-1)
	s.nextTry = now.Add(watchRetries[i])
	s.calls++
}

type watcher struct {
	e     *Engine
	every time.Duration
	now   func() time.Time
	wait  func(context.Context, time.Duration) bool
	slots map[string]*watchSlot
}

func (e *Engine) newWatcher(every time.Duration) *watcher {
	now := e.watchNow
	if now == nil {
		now = time.Now
	}
	wait := e.watchWait
	if wait == nil {
		wait = waitTimer
	}
	return &watcher{
		e:     e,
		every: every,
		now:   now,
		wait:  wait,
		slots: map[string]*watchSlot{},
	}
}

func waitTimer(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (w *watcher) slot(key string) *watchSlot {
	s := w.slots[key]
	if s == nil {
		s = &watchSlot{}
		w.slots[key] = s
	}
	return s
}

func (w *watcher) focus(key string) *watchSlot {
	for k := range w.slots {
		if k != key {
			delete(w.slots, k)
		}
	}
	return w.slot(key)
}

func (w *watcher) clearDead() {
	for _, s := range w.slots {
		s.deadSince = time.Time{}
	}
}

// Watch checks for an unfinished apply record every interval until ctx ends
// and undoes any whose owner is gone.
func (e *Engine) Watch(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = 5 * time.Second
	}
	w := e.newWatcher(every)
	for {
		if ctx.Err() != nil {
			return
		}
		w.step(ctx)
		if !w.wait(ctx, w.every) {
			return
		}
	}
}

func (w *watcher) step(ctx context.Context) {
	e := w.e
	passStart := w.now()
	if e.pendingRef.Load() != nil || e.applying.Load() > 0 {
		w.clearDead()
		return
	}
	raw, err := e.store.ReadState(store.PendingFile)
	if errors.Is(err, store.ErrNotFound) {
		clear(w.slots)
		return
	}
	if err != nil {
		w.clearDead()
		slot := w.slot(unreadableKey)
		if !slot.due(passStart) {
			return
		}
		e.log.Warn("could not read the record of an unfinished apply", "err", err)
		slot.tried(w.now())
		return
	}
	var r record
	if json.Unmarshal(raw, &r) != nil {
		slot := w.focus(unreadableKey)
		if !slot.due(passStart) {
			return
		}
		_, err := e.Recover(ctx)
		slot.tried(w.now())
		if err != nil {
			e.log.Error("could not drop an unreadable apply record", "err", err)
		}
		return
	}

	slot := w.focus("\x01" + r.ID)
	if e.elsewhere(&r) || e.awaitsDaemon(&r) {
		slot.deadSince = time.Time{}
		return
	}
	if slot.deadSince.IsZero() {
		slot.deadSince = passStart
		return
	}
	if passStart.Sub(slot.deadSince) < w.every {
		return
	}
	if !slot.due(passStart) {
		return
	}
	_, err = e.recoverRecord(ctx, r.ID)
	slot.tried(w.now())
	if err != nil {
		e.log.Error("could not recover the record of an unfinished apply", "id", r.ID, "err", err)
	}
}

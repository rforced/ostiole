package engine

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/network"
	"ostiole/internal/store"
)

// snapNet counts the snapshots taken of it.
type snapNet struct {
	fakeNet
	snaps atomic.Int32
}

func (f *snapNet) Snapshot() (network.Files, error) {
	f.snaps.Add(1)
	return f.fakeNet.Snapshot()
}

// A caller that leaves while the apply waits for the store's lock, as one
// whose terminal hangs up does behind another process's apply, has nothing
// snapshotted or recorded for it once the lock comes: the snapshot can take
// seconds, and the record would have to be taken back outside the lock.
func TestApplyStopsBeforeTheSnapshotWhenItsCallerLeavesWhileItWaitsForTheStore(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	fn := &snapNet{fakeNet: fakeNet{files: network.Files{}}}
	e := New(st, fr, fn, slog.New(slog.DiscardHandler))
	unlock, err := st.Lock()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := e.Apply(ctx, cfg("x"), ApplyOptions{ConfirmTimeout: time.Minute})
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	unlock()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the apply is still waiting")
	}
	if n := fn.snaps.Load(); n != 0 {
		t.Errorf("%d snapshots were taken for a caller that had gone", n)
	}
	if fr.count() != 0 || len(fn.applies) != 0 {
		t.Error("something was applied for a caller that had gone")
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a record of the apply was written (%v)", err)
	}
}

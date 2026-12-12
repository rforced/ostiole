package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"ostiole/internal/network"
	"ostiole/internal/store"
)

// A daemon that dies inside the confirmation window starts again with no
// memory of the apply. The record it wrote has the next start put the
// firewall and the network back as they were before.
func TestRecoverUndoesAnApplyTheLastRunLeftUnconfirmed(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	fn := &fakeNet{files: network.Files{"00-ostiole-eth1.network": "before"}}
	first := New(st, fr, fn, slog.New(slog.DiscardHandler))
	ctx := context.Background()
	saved, err := first.Apply(ctx, cfg("saved"), ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	before := fn.current()
	if _, err := first.Apply(ctx, cfg("unconfirmed"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	first.pending.timer.Stop() // the process is gone; so is its timer

	next := New(st, fr, fn, slog.New(slog.DiscardHandler))
	undone, err := next.Recover(ctx)
	if err != nil || !undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if fr.last() != saved.Ruleset {
		t.Error("the firewall did not go back to the confirmed ruleset")
	}
	if !reflect.DeepEqual(fn.current(), before) {
		t.Errorf("network after recovery = %v, want %v", fn.current(), before)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record outlived the recovery: %v", err)
	}
	if status, _ := next.Status(ctx); status.Recovered == nil {
		t.Error("the dashboard is not told an apply was undone")
	}
	if again, err := next.Recover(ctx); err != nil || again {
		t.Errorf("a second Recover = %v, %v; want nothing to do", again, err)
	}
}

// A record left behind by an apply that was committed has nothing to undo.
func TestRecoverLeavesACommittedApplyAlone(t *testing.T) {
	t.Parallel()
	e, fr, st := newEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	// Committed, then killed before the record went.
	saved, _ := st.Load()
	raw, _ := json.Marshal(record{ID: "x", PID: os.Getpid(), Config: digest(saved)})
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
	applied := fr.count()
	if undone, err := e.Recover(ctx); err != nil || undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if fr.count() != applied {
		t.Error("recovery touched the kernel for a committed apply")
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Error("the stale record was not removed")
	}
}

// `ostiole apply` at a terminal writes the same record. The daemon starting
// meanwhile leaves it alone, and neither side applies over the other.
func TestAnApplyInAnotherProcessIsLeftAlone(t *testing.T) {
	t.Parallel()
	e, fr, st := newEngine(t)
	e.alive = func(int) bool { return true }
	ctx := context.Background()
	raw, _ := json.Marshal(record{ID: "x", PID: os.Getpid() + 1, Boot: bootID(), Config: "other"})
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
	if undone, err := e.Recover(ctx); err != nil || undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if _, err := e.Apply(ctx, cfg("x"), ApplyOptions{}); !errors.Is(err, ErrPending) {
		t.Fatalf("apply over another process's apply: %v", err)
	}
	if fr.count() != 0 {
		t.Error("something was applied")
	}
	// Once that process is gone, its apply is only a leftover.
	e.alive = func(int) bool { return false }
	if _, err := e.Apply(ctx, cfg("x"), ApplyOptions{}); err != nil {
		t.Fatalf("apply after the other process died: %v", err)
	}
}

// A caller that goes away once the router is being changed, like a browser
// tab closed while the request runs, does not stop the apply halfway.
func TestApplyOutlivesItsCaller(t *testing.T) {
	t.Parallel()
	e, fr, fn := newEngineWithNet(t)
	ctx, cancel := context.WithCancel(context.Background())
	fr.onApply = cancel
	res, err := e.Apply(ctx, cfg("x"), ApplyOptions{ConfirmTimeout: time.Minute})
	if err != nil {
		t.Fatalf("apply whose caller left: %v", err)
	}
	if fr.last() != res.Ruleset || len(fn.current()) == 0 {
		t.Error("the apply stopped when its caller did")
	}
	// Nor does a revert whose caller has already gone.
	if err := e.Revert(ctx, tester); err != nil {
		t.Fatalf("revert whose caller left: %v", err)
	}
}

// A caller that has gone by the end of the check leaves the router as it
// was: nothing loaded, no record of an apply, the error the caller's own.
func TestApplyStopsWithNoChangeWhenItsCallerLeavesDuringTheCheck(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	fn := &fakeNet{files: network.Files{}}
	e := New(st, fr, fn, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	fr.onCheck = cancel
	_, err := e.Apply(ctx, cfg("x"), ApplyOptions{ConfirmTimeout: time.Minute})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if fr.count() != 0 || len(fn.applies) != 0 {
		t.Error("something was applied for a caller that had gone")
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a record of the apply was left (%v)", err)
	}
	if status, _ := e.Status(context.Background()); status.Pending != nil {
		t.Error("an apply is pending")
	}
}

// A probe that fails because its caller went away is not a package that is
// missing, and the error does not say so.
func TestACancelledPreflightIsTheCancellation(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	sh := &fakeShaper{files: network.Files{}, preflightErr: errors.New("tc is not on this router")}
	e := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).WithShaping(sh)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := e.Check(ctx, shapedConfig("first", 200_000_000))
	if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "not on this router") {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if _, err := e.Check(context.Background(), shapedConfig("first", 200_000_000)); err == nil || !strings.Contains(err.Error(), "not on this router") {
		t.Errorf("the preflight's own refusal is gone: %v", err)
	}
}

// idleNet is a network backend that is not running: its snapshot is nil,
// which means it was not driven, not that it held no files.
type idleNet struct{ fakeNet }

func (f *idleNet) Snapshot() (network.Files, error) { return nil, nil }

// A network stack that was not running before the apply has nothing to go
// back to, so neither a revert nor a recovery after a restart applies an
// empty set to it, which would delete every unit if it has started since.
func TestAnIdleNetworkIsLeftAloneByARevertAndARecovery(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	idle := &idleNet{fakeNet{files: network.Files{}}}
	e := New(st, fr, idle, slog.New(slog.DiscardHandler))
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	applied := len(idle.applies)

	if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Minute}); err != nil {
		t.Fatal(err)
	}
	raw, err := st.ReadState(store.PendingFile)
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Network network.Files `json:"network"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Network != nil {
		t.Fatalf("record network = %#v, %v; want null", rec.Network, err)
	}
	if err := e.Revert(ctx, tester); err != nil {
		t.Fatal(err)
	}
	if got := len(idle.applies) - applied; got != 1 {
		t.Errorf("the network was applied %d times by the apply and its revert, want 1", got)
	}

	if _, err := e.Apply(ctx, cfg("again"), ApplyOptions{ConfirmTimeout: time.Minute}); err != nil {
		t.Fatal(err)
	}
	applied = len(idle.applies)
	next := New(st, fr, idle, slog.New(slog.DiscardHandler))
	if undone, err := next.Recover(ctx); err != nil || !undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if len(idle.applies) != applied {
		t.Error("the recovery applied files to a network that was not running")
	}
}

// A draft read before another apply would undo that apply, so it is
// refused, also when the other apply was `ostiole apply` in another
// process.
func TestApplyRefusesADraftOfAnOlderConfiguration(t *testing.T) {
	t.Parallel()
	e, fr, st := newEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("first"), ApplyOptions{Base: store.NoSum}); err != nil {
		t.Fatal(err)
	}
	_, read, err := st.LoadSum()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("second"), ApplyOptions{Base: read}); err != nil {
		t.Fatal(err)
	}
	applied := fr.count()
	if _, err := e.Apply(ctx, cfg("stale"), ApplyOptions{Base: read}); !errors.Is(err, ErrStale) {
		t.Fatalf("apply of a stale draft: %v", err)
	}
	if fr.count() != applied {
		t.Error("a stale draft reached the kernel")
	}
	if saved, _ := st.Load(); saved.System.Hostname != "second" {
		t.Errorf("saved hostname = %q, want second", saved.System.Hostname)
	}

	_, read, _ = st.LoadSum()
	other := New(st, fr, nil, slog.New(slog.DiscardHandler))
	if _, err := other.Apply(ctx, cfg("theirs"), ApplyOptions{Base: read}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("mine"), ApplyOptions{Base: read}); !errors.Is(err, ErrStale) {
		t.Fatalf("apply over another process's commit: %v", err)
	}
	if _, err := e.Apply(ctx, cfg("anyway"), ApplyOptions{}); err != nil {
		t.Fatalf("apply with no base: %v", err)
	}
}

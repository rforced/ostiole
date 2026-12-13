package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/services"
	"ostiole/internal/store"
	"ostiole/internal/sysctl"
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

// cancelNet cancels a context as its snapshot is taken, which is where a
// caller leaves while begin waits for the store's lock and the snapshots.
type cancelNet struct {
	fakeNet
	cancel context.CancelFunc
}

func (f *cancelNet) Snapshot() (network.Files, error) {
	f.cancel()
	return f.fakeNet.Snapshot()
}

// cancelKernel cancels a context as the kernel's settings are read.
type cancelKernel struct {
	kernelFake
	cancel context.CancelFunc
}

func (f *cancelKernel) Current() (sysctl.Settings, error) {
	f.cancel()
	return f.kernelFake.Current()
}

// A caller that leaves while the apply is being recorded has had nothing
// changed on its behalf: the record is taken back, and an earlier
// unfinished apply's record, which this one inherits, is left as it was.
func TestApplyStopsAndKeepsTheRecordWhenItsCallerLeavesDuringTheSnapshot(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	ctx := context.Background()
	first := New(st, &fakeRunner{}, &fakeNet{files: network.Files{}}, slog.New(slog.DiscardHandler))
	if _, err := first.Apply(ctx, cfg("x"), ApplyOptions{ConfirmTimeout: time.Minute}); err != nil {
		t.Fatal(err)
	}
	// Its minute-long timer must not outlive a test that stops early.
	t.Cleanup(func() { _ = first.Revert(ctx, tester) })
	left := func() string {
		raw, err := st.ReadState(store.PendingFile)
		if errors.Is(err, store.ErrNotFound) {
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	earlier := left()
	if earlier == "" {
		t.Fatal("no record of the first apply")
	}

	// The earlier record has the snapshots, so only the kernel is read here.
	callerCtx, cancel := context.WithCancel(ctx)
	fr := &fakeRunner{}
	fn := &fakeNet{files: network.Files{}}
	second := New(st, fr, fn, slog.New(slog.DiscardHandler)).WithSysctl(&cancelKernel{kernelFake: kernelFake{hostCalls: &hostCalls{}}, cancel: cancel})
	if _, err := second.Apply(callerCtx, cfg("y"), ApplyOptions{ConfirmTimeout: time.Minute}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if fr.count() != 0 || len(fn.applies) != 0 {
		t.Error("something was applied for a caller that had gone")
	}
	if got := left(); got != earlier {
		t.Errorf("the record is %q, want the earlier apply's %q", got, earlier)
	}

	// With no earlier record, the one begin wrote goes.
	if err := first.Revert(ctx, tester); err != nil {
		t.Fatal(err)
	}
	if left() != "" {
		t.Fatal("the record outlived the revert")
	}
	callerCtx, cancel = context.WithCancel(ctx)
	third := New(st, &fakeRunner{}, &cancelNet{fakeNet: fakeNet{files: network.Files{}}, cancel: cancel}, slog.New(slog.DiscardHandler))
	if _, err := third.Apply(callerCtx, cfg("z"), ApplyOptions{ConfirmTimeout: time.Minute}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if left() != "" {
		t.Error("a record of the apply was left")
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

// committing is a services backend that keeps one file, the hostname, and
// notes what it is told of commits.
type committing struct {
	mu    sync.Mutex
	files network.Files
	told  []commitCall
	// err is what Committed answers.
	err error
	// during runs inside Committed.
	during func()
	// applyErr fails the next Apply that is not a revert.
	applyErr error
}

type commitCall struct {
	before, after network.Files
	commit        network.Commit
}

func newCommitting() *committing { return &committing{files: network.Files{}} }

func (c *committing) Name() string { return "svc" }

func (c *committing) Render(cfg *model.Config) (network.Files, error) {
	return network.Files{"host": cfg.System.Hostname}, nil
}

func (c *committing) Snapshot() (network.Files, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.files), nil
}

func (c *committing) Apply(_ context.Context, files network.Files) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.applyErr; err != nil {
		c.applyErr = nil
		return err
	}
	c.files = maps.Clone(files)
	return nil
}

func (c *committing) Committed(before, after network.Files, cm network.Commit) error {
	if c.during != nil {
		c.during()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.told = append(c.told, commitCall{before, after, cm})
	return c.err
}

func (c *committing) calls() []commitCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.told)
}

var _ Committer = (*committing)(nil)

// The bundle is what the daemon hands the engine, so its method has to fit
// the engine's interface.
var _ Committer = (*services.Bundle)(nil)

// storeHeld says whether some other holder has the store's lock.
func storeHeld(t *testing.T, st *store.Store) bool {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(st.Dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		return false
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal(err)
	}
	return true
}

func committingEngine(t *testing.T) (*Engine, *committing, *store.Store) {
	t.Helper()
	st := store.New(t.TempDir())
	svc := newCommitting()
	e := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).WithServices(svc)
	return e, svc, st
}

func readRecordOf(t *testing.T, st *store.Store) record {
	t.Helper()
	raw, err := st.ReadState(store.PendingFile)
	if err != nil {
		t.Fatal(err)
	}
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// A confirm, and an apply made without a window, tell the services what they
// held before the apply and what it gave them, after the save and under the
// store's lock. An apply that still waits tells them nothing.
func TestACommitTellsTheServicesWhatTheApplyChanged(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	ctx := context.Background()
	var during struct {
		held      bool
		saved     string
		confirmed bool
	}
	svc.during = func() {
		during.held = storeHeld(t, st)
		saved, _ := st.Load()
		during.saved = saved.System.Hostname
		during.confirmed = readRecordOf(t, st).Confirmed
	}

	if _, err := e.Apply(ctx, cfg("one"), ApplyOptions{By: alice}); err != nil {
		t.Fatal(err)
	}
	sum, _ := st.Sum()
	got := svc.calls()
	if len(got) != 1 {
		t.Fatalf("%d calls after an apply without a window, want 1", len(got))
	}
	if got[0].before == nil || len(got[0].before) != 0 || !reflect.DeepEqual(got[0].after, network.Files{"host": "one"}) {
		t.Errorf("told before %#v and after %#v", got[0].before, got[0].after)
	}
	if c := got[0].commit; c.Sum != sum || c.By != "alice" || time.Since(c.At) > time.Minute || c.At.IsZero() {
		t.Errorf("commit = %+v, want sum %s by alice, just now", c, sum)
	}
	if !during.held || during.saved != "one" || !during.confirmed {
		t.Errorf("during the call: store locked %v, saved %q, marked %v", during.held, during.saved, during.confirmed)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record outlived the commit: %v", err)
	}

	if _, err := e.Apply(ctx, cfg("two"), ApplyOptions{ConfirmTimeout: time.Hour, By: alice}); err != nil {
		t.Fatal(err)
	}
	if n := len(svc.calls()); n != 1 {
		t.Fatalf("an apply awaiting its confirm told the services (%d calls)", n)
	}
	if _, err := e.Confirm(ctx, bob); err != nil {
		t.Fatal(err)
	}
	got = svc.calls()
	if len(got) != 2 {
		t.Fatalf("%d calls after the confirm, want 2", len(got))
	}
	if !reflect.DeepEqual(got[1].before, network.Files{"host": "one"}) || !reflect.DeepEqual(got[1].after, network.Files{"host": "two"}) {
		t.Errorf("told before %#v and after %#v", got[1].before, got[1].after)
	}
	if got[1].commit.By != "alice" || during.saved != "two" {
		t.Errorf("commit = %+v, saved %q", got[1].commit, during.saved)
	}
}

// Nothing is committed by a revert, an expired window, a stage that failed
// or a recovery that undoes, so the services hear of none of them.
func TestTheServicesAreNotToldOfAnApplyThatIsUndone(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	want := len(svc.calls())

	if _, err := e.Apply(ctx, cfg("reverted"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := e.Revert(ctx, tester); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("expired"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := e.Lapse(); err != nil {
		t.Fatal(err)
	}
	svc.applyErr = errors.New("the stage failed")
	if _, err := e.Apply(ctx, cfg("failed"), ApplyOptions{}); err == nil {
		t.Fatal("the apply of a failing stage succeeded")
	}
	if _, err := e.Apply(ctx, cfg("unconfirmed"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	e.pending.timer.Stop() // the process is gone; so is its timer
	next := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).WithServices(svc)
	if undone, err := next.Recover(ctx); err != nil || !undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if got := len(svc.calls()); got != want {
		t.Errorf("the services were told %d times, want only the first apply's %d", got, want)
	}
	if saved, _ := st.Load(); saved.System.Hostname != "saved" {
		t.Errorf("saved hostname = %q", saved.System.Hostname)
	}
}

// A window that ran out and an apply of the configuration that is already
// saved look alike on disk, and only a confirm marks the record.
func TestRecoverOfAnUnmarkedApplyOfTheSavedConfigurationTellsNobody(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	e.pending.timer.Stop()
	if r := readRecordOf(t, st); r.Confirmed {
		t.Fatal("a pending apply carries the mark")
	}
	woken := 0
	next := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).WithServices(svc).OnCommit(func() { woken++ })
	if undone, err := next.Recover(ctx); err != nil || undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if got := len(svc.calls()); got != 1 {
		t.Errorf("the services were told %d times, want only the first apply's", got)
	}
	if woken != 0 {
		t.Error("OnCommit ran for a record that was not committed")
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record stayed: %v", err)
	}
}

// A confirm whose save does not land leaves a record that was never
// committed, whatever it was marked as: the mark comes off, so that no later
// save of that configuration by other means makes a commit of it. The apply
// is undone as it always was, and nobody is told.
func TestAConfirmWhoseSaveFailsTakesTheMarkOffAndIsUndone(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	e.pending.cfg.Version = 0 // the store refuses it
	if _, err := e.Confirm(ctx, tester); err == nil {
		t.Fatal("a confirm that cannot be saved succeeded")
	}
	if r := readRecordOf(t, st); r.Confirmed {
		t.Error("the record is marked as confirmed, and nothing was saved")
	}
	next := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).WithServices(svc)
	if undone, err := next.Recover(ctx); err != nil || !undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if got := len(svc.calls()); got != 1 {
		t.Errorf("the services were told %d times, want only the first apply's", got)
	}
	if got, _ := svc.Snapshot(); !reflect.DeepEqual(got, network.Files{"host": "saved"}) {
		t.Errorf("services after the recovery = %v", got)
	}
}

// A record that another apply wrote is not the committing apply's to mark,
// nor to unmark.
func TestTheMarkIsOnlyOnTheCommittingAppliesRecord(t *testing.T) {
	t.Parallel()
	e, _, st := committingEngine(t)
	write := func(r record) {
		t.Helper()
		raw, _ := json.Marshal(r)
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
	}
	write(record{ID: "other", PID: os.Getpid()})
	e.markConfirmed("mine")
	if r := readRecordOf(t, st); r.Confirmed {
		t.Error("another apply's record was marked")
	}
	write(record{ID: "mine", PID: os.Getpid()})
	e.markConfirmed("mine")
	if r := readRecordOf(t, st); !r.Confirmed {
		t.Error("the apply's own record was not marked")
	}
	e.unmarkConfirmed("other")
	if r := readRecordOf(t, st); !r.Confirmed {
		t.Error("another apply's unmark took the mark off")
	}
	e.unmarkConfirmed("mine")
	if r := readRecordOf(t, st); r.Confirmed {
		t.Error("the mark stayed on after its own apply took it off")
	}
	if err := st.RemoveState(store.PendingFile); err != nil {
		t.Fatal(err)
	}
	e.markConfirmed("mine") // no record: nothing to mark, nothing written
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a record appeared: %v", err)
	}
}

// An apply that stops before it changes anything puts back the record it
// inherited, and that never carries a mark a failed save left.
func TestAnInheritedRecordIsPutBackUnmarked(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	e := New(st, fr, nil, slog.New(slog.DiscardHandler))
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	e.pending.cfg.Version = 0
	if _, err := e.Confirm(ctx, tester); err == nil {
		t.Fatal("a confirm that cannot be saved succeeded")
	}
	fr.applyErr = errors.New("the kernel refuses it")
	if _, err := e.Apply(ctx, cfg("again"), ApplyOptions{}); err == nil {
		t.Fatal("an apply the kernel refuses succeeded")
	}
	if r := readRecordOf(t, st); r.Confirmed || r.Config != digest(cfg("next")) {
		t.Errorf("the record put back = %+v, want the failed confirm's, unmarked", r)
	}
}

// A services backend that cannot take the news does not undo the commit; the
// audit event says so.
func TestAServicesBackendThatRefusesTheNewsDoesNotFailTheCommit(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	l := audit.Open(st.Dir)
	e.WithAudit(l)
	svc.err = errors.New("no way")
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("one"), ApplyOptions{By: alice}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, err := e.Apply(ctx, cfg("two"), ApplyOptions{ConfirmTimeout: time.Hour, By: alice}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Confirm(ctx, alice); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if saved, _ := st.Load(); saved.System.Hostname != "two" {
		t.Errorf("saved hostname = %q", saved.System.Hostname)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record stayed: %v", err)
	}
	var got []string
	for _, ev := range actions(t, l) {
		got = append(got, ev.Action+": "+ev.Detail)
	}
	want := []string{"apply: the services were not told of it: no way", "apply: 3600", "confirm: the services were not told of it: no way"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("audit = %q, want %q", got, want)
	}
}

// Without a services backend, or one that does not want to hear, a commit is
// what it was.
func TestACommitNeedsNoCommitter(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	e := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).WithServices(&fakeNet{files: network.Files{}})
	woken := 0
	e.OnCommit(func() { woken++ })
	if _, err := e.Apply(context.Background(), cfg("one"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if woken != 1 {
		t.Errorf("OnCommit ran %d times, want 1", woken)
	}
}

// OnCommit runs after a commit, with the store's lock let go, and not after
// an apply that is only pending or was undone.
func TestOnCommitRunsAfterTheCommitOutsideTheStoresLock(t *testing.T) {
	t.Parallel()
	e, _, st := committingEngine(t)
	ctx := context.Background()
	var woken, held int
	e.OnCommit(func() {
		woken++
		if storeHeld(t, st) {
			held++
		}
	})
	if _, err := e.Apply(ctx, cfg("one"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("two"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if woken != 1 {
		t.Fatalf("OnCommit ran %d times while an apply was pending, want 1", woken)
	}
	if err := e.Revert(ctx, tester); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("three"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Confirm(ctx, tester); err != nil {
		t.Fatal(err)
	}
	if woken != 2 || held != 0 {
		t.Errorf("OnCommit ran %d times, %d of them under the store's lock; want 2 and 0", woken, held)
	}
}

// committedRecord writes the record of an apply that was confirmed and saved
// and then lost the process that was to clear it.
func committedRecord(t *testing.T, st *store.Store, pid int, before network.Files) record {
	t.Helper()
	saved, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := record{ID: "x", PID: pid, Boot: bootID(), Config: digest(saved), Confirmed: true, Services: before, By: alice}
	raw, _ := json.Marshal(r)
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
	return r
}

// A confirmed and saved apply whose record was left behind is finished by
// the next start: the services hear of it once, with the record's files as
// before and the files they hold now as after, under the store's lock.
func TestRecoverTellsTheServicesOfACommittedRecord(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	committedRecord(t, st, os.Getpid(), network.Files{"host": "older"})
	held, woken := false, 0
	svc.during = func() { held = storeHeld(t, st) }
	next := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).WithServices(svc).OnCommit(func() { woken++ })
	if undone, err := next.Recover(ctx); err != nil || undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	got := svc.calls()
	if len(got) != 2 {
		t.Fatalf("%d calls, want the apply's and the settle's", len(got))
	}
	if !reflect.DeepEqual(got[1].before, network.Files{"host": "older"}) || !reflect.DeepEqual(got[1].after, network.Files{"host": "saved"}) {
		t.Errorf("told before %#v and after %#v", got[1].before, got[1].after)
	}
	if c := got[1].commit; c.By != "alice" || c.Sum == "" || c.At.IsZero() {
		t.Errorf("commit = %+v", c)
	}
	if !held {
		t.Error("the services were told without the store's lock")
	}
	if woken != 1 {
		t.Errorf("OnCommit ran %d times, want 1", woken)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record stayed: %v", err)
	}
	if again, err := next.Recover(ctx); err != nil || again || len(svc.calls()) != 2 {
		t.Errorf("a second Recover = %v, %v with %d calls", again, err, len(svc.calls()))
	}
}

// A record from an engine that did not drive the services has nothing to say
// to them, but it is just as committed.
func TestRecoverOfACommittedRecordWithNullServicesTellsNobody(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	committedRecord(t, st, os.Getpid(), nil)
	woken := 0
	e.OnCommit(func() { woken++ })
	if undone, err := e.Recover(ctx); err != nil || undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if got := len(svc.calls()); got != 1 {
		t.Errorf("the services were told %d times, want only the first apply's", got)
	}
	if woken != 1 {
		t.Errorf("OnCommit ran %d times, want 1", woken)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record stayed: %v", err)
	}
}

// The next apply does not take the files from before a committed apply as
// its own "before": reverting it would undo the committed one.
func TestAnApplySettlesACommittedRecordAndStartsFromWhatTheRouterHolds(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	e.alive = func(int) bool { return false }
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	committedRecord(t, st, os.Getpid()+1, network.Files{"host": "older"})
	woken := 0
	e.OnCommit(func() { woken++ })

	if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	got := svc.calls()
	if len(got) != 2 || !reflect.DeepEqual(got[1].before, network.Files{"host": "older"}) || !reflect.DeepEqual(got[1].after, network.Files{"host": "saved"}) {
		t.Fatalf("calls = %+v, want the apply's and the settle's", got)
	}
	if woken != 1 {
		t.Errorf("OnCommit ran %d times, want 1", woken)
	}
	if want := (network.Files{"host": "saved"}); !reflect.DeepEqual(e.pending.previousSvc, want) {
		t.Errorf("the apply's before = %v, want %v", e.pending.previousSvc, want)
	}
	if err := e.Revert(ctx, tester); err != nil {
		t.Fatal(err)
	}
	if now, _ := svc.Snapshot(); !reflect.DeepEqual(now, network.Files{"host": "saved"}) {
		t.Errorf("services after the revert = %v, want the committed apply's", now)
	}
}

// A record that was never confirmed is still inherited as it was: the
// next apply keeps its "before", and nobody is told.
func TestAnApplyStillInheritsAnUnconfirmedRecord(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	e.alive = func(int) bool { return false }
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	r := committedRecord(t, st, os.Getpid()+1, network.Files{"host": "older"})
	r.Confirmed = false
	raw, _ := json.Marshal(r)
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if want := (network.Files{"host": "older"}); !reflect.DeepEqual(e.pending.previousSvc, want) {
		t.Errorf("the apply's before = %v, want the record's %v", e.pending.previousSvc, want)
	}
	if got := len(svc.calls()); got != 1 {
		t.Errorf("the services were told %d times, want only the first apply's", got)
	}
}

// ranWhileIdle runs a function that notes it ran and whether the store's
// lock and the engine's were held.
type ranWhileIdle struct {
	ran, storeHeld, engineHeld bool
}

func whileIdle(t *testing.T, e *Engine, st *store.Store) (Idle, ranWhileIdle) {
	t.Helper()
	var got ranWhileIdle
	idle, err := e.WhileIdle(func() error {
		got.ran = true
		got.storeHeld = storeHeld(t, st)
		if e.mu.TryLock() {
			e.mu.Unlock()
		} else {
			got.engineHeld = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return idle, got
}

func TestWhileIdleRunsItsFunctionUnderBothLocksWhenNothingIsLeft(t *testing.T) {
	t.Parallel()
	e, _, st := committingEngine(t)
	if idle, got := whileIdle(t, e, st); idle != IdleRan || !got.ran || !got.storeHeld || !got.engineHeld {
		t.Errorf("idle = %v, ran %+v", idle, got)
	}
	if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if idle, got := whileIdle(t, e, st); idle != IdleRan || !got.ran {
		t.Errorf("after a commit: idle = %v, ran %+v", idle, got)
	}
	want := errors.New("the function failed")
	if idle, err := e.WhileIdle(func() error { return want }); idle != IdleRan || !errors.Is(err, want) {
		t.Errorf("WhileIdle = %v, %v; want the function's error", idle, err)
	}
}

func TestWhileIdleRunsNothingWhileAnApplyAwaitsItsConfirm(t *testing.T) {
	t.Parallel()
	e, _, st := committingEngine(t)
	if _, err := e.Apply(context.Background(), cfg("pending"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if idle, got := whileIdle(t, e, st); idle != IdlePending || got.ran {
		t.Errorf("idle = %v, ran %+v", idle, got)
	}
}

func TestWhileIdleRunsNothingForARecordInAnotherLiveProcess(t *testing.T) {
	t.Parallel()
	e, _, st := committingEngine(t)
	e.alive = func(int) bool { return true }
	raw, _ := json.Marshal(record{ID: "x", PID: os.Getpid() + 1, Boot: bootID(), Config: "other"})
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
	if idle, got := whileIdle(t, e, st); idle != IdlePending || got.ran {
		t.Errorf("idle = %v, ran %+v", idle, got)
	}
	if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); !errors.Is(err, ErrPending) {
		t.Errorf("an apply over the other process's: %v", err)
	}
}

func TestWhileIdleCallsAnUncommittedRecordUnfinished(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	e.alive = func(int) bool { return false }
	if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	for name, pid := range map[string]int{"a dead process's": os.Getpid() + 1, "the daemon's own": os.Getpid()} {
		raw, _ := json.Marshal(record{ID: "x", PID: pid, Boot: bootID(), Config: "other"})
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
		if idle, got := whileIdle(t, e, st); idle != IdleUnfinished || got.ran {
			t.Errorf("%s record: idle = %v, ran %+v", name, idle, got)
		}
		if _, err := st.ReadState(store.PendingFile); err != nil {
			t.Errorf("%s record was removed: %v", name, err)
		}
	}
	// A record that was marked and whose save never happened is no more
	// committed than one that was not.
	raw, _ := json.Marshal(record{ID: "x", PID: os.Getpid() + 1, Boot: bootID(), Config: "other", Confirmed: true, Services: network.Files{}})
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
	if idle, got := whileIdle(t, e, st); idle != IdleUnfinished || got.ran {
		t.Errorf("marked but unsaved: idle = %v, ran %+v", idle, got)
	}
	if got := len(svc.calls()); got != 1 {
		t.Errorf("the services were told %d times, want only the first apply's", got)
	}
}

// A CLI apply that died between its save and its clean-up is finished by
// whoever looks next, before the function runs.
func TestWhileIdleSettlesACommittedRecordFirst(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	e.alive = func(int) bool { return false }
	if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	committedRecord(t, st, os.Getpid()+1, network.Files{"host": "older"})
	woken, toldBefore := 0, 0
	e.OnCommit(func() { woken++ })
	idle, err := e.WhileIdle(func() error {
		toldBefore = len(svc.calls())
		return nil
	})
	if err != nil || idle != IdleRan {
		t.Fatalf("WhileIdle = %v, %v", idle, err)
	}
	if toldBefore != 2 {
		t.Errorf("the services had been told %d times when the function ran, want 2", toldBefore)
	}
	if woken != 1 {
		t.Errorf("OnCommit ran %d times, want 1", woken)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record stayed: %v", err)
	}
}

// glanceWithin takes a glance and fails if it takes longer than a second, as
// one that waited for a lock would.
func glanceWithin(t *testing.T, e *Engine) Glance {
	t.Helper()
	done := make(chan Glance, 1)
	go func() { done <- e.Glance() }()
	select {
	case g := <-done:
		return g
	case <-time.After(time.Second):
		t.Fatal("Glance waited")
		return Glance{}
	}
}

func recordFile(t *testing.T, st *store.Store) []byte {
	t.Helper()
	raw, err := st.ReadState(store.PendingFile)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// While an apply is being made the engine's lock is held for as long as it
// takes, and a glance says so instead of waiting.
func TestGlanceAnswersBusyWhileAnApplyIsBeingMade(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	entered, release := make(chan struct{}), make(chan struct{})
	fr.onApply = func() {
		close(entered)
		<-release
	}
	e := New(st, fr, nil, slog.New(slog.DiscardHandler))
	applied := make(chan error, 1)
	go func() {
		_, err := e.Apply(context.Background(), cfg("one"), ApplyOptions{})
		applied <- err
	}()
	<-entered
	if g := glanceWithin(t, e); !g.Busy || g.Config != nil || g.Idle != IdleRan || g.Saved != nil {
		t.Errorf("glance during the apply = %+v, want busy and nothing else", g)
	}
	// Nor does the store's lock, which a CLI apply holds, hold it up.
	unlock, err := st.Lock()
	if err != nil {
		t.Fatal(err)
	}
	if g := glanceWithin(t, e); !g.Busy {
		t.Errorf("glance with the store locked = %+v", g)
	}
	unlock()
	close(release)
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	if g := glanceWithin(t, e); g.Busy || g.Idle != IdleRan || g.Config == nil || g.Config.System.Hostname != "one" ||
		g.Saved == nil || g.Saved.System.Hostname != "one" {
		t.Errorf("glance after the apply = %+v, want idle with the saved configuration", g)
	}
}

func TestGlanceDoesNotWaitOnTheStoresLock(t *testing.T) {
	t.Parallel()
	e, _, st := committingEngine(t)
	if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	unlock, err := st.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if g := glanceWithin(t, e); g.Busy || g.Idle != IdleRan || g.Config == nil || g.Saved == nil {
		t.Errorf("glance with the store's lock held = %+v, want a look all the same", g)
	}
	// The engine's lock is let go again.
	if !e.mu.TryLock() {
		t.Fatal("a glance kept the engine's lock")
	}
	e.mu.Unlock()
}

// A holder that is not an apply is waited for, and a glance that has waited
// long enough reads the files rather than say an apply is under way. It still
// knows the apply this daemon has awaiting its confirm.
func TestGlanceWaitsOutAShortHolderAndGivesUpOnALongOne(t *testing.T) {
	t.Parallel()
	e, _, _ := committingEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, cfg("pending"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}

	e.mu.Lock()
	go func() {
		time.Sleep(glanceWait / 6)
		e.mu.Unlock()
	}()
	if g := glanceWithin(t, e); g.Busy || g.Idle != IdlePending || g.Config == nil || g.Config.System.Hostname != "pending" {
		t.Errorf("glance behind a short holder = %+v, want the pending apply", g)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	start := time.Now()
	g := glanceWithin(t, e)
	if g.Busy || g.Saved == nil || g.Saved.System.Hostname != "saved" {
		t.Errorf("glance behind a long holder = %+v, want the saved configuration and not busy", g)
	}
	// This daemon's own apply is still awaiting its confirm, whoever holds
	// the lock: it is not one left unfinished.
	if g.Idle != IdlePending || g.Config == nil || g.Config.System.Hostname != "pending" {
		t.Errorf("glance behind a long holder = %+v, want the pending apply", g)
	}
	if took := time.Since(start); took < glanceWait {
		t.Errorf("glance gave up after %v, before the wait of %v", took, glanceWait)
	}
}

// An apply that is confirmed, undone by a request or undone by its window
// running out holds the lock as long as an apply does, and a glance says so.
func TestGlanceIsBusyWhileAnApplyIsConfirmedRevertedOrExpired(t *testing.T) {
	t.Parallel()
	pending := func(t *testing.T) (*Engine, *fakeRunner, *committing) {
		t.Helper()
		st := store.New(t.TempDir())
		fr, svc := &fakeRunner{}, newCommitting()
		e := New(st, fr, nil, slog.New(slog.DiscardHandler)).WithServices(svc)
		if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Apply(context.Background(), cfg("pending"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if g := glanceWithin(t, e); g.Busy || g.Idle != IdlePending {
			t.Fatalf("glance with an apply awaiting its confirm = %+v", g)
		}
		return e, fr, svc
	}
	// busy holds fn inside the call under test until the glance has looked.
	busy := func(t *testing.T, e *Engine, hold *func(), call func() error) {
		t.Helper()
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		*hold = func() {
			once.Do(func() { close(entered) })
			<-release
		}
		done := make(chan error, 1)
		go func() { done <- call() }()
		<-entered
		if g := glanceWithin(t, e); !g.Busy || g.Config != nil || g.Saved == nil {
			t.Errorf("glance during the call = %+v, want busy and the saved configuration", g)
		}
		close(release)
		if err := <-done; err != nil {
			t.Error(err)
		}
		if g := glanceWithin(t, e); g.Busy {
			t.Errorf("glance after the call = %+v", g)
		}
	}
	t.Run("confirm", func(t *testing.T) {
		t.Parallel()
		e, _, svc := pending(t)
		busy(t, e, &svc.during, func() error { _, err := e.Confirm(context.Background(), alice); return err })
	})
	t.Run("revert", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := pending(t)
		busy(t, e, &fr.onApply, func() error { return e.Revert(context.Background(), alice) })
	})
	t.Run("expiry", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := pending(t)
		busy(t, e, &fr.onApply, e.Lapse)
	})
}

func TestGlanceSaysWhatTheRouterRunsAndWhetherItIsIdle(t *testing.T) {
	t.Parallel()
	e, _, st := committingEngine(t)
	if g := glanceWithin(t, e); g.Busy || g.Idle != IdleRan || g.Config != nil {
		t.Errorf("with nothing saved: %+v", g)
	}
	if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if g := glanceWithin(t, e); g.Idle != IdleRan || g.Config == nil || g.Config.System.Hostname != "saved" {
		t.Errorf("with one saved: %+v", g)
	}
	if _, err := e.Apply(context.Background(), cfg("pending"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if g := glanceWithin(t, e); g.Idle != IdlePending || g.Config == nil || g.Config.System.Hostname != "pending" {
		t.Errorf("with an apply awaiting its confirm: %+v, want the pending configuration", g)
	}
	if err := e.Revert(context.Background(), tester); err != nil {
		t.Fatal(err)
	}

	e.alive = func(int) bool { return true }
	raw, _ := json.Marshal(record{ID: "x", PID: os.Getpid() + 1, Boot: bootID(), Config: "other"})
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
	if g := glanceWithin(t, e); g.Idle != IdlePending {
		t.Errorf("with a live process's record: %+v", g)
	}
	e.alive = func(int) bool { return false }
	if g := glanceWithin(t, e); g.Idle != IdleUnfinished {
		t.Errorf("with a dead process's record: %+v", g)
	}
	raw, _ = json.Marshal(record{ID: "x", PID: os.Getpid(), Boot: bootID(), Config: "other"})
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
	if g := glanceWithin(t, e); g.Idle != IdleUnfinished {
		t.Errorf("with the daemon's own record: %+v", g)
	}
}

// A command run from the shell has no engine. What it reads from the record
// on disk is an apply that another live process makes or holds, and nothing
// else: a record left by a process that is gone must not hold it up.
func TestAReaderSeesAnApplyAnotherProcessMakesAndNothingLeftBehind(t *testing.T) {
	t.Parallel()
	e, _, st := committingEngine(t)
	ctx := context.Background()
	rd := NewReader(st)
	if g := rd.Glance(); g.Idle != IdleRan || g.Config != nil {
		t.Errorf("with nothing saved: %+v", g)
	}
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if g := rd.Glance(); g.Idle != IdleRan || g.Config == nil || g.Config.System.Hostname != "saved" {
		t.Errorf("with one saved: %+v", g)
	}

	write := func(r record) {
		t.Helper()
		raw, _ := json.Marshal(r)
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
	}
	other := os.Getpid() + 1
	pending := record{ID: "x", PID: other, Boot: bootID(), Config: "other"}
	committed := record{ID: "x", PID: other, Boot: bootID(), Config: digest(rd.Glance().Saved), Confirmed: true, Services: network.Files{"host": "older"}}
	for name, c := range map[string]struct {
		rec   record
		alive bool
		want  Idle
	}{
		"an apply awaiting its confirm in a live process": {pending, true, IdlePending},
		"a committed record of a live process":            {committed, true, IdlePending},
		"an unconfirmed apply of a process that is gone":  {pending, false, IdleRan},
		"a committed record of a process that is gone":    {committed, false, IdleRan},
		"an apply of another boot":                        {record{ID: "x", PID: other, Boot: "old", Config: "other"}, true, IdleRan},
	} {
		write(c.rec)
		rd.e.alive = func(int) bool { return c.alive }
		before := recordFile(t, st)
		if g := rd.Glance(); g.Busy || g.Idle != c.want || g.Config == nil || g.Config.System.Hostname != "saved" {
			t.Errorf("%s: %+v, want %v", name, g, c.want)
		}
		if got := recordFile(t, st); string(got) != string(before) {
			t.Errorf("%s: the record changed: %q", name, got)
		}
	}
}

// A record the reader cannot read says nothing about whether its owner is
// gone, so it keeps holding whoever asks, where a dead owner's does not.
func TestAReaderHoldsOnARecordItCannotRead(t *testing.T) {
	t.Parallel()
	e, _, st := committingEngine(t)
	if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	rd := NewReader(st)
	if err := os.Mkdir(filepath.Join(st.Dir, store.PendingFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if g := rd.Glance(); g.Busy || g.Idle != IdleUnfinished || g.Config == nil {
		t.Errorf("with an unreadable record: %+v, want unfinished", g)
	}
	if err := os.Remove(filepath.Join(st.Dir, store.PendingFile)); err != nil {
		t.Fatal(err)
	}
	if g := rd.Glance(); g.Idle != IdleRan {
		t.Errorf("with the record gone: %+v", g)
	}
}

// A look is not a settle: a committed record left behind reads as idle and is
// still there, and a damaged one is not dropped either.
func TestGlanceWritesNothing(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	e.alive = func(int) bool { return false }
	if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	woken := 0
	e.OnCommit(func() { woken++ })

	committedRecord(t, st, os.Getpid()+1, network.Files{"host": "older"})
	before := recordFile(t, st)
	if g := glanceWithin(t, e); g.Idle != IdleRan || g.Config == nil {
		t.Errorf("with a committed record: %+v, want idle", g)
	}
	if got := recordFile(t, st); string(got) != string(before) {
		t.Errorf("the record changed: %q", got)
	}
	if len(svc.calls()) != 1 || woken != 0 {
		t.Errorf("a look settled: %d calls to the services, %d wakes", len(svc.calls()), woken)
	}

	if err := st.WriteState(store.PendingFile, []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	if g := glanceWithin(t, e); g.Idle != IdleRan {
		t.Errorf("with a damaged record: %+v, want what WhileIdle would find once it drops it", g)
	}
	if got := recordFile(t, st); string(got) != "{not json" {
		t.Errorf("the damaged record was changed or dropped: %q", got)
	}
}

// unprunable makes the store's history unreadable, so that a save writes the
// configuration and then fails to prune the revisions.
func unprunable(t *testing.T, st *store.Store) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory it has no right to")
	}
	dir := filepath.Join(st.Dir, store.RevisionsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

// A save that wrote the configuration and then could not prune the history is
// a commit: the record says the apply was confirmed and the saved
// configuration is its own, so the next look at the record would tell the
// services anyway. Answering "not saved" while a removal follows is the
// worse of both.
func TestACommitWhoseHistoryCannotBePrunedStillCommits(t *testing.T) {
	t.Parallel()
	for name, commit := range map[string]func(e *Engine) error{
		"an apply without a window": func(e *Engine) error {
			_, err := e.Apply(context.Background(), cfg("next"), ApplyOptions{By: alice})
			return err
		},
		"a confirm": func(e *Engine) error {
			if _, err := e.Apply(context.Background(), cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour, By: alice}); err != nil {
				return err
			}
			_, err := e.Confirm(context.Background(), alice)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, svc, st := committingEngine(t)
			l := audit.Open(st.Dir)
			e.WithAudit(l)
			if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
				t.Fatal(err)
			}
			unprunable(t, st)
			if err := commit(e); err != nil {
				t.Fatalf("the commit failed for a history it could not prune: %v", err)
			}
			if saved, err := st.Load(); err != nil || saved.System.Hostname != "next" {
				t.Fatalf("saved = %v, %v", saved, err)
			}
			got := svc.calls()
			if len(got) != 2 || !reflect.DeepEqual(got[1].before, network.Files{"host": "saved"}) || !reflect.DeepEqual(got[1].after, network.Files{"host": "next"}) {
				t.Errorf("the services were told %+v, want the commit's change once", got)
			}
			if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("the record stayed: %v", err)
			}
			var details []string
			for _, ev := range actions(t, l) {
				if ev.Action == audit.Apply || ev.Action == audit.Confirm {
					details = append(details, ev.Detail)
				}
			}
			if last := details[len(details)-1]; !strings.Contains(last, "could not be pruned") {
				t.Errorf("audit details = %q, want the last to say the history could not be pruned", details)
			}
		})
	}
}

// Applying the files that are already saved again is not a commit when the
// save fails on something other than the history: nothing was written for
// this apply, and the record must not read as a confirmed one.
func TestASaveThatFailsBeforeItWritesIsNotACommitEvenOverTheSameFiles(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	// A directory where the records of who applied what go fails their
	// write, as it does for root.
	path := filepath.Join(st.Dir, store.AppliedFile)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, apply := range map[string]func() error{
		"an apply without a window": func() error {
			_, err := e.Apply(ctx, cfg("saved"), ApplyOptions{})
			return err
		},
		"a confirm": func() error {
			if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
				return err
			}
			_, err := e.Confirm(ctx, alice)
			return err
		},
	} {
		if err := apply(); err == nil || strings.Contains(err.Error(), "pruned") {
			t.Errorf("%s: %v, want the save's own error", name, err)
		}
		if r := readRecordOf(t, st); r.Confirmed {
			t.Errorf("%s: the record stayed marked as confirmed", name)
		}
		if got := len(svc.calls()); got != 1 {
			t.Errorf("%s: the services were told %d times, want only the first apply's", name, got)
		}
		if err := st.RemoveState(store.PendingFile); err != nil {
			t.Fatal(err)
		}
	}
}

// The record goes under the store's lock, once the services are told and
// before anyone is woken: what OnCommit's function and the next look at the
// store find is a router with nothing left to settle, and a process that
// begins an apply cannot meet the record of one that was committed.
func TestTheRecordGoesBeforeAnyoneIsWokenAndUnderTheStoresLock(t *testing.T) {
	t.Parallel()
	for name, commit := range map[string]func(e *Engine) error{
		"an apply without a window": func(e *Engine) error {
			_, err := e.Apply(context.Background(), cfg("next"), ApplyOptions{})
			return err
		},
		"a confirm": func(e *Engine) error {
			if _, err := e.Apply(context.Background(), cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
				return err
			}
			_, err := e.Confirm(context.Background(), tester)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, svc, st := committingEngine(t)
			var servicesSaw, wokenSaw struct {
				record, held bool
				called       bool
			}
			svc.during = func() {
				servicesSaw.called = true
				_, err := st.ReadState(store.PendingFile)
				servicesSaw.record = err == nil
				servicesSaw.held = storeHeld(t, st)
			}
			e.OnCommit(func() {
				wokenSaw.called = true
				_, err := st.ReadState(store.PendingFile)
				wokenSaw.record = err == nil
				wokenSaw.held = storeHeld(t, st)
			})
			if err := commit(e); err != nil {
				t.Fatal(err)
			}
			if !servicesSaw.called || !servicesSaw.record || !servicesSaw.held {
				t.Errorf("when the services were told: %+v, want the record still there and the store locked", servicesSaw)
			}
			if !wokenSaw.called || wokenSaw.record || wokenSaw.held {
				t.Errorf("when OnCommit ran: %+v, want the record gone and the store free", wokenSaw)
			}
		})
	}
}

// A process with no services, such as a console command on a router whose
// network is not managed, cannot tell them of a commit it finds. It leaves the
// record, with the order the commit makes, for the daemon, which can.
func TestAProcessWithNoServicesLeavesACommittedRecordForTheDaemon(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	e.alive = func(int) bool { return false }
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	committedRecord(t, st, os.Getpid()+1, network.Files{"host": "older"})
	before := recordFile(t, st)
	bare := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler))
	bare.alive = func(int) bool { return false }
	woken := 0
	bare.OnCommit(func() { woken++ })

	if _, err := bare.Apply(ctx, cfg("next"), ApplyOptions{}); !errors.Is(err, ErrPending) {
		t.Errorf("an apply over a record it cannot finish: %v, want ErrPending", err)
	}
	if undone, err := bare.Recover(ctx); err != nil || undone {
		t.Errorf("Recover = %v, %v; want it left alone", undone, err)
	}
	if idle, err := bare.WhileIdle(func() error { t.Error("the function ran"); return nil }); err != nil || idle != IdleUnfinished {
		t.Errorf("WhileIdle = %v, %v; want unfinished", idle, err)
	}
	if g := glanceWithin(t, bare); g.Idle != IdleUnfinished {
		t.Errorf("Glance = %+v; want unfinished, as WhileIdle says", g)
	}
	if g := glanceWithin(t, e); g.Idle != IdleRan {
		t.Errorf("an engine that can finish it: Glance = %+v; want idle", g)
	}
	if got := recordFile(t, st); string(got) != string(before) {
		t.Fatalf("the record changed: %q", got)
	}
	if woken != 0 || len(svc.calls()) != 1 {
		t.Fatalf("woken %d times, services told %d times", woken, len(svc.calls()))
	}
	if saved, _ := st.Load(); saved.System.Hostname != "saved" {
		t.Errorf("the refused apply was saved: %q", saved.System.Hostname)
	}

	// The daemon has them, and finishes it.
	daemon := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).WithServices(svc)
	daemon.alive = func(int) bool { return false }
	if idle, err := daemon.WhileIdle(func() error { return nil }); err != nil || idle != IdleRan {
		t.Fatalf("WhileIdle = %v, %v", idle, err)
	}
	got := svc.calls()
	if len(got) != 2 || !reflect.DeepEqual(got[1].before, network.Files{"host": "older"}) {
		t.Errorf("the daemon told the services %+v", got)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record stayed: %v", err)
	}
}

// Services that take no news are not a reason to keep a record.
func TestServicesThatTakeNoNewsDoNotKeepACommittedRecord(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	e := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).WithServices(&fakeNet{files: network.Files{}})
	e.alive = func(int) bool { return false }
	if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	committedRecord(t, st, os.Getpid()+1, network.Files{"older": "x"})
	if idle, err := e.WhileIdle(func() error { return nil }); err != nil || idle != IdleRan {
		t.Fatalf("WhileIdle = %v, %v", idle, err)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record stayed: %v", err)
	}
}

// A settle has no apply to carry the word that the services were not told, so
// it writes an event of its own.
func TestASettleThatCannotTellTheServicesIsAudited(t *testing.T) {
	t.Parallel()
	e, svc, st := committingEngine(t)
	l := audit.Open(st.Dir)
	e.WithAudit(l)
	e.alive = func(int) bool { return false }
	if _, err := e.Apply(context.Background(), cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	svc.err = errors.New("no way")
	committedRecord(t, st, os.Getpid()+1, network.Files{"host": "older"})
	if idle, err := e.WhileIdle(func() error { return nil }); err != nil || idle != IdleRan {
		t.Fatalf("WhileIdle = %v, %v", idle, err)
	}
	var got []audit.Event
	for _, ev := range actions(t, l) {
		if ev.Action == audit.Confirm {
			got = append(got, ev)
		}
	}
	if len(got) != 1 || got[0].Target != "alice" || !strings.Contains(got[0].Detail, "no way") || got[0].By.Name != "" {
		t.Errorf("events = %+v, want one of the router's, for alice's apply, saying why", got)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record stayed: %v", err)
	}
}

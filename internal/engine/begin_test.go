package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/network"
	"ostiole/internal/nft"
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

func TestApplyOverUnappliedStoreWithoutCopySetsNoFirewallRollback(t *testing.T) {
	t.Parallel()
	e, fr, st := newEngine(t)
	ctx := context.Background()

	fromInit := cfg("fresh-init")
	initRS, err := nft.Render(fromInit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(fromInit, initRS, store.Author{By: alice, Unapplied: true}); err != nil {
		t.Fatal(err)
	}

	next := cfg("applied")
	next.System.Management.WebPort = 8443
	res, err := e.Apply(ctx, next, ApplyOptions{ConfirmTimeout: time.Hour, By: alice})
	if err != nil {
		t.Fatal(err)
	}
	if !res.StoreUnapplied || !res.NoFirewallRollback {
		t.Errorf("ApplyResult = unapplied:%v noFw:%v; want true, true", res.StoreUnapplied, res.NoFirewallRollback)
	}
	if rec := readRecordOf(t, st); rec.RollbackSum != "" {
		t.Errorf("record.RollbackSum = %q, want empty", rec.RollbackSum)
	}
	status, err := e.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.Pending == nil || !status.Pending.NoFirewallRollback {
		t.Errorf("Status.Pending = %+v, want NoFirewallRollback=true", status.Pending)
	}
	if err := e.Revert(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if fr.last() != initRS {
		t.Error("undo without confirmed copy did not fall back to previousRuleset()")
	}
}

func TestApplyStageFailureRollsBackToConfirmedCopy(t *testing.T) {
	t.Parallel()
	for _, window := range []time.Duration{0, time.Hour} {
		name := "windowless"
		if window > 0 {
			name = "windowed"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := store.New(t.TempDir())
			fr := &fakeRunner{}
			fn := &fakeNet{files: network.Files{}}
			svc := &fakeNet{files: network.Files{}, services: true}
			e := New(st, fr, fn, slog.New(slog.DiscardHandler)).WithServices(svc)
			ctx := context.Background()

			saved := cfg("saved")
			savedRes, err := e.Apply(ctx, saved, ApplyOptions{})
			if err != nil {
				t.Fatal(err)
			}
			netBefore := fn.current().String()

			fromInit := cfg("from-init")
			fromInit.System.Management.WebPort = 8443
			initRS, err := nft.Render(fromInit)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.Save(fromInit, initRS, store.Author{By: alice, Unapplied: true}); err != nil {
				t.Fatal(err)
			}

			svc.applyOnceErr = errors.New("dnsmasq failed")
			if _, err := e.Apply(ctx, fromInit, ApplyOptions{ConfirmTimeout: window}); err == nil || !strings.Contains(err.Error(), "dnsmasq failed") {
				t.Fatalf("Apply = %v, want dnsmasq failed", err)
			}
			if fr.last() != savedRes.Ruleset {
				t.Error("stage failure did not roll back firewall to confirmed.json")
			}
			if fn.current().String() != netBefore {
				t.Error("stage failure did not roll back network")
			}
			if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("pending record remained: %v", err)
			}
		})
	}
}

func TestBeginInheritsLeftoverBaseWithoutLiveState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("inherits verified RollbackSum and snapshots", func(t *testing.T) {
		t.Parallel()
		st := store.New(t.TempDir())
		fr := &fakeRunner{}
		fn := &fakeNet{files: network.Files{"00-base": "original"}}
		e := New(st, fr, fn, slog.New(slog.DiscardHandler))
		e.alive = func(int, uint64) bool { return false }

		saved := cfg("saved")
		savedRes, err := e.Apply(ctx, saved, ApplyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		_, savedSum, err := st.LoadConfirmed()
		if err != nil {
			t.Fatal(err)
		}
		// Change live network and write a dead leftover record carrying base files and RollbackSum.
		_ = fn.Apply(ctx, network.Files{"00-base": "live-dirty"})
		base := record{
			ID: "leftover-1", PID: os.Getpid() + 1, Boot: bootID(), Since: time.Now().UTC(),
			Config: "other", Network: network.Files{"00-base": "base-files"}, RollbackSum: savedSum,
		}
		raw, _ := json.Marshal(base)
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
		next := cfg("next")
		next.System.Management.WebPort = 8443
		if _, err := e.Apply(ctx, next, ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if rec := readRecordOf(t, st); rec.RollbackSum != savedSum || !reflect.DeepEqual(rec.Network, base.Network) {
			t.Errorf("inherited record = %+v, want RollbackSum %q and base network %v", rec, savedSum, base.Network)
		}
		if err := e.Revert(ctx, alice); err != nil {
			t.Fatal(err)
		}
		if fr.last() != savedRes.Ruleset {
			t.Error("revert of inherited apply did not restore saved ruleset")
		}
		if !reflect.DeepEqual(fn.current(), base.Network) {
			t.Errorf("network after revert = %v, want base %v", fn.current(), base.Network)
		}
	})

	t.Run("refuses when inherited RollbackSum target is missing", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		e.alive = func(int, uint64) bool { return false }
		base := record{
			ID: "leftover-gone", PID: os.Getpid() + 1, Boot: bootID(), Since: time.Now().UTC(),
			Config: "other", RollbackSum: "deadbeef",
		}
		raw, _ := json.Marshal(base)
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err == nil || !strings.Contains(err.Error(), "pending.json") {
			t.Fatalf("Apply with missing rollback target = %v, want error naming pending.json", err)
		}
		if fr.count() != 0 {
			t.Error("refused apply loaded a ruleset")
		}
		if rec := readRecordOf(t, st); rec.ID != "leftover-gone" {
			t.Errorf("base record replaced: %+v", rec)
		}
	})

	t.Run("inherits empty RollbackSum and sets NoFirewallRollback over unapplied store", func(t *testing.T) {
		t.Parallel()
		e, _, st := newEngine(t)
		e.alive = func(int, uint64) bool { return false }
		fromInit := cfg("from-init")
		initRS, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(fromInit, initRS, store.Author{By: alice, Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		base := record{
			ID: "leftover-empty", PID: os.Getpid() + 1, Boot: bootID(), Since: time.Now().UTC(),
			Config: "other", RollbackSum: "",
		}
		raw, _ := json.Marshal(base)
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
		res, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = e.Revert(ctx, alice) })
		if !res.NoFirewallRollback || !res.StoreUnapplied {
			t.Errorf("ApplyResult = unapplied:%v noFw:%v; want true, true", res.StoreUnapplied, res.NoFirewallRollback)
		}
		if rec := readRecordOf(t, st); rec.RollbackSum != "" {
			t.Errorf("inherited RollbackSum = %q, want empty", rec.RollbackSum)
		}
	})
}

func TestStoreUnappliedCacheDoesNotCacheErrors(t *testing.T) {
	t.Parallel()
	e, _, st := newEngine(t)
	initCfg := cfg("from-init")
	initRS, err := nft.Render(initCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(initCfg, initRS, store.Author{By: alice, Unapplied: true}); err != nil {
		t.Fatal(err)
	}

	// Provoke an error that clears without any CommitStamp change.
	stampBefore := st.CommitStamp()
	var reads atomic.Int32
	e.readUnapplied = func() (*UnappliedStatus, error) {
		if reads.Add(1) == 1 {
			return nil, errors.New("transient store read error")
		}
		return e.readStoreUnapplied()
	}

	if _, _, err := e.storeUnapplied(); err == nil {
		t.Fatal("first storeUnapplied call returned nil error")
	}
	if st.CommitStamp() != stampBefore {
		t.Fatal("CommitStamp changed during cache test")
	}

	// Second call under the exact same CommitStamp must retry rather than reuse the error.
	if u, ok, err := e.storeUnapplied(); err != nil || !ok || u == nil || u.Reason != "init" {
		t.Fatalf("second storeUnapplied under same stamp = %+v, %v, %v; want unapplied init", u, ok, err)
	}
	if got := reads.Load(); got != 2 {
		t.Fatalf("read count after retry = %d, want 2", got)
	}

	// Concurrent reads under the same stamp hit the cache without racing.
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Go(func() {
			u, ok, err := e.storeUnapplied()
			if err != nil {
				errs <- err
				return
			}
			if !ok || u == nil || u.Reason != "init" {
				errs <- errors.New("expected unapplied init status")
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := reads.Load(); got != 2 {
		t.Errorf("read count after cached concurrent reads = %d, want 2", got)
	}
}

func TestBeginTrustGuardRefusesUnappliedStoreWhenCacheLies(t *testing.T) {
	t.Parallel()
	e, fr, st := newEngine(t)
	initCfg := cfg("from-init")
	initRS, err := nft.Render(initCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(initCfg, initRS, store.Author{By: alice, Unapplied: true}); err != nil {
		t.Fatal(err)
	}
	e.readUnapplied = func() (*UnappliedStatus, error) { return nil, nil }
	if _, err := e.Apply(context.Background(), cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour, By: alice}); !errors.Is(err, ErrStale) {
		t.Fatalf("Apply = %v, want ErrStale", err)
	}
	if fr.count() != 0 {
		t.Error("refused apply loaded a ruleset")
	}
}

func TestRevertOverAHandPlacedConfigGoesBackToTheBootstrap(t *testing.T) {
	t.Parallel()
	e, fr, st := newEngine(t)
	ctx := context.Background()

	bootstrap := nft.Bootstrap([]uint16{9443, 22})
	if err := st.Init(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.Dir+"/"+store.RulesetFile, []byte(bootstrap), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(cfg("hand-placed"), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.Dir+"/"+store.ConfigFile, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	next := cfg("applied")
	next.System.Management.WebPort = 8443
	if _, err := e.Apply(ctx, next, ApplyOptions{ConfirmTimeout: time.Hour, By: alice}); err != nil {
		t.Fatal(err)
	}
	if err := e.Revert(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if fr.last() != bootstrap {
		t.Error("the revert did not put back the bootstrap ruleset that ran before the apply")
	}
}

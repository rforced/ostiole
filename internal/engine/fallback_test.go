package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/sshd"
	"ostiole/internal/store"
)

type sshReaderFake struct {
	calls atomic.Int32
	read  func(ctx context.Context) sshd.Effective
}

func (f *sshReaderFake) Apply(context.Context, bool) error { return nil }

func (f *sshReaderFake) Read(ctx context.Context) sshd.Effective {
	f.calls.Add(1)
	return f.read(ctx)
}

func staticSSHReader(ports ...uint16) *sshReaderFake {
	return &sshReaderFake{
		read: func(context.Context) sshd.Effective {
			return sshd.Effective{Ports: ports, Readable: true}
		},
	}
}

type sshApplierOnly struct{}

func (sshApplierOnly) Apply(context.Context, bool) error { return nil }

func TestFallbackOpensDefaultAndInjectedSSHDPorts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("load empty store single port", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		e.WithSSH(staticSSHReader(2222))

		got, err := e.Load(ctx)
		if err != nil || got.Source != LoadedFallback {
			t.Fatalf("Load = %+v, %v", got, err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222})
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("load empty store multiple ports", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		e.WithSSH(staticSSHReader(2222, 2200))

		got, err := e.Load(ctx)
		if err != nil || got.Source != LoadedFallback {
			t.Fatalf("Load = %+v, %v", got, err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222, 2200})
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("load minimal fallback after config fallback refused", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		if _, err := e.Apply(ctx, cfg("boot"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		e.WithSSH(staticSSHReader(2222))
		fr.refuse = `iifname "eth1"`

		got, err := e.Load(ctx)
		if err != nil || got.Source != LoadedFallback {
			t.Fatalf("Load = %+v, %v", got, err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222})
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("load minimal fallback opens config ssh port without reader", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		saved := cfg("boot")
		saved.System.Management.SSHPort = 2201
		if _, err := e.Apply(ctx, saved, ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		fr.refuse = `iifname "eth1"`

		got, err := e.Load(ctx)
		if err != nil || got.Source != LoadedFallback {
			t.Fatalf("Load = %+v, %v", got, err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2201})
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("apply revert on empty store", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		e.WithSSH(staticSSHReader(2222))

		if _, err := e.Apply(ctx, cfg("pending"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if err := e.Revert(ctx, tester); err != nil {
			t.Fatal(err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222})
		if fr.last() != want {
			t.Errorf("reverted:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("begin missing ruleset opens sshd and config ssh port", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		saved := cfg("saved")
		saved.System.Management.SSHPort = 2201
		if _, err := e.Apply(ctx, saved, ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(st.Dir, store.RulesetFile)); err != nil {
			t.Fatal(err)
		}
		e.WithSSH(staticSSHReader(2222))

		if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if err := e.Revert(ctx, tester); err != nil {
			t.Fatal(err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222, 2201})
		if fr.last() != want {
			t.Errorf("reverted:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("load unapplied store copy render refused uses copy ports and real error", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		confirmed := cfg("confirmed")
		confirmed.System.Management.SSHPort = 2201
		if _, err := e.Apply(ctx, confirmed, ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		fromInit := cfg("from-init")
		fromInit.System.Management.SSHPort = 2299
		initRS, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(fromInit, initRS, store.Author{Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		e.WithSSH(staticSSHReader(2222))
		fr.refuse = "chain zone_"

		got, err := e.Load(ctx)
		if err != nil || got.Source != LoadedFallback {
			t.Fatalf("Load = %+v, %v", got, err)
		}
		if got.Reason == nil || !strings.Contains(got.Reason.Error(), "chain zone_") {
			t.Errorf("fallback reason = %v, want real nft refusal (not ErrStaleRuleset)", got.Reason)
		}
		want := nft.Fallback(confirmed, nil)
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("load unapplied store copy fallback refused opens copy and sshd ports", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		confirmed := cfg("confirmed")
		confirmed.System.Management.SSHPort = 2201
		if _, err := e.Apply(ctx, confirmed, ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		fromInit := cfg("from-init")
		fromInit.System.Management.SSHPort = 2299
		initRS, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(fromInit, initRS, store.Author{Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		e.WithSSH(staticSSHReader(2222))
		fr.refuse = `iifname "eth1"`

		got, err := e.Load(ctx)
		if err != nil || got.Source != LoadedFallback {
			t.Fatalf("Load = %+v, %v", got, err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222, 2201})
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("load unapplied store invalid copy falls back without loading store", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		if _, err := e.Apply(ctx, cfg("confirmed"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		fromInit := cfg("from-init")
		initRS, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(fromInit, initRS, store.Author{Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		// Replace confirmed.json with valid JSON that fails Validate() and repoint committed to it.
		bad := cfg("bad")
		bad.Zones = nil
		badRaw, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(st.Dir, store.ConfirmedFile), badRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(badRaw)
		if err := st.RepointCommitted(hex.EncodeToString(sum[:])); err != nil {
			t.Fatal(err)
		}
		e.WithSSH(staticSSHReader(2222))

		got, err := e.Load(ctx)
		if err != nil || got.Source != LoadedFallback {
			t.Fatalf("Load = %+v, %v", got, err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222})
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("begin missing ruleset without ssh reader opens config ssh port", func(t *testing.T) {
		t.Parallel()
		e, fr, st := newEngine(t)
		saved := cfg("saved")
		saved.System.Management.SSHPort = 2201
		if _, err := e.Apply(ctx, saved, ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(st.Dir, store.RulesetFile)); err != nil {
			t.Fatal(err)
		}

		if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if err := e.Revert(ctx, tester); err != nil {
			t.Fatal(err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2201})
		if fr.last() != want {
			t.Errorf("reverted:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("recover with empty rollback sum", func(t *testing.T) {
		t.Parallel()
		first, fr, st := newEngine(t)
		if _, err := first.Apply(ctx, cfg("pending"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		first.pending.timer.Stop()

		next := New(st, fr, nil, slog.New(slog.DiscardHandler)).WithSSH(staticSSHReader(2222))
		undone, err := next.Recover(ctx)
		if err != nil || !undone {
			t.Fatalf("Recover = %v, %v", undone, err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222})
		if fr.last() != want {
			t.Errorf("recovered:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("previousRuleset stale ruleset without config", func(t *testing.T) {
		t.Parallel()
		e, _, st := newEngine(t)
		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(st.Dir, store.ConfigFile)); err != nil {
			t.Fatal(err)
		}
		e.WithSSH(staticSSHReader(2222))

		got, err := e.previousRuleset(ctx)
		if err != nil {
			t.Fatalf("previousRuleset: %v", err)
		}
		want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222})
		if got != want {
			t.Errorf("previousRuleset:\n%s\nwant:\n%s", got, want)
		}
	})
}

func TestFallbackDefaultsToDefaultSSHPortWhenReaderFails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort})

	t.Run("unreadable", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		e.WithSSH(&sshReaderFake{
			read: func(context.Context) sshd.Effective {
				return sshd.Effective{Ports: []uint16{model.DefaultSSHPort}, Readable: false}
			},
		})
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("hanging reader bounded by deadline", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		if e.sshTimeout != fallbackSSHTimeout {
			t.Fatalf("default sshTimeout = %v, want %v", e.sshTimeout, fallbackSSHTimeout)
		}
		e.sshTimeout = 20 * time.Millisecond

		var hasDeadline bool
		var remaining time.Duration
		var ctxEnded bool
		e.WithSSH(&sshReaderFake{
			read: func(rctx context.Context) sshd.Effective {
				var dl time.Time
				dl, hasDeadline = rctx.Deadline()
				remaining = time.Until(dl)
				guard := time.NewTimer(5 * time.Second)
				defer guard.Stop()
				select {
				case <-rctx.Done():
					ctxEnded = true
				case <-guard.C:
				}
				return sshd.Effective{Ports: []uint16{model.DefaultSSHPort}, Readable: false}
			},
		})
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		if !hasDeadline {
			t.Fatal("reader context has no deadline")
		}
		if remaining > e.sshTimeout {
			t.Errorf("deadline remaining = %v, want <= %v", remaining, e.sshTimeout)
		}
		if !ctxEnded {
			t.Error("reader context did not end before guard timeout")
		}
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("nil ssh", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})

	t.Run("applier without reader", func(t *testing.T) {
		t.Parallel()
		e, fr, _ := newEngine(t)
		e.WithSSH(sshApplierOnly{})
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		if fr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
		}
	})
}

func TestFallbackReadsSSHDEvenWhenCallerContextIsCancelled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	first, fr, st := newEngine(t)
	if _, err := first.Apply(ctx, cfg("pending"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	first.pending.timer.Stop()

	var gotErr error
	var hasDeadline bool
	var remaining time.Duration
	fake := &sshReaderFake{
		read: func(rctx context.Context) sshd.Effective {
			gotErr = rctx.Err()
			var dl time.Time
			dl, hasDeadline = rctx.Deadline()
			remaining = time.Until(dl)
			return sshd.Effective{Ports: []uint16{2222}, Readable: true}
		},
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()

	next := New(st, fr, nil, slog.New(slog.DiscardHandler)).WithSSH(fake)
	undone, err := next.Recover(cancelled)
	if err != nil || !undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if gotErr != nil {
		t.Errorf("reader saw cancelled context: %v", gotErr)
	}
	if !hasDeadline || remaining > fallbackSSHTimeout {
		t.Errorf("deadline = (%v, remaining %v), want bounded by %v", hasDeadline, remaining, fallbackSSHTimeout)
	}
	want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222})
	if fr.last() != want {
		t.Errorf("recovered:\n%s\nwant:\n%s", fr.last(), want)
	}
}

func TestNonFallbackPathsNeverCallSSHReader(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	seed, fr, st := newEngine(t)
	if _, err := seed.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}

	fake := staticSSHReader(2222)
	e := New(st, fr, nil, slog.New(slog.DiscardHandler)).WithSSH(fake)
	if fake.calls.Load() != 0 {
		t.Fatalf("engine construction called ssh reader %d times", fake.calls.Load())
	}
	if _, err := e.Check(ctx, cfg("draft")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Status(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := e.Load(ctx); err != nil || got.Source != LoadedSaved {
		t.Fatalf("Load saved = %+v, %v", got, err)
	}
	if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Confirm(ctx, tester); err != nil {
		t.Fatal(err)
	}
	// Config names its own management ports, so config-based fallback skips sshd.
	fr.refuse = "chain zone_"
	if got, err := e.Load(ctx); err != nil || got.Source != LoadedFallback {
		t.Fatalf("Load config fallback = %+v, %v", got, err)
	}
	if fake.calls.Load() != 0 {
		t.Errorf("non-fallback paths called ssh reader %d times, want 0", fake.calls.Load())
	}
}

func TestFallbackReReadsSSHDPortsWhenTheyChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e, fr, _ := newEngine(t)
	var fake *sshReaderFake
	fake = &sshReaderFake{
		read: func(context.Context) sshd.Effective {
			if fake.calls.Load() == 1 {
				return sshd.Effective{Ports: []uint16{2222}, Readable: true}
			}
			return sshd.Effective{Ports: []uint16{2200}, Readable: true}
		},
	}
	e.WithSSH(fake)

	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	wantFirst := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222})
	if fr.last() != wantFirst {
		t.Errorf("first load:\n%s\nwant:\n%s", fr.last(), wantFirst)
	}
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	wantSecond := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2200})
	if fr.last() != wantSecond {
		t.Errorf("second load:\n%s\nwant:\n%s", fr.last(), wantSecond)
	}
	if fake.calls.Load() != 2 {
		t.Errorf("reader calls = %d, want 2", fake.calls.Load())
	}
}

func TestLoadReadsSSHDAtMostOnceWhenBothFallbacksNeedDefaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e, fr, _ := newEngine(t)
	zero := cfg("zero")
	zero.System.Management.WebPort = 0
	zero.System.Management.SSHPort = 0
	if _, err := e.Apply(ctx, zero, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}

	fake := staticSSHReader(2222)
	e.WithSSH(fake)
	fr.refuse = `"eth1"`

	got, err := e.Load(ctx)
	if err != nil || got.Source != LoadedFallback {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	if fake.calls.Load() != 1 {
		t.Errorf("reader calls = %d, want 1", fake.calls.Load())
	}
	want := nft.Fallback(nil, []uint16{model.DefaultWebPort, model.DefaultSSHPort, 2222})
	if fr.last() != want {
		t.Errorf("loaded:\n%s\nwant:\n%s", fr.last(), want)
	}

	t.Run("unapplied store copy branch reads sshd once", func(t *testing.T) {
		t.Parallel()
		ce, cfr, cst := newEngine(t)
		zeroCopy := cfg("zero-copy")
		zeroCopy.System.Management.WebPort = 0
		zeroCopy.System.Management.SSHPort = 0
		if _, err := ce.Apply(ctx, zeroCopy, ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		fromInit := cfg("from-init")
		initRS, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cst.Save(fromInit, initRS, store.Author{Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		cfake := staticSSHReader(2222)
		ce.WithSSH(cfake)
		cfr.refuse = `"eth1"`

		got, err := ce.Load(ctx)
		if err != nil || got.Source != LoadedFallback {
			t.Fatalf("Load = %+v, %v", got, err)
		}
		if cfake.calls.Load() != 1 {
			t.Errorf("reader calls = %d, want 1", cfake.calls.Load())
		}
		if cfr.last() != want {
			t.Errorf("loaded:\n%s\nwant:\n%s", cfr.last(), want)
		}
	})
}

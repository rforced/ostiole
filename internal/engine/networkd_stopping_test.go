package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/network"
	"ostiole/internal/store"
)

// stateCmd answers `systemctl is-active` with the state it is told, and
// lets every other command through.
type stateCmd struct{ state atomic.Value }

func (s *stateCmd) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
		state := s.state.Load().(string)
		if state == "active" {
			return []byte("active\n"), nil
		}
		return []byte(state + "\n"), errors.New("exit status 3")
	}
	return nil, nil
}

// A revert that comes while networkd is stopping fails, and the record of
// the apply stays, so that the next try, here a start of the daemon, puts
// the units back. It used to log that networkd was not running, count the
// units as put back, and clear the record over the ones nobody confirmed.
func TestARevertWhileNetworkdIsStoppingFailsAndKeepsTheRecord(t *testing.T) {
	t.Parallel()
	cmd := &stateCmd{}
	cmd.state.Store("active")
	auto := &network.Auto{
		Networkd: &network.Networkd{
			Dir: t.TempDir(), Cmd: cmd,
			LinkExists:  func(string) bool { return true },
			DelLink:     func(string) error { return nil },
			HeldAddrs:   func(string) ([]netip.Prefix, error) { return nil, nil },
			GlobalAddrs: func(string, bool) ([]netip.Prefix, error) { return nil, nil },
			DelAddr:     func(string, netip.Prefix) error { return nil },
		},
		Log: slog.New(slog.DiscardHandler),
	}
	st := store.New(t.TempDir())
	e := New(st, &fakeRunner{}, auto, slog.New(slog.DiscardHandler))
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	next := cfg("next")
	next.Interfaces[0].Name = "eth9"
	if _, err := e.Apply(ctx, next, ApplyOptions{ConfirmTimeout: time.Minute}); err != nil {
		t.Fatal(err)
	}

	cmd.state.Store("deactivating")
	err := e.Revert(ctx, tester)
	if err == nil || !strings.Contains(err.Error(), "stopping") {
		t.Fatalf("Revert = %v, want a failure that says networkd is stopping", err)
	}
	if _, err := st.ReadState(store.PendingFile); err != nil {
		t.Fatalf("the record of the apply is gone: %v", err)
	}

	cmd.state.Store("active")
	undone, err := e.Recover(ctx)
	if err != nil || !undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record outlived the recovery (%v)", err)
	}
	if snap, _ := auto.Snapshot(); strings.Contains(strings.Join(snap.Names(), " "), "eth9") {
		t.Errorf("the unconfirmed units are still there: %v", snap.Names())
	}
}

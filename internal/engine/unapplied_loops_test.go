package engine

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"ostiole/internal/store"
	"ostiole/internal/sysctl"
)

func TestHealSysctlSkipsCrossProcessPendingRecord(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	kernel := &kernelFake{
		hostCalls: calls,
		now:       kernelOwn,
		drift:     []sysctl.Drift{{Key: "net/ipv4/ip_forward", Found: "0", Want: "1"}},
	}
	e, _ := hostEngine(t, st, calls, kernel)
	ctx := context.Background()

	saved := cfg("saved")
	saved.System.ConntrackMax = 131072
	if _, err := e.Apply(ctx, saved, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	calls.take()

	pendingRec := record{
		ID:     "cli-apply",
		PID:    os.Getpid(),
		Boot:   bootID(),
		Since:  time.Now().UTC(),
		Config: "other",
	}
	raw, err := json.Marshal(pendingRec)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}

	moved, err := e.HealSysctl()
	if err != nil {
		t.Fatalf("HealSysctl with uncommitted record: %v", err)
	}
	if len(moved) != 0 {
		t.Errorf("HealSysctl moved = %+v, want empty", moved)
	}
	if got := calls.take(); len(got) != 0 {
		t.Errorf("HealSysctl called kernel with uncommitted record: %q", got)
	}

	committedRec := record{
		ID:        "cli-committed",
		PID:       os.Getpid(),
		Boot:      bootID(),
		Since:     time.Now().UTC(),
		Config:    digest(saved),
		Confirmed: true,
	}
	raw, err = json.Marshal(committedRec)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}

	moved, err = e.HealSysctl()
	if err != nil {
		t.Fatalf("HealSysctl with committed record: %v", err)
	}
	if len(moved) != 1 {
		t.Errorf("HealSysctl moved = %+v, want 1 drift", moved)
	}
	if got := calls.take(); len(got) != 1 || got[0] != "heal 131072" {
		t.Errorf("HealSysctl calls with committed record = %q, want [heal 131072]", got)
	}
}

func TestLoadSerializesWithRetime(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	frDaemon := &fakeRunner{}
	clock := &offsetClock{offset: 7200}
	daemon := New(st, frDaemon, nil, slog.New(slog.DiscardHandler)).WithTimezone(clock)
	ctx := context.Background()

	if _, err := daemon.Apply(ctx, scheduled("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	clock.move(3600, time.Time{})

	retimeInApply := make(chan struct{})
	releaseRetime := make(chan struct{})
	var once sync.Once
	frDaemon.onApply = func() {
		once.Do(func() {
			close(retimeInApply)
			<-releaseRetime
		})
	}

	bootInApply := make(chan struct{})
	frBoot := &fakeRunner{onApply: func() { close(bootInApply) }}
	boot := New(st, frBoot, nil, slog.New(slog.DiscardHandler))

	var (
		retimeLoaded Reload
		retimeErr    error
	)
	retimeDone := make(chan struct{})
	go func() {
		defer close(retimeDone)
		retimeLoaded, retimeErr = daemon.Retime(ctx)
	}()

	select {
	case <-retimeInApply:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Retime to reach nft Apply")
	}

	var (
		loadRes LoadResult
		loadErr error
	)
	bootDone := make(chan struct{})
	go func() {
		defer close(bootDone)
		loadRes, loadErr = boot.Load(ctx)
	}()

	select {
	case <-bootInApply:
		close(releaseRetime)
		t.Fatal("Engine.Load reached nft Apply while Retime held the store lock")
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseRetime)

	select {
	case <-retimeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Retime to finish")
	}
	select {
	case <-bootDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Engine.Load to finish")
	}

	if retimeErr != nil || retimeLoaded != ReloadedSchedules {
		t.Errorf("Retime = %v, %v; want ReloadedSchedules, nil", retimeLoaded, retimeErr)
	}
	if loadErr != nil || loadRes.Source != LoadedSaved {
		t.Errorf("Load = %+v, %v; want LoadedSaved, nil", loadRes, loadErr)
	}
}

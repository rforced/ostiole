package engine

import (
	"context"
	"encoding/json"
	"os"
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

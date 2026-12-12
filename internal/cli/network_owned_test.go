package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ostiole/internal/install"
)

// activeUnits is a systemd that knows which units are active, as both the
// Systemctl and the Runner the install code asks.
type activeUnits map[string]bool

func (a activeUnits) state(unit string) (string, error) {
	if a[unit] {
		return "active", nil
	}
	return "inactive", errors.New("exit status 3")
}

func (a activeUnits) Run(_ context.Context, args ...string) (string, error) {
	return a.state(args[len(args)-1])
}

type activeRunner struct{ activeUnits }

func (a activeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name != "systemctl" || args[0] != "is-active" {
		return nil, nil
	}
	state, err := a.state(args[len(args)-1])
	return []byte(state + "\n"), err
}

// A takeover record outlives a revert, so the install says addressing is
// already networkd's only when it holds it and nothing is armed to undo it.
func TestNetworkOwned(t *testing.T) {
	t.Parallel()
	const timer = install.RevertTimerUnit + ".timer"
	for _, c := range []struct {
		name   string
		record bool
		active activeUnits
		want   bool
	}{
		{"no handover yet", false, activeUnits{install.NetworkdUnit: true}, false},
		{"held", true, activeUnits{install.NetworkdUnit: true}, true},
		{"a revert put the manager back", true, activeUnits{"NetworkManager.service": true}, false},
		{"the manager is running beside networkd", true, activeUnits{install.NetworkdUnit: true, "NetworkManager.service": true}, false},
		{"networkd is not running", true, activeUnits{}, false},
		{"the revert is armed", true, activeUnits{install.NetworkdUnit: true, timer: true}, false},
		{"the revert is running", true, activeUnits{install.NetworkdUnit: true, install.RevertTimerUnit + ".service": true}, false},
	} {
		t.Run(strings.ReplaceAll(c.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if c.record {
				if err := install.SaveTakeoverRecord(dir, install.TakeoverRecord{Managers: []string{"NetworkManager"}}); err != nil {
					t.Fatal(err)
				}
			}
			if got := networkOwned(t.Context(), dir, c.active, activeRunner{c.active}); got != c.want {
				t.Errorf("networkOwned = %v, want %v", got, c.want)
			}
		})
	}
}

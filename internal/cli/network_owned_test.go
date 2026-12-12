package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ostiole/internal/install"
)

// activeUnits is a systemd that knows which units are active.
type activeUnits map[string]bool

func (a activeUnits) Run(_ context.Context, args ...string) (string, error) {
	if a[args[len(args)-1]] {
		return "active", nil
	}
	return "inactive", errors.New("exit status 3")
}

// A takeover record outlives a revert, so the install's plan says what it
// will do with the addresses from the record and from what is running: hand
// them over, leave them with networkd, or leave a handover that is waiting
// or was reverted, saying how to go on.
func TestAddressingPlan(t *testing.T) {
	t.Parallel()
	const timer = install.RevertTimerUnit + ".timer"
	for _, c := range []struct {
		name   string
		record bool
		active activeUnits
		want   string
	}{
		{"no handover yet", false, activeUnits{install.NetworkdUnit: true}, "hand to networkd:"},
		{"held", true, activeUnits{install.NetworkdUnit: true}, "which systemd-networkd already has"},
		{"a revert put the manager back", true, activeUnits{"NetworkManager.service": true}, "which NetworkManager has again after a revert (ostiole takeover --network hands it over)"},
		{"the manager is running beside networkd", true, activeUnits{install.NetworkdUnit: true, "NetworkManager.service": true}, "which NetworkManager has again"},
		{"networkd is not running", true, activeUnits{}, "which NetworkManager has again"},
		{"the revert is armed", true, activeUnits{install.NetworkdUnit: true, timer: true}, "waiting to be confirmed (ostiole takeover --network --confirm)"},
		{"the revert is running", true, activeUnits{install.NetworkdUnit: true, install.RevertTimerUnit + ".service": true}, "waiting to be confirmed"},
		{"the revert and the manager are both back", true, activeUnits{"NetworkManager.service": true, timer: true}, "waiting to be confirmed"},
	} {
		t.Run(strings.ReplaceAll(c.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if c.record {
				if err := install.SaveTakeoverRecord(dir, install.TakeoverRecord{Managers: []string{"NetworkManager"}}); err != nil {
					t.Fatal(err)
				}
			}
			if got := addressingPlan(t.Context(), dir, c.active); !strings.Contains(got, c.want) {
				t.Errorf("plan line = %q, want it to say %q", got, c.want)
			}
		})
	}
}

package host

import (
	"context"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/install"
)

// A handover leaves its record behind for good, so the record is not who
// has the addresses: networkd has to hold them with the old manager gone,
// and no revert may be armed to undo it.
func TestStatusNamesWhoHasTheAddresses(t *testing.T) {
	t.Parallel()
	const timer = install.RevertTimerUnit + ".timer"
	for _, c := range []struct {
		name         string
		active       map[string]string
		enabled      map[string]string
		armed        bool
		wantOwned    bool
		wantManagers []string
	}{
		{
			name:         "held",
			active:       map[string]string{install.NetworkdUnit: "active"},
			enabled:      map[string]string{"NetworkManager.service": "masked"},
			wantOwned:    true,
			wantManagers: []string{"NetworkManager"},
		},
		{
			name:         "the manager is back after a revert",
			active:       map[string]string{"NetworkManager.service": "active"},
			enabled:      map[string]string{"NetworkManager.service": "enabled", install.NetworkdUnit: "disabled"},
			wantManagers: []string{"NetworkManager"},
		},
		{
			name:         "both are running",
			active:       map[string]string{install.NetworkdUnit: "active", "NetworkManager.service": "active"},
			enabled:      map[string]string{"NetworkManager.service": "enabled"},
			wantManagers: []string{"NetworkManager"},
		},
		{
			name:         "the revert is armed",
			active:       map[string]string{install.NetworkdUnit: "active", timer: "active"},
			enabled:      map[string]string{"NetworkManager.service": "masked"},
			armed:        true,
			wantManagers: []string{"NetworkManager"},
		},
		{
			name:    "the timer's revert is running",
			active:  map[string]string{install.NetworkdUnit: "active", install.RevertTimerUnit + ".service": "active"},
			enabled: map[string]string{"NetworkManager.service": "masked"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			units := &fakeUnits{enabled: c.enabled, active: c.active, known: map[string]bool{install.NetworkdUnit: true}}
			d := testDeps(t, units)
			if err := install.SaveTakeoverRecord(d.Dir, install.TakeoverRecord{Managers: []string{"NetworkManager"}}); err != nil {
				t.Fatal(err)
			}
			rep := Status(context.Background(), d)
			if rep.Network.Owned != c.wantOwned || !slices.Equal(rep.Network.Managers, c.wantManagers) {
				t.Errorf("network = %+v, want owned %v with managers %v", rep.Network, c.wantOwned, c.wantManagers)
			}
			if rep.Network.Pending != c.armed {
				t.Errorf("pending = %v, want %v", rep.Network.Pending, c.armed)
			}
		})
	}
}

// A daemon that is not root cannot read the revert units either, as it
// cannot read the timer for Pending, and says what the record says.
func TestStatusWithoutRootDoesNotAskAboutTheRevert(t *testing.T) {
	t.Parallel()
	units := &fakeUnits{
		enabled: map[string]string{"NetworkManager.service": "masked"},
		active:  map[string]string{install.NetworkdUnit: "active", install.RevertTimerUnit + ".timer": "active"},
		known:   map[string]bool{install.NetworkdUnit: true},
	}
	d := testDeps(t, units)
	d.Root = false
	if err := install.SaveTakeoverRecord(d.Dir, install.TakeoverRecord{Managers: []string{"NetworkManager"}}); err != nil {
		t.Fatal(err)
	}
	rep := Status(context.Background(), d)
	if !rep.Network.Owned || rep.Network.Pending {
		t.Errorf("network = %+v", rep.Network)
	}
	for _, c := range units.calls {
		if strings.Contains(c, install.RevertTimerUnit) {
			t.Errorf("asked systemd about %q", c)
		}
	}
}

func TestNetworkStateWaiting(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		n    NetworkState
		want bool
	}{
		{"armed with networkd up", NetworkState{Pending: true, Networkd: "active"}, true},
		{"armed with networkd down", NetworkState{Pending: true, Networkd: "inactive"}, false},
		{"not armed", NetworkState{Networkd: "active"}, false},
		{"owned", NetworkState{Owned: true, Networkd: "active"}, false},
	} {
		if got := c.n.Waiting(); got != c.want {
			t.Errorf("%s: Waiting = %v, want %v", c.name, got, c.want)
		}
	}
}

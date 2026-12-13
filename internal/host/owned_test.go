package host

import (
	"context"
	"slices"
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
		reverting    bool
		switching    bool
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
			name:         "networkd is reloading under an armed revert",
			active:       map[string]string{install.NetworkdUnit: "reloading", timer: "active"},
			enabled:      map[string]string{"NetworkManager.service": "masked"},
			armed:        true,
			wantManagers: []string{"NetworkManager"},
		},
		{
			// The revert's first step stops the timer, so it is never armed
			// while its service runs: the previous manager is coming back.
			name:         "the timer's revert is running",
			active:       map[string]string{install.NetworkdUnit: "active", install.RevertTimerUnit + ".service": "active"},
			enabled:      map[string]string{"NetworkManager.service": "masked"},
			reverting:    true,
			wantManagers: []string{"NetworkManager"},
		},
		{
			name:         "a manual revert is running",
			active:       map[string]string{install.NetworkdUnit: "active", install.RevertNowUnit + ".service": "active"},
			enabled:      map[string]string{"NetworkManager.service": "masked"},
			reverting:    true,
			wantManagers: []string{"NetworkManager"},
		},
		{
			name:         "the timer fired and has not stopped yet",
			active:       map[string]string{install.NetworkdUnit: "active", timer: "active", install.RevertTimerUnit + ".service": "activating"},
			enabled:      map[string]string{"NetworkManager.service": "masked"},
			reverting:    true,
			wantManagers: []string{"NetworkManager"},
		},
		{
			name:         "the revert is running and the manager is back",
			active:       map[string]string{"NetworkManager.service": "active", install.RevertTimerUnit + ".service": "active"},
			enabled:      map[string]string{"NetworkManager.service": "enabled"},
			reverting:    true,
			wantManagers: []string{"NetworkManager"},
		},
		{
			// Neither armed nor held to a confirm: the unit is still writing
			// and masking, and nobody owns the addresses yet.
			name:         "the switch is running before its timer is armed",
			active:       map[string]string{install.NetworkdUnit: "active", install.TakeoverUnit + ".service": "active"},
			enabled:      map[string]string{"NetworkManager.service": "masked"},
			switching:    true,
			wantManagers: []string{"NetworkManager"},
		},
		{
			// A confirm has to wait for the unit, so nothing is pending.
			name:         "the switch is running under an armed revert",
			active:       map[string]string{install.NetworkdUnit: "active", timer: "active", install.TakeoverUnit + ".service": "active"},
			enabled:      map[string]string{"NetworkManager.service": "masked"},
			switching:    true,
			wantManagers: []string{"NetworkManager"},
		},
		{
			name:         "the switch is running and the manager is still up",
			active:       map[string]string{"NetworkManager.service": "active", install.TakeoverUnit + ".service": "activating"},
			enabled:      map[string]string{"NetworkManager.service": "enabled"},
			switching:    true,
			wantManagers: []string{"NetworkManager"},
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
			if rep.Network.Reverting != c.reverting {
				t.Errorf("reverting = %v, want %v", rep.Network.Reverting, c.reverting)
			}
			if rep.Network.Switching != c.switching {
				t.Errorf("switching = %v, want %v", rep.Network.Switching, c.switching)
			}
			if rep.Network.Waiting() != (c.armed && !c.wantOwned) {
				t.Errorf("waiting = %v with network %+v", rep.Network.Waiting(), rep.Network)
			}
		})
	}
}

// A revert timer armed while networkd is not running is pending, but there is
// nothing to confirm: it is not Waiting, so no prompt rests on it, and it is
// Stalled until the timer fires.
func TestStatusSaysARevertIsArmedOverAStoppedNetworkd(t *testing.T) {
	t.Parallel()
	const timer = install.RevertTimerUnit + ".timer"
	for _, c := range []struct {
		name   string
		active map[string]string
	}{
		{"networkd is stopped", map[string]string{timer: "active"}},
		{"networkd failed", map[string]string{install.NetworkdUnit: "failed", timer: "active"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			units := &fakeUnits{
				enabled: map[string]string{"NetworkManager.service": "masked"},
				active:  c.active,
				known:   map[string]bool{install.NetworkdUnit: true},
			}
			d := testDeps(t, units)
			if err := install.SaveTakeoverRecord(d.Dir, install.TakeoverRecord{Managers: []string{"NetworkManager"}}); err != nil {
				t.Fatal(err)
			}
			n := Status(context.Background(), d).Network
			if n.Networkd != "inactive" || !n.Pending || n.Owned || n.Reverting || n.Switching {
				t.Errorf("network = %+v, want a revert armed with networkd inactive", n)
			}
			if n.Waiting() || !n.Stalled() {
				t.Errorf("waiting = %v, stalled = %v with network %+v", n.Waiting(), n.Stalled(), n)
			}
		})
	}
}

// The revert and the switch show without a record too: a record that cannot
// be read does not turn a running revert into a handover waiting for a
// confirm, and the managers still to retire stand in for its names.
func TestStatusNamesARevertOrASwitchWithNoRecord(t *testing.T) {
	t.Parallel()
	const timer = install.RevertTimerUnit + ".timer"
	for _, c := range []struct {
		name                string
		unit                string
		reverting, switches bool
	}{
		{"the revert is running while its timer stops", install.RevertTimerUnit + ".service", true, false},
		{"the switch is running", install.TakeoverUnit + ".service", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			units := &fakeUnits{
				enabled: map[string]string{"NetworkManager.service": "enabled"},
				active:  map[string]string{timer: "active", c.unit: "active", "NetworkManager.service": "active"},
				known:   map[string]bool{install.NetworkdUnit: true},
			}
			rep := Status(context.Background(), testDeps(t, units))
			n := rep.Network
			if n.Reverting != c.reverting || n.Switching != c.switches || n.Pending || n.Waiting() || n.Owned {
				t.Errorf("network = %+v, want a running revert or switch and nothing pending", n)
			}
			if !slices.Equal(n.Managers, []string{"NetworkManager"}) {
				t.Errorf("managers = %v, want the ones still running", n.Managers)
			}
		})
	}
}

// The units answer to any user, so a daemon that is not root says what a
// root one would.
func TestStatusWithoutRootAsksAboutTheRevertToo(t *testing.T) {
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
	if rep.Network.Owned || !rep.Network.Pending || !rep.Network.Waiting() {
		t.Errorf("network = %+v, want a handover waiting to be confirmed", rep.Network)
	}
}

// Pending and the owner come from one answer about the timer, not one
// each, which a timer disarmed in between would make disagree.
func TestStatusReadsTheRevertTimerOnce(t *testing.T) {
	t.Parallel()
	for name, active := range map[string]map[string]string{
		"armed":    {install.NetworkdUnit: "active", install.RevertTimerUnit + ".timer": "active"},
		"held":     {install.NetworkdUnit: "active"},
		"reverted": {"NetworkManager.service": "active"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			units := &fakeUnits{
				enabled: map[string]string{"NetworkManager.service": "masked"},
				active:  active,
				known:   map[string]bool{install.NetworkdUnit: true},
			}
			d := testDeps(t, units)
			if err := install.SaveTakeoverRecord(d.Dir, install.TakeoverRecord{Managers: []string{"NetworkManager"}}); err != nil {
				t.Fatal(err)
			}
			Status(context.Background(), d)
			asked := 0
			for _, c := range units.calls {
				if c == "is-active "+install.RevertTimerUnit+".timer" {
					asked++
				}
			}
			if asked != 1 {
				t.Errorf("asked about the revert timer %d times, want once", asked)
			}
		})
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

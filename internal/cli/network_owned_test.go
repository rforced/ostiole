package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
		{"networkd was stopped by hand", true, activeUnits{}, "with systemd-networkd stopped and no old manager back (ostiole takeover --network hands it over)"},
		{"the revert is armed", true, activeUnits{install.NetworkdUnit: true, timer: true}, "waiting to be confirmed (ostiole takeover --network --confirm)"},
		{"the revert is running", true, activeUnits{install.NetworkdUnit: true, install.RevertTimerUnit + ".service": true}, "while a revert gives it back to NetworkManager"},
		{"a manual revert is running", true, activeUnits{install.NetworkdUnit: true, install.RevertNowUnit + ".service": true}, "while a revert gives it back to NetworkManager"},
		{"the switch is running", true, activeUnits{install.NetworkdUnit: true, install.TakeoverUnit + ".service": true}, "while the switch to networkd is still running"},
		{"the switch is running under an armed revert", true, activeUnits{install.NetworkdUnit: true, timer: true, install.TakeoverUnit + ".service": true}, "while the switch to networkd is still running"},
		{"the revert is armed over a stopped networkd", true, activeUnits{timer: true}, "with systemd-networkd stopped while a revert timer is armed (the previous manager comes back when it fires)"},
		{"the revert and the manager are both back", true, activeUnits{"NetworkManager.service": true, timer: true}, "with systemd-networkd stopped while a revert timer is armed"},
	} {
		t.Run(strings.ReplaceAll(c.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if c.record {
				if err := install.SaveTakeoverRecord(dir, install.TakeoverRecord{Managers: []string{"NetworkManager"}}); err != nil {
					t.Fatal(err)
				}
			}
			g := &globals{configDir: dir, netBackend: "auto"}
			got := addressingPlan(t.Context(), g, c.active)
			if !strings.Contains(got, c.want) {
				t.Errorf("plan line = %q, want it to say %q", got, c.want)
			}
			if c.active[install.RevertTimerUnit+".service"] && strings.Contains(got, "waiting to be confirmed") {
				t.Errorf("plan line = %q, a running revert is not waiting", got)
			}
			if c.active[install.TakeoverUnit+".service"] && strings.Contains(got, "--confirm") {
				t.Errorf("plan line = %q, a running switch promises a confirm", got)
			}
			if !c.active[install.NetworkdUnit] && c.active[timer] && strings.Contains(got, "--confirm") {
				t.Errorf("plan line = %q, a stopped networkd has nothing to confirm", got)
			}
		})
	}
}

// The plan line follows what installHandover does in the cases that are not
// about the units: no handover with the backend off, a record nobody can
// read, and a record that names no manager.
func TestAddressingPlanFollowsTheHandover(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		backend string
		record  string
		active  activeUnits
		want    string
	}{
		{"the backend is off", "none", "", activeUnits{}, "leave alone:          addressing, with --network-backend none"},
		{"the backend is off, with a record", "none", `{"managers":["NetworkManager"]}`, activeUnits{}, "with --network-backend none"},
		{"the record cannot be read", "auto", `{"managers":`, activeUnits{}, "stop at the handover: the takeover record cannot be read"},
		{"no manager was replaced and networkd stopped", "auto", `{"managers":[]}`, activeUnits{}, "with systemd-networkd stopped and no old manager back"},
		{"two managers were replaced and one is back", "auto", `{"managers":["NetworkManager","dhcpcd"]}`, activeUnits{"dhcpcd.service": true}, "which dhcpcd has again after a revert"},
		{"two managers were replaced and none is back", "auto", `{"managers":["NetworkManager","dhcpcd"]}`, activeUnits{}, "with systemd-networkd stopped and no old manager back"},
		{"no manager was replaced and a revert runs", "auto", `{"managers":[]}`, activeUnits{install.RevertNowUnit + ".service": true}, "gives it back to the previous network manager"},
	} {
		t.Run(strings.ReplaceAll(c.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if c.record != "" {
				if err := os.WriteFile(filepath.Join(dir, install.TakeoverRecordFile), []byte(c.record), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got := addressingPlan(t.Context(), &globals{configDir: dir, netBackend: c.backend}, c.active)
			if !strings.Contains(got, c.want) {
				t.Errorf("plan line = %q, want it to say %q", got, c.want)
			}
			if strings.Contains(got, "hand to networkd") || strings.Contains(got, "which  has") || strings.Contains(got, "NetworkManager has again") {
				t.Errorf("plan line = %q, which promises a handover or names nobody", got)
			}
		})
	}
}

// A record that names no manager, with networkd stopped since, still says
// who has the network.
func TestInstallHandoverNamesASubjectWhenNoManagerWasReplaced(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{}}
	g := handoverRouter(t, w)
	if err := install.SaveTakeoverRecord(g.configDir, install.TakeoverRecord{}); err != nil {
		t.Fatal(err)
	}
	cmd, out := handoverCmd()
	if err := installHandover(cmd, g, nil); err != nil {
		t.Fatal(err)
	}
	if want := "systemd-networkd is stopped and no old manager is back; `ostiole takeover --network` hands the addresses over"; !strings.Contains(out.String(), want) {
		t.Errorf("output = %q, want it to say %q", out, want)
	}
	if strings.HasPrefix(strings.TrimSpace(out.String()), "has ") || len(w.started) != 0 {
		t.Errorf("output = %q, started %v", out, w.started)
	}
}

// A handover that no longer holds says who has the network. A manager is
// named only when it is running again, as a revert leaves it; networkd
// stopped by hand, with every old manager still stopped, is not a revert.
func TestInstallHandoverSaysWhoHasTheNetworkWhenItDoesNotHold(t *testing.T) {
	for _, c := range []struct {
		name   string
		active map[string]bool
		want   string
		not    string
	}{
		{"a revert put the manager back", map[string]bool{"NetworkManager.service": true}, "NetworkManager has the network again, as a revert left it", "no old manager"},
		{"networkd was stopped by hand", map[string]bool{}, "systemd-networkd is stopped and no old manager is back", "as a revert left it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			cmd, out := handoverCmd()
			if err := installHandover(cmd, g, nil); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), c.want) || strings.Contains(out.String(), c.not) {
				t.Errorf("output = %q, want %q and not %q", out, c.want, c.not)
			}
			if len(w.started) != 0 || len(w.scripts) != 0 {
				t.Errorf("started %v and ran %d scripts with no handover to finish", w.started, len(w.scripts))
			}
		})
	}
}

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ostiole/internal/install"
)

func TestTakeoverRevertWindowIsZeroWithoutManagers(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		asked    time.Duration
		managers []string
		foreign  []string
		want     time.Duration
	}{
		{"no managers, default window", 3 * time.Minute, nil, nil, 0},
		{"empty managers, short window", 30 * time.Second, []string{}, nil, 0},
		{"no managers, zero window", 0, nil, nil, 0},
		{"no managers with foreign networkd units", 3 * time.Minute, nil, []string{"05-eth0.network"}, 3 * time.Minute},
		{"cockpit only with foreign networkd units", 3 * time.Minute, []string{"cockpit.socket"}, []string{"05-eth0.network"}, 3 * time.Minute},
		{"cockpit only", 3 * time.Minute, []string{"cockpit.socket"}, nil, 0},
		{"wait-online only", 3 * time.Minute, []string{"NetworkManager-wait-online"}, nil, 0},
		{"cockpit and wait-online", 3 * time.Minute, []string{"cockpit.socket", "NetworkManager-wait-online"}, nil, 0},
		{"one manager, default window", 3 * time.Minute, []string{"NetworkManager"}, nil, 3 * time.Minute},
		{"manager with cockpit and wait-online", 3 * time.Minute, []string{"cockpit.socket", "NetworkManager-wait-online", "NetworkManager"}, nil, 3 * time.Minute},
		{"two managers, custom window", time.Minute, []string{"NetworkManager", "dhcpcd"}, nil, time.Minute},
		{"one manager, zero window", 0, []string{"NetworkManager"}, nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := takeoverRevertWindow(c.asked, c.managers, c.foreign); got != c.want {
				t.Errorf("takeoverRevertWindow(%s, %v, %v) = %s, want %s", c.asked, c.managers, c.foreign, got, c.want)
			}
		})
	}
}

func TestTakeoverRefusesWhileAHandoverIsPendingOrReverting(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		active map[string]bool
		want   string
	}{
		{
			name:   "timer revert running",
			active: map[string]bool{install.RevertTimerUnit + ".service": true},
			want:   "a revert is under way; wait for it to end, then run `ostiole takeover --network` again",
		},
		{
			name:   "manual revert running",
			active: map[string]bool{install.RevertNowUnit + ".service": true},
			want:   "a revert is under way; wait for it to end, then run `ostiole takeover --network` again",
		},
		{
			name:   "revert running with timer still armed",
			active: map[string]bool{revertTimer: true, install.RevertTimerUnit + ".service": true},
			want:   "a revert is under way; wait for it to end, then run `ostiole takeover --network` again",
		},
		{
			name:   "revert timer armed",
			active: map[string]bool{revertTimer: true, install.NetworkdUnit: true},
			want:   "a handover is waiting to be confirmed; run `ostiole takeover --network --confirm` to keep it or `--revert` to undo it, then try again",
		},
		{
			name:   "revert timer armed with networkd stopped",
			active: map[string]bool{revertTimer: true},
			want:   "a revert timer is armed while systemd-networkd is stopped; run `ostiole takeover --network --revert` to bring the previous manager back now, or wait for the timer",
		},
		{
			name:   "neither armed nor reverting",
			active: map[string]bool{install.NetworkdUnit: true},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := &handoverWorld{active: c.active}
			err := checkTakeoverClear(t.Context(), worldSystemctl{w})
			if c.want == "" {
				if err != nil {
					t.Errorf("checkTakeoverClear() = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Error() != c.want {
				t.Errorf("checkTakeoverClear() = %v, want %q", err, c.want)
			}
		})
	}
}

func TestInstallHandoverFinishesWithoutATimerWhenNoManagerWasReplaced(t *testing.T) {
	for _, c := range []struct {
		name     string
		managers []string
	}{
		{"no managers", nil},
		{"cockpit only", []string{"cockpit.socket"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
			g := handoverRouter(t, w)
			rec := install.TakeoverRecord{Managers: c.managers, Remove: []string{"network-manager", "nm-tools"}}
			if err := install.SaveTakeoverRecord(g.configDir, rec); err != nil {
				t.Fatal(err)
			}
			cmd, out := handoverCmd()
			if err := settleInstallHandover(cmd.Context(), g, out, true, nil); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			if !strings.Contains(text, "addresses kept, systemd-networkd in charge") {
				t.Errorf("output = %q, want it to say addresses were kept", text)
			}
			if strings.Contains(text, "another session confirmed") {
				t.Errorf("output = %q, must not blame another session", text)
			}
			if len(w.started) != 1 || w.started[0] != install.FinishUnit {
				t.Errorf("started %v, want the finish unit", w.started)
			}
		})
	}
}

func TestInstallHandoverWithActiveCockpitDoesNotSayNetworkdIsStopped(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true, "cockpit.socket": true}}
	g := handoverRouter(t, w)
	rec := install.TakeoverRecord{Managers: []string{"cockpit.socket"}, Remove: []string{"network-manager", "nm-tools"}}
	if err := install.SaveTakeoverRecord(g.configDir, rec); err != nil {
		t.Fatal(err)
	}
	cmd, out := handoverCmd()
	if err := settleInstallHandover(cmd.Context(), g, out, true, nil); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "addresses kept, systemd-networkd in charge") {
		t.Errorf("output = %q, want it to say addresses were kept", text)
	}
	if strings.Contains(text, "systemd-networkd is stopped") {
		t.Errorf("output = %q, must not say networkd is stopped", text)
	}
	if len(w.started) != 1 || w.started[0] != install.FinishUnit {
		t.Errorf("started %v, want the finish unit", w.started)
	}
}

func TestInstallHandoverWithStoppedNetworkdDoesNotFinishWhenNoManagerWasReplaced(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{}}
	g := handoverRouter(t, w)
	rec := install.TakeoverRecord{Remove: []string{"network-manager", "nm-tools"}}
	if err := install.SaveTakeoverRecord(g.configDir, rec); err != nil {
		t.Fatal(err)
	}
	cmd, out := handoverCmd()
	if err := settleInstallHandover(cmd.Context(), g, out, true, nil); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "addresses kept, but systemd-networkd is stopped and no old manager is back") {
		t.Errorf("output = %q, want stopped-networkd line", text)
	}
	if strings.Contains(text, "systemd-networkd in charge") {
		t.Errorf("output = %q, must not say networkd is in charge", text)
	}
	if len(w.started) != 0 {
		t.Errorf("started %v, want nothing started", w.started)
	}
}

func TestInstallHandoverWithMissingAddressesWaitsForConfirmWhenNoManagerRan(t *testing.T) {
	for _, c := range []struct {
		name        string
		remove      []string
		wantConfirm bool
	}{
		{"packages left to remove", []string{"network-manager", "nm-tools"}, true},
		{"no packages left to remove", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
			g := handoverRouter(t, w)
			if err := install.SaveTakeoverRecord(g.configDir, install.TakeoverRecord{Remove: c.remove}); err != nil {
				t.Fatal(err)
			}
			cmd, out := handoverCmd()
			if err := settleInstallHandover(cmd.Context(), g, out, false, []string{"192.0.2.10/24"}); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			for _, want := range []string{
				"still missing: 192.0.2.10/24",
				"no revert timer was armed: Ostiole found no other network manager to restore",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("output = %q, want it to say %q", text, want)
				}
			}
			confirmLine := "`ostiole takeover --network --confirm` finishes the install once the addresses are right"
			if strings.Contains(text, confirmLine) != c.wantConfirm {
				t.Errorf("output = %q, want confirm line: %v", text, c.wantConfirm)
			}
			if strings.Contains(text, "previous network manager returns") {
				t.Errorf("output = %q, promises a revert", text)
			}
			if len(w.started) != 0 {
				t.Errorf("started %v, want nothing started", w.started)
			}
		})
	}
}

func TestInstallHandoverWithAReplacedManagerKeepsExistingBehaviour(t *testing.T) {
	for _, c := range []struct {
		name     string
		active   map[string]bool
		noRecord bool
		kept     bool
		missing  []string
		want     []string
	}{
		{
			name:   "addresses kept, another session confirmed",
			active: map[string]bool{install.NetworkdUnit: true},
			kept:   true,
			want:   []string{"another session confirmed the handover"},
		},
		{
			name:   "addresses kept, the revert already ran",
			active: map[string]bool{"NetworkManager.service": true},
			kept:   true,
			want:   []string{"the revert had already run: the previous network manager has the addresses again"},
		},
		{
			name:    "address missing, revert window still applies",
			active:  map[string]bool{install.NetworkdUnit: true},
			kept:    false,
			missing: []string{"192.0.2.10/24"},
			want:    []string{"still missing: 192.0.2.10/24", "the previous network manager returns in", "`ostiole takeover --network --confirm`"},
		},
		{
			name:     "no record, addresses kept",
			active:   map[string]bool{install.NetworkdUnit: true},
			noRecord: true,
			kept:     true,
			want:     []string{"addresses kept, but no handover is recorded, so nothing was removed"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			if c.noRecord {
				if err := os.Remove(filepath.Join(g.configDir, install.TakeoverRecordFile)); err != nil {
					t.Fatal(err)
				}
			}
			cmd, out := handoverCmd()
			if err := settleInstallHandover(cmd.Context(), g, out, c.kept, c.missing); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			for _, want := range c.want {
				if !strings.Contains(text, want) {
					t.Errorf("output = %q, want it to say %q", text, want)
				}
			}
			if len(w.started) != 0 {
				t.Errorf("started %v, want nothing started", w.started)
			}
		})
	}
}

func TestAConfirmWithoutATimerFinishesOnlyWhenNoManagerWasReplaced(t *testing.T) {
	for _, c := range []struct {
		name     string
		active   map[string]bool
		record   *install.TakeoverRecord
		account  bool
		tty      bool
		finishes bool
		closes   bool
		want     string
	}{
		{
			name:     "no manager replaced, networkd active, no account",
			active:   map[string]bool{install.NetworkdUnit: true},
			record:   &install.TakeoverRecord{Remove: []string{"network-manager", "nm-tools"}},
			finishes: true,
			closes:   true,
			want:     "no revert timer was armed: no other network manager was replaced",
		},
		{
			name:     "cockpit only, networkd active, no account",
			active:   map[string]bool{install.NetworkdUnit: true},
			record:   &install.TakeoverRecord{Managers: []string{"cockpit.socket"}, Remove: []string{"network-manager", "nm-tools"}},
			finishes: true,
			closes:   true,
			want:     "no revert timer was armed: no other network manager was replaced",
		},
		{
			name:     "no manager replaced, networkd active, account exists",
			active:   map[string]bool{install.NetworkdUnit: true},
			record:   &install.TakeoverRecord{Remove: []string{"network-manager", "nm-tools"}},
			account:  true,
			tty:      true,
			finishes: true,
			closes:   false,
			want:     "no revert timer was armed: no other network manager was replaced",
		},
		{
			name:   "no manager replaced, packages left, networkd stopped",
			active: map[string]bool{},
			record: &install.TakeoverRecord{Remove: []string{"network-manager", "nm-tools"}},
			tty:    true,
			want:   "systemd-networkd does not have the network, so network-manager nm-tools stays",
		},
		{
			name:   "finished record with no managers, networkd active",
			active: map[string]bool{install.NetworkdUnit: true},
			record: &install.TakeoverRecord{},
			tty:    true,
			want:   "no revert timer was armed; nothing to confirm",
		},
		{
			name:     "a manager was replaced, networkd active",
			active:   map[string]bool{install.NetworkdUnit: true},
			record:   &install.TakeoverRecord{Managers: []string{"NetworkManager"}, Remove: []string{"network-manager", "nm-tools"}},
			tty:      true,
			want:     "so the handover is kept",
			finishes: true,
			closes:   true,
		},
		{
			name:   "a manager was replaced and runs again",
			active: map[string]bool{install.NetworkdUnit: true, "NetworkManager.service": true},
			record: &install.TakeoverRecord{Managers: []string{"NetworkManager"}, Remove: []string{"network-manager", "nm-tools"}},
			tty:    true,
			want:   "NetworkManager is running again, so network-manager nm-tools stays",
		},
		{
			name:   "no takeover record, networkd active",
			active: map[string]bool{install.NetworkdUnit: true},
			record: nil,
			tty:    true,
			want:   "no revert timer was armed; nothing to confirm",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			asTerminal(t, c.tty)
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			if c.record == nil {
				if err := os.Remove(filepath.Join(g.configDir, install.TakeoverRecordFile)); err != nil {
					t.Fatal(err)
				}
			} else if err := install.SaveTakeoverRecord(g.configDir, *c.record); err != nil {
				t.Fatal(err)
			}
			if c.account {
				makeAccount(t, g.configDir)
			}
			cmd, out := handoverCmd()
			if err := confirmHandover(cmd, g); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			if !strings.Contains(text, c.want) {
				t.Errorf("output = %q, want it to say %q", text, c.want)
			}
			if strings.Contains(text, "confirmed:") {
				t.Errorf("output = %q, must not say a timer was confirmed", text)
			}
			if finished := len(w.started) == 1 && w.started[0] == install.FinishUnit; finished != c.finishes {
				t.Errorf("started %v, want finish unit: %v", w.started, c.finishes)
			}
			if !c.finishes && len(w.started) != 0 {
				t.Errorf("started %v, want nothing started", w.started)
			}
			if closed := strings.Contains(text, "web UI"); closed != c.closes {
				t.Errorf("output = %q, want closing: %v", text, c.closes)
			}
			if !c.closes {
				if codeInOutput.MatchString(text) {
					t.Errorf("output = %q, issued a setup code", text)
				}
				if _, err := os.Stat(codeFile(g.configDir)); !os.IsNotExist(err) {
					t.Errorf("a setup code was written: %v", err)
				}
			}
		})
	}
}

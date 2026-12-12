package cli

import (
	"strings"
	"testing"

	"ostiole/internal/install"
)

// A confirm or an install that reaches the timer after it has fired must
// not say the handover stands: the previous manager is coming back, and
// nothing is removed.
func TestAHandoverThatLostTheRaceIsNotConfirmed(t *testing.T) {
	for _, c := range []struct {
		name   string
		active map[string]bool
		says   string
		kept   bool
	}{
		{"the timer is armed", map[string]bool{install.NetworkdUnit: true, revertTimer: true}, "confirmed: systemd-networkd stays in charge", true},
		{"nothing is armed and nothing reverts", map[string]bool{install.NetworkdUnit: true}, "nothing to confirm", false},
		{"its revert has stopped the timer", map[string]bool{install.NetworkdUnit: true, install.RevertTimerUnit + ".service": true}, "the revert had already started", false},
		{"a manual revert has stopped the timer", map[string]bool{install.NetworkdUnit: true, install.RevertNowUnit + ".service": true}, "the revert had already started", false},
		{"the timer is armed and its revert has begun", map[string]bool{install.NetworkdUnit: true, revertTimer: true, install.RevertTimerUnit + ".service": true}, "the revert had already started", false},
		{"a manual revert has begun", map[string]bool{install.NetworkdUnit: true, revertTimer: true, install.RevertNowUnit + ".service": true}, "the revert had already started", false},
	} {
		t.Run("confirm, "+c.name, func(t *testing.T) {
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			cmd, out := handoverCmd()
			if err := confirmHandover(cmd.Context(), g, out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), c.says) {
				t.Errorf("output = %q, want it to say %q", out, c.says)
			}
			if (c.kept) != strings.Contains(out.String(), "confirmed:") {
				t.Errorf("output = %q", out)
			}
			if !c.kept && len(w.started) != 0 {
				t.Errorf("started %v on a handover that is being undone", w.started)
			}
		})
	}
}

// An install whose timer is gone when it looks says which of three things
// happened: its revert is running, another session confirmed, or the revert
// already ran and the previous manager has the addresses.
func TestAnInstallThatLostTheRaceDoesNotSayAddressesWereKept(t *testing.T) {
	for _, c := range []struct {
		name    string
		active  map[string]bool
		says    string
		removes bool
	}{
		{"the timer is armed", map[string]bool{install.NetworkdUnit: true, revertTimer: true}, "addresses kept, systemd-networkd in charge", true},
		{"its revert has begun", map[string]bool{install.NetworkdUnit: true, revertTimer: true, install.RevertTimerUnit + ".service": true}, "the revert had already started", false},
		{"its revert is running, the timer stopped", map[string]bool{install.NetworkdUnit: true, install.RevertTimerUnit + ".service": true}, "the revert had already started", false},
		{"another session confirmed", map[string]bool{install.NetworkdUnit: true}, "another session confirmed the handover", false},
		{"the revert already ran", map[string]bool{"NetworkManager.service": true}, "the revert had already run: the previous network manager has the addresses again", false},
		{"the revert already ran and networkd stopped", map[string]bool{}, "the revert had already run", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			cmd, out := handoverCmd()
			if err := keepHandover(cmd.Context(), g, out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), c.says) {
				t.Errorf("output = %q, want it to say %q", out, c.says)
			}
			if kept := strings.Contains(out.String(), "addresses kept, systemd-networkd in charge"); kept != c.removes {
				t.Errorf("output = %q", out)
			}
			if finished := len(w.started) != 0; finished != c.removes {
				t.Errorf("started %v, want the finish unit only when this install confirmed: %v", w.started, c.removes)
			}
		})
	}
}

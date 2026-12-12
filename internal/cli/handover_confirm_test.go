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

func TestAnInstallThatLostTheRaceDoesNotSayAddressesWereKept(t *testing.T) {
	for _, c := range []struct {
		name   string
		active map[string]bool
		kept   bool
	}{
		{"the timer is armed", map[string]bool{install.NetworkdUnit: true, revertTimer: true}, true},
		{"the timer already fired", map[string]bool{install.NetworkdUnit: true}, false},
		{"its revert has begun", map[string]bool{install.NetworkdUnit: true, revertTimer: true, install.RevertTimerUnit + ".service": true}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			cmd, out := handoverCmd()
			if err := keepHandover(cmd.Context(), g, out); err != nil {
				t.Fatal(err)
			}
			says := strings.Contains(out.String(), "addresses kept, systemd-networkd in charge")
			if says != c.kept {
				t.Errorf("output = %q", out)
			}
			if !c.kept && (len(w.started) != 0 || !strings.Contains(out.String(), "coming back")) {
				t.Errorf("output = %q, started %v", out, w.started)
			}
		})
	}
}

package cli

import (
	"os"
	"path/filepath"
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
		{"nothing is armed and the old manager runs again", map[string]bool{install.NetworkdUnit: true, "NetworkManager.service": true}, "is running again", false},
		{"its revert has stopped the timer", map[string]bool{install.NetworkdUnit: true, install.RevertTimerUnit + ".service": true}, "the revert had already started", false},
		{"a manual revert has stopped the timer", map[string]bool{install.NetworkdUnit: true, install.RevertNowUnit + ".service": true}, "the revert had already started", false},
		{"the timer is armed and its revert has begun", map[string]bool{install.NetworkdUnit: true, revertTimer: true, install.RevertTimerUnit + ".service": true}, "the revert had already started", false},
		{"a manual revert has begun", map[string]bool{install.NetworkdUnit: true, revertTimer: true, install.RevertNowUnit + ".service": true}, "the revert had already started", false},
	} {
		t.Run("confirm, "+c.name, func(t *testing.T) {
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			cmd, out := handoverCmd()
			if err := confirmHandover(cmd, g); err != nil {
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

// An install whose timer is gone when it looks says which of four things
// happened: its revert is running, another session confirmed, the revert
// already ran and the previous manager has the addresses, or networkd was
// stopped by hand and nothing took over.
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
		{"the revert already ran, networkd still up", map[string]bool{install.NetworkdUnit: true, "NetworkManager.service": true}, "the revert had already run: the previous network manager has the addresses again", false},
		// No revert puts a manager back, so networkd was stopped by hand.
		{"networkd stopped by hand and no old manager back", map[string]bool{}, "addresses kept, but systemd-networkd is stopped and no old manager is back", false},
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

// A record that is gone leaves nothing to compare the units with: the install
// says so and removes nothing.
func TestAnInstallWithNoRecordedHandoverRemovesNothing(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
	g := handoverRouter(t, w)
	if err := os.Remove(filepath.Join(g.configDir, install.TakeoverRecordFile)); err != nil {
		t.Fatal(err)
	}
	cmd, out := handoverCmd()
	if err := keepHandover(cmd.Context(), g, out); err != nil {
		t.Fatal(err)
	}
	if want := "addresses kept, but no handover is recorded, so nothing was removed"; !strings.Contains(out.String(), want) {
		t.Errorf("output = %q, want it to say %q", out, want)
	}
	if len(w.started) != 0 {
		t.Errorf("started %v with no handover recorded", w.started)
	}
}

// A confirm that finishes the install of a router with no account prints
// the install's ending, which the session that dropped in the handover
// never saw. It shows the code to a terminal and only the pointer to
// anything else, so no code reaches a journal.
func TestAConfirmClosesTheInstallWhenNoAccountExists(t *testing.T) {
	for _, tty := range []bool{true, false} {
		t.Run(map[bool]string{true: "a terminal", false: "no terminal"}[tty], func(t *testing.T) {
			asTerminal(t, tty)
			w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true, revertTimer: true}}
			g := handoverRouter(t, w)
			cmd, out := handoverCmd()
			if err := confirmHandover(cmd, g); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			code := codeInOutput.FindString(text)
			for _, want := range []string{
				"confirmed: systemd-networkd stays in charge",
				"web UI (self-signed certificate):",
				"run the setup wizard in the web UI",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("output lacks %q:\n%s", want, text)
				}
			}
			if tty {
				if code == "" || !strings.Contains(text, "/setup#code="+code) {
					t.Errorf("no code and link in the output:\n%s", text)
				}
				if _, err := os.Stat(codeFile(g.configDir)); err != nil {
					t.Errorf("no code on file: %v", err)
				}
				return
			}
			if code != "" || strings.Contains(text, "#code=") || !strings.Contains(text, "run `ostiole setup-code` for the setup code") {
				t.Errorf("want the pointer and no code:\n%s", text)
			}
			if _, err := os.Stat(codeFile(g.configDir)); !os.IsNotExist(err) {
				t.Errorf("a code was made with nobody to show it: %v", err)
			}
		})
	}
}

// With an account there is no account step to point at, and a confirm that
// did not confirm closes nothing.
func TestAConfirmClosesNothingWithAnAccountOrWithoutAConfirm(t *testing.T) {
	for _, c := range []struct {
		name    string
		active  map[string]bool
		account bool
	}{
		{"an account exists", map[string]bool{install.NetworkdUnit: true, revertTimer: true}, true},
		{"the revert had started", map[string]bool{install.NetworkdUnit: true, install.RevertTimerUnit + ".service": true}, false},
		{"nothing was armed and the old manager runs again", map[string]bool{install.NetworkdUnit: true, "NetworkManager.service": true}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			asTerminal(t, true)
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			if c.account {
				makeAccount(t, g.configDir)
			}
			cmd, out := handoverCmd()
			if err := confirmHandover(cmd, g); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "web UI") || codeInOutput.MatchString(out.String()) {
				t.Errorf("a closing was printed:\n%s", out)
			}
			if _, err := os.Stat(codeFile(g.configDir)); !os.IsNotExist(err) {
				t.Errorf("a code was made: %v", err)
			}
		})
	}
}

// A confirm with the revert timer armed and networkd not running keeps
// nothing: it would disarm the only thing that puts a network manager back.
// It says so, leaves the timer, and is not an error.
func TestAConfirmWithNetworkdStoppedLeavesTheTimerArmed(t *testing.T) {
	for _, c := range []struct {
		name   string
		active map[string]bool
	}{
		{"networkd is stopped", map[string]bool{revertTimer: true}},
		{"the old manager is back and networkd is stopped", map[string]bool{revertTimer: true, "NetworkManager.service": true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			cmd, out := handoverCmd()
			if err := confirmHandover(cmd, g); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			for _, want := range []string{
				"the network service is stopped, so nothing was confirmed",
				"puts the previous network manager back when it fires",
				"`systemctl start systemd-networkd.service`, then `ostiole takeover --network --confirm` again",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("output = %q, want it to say %q", text, want)
				}
			}
			if strings.Contains(text, "confirmed:") || strings.Contains(text, "web UI") {
				t.Errorf("output = %q, said the handover was confirmed", text)
			}
			if !w.active[revertTimer] {
				t.Error("the revert timer was disarmed over a stopped networkd")
			}
			if len(w.started) != 0 {
				t.Errorf("started %v", w.started)
			}
		})
	}
}

// A revert that has begun is not a stopped networkd to wait out: it says so,
// as before.
func TestAConfirmDuringARevertSaysTheRevertStartedWithNetworkdStopped(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{revertTimer: true, install.RevertTimerUnit + ".service": true}}
	g := handoverRouter(t, w)
	cmd, out := handoverCmd()
	if err := confirmHandover(cmd, g); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the revert had already started") || strings.Contains(out.String(), "nothing was confirmed") {
		t.Errorf("output = %q", out)
	}
}

// A confirm that finds the switch still running changes nothing: it does not
// disarm the timer under it, say the handover is confirmed and then that it
// is waiting, or start the removal.
func TestAConfirmDuringTheSwitchWaitsForIt(t *testing.T) {
	const takeover = install.TakeoverUnit + ".service"
	for _, c := range []struct {
		name   string
		active map[string]bool
	}{
		{"before the timer is armed", map[string]bool{install.NetworkdUnit: true, takeover: true}},
		{"with the timer armed", map[string]bool{install.NetworkdUnit: true, revertTimer: true, takeover: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			armed := c.active[revertTimer]
			cmd, out := handoverCmd()
			if err := confirmHandover(cmd, g); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			if !strings.Contains(text, "the switch to networkd is still running, so nothing was confirmed; once it ends, `ostiole host` says whether a handover is waiting") {
				t.Errorf("output = %q", text)
			}
			if strings.Contains(text, "confirmed:") || strings.Contains(text, "waiting to be confirmed") || strings.Contains(text, "web UI") {
				t.Errorf("output = %q, said more than that the switch runs", text)
			}
			if w.active[revertTimer] != armed {
				t.Error("the revert timer was disarmed under a running switch")
			}
			if len(w.started) != 0 {
				t.Errorf("started %v", w.started)
			}
		})
	}
}

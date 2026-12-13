package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"ostiole/internal/install"
)

// handoverWorld is a router's systemd for the handover code: the units that
// are active, the units started, and the scripts run.
type handoverWorld struct {
	active  map[string]bool
	started []string
	scripts [][]string
}

func (w *handoverWorld) state(unit string) ([]byte, error) {
	if w.active[unit] {
		return []byte("active\n"), nil
	}
	return []byte("inactive\n"), errors.New("exit status 3")
}

type worldSystemctl struct{ w *handoverWorld }

func (s worldSystemctl) Run(_ context.Context, args ...string) (string, error) {
	out, err := s.w.state(args[len(args)-1])
	return strings.TrimSpace(string(out)), err
}

type worldRunner struct{ w *handoverWorld }

func (r worldRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch {
	case name == "systemctl" && args[0] == "is-active":
		return r.w.state(args[len(args)-1])
	case name == "systemctl" && args[0] == "stop":
		delete(r.w.active, args[1])
	case name == "systemd-run":
		for _, a := range args {
			if unit, ok := strings.CutPrefix(a, "--unit="); ok {
				r.w.started = append(r.w.started, unit)
			}
		}
	}
	return nil, nil
}

// handoverRouter replaces what the handover reaches systemd and the install
// script through, and leaves a takeover record with two packages to remove.
func handoverRouter(t *testing.T, w *handoverWorld) *globals {
	t.Helper()
	sc, run, script := handoverSystemctl, handoverRunner, handoverScript
	t.Cleanup(func() { handoverSystemctl, handoverRunner, handoverScript = sc, run, script })
	handoverSystemctl, handoverRunner = worldSystemctl{w}, worldRunner{w}
	handoverScript = func(_ context.Context, _, _ io.Writer, env []string, _ ...string) error {
		w.scripts = append(w.scripts, env)
		return nil
	}
	dir := t.TempDir()
	rec := install.TakeoverRecord{Managers: []string{"NetworkManager"}, Remove: []string{"network-manager", "nm-tools"}}
	if err := install.SaveTakeoverRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	return &globals{configDir: dir}
}

func handoverCmd() (*cobra.Command, *bytes.Buffer) {
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetContext(context.Background())
	return cmd, &out
}

const (
	revertTimer   = install.RevertTimerUnit + ".timer"
	waitingLine   = "a handover is waiting to be confirmed; nothing was removed"
	underwayLine  = "a revert is under way: the previous network manager is coming back; nothing was removed"
	switchingLine = "the switch to networkd is still running; nothing was removed\nonce it ends, `ostiole host` says whether a handover is waiting"
)

// The packages of a replaced manager stay while its revert is armed, since
// the timer is about to put that manager back.
func TestInstallHandoverLeavesPackagesWhileARevertIsArmed(t *testing.T) {
	for _, c := range []struct {
		unit string
		// line is what it says, and confirm whether it points at the confirm:
		// a revert that is running leaves nothing to confirm, and a switch that
		// is running may arm no timer (--confirm-window 0).
		line    string
		confirm bool
	}{
		{revertTimer, waitingLine, true},
		{install.RevertTimerUnit + ".service", underwayLine, false},
		{install.RevertNowUnit + ".service", underwayLine, false},
		{install.TakeoverUnit + ".service", switchingLine, false},
	} {
		t.Run(c.unit, func(t *testing.T) {
			w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true, c.unit: true}}
			g := handoverRouter(t, w)
			cmd, out := handoverCmd()
			if err := installHandover(cmd, g, nil); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), c.line) || strings.Contains(out.String(), "--confirm") != c.confirm {
				t.Errorf("output = %q, want %q and a confirm pointer: %v", out, c.line, c.confirm)
			}
			if c.line != waitingLine && strings.Contains(out.String(), waitingLine) {
				t.Errorf("output = %q", out)
			}
			if len(w.started) != 0 || len(w.scripts) != 0 {
				t.Errorf("started %v and ran %d scripts while a revert was in flight", w.started, len(w.scripts))
			}
		})
	}
}

// With networkd stopped under an armed revert there is nothing to confirm, so
// the install says the timer puts the previous manager back and points at no
// confirm.
func TestInstallHandoverSaysNothingIsToConfirmWhileNetworkdIsStopped(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{revertTimer: true}}
	g := handoverRouter(t, w)
	cmd, out := handoverCmd()
	if err := installHandover(cmd, g, nil); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "a revert timer is armed while systemd-networkd is stopped; nothing was removed") ||
		!strings.Contains(text, "the previous network manager comes back when the timer fires") {
		t.Errorf("output = %q", text)
	}
	if strings.Contains(text, "--confirm") || strings.Contains(text, waitingLine) {
		t.Errorf("output = %q, which points at a confirm", text)
	}
	if len(w.started) != 0 || len(w.scripts) != 0 {
		t.Errorf("started %v and ran %d scripts while a revert was armed", w.started, len(w.scripts))
	}
}

func TestInstallHandoverKeepsWhatItWasToldToRemoveWhileWaiting(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true, revertTimer: true}}
	g := handoverRouter(t, w)
	cmd, _ := handoverCmd()
	if err := installHandover(cmd, g, []string{"ifupdown"}); err != nil {
		t.Fatal(err)
	}
	rec, err := install.LoadTakeoverRecord(g.configDir)
	if err != nil || rec == nil || len(rec.Remove) != 1 || rec.Remove[0] != "ifupdown" {
		t.Errorf("record = %+v, %v; a confirm from another session would not find the list", rec, err)
	}
}

// Once nothing is armed and networkd holds the network, the install goes
// on to the removal, in the finish unit.
func TestInstallHandoverFinishesWhenNothingIsArmed(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
	g := handoverRouter(t, w)
	cmd, out := handoverCmd()
	if err := installHandover(cmd, g, nil); err != nil {
		t.Fatal(err)
	}
	if len(w.started) != 1 || w.started[0] != install.FinishUnit {
		t.Errorf("started %v, want the finish unit; output %q", w.started, out)
	}
	if strings.Contains(out.String(), waitingLine) {
		t.Errorf("output = %q", out)
	}
}

func TestFinishHandoverRefusesWhileARevertIsArmedAndPassesAfterAConfirm(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true, revertTimer: true}}
	g := handoverRouter(t, w)
	cmd, out := handoverCmd()

	if err := finishHandover(cmd.Context(), g, out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), waitingLine) || len(w.started) != 0 {
		t.Errorf("armed: output %q, started %v", out, w.started)
	}

	// What `takeover --network --confirm` does before it finishes.
	if !install.CancelNetworkRevert(cmd.Context(), handoverRunner) {
		t.Fatal("the timer was not armed")
	}
	out.Reset()
	if err := finishHandover(cmd.Context(), g, out); err != nil {
		t.Fatal(err)
	}
	if len(w.started) != 1 || w.started[0] != install.FinishUnit || strings.Contains(out.String(), waitingLine) {
		t.Errorf("confirmed: output %q, started %v", out, w.started)
	}
}

// With the revert running, the install's removal says it is under way
// instead of asking for a confirm.
func TestFinishHandoverSaysARevertIsUnderWay(t *testing.T) {
	for _, unit := range []string{install.RevertTimerUnit + ".service", install.RevertNowUnit + ".service"} {
		t.Run(unit, func(t *testing.T) {
			w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true, unit: true}}
			g := handoverRouter(t, w)
			cmd, out := handoverCmd()
			if err := finishHandover(cmd.Context(), g, out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), underwayLine) || strings.Contains(out.String(), "--confirm") || len(w.started) != 0 {
				t.Errorf("output %q, started %v", out, w.started)
			}
		})
	}
}

// The finish unit is the last gate: a confirm that lost a race with the
// timer starts it while the revert runs, and it removes nothing.
func TestFinishInstallRemovesNothingUnlessTheHandoverHolds(t *testing.T) {
	for _, c := range []struct {
		name   string
		active map[string]bool
		want   string
	}{
		{"the revert's service is running", map[string]bool{install.NetworkdUnit: true, install.RevertTimerUnit + ".service": true}, "waiting to be confirmed"},
		{"the timer is armed", map[string]bool{install.NetworkdUnit: true, revertTimer: true}, "waiting to be confirmed"},
		{"networkd is not in charge", map[string]bool{"NetworkManager.service": true}, "does not have the network"},
		{"the manager is back beside networkd", map[string]bool{install.NetworkdUnit: true, "NetworkManager.service": true}, "does not have the network"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &handoverWorld{active: c.active}
			g := handoverRouter(t, w)
			cmd, _ := handoverCmd()
			err := finishInstall(cmd, g)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want one saying %q", err, c.want)
			}
			if len(w.scripts) != 0 {
				t.Errorf("the removal ran: %v", w.scripts)
			}
			if rec, _ := install.LoadTakeoverRecord(g.configDir); rec == nil || len(rec.Remove) != 2 {
				t.Errorf("record = %+v, want the list kept for a later finish", rec)
			}
		})
	}
}

func TestFinishInstallRemovesWhenTheHandoverHolds(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
	g := handoverRouter(t, w)
	cmd, _ := handoverCmd()
	if err := finishInstall(cmd, g); err != nil {
		t.Fatal(err)
	}
	if len(w.scripts) != 1 || w.scripts[0][0] != "OSTIOLE_REMOVE=network-manager nm-tools" {
		t.Errorf("scripts = %v", w.scripts)
	}
	if rec, _ := install.LoadTakeoverRecord(g.configDir); rec == nil || len(rec.Remove) != 0 {
		t.Errorf("record = %+v, want the list cleared", rec)
	}
}

func TestConfirmHandoverAfterDroppedTimer(t *testing.T) {
	t.Run("networkd holds the network", func(t *testing.T) {
		asTerminal(t, false)
		w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
		g := handoverRouter(t, w)
		cmd, out := handoverCmd()
		if err := confirmHandover(cmd, g); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		if !strings.Contains(text, "no revert timer was armed") || !strings.Contains(text, "handover is kept") {
			t.Errorf("output = %q, want kept-handover line", text)
		}
		if !strings.Contains(text, "web UI") {
			t.Errorf("output = %q, want setup closing", text)
		}
		if len(w.started) != 1 || w.started[0] != install.FinishUnit {
			t.Errorf("started %v, want %s", w.started, install.FinishUnit)
		}
	})

	t.Run("old manager running again", func(t *testing.T) {
		asTerminal(t, false)
		w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true, "NetworkManager.service": true}}
		g := handoverRouter(t, w)
		cmd, out := handoverCmd()
		if err := confirmHandover(cmd, g); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		if !strings.Contains(text, "NetworkManager") || !strings.Contains(text, "network-manager nm-tools stays") {
			t.Errorf("output = %q, want stays message", text)
		}
		if strings.Contains(text, "web UI") {
			t.Errorf("output = %q, must not print setup closing", text)
		}
		if len(w.started) != 0 {
			t.Errorf("started %v, want nothing started", w.started)
		}
	})

	t.Run("networkd stopped", func(t *testing.T) {
		asTerminal(t, false)
		w := &handoverWorld{active: map[string]bool{}}
		g := handoverRouter(t, w)
		cmd, out := handoverCmd()
		if err := confirmHandover(cmd, g); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		if !strings.Contains(text, "systemd-networkd does not have the network, so network-manager nm-tools stays") {
			t.Errorf("output = %q, want stays message", text)
		}
		if len(w.started) != 0 {
			t.Errorf("started %v, want nothing started", w.started)
		}
	})

	t.Run("empty remove list", func(t *testing.T) {
		asTerminal(t, false)
		w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
		g := handoverRouter(t, w)
		if err := install.SaveTakeoverRecord(g.configDir, install.TakeoverRecord{Managers: []string{"NetworkManager"}}); err != nil {
			t.Fatal(err)
		}
		cmd, out := handoverCmd()
		if err := confirmHandover(cmd, g); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "no revert timer was armed; nothing to confirm") {
			t.Errorf("output = %q, want nothing to confirm", out)
		}
		if len(w.started) != 0 {
			t.Errorf("started %v, want nothing started", w.started)
		}
	})
}

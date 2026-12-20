package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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

type ifupSystemctl struct {
	enabled map[string]string
	active  map[string]string
}

func (s ifupSystemctl) Run(_ context.Context, args ...string) (string, error) {
	switch {
	case len(args) > 3 && args[0] == "list-unit-files":
		var lines []string
		for _, u := range args[3:] {
			if v, ok := s.enabled[u]; ok {
				lines = append(lines, u+" "+v+" enabled")
			}
		}
		if len(lines) == 0 {
			return "", errors.New("exit status 1")
		}
		return strings.Join(lines, "\n"), nil
	case len(args) == 2 && args[0] == "cat":
		switch s.enabled[args[1]] {
		case "":
			return "", os.ErrNotExist
		case "masked":
			return "# Unit " + args[1] + " is masked.", nil
		default:
			return "[Unit]", nil
		}
	case len(args) > 2 && args[0] == "is-active":
		var lines []string
		for _, u := range args[1:] {
			if v, ok := s.active[u]; ok {
				lines = append(lines, v)
			} else {
				lines = append(lines, "inactive")
			}
		}
		return strings.Join(lines, "\n"), nil
	case len(args) == 2 && args[0] == "is-active":
		if v, ok := s.active[args[1]]; ok {
			return v, nil
		}
		return "inactive", nil
	}
	return "", nil
}

func TestTakeoverRevertWindowIfupdown(t *testing.T) {
	savedState, savedDir := install.IfupStateFile, install.Ifupdown2Dir
	t.Cleanup(func() {
		install.IfupStateFile = savedState
		install.Ifupdown2Dir = savedDir
	})

	const asked = 3 * time.Minute
	missingDir := filepath.Join(t.TempDir(), "no-ifupdown2")
	install.Ifupdown2Dir = missingDir

	install.IfupStateFile = filepath.Join(t.TempDir(), "missing-ifstate")
	if got := takeoverRevertWindow(asked, []string{install.IfupManager}, nil); got != 0 {
		t.Errorf("missing ifstate window = %s, want 0", got)
	}
	if reason := noTimerReason([]string{install.IfupManager}); !strings.Contains(reason, install.IfupStateFile) {
		t.Errorf("reason = %q, want ifstate path", reason)
	}
	if got := takeoverRevertWindow(asked, []string{"NetworkManager", install.IfupManager}, nil); got != asked {
		t.Errorf("mixed managers window = %s, want %s", got, asked)
	}

	loOnly := filepath.Join(t.TempDir(), "ifstate-lo")
	if err := os.WriteFile(loOnly, []byte("lo=lo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	install.IfupStateFile = loOnly
	if got := takeoverRevertWindow(asked, []string{install.IfupManager}, nil); got != 0 {
		t.Errorf("lo-only ifstate window = %s, want 0", got)
	}

	withLink := filepath.Join(t.TempDir(), "ifstate-link")
	if err := os.WriteFile(withLink, []byte("lo=lo\ndum0=dum0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	install.IfupStateFile = withLink
	if got := takeoverRevertWindow(asked, []string{install.IfupManager}, nil); got != asked {
		t.Errorf("plain ifupdown window = %s, want %s", got, asked)
	}

	install.Ifupdown2Dir = t.TempDir()
	if got := takeoverRevertWindow(asked, []string{install.IfupManager}, nil); got != 0 {
		t.Errorf("ifupdown2 window = %s, want 0", got)
	}
	if got := takeoverRevertWindow(asked, []string{install.IfupManager}, []string{"05-eth0.network"}); got != 0 {
		t.Errorf("ifupdown2 with foreign unit window = %s, want 0 (manual revert stays manual)", got)
	}
	if reason := noTimerReason([]string{install.IfupManager}); !strings.Contains(reason, "ifupdown2") {
		t.Errorf("reason = %q, want ifupdown2", reason)
	}
}

func TestCheckPurgeManualRevertRefusesMaskedIfupdown(t *testing.T) {
	savedUnits, savedState, savedDir, savedIfaces := install.SystemUnitDirs, install.IfupStateFile, install.Ifupdown2Dir, install.IfupInterfacesFile
	t.Cleanup(func() {
		install.SystemUnitDirs = savedUnits
		install.IfupStateFile = savedState
		install.Ifupdown2Dir = savedDir
		install.IfupInterfacesFile = savedIfaces
	})

	vendorDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vendorDir, "networking.service"), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	install.SystemUnitDirs = []string{vendorDir}
	install.IfupStateFile = filepath.Join(t.TempDir(), "missing-ifstate")
	install.Ifupdown2Dir = filepath.Join(t.TempDir(), "no-ifupdown2")
	ifacesFile := filepath.Join(t.TempDir(), "interfaces")
	if err := os.WriteFile(ifacesFile, []byte("auto dum0\nallow-hotplug vc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	install.IfupInterfacesFile = ifacesFile

	cfgDir := t.TempDir()
	if err := install.SaveTakeoverRecord(cfgDir, install.TakeoverRecord{Managers: []string{install.IfupManager}}); err != nil {
		t.Fatal(err)
	}

	t.Run("refuses when networking is masked after reboot", func(t *testing.T) {
		var out bytes.Buffer
		sc := ifupSystemctl{
			enabled: map[string]string{"networking.service": "masked"},
			active:  map[string]string{"networking.service": "inactive"},
		}
		err := checkPurgeManualRevert(t.Context(), sc, cfgDir, &out)
		if err == nil || !strings.Contains(err.Error(), "refusing to purge") || !strings.Contains(err.Error(), "run the command above first") {
			t.Fatalf("err = %v, want purge refusal referencing command above", err)
		}
		if !strings.Contains(out.String(), "systemd-run --unit=ifupdown-restore") || !strings.Contains(out.String(), "dev dum0") {
			t.Errorf("output = %q, want detached command with dum0", out.String())
		}
	})

	t.Run("refusal references console steps when no single command was printed", func(t *testing.T) {
		noStanzaFile := filepath.Join(t.TempDir(), "interfaces")
		if err := os.WriteFile(noStanzaFile, []byte("auto lo\niface opt0 inet manual\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		prevIfaces := install.IfupInterfacesFile
		install.IfupInterfacesFile = noStanzaFile
		t.Cleanup(func() { install.IfupInterfacesFile = prevIfaces })

		var out bytes.Buffer
		sc := ifupSystemctl{
			enabled: map[string]string{"networking.service": "masked"},
			active:  map[string]string{"networking.service": "inactive"},
		}
		err := checkPurgeManualRevert(t.Context(), sc, cfgDir, &out)
		if err == nil || !strings.Contains(err.Error(), "refusing to purge") {
			t.Fatalf("err = %v, want purge refusal", err)
		}
		if !strings.Contains(err.Error(), "run the steps above from the local console first") {
			t.Errorf("err = %v, want reference to console steps", err)
		}
		if strings.Contains(err.Error(), "run the command above") {
			t.Errorf("err = %v, should not reference a single command", err)
		}
		if !strings.Contains(out.String(), "no auto or allow-hotplug interfaces found") {
			t.Errorf("output = %q, want no auto or allow-hotplug lead-in", out.String())
		}
	})

	t.Run("refuses when networking is unmasked but inactive after reboot", func(t *testing.T) {
		var out bytes.Buffer
		sc := ifupSystemctl{
			enabled: map[string]string{"networking.service": "enabled"},
			active:  map[string]string{"networking.service": "inactive"},
		}
		err := checkPurgeManualRevert(t.Context(), sc, cfgDir, &out)
		if err == nil || !strings.Contains(err.Error(), "refusing to purge") {
			t.Fatalf("err = %v, want purge refusal for unmasked inactive unit", err)
		}
	})

	for _, active := range []string{"active", "failed"} {
		t.Run("allows purge when networking is unmasked and "+active, func(t *testing.T) {
			var out bytes.Buffer
			sc := ifupSystemctl{
				enabled: map[string]string{"networking.service": "enabled"},
				active:  map[string]string{"networking.service": active},
			}
			if err := checkPurgeManualRevert(t.Context(), sc, cfgDir, &out); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if out.Len() != 0 {
				t.Errorf("unexpected output: %q", out.String())
			}
		})
	}

	t.Run("allows purge when ifupdown package is already gone", func(t *testing.T) {
		install.SystemUnitDirs = []string{t.TempDir()}
		var out bytes.Buffer
		sc := ifupSystemctl{
			enabled: map[string]string{"networking.service": "masked"},
			active:  map[string]string{"networking.service": "inactive"},
		}
		if err := checkPurgeManualRevert(t.Context(), sc, cfgDir, &out); err != nil {
			t.Fatalf("unexpected error when unit is gone: %v", err)
		}
	})
}

func TestCarryOverMaskedManagers(t *testing.T) {
	savedUnits := install.SystemUnitDirs
	t.Cleanup(func() { install.SystemUnitDirs = savedUnits })

	vendorDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vendorDir, "networking.service"), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	install.SystemUnitDirs = []string{vendorDir}

	t.Run("keeps masked restorable manager on rerun without duplicates", func(t *testing.T) {
		sc := ifupSystemctl{
			enabled: map[string]string{
				"networking.service":     "masked",
				"NetworkManager.service": "enabled",
			},
		}
		got := carryOverMaskedManagers(t.Context(), sc, nil, []string{install.IfupManager, "NetworkManager"})
		if !slices.Equal(got, []string{install.IfupManager}) {
			t.Errorf("carryOverMaskedManagers = %v, want [networking]", got)
		}
		got = carryOverMaskedManagers(t.Context(), sc, []string{install.IfupManager}, []string{install.IfupManager})
		if !slices.Equal(got, []string{install.IfupManager}) {
			t.Errorf("carryOverMaskedManagers(dup) = %v, want [networking]", got)
		}
	})

	t.Run("drops purged masked manager with no vendor unit", func(t *testing.T) {
		install.SystemUnitDirs = []string{t.TempDir()}
		sc := ifupSystemctl{
			enabled: map[string]string{"networking.service": "masked"},
		}
		if got := carryOverMaskedManagers(t.Context(), sc, nil, []string{install.IfupManager}); len(got) != 0 {
			t.Errorf("carryOverMaskedManagers(purged) = %v, want empty", got)
		}
	})
}

func TestInstallHandoverAndConfirmWithNonAutoRevertibleIfupdown(t *testing.T) {
	savedState, savedDir := install.IfupStateFile, install.Ifupdown2Dir
	t.Cleanup(func() {
		install.IfupStateFile = savedState
		install.Ifupdown2Dir = savedDir
	})

	for _, c := range []struct {
		name       string
		ifupdown2  bool
		wantReason string
	}{
		{"ifupdown2", true, "ifupdown2 has no automatic revert"},
		{"no ifstate", false, "networking has no active"},
	} {
		t.Run(c.name, func(t *testing.T) {
			asTerminal(t, false)
			install.IfupStateFile = filepath.Join(t.TempDir(), "missing-ifstate")
			if c.ifupdown2 {
				install.Ifupdown2Dir = t.TempDir()
			} else {
				install.Ifupdown2Dir = filepath.Join(t.TempDir(), "no-ifupdown2")
			}
			w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
			g := handoverRouter(t, w)
			rec := install.TakeoverRecord{Managers: []string{install.IfupManager}, Remove: []string{"ifupdown2"}}
			if err := install.SaveTakeoverRecord(g.configDir, rec); err != nil {
				t.Fatal(err)
			}

			var settleOut bytes.Buffer
			if err := settleInstallHandover(t.Context(), g, &settleOut, true, nil); err != nil {
				t.Fatal(err)
			}
			if len(w.started) != 0 {
				t.Errorf("install finished without confirm: started %v", w.started)
			}
			if !strings.Contains(settleOut.String(), "ifupdown2 stays until `ostiole takeover --network --confirm` runs") {
				t.Errorf("settle output = %q", settleOut.String())
			}
			if gotRec, _ := install.LoadTakeoverRecord(g.configDir); gotRec == nil || !slices.Equal(gotRec.Remove, []string{"ifupdown2"}) {
				t.Errorf("record = %+v, want Remove kept pending", gotRec)
			}

			cmd, confirmOut := handoverCmd()
			if err := confirmHandover(cmd, g); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(confirmOut.String(), c.wantReason) || strings.Contains(confirmOut.String(), "a reboot or a stop dropped it") {
				t.Errorf("confirm output = %q, want %q", confirmOut.String(), c.wantReason)
			}
			if len(w.started) != 1 || w.started[0] != install.FinishUnit {
				t.Errorf("started = %v, want [%s]", w.started, install.FinishUnit)
			}
		})
	}
}

func TestPurgeRouterRefusesBeforeAnySideEffect(t *testing.T) {
	savedUnits, savedState, savedDir, savedIfaces := install.SystemUnitDirs, install.IfupStateFile, install.Ifupdown2Dir, install.IfupInterfacesFile
	savedSC, savedRun, savedTS, savedUninstall := handoverSystemctl, handoverRunner, purgeTailscale, uninstallHost
	t.Cleanup(func() {
		install.SystemUnitDirs = savedUnits
		install.IfupStateFile = savedState
		install.Ifupdown2Dir = savedDir
		install.IfupInterfacesFile = savedIfaces
		handoverSystemctl = savedSC
		handoverRunner = savedRun
		purgeTailscale = savedTS
		uninstallHost = savedUninstall
	})

	vendorDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vendorDir, "networking.service"), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	install.SystemUnitDirs = []string{vendorDir}
	install.IfupStateFile = filepath.Join(t.TempDir(), "missing-ifstate")
	install.Ifupdown2Dir = filepath.Join(t.TempDir(), "no-ifupdown2")
	ifacesFile := filepath.Join(t.TempDir(), "interfaces")
	if err := os.WriteFile(ifacesFile, []byte("auto dum0\nallow-hotplug vc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	install.IfupInterfacesFile = ifacesFile

	cfgDir := t.TempDir()
	if err := install.SaveTakeoverRecord(cfgDir, install.TakeoverRecord{Managers: []string{install.IfupManager}}); err != nil {
		t.Fatal(err)
	}

	handoverSystemctl = ifupSystemctl{
		enabled: map[string]string{"networking.service": "masked"},
		active:  map[string]string{"networking.service": "inactive"},
	}
	w := &handoverWorld{}
	handoverRunner = worldRunner{w}

	tailscaleCalled, uninstallCalled := false, false
	purgeTailscale = func(context.Context, io.Writer, io.Writer) error {
		tailscaleCalled = true
		return nil
	}
	uninstallHost = func(context.Context, install.Systemctl, install.Runner, install.Layout, install.UninstallOptions, *slog.Logger) error {
		uninstallCalled = true
		return nil
	}

	var out, errOut bytes.Buffer
	lay := install.Layout{ConfigDir: cfgDir, UnitDir: t.TempDir()}
	err := purgeRouter(t.Context(), &globals{configDir: cfgDir}, lay, install.UninstallOptions{Purge: true}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "refusing to purge") {
		t.Fatalf("err = %v, want purge refusal", err)
	}
	if tailscaleCalled || uninstallCalled || len(w.started) != 0 {
		t.Errorf("side effects ran: tailscale=%v uninstall=%v started=%v", tailscaleCalled, uninstallCalled, w.started)
	}
	if _, statErr := os.Stat(filepath.Join(cfgDir, install.TakeoverRecordFile)); statErr != nil {
		t.Errorf("takeover record was removed on refused purge: %v", statErr)
	}
	if !strings.Contains(out.String(), "systemd-run --unit=ifupdown-restore") || !strings.Contains(out.String(), "restart-hotplug") {
		t.Errorf("output = %q, want detached command with restart-hotplug", out.String())
	}
}

func TestForegroundRevertCaseBCancelsTimerAndPrintsCommand(t *testing.T) {
	savedUnits, savedState, savedDir, savedIfaces := install.SystemUnitDirs, install.IfupStateFile, install.Ifupdown2Dir, install.IfupInterfacesFile
	savedSC, savedRun := handoverSystemctl, handoverRunner
	t.Cleanup(func() {
		install.SystemUnitDirs = savedUnits
		install.IfupStateFile = savedState
		install.Ifupdown2Dir = savedDir
		install.IfupInterfacesFile = savedIfaces
		handoverSystemctl = savedSC
		handoverRunner = savedRun
	})

	vendorDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vendorDir, "networking.service"), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	install.SystemUnitDirs = []string{vendorDir}
	install.IfupStateFile = filepath.Join(t.TempDir(), "missing-ifstate")
	install.Ifupdown2Dir = filepath.Join(t.TempDir(), "no-ifupdown2")
	ifacesFile := filepath.Join(t.TempDir(), "interfaces")
	if err := os.WriteFile(ifacesFile, []byte("auto dum0\nallow-hotplug vc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	install.IfupInterfacesFile = ifacesFile

	cfgDir := t.TempDir()
	if err := install.SaveTakeoverRecord(cfgDir, install.TakeoverRecord{Managers: []string{install.IfupManager, "cockpit.socket"}}); err != nil {
		t.Fatal(err)
	}

	handoverSystemctl = ifupSystemctl{
		enabled: map[string]string{
			"networking.service": "masked",
			"cockpit.socket":     "masked",
		},
		active: map[string]string{"networking.service": "inactive"},
	}
	w := &handoverWorld{active: map[string]bool{revertTimer: true}}
	handoverRunner = worldRunner{w}

	cmd, out := handoverCmd()
	if err := networkTakeover(cmd, &globals{configDir: cfgDir}, networkTakeoverOptions{revert: true}); err != nil {
		t.Fatal(err)
	}
	if w.active[revertTimer] {
		t.Error("revert timer was not cancelled in Case B")
	}
	if len(w.started) != 0 {
		t.Errorf("Case B detached unexpectedly: %v", w.started)
	}
	text := out.String()
	for _, want := range []string{
		"cannot revert networking.service automatically",
		"systemd-run --unit=ifupdown-restore",
		"dev dum0",
		"restart-hotplug",
		"systemctl start --no-block \"ifup@vc.service\"",
		"cockpit.socket stays masked",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output = %q, missing %q", text, want)
		}
	}
}

func TestForegroundRevertCaseCAlreadyRestoredMessage(t *testing.T) {
	savedState, savedDir := install.IfupStateFile, install.Ifupdown2Dir
	savedSC, savedRun := handoverSystemctl, handoverRunner
	t.Cleanup(func() {
		install.IfupStateFile = savedState
		install.Ifupdown2Dir = savedDir
		handoverSystemctl = savedSC
		handoverRunner = savedRun
	})

	install.IfupStateFile = filepath.Join(t.TempDir(), "missing-ifstate")
	install.Ifupdown2Dir = filepath.Join(t.TempDir(), "no-ifupdown2")

	cfgDir := t.TempDir()
	if err := install.SaveTakeoverRecord(cfgDir, install.TakeoverRecord{Managers: []string{install.IfupManager}}); err != nil {
		t.Fatal(err)
	}

	handoverSystemctl = ifupSystemctl{
		enabled: map[string]string{"networking.service": "enabled"},
		active:  map[string]string{"networking.service": "active"},
	}
	w := &handoverWorld{}
	handoverRunner = worldRunner{w}

	cmd, out := handoverCmd()
	if err := networkTakeover(cmd, &globals{configDir: cfgDir}, networkTakeoverOptions{revert: true}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "networking was already restored") {
		t.Errorf("output = %q, want already-restored message", text)
	}
	if strings.Contains(text, "reverted:") || strings.Contains(text, "systemd-networkd stopped") {
		t.Errorf("output = %q, must not say networking was reverted", text)
	}
}

func TestSaveTakeoverRecordCarriesOverMaskedManagers(t *testing.T) {
	savedUnits := install.SystemUnitDirs
	t.Cleanup(func() { install.SystemUnitDirs = savedUnits })

	vendorDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vendorDir, "networking.service"), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	install.SystemUnitDirs = []string{vendorDir}

	cfgDir := t.TempDir()
	initial := install.TakeoverRecord{
		Managers: []string{install.IfupManager},
		Remove:   []string{"ifupdown"},
	}
	if err := install.SaveTakeoverRecord(cfgDir, initial); err != nil {
		t.Fatal(err)
	}
	sc := ifupSystemctl{
		enabled: map[string]string{"networking.service": "masked"},
	}
	if err := saveTakeoverRecord(t.Context(), sc, cfgDir, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	got, err := install.LoadTakeoverRecord(cfgDir)
	if err != nil || got == nil {
		t.Fatalf("LoadTakeoverRecord = %+v, %v", got, err)
	}
	if !slices.Equal(got.Managers, []string{install.IfupManager}) || !slices.Equal(got.Remove, []string{"ifupdown"}) {
		t.Errorf("saved record = %+v, want networking and ifupdown preserved", got)
	}
}

func TestInstallRerunAndMixedRecordKeepRemovePendingForIfupdown(t *testing.T) {
	savedState, savedDir := install.IfupStateFile, install.Ifupdown2Dir
	t.Cleanup(func() {
		install.IfupStateFile = savedState
		install.Ifupdown2Dir = savedDir
	})

	install.IfupStateFile = filepath.Join(t.TempDir(), "missing-ifstate")
	install.Ifupdown2Dir = t.TempDir()

	t.Run("install rerun keeps Remove pending until confirm", func(t *testing.T) {
		w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
		g := handoverRouter(t, w)
		rec := install.TakeoverRecord{Managers: []string{install.IfupManager}, Remove: []string{"ifupdown2"}}
		if err := install.SaveTakeoverRecord(g.configDir, rec); err != nil {
			t.Fatal(err)
		}
		cmd, out := handoverCmd()
		if err := installHandover(cmd, g, nil); err != nil {
			t.Fatal(err)
		}
		if len(w.started) != 0 {
			t.Errorf("install rerun started finish without confirm: %v", w.started)
		}
		if !strings.Contains(out.String(), "ifupdown2 stays until `ostiole takeover --network --confirm` runs") {
			t.Errorf("output = %q", out.String())
		}
		if gotRec, _ := install.LoadTakeoverRecord(g.configDir); gotRec == nil || !slices.Equal(gotRec.Remove, []string{"ifupdown2"}) {
			t.Errorf("record = %+v, want Remove kept pending", gotRec)
		}
	})

	t.Run("mixed record through keepHandover keeps Remove pending until confirm", func(t *testing.T) {
		w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true, revertTimer: true}}
		g := handoverRouter(t, w)
		rec := install.TakeoverRecord{
			Managers: []string{"NetworkManager", install.IfupManager},
			Remove:   []string{"network-manager", "ifupdown2"},
		}
		if err := install.SaveTakeoverRecord(g.configDir, rec); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := keepHandover(t.Context(), g, &out); err != nil {
			t.Fatal(err)
		}
		if w.active[revertTimer] {
			t.Error("keepHandover did not disarm the revert timer")
		}
		if len(w.started) != 0 {
			t.Errorf("keepHandover started finish without confirm: %v", w.started)
		}
		if !strings.Contains(out.String(), "network-manager ifupdown2 stays until `ostiole takeover --network --confirm` runs") {
			t.Errorf("output = %q", out.String())
		}
		if gotRec, _ := install.LoadTakeoverRecord(g.configDir); gotRec == nil || !slices.Equal(gotRec.Remove, []string{"network-manager", "ifupdown2"}) {
			t.Errorf("record = %+v, want Remove kept pending", gotRec)
		}
	})
}

func TestTakeoverDryRunReportsPendingHandoverRefusal(t *testing.T) {
	savedSC, savedRun := handoverSystemctl, handoverRunner
	t.Cleanup(func() {
		handoverSystemctl = savedSC
		handoverRunner = savedRun
	})

	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true, revertTimer: true}}
	handoverSystemctl = worldSystemctl{w}
	handoverRunner = worldRunner{w}

	cmd, out := handoverCmd()
	if err := networkTakeover(cmd, &globals{configDir: t.TempDir()}, networkTakeoverOptions{dryRun: true}); err != nil {
		t.Fatalf("dry-run returned error: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "would be refused:") || !strings.Contains(text, "waiting to be confirmed") {
		t.Errorf("output = %q, want refusal notice", text)
	}
	if !w.active[revertTimer] || len(w.started) != 0 {
		t.Errorf("dry-run changed state: timer=%v started=%v", w.active[revertTimer], w.started)
	}
}

type unmaskTrackingSystemctl struct {
	enabled    map[string]string
	active     map[string]string
	unmaskFail map[string]error
	unmasked   []string
}

func (s *unmaskTrackingSystemctl) Run(ctx context.Context, args ...string) (string, error) {
	if len(args) == 2 && args[0] == "unmask" {
		if err := s.unmaskFail[args[1]]; err != nil {
			return "permission denied", err
		}
		s.unmasked = append(s.unmasked, args[1])
		delete(s.enabled, args[1])
		return "", nil
	}
	return ifupSystemctl{enabled: s.enabled, active: s.active}.Run(ctx, args...)
}

func TestPurgeRouterUnmasksPurgedManagers(t *testing.T) {
	savedUnits, savedState, savedDir, savedIfaces, savedCloud := install.SystemUnitDirs, install.IfupStateFile, install.Ifupdown2Dir, install.IfupInterfacesFile, install.CloudInitDropIn
	savedSC, savedRun, savedTS, savedUninstall := handoverSystemctl, handoverRunner, purgeTailscale, uninstallHost
	savedShaper, savedPolicy, savedNft := clearShaper, clearPolicy, clearNft
	t.Cleanup(func() {
		install.SystemUnitDirs = savedUnits
		install.IfupStateFile = savedState
		install.Ifupdown2Dir = savedDir
		install.IfupInterfacesFile = savedIfaces
		install.CloudInitDropIn = savedCloud
		handoverSystemctl = savedSC
		handoverRunner = savedRun
		purgeTailscale = savedTS
		uninstallHost = savedUninstall
		clearShaper = savedShaper
		clearPolicy = savedPolicy
		clearNft = savedNft
	})

	purgeTailscale = func(context.Context, io.Writer, io.Writer) error { return nil }
	uninstallHost = func(context.Context, install.Systemctl, install.Runner, install.Layout, install.UninstallOptions, *slog.Logger) error {
		return nil
	}
	clearShaper = func(context.Context, *globals) error { return nil }
	clearPolicy = func() error { return nil }
	clearNft = func(context.Context, string) error { return nil }

	isolateHostPaths := func(t *testing.T) {
		t.Helper()
		dir := t.TempDir()
		install.SystemUnitDirs = []string{t.TempDir()}
		install.IfupStateFile = filepath.Join(dir, "missing-ifstate")
		install.Ifupdown2Dir = filepath.Join(dir, "no-ifupdown2")
		install.IfupInterfacesFile = filepath.Join(dir, "missing-interfaces")
		install.CloudInitDropIn = filepath.Join(dir, "cloud-init.cfg")
	}

	t.Run("purged NetworkManager is unmasked while installed cockpit stays masked", func(t *testing.T) {
		isolateHostPaths(t)
		vendorDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(vendorDir, "cockpit.socket"), []byte("[Socket]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		install.SystemUnitDirs = []string{vendorDir}

		cfgDir := t.TempDir()
		rec := install.TakeoverRecord{Managers: []string{"NetworkManager", "NetworkManager-wait-online", "cockpit.socket"}}
		if err := install.SaveTakeoverRecord(cfgDir, rec); err != nil {
			t.Fatal(err)
		}
		sc := &unmaskTrackingSystemctl{
			enabled: map[string]string{
				"NetworkManager.service":             "masked",
				"NetworkManager-wait-online.service": "masked",
				"cockpit.socket":                     "masked",
			},
		}
		handoverSystemctl = sc
		w := &handoverWorld{}
		handoverRunner = worldRunner{w}

		var out, errOut bytes.Buffer
		lay := install.Layout{ConfigDir: cfgDir, UnitDir: t.TempDir()}
		g := &globals{configDir: cfgDir}
		if err := purgeRouter(t.Context(), g, lay, install.UninstallOptions{Purge: true}, &out, &errOut); err != nil {
			t.Fatalf("purgeRouter failed: %v", err)
		}
		if errOut.Len() != 0 {
			t.Errorf("errOut = %q, want empty", errOut.String())
		}
		wantUnmasked := []string{"NetworkManager.service", "NetworkManager-wait-online.service"}
		if !slices.Equal(sc.unmasked, wantUnmasked) {
			t.Errorf("unmasked = %v, want %v", sc.unmasked, wantUnmasked)
		}
		text := out.String()
		if !strings.Contains(text, "cockpit.socket stays masked") {
			t.Errorf("output = %q, want cockpit.socket stays masked", text)
		}
		if strings.Contains(text, "NetworkManager-wait-online.service stays masked") {
			t.Errorf("output = %q, should not report unmasked purged wait-online unit", text)
		}
	})

	t.Run("purged ifupdown unmasks networking template and wait-online", func(t *testing.T) {
		isolateHostPaths(t)

		cfgDir := t.TempDir()
		rec := install.TakeoverRecord{Managers: []string{install.IfupManager, "ifupdown-wait-online"}}
		if err := install.SaveTakeoverRecord(cfgDir, rec); err != nil {
			t.Fatal(err)
		}
		sc := &unmaskTrackingSystemctl{
			enabled: map[string]string{
				"networking.service":           "masked",
				"ifup@.service":                "masked",
				"ifupdown-wait-online.service": "masked",
			},
		}
		handoverSystemctl = sc
		w := &handoverWorld{}
		handoverRunner = worldRunner{w}

		var out, errOut bytes.Buffer
		lay := install.Layout{ConfigDir: cfgDir, UnitDir: t.TempDir()}
		g := &globals{configDir: cfgDir}
		if err := purgeRouter(t.Context(), g, lay, install.UninstallOptions{Purge: true}, &out, &errOut); err != nil {
			t.Fatalf("purgeRouter failed: %v", err)
		}
		if errOut.Len() != 0 {
			t.Errorf("errOut = %q, want empty", errOut.String())
		}
		wantUnmasked := []string{"networking.service", "ifup@.service", "ifupdown-wait-online.service"}
		if !slices.Equal(sc.unmasked, wantUnmasked) {
			t.Errorf("unmasked = %v, want %v", sc.unmasked, wantUnmasked)
		}
		if strings.Contains(out.String(), "stays masked") {
			t.Errorf("output = %q, want no stays-masked lines", out.String())
		}
	})

	t.Run("mixed restorable and purged managers reverts restorable and unmasks purged", func(t *testing.T) {
		isolateHostPaths(t)
		vendorDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(vendorDir, "NetworkManager.service"), []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		install.SystemUnitDirs = []string{vendorDir}

		cfgDir := t.TempDir()
		rec := install.TakeoverRecord{Managers: []string{"NetworkManager", install.IfupManager}}
		if err := install.SaveTakeoverRecord(cfgDir, rec); err != nil {
			t.Fatal(err)
		}
		sc := &unmaskTrackingSystemctl{
			enabled: map[string]string{
				"NetworkManager.service": "masked",
				"networking.service":     "masked",
				"ifup@.service":          "masked",
			},
		}
		handoverSystemctl = sc
		w := &handoverWorld{}
		handoverRunner = worldRunner{w}

		var out, errOut bytes.Buffer
		lay := install.Layout{ConfigDir: cfgDir, UnitDir: t.TempDir()}
		g := &globals{configDir: cfgDir}
		if err := purgeRouter(t.Context(), g, lay, install.UninstallOptions{Purge: true}, &out, &errOut); err != nil {
			t.Fatalf("purgeRouter failed: %v", err)
		}
		if errOut.Len() != 0 {
			t.Errorf("errOut = %q, want empty", errOut.String())
		}
		if !slices.Equal(w.started, []string{revertUnit}) {
			t.Errorf("started = %v, want [%s]", w.started, revertUnit)
		}
		wantUnmasked := []string{"networking.service", "ifup@.service"}
		if !slices.Equal(sc.unmasked, wantUnmasked) {
			t.Errorf("unmasked = %v, want %v", sc.unmasked, wantUnmasked)
		}
	})

	t.Run("leftover purged mask is unmasked even without takeover record", func(t *testing.T) {
		isolateHostPaths(t)

		cfgDir := t.TempDir()
		sc := &unmaskTrackingSystemctl{
			enabled: map[string]string{
				"NetworkManager.service": "masked",
			},
		}
		handoverSystemctl = sc
		w := &handoverWorld{}
		handoverRunner = worldRunner{w}

		var out, errOut bytes.Buffer
		lay := install.Layout{ConfigDir: cfgDir, UnitDir: t.TempDir()}
		g := &globals{configDir: cfgDir}
		if err := purgeRouter(t.Context(), g, lay, install.UninstallOptions{Purge: true}, &out, &errOut); err != nil {
			t.Fatalf("purgeRouter failed: %v", err)
		}
		if errOut.Len() != 0 {
			t.Errorf("errOut = %q, want empty", errOut.String())
		}
		if !slices.Equal(sc.unmasked, []string{"NetworkManager.service"}) {
			t.Errorf("unmasked = %v, want [NetworkManager.service]", sc.unmasked)
		}
	})

	t.Run("unmask failure warns on stderr without aborting purge", func(t *testing.T) {
		isolateHostPaths(t)

		cfgDir := t.TempDir()
		rec := install.TakeoverRecord{Managers: []string{"NetworkManager", "NetworkManager-wait-online"}}
		if err := install.SaveTakeoverRecord(cfgDir, rec); err != nil {
			t.Fatal(err)
		}
		sc := &unmaskTrackingSystemctl{
			enabled: map[string]string{
				"NetworkManager.service":             "masked",
				"NetworkManager-wait-online.service": "masked",
			},
			unmaskFail: map[string]error{
				"NetworkManager-wait-online.service": errors.New("exit status 1"),
			},
		}
		handoverSystemctl = sc
		w := &handoverWorld{}
		handoverRunner = worldRunner{w}

		var out, errOut bytes.Buffer
		lay := install.Layout{ConfigDir: cfgDir, UnitDir: t.TempDir()}
		g := &globals{configDir: cfgDir}
		if err := purgeRouter(t.Context(), g, lay, install.UninstallOptions{Purge: true}, &out, &errOut); err != nil {
			t.Fatalf("purgeRouter failed: %v", err)
		}
		if !slices.Equal(sc.unmasked, []string{"NetworkManager.service"}) {
			t.Errorf("unmasked = %v, want [NetworkManager.service]", sc.unmasked)
		}
		if !strings.Contains(errOut.String(), "warning: could not unmask purged network manager units") ||
			!strings.Contains(errOut.String(), "NetworkManager-wait-online.service") {
			t.Errorf("errOut = %q, want unmask warning", errOut.String())
		}
		if !strings.Contains(out.String(), "NetworkManager-wait-online.service stays masked") {
			t.Errorf("out = %q, want failed wait-online unit reported as staying masked", out.String())
		}
	})
}

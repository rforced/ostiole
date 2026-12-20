package cli

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/install"
	"ostiole/internal/network"
)

type fakeNetdCmd struct {
	calls []string
}

func (f *fakeNetdCmd) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	return nil, nil
}

func TestNetworkdNativeRevertInUnitRestoresForeignUnits(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
	g := handoverRouter(t, w)

	netDir := t.TempDir()
	backupDir := filepath.Join(g.configDir, install.NetworkdBackupDir)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "00-ostiole-eth0.network"), []byte("[Match]\nName=eth0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netDir, network.NetworkdCatchAll), []byte("[Match]\nName=*\n\n[Link]\nUnmanaged=yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "05-eth0.network"), []byte("[Match]\nName=eth0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "05-eth1.network"), []byte("[Match]\nName=eth1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := install.SaveTakeoverRecord(g.configDir, install.TakeoverRecord{
		ForeignUnits: []string{"05-eth0.network", "05-eth1.network"},
	}); err != nil {
		t.Fatal(err)
	}

	cmdMock := &fakeNetdCmd{}
	origDir, origCmd, origDiscover, origCloud := handoverNetworkdDir, handoverNetworkdCmd, handoverDiscover, install.CloudInitDropIn
	handoverNetworkdDir = netDir
	handoverNetworkdCmd = cmdMock
	install.CloudInitDropIn = filepath.Join(t.TempDir(), "cloud-init.cfg")
	handoverDiscover = func() ([]network.Link, error) {
		return []network.Link{
			{Name: "lo", Kind: "loopback"},
			{Name: "eth1", Kind: "physical"},
			{Name: "eth0", Kind: "physical"},
		}, nil
	}
	t.Cleanup(func() {
		handoverNetworkdDir = origDir
		handoverNetworkdCmd = origCmd
		handoverDiscover = origDiscover
		install.CloudInitDropIn = origCloud
	})

	cmd, _ := handoverCmd()
	if err := networkTakeover(cmd, g, networkTakeoverOptions{revert: true, inUnit: true}); err != nil {
		t.Fatalf("networkTakeover --revert --in-unit: %v", err)
	}
	for _, owned := range []string{"00-ostiole-eth0.network", network.NetworkdCatchAll} {
		if _, err := os.Lstat(filepath.Join(netDir, owned)); !os.IsNotExist(err) {
			t.Errorf("owned unit %s still present", owned)
		}
	}
	for _, restored := range []string{"05-eth0.network", "05-eth1.network"} {
		if _, err := os.Lstat(filepath.Join(netDir, restored)); err != nil {
			t.Errorf("foreign unit %s not restored: %v", restored, err)
		}
	}
	if rec, err := install.LoadTakeoverRecord(g.configDir); err != nil || rec != nil {
		t.Errorf("TakeoverRecord after networkd-native revert = %+v, %v, want nil", rec, err)
	}
	if !slices.Contains(cmdMock.calls, "networkctl reload") || !slices.Contains(cmdMock.calls, "networkctl reconfigure eth0 eth1") {
		t.Errorf("networkctl calls = %v", cmdMock.calls)
	}
}

func TestPurgeRouterRevertsForeignUnitsOnNetworkdNativeHost(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
	g := handoverRouter(t, w)
	backupDir := filepath.Join(g.configDir, install.NetworkdBackupDir)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "05-eth0.network"), []byte("[Match]\nName=eth0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := install.SaveTakeoverRecord(g.configDir, install.TakeoverRecord{
		ForeignUnits: []string{"05-eth0.network"},
	}); err != nil {
		t.Fatal(err)
	}

	origTS, origUn, origSh, origPol, origNft, origSysDirs := purgeTailscale, uninstallHost, clearShaper, clearPolicy, clearNft, install.SystemUnitDirs
	origCloud := install.CloudInitDropIn
	t.Cleanup(func() {
		purgeTailscale = origTS
		uninstallHost = origUn
		clearShaper = origSh
		clearPolicy = origPol
		clearNft = origNft
		install.SystemUnitDirs = origSysDirs
		install.CloudInitDropIn = origCloud
	})
	install.SystemUnitDirs = []string{t.TempDir()}
	install.CloudInitDropIn = filepath.Join(t.TempDir(), "cloud-init.cfg")
	purgeTailscale = func(context.Context, io.Writer, io.Writer) error { return nil }
	uninstallHost = func(context.Context, install.Systemctl, install.Runner, install.Layout, install.UninstallOptions, *slog.Logger) error {
		return nil
	}
	clearShaper = func(context.Context, *globals) error { return nil }
	clearPolicy = func() error { return nil }
	clearNft = func(context.Context, string) error { return nil }

	var out, errOut bytes.Buffer
	lay := install.Layout{ConfigDir: g.configDir, UnitDir: t.TempDir()}
	if err := purgeRouter(t.Context(), g, lay, install.UninstallOptions{Purge: true}, &out, &errOut); err != nil {
		t.Fatalf("purgeRouter: %v", err)
	}
	if !slices.Contains(w.started, revertUnit) {
		t.Errorf("started units = %v, want %s to restore backed-up foreign networkd units", w.started, revertUnit)
	}
	if !strings.Contains(out.String(), "restoring backed-up networkd units") {
		t.Errorf("output = %q, want restoring backed-up networkd units", out.String())
	}
}

func TestSettleInstallHandoverTreatsForeignUnitsAsRevertible(t *testing.T) {
	timerUnit := install.RevertTimerUnit + ".timer"
	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true, timerUnit: true}}
	g := handoverRouter(t, w)
	if err := install.SaveTakeoverRecord(g.configDir, install.TakeoverRecord{
		ForeignUnits: []string{"05-eth0.network"},
	}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := settleInstallHandover(t.Context(), g, &out, false, []string{"192.0.2.10/24"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "no revert timer was armed") {
		t.Errorf("output = %q, want armed revert notice", out.String())
	}
	if !strings.Contains(out.String(), "unless `ostiole takeover --network --confirm` runs") {
		t.Errorf("output = %q, want confirm reminder", out.String())
	}

	out.Reset()
	if err := settleInstallHandover(t.Context(), g, &out, true, nil); err != nil {
		t.Fatal(err)
	}
	if w.active[timerUnit] {
		t.Error("keepHandover did not disarm revert timer when addresses were kept")
	}
}

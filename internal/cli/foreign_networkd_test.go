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
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/store"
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

func TestPurgeRouterRestoresRemovedForeignUnits(t *testing.T) {
	setupPurgeMocks := func(t *testing.T, netDir string, uninst func() error) {
		t.Helper()
		origTS, origUn, origSh, origPol, origNft, origSysDirs := purgeTailscale, uninstallHost, clearShaper, clearPolicy, clearNft, install.SystemUnitDirs
		origCloud, origNetDir := install.CloudInitDropIn, handoverNetworkdDir
		t.Cleanup(func() {
			purgeTailscale = origTS
			uninstallHost = origUn
			clearShaper = origSh
			clearPolicy = origPol
			clearNft = origNft
			install.SystemUnitDirs = origSysDirs
			install.CloudInitDropIn = origCloud
			handoverNetworkdDir = origNetDir
		})
		handoverNetworkdDir = netDir
		install.SystemUnitDirs = []string{t.TempDir()}
		install.CloudInitDropIn = filepath.Join(t.TempDir(), "cloud-init.cfg")
		purgeTailscale = func(context.Context, io.Writer, io.Writer) error { return nil }
		uninstallHost = func(context.Context, install.Systemctl, install.Runner, install.Layout, install.UninstallOptions, *slog.Logger) error {
			if uninst != nil {
				return uninst()
			}
			return nil
		}
		clearShaper = func(context.Context, *globals) error { return nil }
		clearPolicy = func() error { return nil }
		clearNft = func(context.Context, string) error { return nil }
	}

	t.Run("restores removed file and does not overwrite existing or dangling symlink", func(t *testing.T) {
		w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
		g := handoverRouter(t, w)
		netDir := t.TempDir()
		removedDir := filepath.Join(g.configDir, install.NetworkdRemovedDir)
		if err := os.MkdirAll(removedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// 05-restored.network is not in netDir: must come back.
		if err := os.WriteFile(filepath.Join(removedDir, "05-restored.network"), []byte("# removed copy\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// 05-original.network already exists in netDir (e.g. restored by revert): must NOT be overwritten.
		if err := os.WriteFile(filepath.Join(netDir, "05-original.network"), []byte("# original from revert\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(removedDir, "05-original.network"), []byte("# later removed copy\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// 06-dangling.network is a dangling symlink already in netDir: os.Lstat sees it and skips.
		if err := os.Symlink("/nonexistent/keep.network", filepath.Join(netDir, "06-dangling.network")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(removedDir, "06-dangling.network"), []byte("# should not overwrite\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Stray invalid files in removedDir must not stop the purge or be copied back.
		for _, stray := range []string{"README.txt", ".keep", "00-ostiole-eth0.network"} {
			if err := os.WriteFile(filepath.Join(removedDir, stray), []byte("stray"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		setupPurgeMocks(t, netDir, nil)
		var out, errOut bytes.Buffer
		lay := install.Layout{ConfigDir: g.configDir, UnitDir: t.TempDir()}
		if err := purgeRouter(t.Context(), g, lay, install.UninstallOptions{Purge: true}, &out, &errOut); err != nil {
			t.Fatalf("purgeRouter: %v", err)
		}
		if raw, err := os.ReadFile(filepath.Join(netDir, "05-restored.network")); err != nil || string(raw) != "# removed copy\n" {
			t.Errorf("05-restored.network = %q, %v", string(raw), err)
		}
		if raw, err := os.ReadFile(filepath.Join(netDir, "05-original.network")); err != nil || string(raw) != "# original from revert\n" {
			t.Errorf("05-original.network overwritten: %q, %v", string(raw), err)
		}
		if target, err := os.Readlink(filepath.Join(netDir, "06-dangling.network")); err != nil || target != "/nonexistent/keep.network" {
			t.Errorf("06-dangling.network overwritten: %q, %v", target, err)
		}
		for _, stray := range []string{"README.txt", ".keep", "00-ostiole-eth0.network"} {
			if _, err := os.Lstat(filepath.Join(netDir, stray)); !os.IsNotExist(err) {
				t.Errorf("stray file %s was copied into netDir: %v", stray, err)
			}
		}
	})

	t.Run("put-back failure stops purge before uninstallHost and keeps copy", func(t *testing.T) {
		w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
		g := handoverRouter(t, w)
		// Place a regular file where handoverNetworkdDir should be so restore fails.
		blockingFile := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blockingFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		removedDir := filepath.Join(g.configDir, install.NetworkdRemovedDir)
		if err := os.MkdirAll(removedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(removedDir, "05-keep.network"), []byte("# keep me\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		uninstallRan := false
		setupPurgeMocks(t, blockingFile, func() error {
			uninstallRan = true
			return nil
		})
		var out, errOut bytes.Buffer
		lay := install.Layout{ConfigDir: g.configDir, UnitDir: t.TempDir()}
		if err := purgeRouter(t.Context(), g, lay, install.UninstallOptions{Purge: true}, &out, &errOut); err == nil {
			t.Fatal("purgeRouter succeeded when put-back failed")
		}
		if uninstallRan {
			t.Error("uninstallHost ran after put-back failure")
		}
		if raw, err := os.ReadFile(filepath.Join(removedDir, "05-keep.network")); err != nil || string(raw) != "# keep me\n" {
			t.Errorf("removed copy lost after failed purge: %q, %v", string(raw), err)
		}
	})
}

func TestRetakeoverAfterRemovalArmsNoTimer(t *testing.T) {
	w := &handoverWorld{active: map[string]bool{install.NetworkdUnit: true}}
	g := handoverRouter(t, w)
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth0", LANAddress: "192.0.2.10/24", WAN: "eth1"})
	if _, err := g.store().Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	netDir := t.TempDir()
	removedDir := filepath.Join(g.configDir, install.NetworkdRemovedDir)

	// Operator removes 05-eth0.network into networkd-removed (NOT networkd-backup).
	if err := os.WriteFile(filepath.Join(netDir, "05-eth0.network"), []byte("[Match]\nName=eth0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := install.RemoveForeignNetworkd(netDir, removedDir, "05-eth0.network"); err != nil {
		t.Fatalf("RemoveForeignNetworkd: %v", err)
	}

	origDir, origCmd, origDiscover, origCloud := handoverNetworkdDir, handoverNetworkdCmd, handoverDiscover, install.CloudInitDropIn
	handoverNetworkdDir = netDir
	handoverNetworkdCmd = &fakeNetdCmd{}
	install.CloudInitDropIn = filepath.Join(t.TempDir(), "cloud-init.cfg")
	handoverDiscover = func() ([]network.Link, error) {
		return []network.Link{{Name: "eth0", Kind: "ethernet", Addresses: []string{"192.0.2.10/24"}}}, nil
	}
	t.Cleanup(func() {
		handoverNetworkdDir = origDir
		handoverNetworkdCmd = origCmd
		handoverDiscover = origDiscover
		install.CloudInitDropIn = origCloud
	})

	cmd, out := handoverCmd()
	if err := networkTakeover(cmd, g, networkTakeoverOptions{dryRun: true, window: 3 * 60_000_000_000}); err != nil {
		t.Fatalf("networkTakeover dry-run: %v", err)
	}
	if strings.Contains(out.String(), "arm a timer") {
		t.Errorf("re-takeover after removal armed a timer:\n%s", out.String())
	}
}

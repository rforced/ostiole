package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/network"
)

type fakeIdler struct {
	idle   engine.Idle
	before func()
}

func (f *fakeIdler) WhileIdle(fn func() error) (engine.Idle, error) {
	if f.before != nil {
		f.before()
	}
	if f.idle != engine.IdleRan {
		return f.idle, nil
	}
	return engine.IdleRan, fn()
}

func writeFSFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// ownedHostDeps prepares a root, networkd-owned host with a temp FSRoot,
// the catch-all unit on disk, and settled lo/eth0 links.
func ownedHostDeps(t *testing.T) (Deps, *fakeUnits, *fakeCommands) {
	t.Helper()
	units := &fakeUnits{
		enabled: map[string]string{install.NetworkdUnit: "enabled"},
		active:  map[string]string{install.NetworkdUnit: "active"},
		known:   map[string]bool{install.NetworkdUnit: true},
	}
	d := testDeps(t, units)
	d.TableLoaded = func(context.Context) bool {
		t.Fatal("TableLoaded must not be called during RemoveForeignUnit")
		return true
	}
	d.DeviceState = func(string) (bool, bool, error) { return false, false, nil }
	if err := install.SaveTakeoverRecord(d.Dir, install.TakeoverRecord{Managers: []string{"NetworkManager"}}); err != nil {
		t.Fatal(err)
	}
	writeFSFile(t, d.FSRoot, "etc/systemd/network/"+network.NetworkdCatchAll, "[Match]\nName=*\n\n[Link]\nUnmanaged=yes\n")
	writeFSFile(t, d.FSRoot, "etc/systemd/network/00-ostiole-eth0.network", "[Match]\nName=eth0\n")
	writeFSFile(t, d.FSRoot, "sys/class/net/lo/ifindex", "1\n")
	writeFSFile(t, d.FSRoot, "sys/class/net/eth0/ifindex", "2\n")
	writeFSFile(t, d.FSRoot, "run/systemd/netif/links/1", "ADMIN_STATE=unmanaged\n")
	writeFSFile(t, d.FSRoot, "run/systemd/netif/links/2", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/00-ostiole-eth0.network\n")
	return d, units, d.Run.(*fakeCommands)
}

func assertUnitsReadOnly(t *testing.T, units *fakeUnits, cmds *fakeCommands) {
	t.Helper()
	if len(cmds.calls) != 0 {
		t.Errorf("Deps.Run called unexpectedly: %v", cmds.calls)
	}
	for _, call := range units.calls {
		verb, _, _ := strings.Cut(call, " ")
		switch verb {
		case "cat", "is-active", "is-enabled", "list-unit-files":
		default:
			t.Errorf("non-read systemctl call %q", call)
		}
	}
}

func TestRemoveForeignUnitTable(t *testing.T) {
	t.Parallel()

	t.Run("shadowed file moves and never talks to networkd", func(t *testing.T) {
		t.Parallel()
		d, units, cmds := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")

		out, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-eth0.network")
		if err != nil {
			t.Fatalf("RemoveForeignUnit: %v", err)
		}
		removedDir := filepath.Join(d.Dir, install.NetworkdRemovedDir)
		want := "Moved 05-eth0.network to " + removedDir + "."
		if out != want {
			t.Errorf("output = %q, want %q", out, want)
		}
		if _, err := os.Lstat(filepath.Join(d.FSRoot, "etc/systemd/network/05-eth0.network")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("source still exists: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(removedDir, "05-eth0.network")); err != nil {
			t.Errorf("moved copy missing: %v", err)
		}
		assertUnitsReadOnly(t, units, cmds)
	})

	t.Run("early file with no link moves and notes reload or restart", func(t *testing.T) {
		t.Parallel()
		d, units, cmds := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/00-early.network", "[Match]\nName=eth9\n")

		out, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "00-early.network")
		if err != nil {
			t.Fatalf("RemoveForeignUnit: %v", err)
		}
		if !strings.Contains(out, "networkd forgets it at its next reload or restart.") {
			t.Errorf("output = %q, want reload/restart note", out)
		}
		if strings.Contains(strings.ToLower(out), "apply") {
			t.Errorf("output = %q, must not advise applying", out)
		}
		assertUnitsReadOnly(t, units, cmds)
	})

	t.Run("early file is kept while a configured link follows none", func(t *testing.T) {
		t.Parallel()
		d, units, cmds := ownedHostDeps(t)
		d.DeviceState = func(name string) (bool, bool, error) { return name == "eth0", true, nil }
		writeFSFile(t, d.FSRoot, "etc/systemd/network/00-early.network", "[Match]\nName=eth0\n\n[Link]\nUnmanaged=yes\n")
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-late.network", "[Match]\nName=eth9\n")
		writeFSFile(t, d.FSRoot, "run/systemd/netif/links/2", "ADMIN_STATE=unmanaged\n")

		_, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "00-early.network")
		if !errors.Is(err, ErrUnitHeld) || !strings.HasPrefix(err.Error(), "eth0 is in the configuration, but systemd-networkd does not manage it, so removing 00-early.network can change its addresses.") {
			t.Errorf("err = %v", err)
		}
		if _, err := os.Lstat(filepath.Join(d.FSRoot, "etc/systemd/network/00-early.network")); err != nil {
			t.Errorf("the refused file is gone: %v", err)
		}
		// 00-wan sorts after eth0's own file, so it holds nothing back.
		writeFSFile(t, d.FSRoot, "etc/systemd/network/00-wan.network", "[Match]\nName=eth9\n")
		for _, name := range []string{"05-late.network", "00-wan.network"} {
			if _, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, name); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}

		// A configured link that is not there cannot lose anything.
		d.DeviceState = func(string) (bool, bool, error) { return false, false, nil }
		if _, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "00-early.network"); err != nil {
			t.Errorf("absent configured link: %v", err)
		}
		assertUnitsReadOnly(t, units, cmds)
	})

	t.Run("came back notice when copy sits in removed or backup", func(t *testing.T) {
		t.Parallel()
		for _, prevDir := range []string{install.NetworkdRemovedDir, install.NetworkdBackupDir} {
			d, _, _ := ownedHostDeps(t)
			writeFSFile(t, d.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
			writeFSFile(t, d.Dir, filepath.Join(prevDir, "05-eth0.network"), "previous")

			out, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-eth0.network")
			if err != nil {
				t.Fatalf("%s: %v", prevDir, err)
			}
			if !strings.Contains(out, "It was moved away before and came back, so something on this machine may write it") {
				t.Errorf("%s: output = %q, want came-back note", prevDir, out)
			}
		}
	})

	t.Run("in use by exact path, shadowed file advises reload or restart not apply", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-eth1.network", "[Match]\nName=eth1\n")
		writeFSFile(t, d.FSRoot, "sys/class/net/eth1/ifindex", "3\n")
		writeFSFile(t, d.FSRoot, "run/systemd/netif/links/3", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/05-eth1.network\n")

		_, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-eth1.network")
		if !errors.Is(err, ErrUnitHeld) {
			t.Fatalf("err = %v, want ErrUnitHeld", err)
		}
		want := "eth1 still follows 05-eth1.network, although Ostiole blocks it. On the console, run networkctl reload, or restart systemd-networkd if that does not help. Then remove it."
		if err.Error() != want {
			t.Errorf("err = %q, want %q", err.Error(), want)
		}
		if strings.Contains(strings.ToLower(err.Error()), "apply") {
			t.Errorf("err = %q, must not advise applying", err.Error())
		}
	})

	t.Run("in use by early file", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/00-lan.network", "[Match]\nName=eth0\n")
		writeFSFile(t, d.FSRoot, "run/systemd/netif/links/2", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/00-lan.network\n")

		_, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "00-lan.network")
		if !errors.Is(err, ErrUnitHeld) {
			t.Fatalf("err = %v, want ErrUnitHeld", err)
		}
		want := "eth0 follows 00-lan.network, so removing it can change its addresses. On the console, move the file away and run networkctl reload."
		if err.Error() != want {
			t.Errorf("err = %q, want %q", err.Error(), want)
		}
	})

	t.Run("in use by base name under another path", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-eth1.network", "[Match]\nName=eth1\n")
		writeFSFile(t, d.FSRoot, "sys/class/net/eth1/ifindex", "3\n")
		writeFSFile(t, d.FSRoot, "run/systemd/netif/links/3", "ADMIN_STATE=configured\nNETWORK_FILE=/lib/systemd/network/05-eth1.network\n")

		_, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-eth1.network")
		if !errors.Is(err, ErrUnitHeld) || !strings.Contains(err.Error(), "eth1 still follows 05-eth1.network") {
			t.Fatalf("err = %v, want ErrUnitHeld for eth1", err)
		}
	})

	t.Run("lo follows file is refused", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-lo.network", "[Match]\nName=lo\n")
		writeFSFile(t, d.FSRoot, "run/systemd/netif/links/1", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/05-lo.network\n")

		_, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-lo.network")
		if !errors.Is(err, ErrUnitHeld) || !strings.Contains(err.Error(), "lo still follows 05-lo.network") {
			t.Fatalf("err = %v, want ErrUnitHeld naming lo", err)
		}
	})

	t.Run("link state directory missing or unreadable refused", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		if err := os.RemoveAll(filepath.Join(d.FSRoot, "run/systemd/netif/links")); err != nil {
			t.Fatal(err)
		}
		if _, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-eth0.network"); !errors.Is(err, ErrUnitHeld) {
			t.Fatalf("missing dir err = %v, want ErrUnitHeld", err)
		}

		d2, _, _ := ownedHostDeps(t)
		writeFSFile(t, d2.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		if err := os.Remove(filepath.Join(d2.FSRoot, "run/systemd/netif/links/2")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(t.TempDir(), filepath.Join(d2.FSRoot, "run/systemd/netif/links/2")); err != nil {
			t.Fatal(err)
		}
		if _, err := RemoveForeignUnit(context.Background(), d2, &fakeIdler{}, "05-eth0.network"); !errors.Is(err, ErrUnitHeld) {
			t.Fatalf("unreadable file err = %v, want ErrUnitHeld", err)
		}
	})

	t.Run("link listing fails, unnamed index, no state file, pending, initialized without network file refused", func(t *testing.T) {
		t.Parallel()

		// Link listing fails.
		d1, _, _ := ownedHostDeps(t)
		writeFSFile(t, d1.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		if err := os.RemoveAll(filepath.Join(d1.FSRoot, "sys/class/net")); err != nil {
			t.Fatal(err)
		}
		if _, err := RemoveForeignUnit(context.Background(), d1, &fakeIdler{}, "05-eth0.network"); !errors.Is(err, ErrUnitHeld) {
			t.Fatalf("link listing fail err = %v, want ErrUnitHeld", err)
		}

		// Unnamed index following the unit.
		d2, _, _ := ownedHostDeps(t)
		writeFSFile(t, d2.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		writeFSFile(t, d2.FSRoot, "run/systemd/netif/links/9", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/05-eth0.network\n")
		if _, err := RemoveForeignUnit(context.Background(), d2, &fakeIdler{}, "05-eth0.network"); !errors.Is(err, ErrUnitHeld) || !strings.Contains(err.Error(), "link 9") {
			t.Fatalf("unnamed index err = %v, want ErrUnitHeld naming link 9", err)
		}

		// No state file, ADMIN_STATE=pending, initialized without NETWORK_FILE=.
		for _, tc := range []struct {
			name  string
			state string
		}{
			{"no state file", ""},
			{"pending", "ADMIN_STATE=pending\n"},
			{"initialized without network file", "ADMIN_STATE=initialized\n"},
		} {
			d, _, _ := ownedHostDeps(t)
			writeFSFile(t, d.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
			writeFSFile(t, d.FSRoot, "sys/class/net/eth3/ifindex", "3\n")
			if tc.state != "" {
				writeFSFile(t, d.FSRoot, "run/systemd/netif/links/3", tc.state)
			}
			_, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-eth0.network")
			if !errors.Is(err, ErrUnitHeld) || !strings.Contains(err.Error(), "systemd-networkd has not finished with eth3 yet") {
				t.Errorf("%s: err = %v, want ErrUnitHeld naming eth3", tc.name, err)
			}
		}
	})

	t.Run("initialized with NETWORK_FILE allowed for other file and refused as in use for this file", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-other.network", "[Match]\nName=eth9\n")
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-eth3.network", "[Match]\nName=eth3\n")
		writeFSFile(t, d.FSRoot, "sys/class/net/eth3/ifindex", "3\n")
		writeFSFile(t, d.FSRoot, "run/systemd/netif/links/3", "ADMIN_STATE=initialized\nNETWORK_FILE=/etc/systemd/network/05-eth3.network\n")

		// Removing the file that initialized eth3 follows is refused as in use (not "not finished").
		_, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-eth3.network")
		if !errors.Is(err, ErrUnitHeld) || !strings.Contains(err.Error(), "eth3 still follows 05-eth3.network") {
			t.Fatalf("same file err = %v, want in-use refusal", err)
		}
		if strings.Contains(err.Error(), "has not finished") {
			t.Errorf("err = %q, must refuse as in use rather than unsettled", err.Error())
		}

		// Removing an unrelated file succeeds while eth3 stays permanently initialized.
		if _, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-other.network"); err != nil {
			t.Fatalf("unrelated file with initialized eth3 failed: %v", err)
		}
	})

	t.Run("not found cases return ErrUnitNotFound", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/10-nic.link", "[Match]\n")
		writeFSFile(t, d.FSRoot, "etc/systemd/network/.05-dot.network", "[Match]\n")
		writeFSFile(t, d.FSRoot, "run/systemd/network/10-run.netdev", "[NetDev]\nName=r0\n")
		if err := os.Symlink("/dev/null", filepath.Join(d.FSRoot, "etc/systemd/network/80-mask.network")); err != nil {
			t.Fatal(err)
		}

		for _, name := range []string{
			"00-ostiole-eth0.network",
			network.NetworkdCatchAll,
			"10-nic.link",
			".05-dot.network",
			"80-mask.network",
			"10-run.netdev",
			"../05-eth0.network",
			"sub/05-eth0.network",
			"99-missing.network",
		} {
			if _, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, name); !errors.Is(err, ErrUnitNotFound) {
				t.Errorf("%q: err = %v, want ErrUnitNotFound", name, err)
			}
		}
	})

	t.Run("netdev checks", func(t *testing.T) {
		t.Parallel()

		// Configured vxlan device refused.
		d1, _, _ := ownedHostDeps(t)
		writeFSFile(t, d1.FSRoot, "etc/systemd/network/10-vx0.netdev", "[NetDev]\nName=vx0\nKind=vxlan\n")
		writeFSFile(t, d1.FSRoot, "etc/systemd/network/00-ostiole-vx0.network", "[Match]\nName=vx0\n")
		if _, err := RemoveForeignUnit(context.Background(), d1, &fakeIdler{}, "10-vx0.netdev"); !errors.Is(err, ErrUnitHeld) ||
			err.Error() != "vx0 is in the configuration and this file makes it. Take vx0 out of the configuration first." {
			t.Errorf("configured vxlan err = %v", err)
		}

		// Link following a foreign .network (in /etc vs outside /etc).
		d1b, _, _ := ownedHostDeps(t)
		writeFSFile(t, d1b.FSRoot, "etc/systemd/network/10-vx0.netdev", "[NetDev]\nName=vx0\nKind=vxlan\n")
		writeFSFile(t, d1b.FSRoot, "sys/class/net/vx0/ifindex", "4\n")
		writeFSFile(t, d1b.FSRoot, "run/systemd/netif/links/4", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/20-vx0.network\n")
		if _, err := RemoveForeignUnit(context.Background(), d1b, &fakeIdler{}, "10-vx0.netdev"); !errors.Is(err, ErrUnitHeld) ||
			err.Error() != "vx0 follows 20-vx0.network. On the console, move that file away and run networkctl reload first." {
			t.Errorf("netdev foreign etc network err = %v", err)
		}
		writeFSFile(t, d1b.FSRoot, "run/systemd/netif/links/4", "ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/20-vx0.network\n")
		if _, err := RemoveForeignUnit(context.Background(), d1b, &fakeIdler{}, "10-vx0.netdev"); !errors.Is(err, ErrUnitHeld) ||
			err.Error() != "vx0 follows /run/systemd/network/20-vx0.network. On the console, move that file away and run networkctl reload first." {
			t.Errorf("netdev foreign run network err = %v", err)
		}

		// Device in use (hand-given address / 169.254.10.1/30 / child link / bridge port) refused.
		d2, _, _ := ownedHostDeps(t)
		writeFSFile(t, d2.FSRoot, "etc/systemd/network/10-vx0.netdev", "[NetDev]\nName=vx0\nKind=dummy\n")
		d2.DeviceState = func(string) (bool, bool, error) { return true, true, nil }
		if _, err := RemoveForeignUnit(context.Background(), d2, &fakeIdler{}, "10-vx0.netdev"); !errors.Is(err, ErrUnitHeld) ||
			err.Error() != "Something uses vx0. Take its addresses and the links on it away first, on the console." {
			t.Errorf("in-use device err = %v", err)
		}

		// Unreadable address list refused.
		d2.DeviceState = func(string) (bool, bool, error) { return true, false, errors.New("addr dump failed") }
		if _, err := RemoveForeignUnit(context.Background(), d2, &fakeIdler{}, "10-vx0.netdev"); !errors.Is(err, ErrUnitHeld) {
			t.Errorf("unreadable device state err = %v, want ErrUnitHeld", err)
		}

		// Existing idle device allowed and output notes it stays until next restart.
		d2.DeviceState = func(string) (bool, bool, error) { return true, false, nil }
		out, err := RemoveForeignUnit(context.Background(), d2, &fakeIdler{}, "10-vx0.netdev")
		if err != nil {
			t.Fatalf("idle existing netdev err = %v", err)
		}
		if !strings.Contains(out, "vx0 stays until the next restart.") {
			t.Errorf("output = %q, want restart note", out)
		}

		// Absent named device (not a duplicate) warns about possible .link rename.
		d2b, _, _ := ownedHostDeps(t)
		writeFSFile(t, d2b.FSRoot, "etc/systemd/network/13-ren.netdev", "[NetDev]\nName=ren0\nKind=dummy\n")
		d2b.DeviceState = func(string) (bool, bool, error) { return false, false, nil }
		out, err = RemoveForeignUnit(context.Background(), d2b, &fakeIdler{}, "13-ren.netdev")
		if err != nil {
			t.Fatalf("absent netdev err = %v", err)
		}
		wantAbsent := "There is no ren0 now. If a .link file renamed it, that device is not made again after a restart."
		if !strings.Contains(out, wantAbsent) {
			t.Errorf("output = %q, want %q", out, wantAbsent)
		}

		// Duplicate of an Ostiole .netdev skips DeviceState and other checks, and omits device notes.
		d3, _, _ := ownedHostDeps(t)
		writeFSFile(t, d3.FSRoot, "etc/systemd/network/10-br0.netdev", "[NetDev]\nName=br0\nKind=bridge\n")
		writeFSFile(t, d3.FSRoot, "etc/systemd/network/00-ostiole-br0.netdev", "[NetDev]\nName=br0\nKind=bridge\n")
		writeFSFile(t, d3.FSRoot, "etc/systemd/network/00-ostiole-br0.network", "[Match]\nName=br0\n")
		d3.DeviceState = func(string) (bool, bool, error) {
			t.Fatal("DeviceState must be skipped for a duplicate Ostiole .netdev")
			return false, false, nil
		}
		out, err = RemoveForeignUnit(context.Background(), d3, &fakeIdler{}, "10-br0.netdev")
		if err != nil {
			t.Fatalf("duplicate Ostiole netdev err = %v", err)
		}
		if strings.Contains(out, "stays until the next restart") || strings.Contains(out, "There is no ") {
			t.Errorf("duplicate output = %q, must not mention device lifecycle", out)
		}

		// The name these kinds carry says nothing about the peer, the
		// session's interface or the port they make.
		for _, kind := range []string{"veth", "vxcan", "l2tp", "fou"} {
			d4, _, _ := ownedHostDeps(t)
			writeFSFile(t, d4.FSRoot, "etc/systemd/network/10-more.netdev", "[NetDev]\nName=x0\nKind="+kind+"\n")
			if _, err := RemoveForeignUnit(context.Background(), d4, &fakeIdler{}, "10-more.netdev"); !errors.Is(err, ErrUnitHeld) ||
				err.Error() != "A "+kind+" file does not make just the device it names. Remove it by hand on the console." {
				t.Errorf("%s err = %v", kind, err)
			}
		}

		// Drop-in directory in any search dir refused.
		d5, _, _ := ownedHostDeps(t)
		writeFSFile(t, d5.FSRoot, "etc/systemd/network/10-drop.netdev", "[NetDev]\nName=d0\nKind=dummy\n")
		if err := os.MkdirAll(filepath.Join(d5.FSRoot, "usr/lib/systemd/network/10-drop.netdev.d"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := RemoveForeignUnit(context.Background(), d5, &fakeIdler{}, "10-drop.netdev"); !errors.Is(err, ErrUnitHeld) ||
			err.Error() != "It has drop-in files. Remove it by hand on the console." {
			t.Errorf("drop-in err = %v", err)
		}

		// Over 64 KiB and slash/backslash in Name= refused.
		d6, _, _ := ownedHostDeps(t)
		writeFSFile(t, d6.FSRoot, "etc/systemd/network/10-big.netdev", "[NetDev]\nName=big0\n"+strings.Repeat("x", 65*1024))
		if _, err := RemoveForeignUnit(context.Background(), d6, &fakeIdler{}, "10-big.netdev"); !errors.Is(err, ErrUnitHeld) ||
			err.Error() != "10-big.netdev cannot be checked. Remove it by hand on the console." {
			t.Errorf("big netdev err = %v", err)
		}
		writeFSFile(t, d6.FSRoot, "etc/systemd/network/10-slash.netdev", "[NetDev]\nName=../evil\nKind=dummy\n")
		if _, err := RemoveForeignUnit(context.Background(), d6, &fakeIdler{}, "10-slash.netdev"); !errors.Is(err, ErrUnitHeld) ||
			err.Error() != "10-slash.netdev cannot be checked. Remove it by hand on the console." {
			t.Errorf("slash name err = %v", err)
		}

		// Dangling .netdev symlink allowed and moved as symlink.
		d7, _, _ := ownedHostDeps(t)
		if err := os.Symlink("/nonexistent/10-gone.netdev", filepath.Join(d7.FSRoot, "etc/systemd/network/10-gone.netdev")); err != nil {
			t.Fatal(err)
		}
		if _, err := RemoveForeignUnit(context.Background(), d7, &fakeIdler{}, "10-gone.netdev"); err != nil {
			t.Fatalf("dangling symlink err = %v", err)
		}
		if target, err := os.Readlink(filepath.Join(d7.Dir, install.NetworkdRemovedDir, "10-gone.netdev")); err != nil || target != "/nonexistent/10-gone.netdev" {
			t.Errorf("moved symlink target = %q, %v", target, err)
		}
	})

	t.Run("same-named file lower down", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/10-x.netdev", "[NetDev]\nName=x0\nKind=dummy\n")
		writeFSFile(t, d.FSRoot, "run/systemd/network/10-x.netdev", "[NetDev]\nName=x0\nKind=dummy\n")
		if _, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "10-x.netdev"); !errors.Is(err, ErrUnitHeld) ||
			err.Error() != "/run/systemd/network/10-x.netdev has the same name and would take its place." {
			t.Errorf("lower netdev err = %v", err)
		}

		// Shadowed .network skips lower check even when a same-named file sits in /run.
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-shadow.network", "[Match]\nName=eth9\n")
		writeFSFile(t, d.FSRoot, "run/systemd/network/05-shadow.network", "[Match]\nName=eth9\n")
		if _, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-shadow.network"); err != nil {
			t.Fatalf("shadowed with lower copy err = %v", err)
		}

		// A /dev/null mask or empty file in /run blocks /usr/lib and allows removal.
		dMask, _, _ := ownedHostDeps(t)
		writeFSFile(t, dMask.FSRoot, "etc/systemd/network/10-m1.netdev", "[NetDev]\nName=m1\nKind=dummy\n")
		writeFSFile(t, dMask.FSRoot, "usr/lib/systemd/network/10-m1.netdev", "[NetDev]\nName=m1\nKind=dummy\n")
		if err := os.MkdirAll(filepath.Join(dMask.FSRoot, "run/systemd/network"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/null", filepath.Join(dMask.FSRoot, "run/systemd/network/10-m1.netdev")); err != nil {
			t.Fatal(err)
		}
		if _, err := RemoveForeignUnit(context.Background(), dMask, &fakeIdler{}, "10-m1.netdev"); err != nil {
			t.Fatalf("masked lower /dev/null err = %v", err)
		}

		writeFSFile(t, dMask.FSRoot, "etc/systemd/network/10-m2.netdev", "[NetDev]\nName=m2\nKind=dummy\n")
		writeFSFile(t, dMask.FSRoot, "run/systemd/network/10-m2.netdev", "")
		writeFSFile(t, dMask.FSRoot, "usr/lib/systemd/network/10-m2.netdev", "[NetDev]\nName=m2\nKind=dummy\n")
		if _, err := RemoveForeignUnit(context.Background(), dMask, &fakeIdler{}, "10-m2.netdev"); err != nil {
			t.Fatalf("masked lower empty file err = %v", err)
		}
	})

	t.Run("symlinked unit moves as symlink", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		target := filepath.Join(t.TempDir(), "real.network")
		if err := os.WriteFile(target, []byte("[Match]\nName=eth9\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(d.FSRoot, "etc/systemd/network/05-sym.network")); err != nil {
			t.Fatal(err)
		}
		if _, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-sym.network"); err != nil {
			t.Fatalf("symlink unit err = %v", err)
		}
		gotTarget, err := os.Readlink(filepath.Join(d.Dir, install.NetworkdRemovedDir, "05-sym.network"))
		if err != nil || gotTarget != target {
			t.Errorf("moved symlink target = %q, %v, want %q", gotTarget, err, target)
		}
	})
}

func TestRemoveForeignUnitGuards(t *testing.T) {
	t.Parallel()

	t.Run("not root and backend none", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")

		dNoRoot := d
		dNoRoot.Root = false
		if _, err := RemoveForeignUnit(context.Background(), dNoRoot, &fakeIdler{}, "05-eth0.network"); !errors.Is(err, ErrNotRoot) {
			t.Errorf("not root err = %v, want ErrNotRoot", err)
		}

		dNone := d
		dNone.Backend = "none"
		if _, err := RemoveForeignUnit(context.Background(), dNone, &fakeIdler{}, "05-eth0.network"); !errors.Is(err, ErrUnitNotFound) {
			t.Errorf("backend none err = %v, want ErrUnitNotFound", err)
		}
	})

	t.Run("not owned, revert armed, pending apply, unfinished apply refused and file kept", func(t *testing.T) {
		t.Parallel()
		checkKept := func(t *testing.T, d Deps, name string) {
			t.Helper()
			if _, err := os.Lstat(filepath.Join(d.FSRoot, "etc/systemd/network", name)); err != nil {
				t.Errorf("%s did not remain on disk: %v", name, err)
			}
		}

		// Not owned (no takeover record).
		d1, _, _ := ownedHostDeps(t)
		_ = os.Remove(filepath.Join(d1.Dir, install.TakeoverRecordFile))
		writeFSFile(t, d1.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		if _, err := RemoveForeignUnit(context.Background(), d1, &fakeIdler{}, "05-eth0.network"); !errors.Is(err, ErrUnitHeld) {
			t.Errorf("not owned err = %v, want ErrUnitHeld", err)
		}
		checkKept(t, d1, "05-eth0.network")

		// Revert timer armed while networkd runs (waiting to be confirmed).
		d2, units2, _ := ownedHostDeps(t)
		units2.active[install.RevertTimerUnit+".timer"] = "active"
		writeFSFile(t, d2.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		if _, err := RemoveForeignUnit(context.Background(), d2, &fakeIdler{}, "05-eth0.network"); !errors.Is(err, ErrUnitHeld) ||
			!strings.Contains(err.Error(), "waiting to be confirmed") {
			t.Errorf("revert armed err = %v, want ErrUnitHeld waiting to be confirmed", err)
		}
		checkKept(t, d2, "05-eth0.network")

		// Stalled handover: revert timer armed while networkd is stopped.
		d2s, units2s, _ := ownedHostDeps(t)
		units2s.active[install.NetworkdUnit] = "inactive"
		units2s.active[install.RevertTimerUnit+".timer"] = "active"
		writeFSFile(t, d2s.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		if _, err := RemoveForeignUnit(context.Background(), d2s, &fakeIdler{}, "05-eth0.network"); !errors.Is(err, ErrUnitHeld) ||
			!strings.Contains(err.Error(), "reverts by itself") || strings.Contains(err.Error(), "waiting to be confirmed") {
			t.Errorf("stalled handover err = %v, want stalled revert reason", err)
		}
		checkKept(t, d2s, "05-eth0.network")

		// Pending apply.
		d3, _, _ := ownedHostDeps(t)
		writeFSFile(t, d3.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		if _, err := RemoveForeignUnit(context.Background(), d3, &fakeIdler{idle: engine.IdlePending}, "05-eth0.network"); !errors.Is(err, engine.ErrPending) {
			t.Errorf("pending err = %v, want engine.ErrPending", err)
		}
		checkKept(t, d3, "05-eth0.network")

		// Unfinished record.
		d4, _, _ := ownedHostDeps(t)
		writeFSFile(t, d4.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		_, err := RemoveForeignUnit(context.Background(), d4, &fakeIdler{idle: engine.IdleUnfinished}, "05-eth0.network")
		if !errors.Is(err, ErrUnitHeld) || err.Error() != "an unfinished apply is being undone; try again in a few seconds" {
			t.Errorf("unfinished err = %v", err)
		}
		checkKept(t, d4, "05-eth0.network")
	})

	t.Run("revert starting while waiting for lock is refused", func(t *testing.T) {
		t.Parallel()
		d, units, _ := ownedHostDeps(t)
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		idler := &fakeIdler{
			before: func() {
				// Simulate a handover revert starting while RemoveForeignUnit waits on WhileIdle.
				units.active[install.RevertTimerUnit+".service"] = "active"
			},
		}
		if _, err := RemoveForeignUnit(context.Background(), d, idler, "05-eth0.network"); !errors.Is(err, ErrUnitHeld) {
			t.Fatalf("revert while waiting err = %v, want ErrUnitHeld", err)
		}
		if _, err := os.Lstat(filepath.Join(d.FSRoot, "etc/systemd/network/05-eth0.network")); err != nil {
			t.Errorf("file moved despite revert starting while waiting: %v", err)
		}
	})

	t.Run("catch-all absent refuses shadowed, early, and netdev", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		if err := os.Remove(filepath.Join(d.FSRoot, "etc/systemd/network", network.NetworkdCatchAll)); err != nil {
			t.Fatal(err)
		}
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-shadow.network", "[Match]\nName=eth9\n")
		writeFSFile(t, d.FSRoot, "etc/systemd/network/00-early.network", "[Match]\nName=eth9\n")
		writeFSFile(t, d.FSRoot, "etc/systemd/network/10-x.netdev", "[NetDev]\nName=x0\nKind=dummy\n")

		for _, name := range []string{"05-shadow.network", "00-early.network", "10-x.netdev"} {
			_, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, name)
			if !errors.Is(err, ErrUnitHeld) || err.Error() != "Apply the configuration first, then remove it." {
				t.Errorf("%s without catch-all: err = %v", name, err)
			}
			if _, statErr := os.Lstat(filepath.Join(d.FSRoot, "etc/systemd/network", name)); statErr != nil {
				t.Errorf("%s removed without catch-all: %v", name, statErr)
			}
		}
	})

	t.Run("takeover record unchanged by removal", func(t *testing.T) {
		t.Parallel()
		d, _, _ := ownedHostDeps(t)
		origRec := install.TakeoverRecord{
			Managers:     []string{"NetworkManager"},
			ForeignUnits: []string{"05-orig.network"},
		}
		if err := install.SaveTakeoverRecord(d.Dir, origRec); err != nil {
			t.Fatal(err)
		}
		writeFSFile(t, d.FSRoot, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
		if _, err := RemoveForeignUnit(context.Background(), d, &fakeIdler{}, "05-eth0.network"); err != nil {
			t.Fatalf("RemoveForeignUnit: %v", err)
		}
		gotRec, err := install.LoadTakeoverRecord(d.Dir)
		if err != nil || gotRec == nil {
			t.Fatalf("LoadTakeoverRecord = %v, %v", gotRec, err)
		}
		if !slices.Equal(gotRec.Managers, origRec.Managers) || !slices.Equal(gotRec.ForeignUnits, origRec.ForeignUnits) {
			t.Errorf("takeover record changed: %+v vs %+v", gotRec, origRec)
		}
	})
}

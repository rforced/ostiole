package network

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"ostiole/internal/netlink"
)

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestListForeignEtcUnitsFiltersOwnedDotfilesLinksAndMasks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{
		"00-ostiole-eth0.network",
		NetworkdCatchAll,
		".05-eth0.network.linode-last",
		"05-eth0.network",
		"05-eth1.network",
		"10-br0.netdev",
		"10-rename.link",
		"README.txt",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "05-dir.network"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(dir, "80-masked.network")); err != nil {
		t.Fatal(err)
	}

	got, err := ListForeignEtcUnits(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"05-eth0.network", "05-eth1.network", "10-br0.netdev"}
	if !slices.Equal(got, want) {
		t.Errorf("ListForeignEtcUnits = %v, want %v", got, want)
	}
}

func TestInspectForeignUnitsClassificationAndOverrides(t *testing.T) {
	t.Parallel()
	root := t.TempDir()

	// Fake sysfs links (lo is skipped).
	writeTestFile(t, root, "sys/class/net/lo/ifindex", "1\n")
	writeTestFile(t, root, "sys/class/net/eth0/ifindex", "2\n")
	writeTestFile(t, root, "sys/class/net/eth1/ifindex", "3\n")

	// Runtime netif state: lo has dracut (must be ignored), eth0 has Ostiole,
	// eth1 has foreign 05-eth1.network.
	writeTestFile(t, root, "run/systemd/netif/links/1", "ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/zzzz-dracut-default.network\n")
	writeTestFile(t, root, "run/systemd/netif/links/2", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/00-ostiole-eth0.network\n")
	writeTestFile(t, root, "run/systemd/netif/links/3", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/05-eth1.network\n")

	// Owned units, dotfiles, .link files (all ignored).
	writeTestFile(t, root, "etc/systemd/network/00-ostiole-eth0.network", "[Match]\nName=eth0\n")
	writeTestFile(t, root, "etc/systemd/network/01-ostiole-unmanaged.network", renderCatchAll())
	writeTestFile(t, root, "etc/systemd/network/.05-eth0.network.linode-last", "backup")
	writeTestFile(t, root, "etc/systemd/network/10-nic.link", "[Match]\n")

	// Shadowed /etc unit (Linode rewrite after catch-all, not matched by any link).
	writeTestFile(t, root, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
	// Active /etc unit (matched by live eth1).
	writeTestFile(t, root, "etc/systemd/network/05-eth1.network", "[Match]\nName=eth1\n")
	// Active /etc unit sorting before catch-all.
	writeTestFile(t, root, "etc/systemd/network/00-early.network", "[Match]\nName=eth2\n")
	// Active /run .netdev.
	writeTestFile(t, root, "run/systemd/network/10-br0.netdev", "[NetDev]\nName=br0\n")
	// Inert /run and /usr/lib units (ignored).
	writeTestFile(t, root, "run/systemd/network/zzzz-dracut-default.network", "[Match]\nName=*\n")
	writeTestFile(t, root, "usr/lib/systemd/network/80-container-ve.network", "[Match]\nName=ve-*\n")
	// Masked /usr/lib unit that would otherwise precede catch-all.
	writeTestFile(t, root, "usr/lib/systemd/network/00-masked.network", "[Match]\nName=*\n")
	if err := os.Symlink("/dev/null", filepath.Join(root, "etc/systemd/network/00-masked.network")); err != nil {
		t.Fatal(err)
	}

	got, err := InspectForeignUnits(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []ForeignUnit{
		{Name: "00-early.network", Path: "/etc/systemd/network/00-early.network", Kind: "network", Scope: "etc", Severity: "active", Precedes: true},
		{Name: "05-eth1.network", Path: "/etc/systemd/network/05-eth1.network", Kind: "network", Scope: "etc", Severity: "active", Links: []string{"eth1"}},
		{Name: "10-br0.netdev", Path: "/run/systemd/network/10-br0.netdev", Kind: "netdev", Scope: "run", Severity: "active"},
		{Name: "05-eth0.network", Path: "/etc/systemd/network/05-eth0.network", Kind: "network", Scope: "etc", Severity: "shadowed"},
	}
	if len(got) != len(want) {
		t.Fatalf("InspectForeignUnits = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Path != want[i].Path || got[i].Kind != want[i].Kind ||
			got[i].Scope != want[i].Scope || got[i].Severity != want[i].Severity ||
			got[i].Precedes != want[i].Precedes || !slices.Equal(got[i].Links, want[i].Links) {
			t.Errorf("unit[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestInspectForeignUnitsSearchesUsrLocalLib(t *testing.T) {
	t.Parallel()
	root := t.TempDir()

	// A .netdev in /usr/local/lib is a local admin's file and reported as active
	// with scope "lib"; a .netdev in /usr/lib stays out.
	writeTestFile(t, root, "usr/local/lib/systemd/network/10-local.netdev", "[NetDev]\nName=loc0\nKind=dummy\n")
	writeTestFile(t, root, "usr/lib/systemd/network/10-vendor.netdev", "[NetDev]\nName=vend0\nKind=dummy\n")
	// /usr/local/lib precedes /usr/lib (masking a same-named early unit in /usr/lib).
	if err := os.MkdirAll(filepath.Join(root, "usr/local/lib/systemd/network"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(root, "usr/local/lib/systemd/network/00-masked.network")); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, "usr/lib/systemd/network/00-masked.network", "[Match]\nName=*\n")
	// /run overrides /usr/local/lib.
	writeTestFile(t, root, "run/systemd/network/10-overridden.netdev", "[NetDev]\nName=r0\nKind=dummy\n")
	writeTestFile(t, root, "usr/local/lib/systemd/network/10-overridden.netdev", "[NetDev]\nName=l0\nKind=dummy\n")
	// Early .network in /usr/local/lib is reported as active with scope "lib".
	writeTestFile(t, root, "usr/local/lib/systemd/network/00-local-early.network", "[Match]\nName=eth9\n")
	// Later unused .network in /usr/local/lib is inert and skipped.
	writeTestFile(t, root, "usr/local/lib/systemd/network/80-local-late.network", "[Match]\nName=eth9\n")

	got, err := InspectForeignUnits(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []ForeignUnit{
		{Name: "10-overridden.netdev", Path: "/run/systemd/network/10-overridden.netdev", Kind: "netdev", Scope: "run", Severity: "active"},
		{Name: "00-local-early.network", Path: "/usr/local/lib/systemd/network/00-local-early.network", Kind: "network", Scope: "lib", Severity: "active", Precedes: true},
		{Name: "10-local.netdev", Path: "/usr/local/lib/systemd/network/10-local.netdev", Kind: "netdev", Scope: "lib", Severity: "active"},
	}
	if len(got) != len(want) {
		t.Fatalf("InspectForeignUnits = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Path != want[i].Path || got[i].Kind != want[i].Kind ||
			got[i].Scope != want[i].Scope || got[i].Severity != want[i].Severity ||
			got[i].Precedes != want[i].Precedes {
			t.Errorf("unit[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestLinksByNetworkFileStrictRules(t *testing.T) {
	t.Parallel()

	t.Run("counts lo, skips non-link files, keeps unnamed index, allows initialized with network file", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestFile(t, root, "sys/class/net/lo/ifindex", "1\n")
		writeTestFile(t, root, "sys/class/net/eth0/ifindex", "2\n")
		writeTestFile(t, root, "sys/class/net/eth1/ifindex", "3\n")
		writeTestFile(t, root, "sys/class/net/bonding_masters", "")

		writeTestFile(t, root, "run/systemd/netif/links/1", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/05-lo.network\n")
		writeTestFile(t, root, "run/systemd/netif/links/2", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/00-ostiole-eth0.network\n")
		writeTestFile(t, root, "run/systemd/netif/links/3", "ADMIN_STATE=initialized\nNETWORK_FILE=/etc/systemd/network/05-eth1.network\n")
		writeTestFile(t, root, "run/systemd/netif/links/9", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/05-orphan.network\n")

		got, err := LinksByNetworkFile(root)
		if err != nil {
			t.Fatalf("LinksByNetworkFile: %v", err)
		}
		if !slices.Equal(got["/etc/systemd/network/05-lo.network"], []string{"lo"}) {
			t.Errorf("lo mapping = %v", got["/etc/systemd/network/05-lo.network"])
		}
		if !slices.Equal(got["/etc/systemd/network/05-eth1.network"], []string{"eth1"}) {
			t.Errorf("initialized with NETWORK_FILE = %v", got["/etc/systemd/network/05-eth1.network"])
		}
		if !slices.Equal(got["/etc/systemd/network/05-orphan.network"], []string{"link 9"}) {
			t.Errorf("unnamed index = %v", got["/etc/systemd/network/05-orphan.network"])
		}
	})

	t.Run("missing netif dir fails", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestFile(t, root, "sys/class/net/eth0/ifindex", "2\n")
		if _, err := LinksByNetworkFile(root); err == nil {
			t.Fatal("expected error for missing netif dir")
		}
	})

	t.Run("unreadable state file fails", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestFile(t, root, "sys/class/net/eth0/ifindex", "2\n")
		if err := os.MkdirAll(filepath.Join(root, "run/systemd/netif/links"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Symlink to a directory makes ReadFile fail with EISDIR even under root.
		dirTarget := t.TempDir()
		if err := os.Symlink(dirTarget, filepath.Join(root, "run/systemd/netif/links/2")); err != nil {
			t.Fatal(err)
		}
		if _, err := LinksByNetworkFile(root); err == nil {
			t.Fatal("expected error for unreadable state file")
		}
	})

	t.Run("missing sys class net fails", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestFile(t, root, "run/systemd/netif/links/2", "ADMIN_STATE=configured\n")
		if _, err := LinksByNetworkFile(root); err == nil {
			t.Fatal("expected error when link listing fails")
		}
	})

	for _, tc := range []struct {
		name  string
		state string // empty means omit state file for eth3
		omit  bool
		want  string
	}{
		{"no state file", "", true, "systemd-networkd has not finished with eth3 yet"},
		{"empty state file", "", false, "systemd-networkd has not finished with eth3 yet"},
		{"missing admin state", "OPER_STATE=routable\n", false, "systemd-networkd has not finished with eth3 yet"},
		{"pending", "ADMIN_STATE=pending\n", false, "systemd-networkd has not finished with eth3 yet"},
		{"initialized without network file", "ADMIN_STATE=initialized\n", false, "systemd-networkd has not finished with eth3 yet"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeTestFile(t, root, "sys/class/net/eth0/ifindex", "2\n")
			writeTestFile(t, root, "sys/class/net/eth3/ifindex", "3\n")
			writeTestFile(t, root, "run/systemd/netif/links/2", "ADMIN_STATE=configured\n")
			if !tc.omit {
				writeTestFile(t, root, "run/systemd/netif/links/3", tc.state)
			}
			_, err := LinksByNetworkFile(root)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}

	t.Run("unnamed index with empty admin state fails", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTestFile(t, root, "sys/class/net/eth0/ifindex", "2\n")
		writeTestFile(t, root, "run/systemd/netif/links/2", "ADMIN_STATE=configured\n")
		writeTestFile(t, root, "run/systemd/netif/links/9", "OPER_STATE=routable\n")
		_, err := LinksByNetworkFile(root)
		if err == nil || !strings.Contains(err.Error(), "systemd-networkd has not finished with link 9 yet") {
			t.Fatalf("err = %v, want unsettled link 9 error", err)
		}
	})
}

func TestNetdevDevice(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Single Name= and Kind= in [NetDev], ignoring other sections and comments.
	p := filepath.Join(dir, "10-vx.netdev")
	content := "# Name=commented\n[NetDev]\n; Kind=ignored\nName=vx0\nKind=vxlan\n\n[Peer]\nName=peer0\n[WireGuard]\nPrivateKey=super-secret-key-material\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	name, kind, err := NetdevDevice(p)
	if err != nil || name != "vx0" || kind != "vxlan" {
		t.Fatalf("NetdevDevice = (%q, %q, %v), want (vx0, vxlan, nil)", name, kind, err)
	}

	// UTF-8 BOM before [NetDev] is accepted.
	bom := filepath.Join(dir, "10-bom.netdev")
	if err := os.WriteFile(bom, []byte("\xef\xbb\xbf[NetDev]\nName=bom0\nKind=dummy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, kind, err = NetdevDevice(bom)
	if err != nil || name != "bom0" || kind != "dummy" {
		t.Fatalf("BOM NetdevDevice = (%q, %q, %v), want (bom0, dummy, nil)", name, kind, err)
	}

	// Trailing backslashes and duplicate Name= or Kind= in [NetDev] are refused.
	for _, tc := range []struct {
		file, body string
	}{
		{"10-dbs.netdev", "[NetDev]\nDescription=lab \\\\\nName=dbs0\nKind=dummy\n"},
		{"10-cont.netdev", "[NetDev]\nName=\\\nvx0\nKind=dummy\n"},
		{"10-nul.netdev", "[NetDev]\x00Name=nul0\x00Kind=dummy\x00"},
		{"10-cr.netdev", "[NetDev]\rName=cr0\rKind=dummy\r"},
		{"10-two-names.netdev", "[NetDev]\nName=first\nKind=dummy\n[NetDev]\nName=second\n"},
		{"10-two-kinds.netdev", "[NetDev]\nName=vx0\nKind=veth\n[NetDev]\nKind=dummy\n"},
	} {
		fp := filepath.Join(dir, tc.file)
		if err := os.WriteFile(fp, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if gotN, gotK, err := NetdevDevice(fp); !errors.Is(err, ErrNetdevUncheckable) {
			t.Errorf("%s: NetdevDevice = (%q, %q, %v), want ErrNetdevUncheckable", tc.file, gotN, gotK, err)
		}
	}

	// FIFO does not block and is refused.
	fifo := filepath.Join(dir, "10-fifo.netdev")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NetdevDevice(fifo); !errors.Is(err, ErrNetdevUncheckable) {
		t.Fatalf("fifo err = %v, want ErrNetdevUncheckable", err)
	}

	// Follows symlinks.
	sym := filepath.Join(dir, "11-sym.netdev")
	if err := os.Symlink(p, sym); err != nil {
		t.Fatal(err)
	}
	name, kind, err = NetdevDevice(sym)
	if err != nil || name != "vx0" || kind != "vxlan" {
		t.Fatalf("symlink NetdevDevice = (%q, %q, %v), want (vx0, vxlan, nil)", name, kind, err)
	}

	// Dangling symlink returns empty strings and nil error.
	dangling := filepath.Join(dir, "12-dangling.netdev")
	if err := os.Symlink("/nonexistent/target.netdev", dangling); err != nil {
		t.Fatal(err)
	}
	name, kind, err = NetdevDevice(dangling)
	if err != nil || name != "" || kind != "" {
		t.Fatalf("dangling NetdevDevice = (%q, %q, %v), want empty nil", name, kind, err)
	}

	// File over 64 KiB is refused and never leaks contents.
	big := filepath.Join(dir, "13-big.netdev")
	secret := "PRIVATE_KEY_DO_NOT_LEAK"
	if err := os.WriteFile(big, []byte("[WireGuard]\nPrivateKey="+secret+"\n"+strings.Repeat("a", maxNetdevBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = NetdevDevice(big)
	if !errors.Is(err, ErrNetdevUncheckable) {
		t.Fatalf("oversized err = %v, want ErrNetdevUncheckable", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error leaked file content: %v", err)
	}

	// Directory is not a regular file.
	sub := filepath.Join(dir, "14-dir.netdev")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NetdevDevice(sub); !errors.Is(err, ErrNetdevUncheckable) {
		t.Fatalf("dir err = %v, want ErrNetdevUncheckable", err)
	}
}

func TestDeviceStateWith(t *testing.T) {
	t.Parallel()
	addr := func(idx int, cidr string) netlink.Addr {
		t.Helper()
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		ipNet.IP = ip
		return netlink.Addr{LinkIndex: idx, IPNet: ipNet}
	}

	baseLinks := []netlink.Link{
		{Index: 1, Name: "lo"},
		{Index: 5, Name: "vx0"},
	}

	// Absent device.
	exists, inUse, err := deviceStateWith("vx9", baseLinks, func() ([]netlink.Addr, error) {
		return nil, errors.New("should not be called")
	})
	if err != nil || exists || inUse {
		t.Fatalf("absent = (%v, %v, %v)", exists, inUse, err)
	}

	// Only IPv6 link-local (fe80::/10) is not in use.
	exists, inUse, err = deviceStateWith("vx0", baseLinks, func() ([]netlink.Addr, error) {
		return []netlink.Addr{addr(5, "fe80::1/64")}, nil
	})
	if err != nil || !exists || inUse {
		t.Fatalf("fe80 only = (%v, %v, %v), want (true, false, nil)", exists, inUse, err)
	}

	// IPv4 link-local 169.254.10.1/30 counts as in use.
	exists, inUse, err = deviceStateWith("vx0", baseLinks, func() ([]netlink.Addr, error) {
		return []netlink.Addr{addr(5, "169.254.10.1/30")}, nil
	})
	if err != nil || !exists || !inUse {
		t.Fatalf("169.254.10.1/30 = (%v, %v, %v), want (true, true, nil)", exists, inUse, err)
	}

	// Global IPv4 address counts as in use.
	exists, inUse, err = deviceStateWith("vx0", baseLinks, func() ([]netlink.Addr, error) {
		return []netlink.Addr{addr(5, "198.51.100.2/24")}, nil
	})
	if err != nil || !exists || !inUse {
		t.Fatalf("ipv4 = (%v, %v, %v), want (true, true, nil)", exists, inUse, err)
	}

	// Unreadable address list returns an error.
	_, _, err = deviceStateWith("vx0", baseLinks, func() ([]netlink.Addr, error) {
		return nil, errors.New("netlink read failed")
	})
	if err == nil {
		t.Fatal("expected error on unreadable address list")
	}

	// Bridge port (MasterIndex != 0) counts as in use.
	bridgePort := []netlink.Link{{Index: 5, Name: "vx0", MasterIndex: 2}}
	exists, inUse, err = deviceStateWith("vx0", bridgePort, func() ([]netlink.Addr, error) { return nil, nil })
	if err != nil || !exists || !inUse {
		t.Fatalf("bridge port = (%v, %v, %v), want (true, true, nil)", exists, inUse, err)
	}

	// Another link has vx0 as parent.
	withChild := []netlink.Link{{Index: 5, Name: "vx0"}, {Index: 6, Name: "vx0.10", ParentIndex: 5}}
	exists, inUse, err = deviceStateWith("vx0", withChild, func() ([]netlink.Addr, error) { return nil, nil })
	if err != nil || !exists || !inUse {
		t.Fatalf("child link = (%v, %v, %v), want (true, true, nil)", exists, inUse, err)
	}

	// Another link has vx0 as master (vx0 is a bridge with a port).
	withMember := []netlink.Link{{Index: 5, Name: "vx0"}, {Index: 6, Name: "eth1", MasterIndex: 5}}
	exists, inUse, err = deviceStateWith("vx0", withMember, func() ([]netlink.Addr, error) { return nil, nil })
	if err != nil || !exists || !inUse {
		t.Fatalf("master link = (%v, %v, %v), want (true, true, nil)", exists, inUse, err)
	}
}

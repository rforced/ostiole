package network

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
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

package network

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
	"ostiole/internal/testenv"
)

var update = flag.Bool("update", false, "rewrite golden files")

func loadConfig(t *testing.T, path string) *model.Config {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg model.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return &cfg
}

func TestNetworkdRenderGolden(t *testing.T) {
	t.Parallel()
	inputs, _ := filepath.Glob("testdata/*.json")
	if len(inputs) == 0 {
		t.Fatal("no testdata")
	}
	for _, in := range inputs {
		name := strings.TrimSuffix(filepath.Base(in), ".json")
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files, err := (&Networkd{}).Render(loadConfig(t, in))
			if err != nil {
				t.Fatal(err)
			}
			got := files.String()
			golden := strings.TrimSuffix(in, ".json") + ".networkd"
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("missing golden (run with -update): %v", err)
			}
			if got != string(want) {
				t.Errorf("mismatch (run with -update to accept)\n--- got ---\n%s", got)
			}
		})
	}
}

// An interface whose IPv6 mode is none gets no link-local address either:
// left to itself, networkd would keep the kernel's, and "none" would show
// an IPv6 address in the live state it does not admit to configuring.
func TestRenderNoneMeansNoLinkLocal(t *testing.T) {
	t.Parallel()
	n := &Networkd{}
	files, err := n.Render(loadConfig(t, "testdata/full.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"eth0":    false, // slaac
		"eth1":    false, // static
		"eth1.20": true,  // none
		"eth2":    true,  // none
		"wg0":     true,  // none
	} {
		unit := files["00-ostiole-"+name+".network"]
		if got := strings.Contains(unit, "LinkLocalAddressing=no"); got != want {
			t.Errorf("%s: LinkLocalAddressing=no present %v, want %v:\n%s", name, got, want, unit)
		}
	}
}

// KeepConfiguration goes on interfaces with a leased address, in the
// spelling every router has: a new one would rewrite their units for
// nothing, since systemd 257 takes both.
func TestRenderKeepsLeasedAddressesOnStop(t *testing.T) {
	t.Parallel()
	n := &Networkd{}
	files, err := n.Render(loadConfig(t, "testdata/full.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"eth0":    true,  // dhcp v4, slaac v6
		"eth1":    false, // static both ways
		"eth1.20": false, // static v4, no v6
	} {
		unit := files["00-ostiole-"+name+".network"]
		if got := strings.Contains(unit, "KeepConfiguration=dhcp-on-stop"); got != want {
			t.Errorf("%s: KeepConfiguration present %v, want %v:\n%s", name, got, want, unit)
		}
		if strings.Contains(unit, "dynamic-on-stop") {
			t.Errorf("%s: wrote the new spelling, which rewrites every router's units:\n%s", name, unit)
		}
	}
}

func TestRenderRouteNeedsInterface(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/full.json")
	cfg.Routes = append(cfg.Routes, model.StaticRoute{ID: "orphan", Enabled: true, Destination: "10.9.0.0/16", Gateway: "203.0.113.1"})
	_, err := (&Networkd{}).Render(cfg)
	if err == nil || !strings.Contains(err.Error(), "orphan") {
		t.Fatalf("err = %v", err)
	}
	cfg.Routes[len(cfg.Routes)-1].Enabled = false
	if _, err := (&Networkd{}).Render(cfg); err != nil {
		t.Fatalf("disabled orphan route should be ignored: %v", err)
	}
}

// allLinks stands in for netlink where every configured device exists.
func allLinks(string) bool { return true }

func noGlobalAddrs(string, bool) ([]netip.Prefix, error) { return nil, nil }

type fakeCmd struct {
	calls    [][]string
	err      error
	networkd string // reply to `systemctl is-active systemd-networkd.service`
}

func (f *fakeCmd) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
		if f.networkd == "active" {
			return []byte("active\n"), nil
		}
		return []byte("inactive\n"), errors.New("exit 3")
	}
	if f.err != nil {
		return []byte("boom"), f.err
	}
	return nil, nil
}

func TestApplyWritesRemovesAndReloads(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := &fakeCmd{}
	n := &Networkd{LinkExists: allLinks, GlobalAddrs: noGlobalAddrs, Dir: dir, Cmd: cmd}

	// Pre-existing: one stale owned file, one foreign file that must survive.
	if err := os.WriteFile(filepath.Join(dir, "00-ostiole-old.network"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "20-wired.network"), []byte("foreign"), 0o644); err != nil {
		t.Fatal(err)
	}

	files, err := n.Render(loadConfig(t, "testdata/minimal.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Apply(context.Background(), files); err != nil {
		t.Fatal(err)
	}

	snap, err := n.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.String() != files.String() {
		t.Errorf("snapshot after apply differs:\n%s", snap.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "00-ostiole-old.network")); !errors.Is(err, os.ErrNotExist) {
		t.Error("stale owned file not removed")
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "20-wired.network")); string(raw) != "foreign" {
		t.Error("foreign file touched")
	}
	if len(cmd.calls) != 2 || cmd.calls[0][1] != "reload" || cmd.calls[1][1] != "reconfigure" {
		t.Fatalf("calls = %v", cmd.calls)
	}
	if got := strings.Join(cmd.calls[1][2:], ","); got != "eth0,eth1" {
		t.Errorf("reconfigured %q, want eth0,eth1", got)
	}

	// Applying the same files again is a no-op: no reload.
	cmd.calls = nil
	if err := n.Apply(context.Background(), files); err != nil {
		t.Fatal(err)
	}
	if len(cmd.calls) != 0 {
		t.Errorf("unchanged apply ran %v", cmd.calls)
	}

	// Revert via snapshot restores the previous set (here: nothing owned).
	if err := n.Apply(context.Background(), Files{}); err != nil {
		t.Fatal(err)
	}
	snap, _ = n.Snapshot()
	if len(snap) != 0 {
		t.Errorf("files left after empty apply: %v", snap.Names())
	}
}

// networkd creates the device a .netdev describes but never removes it, so
// a tunnel or VLAN dropped from the configuration keeps running, with its
// addresses, until Ostiole deletes the link itself.
func TestApplyDeletesDevicesThatLostTheirNetdev(t *testing.T) {
	t.Parallel()
	var deleted []string
	n := &Networkd{LinkExists: allLinks, GlobalAddrs: noGlobalAddrs, Dir: t.TempDir(), Cmd: &fakeCmd{}, DelLink: func(name string) error {
		deleted = append(deleted, name)
		return nil
	}}

	files, err := n.Render(loadConfig(t, "testdata/full.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Apply(context.Background(), files); err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 0 {
		t.Fatalf("first apply deleted %v", deleted)
	}

	// Drop the WireGuard tunnel and the VLAN, keeping everything else.
	without := func(files Files, ifaces ...string) Files {
		out := Files{}
		for name, content := range files {
			keep := true
			for _, iface := range ifaces {
				if strings.HasPrefix(name, n.prefix()+iface+".") || strings.HasPrefix(name, n.prefix()+iface+"-") {
					keep = false
				}
			}
			if keep {
				out[name] = content
			}
		}
		return out
	}
	next := without(files, "wg0", "eth1.20")
	if err := n.Apply(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(deleted, ","); got != "eth1.20,wg0" {
		t.Errorf("deleted %q, want eth1.20,wg0", got)
	}
	// The tunnel's key files go with it.
	entries, err := os.ReadDir(n.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), n.prefix()+"wg0-") {
			t.Errorf("key file %s outlived its tunnel", e.Name())
		}
	}

	// A plain NIC has no .netdev, so dropping its unit must leave the link
	// alone: it is the kernel's, not ours.
	deleted = nil
	if err := n.Apply(context.Background(), without(next, "eth2")); err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 0 {
		t.Errorf("deleted %v for a physical interface", deleted)
	}
}

// reloadHook runs reload when networkd is told to reload, which is when
// networkd would change the links.
type reloadHook struct {
	fakeCmd
	reload func()
}

func (r *reloadHook) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "networkctl" && len(args) > 0 && args[0] == "reload" {
		r.reload()
	}
	return r.fakeCmd.Run(ctx, name, args...)
}

// networkd keeps the addresses a link took from a delegated prefix once
// the link stops taking one, so Apply takes them off: only on a link that
// stopped, and not one networkd has since made static because the new
// unit asks for that very address.
func TestApplyTakesOffWhatADelegatedPrefixGave(t *testing.T) {
	t.Parallel()
	held := map[string][]netip.Prefix{
		"wan0":    {netip.MustParsePrefix("2001:db8:ffff::2/128")},
		"lan0":    {netip.MustParsePrefix("2001:db8:0:1::1/64")},
		"lan0.20": {netip.MustParsePrefix("2001:db8:0:2::1/64")},
	}
	var deleted []string
	cmd := &reloadHook{reload: func() {}}
	n := &Networkd{
		LinkExists: allLinks, GlobalAddrs: noGlobalAddrs, Dir: t.TempDir(), Cmd: cmd,
		HeldAddrs: func(name string) ([]netip.Prefix, error) { return held[name], nil },
		DelAddr: func(name string, p netip.Prefix) error {
			deleted = append(deleted, name+" "+p.String())
			held[name] = slices.DeleteFunc(held[name], func(q netip.Prefix) bool { return q == p })
			return nil
		},
	}
	apply := func(cfg *model.Config) {
		t.Helper()
		files, err := n.Render(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Apply(context.Background(), files); err != nil {
			t.Fatal(err)
		}
	}
	cfg := loadConfig(t, "testdata/delegated.json")
	apply(cfg)
	if len(deleted) != 0 {
		t.Fatalf("the first apply took off %v", deleted)
	}

	// lan0 goes static on its own prefix, and the uplink stops asking.
	cfg.Interfaces[0].IPv6 = model.IPv6{Mode: model.AddrNone}
	cfg.Interfaces[1].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "fd00:1::1/64"}
	cfg.Interfaces[2].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "fd00:2::1/64"}
	cmd.reload = func() {}
	apply(cfg)
	if got := strings.Join(deleted, ", "); got != "lan0 2001:db8:0:1::1/64, lan0.20 2001:db8:0:2::1/64" {
		t.Fatalf("took off %q", got)
	}

	// Back to delegated, then static with the address the prefix gave.
	// networkd makes that address its own while it reloads.
	held["lan0"] = []netip.Prefix{netip.MustParsePrefix("2001:db8:0:1::1/64")}
	cfg = loadConfig(t, "testdata/delegated.json")
	apply(cfg)
	deleted = nil
	cfg.Interfaces[1].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:0:1::1/64"}
	cmd.reload = func() { held["lan0"] = nil }
	apply(cfg)
	if len(deleted) != 0 {
		t.Errorf("took off %v, which networkd had made static", deleted)
	}
}

// The kernel's side: the address that expires goes and takes its prefix
// route with it, while the static one and the link-local one stay.
func TestApplyTakesOffADelegatedAddressInKernel(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	link := netnstest.Dummy(t, "lan0", "192.168.1.1/24")
	delegated := netip.MustParsePrefix("2001:db8:0:1::1/64")
	static := netip.MustParsePrefix("fd00:1::1/64")
	if err := netlink.AddDynamicAddr(link.Index, delegated, time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddAddr(link.Index, static); err != nil {
		t.Fatal(err)
	}
	n := &Networkd{Dir: t.TempDir(), Cmd: &fakeCmd{}}
	unit := n.networkFile("lan0")
	if _, err := n.Write(Files{unit: "[Match]\nName=lan0\n\n[Network]\nDHCPPrefixDelegation=yes\n"}); err != nil {
		t.Fatal(err)
	}
	if err := n.Apply(context.Background(), Files{unit: "[Match]\nName=lan0\n\n[Network]\nAddress=fd00:1::1/64\n"}); err != nil {
		t.Fatal(err)
	}

	addrs, err := netlink.Addrs(unix.AF_INET6)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	linkLocal := false
	for _, a := range addrs {
		if a.LinkIndex != link.Index {
			continue
		}
		if a.IPNet.IP.IsLinkLocalUnicast() {
			linkLocal = true
			continue
		}
		left = append(left, a.IPNet.String())
	}
	if !slices.Equal(left, []string{static.String()}) {
		t.Errorf("addresses left %v, want only %s", left, static)
	}
	if !linkLocal {
		t.Error("the link-local address went too")
	}
	routes, err := netlink.Routes(unix.AF_INET6, netlink.RouteFilter{LinkIndex: link.Index})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range routes {
		if r.Dst != nil && r.Dst.String() == "2001:db8:0:1::/64" {
			t.Errorf("the delegated prefix's route stayed: %+v", r)
		}
	}
}

func TestApplyRefusesForeignNames(t *testing.T) {
	t.Parallel()
	n := &Networkd{LinkExists: allLinks, Dir: t.TempDir(), Cmd: &fakeCmd{}}
	for _, name := range []string{"20-wired.network", "../00-ostiole-x.network", "00-ostiole-../x"} {
		if err := n.Apply(context.Background(), Files{name: "x"}); err == nil {
			t.Errorf("Apply accepted %q", name)
		}
	}
}

func TestApplyReportsReloadFailure(t *testing.T) {
	t.Parallel()
	n := &Networkd{LinkExists: allLinks, Dir: t.TempDir(), Cmd: &fakeCmd{err: errors.New("exit 1")}}
	err := n.Apply(context.Background(), Files{"00-ostiole-eth0.network": "x"})
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
}

func TestDiscoverFindsLoopback(t *testing.T) {
	t.Parallel()
	links, err := Discover()
	if err != nil {
		t.Skipf("netlink unavailable: %v", err)
	}
	for _, l := range links {
		if l.Kind == "loopback" && l.Name == "lo" {
			if !l.Up || l.MTU == 0 {
				t.Errorf("lo = %+v", l)
			}
			return
		}
	}
	t.Fatalf("no loopback in %+v", links)
}

func TestAutoBackendFollowsNetworkd(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := &fakeCmd{networkd: "inactive"}
	a := &Auto{Networkd: &Networkd{LinkExists: allLinks, GlobalAddrs: noGlobalAddrs, Dir: dir, Cmd: cmd}, Log: slog.New(slog.DiscardHandler)}
	files, err := a.Render(loadConfig(t, "testdata/minimal.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("render = %v, %v", files, err)
	}
	if a.Name() != "none" {
		t.Errorf("Name() = %q while inactive", a.Name())
	}
	if err := a.Apply(context.Background(), files); err != nil {
		t.Fatal(err)
	}
	if snap, _ := a.Networkd.Snapshot(); len(snap) != 0 {
		t.Error("units written while networkd inactive")
	}
	for _, c := range cmd.calls {
		if c[0] == "networkctl" {
			t.Errorf("networkctl called while inactive: %v", c)
		}
	}

	cmd.networkd = "active"
	if a.Name() != "systemd-networkd" {
		t.Errorf("Name() = %q while active", a.Name())
	}
	if err := a.Apply(context.Background(), files); err != nil {
		t.Fatal(err)
	}
	if snap, _ := a.Networkd.Snapshot(); len(snap) != len(files) {
		t.Errorf("units not written while active: %v", snap.Names())
	}
}

// The bond modes and hash policies Ostiole offers have to be names
// networkd accepts, which are the bonding driver's own, or networkd refuses
// the unit when it reads it rather than at apply. The lists are
// systemd.netdev(5)'s.
func TestBondSettingsUseKernelNames(t *testing.T) {
	t.Parallel()
	modes := []string{"balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb"}
	for _, mode := range model.BondModes {
		if !slices.Contains(modes, string(mode)) {
			t.Errorf("bond mode %q is not one networkd knows", mode)
		}
	}
	policies := []string{"layer2", "layer3+4", "layer2+3", "encap2+3", "encap3+4"}
	for _, policy := range model.HashPolicies {
		if !slices.Contains(policies, policy) {
			t.Errorf("transmit hash policy %q is not one networkd knows", policy)
		}
	}
}

// networkd gives a bridge or bond a hardware address of its own choosing
// when it makes one, so a pinned address goes in the .netdev that makes
// it, and a bridge's in the .network for a link that already exists. A
// bond's is not changed while it is up.
func TestRenderPinsABridgeOrBondsHardwareAddress(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/aggregated.json")
	files, err := (&Networkd{}).Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, unit := range files {
		if strings.Contains(unit, "MACAddress=") {
			t.Errorf("%s pins an address none was set for:\n%s", name, unit)
		}
	}
	macs := map[string]string{"br0": "02:00:5e:00:53:01", "bond0": "02:00:5e:00:53:02", "bond1": "02:00:5e:00:53:03"}
	for i, in := range cfg.Interfaces {
		cfg.Interfaces[i].MACAddress = macs[in.Name]
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if files, err = (&Networkd{}).Render(cfg); err != nil {
		t.Fatal(err)
	}
	for name, mac := range macs {
		if unit := files["00-ostiole-"+name+".netdev"]; !strings.Contains(unit, "[NetDev]\nName="+name+"\n") || !strings.Contains(unit, "\nMACAddress="+mac+"\n") {
			t.Errorf("%s.netdev does not pin %s:\n%s", name, mac, unit)
		}
	}
	if unit := files["00-ostiole-br0.network"]; !strings.Contains(unit, "[Link]") || !strings.Contains(unit, "\nMACAddress="+macs["br0"]+"\n") {
		t.Errorf("br0.network does not pin %s:\n%s", macs["br0"], unit)
	}
	if unit := files["00-ostiole-bond0.network"]; strings.Contains(unit, "MACAddress=") {
		t.Errorf("bond0.network changes the address of a bond that is up:\n%s", unit)
	}
}

// A bridge or bond member must end up attached to its master, and never
// carry addressing of its own.
func TestRenderEnslavesMembers(t *testing.T) {
	t.Parallel()
	files, err := (&Networkd{}).Render(loadConfig(t, "testdata/aggregated.json"))
	if err != nil {
		t.Fatal(err)
	}
	for member, want := range map[string]string{
		"eth0": "Bond=bond0",
		"eth1": "Bond=bond0",
		"eth2": "Bridge=br0",
		"eth3": "Bridge=br0",
		"eth4": "Bond=bond1",
	} {
		unit := files["00-ostiole-"+member+".network"]
		if !strings.Contains(unit, want) {
			t.Errorf("%s is not attached to its master:\n%s", member, unit)
		}
		if strings.Contains(unit, "Address=") || strings.Contains(unit, "DHCP=") {
			t.Errorf("%s carries addressing of its own:\n%s", member, unit)
		}
		if !strings.Contains(unit, "LinkLocalAddressing=no") {
			t.Errorf("%s should have no link-local address:\n%s", member, unit)
		}
	}
	// The bond itself keeps the addressing and comes up without carrier,
	// so a switch that is not ready yet does not leave it unconfigured.
	bond := files["00-ostiole-bond0.network"]
	if !strings.Contains(bond, "ConfigureWithoutCarrier=yes") || !strings.Contains(bond, "DHCP=ipv4") {
		t.Errorf("bond0 unit:\n%s", bond)
	}
}

func TestRenderPortVLANs(t *testing.T) {
	t.Parallel()
	none4 := model.IPv4{Mode: model.AddrNone}
	none6 := model.IPv6{Mode: model.AddrNone}
	vlan := func(name, parent string, id uint16, addr string) model.Interface {
		return model.Interface{
			Name: name, Zone: "lan", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: addr},
			IPv6: none6,
			VLAN: &model.VLAN{Parent: parent, ID: id},
		}
	}
	br := model.Interface{
		Name: "br0", Zone: "lan", Enabled: true,
		IPv4:   model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/24"},
		IPv6:   none6,
		Bridge: &model.Bridge{Members: []string{"eth2"}},
	}
	bond := model.Interface{
		Name: "bond0", Zone: "lan", Enabled: true,
		IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/24"},
		IPv6: none6,
		Bond: &model.Bond{Members: []string{"eth2"}, Mode: model.BondActiveBackup},
	}
	pppoe := model.Interface{
		Name: "ppp0", Zone: "wan", Enabled: true,
		IPv4:  model.IPv4{Mode: model.AddrPPP},
		IPv6:  none6,
		PPPoE: &model.PPPoE{Parent: "eth2", Username: "user@example.com", Password: "secret"},
	}

	cases := []struct {
		name  string
		extra []model.Interface
		want  string
	}{
		{
			name: "bridge port configured",
			extra: []model.Interface{
				br,
				{Name: "eth2", Description: "Switch port", Enabled: true, IPv4: none4, IPv6: none6},
				vlan("eth2.10", "eth2", 10, "198.51.100.1/25"),
			},
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Network]\nDescription=Switch port\nLinkLocalAddressing=no\nBridge=br0\nVLAN=eth2.10\n",
		},
		{
			name: "bridge port unconfigured",
			extra: []model.Interface{
				br,
				vlan("eth2.10", "eth2", 10, "198.51.100.1/25"),
			},
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Network]\nDescription=Port on br0 (managed by ostiole)\nLinkLocalAddressing=no\nBridge=br0\nVLAN=eth2.10\n",
		},
		{
			name: "bond port",
			extra: []model.Interface{
				bond,
				vlan("eth2.10", "eth2", 10, "198.51.100.1/25"),
			},
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Network]\nDescription=Port on bond0 (managed by ostiole)\nLinkLocalAddressing=no\nBond=bond0\nVLAN=eth2.10\n",
		},
		{
			name: "PPPoE parent configured",
			extra: []model.Interface{
				pppoe,
				{Name: "eth2", Description: "DSL wire", Enabled: true, IPv4: none4, IPv6: none6},
				vlan("eth2.10", "eth2", 10, "198.51.100.1/25"),
			},
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Network]\nDescription=DSL wire\nLinkLocalAddressing=no\nVLAN=eth2.10\n",
		},
		{
			name: "PPPoE parent unconfigured",
			extra: []model.Interface{
				pppoe,
				vlan("eth2.10", "eth2", 10, "198.51.100.1/25"),
			},
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Network]\nDescription=Carries the PPPoE session ppp0 (managed by ostiole)\nLinkLocalAddressing=no\nVLAN=eth2.10\n",
		},
		{
			name: "two VLANs on one port sorted",
			extra: []model.Interface{
				bond,
				{Name: "eth2", Description: "Bond trunk", Enabled: true, IPv4: none4, IPv6: none6},
				vlan("eth2.20", "eth2", 20, "198.51.100.129/25"),
				vlan("eth2.10", "eth2", 10, "198.51.100.1/25"),
			},
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Network]\nDescription=Bond trunk\nLinkLocalAddressing=no\nBond=bond0\nVLAN=eth2.10\nVLAN=eth2.20\n",
		},
		{
			name: "disabled port",
			extra: []model.Interface{
				br,
				{Name: "eth2", Description: "Parked port", Enabled: false, IPv4: none4, IPv6: none6},
				vlan("eth2.10", "eth2", 10, "198.51.100.1/25"),
			},
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Link]\nActivationPolicy=down\n\n" +
				"[Network]\nDescription=Parked port\nLinkLocalAddressing=no\n",
		},
		{
			name: "port with no VLAN unchanged",
			extra: []model.Interface{
				br,
			},
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Network]\nDescription=Port on br0 (managed by ostiole)\nLinkLocalAddressing=no\nBridge=br0\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := loadConfig(t, "testdata/minimal.json")
			cfg.Interfaces = append(cfg.Interfaces, tc.extra...)
			files, err := (&Networkd{}).Render(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got := files["00-ostiole-eth2.network"]; got != tc.want {
				t.Errorf("00-ostiole-eth2.network mismatch\n--- got ---\n%s--- want ---\n%s", got, tc.want)
			}
		})
	}
}

// An unconfigured physical parent or port boots at 1500, which makes the
// kernel refuse a jumbo VLAN and cap a jumbo bridge. Raising it to the
// largest MTU above 1500 needed above it keeps the virtual link's MTU
// without shrinking a trunk for smaller MTUs or overriding configured links.
func TestRenderRaisesUnconfiguredLowerMTU(t *testing.T) {
	t.Parallel()
	none6 := model.IPv6{Mode: model.AddrNone}
	vlan := func(name, parent string, id uint16, mtu int, addr string) model.Interface {
		return model.Interface{
			Name: name, Zone: "lan", Enabled: true, MTU: mtu,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: addr},
			IPv6: none6,
			VLAN: &model.VLAN{Parent: parent, ID: id},
		}
	}
	cases := []struct {
		name  string
		extra []model.Interface
		unit  string
		want  string
	}{
		{
			name:  "jumbo VLAN raises unconfigured trunk",
			extra: []model.Interface{vlan("eth2.10", "eth2", 10, 9000, "198.51.100.1/25")},
			unit:  "00-ostiole-eth2.network",
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Link]\nMTUBytes=9000\n\n" +
				"[Network]\nDescription=VLAN trunk (managed by ostiole)\nLinkLocalAddressing=no\nVLAN=eth2.10\n",
		},
		{
			name: "two VLANs take the highest jumbo MTU",
			extra: []model.Interface{
				vlan("eth2.10", "eth2", 10, 4000, "198.51.100.1/25"),
				vlan("eth2.20", "eth2", 20, 9000, "198.51.100.129/25"),
			},
			unit: "00-ostiole-eth2.network",
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Link]\nMTUBytes=9000\n\n" +
				"[Network]\nDescription=VLAN trunk (managed by ostiole)\nLinkLocalAddressing=no\nVLAN=eth2.10\nVLAN=eth2.20\n",
		},
		{
			name:  "non-jumbo VLAN leaves trunk untouched",
			extra: []model.Interface{vlan("eth2.10", "eth2", 10, 1400, "198.51.100.1/25")},
			unit:  "00-ostiole-eth2.network",
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Network]\nDescription=VLAN trunk (managed by ostiole)\nLinkLocalAddressing=no\nVLAN=eth2.10\n",
		},
		{
			name: "jumbo bridge raises unconfigured port",
			extra: []model.Interface{{
				Name: "br0", Zone: "lan", Enabled: true, MTU: 9000,
				IPv4:   model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/25"},
				IPv6:   none6,
				Bridge: &model.Bridge{Members: []string{"eth2"}},
			}},
			unit: "00-ostiole-eth2.network",
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Link]\nMTUBytes=9000\n\n" +
				"[Network]\nDescription=Port on br0 (managed by ostiole)\nLinkLocalAddressing=no\nBridge=br0\n",
		},
		{
			name: "jumbo bond raises unconfigured port",
			extra: []model.Interface{{
				Name: "bond0", Zone: "lan", Enabled: true, MTU: 9000,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/25"},
				IPv6: none6,
				Bond: &model.Bond{Members: []string{"eth2"}, Mode: model.BondActiveBackup},
			}},
			unit: "00-ostiole-eth2.network",
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Link]\nMTUBytes=9000\n\n" +
				"[Network]\nDescription=Port on bond0 (managed by ostiole)\nLinkLocalAddressing=no\nBond=bond0\n",
		},
		{
			name: "bridge port carrying a higher jumbo VLAN takes the max",
			extra: []model.Interface{
				{
					Name: "br0", Zone: "lan", Enabled: true, MTU: 4000,
					IPv4:   model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/25"},
					IPv6:   none6,
					Bridge: &model.Bridge{Members: []string{"eth2"}},
				},
				vlan("eth2.10", "eth2", 10, 9000, "198.51.100.129/25"),
			},
			unit: "00-ostiole-eth2.network",
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Link]\nMTUBytes=9000\n\n" +
				"[Network]\nDescription=Port on br0 (managed by ostiole)\nLinkLocalAddressing=no\nBridge=br0\nVLAN=eth2.10\n",
		},
		{
			name: "PPPoE parent carrying a jumbo VLAN gets its MTU",
			extra: []model.Interface{
				{
					Name: "ppp0", Zone: "wan", Enabled: true,
					IPv4:  model.IPv4{Mode: model.AddrPPP},
					IPv6:  none6,
					PPPoE: &model.PPPoE{Parent: "eth2", Username: "user@example.com", Password: "secret"},
				},
				vlan("eth2.10", "eth2", 10, 9000, "198.51.100.1/25"),
			},
			unit: "00-ostiole-eth2.network",
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Link]\nMTUBytes=9000\n\n" +
				"[Network]\nDescription=Carries the PPPoE session ppp0 (managed by ostiole)\nLinkLocalAddressing=no\nVLAN=eth2.10\n",
		},
		{
			name: "disabled jumbo VLAN still raises trunk to match its netdev",
			extra: []model.Interface{{
				Name: "eth2.10", Zone: "lan", Enabled: false, MTU: 9000,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/25"},
				IPv6: none6,
				VLAN: &model.VLAN{Parent: "eth2", ID: 10},
			}},
			unit: "00-ostiole-eth2.network",
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Link]\nMTUBytes=9000\n\n" +
				"[Network]\nDescription=VLAN trunk (managed by ostiole)\nLinkLocalAddressing=no\nVLAN=eth2.10\n",
		},
		{
			name: "configured port with default MTU inherits jumbo master MTU",
			extra: []model.Interface{
				{
					Name: "br0", Zone: "lan", Enabled: true, MTU: 9000,
					IPv4:   model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/25"},
					IPv6:   none6,
					Bridge: &model.Bridge{Members: []string{"eth2"}},
				},
				{
					Name: "eth2", Description: "Uplink port", Enabled: true,
					IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: none6,
				},
			},
			unit: "00-ostiole-eth2.network",
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Link]\nMTUBytes=9000\n\n" +
				"[Network]\nDescription=Uplink port\nLinkLocalAddressing=no\nBridge=br0\n",
		},
		{
			name: "configured unaddressed physical trunk inherits jumbo VLAN MTU",
			extra: []model.Interface{
				{
					Name: "eth2", Description: "Tagged uplink", Enabled: true,
					IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: none6,
				},
				vlan("eth2.10", "eth2", 10, 9000, "198.51.100.1/25"),
			},
			unit: "00-ostiole-eth2.network",
			want: fileHeader +
				"[Match]\nName=eth2\n\n" +
				"[Link]\nMTUBytes=9000\n\n" +
				"[Network]\nDescription=Tagged uplink\nDHCP=no\nLLMNR=no\nMulticastDNS=no\nLLDP=no\nEmitLLDP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\nVLAN=eth2.10\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := loadConfig(t, "testdata/minimal.json")
			cfg.Interfaces = append(cfg.Interfaces, tc.extra...)
			files, err := (&Networkd{}).Render(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got := files[tc.unit]; got != tc.want {
				t.Errorf("%s mismatch\n--- got ---\n%s--- want ---\n%s", tc.unit, got, tc.want)
			}
		})
	}

	t.Run("configured parent with explicit MTU is not overridden", func(t *testing.T) {
		t.Parallel()
		cfg := loadConfig(t, "testdata/minimal.json")
		cfg.Interfaces = append(cfg.Interfaces,
			model.Interface{
				Name: "eth2", Zone: "lan", Enabled: true, MTU: 4000,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/25"},
				IPv6: none6,
			},
			vlan("eth2.10", "eth2", 10, 9000, "198.51.100.129/25"),
		)
		files, err := (&Networkd{}).Render(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := files["00-ostiole-eth2.network"]; !strings.Contains(got, "\nMTUBytes=4000\n") || strings.Contains(got, "MTUBytes=9000") {
			t.Errorf("00-ostiole-eth2.network overrode explicit parent MTU:\n%s", got)
		}
	})

	t.Run("addressed parent with default MTU is not silently raised", func(t *testing.T) {
		t.Parallel()
		cfg := loadConfig(t, "testdata/minimal.json")
		cfg.Interfaces = append(cfg.Interfaces,
			model.Interface{
				Name: "br0", Zone: "lan", Enabled: true,
				IPv4:   model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/25"},
				IPv6:   none6,
				Bridge: &model.Bridge{Members: []string{"eth2"}},
			},
			vlan("br0.10", "br0", 10, 9000, "198.51.100.129/25"),
		)
		files, err := (&Networkd{}).Render(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, unit := range []string{"00-ostiole-br0.netdev", "00-ostiole-br0.network", "00-ostiole-eth2.network"} {
			if strings.Contains(files[unit], "MTUBytes=") {
				t.Errorf("%s raised an addressed L3 parent or its port:\n%s", unit, files[unit])
			}
		}
	})

	t.Run("stacked unaddressed virtual links propagate jumbo MTU downward", func(t *testing.T) {
		t.Parallel()
		none4 := model.IPv4{Mode: model.AddrNone}
		for _, tc := range []struct {
			name  string
			extra []model.Interface
			units []string
		}{
			{
				name: "VLAN on unaddressed bond on physical port",
				extra: []model.Interface{
					{Name: "bond0", Enabled: true, IPv4: none4, IPv6: none6, Bond: &model.Bond{Members: []string{"eth2"}, Mode: model.BondLACP}},
					vlan("bond0.10", "bond0", 10, 9000, "198.51.100.1/25"),
				},
				units: []string{"00-ostiole-bond0.netdev", "00-ostiole-bond0.network", "00-ostiole-eth2.network"},
			},
			{
				name: "bridge on VLAN on physical trunk",
				extra: []model.Interface{
					{Name: "eth2.10", Enabled: true, IPv4: none4, IPv6: none6, VLAN: &model.VLAN{Parent: "eth2", ID: 10}},
					{Name: "br0", Zone: "lan", Enabled: true, MTU: 9000, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/25"}, IPv6: none6, Bridge: &model.Bridge{Members: []string{"eth2.10"}}},
				},
				units: []string{"00-ostiole-eth2.10.netdev", "00-ostiole-eth2.10.network", "00-ostiole-eth2.network"},
			},
			{
				name: "QinQ VLAN on unaddressed VLAN on physical trunk",
				extra: []model.Interface{
					{Name: "eth2.10", Enabled: true, IPv4: none4, IPv6: none6, VLAN: &model.VLAN{Parent: "eth2", ID: 10}},
					vlan("eth2.10.20", "eth2.10", 20, 9000, "198.51.100.1/25"),
				},
				units: []string{"00-ostiole-eth2.10.netdev", "00-ostiole-eth2.10.network", "00-ostiole-eth2.network"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cfg := loadConfig(t, "testdata/minimal.json")
				cfg.Interfaces = append(cfg.Interfaces, tc.extra...)
				files, err := (&Networkd{}).Render(cfg)
				if err != nil {
					t.Fatal(err)
				}
				for _, unit := range tc.units {
					if !strings.Contains(files[unit], "MTUBytes=9000\n") {
						t.Errorf("%s missing MTUBytes=9000:\n%s", unit, files[unit])
					}
				}
			})
		}
	})
}

// Raising an existing VLAN from 1500 to 9000 hits ERANGE in the kernel if
// the VLAN is reconfigured before its parent's MTU is raised. Apply raises
// lower links bottom-up before calling networkctl reload/reconfigure.
func TestApplyRaisesLowerMTUsBeforeReloadInKernel(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	netnstest.Dummy(t, "eth0")
	netnstest.VLAN(t, "dmz", "eth0", 10, 0x8100)
	netnstest.Dummy(t, "p1")
	netnstest.Bridge(t, "br0", "p1")
	netnstest.VLAN(t, "br0.20", "br0", 20, 0x8100)

	none4 := model.IPv4{Mode: model.AddrNone}
	none6 := model.IPv6{Mode: model.AddrNone}
	cfg := loadConfig(t, "testdata/minimal.json")
	cfg.Interfaces = []model.Interface{
		{
			Name: "dmz", Zone: "lan", Enabled: true, MTU: 9000,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/25"},
			IPv6: none6,
			VLAN: &model.VLAN{Parent: "eth0", ID: 10},
		},
		{
			Name: "br0", Enabled: true, IPv4: none4, IPv6: none6,
			Bridge: &model.Bridge{Members: []string{"p1"}},
		},
		{
			Name: "br0.20", Zone: "lan", Enabled: true, MTU: 9000,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.129/25"},
			IPv6: none6,
			VLAN: &model.VLAN{Parent: "br0", ID: 20},
		},
	}

	var observed []string
	n := &Networkd{
		Dir: t.TempDir(),
		Cmd: cmdFunc(func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "reconfigure" {
				// Simulate networkd raising upper VLANs first (alphabetical
				// order puts br0.20 and dmz before eth0 and p1). Without
				// Apply raising lower links first, the kernel rejects both
				// with ERANGE.
				for _, name := range []string{"dmz", "br0.20"} {
					l, err := netlink.LinkByName(name)
					if err != nil {
						return nil, err
					}
					if err := netlink.SetLinkMTU(l.Index, 9000); err != nil {
						return nil, err
					}
					observed = append(observed, name)
				}
			}
			return nil, nil
		}),
	}
	files, err := n.Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Apply(context.Background(), files); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !slices.Equal(observed, []string{"dmz", "br0.20"}) {
		t.Fatalf("reconfigure callback saw %v", observed)
	}
	for _, name := range []string{"eth0", "dmz", "p1", "br0", "br0.20"} {
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if l.MTU != 9000 {
			t.Errorf("%s MTU = %d, want 9000", name, l.MTU)
		}
	}
}

type cmdFunc func(context.Context, string, ...string) ([]byte, error)

func (f cmdFunc) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return f(ctx, name, args...)
}

// Every plain key in a .network file belongs to the section above it, so
// a VLAN written after [DHCPv6] opens would be read as a DHCP setting and
// rejected. This caught exactly that.
func TestRenderKeepsKeysInTheirSection(t *testing.T) {
	t.Parallel()
	files, err := (&Networkd{}).Render(loadConfig(t, "testdata/delegated.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, unit := range files {
		if !strings.HasSuffix(name, ".network") {
			continue
		}
		section := ""
		for line := range strings.SplitSeq(unit, "\n") {
			switch {
			case strings.HasPrefix(line, "["):
				section = strings.Trim(line, "[]")
			case strings.HasPrefix(line, "VLAN=") && section != "Network":
				t.Errorf("%s: VLAN belongs in [Network], found it in [%s]", name, section)
			case strings.HasPrefix(line, "Address=") && section != "Network":
				t.Errorf("%s: Address belongs in [Network], found it in [%s]", name, section)
			}
		}
	}
}

// A WAN asks its ISP for a prefix and the inside interfaces each take a
// piece of it, without networkd also advertising it: dnsmasq does that.
func TestRenderPrefixDelegation(t *testing.T) {
	t.Parallel()
	files, err := (&Networkd{}).Render(loadConfig(t, "testdata/delegated.json"))
	if err != nil {
		t.Fatal(err)
	}
	wan := files["00-ostiole-wan0.network"]
	for _, want := range []string{"PrefixDelegationHint=::/56", "WithoutRA=solicit", "UseDelegatedPrefix=yes"} {
		if !strings.Contains(wan, want) {
			t.Errorf("wan0 unit is missing %q:\n%s", want, wan)
		}
	}
	for unit, subnet := range map[string]string{
		"00-ostiole-lan0.network":    "SubnetId=0x1",
		"00-ostiole-lan0.20.network": "SubnetId=0x2",
	} {
		got := files[unit]
		if !strings.Contains(got, "DHCPPrefixDelegation=yes") || !strings.Contains(got, subnet) {
			t.Errorf("%s:\n%s", unit, got)
		}
		if !strings.Contains(got, "Announce=no") {
			t.Errorf("%s should leave advertisements to dnsmasq:\n%s", unit, got)
		}
	}
}

// A WAN given a vendor class sends it as option 60 from its DHCP client,
// and one given none sends nothing.
func TestRenderVendorClass(t *testing.T) {
	t.Parallel()
	files, err := (&Networkd{}).Render(loadConfig(t, "testdata/wan-options.json"))
	if err != nil {
		t.Fatal(err)
	}
	wan := files["00-ostiole-eth0.network"]
	_, dhcp4, ok := strings.Cut(wan, "[DHCPv4]")
	if !ok {
		t.Fatalf("eth0 unit has no [DHCPv4] section:\n%s", wan)
	}
	if section, _, _ := strings.Cut(dhcp4, "\n["); !strings.Contains(section, "VendorClassIdentifier=acme-router") {
		t.Errorf("eth0 [DHCPv4] is missing the vendor class:\n%s", wan)
	}

	files, err = (&Networkd{}).Render(loadConfig(t, "testdata/minimal.json"))
	if err != nil {
		t.Fatal(err)
	}
	if wan = files["00-ostiole-eth0.network"]; strings.Contains(wan, "VendorClassIdentifier=") {
		t.Errorf("eth0 sends a vendor class nobody set:\n%s", wan)
	}
}

// An IPv4-only dialled session's interface belongs to pppd alone; the Ethernet
// under it is brought up and left bare. An enabled IPv6 PPPoE session gets a
// narrow KeepConfiguration=yes unit so networkd accepts router advertisements
// at the learned gateway's metric without disturbing pppd's IPv4 route.
func TestRenderLeavesPPPoEToPppd(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/delegated.json")
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name: "ppp0", Zone: "wan", Enabled: true,
		IPv4:  model.IPv4{Mode: model.AddrPPP},
		IPv6:  model.IPv6{Mode: model.AddrNone},
		PPPoE: &model.PPPoE{Parent: "eth9", Username: "someone", Password: "secret"},
	})
	files, err := (&Networkd{}).Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["00-ostiole-ppp0.network"]; ok {
		t.Error("networkd was given a unit for an IPv4-only PPPoE interface")
	}
	parent := files["00-ostiole-eth9.network"]
	if !strings.Contains(parent, "LinkLocalAddressing=no") || !strings.Contains(parent, "PPPoE session ppp0") {
		t.Errorf("the link under the session:\n%s", parent)
	}
	if strings.Contains(parent, "Address=") || strings.Contains(parent, "DHCP=") {
		t.Errorf("the link under the session carries addressing:\n%s", parent)
	}
}

func TestRenderPPPoEIPv6Unit(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/delegated.json")
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{
			Name: "ppp0", Zone: "wan", Description: "Dual-stack DSL", Enabled: true,
			IPv4:  model.IPv4{Mode: model.AddrPPP},
			IPv6:  model.IPv6{Mode: model.AddrPPP, TemporaryAddresses: true},
			PPPoE: &model.PPPoE{Parent: "eth8", Username: "u", Password: "p", IPv6: true},
		},
		model.Interface{
			Name: "ppp1", Zone: "wan", Enabled: true,
			IPv4:  model.IPv4{Mode: model.AddrNone},
			IPv6:  model.IPv6{Mode: model.AddrPPP},
			PPPoE: &model.PPPoE{Parent: "eth9", Username: "u2", Password: "p2", IPv6: true},
		},
		model.Interface{
			Name: "ppp2", Zone: "wan", Enabled: false,
			IPv4:  model.IPv4{Mode: model.AddrPPP},
			IPv6:  model.IPv6{Mode: model.AddrPPP},
			PPPoE: &model.PPPoE{Parent: "eth10", Username: "u3", Password: "p3", IPv6: true},
		},
	)
	cfg.Gateways = append(cfg.Gateways,
		model.Gateway{Name: "dsl_static", Enabled: true, Interface: "ppp0", Address: "fe80::9", Priority: 0},
		model.Gateway{Name: "dsl_off", Enabled: false, Interface: "ppp0", Priority: 0},
		model.Gateway{Name: "dsl_slow", Enabled: true, Interface: "ppp0", Priority: 2},
		model.Gateway{Name: "dsl_fast", Enabled: true, Interface: "ppp0", Priority: 1},
	)
	files, err := (&Networkd{}).Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	unit, ok := files["00-ostiole-ppp0.network"]
	if !ok {
		t.Fatal("missing 00-ostiole-ppp0.network for enabled IPv6 PPPoE")
	}
	for _, want := range []string{
		"[Match]\nName=ppp0\n",
		"Description=Dual-stack DSL\n",
		"KeepConfiguration=yes\n",
		"DHCP=no\n",
		"LLMNR=no\n",
		"MulticastDNS=no\n",
		"LLDP=no\n",
		"EmitLLDP=no\n",
		"IPv6AcceptRA=yes\n",
		"IPv6PrivacyExtensions=yes\n",
		"\n[IPv6AcceptRA]\nRouteMetric=20\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("00-ostiole-ppp0.network missing %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "RouteMetric=10") || strings.Contains(unit, "RouteMetric=30") {
		t.Errorf("00-ostiole-ppp0.network picked wrong gateway metric:\n%s", unit)
	}
	if strings.Contains(unit, "LinkLocalAddressing=no") || strings.Contains(unit, "MTUBytes=") {
		t.Errorf("00-ostiole-ppp0.network must not disable link-local or set MTU:\n%s", unit)
	}

	// IPv6-only PPPoE with no learned gateway still renders IPv6AcceptRA=yes without RouteMetric=.
	unit1, ok := files["00-ostiole-ppp1.network"]
	if !ok {
		t.Fatal("missing 00-ostiole-ppp1.network for IPv6-only PPPoE")
	}
	if !strings.Contains(unit1, "KeepConfiguration=yes\n") || !strings.Contains(unit1, "IPv6AcceptRA=yes\n") {
		t.Errorf("00-ostiole-ppp1.network:\n%s", unit1)
	}
	if strings.Contains(unit1, "[IPv6AcceptRA]") || strings.Contains(unit1, "RouteMetric=") {
		t.Errorf("00-ostiole-ppp1.network has RouteMetric without a learned gateway:\n%s", unit1)
	}

	// Disabled PPPoE emits no unit.
	if _, ok := files["00-ostiole-ppp2.network"]; ok {
		t.Error("disabled PPPoE rendered a networkd unit")
	}
}

// tailscaled creates its interface and addresses it from the tailnet, so
// networkd is given nothing for it at all.
func TestRenderLeavesTailscaleToTheDaemon(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/minimal.json")
	cfg.Zones = append(cfg.Zones, model.Zone{Name: "tailnet"})
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name: model.TailscaleDevice, Zone: "tailnet", Enabled: true,
		IPv4:      model.IPv4{Mode: model.AddrNone},
		IPv6:      model.IPv6{Mode: model.AddrNone},
		Tailscale: &model.Tailscale{Port: 41641},
	})
	files, err := (&Networkd{}).Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name := range files {
		if strings.Contains(name, model.TailscaleDevice) {
			t.Errorf("networkd was given %s for an interface tailscaled owns", name)
		}
	}
}

// hostapd creates a network's device, but everything after that is
// networkd's: a bridge port or an interface with an address.
func TestRenderWirelessNetworksAreInterfaces(t *testing.T) {
	t.Parallel()
	files, err := (&Networkd{}).Render(loadConfig(t, "testdata/wireless.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name := range files {
		if strings.HasSuffix(name, ".netdev") && strings.Contains(name, "ap0") {
			t.Errorf("networkd was given %s for a device hostapd creates", name)
		}
	}
	if got := files["00-ostiole-ap0.network"]; !strings.Contains(got, "Bridge=br-lan") {
		t.Errorf("ap0 is not a port on br-lan:\n%s", got)
	}
	if got := files["00-ostiole-ap1.network"]; !strings.Contains(got, "Address=10.99.0.1/24") {
		t.Errorf("ap1 has no address of its own:\n%s", got)
	}
	radio := files["00-ostiole-wlp3s0.network"]
	if !strings.Contains(radio, "Name=wlp3s0") || strings.Contains(radio, "Bridge=") || strings.Contains(radio, "Address=") {
		t.Errorf("the radio is not an idle port:\n%s", radio)
	}
}

// The device that carries a shaped interface's incoming traffic is
// Ostiole's own doing, not an interface anybody configured. Leaving it in
// the list put it on the interfaces page as "not managed" and, worse, in
// the setup wizard's picker as a candidate LAN.
func TestDiscoverHidesTheShapingHelpers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		link netlink.Link
		want bool
	}{
		{netlink.Link{Name: "ifb-enp1s0", Kind: "ifb"}, true},
		{netlink.Link{Name: "ifb-enp0s3-aca3", Kind: "ifb"}, true},
		// Somebody else's, reported as honestly as any other unmanaged link.
		{netlink.Link{Name: "ifb0", Kind: "ifb"}, false},
		// The name alone is not enough; the kind has to match too.
		{netlink.Link{Name: "ifb-enp1s0", Kind: "dummy"}, false},
		{netlink.Link{Name: "enp1s0"}, false},
	} {
		if got := helper(tc.link); got != tc.want {
			t.Errorf("helper(%q %s) = %v, want %v", tc.link.Kind, tc.link.Name, got, tc.want)
		}
	}
}

// And the real thing, in a namespace: a helper device the shaper would
// create is not in what Discover reports.
func TestDiscoverHidesAHelperInTheKernel(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	name := model.IFBName("ostdisc0")
	if err := netlink.AddLink(name, "ifb"); err != nil {
		testenv.Unavailable(t, "cannot create an ifb here: %v", err)
	}
	links, err := Discover()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Name == name {
			t.Fatalf("%s is still reported as an interface: %+v", name, l)
		}
	}
}

// The card's own interface is the radio, which the Wireless page shows;
// the networks hostapd makes on it come after it and are listed.
func TestDiscoverHidesTheRadioItself(t *testing.T) {
	t.Parallel()
	links := []Link{
		{Name: "eth0", Index: 2},
		{Name: "wlan0", Index: 3, Wireless: true, Phy: "phy0"},
		{Name: "ap0", Index: 6, Wireless: true, Phy: "phy0"},
		{Name: "ap1", Index: 7, Wireless: true, Phy: "phy0"},
		{Name: "wlan1", Index: 8, Wireless: true, Phy: "phy1"},
	}
	var got []string
	for _, l := range withoutRadios(links) {
		got = append(got, l.Name)
	}
	if want := "eth0 ap0 ap1"; strings.Join(got, " ") != want {
		t.Errorf("kept %q, want %q", got, want)
	}
}

// A .network for a device that does not exist yet is written and loaded
// but not reconfigured: hostapd creates ap0 after networkd has been told
// about it, and networkctl refuses a name it cannot resolve.
func TestApplyReconfiguresOnlyLinksThatExist(t *testing.T) {
	t.Parallel()
	cmd := &fakeCmd{}
	n := &Networkd{Dir: t.TempDir(), Cmd: cmd, LinkExists: func(name string) bool { return name == "eth0" }, GlobalAddrs: noGlobalAddrs}
	files := Files{
		"00-ostiole-eth0.network": "[Match]\nName=eth0\n",
		"00-ostiole-ap0.network":  "[Match]\nName=ap0\n",
	}
	if err := n.Apply(context.Background(), files); err != nil {
		t.Fatal(err)
	}
	if len(cmd.calls) != 2 || cmd.calls[0][1] != "reload" {
		t.Fatalf("calls = %v", cmd.calls)
	}
	if got := strings.Join(cmd.calls[1][1:], " "); got != "reconfigure eth0" {
		t.Errorf("second call = %q, want only eth0 reconfigured", got)
	}

	// With no device at all there is a reload and nothing to reconfigure.
	cmd.calls = nil
	n.LinkExists = func(string) bool { return false }
	files["00-ostiole-eth0.network"] += "[Network]\nDHCP=yes\n"
	if err := n.Apply(context.Background(), files); err != nil {
		t.Fatal(err)
	}
	if len(cmd.calls) != 1 || cmd.calls[0][1] != "reload" {
		t.Errorf("calls = %v, want a reload alone", cmd.calls)
	}
}

// A renew asks the server to extend the lease; a release reconfigures the
// link, which drops the lease and starts discovery over.
func TestRenewRunsNetworkctl(t *testing.T) {
	t.Parallel()
	cmd := &fakeCmd{}
	n := &Networkd{LinkExists: allLinks, Dir: t.TempDir(), Cmd: cmd}
	if err := n.Renew(context.Background(), "eth0", false); err != nil {
		t.Fatal(err)
	}
	if err := n.Renew(context.Background(), "eth0", true); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"networkctl", "renew", "eth0"}, {"networkctl", "reconfigure", "eth0"}}
	if !reflect.DeepEqual(cmd.calls, want) {
		t.Errorf("calls = %v, want %v", cmd.calls, want)
	}

	failing := &fakeCmd{err: errors.New("exit 1")}
	n = &Networkd{LinkExists: allLinks, Dir: t.TempDir(), Cmd: failing}
	err := n.Renew(context.Background(), "eth0", false)
	if err == nil || !strings.Contains(err.Error(), "networkctl renew eth0") {
		t.Errorf("err = %v", err)
	}
}

// Without networkd there is no lease to renew, and the answer says so
// rather than running networkctl against a stack that is not there.
func TestAutoRenewNeedsNetworkd(t *testing.T) {
	t.Parallel()
	cmd := &fakeCmd{networkd: "inactive"}
	a := &Auto{Networkd: &Networkd{LinkExists: allLinks, Dir: t.TempDir(), Cmd: cmd}, Log: slog.New(slog.DiscardHandler)}
	if err := a.Renew(context.Background(), "eth0", false); !errors.Is(err, ErrNotRunning) {
		t.Errorf("err = %v, want ErrNotRunning", err)
	}
	for _, c := range cmd.calls {
		if c[0] == "networkctl" {
			t.Errorf("networkctl called while inactive: %v", c)
		}
	}
	cmd.networkd = "active"
	if err := a.Renew(context.Background(), "eth0", true); err != nil {
		t.Fatal(err)
	}
	last := cmd.calls[len(cmd.calls)-1]
	if !reflect.DeepEqual(last, []string{"networkctl", "reconfigure", "eth0"}) {
		t.Errorf("last call = %v", last)
	}
}

// A WireGuard private key is readable by networkd's group and nobody
// else; every other unit is world-readable, as systemd expects. Nothing
// asserted the mode before, so a refactor could have made a key 0644
// with every test green.
func TestWriteFileKeepsKeysPrivate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key := filepath.Join(dir, "wg0.key")
	unit := filepath.Join(dir, "00-ostiole-wg0.netdev")
	for path, content := range map[string]string{key: "secret", unit: "[NetDev]"} {
		if err := writeFile(path, content); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o640 {
		t.Errorf("key mode = %o, want 640", st.Mode().Perm())
	}
	if st, _ := os.Stat(unit); st.Mode().Perm() != 0o644 {
		t.Errorf("unit mode = %o, want 644", st.Mode().Perm())
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(leftovers) != 0 {
		t.Errorf("temp files left behind: %v", leftovers)
	}
}

// networkd's DHCPv6 client sends the hostname unless told not to, so the
// one toggle has to reach both clients.
func TestRenderSendsNoHostnameOverDHCPv6Unasked(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ fixture, unit, want string }{
		{"testdata/minimal.json", "00-ostiole-eth0.network", "SendHostname=no"},
		{"testdata/full.json", "00-ostiole-eth0.network", "SendHostname=yes"},
	} {
		files, err := (&Networkd{}).Render(loadConfig(t, tc.fixture))
		if err != nil {
			t.Fatal(err)
		}
		unit := files[tc.unit]
		_, dhcp6, ok := strings.Cut(unit, "[DHCPv6]")
		if !ok {
			t.Fatalf("%s has no [DHCPv6] section:\n%s", tc.unit, unit)
		}
		if section, _, _ := strings.Cut(dhcp6, "\n["); !strings.Contains(section, tc.want) {
			t.Errorf("%s [DHCPv6] is missing %s:\n%s", tc.unit, tc.want, unit)
		}
	}
}

func TestRenderWritesParsedIPs(t *testing.T) {
	t.Parallel()
	cfg := model.Starter(model.StarterOptions{LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.Gateways = nil
	wan, _ := cfg.Interface("eth0")
	wan.IPv4 = model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.2/25", Gateway: " 198.51.100.1\n"}
	wan.IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8::2/64", Gateway: " 2001:db8::1\n"}
	cfg.Routes = []model.StaticRoute{
		{ID: "r1", Enabled: true, Destination: " 198.51.100.129/25\n", Gateway: " 192.0.2.254\n", Interface: "eth1"},
	}

	files, err := (&Networkd{}).Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wanUnit := files["00-ostiole-eth0.network"]
	for _, want := range []string{"\nGateway=198.51.100.1\n", "\nGateway=2001:db8::1\n"} {
		if !strings.Contains(wanUnit, want) {
			t.Errorf("eth0 unit missing %q:\n%s", want, wanUnit)
		}
	}
	lanUnit := files["00-ostiole-eth1.network"]
	if !strings.Contains(lanUnit, "\n[Route]\nDestination=198.51.100.128/25\nGateway=192.0.2.254\n") {
		t.Errorf("eth1 unit missing cleaned static route:\n%s", lanUnit)
	}

	wan.IPv4 = model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.2/32", Gateway: " 198.51.100.1\n"}
	files, err = (&Networkd{}).Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wanUnit = files["00-ostiole-eth0.network"]
	if !strings.Contains(wanUnit, "\n[Route]\nGateway=198.51.100.1\nGatewayOnLink=yes\n") {
		t.Errorf("on-link gateway missing or uncleaned:\n%s", wanUnit)
	}

	cfg.Gateways = []model.Gateway{
		{Name: "wan4", Enabled: true, Interface: "eth0", Address: " 198.51.100.1\n"},
		{Name: "wan6", Enabled: true, Interface: "eth0", Address: " 2001:db8::1\n"},
	}
	files, err = (&Networkd{}).Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wanUnit = files["00-ostiole-eth0.network"]
	for _, want := range []string{
		"\n[Route]\nDestination=0.0.0.0/0\nGateway=198.51.100.1\nMetric=10\nGatewayOnLink=yes\n",
		"\n[Route]\nDestination=::/0\nGateway=2001:db8::1\nMetric=10\n",
	} {
		if !strings.Contains(wanUnit, want) {
			t.Errorf("gateway unit missing %q:\n%s", want, wanUnit)
		}
	}
	networkSection, _, _ := strings.Cut(wanUnit, "\n[Route]")
	if strings.Contains(networkSection, "Gateway=") {
		t.Errorf("[Network] should omit own Gateway= when gateways are configured:\n%s", wanUnit)
	}
}

// A starter whose LAN or WAN is a VLAN, bridge or bond renders the units
// networkd makes each of them from.
func TestRenderAStarterOfVirtualLinks(t *testing.T) {
	t.Parallel()
	none := func(in model.Interface) model.Interface {
		in.Enabled, in.IPv4, in.IPv6 = true, model.IPv4{Mode: model.AddrNone}, model.IPv6{Mode: model.AddrNone}
		return in
	}
	bond0 := none(model.Interface{Name: "bond0", Bond: &model.Bond{Members: []string{"eth2", "eth3"}, Mode: model.BondLACP}})
	br0 := none(model.Interface{Name: "br0", Bridge: &model.Bridge{Members: []string{"eth1"}}, MACAddress: "02:00:5e:00:53:01"})
	for _, c := range []struct {
		name   string
		opts   model.StarterOptions
		netdev []string
		vlanOn map[string]string
	}{
		{"a WAN VLAN on the LAN", model.StarterOptions{LAN: "eth0", WAN: "eth0.10",
			WANSeed: &model.WANSeed{Interface: none(model.Interface{Name: "eth0.10", VLAN: &model.VLAN{Parent: "eth0", ID: 10}})}},
			[]string{"eth0.10"}, map[string]string{"eth0": "eth0.10"}},
		{"a WAN VLAN on a bond", model.StarterOptions{LAN: "eth1", WAN: "bond0.10",
			WANSeed: &model.WANSeed{Interface: none(model.Interface{Name: "bond0.10", VLAN: &model.VLAN{Parent: "bond0", ID: 10}}),
				Supporting: []model.Interface{bond0}}},
			[]string{"bond0", "bond0.10"}, map[string]string{"bond0": "bond0.10"}},
		{"a LAN bridge with the WAN on it", model.StarterOptions{LAN: "br0", WAN: "br0.10",
			LANSeed: &model.LANSeed{Interface: br0},
			WANSeed: &model.WANSeed{Interface: none(model.Interface{Name: "br0.10", VLAN: &model.VLAN{Parent: "br0", ID: 10}}),
				Supporting: []model.Interface{br0}}},
			[]string{"br0", "br0.10"}, map[string]string{"br0": "br0.10"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.opts.LANAddress = "192.168.1.1/24"
			cfg := model.Starter(c.opts)
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			files, err := (&Networkd{}).Render(cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range c.netdev {
				if _, ok := files["00-ostiole-"+name+".netdev"]; !ok {
					t.Errorf("no netdev for %s: %v", name, files.Names())
				}
			}
			for parent, vlan := range c.vlanOn {
				if u := files["00-ostiole-"+parent+".network"]; !strings.Contains(u, "VLAN="+vlan+"\n") {
					t.Errorf("%s does not carry %s:\n%s", parent, vlan, u)
				}
			}
		})
	}
}

// A handover reconfigures only the links that are there: networkctl refuses
// a name it cannot resolve, and networkd configures the rest as they appear.
func TestExistingLinksLeavesOutWhatIsNotThere(t *testing.T) {
	t.Parallel()
	n := &Networkd{LinkExists: func(name string) bool { return name != "bond0" }}
	files := Files{"00-ostiole-bond0.netdev": "", "00-ostiole-bond0.network": "", "00-ostiole-eth0.network": "", "00-ostiole-eth1.network": ""}
	if got := n.ExistingLinks(files); !slices.Equal(got, []string{"eth0", "eth1"}) {
		t.Errorf("ExistingLinks = %v, want eth0 and eth1", got)
	}
}

// A DHCPv6 link takes its default route from router advertisements, so the
// gateway's metric goes there too, or failover cannot find the route by it.
func TestADHCPv6LinkPutsItsGatewayMetricOnTheAdvertisedRoute(t *testing.T) {
	t.Parallel()
	wan := func(name string) model.Interface {
		return model.Interface{Name: name, Zone: "wan", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrDHCP}}
	}
	cfg := &model.Config{
		Version:    model.SchemaVersion,
		Zones:      []model.Zone{{Name: "wan", External: true}},
		Interfaces: []model.Interface{wan("wan0"), wan("wan1"), wan("wan2")},
		Gateways: []model.Gateway{
			{Name: "gw0", Enabled: true, Interface: "wan0"},
			{Name: "gw1", Enabled: true, Interface: "wan1", Priority: 1},
			{Name: "gw2", Enabled: true, Interface: "wan2", Address: "2001:db8::1"},
		},
		NAT: model.NAT{Outbound: model.OutboundNAT{Mode: model.OutboundAutomatic}},
	}
	files, err := (&Networkd{}).Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ra := func(unit string) string {
		_, after, _ := strings.Cut(unit, "[IPv6AcceptRA]\n")
		section, _, _ := strings.Cut(after, "\n[")
		return section
	}
	for name, want := range map[string]string{"wan0": "RouteMetric=10\n", "wan1": "RouteMetric=20\n"} {
		if got := ra(files["00-ostiole-"+name+".network"]); !strings.Contains(got, want) {
			t.Errorf("%s [IPv6AcceptRA] = %q, want %q", name, got, want)
		}
	}
	if got := ra(files["00-ostiole-wan2.network"]); strings.Contains(got, "RouteMetric=") {
		t.Errorf("wan2 [IPv6AcceptRA] = %q, want no metric for a gateway with an address", got)
	}
}

func TestCatchAllUnitOwnershipOrderingAndLinks(t *testing.T) {
	t.Parallel()
	if "00-ostiole-zzzz.network" >= NetworkdCatchAll || NetworkdCatchAll >= "05-eth1.network" {
		t.Fatalf("unexpected lexical ordering for %q", NetworkdCatchAll)
	}
	if !IsOwnedUnit(NetworkdCatchAll) || !IsOwnedUnit("00-ostiole-eth0.network") {
		t.Error("IsOwnedUnit rejected owned unit")
	}
	for _, bad := range []string{"05-eth1.network", "../01-ostiole-unmanaged.network", "00-ostiole-/x.network"} {
		if IsOwnedUnit(bad) {
			t.Errorf("IsOwnedUnit(%q) = true, want false", bad)
		}
	}

	dir := t.TempDir()
	// Foreign unit stays untouched by Write and hidden from Snapshot.
	if err := os.WriteFile(filepath.Join(dir, "05-eth1.network"), []byte("[Match]\nName=eth1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	n := &Networkd{Dir: dir, LinkExists: func(string) bool { return true }}
	files := Files{
		"00-ostiole-eth0.network": "[Match]\nName=eth0\n",
		NetworkdCatchAll:          renderCatchAll(),
	}
	if changed, err := n.Write(files); err != nil || !changed {
		t.Fatalf("Write = %v, %v", changed, err)
	}
	snap, err := n.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap) != 2 || snap[NetworkdCatchAll] == "" || snap["00-ostiole-eth0.network"] == "" {
		t.Errorf("Snapshot = %v", snap.Names())
	}
	if links := n.ExistingLinks(files); !slices.Equal(links, []string{"eth0"}) {
		t.Errorf("ExistingLinks = %v, want [eth0] (catch-all must not be reconfigured)", links)
	}
	if _, err := n.Write(Files{"05-eth1.network": "nope"}); err == nil {
		t.Error("Write accepted a foreign filename")
	}
}

func TestApplyFlushesVanishedPhysicalLinkAndKeepsPPPoEIPv4(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := &fakeCmd{}
	var deletedAddrs []string
	var deletedLinks []string
	var queried []string
	n := &Networkd{
		Dir:        dir,
		Cmd:        cmd,
		LinkExists: func(string) bool { return true },
		GlobalAddrs: func(name string, ipv6Only bool) ([]netip.Prefix, error) {
			if ipv6Only {
				queried = append(queried, name+":v6")
				return []netip.Prefix{netip.MustParsePrefix("2001:db8:1::10/64")}, nil
			}
			queried = append(queried, name+":all")
			return []netip.Prefix{
				netip.MustParsePrefix("198.51.100.10/24"),
				netip.MustParsePrefix("2001:db8:2::10/64"),
			}, nil
		},
		DelAddr: func(name string, p netip.Prefix) error {
			deletedAddrs = append(deletedAddrs, name+":"+p.String())
			return nil
		},
		DelLink: func(name string) error {
			deletedLinks = append(deletedLinks, name)
			return nil
		},
	}

	before := Files{
		"00-ostiole-eth0.network":    "[Match]\nName=eth0\n",
		"00-ostiole-eth1.network":    "[Match]\nName=eth1\n",
		"00-ostiole-ppp0.network":    "[Match]\nName=ppp0\n\n[Network]\nKeepConfiguration=yes\nIPv6AcceptRA=yes\n",
		"00-ostiole-eth0.10.netdev":  "[NetDev]\nName=eth0.10\nKind=vlan\n",
		"00-ostiole-eth0.10.network": "[Match]\nName=eth0.10\n",
		NetworkdCatchAll:             renderCatchAll(),
	}
	if _, err := n.Write(before); err != nil {
		t.Fatal(err)
	}
	// Drop eth1 (physical), ppp0 (KeepConfiguration IPv6 unit), and eth0.10 (virtual netdev).
	after := Files{
		"00-ostiole-eth0.network": "[Match]\nName=eth0\n",
		NetworkdCatchAll:          renderCatchAll(),
	}
	if err := n.Apply(context.Background(), after); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !slices.Equal(queried, []string{"eth1:all", "ppp0:v6"}) {
		t.Errorf("GlobalAddrs queried = %v, want [eth1:all ppp0:v6]", queried)
	}
	wantDelAddrs := []string{"eth1:198.51.100.10/24", "eth1:2001:db8:2::10/64", "ppp0:2001:db8:1::10/64"}
	if !slices.Equal(deletedAddrs, wantDelAddrs) {
		t.Errorf("DelAddr = %v, want %v", deletedAddrs, wantDelAddrs)
	}
	if !slices.Equal(deletedLinks, []string{"eth0.10"}) {
		t.Errorf("DelLink = %v, want [eth0.10] (physical eth1 and ppp0 must not be deleted)", deletedLinks)
	}

	// Reverting to an empty file set removes the catch-all too and hands
	// control back, so remaining physical links must not have their live
	// addresses flushed.
	queried = nil
	deletedAddrs = nil
	if err := n.Apply(context.Background(), Files{}); err != nil {
		t.Fatalf("empty Apply: %v", err)
	}
	if len(queried) != 0 || len(deletedAddrs) != 0 {
		t.Errorf("empty Apply flushed addresses: queried=%v deleted=%v", queried, deletedAddrs)
	}
}

func TestApplyFlushesVanishedPhysicalLinkInKernel(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	dummy0 := netnstest.Dummy(t, "dummy0", "192.0.2.10/24", "2001:db8:1::10/64")
	dummy1 := netnstest.Dummy(t, "dummy1", "198.51.100.10/24", "2001:db8:2::10/64")
	ifb0 := netnstest.Dummy(t, "ifb0", "203.0.113.10/24")
	ppp0 := netnstest.Dummy(t, "ppp0", "198.51.100.20/24", "2001:db8:3::20/64")

	dir := t.TempDir()
	n := &Networkd{Dir: dir, Cmd: &fakeCmd{}}
	before := Files{
		"00-ostiole-dummy0.network": "[Match]\nName=dummy0\n",
		"00-ostiole-dummy1.network": "[Match]\nName=dummy1\n",
		"00-ostiole-ppp0.network":   "[Match]\nName=ppp0\n\n[Network]\nKeepConfiguration=yes\nIPv6AcceptRA=yes\n",
		NetworkdCatchAll:            renderCatchAll(),
	}
	if _, err := n.Write(before); err != nil {
		t.Fatal(err)
	}
	after := Files{
		"00-ostiole-dummy0.network": "[Match]\nName=dummy0\n",
		NetworkdCatchAll:            renderCatchAll(),
	}
	if err := n.Apply(context.Background(), after); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	globalOf := func(idx int) []string {
		var out []string
		for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
			addrs, err := netlink.Addrs(fam)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range addrs {
				if a.LinkIndex != idx || a.IPNet == nil {
					continue
				}
				ip, ok := netip.AddrFromSlice(a.IPNet.IP)
				if ok && ip.Unmap().IsGlobalUnicast() {
					out = append(out, a.IPNet.String())
				}
			}
		}
		slices.Sort(out)
		return out
	}

	if got := globalOf(dummy1.Index); len(got) != 0 {
		t.Errorf("dummy1 global addrs after removal = %v, want empty", got)
	}
	if _, err := netlink.LinkByName("dummy1"); err != nil {
		t.Errorf("dummy1 link disappeared: %v", err)
	}
	if got := globalOf(dummy0.Index); len(got) != 2 {
		t.Errorf("dummy0 global addrs = %v, want 2 kept", got)
	}
	if got := globalOf(ifb0.Index); !slices.Equal(got, []string{"203.0.113.10/24"}) {
		t.Errorf("unmanaged ifb0 addrs = %v, want kept", got)
	}
	if got := globalOf(ppp0.Index); !slices.Equal(got, []string{"198.51.100.20/24"}) {
		t.Errorf("ppp0 global addrs after KeepConfiguration unit removal = %v, want IPv4 kept and IPv6 flushed", got)
	}
}

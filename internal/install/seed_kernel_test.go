package install

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
	"ostiole/internal/network"
)

// The shapes a seed reads come from the kernel, so they are read from real
// links here: a VLAN, a bridge, a bond with a VLAN on it, and a bridge of
// containers that is left alone.
func TestSeedReadsVirtualLinksFromTheKernel(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	for _, n := range []string{"k0", "k1", "k2", "k3", "k4", "k5"} {
		netnstest.Dummy(t, n)
	}
	addr := func(name, prefix string) {
		t.Helper()
		netnstest.AddAddr(t, netnstest.Link(t, name).Index, netip.MustParsePrefix(prefix))
	}
	netnstest.VLAN(t, "k0.10", "k0", 10, 0x8100)
	addr("k0.10", "192.0.2.2/24")
	br := netnstest.Bridge(t, "kbr0", "k1")
	addr("kbr0", "198.51.100.1/25")
	netnstest.Bond(t, "kbond0", 4, 100, "k2", "k3")
	netnstest.VLAN(t, "kbond0.20", "kbond0", 20, 0x8100)
	addr("kbond0.20", "203.0.113.2/24")
	netnstest.Veth(t, "kveth0", "kveth1")
	netnstest.Bridge(t, "kdock0", "kveth0")
	addr("kdock0", "198.51.100.129/25")

	links, err := network.Discover()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := seedConfig(links, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]model.Interface{}
	for _, in := range cfg.Interfaces {
		byName[in.Name] = in
	}
	if _, ok := byName["kdock0"]; ok {
		t.Error("a bridge of containers was seeded")
	}
	if v := byName["k0.10"].VLAN; v == nil || *v != (model.VLAN{Parent: "k0", ID: 10}) {
		t.Errorf("k0.10 VLAN = %+v", v)
	}
	if in := byName["kbr0"]; in.Bridge == nil || !slices.Equal(in.Bridge.Members, []string{"k1"}) || in.MACAddress != br.HardwareAddr.String() {
		t.Errorf("kbr0 = %+v %+v, want k1 as its port and %s pinned", in, in.Bridge, br.HardwareAddr)
	}
	bond, ok := byName["kbond0"]
	if !ok || bond.Bond == nil || bond.Bond.Mode != model.BondLACP || bond.Bond.MIIMonitorMS != 100 ||
		!slices.Equal(bond.Bond.Members, []string{"k2", "k3"}) || bond.MACAddress == "" {
		t.Errorf("kbond0 = %+v %+v, want it under kbond0.20 in 802.3ad", bond, bond.Bond)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the seed does not validate: %v", err)
	}
	if _, err := network.NewNetworkd().Render(cfg); err != nil {
		t.Fatal(err)
	}

	netnstest.VLAN(t, "k4.30", "k4", 30, 0x88a8)
	addr("k4.30", "192.0.2.130/25")
	filtering := netnstest.Bridge(t, "kbr1", "k5")
	if err := netlink.SetBridgeVLANFiltering(filtering.Index, true); err != nil {
		t.Fatal(err)
	}
	if links, err = network.Discover(); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"k4.30": "802.1ad", "kbr1": "VLAN filtering"} {
		var unseeded *UnseededError
		var refusedErr *RefusedError
		if _, _, err := seedLinkShape(links, name); err == nil || !strings.Contains(err.Error(), want) || errors.As(err, &unseeded) || !errors.As(err, &refusedErr) {
			t.Errorf("%s: %v, want *RefusedError with %q", name, err, want)
		}
	}
}

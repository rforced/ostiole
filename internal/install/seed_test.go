package install

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
	"ostiole/internal/network"
)

// An address the kernel marks permanent came from a file and becomes a
// static address with the default route behind it; one without that flag
// came from a lease and becomes DHCP, so the switch renews it rather than
// pinning somebody else's.
func TestSeedInterfaceFollowsTheAddressFlags(t *testing.T) {
	t.Parallel()
	lease := network.Link{
		Name: "eth0", Kind: "ethernet", MTU: 1500,
		Addresses:        []string{"203.0.113.10/24", "2001:db8::10/64", "fe80::1/64"},
		DynamicAddresses: []string{"203.0.113.10/24", "2001:db8::10/64"},
	}
	in, gws := seedInterface(lease, netip.MustParseAddr("203.0.113.1"), netip.Addr{})
	if in == nil {
		t.Fatal("a leased interface was not seeded")
	}
	if in.IPv4.Mode != model.AddrDHCP || in.IPv6.Mode != model.AddrSLAAC {
		t.Errorf("leased interface = %+v", in)
	}
	if len(gws) != 0 {
		t.Errorf("a leased interface was given a gateway: %+v", gws)
	}
	if in.IPv4.Address != "" {
		t.Errorf("a lease was pinned as a static address: %q", in.IPv4.Address)
	}

	fixed := network.Link{
		Name: "enp1s0", Kind: "ethernet", MTU: 9000,
		Addresses: []string{"198.51.100.5/24"},
	}
	in, gws = seedInterface(fixed, netip.MustParseAddr("198.51.100.1"), netip.Addr{})
	if in == nil {
		t.Fatal("a fixed interface was not seeded")
	}
	if in.IPv4.Mode != model.AddrStatic || in.IPv4.Address != "198.51.100.5/24" {
		t.Errorf("fixed interface = %+v", in)
	}
	if in.IPv6.Mode != model.AddrNone {
		t.Errorf("an interface with no v6 address was given %s", in.IPv6.Mode)
	}
	if in.MTU != 9000 {
		t.Errorf("MTU = %d, want the one the link has now", in.MTU)
	}
	if len(gws) != 1 || gws[0].Address != "198.51.100.1" || gws[0].Interface != "enp1s0" {
		t.Fatalf("gateways = %+v", gws)
	}

	// Nothing global, nothing to render.
	if in, _ := seedInterface(network.Link{Name: "eth1", Addresses: []string{"fe80::2/64"}}, netip.Addr{}, netip.Addr{}); in != nil {
		t.Errorf("an interface with only a link-local address was seeded: %+v", in)
	}
}

// The seed is rendered by the networkd backend, which validates first, so
// whatever it builds has to be a configuration.
func TestSeedRendersAsAConfiguration(t *testing.T) {
	t.Parallel()
	cfg := model.Starter(model.StarterOptions{})
	in, gws := seedInterface(network.Link{
		Name: "eth0", Kind: "ethernet", Addresses: []string{"203.0.113.10/24"},
	}, netip.MustParseAddr("203.0.113.1"), netip.Addr{})
	if in == nil {
		t.Fatal("eth0 was not seeded")
	}
	cfg.Interfaces = append(cfg.Interfaces, *in)
	cfg.Gateways = append(cfg.Gateways, gws...)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the seeded configuration does not validate: %v", err)
	}
	files, err := network.NewNetworkd().Render(cfg)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if _, ok := files["00-ostiole-eth0.network"]; !ok {
		t.Errorf("no unit for eth0: %v", files.Names())
	}
}

// The suffix a box has is kept as the token, so networkd brings the same
// address back and the revert check finds it. Only an address that is live
// counts: a temporary or deprecated one is somebody's leftover.
func TestSeedInterfaceKeepsTheIPv6Suffix(t *testing.T) {
	t.Parallel()
	const (
		mac      = "00:00:5e:00:53:01"
		eui      = "2001:db8:0:1:200:5eff:fe00:5301/64"
		stable   = "2001:db8:0:1:1234:5678:9abc:def0/64"
		leftover = "2001:db8:0:1:aaaa:bbbb:cccc:dddd/64"
		private  = "2001:db8:0:1:f00d:1111:2222:3333/64"
	)
	for _, c := range []struct {
		name      string
		addrs     []string
		dynamic   []string
		transient []string
		want      string
	}{
		{"modified EUI-64 of the MAC", []string{eui}, []string{eui}, nil, "eui64"},
		{"a suffix of its own", []string{stable}, []string{stable}, nil, "::1234:5678:9abc:def0"},
		{"the test bed after a revert", []string{eui, leftover}, []string{eui, leftover}, []string{leftover}, "eui64"},
		{"a temporary address beside it", []string{private, stable}, []string{private, stable}, []string{private}, "::1234:5678:9abc:def0"},
		{"only a deprecated address", []string{leftover}, []string{leftover}, []string{leftover}, ""},
		{"a DHCPv6 address", []string{"2001:db8:0:1::5e/128"}, []string{"2001:db8:0:1::5e/128"}, nil, ""},
		{"two live addresses", []string{eui, stable}, []string{eui, stable}, nil, ""},
		{"a static address", []string{stable}, nil, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in, _ := seedInterface(network.Link{
				Name: "eth0", Kind: "ethernet", MAC: mac,
				Addresses: c.addrs, DynamicAddresses: c.dynamic, TransientAddresses: c.transient,
			}, netip.Addr{}, netip.Addr{})
			if in == nil {
				t.Fatal("not seeded")
			}
			if in.IPv6.Token != c.want {
				t.Errorf("token = %q, want %q", in.IPv6.Token, c.want)
			}
		})
	}
}

func TestSeedInterfaceWritesTheTokenIntoTheUnit(t *testing.T) {
	t.Parallel()
	cfg := model.Starter(model.StarterOptions{})
	in, _ := seedInterface(network.Link{
		Name: "eth0", Kind: "ethernet", MAC: "00:00:5e:00:53:01",
		Addresses:        []string{"2001:db8:0:1:200:5eff:fe00:5301/64"},
		DynamicAddresses: []string{"2001:db8:0:1:200:5eff:fe00:5301/64"},
	}, netip.Addr{}, netip.Addr{})
	cfg.Interfaces = append(cfg.Interfaces, *in)
	files, err := network.NewNetworkd().Render(cfg)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if unit := files["00-ostiole-eth0.network"]; !strings.Contains(unit, "\nToken=eui64\n") {
		t.Errorf("the unit does not keep the address:\n%s", unit)
	}
}

// Several static addresses cannot all be kept; the one the default gateway
// is reached through is, since a router with no way out has lost its
// session.
func TestSeedInterfacePicksTheIPv6AddressThatRoutes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		addrs []string
		gw    string
		want  string
	}{
		{"a unique-local address first, a link-local gateway", []string{"fd00::1/64", "2001:db8::10/64"}, "fe80::1", "2001:db8::10/64"},
		{"the gateway is in the second", []string{"2001:db8:1::10/64", "2001:db8:2::10/64"}, "2001:db8:2::1", "2001:db8:2::10/64"},
		{"only unique-local", []string{"fd00::1/64", "fd00:1::1/64"}, "fe80::1", "fd00::1/64"},
		{"a /128 whose gateway is on-link", []string{"2001:db8:5::10/128"}, "2001:db8:5::1", "2001:db8:5::10/128"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in, _ := seedInterface(network.Link{Name: "eth0", Kind: "ethernet", Addresses: c.addrs}, netip.Addr{}, netip.MustParseAddr(c.gw))
			if in == nil || in.IPv6.Address != c.want {
				t.Errorf("address = %+v, want %s", in, c.want)
			}
		})
	}
}

func TestSeedInterfacePicksTheAddressThatRoutes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		addrs []string
		gw    string
		want  string
	}{
		{"the second routes", []string{"192.0.2.10/24", "198.51.100.5/24"}, "198.51.100.1", "198.51.100.5/24"},
		{"the first routes", []string{"198.51.100.5/24", "192.0.2.10/24"}, "198.51.100.1", "198.51.100.5/24"},
		{"a /32 whose gateway is on-link keeps the first", []string{"203.0.113.5/32", "192.0.2.10/32"}, "203.0.113.1", "203.0.113.5/32"},
		{"none routes", []string{"192.0.2.10/32", "198.51.100.5/32"}, "203.0.113.1", "192.0.2.10/32"},
		{"no gateway", []string{"192.0.2.10/24", "198.51.100.5/24"}, "", "192.0.2.10/24"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var gw netip.Addr
			if c.gw != "" {
				gw = netip.MustParseAddr(c.gw)
			}
			in, _ := seedInterface(network.Link{Name: "eth0", Kind: "ethernet", Addresses: c.addrs}, gw, netip.Addr{})
			if in == nil || in.IPv4.Address != c.want {
				t.Errorf("address = %+v, want %s", in, c.want)
			}
		})
	}
}

func TestSeedInterfaceRefusesALinkItCannotSeed(t *testing.T) {
	t.Parallel()
	if _, err := SeedLink("ostiole-no-such-link", true); err == nil {
		t.Error("an interface that does not exist was seeded")
	}
}

// A link SeedNetwork leaves out is refused by name, with the reason, not
// seeded as a plain interface whose unit would fight whatever owns it.
func TestSeedInterfaceRefusesTheLinksSeedNetworkSkips(t *testing.T) {
	t.Parallel()
	gw4 := map[string]netip.Addr{
		"eth0": netip.MustParseAddr("203.0.113.1"), "wg0": netip.MustParseAddr("203.0.113.1"),
		"ppp0": netip.MustParseAddr("203.0.113.1"), "eth1": netip.MustParseAddr("203.0.113.1"),
	}
	addr := []string{"203.0.113.10/24"}
	links := []network.Link{
		{Name: "lo", Kind: "loopback", Addresses: []string{"127.0.0.1/8", "2001:db8::1/128"}},
		{Name: "wg0", Kind: "wireguard", Addresses: addr},
		{Name: "ppp0", Kind: "ppp", Addresses: addr},
		{Name: "tailscale0", Kind: "tun", Addresses: []string{"100.64.0.2/32", "fd7a:115c:a1e0::2/128"}},
		{Name: "eth1", Kind: "ethernet", Master: "br0", Addresses: addr},
		{Name: "eth0", Kind: "ethernet", MTU: 1500, Addresses: addr},
	}
	for _, c := range []struct{ name, want string }{
		{"lo", "lo is a loopback link, which keeps its own addresses"},
		{"wg0", "wg0 is a wireguard link, which keeps its own addresses"},
		{"ppp0", "ppp0 is a ppp link, which keeps its own addresses"},
		{"tailscale0", "tailscale0 is a tun link, which keeps its own addresses"},
		{"eth1", "eth1 is a port of br0, which carries the addresses"},
	} {
		res, err := seedLink(links, gw4, nil, c.name, true)
		if err == nil || err.Error() != c.want || res.Interface != nil || res.Gateways != nil || res.Routed != (model.RoutedFamilies{}) {
			t.Errorf("%s: seeded %+v, err = %v, want %q", c.name, res, err, c.want)
		}
	}
	res, err := seedLink(links, gw4, nil, "eth0", true)
	if in := res.Interface; err != nil || in == nil || in.Name != "eth0" || len(res.Gateways) != 1 || res.Routed != (model.RoutedFamilies{IPv4: true}) {
		t.Errorf("eth0: %+v %v, want it seeded with its gateway and an IPv4 route", res, err)
	}
	// What SeedNetwork skips and SeedLink refuses is one rule.
	for _, l := range links[:5] {
		if seedSkipped(l, linksByName(links), links) == "" {
			t.Errorf("%s is not skipped", l.Name)
		}
	}
	if _, err := seedLink(links, gw4, nil, "eth9", true); err == nil || err.Error() != "no interface named eth9" {
		t.Errorf("a link that does not exist: %v", err)
	}
}

// The families a link has a default route in are read from the routes the
// seed was given, so a lease that came with no router is not taken for one
// that has a way out.
func TestSeedLinkSaysWhichFamiliesAreRouted(t *testing.T) {
	t.Parallel()
	links := []network.Link{{
		Name: "eth0", Kind: "ethernet", MTU: 1500,
		Addresses:        []string{"203.0.113.10/24", "2001:db8::10/64"},
		DynamicAddresses: []string{"203.0.113.10/24", "2001:db8::10/64"},
	}}
	on4 := map[string]netip.Addr{"eth0": netip.MustParseAddr("203.0.113.1")}
	on6 := map[string]netip.Addr{"eth0": netip.MustParseAddr("fe80::1")}
	other := map[string]netip.Addr{"eth1": netip.MustParseAddr("203.0.113.1")}
	for _, c := range []struct {
		name   string
		v4, v6 map[string]netip.Addr
		want   model.RoutedFamilies
	}{
		{"IPv4 only", on4, nil, model.RoutedFamilies{IPv4: true}},
		{"IPv6 only, with a lease that has no router", nil, on6, model.RoutedFamilies{IPv6: true}},
		{"both", on4, on6, model.RoutedFamilies{IPv4: true, IPv6: true}},
		{"a route on another link", other, nil, model.RoutedFamilies{}},
		{"none", nil, nil, model.RoutedFamilies{}},
	} {
		res, err := seedLink(links, c.v4, c.v6, "eth0", true)
		if err != nil || res.Interface == nil || res.Routed != c.want {
			t.Errorf("%s: %+v %v, want routed %+v", c.name, res, err, c.want)
		}
	}
}

// A default route that names no gateway is a way out all the same for a
// link that takes its addresses from a lease or an advertisement: it is
// routed in its family, and there is no gateway to seed, so the
// configuration is never given the zero address as one.
func TestSeedLinkCountsADefaultRouteWithNoGateway(t *testing.T) {
	t.Parallel()
	links := []network.Link{{
		Name: "eth0", Kind: "ethernet", MTU: 1500,
		Addresses:        []string{"203.0.113.10/24", "2001:db8::10/64"},
		DynamicAddresses: []string{"203.0.113.10/24", "2001:db8::10/64"},
	}}
	onLink := map[string]netip.Addr{"eth0": {}}
	res, err := seedLink(links, onLink, onLink, "eth0", true)
	if err != nil || res.Interface == nil || res.Routed != (model.RoutedFamilies{IPv4: true, IPv6: true}) {
		t.Fatalf("%+v %v, want it seeded and routed in both families", res, err)
	}
	if len(res.Gateways) != 0 {
		t.Errorf("gateways = %+v, want none", res.Gateways)
	}
}

// A static address takes its default route from a gateway, and the model has
// no route through a device alone, so a seed whose default route names no
// gateway would lose it: both seeds refuse the link, naming the family.
func TestSeedRefusesAStaticAddressWithADefaultRouteThatNamesNoGateway(t *testing.T) {
	t.Parallel()
	static4 := network.Link{Name: "eth0", Kind: "ethernet", MTU: 1500, Addresses: []string{"203.0.113.10/24"}}
	static6 := network.Link{Name: "eth0", Kind: "ethernet", MTU: 1500, Addresses: []string{"2001:db8::10/64"}}
	onLink := map[string]netip.Addr{"eth0": {}}
	named := map[string]netip.Addr{"eth0": netip.MustParseAddr("203.0.113.1")}
	for _, c := range []struct {
		name   string
		link   network.Link
		v4, v6 map[string]netip.Addr
		want   string
	}{
		{"IPv4", static4, onLink, nil, "eth0 has a static IPv4 address and a default route with no gateway"},
		{"IPv6", static6, nil, onLink, "eth0 has a static IPv6 address and a default route with no gateway"},
		{"IPv4 with IPv6 routed through a router", static4, onLink, map[string]netip.Addr{"eth0": netip.MustParseAddr("fe80::1")},
			"eth0 has a static IPv4 address and a default route with no gateway"},
		{"IPv4 with its gateway", static4, named, nil, ""},
		{"IPv4 with no default route at all", static4, nil, nil, ""},
		{"a default route on another link", static4, map[string]netip.Addr{"eth1": {}}, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			links := []network.Link{c.link}
			_, errLink := seedLink(links, c.v4, c.v6, "eth0", true)
			cfg, errConfig := seedConfig(links, c.v4, c.v6)
			if c.want == "" {
				if errLink != nil || errConfig != nil {
					t.Errorf("seedLink: %v, seedConfig: %v; want both to seed it", errLink, errConfig)
				}
				return
			}
			var refusedErr *RefusedError
			if errLink == nil || !strings.Contains(errLink.Error(), c.want) || !errors.As(errLink, &refusedErr) {
				t.Errorf("seedLink: %v, want *RefusedError with %q", errLink, c.want)
			}
			if errConfig == nil || !strings.Contains(errConfig.Error(), c.want) || !errors.As(errConfig, &refusedErr) || cfg != nil {
				t.Errorf("seedConfig: %+v, %v, want *RefusedError with %q", cfg, errConfig, c.want)
			}
		})
	}
}

// A provider that numbers a server with a /32 and a gateway beside it is
// seeded as it is, and the unit marks the route on-link or the kernel
// refuses it.
func TestSeedRendersAnOnLinkGateway(t *testing.T) {
	t.Parallel()
	cfg := model.Starter(model.StarterOptions{})
	in, gws := seedInterface(network.Link{
		Name: "eth0", Kind: "ethernet", Addresses: []string{"203.0.113.5/32"},
	}, netip.MustParseAddr("203.0.113.1"), netip.Addr{})
	cfg.Interfaces = append(cfg.Interfaces, *in)
	cfg.Gateways = append(cfg.Gateways, gws...)
	files, err := network.NewNetworkd().Render(cfg)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if unit := files["00-ostiole-eth0.network"]; !strings.Contains(unit, "Gateway=203.0.113.1\nMetric=10\nGatewayOnLink=yes\n") {
		t.Errorf("the route is not marked on-link:\n%s", unit)
	}
}

// A deprecated or DAD-failed dynamic address beside a file's address is
// somebody's leftover, and the interface stays what the file made it, with
// its gateway.
func TestSeedInterfaceKeepsAStaticIPv6AddressBesideALeftover(t *testing.T) {
	t.Parallel()
	const (
		static   = "2001:db8:1::2/64"
		leftover = "2001:db8:1:0:aaaa:bbbb:cccc:dddd/64"
		live     = "2001:db8:1:0:1234:5678:9abc:def0/64"
	)
	gw6 := netip.MustParseAddr("fe80::1")
	for _, c := range []struct {
		name         string
		dynamic      []string
		transient    []string
		addrs        []string
		wantMode     model.AddrMode
		wantAddress  string
		wantGateways int
	}{
		{"a deprecated leftover first", []string{leftover}, []string{leftover}, []string{leftover, static}, model.AddrStatic, static, 1},
		{"a deprecated leftover last", []string{leftover}, []string{leftover}, []string{static, leftover}, model.AddrStatic, static, 1},
		{"a live advertised address", []string{live}, nil, []string{static, live}, model.AddrSLAAC, "", 0},
		{"only the leftover", []string{leftover}, []string{leftover}, []string{leftover}, model.AddrSLAAC, "", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in, gws := seedInterface(network.Link{
				Name: "eth0", Kind: "ethernet",
				Addresses: c.addrs, DynamicAddresses: c.dynamic, TransientAddresses: c.transient,
			}, netip.Addr{}, gw6)
			if in == nil {
				t.Fatal("not seeded")
			}
			if in.IPv6.Mode != c.wantMode || in.IPv6.Address != c.wantAddress || len(gws) != c.wantGateways {
				t.Errorf("ipv6 = %+v with %d gateways, want %s %q with %d", in.IPv6, len(gws), c.wantMode, c.wantAddress, c.wantGateways)
			}
		})
	}
}

// One host with a global and a unique-local address made from the same
// suffix has one suffix to keep; two suffixes leave none to choose.
func TestSeedInterfaceCountsAgreeingSuffixesAsOne(t *testing.T) {
	t.Parallel()
	const (
		mac     = "00:00:5e:00:53:01"
		global  = "2001:db8:0:1:200:5eff:fe00:5301/64"
		ula     = "fd00:db8:0:1:200:5eff:fe00:5301/64"
		stable  = "2001:db8:0:1:1234:5678:9abc:def0/64"
		stable2 = "fd00:db8:0:1:1234:5678:9abc:def0/64"
		other   = "fd00:db8:0:1:1111:2222:3333:4444/64"
	)
	for _, c := range []struct {
		name  string
		addrs []string
		want  string
	}{
		{"both made from the MAC", []string{global, ula}, "eui64"},
		{"both with a suffix of their own", []string{stable, stable2}, "::1234:5678:9abc:def0"},
		{"two suffixes", []string{global, other}, ""},
		{"one of them from the MAC", []string{global, stable2}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in, _ := seedInterface(network.Link{
				Name: "eth0", Kind: "ethernet", MAC: mac, Addresses: c.addrs, DynamicAddresses: c.addrs,
			}, netip.Addr{}, netip.Addr{})
			if in == nil || in.IPv6.Token != c.want {
				t.Errorf("token = %+v, want %q", in, c.want)
			}
		})
	}
}

// shapeWorld is a router with a VLAN, a bridge and a bond, and the bridges a
// container runtime and a hypervisor leave behind.
func shapeWorld() []network.Link {
	return []network.Link{
		{Name: "eth0", Kind: "ethernet", MTU: 1500},
		{Name: "eth0.10", Kind: "vlan", MTU: 1500, Parent: "eth0", VLANID: 10, VLANProtocol: "802.1q",
			Addresses: []string{"192.0.2.2/24"}},
		{Name: "br0", Kind: "bridge", MTU: 1500, MAC: "02:00:5e:00:53:01", Addresses: []string{"198.51.100.1/24"}},
		{Name: "eth1", Kind: "ethernet", MTU: 1500, Master: "br0"},
		{Name: "eth2", Kind: "ethernet", MTU: 1500, Master: "br0", Up: false},
		{Name: "vnet0", Kind: "tun", MTU: 1500, Master: "br0"},
		{Name: "ap0", Kind: "ethernet", MTU: 1500, Master: "br0", Wireless: true},
		{Name: "bond0", Kind: "bond", MTU: 9000, MAC: "02:00:5e:00:53:02", BondMode: "802.3ad", BondMIIMonitorMS: 100},
		{Name: "eth3", Kind: "ethernet", MTU: 9000, Master: "bond0"},
		{Name: "eth4", Kind: "ethernet", MTU: 9000, Master: "bond0"},
		{Name: "bond0.20", Kind: "vlan", MTU: 1500, Parent: "bond0", VLANID: 20, VLANProtocol: "802.1q",
			Addresses: []string{"203.0.113.2/24"}},
		{Name: "docker0", Kind: "bridge", MTU: 1500, Addresses: []string{"2001:db8:d0c::1/64"}},
		{Name: "veth1", Kind: "veth", MTU: 1500, Master: "docker0"},
		{Name: "docker0.5", Kind: "vlan", MTU: 1500, Parent: "docker0", VLANID: 5, Addresses: []string{"2001:db8:d0c:5::1/64"}},
		{Name: "virbr0", Kind: "bridge", MTU: 1500, Addresses: []string{"2001:db8:f00::1/64"}},
		{Name: "veth9", Kind: "veth", MTU: 1500, Addresses: []string{"2001:db8:e7::2/64"}},
	}
}

// A VLAN, bridge or bond is seeded with what networkd needs to make it again
// after a reboot, a lower virtual link it is made from comes along unaddressed,
// and the bridges a runtime owns are left to it.
func TestSeedNetworkKeepsAVirtualLinksShape(t *testing.T) {
	t.Parallel()
	gw4 := map[string]netip.Addr{"bond0.20": netip.MustParseAddr("203.0.113.1")}
	cfg, err := seedConfig(shapeWorld(), gw4, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	byName := map[string]model.Interface{}
	for _, in := range cfg.Interfaces {
		names = append(names, in.Name)
		byName[in.Name] = in
	}
	if want := []string{"eth0.10", "br0", "bond0.20", "veth9", "bond0"}; !slices.Equal(names, want) {
		t.Fatalf("interfaces = %v, want %v", names, want)
	}
	if v := byName["eth0.10"].VLAN; v == nil || *v != (model.VLAN{Parent: "eth0", ID: 10}) {
		t.Errorf("eth0.10 VLAN = %+v", v)
	}
	br := byName["br0"]
	if br.Bridge == nil || !slices.Equal(br.Bridge.Members, []string{"eth1", "eth2"}) || br.MACAddress != "02:00:5e:00:53:01" {
		t.Errorf("br0 = %+v %+v, want eth1 and eth2 as ports and its address pinned", br, br.Bridge)
	}
	bond := byName["bond0"]
	if b := bond.Bond; b == nil || !slices.Equal(b.Members, []string{"eth3", "eth4"}) || b.Mode != model.BondLACP || b.MIIMonitorMS != 100 {
		t.Errorf("bond0 = %+v", bond.Bond)
	}
	if bond.MACAddress != "02:00:5e:00:53:02" || bond.MTU != 9000 || bond.Description != "" || bond.Zone != "" ||
		bond.IPv4.Mode != model.AddrNone || bond.IPv6.Mode != model.AddrNone {
		t.Errorf("bond0 = %+v, want it unaddressed with its MAC and MTU", bond)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the seed does not validate: %v", err)
	}
	files, err := network.NewNetworkd().Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"eth0.10.netdev", "br0.netdev", "bond0.netdev", "bond0.20.netdev", "eth0.network", "eth3.network"} {
		if _, ok := files["00-ostiole-"+unit]; !ok {
			t.Errorf("no %s: %v", unit, files.Names())
		}
	}
	if u := files["00-ostiole-bond0.network"]; !strings.Contains(u, "VLAN=bond0.20") {
		t.Errorf("bond0 does not carry its VLAN:\n%s", u)
	}
	if u := files["00-ostiole-eth0.network"]; !strings.Contains(u, "VLAN=eth0.10") {
		t.Errorf("eth0 does not carry its VLAN:\n%s", u)
	}
	for _, skipped := range []string{"docker0", "docker0.5", "virbr0", "vnet0", "ap0"} {
		for name := range files {
			if strings.Contains(name, "-"+skipped+".") {
				t.Errorf("%s has a unit: %s", skipped, name)
			}
		}
	}
}

func TestSeedStacksVirtualLinks(t *testing.T) {
	t.Parallel()
	addr := []string{"192.0.2.2/24"}
	for _, c := range []struct {
		name  string
		links []network.Link
		root  string
		want  []string
	}{
		{"a VLAN on a bridge", []network.Link{
			{Name: "eth0", Kind: "ethernet", Master: "br0"},
			{Name: "br0", Kind: "bridge"},
			{Name: "br0.30", Kind: "vlan", Parent: "br0", VLANID: 30, Addresses: addr},
		}, "br0.30", []string{"br0"}},
		{"a VLAN on a VLAN", []network.Link{
			{Name: "eth0", Kind: "ethernet"},
			{Name: "eth0.100", Kind: "vlan", Parent: "eth0", VLANID: 100},
			{Name: "eth0.100.200", Kind: "vlan", Parent: "eth0.100", VLANID: 200, VLANProtocol: "802.1q", Addresses: addr},
		}, "eth0.100.200", []string{"eth0.100"}},
		{"a bond and a VLAN in a bridge", []network.Link{
			{Name: "eth0", Kind: "ethernet"},
			{Name: "eth0.20", Kind: "vlan", Parent: "eth0", VLANID: 20, Master: "br0"},
			{Name: "eth1", Kind: "ethernet", Master: "bond0"},
			{Name: "bond0", Kind: "bond", BondMode: "active-backup", Master: "br0"},
			{Name: "br0", Kind: "bridge", Addresses: addr},
		}, "br0", []string{"eth0.20", "bond0"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			res, err := seedLink(c.links, nil, nil, c.root, true)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, in := range res.Supporting {
				got = append(got, in.Name)
				if in.Description != "" || in.IPv4.Mode != model.AddrNone || in.IPv6.Mode != model.AddrNone {
					t.Errorf("%s = %+v, want it unaddressed with no description", in.Name, in)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("supporting = %v, want %v", got, c.want)
			}
			cfg, err := seedConfig(c.links, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("the seed does not validate: %v", err)
			}
			files, err := network.NewNetworkd().Render(cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range append(c.want, c.root) {
				if _, ok := files["00-ostiole-"+name+".netdev"]; !ok {
					t.Errorf("no netdev for %s: %v", name, files.Names())
				}
			}
		})
	}
}

// A lower link that carries addresses of its own is seeded once, as itself.
func TestSeedNetworkDescribesAnAddressedParentOnce(t *testing.T) {
	t.Parallel()
	links := []network.Link{
		{Name: "eth0", Kind: "ethernet", Master: "bond0"},
		{Name: "bond0", Kind: "bond", BondMode: "balance-rr", Addresses: []string{"192.0.2.2/24"}},
		{Name: "bond0.10", Kind: "vlan", Parent: "bond0", VLANID: 10, Addresses: []string{"198.51.100.2/24"}},
	}
	cfg, err := seedConfig(links, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Interfaces) != 2 || cfg.Interfaces[0].Bond == nil || cfg.Interfaces[0].Bond.Mode != model.BondRoundRobin ||
		cfg.Interfaces[0].IPv4.Mode != model.AddrStatic {
		t.Errorf("interfaces = %+v, want bond0 once, addressed, in balance-rr", cfg.Interfaces)
	}
}

// A shape the model cannot say would come back as something else after a
// reboot, so the seed refuses it by name rather than lose the uplink.
func TestSeedRefusesAShapeItCannotKeep(t *testing.T) {
	t.Parallel()
	addr := []string{"192.0.2.2/24"}
	eth := func(name, master string) network.Link {
		return network.Link{Name: name, Kind: "ethernet", Master: master}
	}
	for _, c := range []struct {
		name  string
		links []network.Link
		want  string
	}{
		{"a bond mode it could not read", []network.Link{
			eth("eth0", "bond0"), {Name: "bond0", Kind: "bond", Addresses: addr}},
			"bond0: its bond mode could not be read"},
		{"a bond mode it has no name for", []network.Link{
			eth("eth0", "bond0"), {Name: "bond0", Kind: "bond", BondMode: "unknown(99)", Addresses: addr}},
			"bond0 has bond mode unknown(99)"},
		{"a monitor interval out of range", []network.Link{
			eth("eth0", "bond0"), {Name: "bond0", Kind: "bond", BondMode: "802.3ad", BondMIIMonitorMS: 20000, Addresses: addr}},
			"outside 0 to 10000"},
		{"a bond with no ports", []network.Link{
			{Name: "bond0", Kind: "bond", BondMode: "802.3ad", Addresses: addr}},
			"bond0 is a bond with no ports"},
		{"an 802.1ad VLAN", []network.Link{
			eth("eth0", ""), {Name: "bond0", Kind: "vlan", Parent: "eth0", VLANID: 7, VLANProtocol: "802.1ad", Addresses: addr}},
			"802.1ad"},
		{"a bridge filtering by VLAN", []network.Link{
			eth("eth0", "bond0"), {Name: "bond0", Kind: "bridge", BridgeVLANFiltering: true, Addresses: addr}},
			"VLAN filtering"},
		{"a VLAN on a bridge port", []network.Link{
			eth("eth0", "br9"), {Name: "br9", Kind: "bridge"},
			{Name: "bond0", Kind: "vlan", Parent: "eth0", VLANID: 7, Addresses: addr}},
			"a port of br9, which Ostiole does not take over"},
		{"an ovpn device in a bridge", []network.Link{
			eth("eth0", "bond0"), {Name: "ovpn0", Kind: "ovpn", Master: "bond0"}, {Name: "bond0", Kind: "bridge", Addresses: addr}},
			"is a link of kind ovpn"},
		{"a bridge in a bridge", []network.Link{
			eth("eth0", "br9"), {Name: "br9", Kind: "bridge", Master: "bond0"}, {Name: "bond0", Kind: "bridge", Addresses: addr}},
			"is a link of kind bridge"},
		{"a bond in a bond", []network.Link{
			eth("eth0", "bond9"), {Name: "bond9", Kind: "bond", BondMode: "802.3ad", Master: "bond0"},
			{Name: "bond0", Kind: "bond", BondMode: "802.3ad", Addresses: addr}},
			"is a link of kind bond"},
		{"a radio in a bond", []network.Link{
			{Name: "ap0", Kind: "ethernet", Wireless: true, Master: "bond0"},
			{Name: "bond0", Kind: "bond", BondMode: "active-backup", Addresses: addr}},
			"a wireless link cannot be one"},
		{"a bridge port on a VM's tap", []network.Link{
			eth("eth0", "bond0"), {Name: "tap0", Kind: "tun"},
			{Name: "tap0.10", Kind: "vlan", Parent: "tap0", VLANID: 10, Master: "bond0"},
			{Name: "bond0", Kind: "bridge", Addresses: addr}},
			"tap0.10 is a VLAN on tap0, a tun link"},
		{"a VLAN on a team", []network.Link{
			{Name: "team0", Kind: "team"},
			{Name: "bond0", Kind: "vlan", Parent: "team0", VLANID: 10, Addresses: addr}},
			"team0, a team link, which Ostiole cannot make again"},
		{"a macvlan in a bridge", []network.Link{
			eth("eth0", "bond0"), {Name: "mv0", Kind: "macvlan", Master: "bond0"}, {Name: "bond0", Kind: "bridge", Addresses: addr}},
			"is a link of kind macvlan"},
		{"VLANs stacked in a loop", []network.Link{
			{Name: "a0", Kind: "vlan", Parent: "bond0", VLANID: 1, Addresses: addr},
			{Name: "bond0", Kind: "vlan", Parent: "a0", VLANID: 2, Addresses: addr}},
			"stacked on itself"},
		{"a bridge port on a runtime's bridge", []network.Link{
			eth("eth0", "bond0"), {Name: "docker0", Kind: "bridge"},
			{Name: "docker0.10", Kind: "vlan", Parent: "docker0", VLANID: 10, Master: "bond0"},
			{Name: "bond0", Kind: "bridge", Addresses: addr}},
			"docker0.10 is a VLAN on docker0, a bridge with no host ports"},
		{"a team", []network.Link{{Name: "bond0", Kind: "team", Addresses: addr}},
			"bond0 is a team link, which Ostiole cannot make again"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var unseeded *UnseededError
			var refusedErr *RefusedError
			_, err := seedLink(c.links, nil, nil, "bond0", true)
			if err == nil || !strings.Contains(err.Error(), c.want) || errors.As(err, &unseeded) || !errors.As(err, &refusedErr) {
				t.Errorf("seedLink: %v, want *RefusedError with %q", err, c.want)
			}
			if _, _, err := seedLinkShape(c.links, "bond0"); err == nil || !strings.Contains(err.Error(), c.want) || !errors.As(err, &refusedErr) {
				t.Errorf("seedLinkShape: %v, want *RefusedError with %q", err, c.want)
			}
			if cfg, err := seedConfig(c.links, nil, nil); err == nil || !strings.Contains(err.Error(), c.want) || !errors.As(err, &refusedErr) {
				t.Errorf("seedConfig: %+v %v, want *RefusedError with %q", cfg, err, c.want)
			}
		})
	}
}

// A runtime's bridge, or a VLAN on a link a seed leaves alone, is skipped:
// asked for by name it is unseeded, and a handover goes on without it.
func TestSeedSkipsWhatARuntimeOwns(t *testing.T) {
	t.Parallel()
	addr := []string{"2001:db8:d0c::1/64"}
	for _, c := range []struct {
		name  string
		links []network.Link
	}{
		{"an empty bridge", []network.Link{{Name: "x0", Kind: "bridge", Addresses: addr}}},
		{"a bridge of containers", []network.Link{
			{Name: "x0", Kind: "bridge", Addresses: addr}, {Name: "veth1", Kind: "veth", Master: "x0"}}},
		{"a bridge of VMs", []network.Link{
			{Name: "x0", Kind: "bridge", Addresses: addr}, {Name: "vnet0", Kind: "tun", Master: "x0"}}},
		{"a bridge of radios", []network.Link{
			{Name: "x0", Kind: "bridge", Addresses: addr}, {Name: "ap0", Kind: "ethernet", Wireless: true, Master: "x0"}}},
		{"a VLAN on a runtime's bridge", []network.Link{
			{Name: "docker0", Kind: "bridge"}, {Name: "x0", Kind: "vlan", Parent: "docker0", VLANID: 5, Addresses: addr}}},
		{"a VLAN on a tap", []network.Link{
			{Name: "tap0", Kind: "tun"}, {Name: "x0", Kind: "vlan", Parent: "tap0", VLANID: 5, Addresses: addr}}},
		{"a VLAN on a VLAN on an ovpn device", []network.Link{
			{Name: "ovpn0", Kind: "ovpn"}, {Name: "ovpn0.5", Kind: "vlan", Parent: "ovpn0", VLANID: 5},
			{Name: "x0", Kind: "vlan", Parent: "ovpn0.5", VLANID: 6, Addresses: addr}}},
		{"a VLAN on a link in another namespace", []network.Link{
			{Name: "x0", Kind: "vlan", VLANID: 5, Addresses: addr}}},
		{"a bridge of an overlay network", []network.Link{
			{Name: "x0", Kind: "bridge", Addresses: addr}, {Name: "vxlan0", Kind: "vxlan", Master: "x0"}}},
		{"a VLAN on a container's end of a pair", []network.Link{
			{Name: "docker0", Kind: "bridge"}, {Name: "veth1", Kind: "veth", Master: "docker0"},
			{Name: "x0", Kind: "vlan", Parent: "veth1", VLANID: 10, Addresses: addr}}},
		{"a VLAN on a radio", []network.Link{
			{Name: "ap0", Kind: "ethernet", Wireless: true}, {Name: "x0", Kind: "vlan", Parent: "ap0", VLANID: 10, Addresses: addr}}},
		{"a radio", []network.Link{{Name: "x0", Kind: "ethernet", Wireless: true, Addresses: addr}}},
		{"an overlay tunnel", []network.Link{{Name: "x0", Kind: "vxlan", Addresses: addr}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var unseeded *UnseededError
			if _, err := seedLink(c.links, nil, nil, "x0", false); !errors.As(err, &unseeded) {
				t.Errorf("seedLink: %v, want it unseeded", err)
			}
			if _, _, err := seedLinkShape(c.links, "x0"); !errors.As(err, &unseeded) {
				t.Errorf("seedLinkShape: %v, want it unseeded", err)
			}
			links := append(slices.Clone(c.links), network.Link{Name: "eth9", Kind: "ethernet", Addresses: []string{"192.0.2.9/24"}})
			cfg, err := seedConfig(links, nil, nil)
			if err != nil || len(cfg.Interfaces) != 1 || cfg.Interfaces[0].Name != "eth9" {
				t.Errorf("seedConfig: %+v %v, want eth9 alone", cfg, err)
			}
		})
	}
	// A container's own end of a veth pair is its interface.
	if res, err := seedLink([]network.Link{{Name: "veth0", Kind: "veth", Addresses: addr}}, nil, nil, "veth0", true); err != nil || res.Interface == nil {
		t.Errorf("a lone veth: %+v %v, want it seeded", res, err)
	}
}

// A hardware address validation would refuse is left for networkd to choose.
func TestSeedPinsOnlyAUnicastAddress(t *testing.T) {
	t.Parallel()
	for mac, want := range map[string]string{
		"02:00:5e:00:53:01": "02:00:5e:00:53:01",
		"00:00:00:00:00:00": "",
		"03:00:5e:00:53:01": "",
		"":                  "",
	} {
		links := []network.Link{
			{Name: "eth0", Kind: "ethernet", Master: "br0"},
			{Name: "br0", Kind: "bridge", MAC: mac},
		}
		in, _, err := seedLinkShape(links, "br0")
		if err != nil || in.MACAddress != want {
			t.Errorf("%q: %+v %v, want %q pinned", mac, in, err, want)
		}
	}
}

// A LAN's shape is read without its routes, which the starter replaces, so
// an on-link default route that a seed of its addresses refuses does not
// stop it; a WAN with no address yet keeps its shape and starts unaddressed.
func TestSeedLinkShapeIgnoresAddressesAndRoutes(t *testing.T) {
	t.Parallel()
	links := []network.Link{
		{Name: "eth0", Kind: "ethernet", Master: "bond0"},
		{Name: "bond0", Kind: "bond", BondMode: "802.3ad", MTU: 9000, Addresses: []string{"192.0.2.2/24"}},
		{Name: "bond0.10", Kind: "vlan", Parent: "bond0", VLANID: 10},
	}
	onLink := map[string]netip.Addr{"bond0": {}}
	if _, err := seedLink(links, onLink, nil, "bond0", true); err == nil {
		t.Fatal("a static address with an on-link default route was seeded")
	}
	in, supporting, err := seedLinkShape(links, "bond0")
	if err != nil || in.Bond == nil || in.MTU != 9000 || in.IPv4.Mode != model.AddrNone || len(supporting) != 0 {
		t.Errorf("shape of bond0: %+v %+v %v", in, supporting, err)
	}

	var unseeded *UnseededError
	if _, err := seedLink(links, nil, nil, "bond0.10", true); !errors.As(err, &unseeded) {
		t.Errorf("an unaddressed link with an address required: %v", err)
	}
	res, err := seedLink(links, nil, nil, "bond0.10", false)
	if err != nil || res.Interface.VLAN == nil || res.Interface.IPv4.Mode != model.AddrNone ||
		len(res.Supporting) != 1 || res.Supporting[0].Name != "bond0" || res.Supporting[0].Bond == nil {
		t.Errorf("unaddressed bond0.10: %+v %v, want it shaped with bond0 under it", res, err)
	}
}

// A seeded jumbo VLAN, bridge or bond renders its MTU on its unconfigured
// physical parent or ports too, so the links do not boot capped at 1500.
func TestSeedRendersJumboMTUOnUnconfiguredParentsAndPorts(t *testing.T) {
	t.Parallel()
	links := []network.Link{
		{Name: "eth0", Kind: "ethernet", MTU: 9000},
		{Name: "eth0.10", Kind: "vlan", Parent: "eth0", VLANID: 10, MTU: 9000, Addresses: []string{"192.0.2.1/24"}},
		{Name: "eth1", Kind: "ethernet", MTU: 9000, Master: "br0"},
		{Name: "br0", Kind: "bridge", MTU: 9000, Addresses: []string{"198.51.100.1/24"}},
		{Name: "eth2", Kind: "ethernet", MTU: 9000, Master: "bond0"},
		{Name: "bond0", Kind: "bond", BondMode: "802.3ad", MTU: 9000, Addresses: []string{"203.0.113.1/24"}},
	}
	cfg, err := seedConfig(links, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	files, err := network.NewNetworkd().Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, lower := range []string{"eth0", "eth1", "eth2"} {
		unit := files["00-ostiole-"+lower+".network"]
		if !strings.Contains(unit, "\n[Link]\nMTUBytes=9000\n") {
			t.Errorf("00-ostiole-%s.network lost jumbo MTU:\n%s", lower, unit)
		}
	}
}

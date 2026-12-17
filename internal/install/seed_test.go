package install

import (
	"net/netip"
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
	if _, _, _, err := SeedInterface("ostiole-no-such-link"); err == nil {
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
		in, gws, routed, err := seedLink(links, gw4, nil, c.name)
		if err == nil || err.Error() != c.want || in != nil || gws != nil || routed != (model.RoutedFamilies{}) {
			t.Errorf("%s: seeded %+v %+v %+v, err = %v, want %q", c.name, in, gws, routed, err, c.want)
		}
	}
	in, gws, routed, err := seedLink(links, gw4, nil, "eth0")
	if err != nil || in == nil || in.Name != "eth0" || len(gws) != 1 || routed != (model.RoutedFamilies{IPv4: true}) {
		t.Errorf("eth0: %+v %+v %+v %v, want it seeded with its gateway and an IPv4 route", in, gws, routed, err)
	}
	// What SeedNetwork skips and SeedInterface refuses is one rule.
	for _, l := range links[:5] {
		if seedSkipped(l) == "" {
			t.Errorf("%s is not skipped", l.Name)
		}
	}
	if _, _, _, err := seedLink(links, gw4, nil, "eth9"); err == nil || err.Error() != "no interface named eth9" {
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
		in, _, routed, err := seedLink(links, c.v4, c.v6, "eth0")
		if err != nil || in == nil || routed != c.want {
			t.Errorf("%s: %+v %+v %v, want routed %+v", c.name, in, routed, err, c.want)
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
	in, gws, routed, err := seedLink(links, onLink, onLink, "eth0")
	if err != nil || in == nil || routed != (model.RoutedFamilies{IPv4: true, IPv6: true}) {
		t.Fatalf("%+v %+v %v, want it seeded and routed in both families", in, routed, err)
	}
	if len(gws) != 0 {
		t.Errorf("gateways = %+v, want none", gws)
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
			_, _, _, errLink := seedLink(links, c.v4, c.v6, "eth0")
			cfg, errConfig := seedConfig(links, c.v4, c.v6)
			if c.want == "" {
				if errLink != nil || errConfig != nil {
					t.Errorf("seedLink: %v, seedConfig: %v; want both to seed it", errLink, errConfig)
				}
				return
			}
			if errLink == nil || !strings.Contains(errLink.Error(), c.want) {
				t.Errorf("seedLink: %v, want it to refuse with %q", errLink, c.want)
			}
			if errConfig == nil || !strings.Contains(errConfig.Error(), c.want) || cfg != nil {
				t.Errorf("seedConfig: %+v, %v, want it to refuse with %q", cfg, errConfig, c.want)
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

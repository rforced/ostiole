package policy

import (
	"log/slog"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
)

// A provider that numbers a server with a /32 and a gateway next to it
// needs the policy tables' routes marked on-link too, or the kernel refuses
// them as it refuses the main table's. A gateway inside the link's network
// is left as it is.
func TestPolicyRoutesThroughAGatewayOutsideTheNetworkAreOnLink(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	netnstest.Dummy(t, "wan0", "203.0.113.5/32")
	netnstest.Dummy(t, "wan1", "198.51.100.5/32")
	netnstest.Dummy(t, "wan2", "192.0.2.2/24")
	netnstest.Dummy(t, "wan3", "203.0.113.9/32")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "alone", Enabled: true, Interface: "wan0", Address: "203.0.113.1"},
			{Name: "second", Enabled: true, Interface: "wan1", Address: "198.51.100.1"},
			{Name: "near", Enabled: true, Interface: "wan2", Address: "192.0.2.1"},
			{Name: "transit", Enabled: true, Interface: "wan3", Address: "169.254.1.1"},
		},
		GatewayGroups: []model.GatewayGroup{{Name: "both", Enabled: true, Members: []model.GatewayMember{
			{Gateway: "alone"}, {Gateway: "second"},
		}}},
	}
	hops := map[string]Hop{}
	for _, g := range cfg.Gateways {
		hops[g.Name] = Hop{Gateway: g.Name, Address: g.Address, Interface: g.Interface, Online: true}
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	targets := Plan(cfg, hops)
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}

	single := func(name string) netlink.Route {
		t.Helper()
		target, ok := targetByName(targets, name)
		if !ok {
			t.Fatalf("no target %s", name)
		}
		routes := tableRoutes(t, target.Table)
		if len(routes) != 1 {
			t.Fatalf("table of %s = %+v", name, routes)
		}
		return routes[0]
	}
	if r := single("alone"); r.Flags&unix.RTNH_F_ONLINK == 0 {
		t.Errorf("the route through a gateway outside a /32 is not on-link: %+v", r)
	}
	if r := single("near"); r.Flags&unix.RTNH_F_ONLINK != 0 {
		t.Errorf("a gateway inside its network was marked on-link: %+v", r)
	}
	if r := single("transit"); r.Flags&unix.RTNH_F_ONLINK == 0 {
		t.Errorf("the route through a 169.254 gateway beside a /32 is not on-link: %+v", r)
	}
	both := single("both")
	if len(both.MultiPath) != 2 {
		t.Fatalf("shared route = %+v", both)
	}
	for _, hop := range both.MultiPath {
		if hop.Flags&unix.RTNH_F_ONLINK == 0 {
			t.Errorf("a hop of the shared route is not on-link: %+v", hop)
		}
	}

	// What the kernel holds is what the next pass asks for, on-link marks
	// included, so nothing is torn down and put back.
	if changes := routeChanges(t, func() {
		if err := inst.Sync(targets); err != nil {
			t.Errorf("second sync: %v", err)
		}
	}); len(changes) != 0 {
		t.Errorf("a pass with nothing to do made %d changes, the first %+v", len(changes), changes[0])
	}
}

// The same holds for an IPv6 /128 or /64 with a global gateway outside it. A
// link-local gateway or one inside the prefix is left as it is.
func TestPolicyRoutesThroughAnIPv6GatewayOutsideThePrefixAreOnLink(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	netnstest.Dummy(t, "wan0", "2001:db8:5::10/128")
	netnstest.Dummy(t, "wan1", "2001:db8:2::2/64")
	netnstest.Dummy(t, "wan2", "2001:db8:3::2/64")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "alone", Enabled: true, Interface: "wan0", Address: "2001:db8:5::1"},
			{Name: "near", Enabled: true, Interface: "wan1", Address: "2001:db8:2::1"},
			{Name: "local", Enabled: true, Interface: "wan2", Address: "fe80::1"},
		},
	}
	hops := map[string]Hop{}
	for _, g := range cfg.Gateways {
		hops[g.Name] = Hop{Gateway: g.Name, Address: g.Address, Interface: g.Interface, Online: true}
	}
	targets := Plan(cfg, hops)
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if changes := routeChanges(t, func() {
		if err := inst.Sync(targets); err != nil {
			t.Errorf("second sync: %v", err)
		}
	}); len(changes) != 0 {
		t.Errorf("a pass with nothing to do made %d changes, the first %+v", len(changes), changes[0])
	}
	for name, onLink := range map[string]bool{"alone": true, "near": false, "local": false} {
		target, ok := targetByName(targets, name)
		if !ok {
			t.Fatalf("no target %s", name)
		}
		routes, err := netlink.Routes(unix.AF_INET6, netlink.RouteFilter{Table: target.Table})
		if err != nil {
			t.Fatal(err)
		}
		if len(routes) != 1 {
			t.Fatalf("table of %s = %+v", name, routes)
		}
		if got := routes[0].Flags&unix.RTNH_F_ONLINK != 0; got != onLink {
			t.Errorf("%s: on-link %v, want %v: %+v", name, got, onLink, routes[0])
		}
	}
}

// A prefix that grows over the gateway or shrinks off it leaves the same
// gateway and link, so only the on-link mark says the table's route is stale.
func TestPolicyRoutesFollowTheOnLinkMarkWhenTheAddressChangesPrefix(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.5/32")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.5/32")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "alone", Enabled: true, Interface: "wan0", Address: "203.0.113.1"},
			{Name: "second", Enabled: true, Interface: "wan1", Address: "198.51.100.1"},
		},
		GatewayGroups: []model.GatewayGroup{{Name: "both", Enabled: true, Members: []model.GatewayMember{
			{Gateway: "alone"}, {Gateway: "second"},
		}}},
	}
	hops := map[string]Hop{}
	for _, g := range cfg.Gateways {
		hops[g.Name] = Hop{Gateway: g.Name, Address: g.Address, Interface: g.Interface, Online: true}
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	targets := Plan(cfg, hops)
	table := func(name string) int {
		t.Helper()
		target, ok := targetByName(targets, name)
		if !ok {
			t.Fatalf("no target %s", name)
		}
		return target.Table
	}
	sync := func() {
		t.Helper()
		if err := inst.Sync(targets); err != nil {
			t.Fatalf("sync: %v", err)
		}
	}
	// check reads back whether wan0's route, and its hop of the shared route,
	// are on-link, and that wan1's hop still is.
	check := func(when string, wan0OnLink bool) {
		t.Helper()
		alone := tableRoutes(t, table("alone"))
		if len(alone) != 1 || (alone[0].Flags&unix.RTNH_F_ONLINK != 0) != wan0OnLink {
			t.Errorf("%s: the route through wan0 = %+v, want on-link %v", when, alone, wan0OnLink)
		}
		both := tableRoutes(t, table("both"))
		if len(both) != 1 || len(both[0].MultiPath) != 2 {
			t.Fatalf("%s: shared route = %+v", when, both)
		}
		for _, hop := range both[0].MultiPath {
			want := wan0OnLink || hop.LinkIndex == wan1.Index
			if hop.LinkIndex != wan0.Index && hop.LinkIndex != wan1.Index {
				t.Errorf("%s: shared route has a hop on link %d", when, hop.LinkIndex)
			}
			if got := hop.Flags&unix.RTNH_F_ONLINK != 0; got != want {
				t.Errorf("%s: hop %+v on-link = %v, want %v", when, hop, got, want)
			}
		}
	}
	// The new address goes on first: a link left with no IPv4 address has its
	// routes flushed by the kernel, which would hide the stale mark.
	reprefix := func(from, to string) {
		t.Helper()
		netnstest.AddAddr(t, wan0.Index, netip.MustParsePrefix(to))
		if err := netlink.DeleteAddr(wan0.Index, netip.MustParsePrefix(from)); err != nil {
			t.Fatalf("remove %s: %v", from, err)
		}
	}

	sync()
	check("a /32", true)

	reprefix("203.0.113.5/32", "203.0.113.6/24")
	sync()
	check("a /24 around the gateway", false)

	reprefix("203.0.113.6/24", "203.0.113.5/32")
	sync()
	check("a /32 again", true)

	if changes := routeChanges(t, sync); len(changes) != 0 {
		t.Errorf("a pass with nothing to do made %d changes, the first %+v", len(changes), changes[0])
	}
}

// A multipath route in the main table keeps each hop's on-link mark on the
// hop. Cut to the one hop out of a line, the copy carries it on the route.
func TestALineRouteCutToOneHopCarriesThatHopsOnLinkMark(t *testing.T) {
	t.Parallel()
	const far, near = 7, 8
	main := netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: defaultDst(unix.AF_INET), MultiPath: []netlink.Nexthop{
		{LinkIndex: far, Gw: net.ParseIP("203.0.113.1"), Flags: unix.RTNH_F_ONLINK | unix.RTNH_F_LINKDOWN},
		{LinkIndex: near, Gw: net.ParseIP("192.0.2.1")},
	}}
	for _, c := range []struct {
		name   string
		link   int
		gw     string
		onLink bool
	}{
		{"a hop outside its network", far, "203.0.113.1", true},
		{"a hop inside its network", near, "192.0.2.1", false},
	} {
		routes := lineRoutes(Target{Table: 100, Line: "wan"}, unix.AF_INET, c.link, []netlink.Route{main})
		if len(routes) != 1 {
			t.Fatalf("%s: routes = %+v", c.name, routes)
		}
		r := routes[0]
		if len(r.MultiPath) != 0 || r.LinkIndex != c.link || !r.Gw.Equal(net.ParseIP(c.gw)) {
			t.Errorf("%s: route = %+v, want the one hop", c.name, r)
		}
		if got := r.Flags&unix.RTNH_F_ONLINK != 0; got != c.onLink {
			t.Errorf("%s: on-link = %v, want %v (%+v)", c.name, got, c.onLink, r)
		}
		if r.Flags&^unix.RTNH_F_ONLINK != 0 {
			t.Errorf("%s: the copy carries the kernel's own bits: %+v", c.name, r)
		}
	}
}

// Routes differing in the on-link mark are different routes, whether it
// sits on the route or on a hop; the kernel's own bits are not a difference.
func TestSameRouteSeesTheOnLinkMarkAndNothingElseOfTheFlags(t *testing.T) {
	t.Parallel()
	single := func(flags int) *netlink.Route {
		return &netlink.Route{Table: 100, Dst: defaultDst(unix.AF_INET), LinkIndex: 3, Gw: net.ParseIP("203.0.113.1"), Flags: flags}
	}
	multi := func(a, b int) *netlink.Route {
		return &netlink.Route{Table: 100, Dst: defaultDst(unix.AF_INET), MultiPath: []netlink.Nexthop{
			{LinkIndex: 3, Gw: net.ParseIP("203.0.113.1"), Flags: a},
			{LinkIndex: 4, Gw: net.ParseIP("198.51.100.1"), Flags: b},
		}}
	}
	const onLink, down = unix.RTNH_F_ONLINK, unix.RTNH_F_LINKDOWN | unix.RTNH_F_DEAD | unix.RTNH_F_OFFLOAD
	for _, c := range []struct {
		name string
		a, b *netlink.Route
		want bool
	}{
		{"single, mark differs", single(onLink), single(0), false},
		{"single, mark kept", single(onLink), single(onLink | down), true},
		{"single, kernel bits only", single(0), single(down), true},
		{"multipath, first hop's mark differs", multi(onLink, 0), multi(0, 0), false},
		{"multipath, second hop's mark differs", multi(0, 0), multi(0, onLink), false},
		{"multipath, marks kept", multi(onLink, onLink), multi(onLink|down, onLink), true},
	} {
		if got := sameRoute(c.a, c.b); got != c.want {
			t.Errorf("%s: sameRoute = %v, want %v", c.name, got, c.want)
		}
		if got := sameRoute(c.b, c.a); got != c.want {
			t.Errorf("%s, reversed: sameRoute = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestOffNetwork(t *testing.T) {
	t.Parallel()
	_, wide, _ := net.ParseCIDR("192.0.2.2/24")
	_, host, _ := net.ParseCIDR("203.0.113.5/32")
	_, peer, _ := net.ParseCIDR("203.0.113.1/32")
	_, transit, _ := net.ParseCIDR("169.254.10.1/32")
	_, local6, _ := net.ParseCIDR("fe80::1/64")
	_, host6, _ := net.ParseCIDR("2001:db8:5::10/128")
	addrs := []netlink.Addr{
		{LinkIndex: 1, IPNet: wide},
		{LinkIndex: 2, IPNet: host},
		{LinkIndex: 3, IPNet: host, Peer: peer},
		{LinkIndex: 4, IPNet: transit},
		{LinkIndex: 5, IPNet: local6},
		{LinkIndex: 6, IPNet: local6},
		{LinkIndex: 6, IPNet: host6},
	}
	for _, c := range []struct {
		name string
		link int
		gw   string
		want bool
	}{
		{"inside the network", 1, "192.0.2.1", false},
		{"outside a /32", 2, "203.0.113.1", true},
		{"a point-to-point peer", 3, "203.0.113.1", false},
		{"outside the network", 1, "198.51.100.1", true},
		{"a link with no address", 9, "203.0.113.1", false},
		{"a 169.254 gateway beside a /32", 2, "169.254.1.1", true},
		{"outside a 169.254 transit address", 4, "169.254.10.2", true},
		{"an IPv6 link with only its link-local address", 5, "2001:db8:5::1", false},
		{"outside an IPv6 /128", 6, "2001:db8:5::1", true},
	} {
		if got := offNetwork(addrs, c.link, net.ParseIP(c.gw)); got != c.want {
			t.Errorf("%s: offNetwork = %v, want %v", c.name, got, c.want)
		}
	}
}

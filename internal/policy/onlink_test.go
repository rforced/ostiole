package policy

import (
	"log/slog"
	"net"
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

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "alone", Enabled: true, Interface: "wan0", Address: "203.0.113.1"},
			{Name: "second", Enabled: true, Interface: "wan1", Address: "198.51.100.1"},
			{Name: "near", Enabled: true, Interface: "wan2", Address: "192.0.2.1"},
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
	both := single("both")
	if len(both.MultiPath) != 2 {
		t.Fatalf("shared route = %+v", both)
	}
	for _, hop := range both.MultiPath {
		if hop.Flags&unix.RTNH_F_ONLINK == 0 {
			t.Errorf("a hop of the shared route is not on-link: %+v", hop)
		}
	}

	// What the kernel holds is what the next pass asks for, so nothing is
	// torn down and put back.
	if changes := routeChanges(t, func() {
		if err := inst.Sync(targets); err != nil {
			t.Errorf("second sync: %v", err)
		}
	}); len(changes) != 0 {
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

func TestOffNetwork(t *testing.T) {
	t.Parallel()
	_, wide, _ := net.ParseCIDR("192.0.2.2/24")
	_, host, _ := net.ParseCIDR("203.0.113.5/32")
	_, peer, _ := net.ParseCIDR("203.0.113.1/32")
	addrs := []netlink.Addr{
		{LinkIndex: 1, IPNet: wide},
		{LinkIndex: 2, IPNet: host},
		{LinkIndex: 3, IPNet: host, Peer: peer},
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
	} {
		if got := offNetwork(addrs, c.link, net.ParseIP(c.gw)); got != c.want {
			t.Errorf("%s: offNetwork = %v, want %v", c.name, got, c.want)
		}
	}
}

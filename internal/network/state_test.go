package network

import (
	"maps"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
	"ostiole/internal/testenv"
)

// settled waits until no IPv6 address on the link is tentative: the kernel
// finishes duplicate address detection in work it queues after the add, so
// an address read straight away can still carry the mark.
func settled(t *testing.T, index int) map[string]uint32 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		addrs, err := netlink.Addrs(unix.AF_INET6)
		if err != nil {
			t.Fatal(err)
		}
		flags, tentative := map[string]uint32{}, false
		for _, a := range addrs {
			if a.LinkIndex != index {
				continue
			}
			flags[a.IPNet.String()] = a.Flags
			tentative = tentative || a.Flags&unix.IFA_F_TENTATIVE != 0
		}
		if !tentative {
			return flags
		}
		if time.Now().After(deadline) {
			t.Fatalf("addresses still tentative: %v", flags)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A deprecated address is somebody's leftover, not the one the host is
// reached at, and a seed that counted it would find two.
func TestDiscoverListsTheTransientAddresses(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	link := netnstest.Dummy(t, "tok0", "2001:db8:0:1:200:5eff:fe00:5301/64")
	old := netip.MustParsePrefix("2001:db8:0:1:aaaa:bbbb:cccc:dddd/64")
	if err := netlink.AddDynamicAddr(link.Index, old, time.Hour, 0); err != nil {
		testenv.Unavailable(t, "cannot add a deprecated address here: %v", err)
	}
	flags := settled(t, link.Index)
	// What the list has to rest on is the kernel's deprecated mark, not an
	// address that has not finished duplicate address detection.
	if flags[old.String()]&unix.IFA_F_DEPRECATED == 0 {
		t.Fatalf("%s is not deprecated: flags %#x", old, flags[old.String()])
	}
	for addr, f := range flags {
		if addr != old.String() && f&transientFlags != 0 {
			t.Fatalf("%s carries %#x beside the leftover", addr, f)
		}
	}

	links, err := Discover()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Name != "tok0" {
			continue
		}
		if want := []string{old.String()}; !slices.Equal(l.TransientAddresses, want) {
			t.Errorf("TransientAddresses = %v, want %v", l.TransientAddresses, want)
		}
		return
	}
	t.Fatal("tok0 is not in what Discover reports")
}

// A default route names the link it leaves by whether or not it names a
// gateway, takes its family from the route and not from the gateway, and
// counts every hop of a multipath route.
func TestRoutedLinksReadsTheDefaultRoutes(t *testing.T) {
	t.Parallel()
	names := map[int]string{2: "eth0", 3: "eth1"}
	def4 := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	def6 := &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	lan := &net.IPNet{IP: net.IPv4(10, 0, 0, 0).To4(), Mask: net.CIDRMask(8, 32)}
	gw4, gw6 := net.ParseIP("192.0.2.1"), net.ParseIP("fe80::1")
	route := func(family int, dst *net.IPNet, link int, gw net.IP) netlink.Route {
		return netlink.Route{Family: family, Type: unix.RTN_UNICAST, Dst: dst, LinkIndex: link, Gw: gw}
	}
	type table = map[string]netip.Addr
	for _, c := range []struct {
		name   string
		routes []netlink.Route
		v4, v6 table
	}{
		{
			"a gateway", []netlink.Route{route(unix.AF_INET, def4, 2, gw4)},
			table{"eth0": netip.MustParseAddr("192.0.2.1")}, table{},
		},
		{
			"no gateway, in either family",
			[]netlink.Route{route(unix.AF_INET, def4, 2, nil), route(unix.AF_INET6, def6, 3, nil)},
			table{"eth0": {}}, table{"eth1": {}},
		},
		{
			"an IPv6 gateway in an IPv6 route", []netlink.Route{route(unix.AF_INET6, def6, 2, gw6)},
			table{}, table{"eth0": netip.MustParseAddr("fe80::1")},
		},
		{
			"an IPv6 next hop of an IPv4 route", []netlink.Route{route(unix.AF_INET, def4, 2, gw6)},
			table{"eth0": {}}, table{},
		},
		{
			"an IPv4 next hop of an IPv6 route", []netlink.Route{route(unix.AF_INET6, def6, 2, gw4)},
			table{}, table{"eth0": {}},
		},
		{
			"a multipath route",
			[]netlink.Route{{
				Family: unix.AF_INET, Type: unix.RTN_UNICAST, Dst: def4,
				MultiPath: []netlink.Nexthop{{LinkIndex: 2, Gw: gw4}, {LinkIndex: 3}},
			}},
			table{"eth0": netip.MustParseAddr("192.0.2.1"), "eth1": {}}, table{},
		},
		{
			"a gateway-less route does not displace a gateway",
			[]netlink.Route{route(unix.AF_INET, def4, 2, gw4), route(unix.AF_INET, def4, 2, nil)},
			table{"eth0": netip.MustParseAddr("192.0.2.1")}, table{},
		},
		{
			"a gateway replaces the lack of one",
			[]netlink.Route{route(unix.AF_INET, def4, 2, nil), route(unix.AF_INET, def4, 2, gw4)},
			table{"eth0": netip.MustParseAddr("192.0.2.1")}, table{},
		},
		{
			"routes that are no way out",
			[]netlink.Route{
				route(unix.AF_INET, lan, 2, gw4),
				{Family: unix.AF_INET, Type: unix.RTN_BLACKHOLE, Dst: def4, LinkIndex: 2},
				route(unix.AF_INET, def4, 9, gw4),
			},
			table{}, table{},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v4, v6 := routedLinks(names, c.routes)
			if !maps.Equal(v4, c.v4) || !maps.Equal(v6, c.v6) {
				t.Errorf("v4 = %v, v6 = %v; want %v and %v", v4, v6, c.v4, c.v6)
			}
		})
	}
}

// What the kernel reports for a default route that names no router is read
// the same way: the link is routed, and there is no gateway to seed.
func TestDefaultRoutesFindsARouteWithNoGateway(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	on := netnstest.Dummy(t, "dr0", "192.0.2.10/24")
	via := netnstest.Dummy(t, "dr1", "198.51.100.10/24", "2001:db8:0:2::10/64")
	def4 := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	def6 := &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	for _, r := range []netlink.Route{
		{Dst: def4, LinkIndex: on.Index, Scope: unix.RT_SCOPE_LINK},
		{Dst: def6, LinkIndex: on.Index},
		{Dst: def4, LinkIndex: via.Index, Gw: net.ParseIP("198.51.100.1"), Priority: 100},
	} {
		if err := netlink.AddRoute(r); err != nil {
			testenv.Unavailable(t, "cannot add a default route here: %v", err)
		}
	}
	v4, v6, err := DefaultRoutes()
	if err != nil {
		t.Fatal(err)
	}
	if gw, ok := v4["dr0"]; !ok || gw.IsValid() {
		t.Errorf("v4[dr0] = %v, %v; want a route with no gateway", gw, ok)
	}
	if gw, ok := v6["dr0"]; !ok || gw.IsValid() {
		t.Errorf("v6[dr0] = %v, %v; want a route with no gateway", gw, ok)
	}
	if gw := v4["dr1"]; gw != netip.MustParseAddr("198.51.100.1") {
		t.Errorf("v4[dr1] = %v, want its gateway", gw)
	}
	if _, ok := v6["dr1"]; ok {
		t.Error("dr1 has no IPv6 default route and is listed with one")
	}
}

func TestDiscoverNamesAVirtualLinksShape(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	for _, n := range []string{"s0", "s1", "s2"} {
		netnstest.Dummy(t, n)
	}
	netnstest.VLAN(t, "s0.30", "s0", 30, 0x88a8)
	netnstest.Bond(t, "bond5", 4, 100, "s1")
	br := netnstest.Bridge(t, "br5", "s2")
	if err := netlink.SetBridgeVLANFiltering(br.Index, true); err != nil {
		t.Fatal(err)
	}
	links, err := Discover()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Link{}
	for _, l := range links {
		by[l.Name] = l
	}
	if v := by["s0.30"]; v.VLANProtocol != "802.1ad" || v.VLANID != 30 || v.Parent != "s0" {
		t.Errorf("s0.30 = %+v", v)
	}
	if b := by["bond5"]; b.BondMode != "802.3ad" || b.BondMIIMonitorMS != 100 {
		t.Errorf("bond5 = %+v", b)
	}
	if b := by["br5"]; !b.BridgeVLANFiltering {
		t.Errorf("br5 = %+v", b)
	}
	if s := by["s1"]; s.Master != "bond5" {
		t.Errorf("s1 = %+v, want a port of bond5", s)
	}
}

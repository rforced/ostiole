package arrival_test

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ostiole/internal/arrival"
	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
)

func ipnet(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// System answers from the kernel's own tables: the link a reply leaves by,
// whether a default route chose it, the hops of an equal-cost route, and the
// links that carry a default route of a family in the main table or a WAN
// line's, and not in a VPN's or Tailscale's.
func TestSystemAnswersFromTheKernel(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	eth0 := netnstest.Dummy(t, "eth0", "198.51.100.10/24", "2001:db8:2::10/64")
	eth1 := netnstest.Dummy(t, "eth1", "192.0.2.1/24", "2001:db8:1::1/64")
	eth2 := netnstest.Dummy(t, "eth2", "203.0.113.2/24")
	vpn := netnstest.Dummy(t, "vpn0", "10.20.0.1/24")
	line := model.ReplyTableBase
	for _, r := range []netlink.Route{
		{LinkIndex: eth0.Index, Gw: net.ParseIP("198.51.100.1")},
		{LinkIndex: eth0.Index, Gw: net.ParseIP("2001:db8:2::1")},
		{LinkIndex: eth1.Index, Gw: net.ParseIP("192.0.2.50"), Dst: ipnet("192.168.50.0/24")},
		// A second line's own table, and an inside link's IPv4-only one.
		{LinkIndex: eth2.Index, Gw: net.ParseIP("203.0.113.1"), Table: line + 1},
		{LinkIndex: eth1.Index, Gw: net.ParseIP("192.0.2.50"), Table: line + 2},
		// A tunnel gateway's table and Tailscale's.
		{LinkIndex: vpn.Index, Table: model.PolicyTableBase + 1},
		{LinkIndex: vpn.Index, Table: 52},
		{Dst: ipnet("100.64.0.0/16"), MultiPath: []netlink.Nexthop{
			{LinkIndex: eth0.Index, Gw: net.ParseIP("198.51.100.1")},
			{LinkIndex: eth2.Index, Gw: net.ParseIP("203.0.113.1")},
		}},
	} {
		if err := netlink.AddRoute(r); err != nil {
			t.Fatalf("add %+v: %v", r, err)
		}
	}
	var k arrival.System
	for _, tc := range []struct {
		dst     string
		link    string
		deflt   bool
		hops    []string
		wantErr error
	}{
		{dst: "8.8.8.8", link: "eth0", deflt: true},
		{dst: "192.168.50.7", link: "eth1"},
		{dst: "192.0.2.77", link: "eth1"},
		{dst: "2001:db8:ffff::5", link: "eth0", deflt: true},
		{dst: "2001:db8:2::77", link: "eth0"},
		{dst: "198.51.100.10", wantErr: arrival.ErrLocal},
	} {
		got, err := k.Route(netip.MustParseAddr(tc.dst))
		if !errors.Is(err, tc.wantErr) || got.Link != tc.link || got.Default != tc.deflt || !slices.Equal(got.Hops, tc.hops) {
			t.Errorf("Route(%s) = %+v, %v, want %q default=%v hops=%v err=%v", tc.dst, got, err, tc.link, tc.deflt, tc.hops, tc.wantErr)
		}
	}
	// The kernel picks a hop of the equal-cost route; both are named.
	got, err := k.Route(netip.MustParseAddr("100.64.5.5"))
	if err != nil || got.Default || !slices.Contains(got.Hops, got.Link) || len(got.Hops) != 2 ||
		!slices.Contains(got.Hops, "eth0") || !slices.Contains(got.Hops, "eth2") {
		t.Errorf("Route(100.64.5.5) = %+v, %v, want an equal-cost route over eth0 and eth2", got, err)
	}

	for _, tc := range []struct {
		family int
		want   []string
	}{
		{unix.AF_INET, []string{"eth0", "eth1", "eth2"}},
		{unix.AF_INET6, []string{"eth0"}},
	} {
		up, err := k.Uplinks(tc.family)
		if got := slices.Sorted(maps.Keys(up)); err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("Uplinks(%d) = %v, %v, want %v: the main table and the lines' own, not vpn0's", tc.family, got, err, tc.want)
		}
	}
}

// A route on a link with no carrier and a hop on a link that is down are
// passed over, as the kernel passes over them once it is told to ignore such
// routes: they make no route specific, no hop of an equal-cost route and no
// uplink.
func TestSystemPassesOverRoutesOnALinkThatIsDown(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/all/ignore_routes_with_linkdown", []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	eth0 := netnstest.Dummy(t, "eth0", "198.51.100.10/24")
	eth2 := netnstest.Dummy(t, "eth2", "203.0.113.2/24")
	// The peer stays down, so veth0 has no carrier.
	if err := netlink.AddVeth("veth0", "veth1"); err != nil {
		t.Fatal(err)
	}
	veth := netnstest.Link(t, "veth0")
	if err := netlink.SetLinkUp(veth.Index); err != nil {
		t.Fatal(err)
	}
	netnstest.AddAddr(t, veth.Index, netip.MustParsePrefix("192.0.2.1/24"))
	for _, r := range []netlink.Route{
		{LinkIndex: eth0.Index, Gw: net.ParseIP("198.51.100.1")},
		{LinkIndex: veth.Index, Gw: net.ParseIP("192.0.2.50"), Dst: ipnet("100.64.0.0/16"), Flags: unix.RTNH_F_ONLINK},
		{LinkIndex: veth.Index, Gw: net.ParseIP("192.0.2.50"), Table: model.ReplyTableBase + 1, Flags: unix.RTNH_F_ONLINK},
		{Dst: ipnet("100.65.0.0/16"), MultiPath: []netlink.Nexthop{
			{LinkIndex: eth0.Index, Gw: net.ParseIP("198.51.100.1")},
			{LinkIndex: eth2.Index, Gw: net.ParseIP("203.0.113.1")},
		}},
	} {
		if err := netlink.AddRoute(r); err != nil {
			t.Fatalf("add %+v: %v", r, err)
		}
	}
	if err := netlink.SetLinkDown(eth2.Index); err != nil {
		t.Fatal(err)
	}
	var k arrival.System
	got, err := k.Route(netip.MustParseAddr("100.64.5.5"))
	if err != nil || got.Link != "eth0" || !got.Default {
		t.Errorf("Route(100.64.5.5) = %+v, %v, want eth0 by the default route, past the one on veth0", got, err)
	}
	got, err = k.Route(netip.MustParseAddr("100.65.5.5"))
	if err != nil || got.Link != "eth0" || got.Default || got.Hops != nil {
		t.Errorf("Route(100.65.5.5) = %+v, %v, want eth0 with no hops, the one over eth2 dead", got, err)
	}
	up, err := k.Uplinks(unix.AF_INET)
	if got := slices.Sorted(maps.Keys(up)); err != nil || !slices.Equal(got, []string{"eth0"}) {
		t.Errorf("Uplinks = %v, %v, want eth0 alone, not veth0 with no carrier", got, err)
	}
}

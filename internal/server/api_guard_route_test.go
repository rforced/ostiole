package server

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"testing"

	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
)

// kernelRoutes answers from the kernel's own tables: the link a reply to the
// client leaves by, whether a default route chose it, and which links carry
// a default route in any table.
func TestKernelRoutesAnswerFromTheKernel(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	eth0 := netnstest.Dummy(t, "eth0", "198.51.100.10/24", "2001:db8:2::10/64")
	eth1 := netnstest.Dummy(t, "eth1", "192.0.2.1/24")
	eth2 := netnstest.Dummy(t, "eth2", "203.0.113.2/24")
	for _, r := range []netlink.Route{
		{LinkIndex: eth0.Index, Gw: net.ParseIP("198.51.100.1")},
		{LinkIndex: eth0.Index, Gw: net.ParseIP("2001:db8:2::1")},
		{LinkIndex: eth1.Index, Gw: net.ParseIP("192.0.2.50"), Dst: &net.IPNet{IP: net.ParseIP("192.168.50.0").To4(), Mask: net.CIDRMask(24, 32)}},
		{LinkIndex: eth2.Index, Gw: net.ParseIP("203.0.113.1"), Table: 100},
	} {
		if err := netlink.AddRoute(r); err != nil {
			t.Fatalf("add %+v: %v", r, err)
		}
	}
	var k kernelRoutes
	for _, tc := range []struct {
		dst       string
		link      string
		byDefault bool
	}{
		{"8.8.8.8", "eth0", true},
		{"192.168.50.7", "eth1", false},
		{"192.0.2.77", "eth1", false},
		{"2001:db8:ffff::5", "eth0", true},
		{"2001:db8:2::77", "eth0", false},
	} {
		link, byDefault, err := k.to(netip.MustParseAddr(tc.dst))
		if err != nil || link != tc.link || byDefault != tc.byDefault {
			t.Errorf("to(%s) = %q, %v, %v, want %q, %v", tc.dst, link, byDefault, err, tc.link, tc.byDefault)
		}
	}
	if _, _, err := k.to(netip.MustParseAddr("198.51.100.10")); !errors.Is(err, errLocalRoute) {
		t.Errorf("to(the router's own address) = %v, want errLocalRoute", err)
	}
	up, err := k.uplinks()
	if got := slices.Sorted(maps.Keys(up)); err != nil || !slices.Equal(got, []string{"eth0", "eth2"}) {
		t.Errorf("uplinks = %v, %v, want eth0 and eth2, the second from a table of its own", got, err)
	}
}

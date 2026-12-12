package netlink

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// A hop carries its own on-link mark, and only the marks a request may
// carry go out: dead and linkdown are the kernel's to set.
func TestNexthopFlagsSurviveARoundTrip(t *testing.T) {
	t.Parallel()
	r := Route{
		Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		MultiPath: []Nexthop{
			{LinkIndex: 3, Gw: net.ParseIP("203.0.113.1"), Flags: unix.RTNH_F_ONLINK},
			{LinkIndex: 4, Gw: net.ParseIP("198.51.100.1")},
			{LinkIndex: 5, Gw: net.ParseIP("192.0.2.1"), Flags: unix.RTNH_F_ONLINK | unix.RTNH_F_DEAD},
		},
	}
	var e encoder
	e.route(true, r)
	if e.err != nil {
		t.Fatal(e.err)
	}
	got, err := parseRoute(e.b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.MultiPath) != 3 {
		t.Fatalf("read back %+v", got)
	}
	for i, want := range []int{unix.RTNH_F_ONLINK, 0, unix.RTNH_F_ONLINK} {
		if flags := got.MultiPath[i].Flags; flags != want {
			t.Errorf("hop %d flags = %#x, want %#x", i, flags, want)
		}
	}
}

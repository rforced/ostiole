package arrival_test

import (
	"errors"
	"net/netip"
	"testing"

	"ostiole/internal/arrival"
	"ostiole/internal/arrival/arrivaltest"
	"ostiole/internal/network"
)

// router is a LAN on eth1 and a WAN on eth0 with a static IPv4 address, an
// IPv6 one and a link-local one.
func router() []network.Link {
	return []network.Link{
		{Name: "lo", Kind: "loopback", Addresses: []string{"127.0.0.1/8", "::1/128"}},
		{Name: "eth0", Index: 2, Addresses: []string{"198.51.100.10/24", "2001:db8:2::10/64", "fe80::1/64"}},
		{Name: "eth1", Index: 3, Addresses: []string{"192.0.2.1/24"}},
	}
}

func link(name string, index int, addrs ...string) network.Link {
	return network.Link{Name: name, Index: index, Addresses: addrs}
}

func conn(t *testing.T, client, local string) arrival.Conn {
	t.Helper()
	c := arrival.Conn{}
	if client != "" {
		c.Client = netip.MustParseAddr(client)
	}
	if local != "" {
		c.Local = netip.MustParseAddr(local)
	}
	return c
}

func TestResolve(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		client, local string
		want          string
		self          bool
	}{
		{"a client on the WAN's own network", "198.51.100.77", "198.51.100.10", "eth0", false},
		{"a LAN client that opened the WAN address", "192.0.2.50", "198.51.100.10", "eth1", false},
		{"a client through a gateway to the WAN address", "203.0.113.9", "198.51.100.10", "eth0", false},
		{"an IPv6 client through a gateway", "2001:db8:ffff::9", "2001:db8:2::10", "eth0", false},
		{"an IPv6 neighbour", "2001:db8:2::77", "2001:db8:2::10", "eth0", false},
		{"a link-local neighbour with no zone reaches the link by its address", "fe80::5", "fe80::1", "eth0", false},
		{"a client sent to an address that is not the router's", "203.0.113.9", "203.0.113.200", "eth0", false},
		{"a client with no local address", "203.0.113.9", "", "eth0", false},
		{"the router's own address", "198.51.100.10", "198.51.100.10", "", true},
		{"the IPv4 loopback", "127.0.0.1", "127.0.0.1", "", true},
		{"the IPv6 loopback", "::1", "::1", "", true},
		{"a mapped loopback", "::ffff:127.0.0.1", "127.0.0.1", "", true},
		{"a mapped client is read as IPv4", "::ffff:192.0.2.50", "198.51.100.10", "eth1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := arrival.Resolve(arrivaltest.New(router()), conn(t, tc.client, tc.local))
			if got.Link != tc.want || got.Self != tc.self {
				t.Errorf("Resolve(%s, %s) = %+v, want %q, self %v", tc.client, tc.local, got, tc.want, tc.self)
			}
		})
	}
}

// The ruleset judges the interface a packet arrives on, and a reply leaves
// by the way the kernel routes to the client, so that way names it whichever
// of the router's addresses the client opened.
func TestResolveFollowsTheRouteToTheClient(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		kernel        *arrivaltest.Kernel
		client, local string
		want          string
	}{
		{
			// The WAN has a link-local address and the router's global ones
			// are the prefix delegated to the LAN, which the internet reaches.
			name: "a prefix delegated to the LAN, opened from the internet",
			kernel: arrivaltest.New([]network.Link{
				link("eth0", 2, "fe80::2/64", "203.0.113.2/24"),
				link("eth1", 3, "2001:db8:1::1/64", "192.0.2.1/24"),
			}),
			client: "2001:db8:ffff::5", local: "2001:db8:1::1", want: "eth0",
		},
		{
			name: "a prefix delegated to the LAN, with an IPv4 policy gateway on the LAN's side",
			kernel: func() *arrivaltest.Kernel {
				k := arrivaltest.New([]network.Link{
					link("eth0", 2, "fe80::2/64", "203.0.113.2/24"),
					link("eth1", 3, "2001:db8:1::1/64", "192.0.2.1/24"),
				})
				k.Uplink4 = []string{"eth0", "eth1"}
				return k
			}(),
			client: "2001:db8:ffff::5", local: "2001:db8:1::1", want: "eth0",
		},
		{
			name: "a routed inside subnet that opened the WAN address",
			kernel: arrivaltest.New([]network.Link{
				link("eth0", 2, "198.51.100.10/24"),
				link("eth1", 3, "192.0.2.1/24"),
			}, "192.168.50.0/24=eth1"),
			client: "192.168.50.7", local: "198.51.100.10", want: "eth1",
		},
		{
			name: "a VPN subnet that opened the LAN address",
			kernel: arrivaltest.New([]network.Link{
				link("eth0", 2, "198.51.100.10/24"),
				link("eth1", 3, "192.0.2.1/24"),
				link("wg0", 4, "10.20.0.1/24"),
			}, "10.20.5.0/24=wg0"),
			client: "10.20.5.9", local: "192.0.2.1", want: "wg0",
		},
		{
			name: "a client of the VPN's own network",
			kernel: arrivaltest.New([]network.Link{
				link("eth0", 2, "198.51.100.10/24"),
				link("wg0", 4, "10.20.0.1/24"),
			}),
			client: "10.20.0.9", local: "198.51.100.10", want: "wg0",
		},
		{
			name: "the second line of two answers out of the line it came in on",
			kernel: func() *arrivaltest.Kernel {
				k := arrivaltest.New([]network.Link{
					link("eth0", 2, "203.0.113.2/24"),
					link("eth1", 3, "198.51.100.20/24"),
					link("eth2", 4, "192.0.2.1/24"),
				})
				k.Uplink4 = []string{"eth0", "eth1"}
				return k
			}(),
			client: "100.64.5.5", local: "198.51.100.20", want: "eth1",
		},
		{
			name: "the first line of two",
			kernel: func() *arrivaltest.Kernel {
				k := arrivaltest.New([]network.Link{
					link("eth0", 2, "203.0.113.2/24"),
					link("eth1", 3, "198.51.100.20/24"),
				})
				k.Uplink4 = []string{"eth0", "eth1"}
				return k
			}(),
			client: "100.64.5.5", local: "203.0.113.2", want: "eth0",
		},
		{
			// A VPN's or Tailscale's own table has a default route on a link
			// that is not an uplink; the system's reading leaves it out.
			name: "an inside link that is not an uplink of this family",
			kernel: func() *arrivaltest.Kernel {
				k := arrivaltest.New([]network.Link{
					link("eth0", 2, "203.0.113.2/24", "2001:db8:2::2/64"),
					link("eth1", 3, "192.0.2.1/24", "2001:db8:1::1/64"),
				})
				k.Uplink4 = []string{"eth0", "eth1"}
				return k
			}(),
			client: "2001:db8:ffff::5", local: "2001:db8:1::1", want: "eth0",
		},
		{
			name: "two uplinks of the family and an equal-cost default route: the opened address's link is a hop",
			kernel: func() *arrivaltest.Kernel {
				k := arrivaltest.New([]network.Link{
					link("eth0", 2, "203.0.113.2/24"),
					link("eth1", 3, "198.51.100.20/24"),
				}, "0.0.0.0/0=eth0+eth1")
				k.Uplink4 = nil
				return k
			}(),
			client: "100.64.5.5", local: "198.51.100.20", want: "eth1",
		},
		{
			name: "an equal-cost route the opened address's link is not a hop of",
			kernel: func() *arrivaltest.Kernel {
				k := arrivaltest.New([]network.Link{
					link("eth0", 2, "203.0.113.2/24"),
					link("eth1", 3, "198.51.100.20/24"),
					link("eth2", 4, "192.0.2.1/24"),
				}, "0.0.0.0/0=eth0+eth1")
				k.Uplink4 = nil
				return k
			}(),
			client: "100.64.5.5", local: "192.0.2.1", want: "eth0",
		},
		{
			name: "a specific equal-cost route goes by the opened address's link when it is a hop",
			kernel: arrivaltest.New([]network.Link{
				link("eth0", 2, "203.0.113.2/24"),
				link("eth1", 3, "198.51.100.20/24"),
			}, "100.64.0.0/16=eth0+eth1"),
			client: "100.64.5.5", local: "198.51.100.20", want: "eth1",
		},
		{
			name:   "no route to the client: the link that holds the address it opened",
			kernel: &arrivaltest.Kernel{Interfaces: []network.Link{link("eth0", 2, "198.51.100.10/24"), link("eth1", 3, "192.0.2.1/24")}, RouteErr: errors.New("network is unreachable")},
			client: "203.0.113.9", local: "192.0.2.1", want: "eth1",
		},
		{
			name:   "no route to the client and an address no link holds",
			kernel: &arrivaltest.Kernel{Interfaces: []network.Link{link("eth0", 2, "198.51.100.10/24")}, RouteErr: errors.New("network is unreachable")},
			client: "203.0.113.9", local: "203.0.113.200", want: "",
		},
		{
			name: "the uplinks cannot be read",
			kernel: func() *arrivaltest.Kernel {
				k := arrivaltest.New([]network.Link{
					link("eth0", 2, "203.0.113.2/24"),
					link("eth1", 3, "198.51.100.20/24"),
				})
				k.UplinkErr = errors.New("dump failed")
				return k
			}(),
			client: "100.64.5.5", local: "198.51.100.20", want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := arrival.Resolve(tc.kernel, conn(t, tc.client, tc.local))
			if got.Link != tc.want || got.Self {
				t.Errorf("Resolve = %+v, want %q", got, tc.want)
			}
		})
	}
}

// A link-local address carries the interface it came in on, as the zone of
// either end, and the router's own address is the client only on that link.
func TestResolveReadsTheZoneOfALinkLocalAddress(t *testing.T) {
	t.Parallel()
	shared := []network.Link{link("eth0", 2, "fe80::1/64"), link("eth0.10", 3, "fe80::1/64"), link("eth1", 4, "fe80::1/64")}
	for _, tc := range []struct {
		name          string
		links         []network.Link
		linksErr      error
		client, local string
		want          string
		self          bool
	}{
		{"the client's zone, among links that share an address", shared, nil, "fe80::5%eth0.10", "fe80::1", "eth0.10", false},
		{"the opened address's zone", shared, nil, "fe80::5", "fe80::1%eth0.10", "eth0.10", false},
		{"a zone written as the link's index", shared, nil, "fe80::5%3", "fe80::1", "eth0.10", false},
		{"no zone, and an address several links hold", shared, nil, "fe80::5", "fe80::1", "", false},
		// The router's fe80::1 is on eth0, and a neighbour on eth1 uses it too.
		{"a neighbour that uses an address the router holds on another link", router()[1:], nil, "fe80::1%eth1", "fe80::2%eth1", "eth1", false},
		{"the router itself over a link-local address, on the link", shared, nil, "fe80::1%eth0", "fe80::1%eth0", "", true},
		{"a link-local client equal to a router address with no zone is not taken for the router", router(), nil, "fe80::1", "fe80::1", "eth0", false},
		{"the zone is a name the links cannot confirm when they cannot be read", nil, errors.New("no netlink"), "fe80::5%eth1", "fe80::1", "eth1", false},
		{"an index is not a name when the links cannot be read", nil, errors.New("no netlink"), "fe80::5%3", "fe80::1", "", false},
		{"a zone the links do not hold", shared, nil, "fe80::5%eth9", "fe80::1", "", false},
		{"a zone the links do not hold, and an address one link holds", router(), nil, "fe80::5%eth9", "fe80::1", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			k := arrivaltest.New(tc.links)
			k.LinksErr = tc.linksErr
			got := arrival.Resolve(k, conn(t, tc.client, tc.local))
			if got.Link != tc.want || got.Self != tc.self {
				t.Errorf("Resolve(%s, %s) = %+v, want %q, self %v", tc.client, tc.local, got, tc.want, tc.self)
			}
		})
	}
}

func TestResolveSaysTheKernelsOwnAddressIsTheRouter(t *testing.T) {
	t.Parallel()
	// The links cannot be read, but the kernel still knows the address.
	got := arrival.Resolve(&unreadable{arrivaltest.New(router())}, conn(t, "198.51.100.10", "198.51.100.10"))
	if !got.Self {
		t.Errorf("Resolve = %+v, want the router itself", got)
	}
}

// unreadable lists no links but still routes.
type unreadable struct{ *arrivaltest.Kernel }

func (unreadable) Links() ([]network.Link, error) { return nil, errors.New("no netlink") }

func TestIsSelf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		client, local string
		want          bool
	}{
		{"the loopback", "127.0.0.1", "127.0.0.1", true},
		{"a router address", "192.0.2.1", "192.0.2.1", true},
		{"a router address through a mapped client", "::ffff:192.0.2.1", "192.0.2.1", true},
		{"a router's link-local address on its own link", "fe80::1%eth0", "fe80::1%eth0", true},
		{"the same link-local address on another link", "fe80::1%eth1", "fe80::2%eth1", false},
		{"a link-local address with no zone", "fe80::1", "fe80::1", false},
		{"a client", "203.0.113.9", "198.51.100.10", false},
	} {
		if got := arrival.IsSelf(arrivaltest.New(router()), conn(t, tc.client, tc.local)); got != tc.want {
			t.Errorf("%s: IsSelf = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// An address the kernel routes as the router's own is the router, as Resolve
// says, though no link it lists holds it: an AnyIP route, or links that cannot
// be read.
func TestIsSelfAgreesWithResolveOnAnAddressNoLinkHolds(t *testing.T) {
	t.Parallel()
	anyIP := arrivaltest.New(router())
	anyIP.RouteErr = arrival.ErrLocal
	for _, tc := range []struct {
		name   string
		kernel arrival.Kernel
		client string
	}{
		{"an AnyIP route", anyIP, "203.0.113.5"},
		{"links that cannot be read", &unreadable{arrivaltest.New(router())}, "198.51.100.10"},
	} {
		c := conn(t, tc.client, tc.client)
		if !arrival.Resolve(tc.kernel, c).Self || !arrival.IsSelf(tc.kernel, c) {
			t.Errorf("%s: Resolve = %+v, IsSelf = %v, want the router itself from both", tc.name, arrival.Resolve(tc.kernel, c), arrival.IsSelf(tc.kernel, c))
		}
	}
}

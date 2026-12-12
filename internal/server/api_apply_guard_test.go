package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

// guardLinks is a router with a LAN on eth1 and a WAN on eth0 that has a
// static IPv4 address and an IPv6 one.
func guardLinks() ([]network.Link, error) {
	return []network.Link{
		{Name: "lo", Kind: "loopback", Addresses: []string{"127.0.0.1/8", "::1/128"}},
		{Name: "eth0", Addresses: []string{"198.51.100.10/24", "2001:db8:2::10/64", "fe80::1/64"}},
		{Name: "eth1", Addresses: []string{"192.0.2.1/24"}},
	}, nil
}

const guardWAN = "198.51.100.10"

// guardTable is a routing table as the kernel answers from it: the longest
// prefix that holds the address wins, and a /0 is a default route.
type guardTable struct {
	routes []guardRoute
	uplink map[string]bool
	// toErr and uplinkErr make the kernel fail.
	toErr, uplinkErr error
}

type guardRoute struct {
	prefix netip.Prefix
	link   string
}

// guardRouting is the router of guardLinks with a default route out of the
// WAN in both families, and extra routes written "prefix=link".
func guardRouting(extra ...string) *guardTable {
	t := &guardTable{uplink: map[string]bool{"eth0": true}}
	for _, r := range append([]string{"0.0.0.0/0=eth0", "::/0=eth0"}, extra...) {
		prefix, link, _ := strings.Cut(r, "=")
		t.routes = append(t.routes, guardRoute{netip.MustParsePrefix(prefix), link})
	}
	return t
}

func (g *guardTable) to(dst netip.Addr) (string, bool, error) {
	if g.toErr != nil {
		return "", false, g.toErr
	}
	best, bits := "", -1
	for _, r := range g.routes {
		if r.prefix.Contains(dst) && r.prefix.Bits() > bits {
			best, bits = r.link, r.prefix.Bits()
		}
	}
	if bits < 0 {
		return "", false, errors.New("network is unreachable")
	}
	return best, bits == 0, nil
}

func (g *guardTable) uplinks() (map[string]bool, error) { return g.uplink, g.uplinkErr }

// guardAPI is an API that reads the guard's links and routes from the
// fixtures above.
func guardAPI() *api { return &api{links: guardLinks, guardRoutes: guardRouting()} }

// guardConfig is the starter with eth0 as the WAN and eth1 as the LAN, and
// the two zones' anti-lockout as given.
func guardConfig(wan, lan model.AntiLockout) *model.Config {
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	for i := range cfg.Zones {
		switch cfg.Zones[i].Name {
		case "wan":
			cfg.Zones[i].AntiLockout = wan
		case "lan":
			cfg.Zones[i].AntiLockout = lan
		}
	}
	return cfg
}

// guardRequest is a request from remote (a host and port) to the router's
// address local, as the connection would report them.
func guardRequest(method, path string, body io.Reader, remote, local string) *http.Request {
	req := httptest.NewRequest(method, path, body)
	req.RemoteAddr = remote
	if local != "" {
		host, zone, _ := strings.Cut(local, "%")
		addr := &net.TCPAddr{IP: net.ParseIP(host), Port: 9443, Zone: zone}
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, net.Addr(addr)))
	}
	return req
}

func applyFrom(remote, local string) *http.Request {
	return guardRequest(http.MethodPost, "/api/v1/apply", nil, remote, local)
}

func netipAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	if s == "" {
		return netip.Addr{}
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func on(sources ...string) model.AntiLockout {
	return model.AntiLockout{Enabled: true, Sources: sources}
}

func TestArrivalLink(t *testing.T) {
	t.Parallel()
	links, _ := guardLinks()
	for _, tc := range []struct {
		name          string
		client, local string
		want          string
		self          bool
	}{
		{"a client on the WAN's own network", "198.51.100.77", guardWAN, "eth0", false},
		{"a LAN client that opened the WAN address", "192.0.2.50", guardWAN, "eth1", false},
		{"a client through a gateway to the WAN address", "203.0.113.9", guardWAN, "eth0", false},
		{"an IPv6 client through a gateway", "2001:db8:ffff::9", "2001:db8:2::10", "eth0", false},
		{"an IPv6 neighbour", "2001:db8:2::77", "2001:db8:2::10", "eth0", false},
		{"a link-local neighbour reaches the link by its address", "fe80::5", "fe80::1", "eth0", false},
		{"a client sent to an address that is not the router's", "203.0.113.9", "203.0.113.200", "eth0", false},
		{"a client with no local address", "203.0.113.9", "", "eth0", false},
		{"the router's own address", guardWAN, guardWAN, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, local := netipAddr(t, tc.client), netipAddr(t, tc.local)
			got, self := arrivalLink(links, guardRouting(), client, local, "")
			if got != tc.want || self != tc.self {
				t.Errorf("arrivalLink(%s, %s) = %q, %v, want %q, %v", tc.client, tc.local, got, self, tc.want, tc.self)
			}
		})
	}
}

// The ruleset judges the interface a packet arrives on, and a reply leaves
// by the way the kernel routes to the client, so that way names it whichever
// of the router's addresses the client opened.
func TestArrivalLinkFollowsTheRouteToTheClient(t *testing.T) {
	t.Parallel()
	link := func(name string, index int, addrs ...string) network.Link {
		return network.Link{Name: name, Index: index, Addresses: addrs}
	}
	for _, tc := range []struct {
		name          string
		links         []network.Link
		routes        *guardTable
		client, local string
		scope         string
		want          string
	}{
		{
			// The WAN has a link-local address and the router's global ones
			// are the prefix delegated to the LAN, which the internet reaches.
			name: "a prefix delegated to the LAN, opened from the internet",
			links: []network.Link{
				link("eth0", 2, "fe80::2/64", "203.0.113.2/24"),
				link("eth1", 3, "2001:db8:1::1/64", "192.0.2.1/24"),
			},
			routes: guardRouting(), client: "2001:db8:ffff::5", local: "2001:db8:1::1", want: "eth0",
		},
		{
			name: "a routed inside subnet that opened the WAN address",
			links: []network.Link{
				link("eth0", 2, "198.51.100.10/24"),
				link("eth1", 3, "192.0.2.1/24"),
			},
			routes: guardRouting("192.168.50.0/24=eth1"), client: "192.168.50.7", local: "198.51.100.10", want: "eth1",
		},
		{
			name: "a VPN subnet that opened the LAN address",
			links: []network.Link{
				link("eth0", 2, "198.51.100.10/24"),
				link("eth1", 3, "192.0.2.1/24"),
				link("wg0", 4, "10.20.0.1/24"),
			},
			routes: guardRouting("10.20.5.0/24=wg0"), client: "10.20.5.9", local: "192.0.2.1", want: "wg0",
		},
		{
			name: "a client of the VPN's own network",
			links: []network.Link{
				link("eth0", 2, "198.51.100.10/24"),
				link("wg0", 4, "10.20.0.1/24"),
			},
			routes: guardRouting(), client: "10.20.0.9", local: "198.51.100.10", want: "wg0",
		},
		{
			name: "the second line of two answers out of the line it came in on",
			links: []network.Link{
				link("eth0", 2, "203.0.113.2/24"),
				link("eth1", 3, "198.51.100.20/24"),
				link("eth2", 4, "192.0.2.1/24"),
			},
			routes: &guardTable{routes: guardRouting().routes, uplink: map[string]bool{"eth0": true, "eth1": true}},
			client: "100.64.5.5", local: "198.51.100.20", want: "eth1",
		},
		{
			name: "the first line of two",
			links: []network.Link{
				link("eth0", 2, "203.0.113.2/24"),
				link("eth1", 3, "198.51.100.20/24"),
			},
			routes: &guardTable{routes: guardRouting().routes, uplink: map[string]bool{"eth0": true, "eth1": true}},
			client: "100.64.5.5", local: "203.0.113.2", want: "eth0",
		},
		{
			name: "a link-local address names the link in its zone, among links that share one",
			links: []network.Link{
				link("eth0", 2, "fe80::1/64"),
				link("eth0.10", 3, "fe80::1/64"),
			},
			routes: guardRouting(), client: "fe80::5", local: "fe80::1", scope: "eth0.10", want: "eth0.10",
		},
		{
			name: "a zone written as the link's index",
			links: []network.Link{
				link("eth0", 2, "fe80::1/64"),
				link("eth0.10", 3, "fe80::1/64"),
			},
			routes: guardRouting(), client: "fe80::5", local: "fe80::1", scope: "3", want: "eth0.10",
		},
		{
			name: "a link-local address with no zone falls back to the link that holds it",
			links: []network.Link{
				link("eth0", 2, "fe80::1/64"),
				link("eth0.10", 3, "fe80::1/64"),
			},
			routes: guardRouting(), client: "fe80::5", local: "fe80::1", want: "eth0",
		},
		{
			name:   "no route to the client: the link that holds the address it opened",
			links:  []network.Link{link("eth0", 2, "198.51.100.10/24"), link("eth1", 3, "192.0.2.1/24")},
			routes: &guardTable{toErr: errors.New("network is unreachable")}, client: "203.0.113.9", local: "192.0.2.1", want: "eth1",
		},
		{
			name:   "no route to the client and an address no link holds",
			links:  []network.Link{link("eth0", 2, "198.51.100.10/24")},
			routes: &guardTable{toErr: errors.New("network is unreachable")}, client: "203.0.113.9", local: "203.0.113.200", want: "",
		},
		{
			name: "the uplinks cannot be read",
			links: []network.Link{
				link("eth0", 2, "203.0.113.2/24"),
				link("eth1", 3, "198.51.100.20/24"),
			},
			routes: &guardTable{routes: guardRouting().routes, uplinkErr: errors.New("dump failed")},
			client: "100.64.5.5", local: "198.51.100.20", want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, self := arrivalLink(tc.links, tc.routes, netipAddr(t, tc.client), netipAddr(t, tc.local), tc.scope)
			if got != tc.want || self {
				t.Errorf("arrivalLink = %q, %v, want %q", got, self, tc.want)
			}
		})
	}
}

func TestKeepsClientIn(t *testing.T) {
	t.Parallel()
	a := guardAPI()
	open := model.AntiLockout{Enabled: true}
	for _, tc := range []struct {
		name          string
		cfg           *model.Config
		remote, local string
		refused       string // the zone named in the refusal, "" when the apply passes
		at            string
	}{
		{"the arrival zone admits the client", guardConfig(on("203.0.113.0/24"), open), "203.0.113.9:4000", guardWAN, "", ""},
		{"the arrival zone leaves the client out", guardConfig(on("203.0.113.0/28"), open), "203.0.113.99:4000", guardWAN, "wan", "zones[0].antiLockout.sources"},
		{"lan open, wan limited: a LAN client who opened the WAN address passes by lan", guardConfig(on("203.0.113.0/28"), open), "192.0.2.50:4000", guardWAN, "", ""},
		{"lan open, wan limited: a WAN client is judged by wan", guardConfig(on("203.0.113.0/28"), open), "203.0.113.99:4000", guardWAN, "wan", "zones[0].antiLockout.sources"},
		{"lan limited, wan open: a LAN client is judged by lan", guardConfig(open, on("192.0.2.0/30")), "192.0.2.50:4000", "192.0.2.1", "lan", "zones[1].antiLockout.sources"},
		{"lan limited, wan open: the same client through the WAN address is still lan's", guardConfig(open, on("192.0.2.0/30")), "192.0.2.50:4000", guardWAN, "lan", "zones[1].antiLockout.sources"},
		{"lan limited, wan open: a WAN client passes by wan", guardConfig(open, on("192.0.2.0/30")), "203.0.113.99:4000", guardWAN, "", ""},
		{"a mapped client address is read as IPv4", guardConfig(on("203.0.113.0/24"), open), "[::ffff:203.0.113.9]:4000", guardWAN, "", ""},
		{"a mapped client address that is left out is named as IPv4", guardConfig(on("203.0.113.0/28"), open), "[::ffff:203.0.113.99]:4000", guardWAN, "wan", "zones[0].antiLockout.sources"},
		{"an IPv6 client against an IPv4-only list", guardConfig(on("203.0.113.0/24"), open), "[2001:db8:ffff::9]:4000", "2001:db8:2::10", "wan", "zones[0].antiLockout.sources"},
		{"an IPv6 client against an IPv6 list", guardConfig(on("2001:db8:ffff::/48"), open), "[2001:db8:ffff::9]:4000", "2001:db8:2::10", "", ""},
		{"a zone with no list admits everyone", guardConfig(open, open), "203.0.113.99:4000", guardWAN, "", ""},
		{"anti-lockout off leaves the apply to the rules", guardConfig(model.AntiLockout{}, model.AntiLockout{}), "203.0.113.99:4000", guardWAN, "", ""},
		{"the loopback", guardConfig(on("203.0.113.0/28"), on("192.0.2.0/30")), "127.0.0.1:4000", "127.0.0.1", "", ""},
		{"the IPv6 loopback", guardConfig(on("203.0.113.0/28"), on("192.0.2.0/30")), "[::1]:4000", "::1", "", ""},
		{"the router's own address", guardConfig(on("203.0.113.0/28"), on("192.0.2.0/30")), guardWAN + ":4000", guardWAN, "", ""},
		{"an address that belongs to no link here is judged by the way the kernel answers the client", guardConfig(on("203.0.113.0/28"), on("192.0.2.0/30")), "203.0.113.99:4000", "203.0.113.200", "wan", "zones[0].antiLockout.sources"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := a.keepsClientIn(applyFrom(tc.remote, tc.local), tc.cfg)
			if tc.refused == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var ve *model.ValidationError
			if !errors.As(err, &ve) || len(ve.Issues) != 1 {
				t.Fatalf("err = %v, want one validation issue", err)
			}
			got := ve.Issues[0]
			host, _, _ := net.SplitHostPort(tc.remote)
			host = strings.TrimPrefix(host, "::ffff:")
			if got.Path != tc.at || !strings.Contains(got.Message, "your address "+host+" is not in zone "+tc.refused+"'s management sources, so this apply would cut you off") {
				t.Errorf("issue = %+v, want %s naming %s in zone %s", got, tc.at, host, tc.refused)
			}
			if statusFor(err) != http.StatusUnprocessableEntity {
				t.Errorf("status = %d, want 422", statusFor(err))
			}
		})
	}
}

// The zone that counts is the one of the interface the client's packets
// arrive on, which is where the kernel sends the reply: not the zone of the
// link that holds the address the client opened.
func TestKeepsClientInJudgesTheInterfaceTheClientComesInOn(t *testing.T) {
	t.Parallel()
	open := model.AntiLockout{Enabled: true}
	pd := func() ([]network.Link, error) {
		return []network.Link{
			{Name: "eth0", Index: 2, Addresses: []string{"fe80::2/64", "203.0.113.2/24"}},
			{Name: "eth1", Index: 3, Addresses: []string{"2001:db8:1::1/64", "192.0.2.1/24"}},
		}, nil
	}
	for _, tc := range []struct {
		name          string
		links         func() ([]network.Link, error)
		routes        *guardTable
		cfg           *model.Config
		remote, local string
		refused       string
		at            string
	}{
		{
			name:  "IPv6 prefix delegation: the admin opens a LAN address from outside, and the WAN's list holds only IPv4",
			links: pd, routes: guardRouting(), cfg: guardConfig(on("198.51.100.0/24"), open),
			remote: "[2001:db8:ffff::5]:4000", local: "2001:db8:1::1", refused: "wan", at: "zones[0].antiLockout.sources",
		},
		{
			name:  "IPv6 prefix delegation: the same admin on the WAN's list",
			links: pd, routes: guardRouting(), cfg: guardConfig(on("198.51.100.0/24", "2001:db8:ffff::/48"), open),
			remote: "[2001:db8:ffff::5]:4000", local: "2001:db8:1::1",
		},
		{
			name:  "IPv6 prefix delegation: a LAN list that leaves the admin out does not count",
			links: pd, routes: guardRouting(), cfg: guardConfig(open, on("192.0.2.0/24")),
			remote: "[2001:db8:ffff::5]:4000", local: "2001:db8:1::1",
		},
		{
			name:  "a routed inside subnet opens the WAN address and the LAN's list leaves it out",
			links: guardLinks, routes: guardRouting("192.168.50.0/24=eth1"), cfg: guardConfig(open, on("192.0.2.0/24")),
			remote: "192.168.50.7:4000", local: guardWAN, refused: "lan", at: "zones[1].antiLockout.sources",
		},
		{
			name:  "a routed inside subnet is not judged by the WAN's list",
			links: guardLinks, routes: guardRouting("192.168.50.0/24=eth1"), cfg: guardConfig(on("203.0.113.0/24"), open),
			remote: "192.168.50.7:4000", local: guardWAN,
		},
		{
			name: "a VPN subnet opens the LAN address and the VPN zone's list leaves it out",
			links: func() ([]network.Link, error) {
				links, _ := guardLinks()
				return append(links, network.Link{Name: "wg0", Index: 5, Addresses: []string{"10.20.0.1/24"}}), nil
			},
			routes: guardRouting("10.20.5.0/24=wg0"),
			cfg: func() *model.Config {
				c := guardConfig(open, open)
				c.Zones = append(c.Zones, model.Zone{Name: "vpn", AntiLockout: on("10.20.0.0/24")})
				c.Interfaces = append(c.Interfaces, model.Interface{Name: "wg0", Enabled: true, Zone: "vpn"})
				return c
			}(),
			remote: "10.20.5.9:4000", local: "192.0.2.1", refused: "vpn", at: "zones[2].antiLockout.sources",
		},
		{
			name: "a link-local client on a VLAN that shares its parent's address is judged by the VLAN's zone",
			links: func() ([]network.Link, error) {
				return []network.Link{
					{Name: "eth0", Index: 2, Addresses: []string{"fe80::1/64"}},
					{Name: "eth1", Index: 3, Addresses: []string{"fe80::1/64"}},
				}, nil
			},
			routes: guardRouting(), cfg: guardConfig(open, on("192.0.2.0/24")),
			remote: "[fe80::5%eth1]:4000", local: "fe80::1", refused: "lan", at: "zones[1].antiLockout.sources",
		},
		{
			name: "a link-local client on the parent is not judged by the VLAN's zone",
			links: func() ([]network.Link, error) {
				return []network.Link{
					{Name: "eth0", Index: 2, Addresses: []string{"fe80::1/64"}},
					{Name: "eth1", Index: 3, Addresses: []string{"fe80::1/64"}},
				}, nil
			},
			routes: guardRouting(), cfg: guardConfig(open, on("192.0.2.0/24")),
			remote: "[fe80::5%eth0]:4000", local: "fe80::1",
		},
		{
			name: "the zone of the address the client opened names the link when the client's own has none",
			links: func() ([]network.Link, error) {
				return []network.Link{
					{Name: "eth0", Index: 2, Addresses: []string{"fe80::1/64"}},
					{Name: "eth1", Index: 3, Addresses: []string{"fe80::1/64"}},
				}, nil
			},
			routes: guardRouting(), cfg: guardConfig(open, on("192.0.2.0/24")),
			remote: "[fe80::5]:4000", local: "fe80::1%eth1", refused: "lan", at: "zones[1].antiLockout.sources",
		},
		{
			name: "two uplinks: a client of the second answers out of it, and its list counts",
			links: func() ([]network.Link, error) {
				return []network.Link{
					{Name: "eth0", Index: 2, Addresses: []string{"198.51.100.10/24"}},
					{Name: "eth1", Index: 3, Addresses: []string{"192.0.2.1/24"}},
					{Name: "eth2", Index: 4, Addresses: []string{"203.0.113.2/24"}},
				}, nil
			},
			routes: &guardTable{routes: guardRouting().routes, uplink: map[string]bool{"eth0": true, "eth2": true}},
			cfg: func() *model.Config {
				c := guardConfig(on("203.0.113.0/28"), open)
				c.Zones = append(c.Zones, model.Zone{Name: "wan2", External: true, AntiLockout: on("100.64.0.0/16")})
				c.Interfaces = append(c.Interfaces, model.Interface{Name: "eth2", Enabled: true, Zone: "wan2"})
				return c
			}(),
			remote: "100.64.5.5:4000", local: "203.0.113.2",
		},
		{
			name: "two uplinks: the second's list leaves its own client out",
			links: func() ([]network.Link, error) {
				return []network.Link{
					{Name: "eth0", Index: 2, Addresses: []string{"198.51.100.10/24"}},
					{Name: "eth1", Index: 3, Addresses: []string{"192.0.2.1/24"}},
					{Name: "eth2", Index: 4, Addresses: []string{"203.0.113.2/24"}},
				}, nil
			},
			routes: &guardTable{routes: guardRouting().routes, uplink: map[string]bool{"eth0": true, "eth2": true}},
			cfg: func() *model.Config {
				c := guardConfig(open, open)
				c.Zones = append(c.Zones, model.Zone{Name: "wan2", External: true, AntiLockout: on("100.65.0.0/16")})
				c.Interfaces = append(c.Interfaces, model.Interface{Name: "eth2", Enabled: true, Zone: "wan2"})
				return c
			}(),
			remote: "100.64.5.5:4000", local: "203.0.113.2", refused: "wan2", at: "zones[2].antiLockout.sources",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := &api{links: tc.links, guardRoutes: tc.routes}
			err := a.keepsClientIn(applyFrom(tc.remote, tc.local), tc.cfg)
			if tc.refused == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var ve *model.ValidationError
			if !errors.As(err, &ve) || len(ve.Issues) != 1 {
				t.Fatalf("err = %v, want one validation issue", err)
			}
			if got := ve.Issues[0]; got.Path != tc.at || !strings.Contains(got.Message, "is not in zone "+tc.refused+"'s management sources") {
				t.Errorf("issue = %+v, want %s in zone %s", got, tc.at, tc.refused)
			}
		})
	}
}

// A link the draft makes a port of a bridge or a bond is in no zone of its
// own: its packets arrive on the interface that carries them, and that
// one's list counts.
func TestKeepsClientInJudgesAPortByItsMaster(t *testing.T) {
	t.Parallel()
	a := guardAPI()
	open := model.AntiLockout{Enabled: true}
	bridged := func(lan model.AntiLockout, edit func(c *model.Config)) *model.Config {
		c := guardConfig(open, lan)
		for i := range c.Interfaces {
			if c.Interfaces[i].Name == "eth1" {
				c.Interfaces[i].Zone = ""
			}
		}
		c.Interfaces = append(c.Interfaces, model.Interface{
			Name: "br0", Enabled: true, Zone: "lan", Bridge: &model.Bridge{Members: []string{"eth1"}},
		})
		if edit != nil {
			edit(c)
		}
		return c
	}
	for _, tc := range []struct {
		name    string
		cfg     *model.Config
		refused bool
	}{
		{"the bridge's list leaves the client out", bridged(on("192.0.2.0/30"), nil), true},
		{"the bridge's list holds the client", bridged(on("192.0.2.0/24"), nil), false},
		{"the bridge has no list", bridged(open, nil), false},
		{"the bridge is switched off", bridged(on("192.0.2.0/30"), func(c *model.Config) { c.Interfaces[len(c.Interfaces)-1].Enabled = false }), false},
		{"the port is a bond's, and the bond a bridge's", bridged(on("192.0.2.0/30"), func(c *model.Config) {
			br := &c.Interfaces[len(c.Interfaces)-1]
			br.Bridge.Members = []string{"bond0"}
			c.Interfaces = append(c.Interfaces, model.Interface{Name: "bond0", Enabled: true, Bond: &model.Bond{Members: []string{"eth1"}}})
		}), true},
	} {
		err := a.keepsClientIn(applyFrom("192.0.2.50:4000", guardWAN), tc.cfg)
		var ve *model.ValidationError
		switch {
		case !tc.refused && err != nil:
			t.Errorf("%s: refused: %v", tc.name, err)
		case tc.refused && (!errors.As(err, &ve) || len(ve.Issues) != 1 || ve.Issues[0].Path != "zones[1].antiLockout.sources"):
			t.Errorf("%s: err = %v, want a refusal at zones[1]", tc.name, err)
		}
	}
}

// The draft decides which zone an interface is in, so a link it does not
// manage, a disabled one, or one in no zone has no list to refuse by.
func TestKeepsClientInLeavesUnmanagedLinksAlone(t *testing.T) {
	t.Parallel()
	a := guardAPI()
	cfg := func(edit func(*model.Config)) *model.Config {
		c := guardConfig(on("203.0.113.0/28"), model.AntiLockout{Enabled: true})
		edit(c)
		return c
	}
	for name, c := range map[string]*model.Config{
		"a draft without the interface": cfg(func(c *model.Config) {
			c.Interfaces = c.Interfaces[:1]
		}),
		"a disabled interface": cfg(func(c *model.Config) {
			for i := range c.Interfaces {
				c.Interfaces[i].Enabled = false
			}
		}),
		"an interface in no zone": cfg(func(c *model.Config) {
			for i := range c.Interfaces {
				c.Interfaces[i].Zone = ""
			}
		}),
		"an interface in a zone the draft lacks": cfg(func(c *model.Config) {
			for i := range c.Interfaces {
				c.Interfaces[i].Zone = "gone"
			}
		}),
	} {
		if err := a.keepsClientIn(applyFrom("203.0.113.99:4000", guardWAN), c); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

// With nothing to say which interface the client came in on, the guard does
// not let the apply through: the client has to be in the list of every zone
// that has one and an interface.
func TestKeepsClientInJudgesEveryZoneWhenItCannotTellTheInterface(t *testing.T) {
	t.Parallel()
	open := model.AntiLockout{Enabled: true}
	broken := errors.New("no netlink")
	blind := func() *api {
		return &api{
			links:       func() ([]network.Link, error) { return nil, broken },
			guardRoutes: &guardTable{toErr: broken},
		}
	}
	unknown := "could not tell which interface you came in on"
	paths := func(err error) []string {
		var ve *model.ValidationError
		if !errors.As(err, &ve) {
			return nil
		}
		var out []string
		for _, is := range ve.Issues {
			if !strings.Contains(is.Message, unknown) || !strings.Contains(is.Message, "your address 203.0.113.99 is not in zone") {
				t.Errorf("issue = %+v, want it to say the check %s", is, unknown)
			}
			out = append(out, is.Path)
		}
		return out
	}
	for _, tc := range []struct {
		name string
		cfg  *model.Config
		want []string
	}{
		{"one zone leaves the client out", guardConfig(on("203.0.113.0/28"), open), []string{"zones[0].antiLockout.sources"}},
		{"both leave the client out", guardConfig(on("203.0.113.0/28"), on("192.0.2.0/30")), []string{"zones[0].antiLockout.sources", "zones[1].antiLockout.sources"}},
		{"only the one that does is named", guardConfig(on("203.0.113.0/24"), on("192.0.2.0/30")), []string{"zones[1].antiLockout.sources"}},
		{"every list holds the client", guardConfig(on("203.0.113.0/24"), on("203.0.113.0/25")), nil},
		{"no list", guardConfig(open, open), nil},
		{"anti-lockout off", guardConfig(model.AntiLockout{}, model.AntiLockout{}), nil},
		{"a list on a zone with no interface", func() *model.Config {
			c := guardConfig(on("203.0.113.0/28"), open)
			for i := range c.Interfaces {
				c.Interfaces[i].Enabled = c.Interfaces[i].Name != "eth0"
			}
			return c
		}(), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := blind().keepsClientIn(applyFrom("203.0.113.99:4000", guardWAN), tc.cfg)
			if got := paths(err); !slices.Equal(got, tc.want) {
				t.Errorf("issues at %v (%v), want %v", got, err, tc.want)
			}
			if err != nil && statusFor(err) != http.StatusUnprocessableEntity {
				t.Errorf("status = %d, want 422", statusFor(err))
			}
		})
	}

	t.Run("the loopback and the router's own address are not judged", func(t *testing.T) {
		t.Parallel()
		cfg := guardConfig(on("203.0.113.0/28"), on("192.0.2.0/30"))
		if err := blind().keepsClientIn(applyFrom("127.0.0.1:4000", "127.0.0.1"), cfg); err != nil {
			t.Errorf("loopback: %v", err)
		}
		a := &api{links: guardLinks, guardRoutes: &guardTable{toErr: broken}}
		if err := a.keepsClientIn(applyFrom(guardWAN+":4000", guardWAN), cfg); err != nil {
			t.Errorf("the router's own address: %v", err)
		}
	})

	t.Run("a route still names the interface when the links cannot be read", func(t *testing.T) {
		t.Parallel()
		a := &api{links: blind().links, guardRoutes: guardRouting()}
		err := a.keepsClientIn(applyFrom("203.0.113.99:4000", guardWAN), guardConfig(on("203.0.113.0/28"), open))
		var ve *model.ValidationError
		if !errors.As(err, &ve) || len(ve.Issues) != 1 || strings.Contains(ve.Issues[0].Message, unknown) {
			t.Errorf("err = %v, want zone wan's refusal without the doubt", err)
		}
	})
}

// guardServer is an API on a fake firewall with one administrator signed
// in, over the stubbed links. Requests go straight to the handler so each
// can come from its own address.
type guardServer struct {
	h       http.Handler
	session string
	store   *store.Store
	fake    *nfttest.Fake
	auth    *auth.Service
}

func newGuardServer(t *testing.T) *guardServer {
	t.Helper()
	dir := t.TempDir()
	st := store.New(dir)
	fake := &nfttest.Fake{}
	eng := engine.New(st, fake, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := as.Setup("admin", testPassword); err != nil {
		t.Fatal(err)
	}
	h, a := build(Deps{Engine: eng, Auth: as})
	a.links, a.guardRoutes = guardLinks, guardRouting()
	sess, err := as.Login("admin", testPassword, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	return &guardServer{h: h, session: sess.ID, store: st, fake: fake, auth: as}
}

func (g *guardServer) send(t *testing.T, remote, local, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return g.sendAs(t, g.session, remote, local, method, path, body)
}

// sessionOf signs an account in, making it first when it does not exist.
func (g *guardServer) sessionOf(t *testing.T, name string, role auth.Role) string {
	t.Helper()
	if _, ok := g.auth.Account(name); !ok {
		if err := g.auth.CreateUser(name, testPassword, role); err != nil {
			t.Fatal(err)
		}
	}
	sess, err := g.auth.Login(name, testPassword, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	return sess.ID
}

func (g *guardServer) sendAs(t *testing.T, session, remote, local, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req := guardRequest(method, path, rdr, remote, local)
	req.Header.Set(RequestHeader, RequestHeaderValue)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: session})
	rec := httptest.NewRecorder()
	g.h.ServeHTTP(rec, req)
	return rec
}

func (g *guardServer) apply(t *testing.T, remote string, cfg *model.Config) *httptest.ResponseRecorder {
	t.Helper()
	rec := g.send(t, remote, guardWAN, http.MethodGet, "/api/v1/config", nil)
	base, err := strconv.Unquote(rec.Header().Get("ETag"))
	if err != nil {
		t.Fatalf("ETag %q: %v", rec.Header().Get("ETag"), err)
	}
	return g.send(t, remote, guardWAN, http.MethodPost, "/api/v1/apply",
		applyRequest{BaseRevision: base, Config: (*draftConfig)(cfg)})
}

// An apply that would drop the caller's address from the list is a 422 at
// the zone, and nothing is loaded or saved. The same draft from an address on
// the list goes through.
func TestApplyRefusesToCutTheCallerOff(t *testing.T) {
	t.Parallel()
	g := newGuardServer(t)
	cfg := guardConfig(on("203.0.113.0/28"), model.AntiLockout{Enabled: true})

	rec := g.apply(t, "203.0.113.99:4000", cfg)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("apply from an address off the list: %d %s", rec.Code, rec.Body)
	}
	var e errorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || len(e.Issues) != 1 || e.Issues[0].Path != "zones[0].antiLockout.sources" {
		t.Fatalf("reply = %s (%v)", rec.Body, err)
	}
	if g.store.Exists() {
		t.Error("a refused apply saved a configuration")
	}

	if rec := g.apply(t, "203.0.113.9:4000", cfg); rec.Code != http.StatusOK {
		t.Fatalf("apply from an address on the list: %d %s", rec.Code, rec.Body)
	}
	if !g.store.Exists() {
		t.Error("the admitted apply saved nothing")
	}
}

// A list that does not validate is reported as what is wrong with it. The
// guard cannot read such an entry, so judging first would say the client is
// left out of a list it may well be in.
func TestApplyReportsABadSourceBeforeTheGuardJudgesIt(t *testing.T) {
	t.Parallel()
	g := newGuardServer(t)
	for name, tc := range map[string]struct{ source, message string }{
		"a typo":                 {"203.0.113.999", "invalid address"},
		"an alias name":          {"office", "invalid address"},
		"a mapped address":       {"::ffff:203.0.113.9", "IPv4-mapped"},
		"the loopback":           {"127.0.0.1", "loopback"},
		"an address with a zone": {"fe80::1%eth0", "names an interface"},
	} {
		cfg := guardConfig(on(tc.source), model.AntiLockout{Enabled: true})
		rec := g.apply(t, "203.0.113.9:4000", cfg)
		var e errorResponse
		if rec.Code != http.StatusUnprocessableEntity || json.Unmarshal(rec.Body.Bytes(), &e) != nil || len(e.Issues) != 1 ||
			e.Issues[0].Path != "zones[0].antiLockout.sources[0]" || !strings.Contains(e.Issues[0].Message, tc.message) ||
			strings.Contains(rec.Body.String(), "cut you off") {
			t.Errorf("%s: %d %s, want one issue at the entry saying %q", name, rec.Code, rec.Body, tc.message)
		}
	}
	if g.store.Exists() {
		t.Error("a refused apply saved a configuration")
	}
}

// A request from the shell's loopback is never judged, and neither is a draft
// with no list.
func TestApplyGuardPassesLoopbackAndOpenZones(t *testing.T) {
	t.Parallel()
	g := newGuardServer(t)
	cfg := guardConfig(on("203.0.113.0/28"), model.AntiLockout{Enabled: true})
	if rec := g.apply(t, "127.0.0.1:4000", cfg); rec.Code != http.StatusOK {
		t.Fatalf("apply from the loopback: %d %s", rec.Code, rec.Body)
	}
	open := guardConfig(model.AntiLockout{Enabled: true}, model.AntiLockout{Enabled: true})
	open.System.Hostname = "open"
	if rec := g.apply(t, "203.0.113.99:4000", open); rec.Code != http.StatusOK {
		t.Fatalf("apply of a draft with no list: %d %s", rec.Code, rec.Body)
	}
}

// The session reply says where this request came from, which is what the
// wizard's source list offers as the address to keep, so a mapped form is
// given as IPv4 and an IPv6 zone is dropped. It is not where the session
// was made.
func TestSessionReplyNamesTheCallersAddress(t *testing.T) {
	t.Parallel()
	g := newGuardServer(t)
	for remote, want := range map[string]string{
		"203.0.113.9:4000":          "203.0.113.9",
		"[::ffff:203.0.113.9]:4000": "203.0.113.9",
		"[2001:db8::7]:4000":        "2001:db8::7",
		"[fe80::1%eth0]:4000":       "fe80::1",
	} {
		rec := g.send(t, remote, guardWAN, http.MethodGet, "/api/v1/auth/me", nil)
		var got sessionResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("me from %s: %d %s (%v)", remote, rec.Code, rec.Body, err)
		}
		if got.Address != want {
			t.Errorf("me from %s: address = %q, want %q", remote, got.Address, want)
		}
	}
}

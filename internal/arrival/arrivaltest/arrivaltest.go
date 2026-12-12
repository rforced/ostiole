// Package arrivaltest is a router for tests of the arrival resolver: links
// and routing tables written in the test, answered as the kernel would.
package arrivaltest

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/sys/unix"

	"ostiole/internal/arrival"
	"ostiole/internal/network"
)

// Kernel answers from what a test sets.
type Kernel struct {
	// Interfaces are the links, and LinksErr makes listing them fail.
	Interfaces []network.Link
	LinksErr   error
	// Table is the main routing table.
	Table []Route
	// RouteErr makes a route lookup fail.
	RouteErr error
	// Uplink4 and Uplink6 are the interfaces with a default route of a
	// family, and UplinkErr makes reading them fail.
	Uplink4, Uplink6 []string
	UplinkErr        error
}

// Route is a prefix and the links it leaves by. With more than one it is an
// equal-cost route, and the first is the hop the kernel picks.
type Route struct {
	Prefix netip.Prefix
	Links  []string
}

// New is a router with the given links, a default route out of eth0 in both
// families, and that link as its only uplink. Each extra route is written
// "prefix=link", with "+" between the links of an equal-cost route.
func New(links []network.Link, extra ...string) *Kernel {
	k := &Kernel{Interfaces: links, Uplink4: []string{"eth0"}, Uplink6: []string{"eth0"}}
	for _, r := range append([]string{"0.0.0.0/0=eth0", "::/0=eth0"}, extra...) {
		prefix, to, _ := strings.Cut(r, "=")
		k.Table = append(k.Table, Route{netip.MustParsePrefix(prefix), strings.Split(to, "+")})
	}
	return k
}

// Links lists the interfaces.
func (k *Kernel) Links() ([]network.Link, error) { return k.Interfaces, k.LinksErr }

// Route answers with the longest prefix that holds dst, the last written when
// two are as long, and ErrLocal for an address of a link.
func (k *Kernel) Route(dst netip.Addr) (arrival.Route, error) {
	if k.RouteErr != nil {
		return arrival.Route{}, k.RouteErr
	}
	for _, l := range k.Interfaces {
		for _, s := range l.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr() == dst {
				return arrival.Route{}, arrival.ErrLocal
			}
		}
	}
	var best *Route
	for i, r := range k.Table {
		if r.Prefix.Contains(dst) && (best == nil || r.Prefix.Bits() >= best.Prefix.Bits()) {
			best = &k.Table[i]
		}
	}
	if best == nil {
		return arrival.Route{}, errors.New("network is unreachable")
	}
	out := arrival.Route{Link: best.Links[0], Default: best.Prefix.Bits() == 0}
	if len(best.Links) > 1 {
		out.Hops = best.Links
	}
	return out, nil
}

// Uplinks answers for the family.
func (k *Kernel) Uplinks(family int) (map[string]bool, error) {
	if k.UplinkErr != nil {
		return nil, k.UplinkErr
	}
	names := k.Uplink4
	if family == unix.AF_INET6 {
		names = k.Uplink6
	}
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out, nil
}

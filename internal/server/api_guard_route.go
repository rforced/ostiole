package server

import (
	"errors"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"

	"ostiole/internal/netlink"
)

// routeReader is what the apply guard asks the kernel about routes.
type routeReader interface {
	// to names the link a reply to dst leaves by, and says whether a
	// default route sends it there rather than a route made for dst's
	// network.
	to(dst netip.Addr) (link string, byDefault bool, err error)
	// uplinks names the links that carry a default route in any table.
	uplinks() (map[string]bool, error)
}

// errLocalRoute is the answer for an address the router itself holds.
var errLocalRoute = errors.New("the address is the router's own")

// kernelRoutes asks this router's kernel.
type kernelRoutes struct{}

func (kernelRoutes) to(dst netip.Addr) (string, bool, error) {
	ip := net.IP(dst.AsSlice())
	answers, err := netlink.RouteGet(netlink.RouteQuery{Dst: ip})
	if err != nil {
		return "", false, err
	}
	if len(answers) == 0 {
		return "", false, errors.New("the kernel gave no route")
	}
	ans := answers[0]
	switch ans.Type {
	case unix.RTN_LOCAL:
		return "", false, errLocalRoute
	case unix.RTN_UNICAST:
	default:
		return "", false, errors.New("the kernel does not send this address out of a link")
	}
	index := ans.LinkIndex
	if index == 0 && len(ans.MultiPath) > 0 {
		index = ans.MultiPath[0].LinkIndex
	}
	names, err := linkNames()
	if err != nil {
		return "", false, err
	}
	name := names[index]
	if name == "" {
		return "", false, errors.New("the route leaves by a link that is gone")
	}
	// The answer holds the address asked for, not the route that matched.
	// That one is the longest prefix of the table it came from that holds
	// the address.
	fam := unix.AF_INET6
	if dst.Is4() {
		fam = unix.AF_INET
	}
	routes, err := netlink.Routes(fam, netlink.RouteFilter{Table: ans.Table})
	if err != nil {
		return "", false, err
	}
	longest := -1
	for _, r := range routes {
		if r.Type != unix.RTN_UNICAST {
			continue
		}
		bits := 0
		if r.Dst != nil {
			if !r.Dst.Contains(ip) {
				continue
			}
			bits, _ = r.Dst.Mask.Size()
		}
		longest = max(longest, bits)
	}
	return name, longest <= 0, nil
}

func (kernelRoutes) uplinks() (map[string]bool, error) {
	names, err := linkNames()
	if err != nil {
		return nil, err
	}
	routes, err := netlink.Routes(unix.AF_UNSPEC, netlink.RouteFilter{AllTables: true})
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, r := range routes {
		if r.Type != unix.RTN_UNICAST {
			continue
		}
		if r.Dst != nil {
			if bits, _ := r.Dst.Mask.Size(); bits != 0 {
				continue
			}
		}
		out[names[r.LinkIndex]] = true
		for _, hop := range r.MultiPath {
			out[names[hop.LinkIndex]] = true
		}
	}
	delete(out, "")
	return out, nil
}

// linkNames maps the kernel's link indexes to their names.
func linkNames() (map[int]string, error) {
	links, err := netlink.Links()
	if err != nil {
		return nil, err
	}
	names := make(map[int]string, len(links))
	for _, l := range links {
		names[l.Index] = l.Name
	}
	return names, nil
}

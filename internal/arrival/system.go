package arrival

import (
	"errors"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/network"
)

// System is this router's kernel.
type System struct{}

// Links lists the interfaces the kernel has.
func (System) Links() ([]network.Link, error) { return network.Discover() }

// Route asks the kernel where a reply to dst goes.
func (System) Route(dst netip.Addr) (Route, error) {
	ip := net.IP(dst.AsSlice())
	answers, err := netlink.RouteGet(netlink.RouteQuery{Dst: ip})
	if err != nil {
		return Route{}, err
	}
	if len(answers) == 0 {
		return Route{}, errors.New("the kernel gave no route")
	}
	ans := answers[0]
	switch ans.Type {
	case unix.RTN_LOCAL:
		return Route{}, ErrLocal
	case unix.RTN_UNICAST:
	default:
		return Route{}, errors.New("the kernel does not send this address out of a link")
	}
	index := ans.LinkIndex
	if index == 0 && len(ans.MultiPath) > 0 {
		index = ans.MultiPath[0].LinkIndex
	}
	names, err := linkNames()
	if err != nil {
		return Route{}, err
	}
	if names[index] == "" {
		return Route{}, errors.New("the route leaves by a link that is gone")
	}
	// The answer holds the address asked for, not the route that matched.
	// That one is the longest prefix of the table it came from that holds the
	// address, and what else is in that table at the same prefix and metric
	// is what an equal-cost route spreads over.
	fam := unix.AF_INET6
	if dst.Is4() {
		fam = unix.AF_INET
	}
	routes, err := netlink.Routes(fam, netlink.RouteFilter{Table: ans.Table})
	if err != nil {
		return Route{}, err
	}
	longest := -1
	var matched []netlink.Route
	for _, r := range routes {
		if r.Type != unix.RTN_UNICAST || len(hopIndexes(r)) == 0 {
			continue
		}
		bits := 0
		if r.Dst != nil {
			if !r.Dst.Contains(ip) {
				continue
			}
			bits, _ = r.Dst.Mask.Size()
		}
		if bits > longest {
			longest, matched = bits, nil
		}
		if bits == longest {
			matched = append(matched, r)
		}
	}
	out := Route{Link: names[index], Default: longest <= 0}
	for _, r := range matched {
		if !slices.Contains(hopIndexes(r), index) {
			continue
		}
		for _, other := range matched {
			if other.Priority != r.Priority {
				continue
			}
			for _, i := range hopIndexes(other) {
				if n := names[i]; n != "" && !slices.Contains(out.Hops, n) {
					out.Hops = append(out.Hops, n)
				}
			}
		}
		break
	}
	if len(out.Hops) < 2 {
		out.Hops = nil
	}
	return out, nil
}

// Uplinks names the interfaces with a default route of the family in the
// main table or in a WAN line's own (model.ReplyTableBase and the ones
// above it). The tables of a VPN or of Tailscale's exit node are left out:
// an interface whose only default route is there is not one a connection
// from the internet comes in on. Nor is one whose route is down.
func (System) Uplinks(family int) (map[string]bool, error) {
	names, err := linkNames()
	if err != nil {
		return nil, err
	}
	routes, err := netlink.Routes(family, netlink.RouteFilter{AllTables: true})
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, r := range routes {
		if r.Type != unix.RTN_UNICAST || !isLineTable(r.Table) {
			continue
		}
		if r.Dst != nil {
			if bits, _ := r.Dst.Mask.Size(); bits != 0 {
				continue
			}
		}
		for _, i := range hopIndexes(r) {
			out[names[i]] = true
		}
	}
	delete(out, "")
	return out, nil
}

// isLineTable says whether a routing table is the main one or a WAN line's.
func isLineTable(t int) bool {
	return t == unix.RT_TABLE_MAIN || (t > model.ReplyTableBase && t <= model.ReplyTableBase+model.MaxReplyLines)
}

// down marks a route or a hop on a link that is down or has no carrier. The
// kernel keeps it, and passes over it where it is told to ignore such routes.
const down = unix.RTNH_F_DEAD | unix.RTNH_F_LINKDOWN

// hopIndexes are the links a route leaves by, less those that are down.
func hopIndexes(r netlink.Route) []int {
	if r.Flags&down != 0 {
		return nil
	}
	if len(r.MultiPath) == 0 {
		return []int{r.LinkIndex}
	}
	out := make([]int, 0, len(r.MultiPath))
	for _, h := range r.MultiPath {
		if h.Flags&down == 0 {
			out = append(out, h.LinkIndex)
		}
	}
	return out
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

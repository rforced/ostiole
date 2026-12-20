package gateway

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"ostiole/internal/netlink"
)

// DemoteMetric is added to the metric of every default route through a
// gateway that fails its monitor. Gateway metrics stop at 2560 and
// networkd's default is 1024, so a demoted route sits below every working
// one, but it stays in the table: the probe, pinned to the gateway's
// interface, still has a way out to a monitor beyond the gateway, and a
// family that no other gateway serves keeps the only route it has.
const DemoteMetric = 1_000_000

// NetlinkRouter moves default routes with netlink. What it did is kept in
// the kernel, in the metric, so it outlives a restart of the daemon, and a
// step that failed is simply taken again on the next tick.
type NetlinkRouter struct{}

// NewNetlinkRouter returns a router backed by the kernel.
func NewNetlinkRouter() *NetlinkRouter { return &NetlinkRouter{} }

// Resolve reports a gateway's next hop in each family. A gateway with an
// address answers with it; one that learns its next hops finds them in its
// interface's default routes.
func (r *NetlinkRouter) Resolve(g Status) (v4, v6 string) {
	if g.Address != "" {
		if familyOf(g.Address) == FamilyIPv6 {
			return "", g.Address
		}
		return g.Address, ""
	}
	routes, err := r.defaultRoutes(g, "")
	if err != nil {
		return "", ""
	}
	for _, route := range routes {
		switch route.Family {
		case unix.AF_INET:
			if v4 != "" {
				continue
			}
			gw := route.Gw
			if gw == nil {
				gw = linkPeerIP(route.LinkIndex, route.Family, route.Src)
			}
			if gw != nil {
				v4 = gw.String()
			}
		case unix.AF_INET6:
			if v6 != "" {
				continue
			}
			gw := route.Gw
			if gw == nil {
				gw = linkPeerIP(route.LinkIndex, route.Family, route.Src)
			}
			if gw != nil {
				v6 = gw.String()
			}
		}
	}
	return v4, v6
}

// Demote moves a dead gateway's default routes in one family below the
// rest. It reports whether anything moved, so a route that came back at its
// own metric since, networkd renewing a lease for one, is moved again.
func (r *NetlinkRouter) Demote(g Status, family string) (bool, error) {
	if neverProbedIn(g, family) {
		return false, nil
	}
	routes, err := r.defaultRoutes(g, family)
	if err != nil {
		return false, err
	}
	return shift(routes, func(m int) bool { return m < DemoteMetric }, DemoteMetric, g.Name)
}

// neverProbedIn reports whether a gateway that learns its next hops has
// never had one in family, so was never probed there and has no verdict to
// move a route on. One that had keeps its leg after the hop goes, so a
// renewed route is moved again.
func neverProbedIn(g Status, family string) bool {
	return g.learned && !g.explicitMonitor && (family == FamilyIPv6 || g.Address == "") &&
		!slices.ContainsFunc(g.Families, func(f FamilyStatus) bool { return f.Family == family })
}

// Restore puts a gateway's demoted default routes in one family back at
// their own metric.
func (r *NetlinkRouter) Restore(g Status, family string) (bool, error) {
	routes, err := r.defaultRoutes(g, family)
	if err != nil {
		return false, err
	}
	return shift(routes, func(m int) bool { return m >= DemoteMetric }, -DemoteMetric, g.Name)
}

// Forget is for a gateway nothing watches any more. Its demoted routes go,
// except where one is the last default route its family has, which is put
// back instead.
func (r *NetlinkRouter) Forget(g Status) error {
	routes, err := r.defaultRoutes(g, "")
	if err != nil {
		return err
	}
	for _, route := range routes {
		if route.Priority < DemoteMetric {
			continue
		}
		others, err := otherDefaults(route)
		if err != nil {
			return err
		}
		if others == 0 {
			if _, err := shift([]netlink.Route{route}, func(int) bool { return true }, -DemoteMetric, g.Name); err != nil {
				return err
			}
			continue
		}
		if err := netlink.DeleteRoute(route); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("remove the demoted route via %s: %w", g.Name, err)
		}
	}
	return nil
}

// shift moves each route that picked chooses by delta. The copy goes in
// first and the original comes out second, so the gateway is never
// without a route between the two.
func shift(routes []netlink.Route, picked func(metric int) bool, delta int, name string) (bool, error) {
	moved := false
	for _, route := range routes {
		if !picked(route.Priority) {
			continue
		}
		next := route
		next.Priority = route.Priority + delta
		if !holds(routes, next) {
			// Appended, because another gateway of the same priority may
			// already hold that metric, and the kernel keys a route by it.
			if err := netlink.AppendRoute(next); err != nil {
				return moved, fmt.Errorf("move the default route via %s: %w", name, err)
			}
		}
		if err := netlink.DeleteRoute(route); err != nil && !errors.Is(err, unix.ESRCH) {
			return moved, fmt.Errorf("move the default route via %s: %w", name, err)
		}
		moved = true
	}
	return moved, nil
}

// holds reports whether routes already has want: networkd may have put the
// original back while it was demoted, or a demoted copy may be left over.
func holds(routes []netlink.Route, want netlink.Route) bool {
	for _, r := range routes {
		if r.Family == want.Family && r.LinkIndex == want.LinkIndex && r.Priority == want.Priority && r.Gw.Equal(want.Gw) {
			return true
		}
	}
	return false
}

// otherDefaults counts the default routes of route's family that are not
// route itself.
func otherDefaults(route netlink.Route) (int, error) {
	all, err := netlink.Routes(route.Family, netlink.RouteFilter{})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range all {
		if !isUnicastDefault(r) && !isMultipathDefault(r) {
			continue
		}
		if r.LinkIndex == route.LinkIndex && r.Priority == route.Priority && r.Gw.Equal(route.Gw) {
			continue
		}
		n++
	}
	return n, nil
}

func isMultipathDefault(r netlink.Route) bool {
	return (r.Type == unix.RTN_UNICAST || r.Type == 0) && (r.Dst == nil || isDefault(r.Dst)) && len(r.MultiPath) > 0
}

// defaultRoutes finds a gateway's default routes in a family, or in both
// when family is empty, demoted or not: those through its address when it
// has one of its own. A gateway that learns its next hop from the network
// has every IPv4 default route on its interface, and the IPv6 ones carrying
// its metric, which is how networkd marks the routes it learned for that
// gateway. On a PPPoE link, learned IPv6 routes from router advertisements
// or pppd (RTPROT_RA, RTPROT_BOOT) are matched at any metric as well, so a
// kernel RA route at 1024 is still followed while static IPv6 gateways on
// the same link stay untouched. A family the gateway is skipped in has none
// of its routes: on a link with a static IPv4 gateway beside a learning one,
// the IPv4 routes are the static gateway's.
func (r *NetlinkRouter) defaultRoutes(g Status, family string) ([]netlink.Route, error) {
	want := net.ParseIP(g.Address)
	var families []int
	if (family == "" || family == FamilyIPv4) && !g.skipV4 && (g.learned || want == nil || want.To4() != nil) {
		families = append(families, unix.AF_INET)
	}
	if (family == "" || family == FamilyIPv6) && !g.skipV6 && (g.learned || (want != nil && want.To4() == nil)) {
		families = append(families, unix.AF_INET6)
	}
	if len(families) == 0 {
		return nil, nil
	}
	link, err := netlink.LinkByName(g.Interface)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", g.Interface, err)
	}
	var out []netlink.Route
	for _, family := range families {
		routes, err := netlink.Routes(family, netlink.RouteFilter{LinkIndex: link.Index})
		if err != nil {
			return nil, err
		}
		for _, route := range routes {
			if !isUnicastDefault(route) {
				continue
			}
			switch {
			case family == unix.AF_INET6 && g.learned:
				pppoeLearned := g.pppoe && (route.Protocol == unix.RTPROT_RA || route.Protocol == unix.RTPROT_BOOT)
				if route.Priority%DemoteMetric != g.Metric && !pppoeLearned {
					continue
				}
			case want != nil && (!g.learned || route.Gw != nil):
				if !route.Gw.Equal(want) {
					continue
				}
			}
			out = append(out, route)
		}
	}
	slices.SortStableFunc(out, func(a, b netlink.Route) int {
		return cmp.Compare(a.Priority, b.Priority)
	})
	return out, nil
}

// Carriers names the gateways whose default routes the main table
// prefers, at most one per family: the route with the lowest metric, the
// first of equals. A route no gateway owns can win instead, such as
// networkd's for a DHCP lease no gateway names, and that family then has
// none.
func (r *NetlinkRouter) Carriers(gs []Status) ([]string, error) {
	var out []string
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		name := FamilyIPv4
		if family == unix.AF_INET6 {
			name = FamilyIPv6
		}
		routes, err := netlink.Routes(family, netlink.RouteFilter{})
		if err != nil {
			return nil, err
		}
		var best *netlink.Route
		for i, route := range routes {
			if (route.Dst == nil || isDefault(route.Dst)) && (best == nil || route.Priority < best.Priority) {
				best = &routes[i]
			}
		}
		if best == nil || !isUnicastDefault(*best) {
			continue
		}
		for _, g := range gs {
			if own, err := r.defaultRoutes(g, name); err == nil && holds(own, *best) {
				if !slices.Contains(out, g.Name) {
					out = append(out, g.Name)
				}
				break
			}
		}
	}
	return out, nil
}

// isDefault reports whether a prefix is 0.0.0.0/0 or ::/0.
func isDefault(n *net.IPNet) bool {
	ones, _ := n.Mask.Size()
	return ones == 0 && n.IP.IsUnspecified()
}

// isUnicastDefault reports whether r is a unicast default route, either
// with a next hop or directly out of a device (as pppd installs on a
// point-to-point link). Special routes (blackhole, unreachable, prohibit)
// and multipath routes without a single link are excluded.
func isUnicastDefault(r netlink.Route) bool {
	if (r.Type != unix.RTN_UNICAST && r.Type != 0) || len(r.MultiPath) > 0 {
		return false
	}
	if r.Dst != nil && !isDefault(r.Dst) {
		return false
	}
	return r.Gw != nil || r.LinkIndex > 0
}

// linkPeerIP returns the point-to-point peer address configured on linkIndex
// in family, or nil when none is set. pppd installs a device-only default
// route (Gw == nil) and puts the provider's far address on the interface
// as its peer. When prefSrc is set, a peer belonging to that local address
// is preferred.
func linkPeerIP(linkIndex, family int, prefSrc net.IP) net.IP {
	addrs, err := netlink.Addrs(family)
	if err != nil {
		return nil
	}
	var fallback net.IP
	for _, a := range addrs {
		if a.LinkIndex != linkIndex || a.Peer == nil || a.Peer.IP == nil || a.Peer.IP.IsUnspecified() {
			continue
		}
		if a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) != 0 {
			continue
		}
		if (family == unix.AF_INET) != (a.Peer.IP.To4() != nil) {
			continue
		}
		if prefSrc != nil && a.IPNet != nil && a.IPNet.IP.Equal(prefSrc) {
			return a.Peer.IP
		}
		if fallback == nil {
			fallback = a.Peer.IP
		}
	}
	return fallback
}

// ReadOnlyRouter resolves gateways but never touches the routing table.
// The CLI uses it so a diagnostic run cannot fight the daemon's monitor.
type ReadOnlyRouter struct{ Router *NetlinkRouter }

// Resolve implements Router.
func (r ReadOnlyRouter) Resolve(g Status) (v4, v6 string) { return r.Router.Resolve(g) }

// Demote implements Router and does nothing.
func (ReadOnlyRouter) Demote(Status, string) (bool, error) { return false, nil }

// Restore implements Router and does nothing.
func (ReadOnlyRouter) Restore(Status, string) (bool, error) { return false, nil }

// Forget implements Router and does nothing.
func (ReadOnlyRouter) Forget(Status) error { return nil }

// Carriers implements Router; it only reads.
func (r ReadOnlyRouter) Carriers(gs []Status) ([]string, error) { return r.Router.Carriers(gs) }

// liveNeighbourStates are the kernel NUD states that show a next hop answered
// ARP or NDP recently rather than failing resolution.
const liveNeighbourStates = unix.NUD_REACHABLE | unix.NUD_STALE | unix.NUD_DELAY | unix.NUD_PROBE

// neighbourAlive reports whether addr has a live ARP or NDP entry on iface.
func neighbourAlive(iface, addr string) bool {
	ip, err := netip.ParseAddr(addr)
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return false
	}
	fam := unix.AF_INET
	if ip.Is6() {
		fam = unix.AF_INET6
	}
	neighs, err := netlink.Neighbours(fam)
	if err != nil {
		return false
	}
	for _, n := range neighs {
		if n.LinkIndex != link.Index || n.State&liveNeighbourStates == 0 {
			continue
		}
		if nip, ok := netip.AddrFromSlice(n.IP); ok && nip.Unmap() == ip {
			return true
		}
	}
	return false
}

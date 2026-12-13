// Package arrival says which interface a management connection came in on,
// and whether its client is the router itself. The firewall judges a
// connection by the interface it arrives on, not by the address it was sent
// to, so the apply guard of the web UI and the check of the shell both need
// the same answer, from the same rules.
package arrival

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"

	"ostiole/internal/network"
)

// ErrLocal is what Kernel.Route says of an address the router holds.
var ErrLocal = errors.New("the address is the router's own")

// Conn is a connection's two ends. An IPv6 link-local address keeps the zone
// the kernel gave it, the interface the packets came in on.
type Conn struct {
	Client, Local netip.Addr
}

// Route is how the kernel would send a packet to an address.
type Route struct {
	// Link is the interface it leaves by.
	Link string
	// Hops are the interfaces an equal-cost route spreads over, Link among
	// them; empty for a route with one.
	Hops []string
	// Default is true when a default route chose it, not one made for the
	// address's network.
	Default bool
}

// Kernel is what the resolver reads from the running system.
type Kernel interface {
	// Links lists the interfaces and their addresses.
	Links() ([]network.Link, error)
	// Route asks where a reply to dst would go. It answers ErrLocal for an
	// address the router holds.
	Route(dst netip.Addr) (Route, error)
	// Uplinks names the interfaces that carry a default route of a family
	// (unix.AF_INET or unix.AF_INET6) in the main table or in one of the
	// routing tables of the WAN lines. A VPN's or Tailscale's table is not
	// one of them.
	Uplinks(family int) (map[string]bool, error)
}

// Result says where a connection came in.
type Result struct {
	// Link is the interface, "" when it cannot be told.
	Link string
	// Self is true when the client is the router: its loopback, or one of its
	// addresses. No zone judges it, and its address says nothing about the
	// admin who may sit behind it.
	Self bool
}

// Resolve names the interface a connection came in on. In order:
//  1. A link-local address carries the interface it came in on, as the zone
//     of either end of the connection. Without one, the link that holds the
//     address the client opened names it. A zone no link has, or an address
//     several links hold, as a VLAN and its parent do, names none.
//  2. A client inside the network of a link's address is on that link,
//     whichever of the router's addresses it opened.
//  3. A client outside every network came through a gateway. The kernel's
//     route to it names the link a reply leaves by, and that is the link a
//     request came in by, with two exceptions that follow what the address
//     it opened belongs to. An equal-cost route that has that link among its
//     hops goes by it. And on a default route, a link that carries a default
//     route of the client's family itself is an uplink: with several, a
//     connection is answered out of the line it came in on, and that line's
//     address names it. A default route and an address on an inside link is
//     a prefix delegated to it, reached from the internet.
//  4. Without a route, the link that carries the address the client opened.
func Resolve(k Kernel, c Conn) Result {
	client := c.Client.Unmap()
	if client.IsLoopback() {
		return Result{Self: true}
	}
	links, _ := k.Links()
	scope := scopeOf(c)
	byScope := scopeLink(links, scope)
	ip := client.WithZone("")
	if holds(links, ip, byScope) {
		return Result{Self: true}
	}
	if byScope != "" {
		return Result{Link: byScope}
	}
	local := c.Local.Unmap().WithZone("")
	owner, onLink := "", ""
	owners, bits := 0, -1
	for _, l := range links {
		held := false
		for _, s := range l.Addresses {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			held = held || p.Addr() == local
			if p.Addr().IsGlobalUnicast() && p.Masked().Contains(ip) && p.Bits() > bits {
				onLink, bits = l.Name, p.Bits()
			}
		}
		if held {
			if owner == "" {
				owner = l.Name
			}
			owners++
		}
	}
	if onLink != "" {
		return Result{Link: onLink}
	}
	if ip.IsLinkLocalUnicast() {
		if scope != "" || owners > 1 {
			return Result{}
		}
		return Result{Link: owner}
	}
	route, err := k.Route(ip)
	switch {
	case errors.Is(err, ErrLocal):
		return Result{Self: true}
	case err != nil:
		return Result{Link: owner}
	case owner == "" || owner == route.Link:
		return Result{Link: route.Link}
	case slices.Contains(route.Hops, owner):
		return Result{Link: owner}
	case !route.Default:
		return Result{Link: route.Link}
	}
	family := unix.AF_INET6
	if ip.Is4() {
		family = unix.AF_INET
	}
	uplinks, err := k.Uplinks(family)
	switch {
	case err != nil:
		return Result{}
	case uplinks[owner]:
		return Result{Link: owner}
	}
	return Result{Link: route.Link}
}

// IsSelf says whether the client is the router: the loopback, or an address
// of one of its links. It reads the links alone. A link-local client is the
// router only on the link its zone names, since the same fe80:: address may
// be held on one link by the router and on another by a neighbour.
func IsSelf(k Kernel, c Conn) bool {
	client := c.Client.Unmap()
	if client.IsLoopback() {
		return true
	}
	links, _ := k.Links()
	return holds(links, client.WithZone(""), scopeLink(links, scopeOf(c)))
}

// holds says whether the client is an address of one of the links. A
// link-local address counts only on the link its zone names, and never when
// the connection has none.
func holds(links []network.Link, client netip.Addr, scoped string) bool {
	for _, l := range links {
		if client.IsLinkLocalUnicast() && l.Name != scoped {
			continue
		}
		for _, s := range l.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr() == client {
				return true
			}
		}
	}
	return false
}

// scopeOf is the zone of the connection's link-local address: the client's
// if it has one, else the one it opened.
func scopeOf(c Conn) string {
	if z := c.Client.Zone(); z != "" {
		return z
	}
	return c.Local.Zone()
}

// scopeLink is the link a zone names: an interface's name, or its index as
// the kernel writes it when it has no name. When the links could not be
// listed, a name stands as it is.
func scopeLink(links []network.Link, scope string) string {
	if scope == "" {
		return ""
	}
	for _, l := range links {
		if l.Name == scope || strconv.Itoa(l.Index) == scope {
			return l.Name
		}
	}
	if _, err := strconv.Atoi(scope); err != nil && len(links) == 0 {
		return scope
	}
	return ""
}

package model

import (
	"net/netip"
	"slices"
	"strings"
)

// IPv6Addrs returns the IPv6 addresses the lease reserves. The field may hold
// a whole address or a host part such as ::20, which dnsmasq joins to the
// prefix of the interface that holds the lease's IPv4 address, or to the only
// prefix when there is just one. Only enabled interfaces outside external zones
// serve leases. A host part that no single prefix claims, or an IPv4-mapped
// address that reads either way, gives no address: a wrong one would put the
// host's name on someone else's.
func (l StaticLease) IPv6Addrs(c *Config) []netip.Addr {
	a, err := netip.ParseAddr(strings.TrimSpace(l.IPv6))
	if err != nil || !a.Is6() || a.Is4In6() {
		return nil
	}
	a = a.WithZone("")
	b := a.As16()
	if !slices.Equal(b[:8], make([]byte, 8)) {
		return []netip.Addr{a}
	}
	if c == nil {
		return nil
	}
	external := map[string]bool{}
	for _, z := range c.Zones {
		external[z.Name] = z.External
	}
	var prefixes, owners []netip.Prefix
	held := false
	ip, ipErr := netip.ParseAddr(strings.TrimSpace(l.IP))
	for _, in := range c.Interfaces {
		p4, err := netip.ParsePrefix(in.IPv4.Address)
		holds := err == nil && ipErr == nil && p4.Contains(ip)
		held = held || holds
		p6, err := netip.ParsePrefix(in.IPv6.Address)
		if err != nil || !p6.Addr().Is6() || !in.Enabled || external[in.Zone] {
			continue
		}
		prefixes = append(prefixes, p6.Masked())
		if holds {
			owners = append(owners, p6.Masked())
		}
	}
	if !held && len(prefixes) == 1 {
		owners = prefixes
	}
	var out []netip.Addr
	for _, p := range owners {
		base := p.Addr().As16()
		for i := range 16 {
			keep := min(8, max(p.Bits()-i*8, 0))
			mask := byte(0xff) << (8 - keep)
			base[i] = base[i]&mask | b[i]&^mask
		}
		out = append(out, netip.AddrFrom16(base))
	}
	return out
}

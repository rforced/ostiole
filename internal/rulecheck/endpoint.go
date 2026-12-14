package rulecheck

import (
	"net/netip"
	"slices"
	"strings"

	"ostiole/internal/model"
)

// Aliases finds an alias by name and answers nil when there is none. A caller
// that holds more than the configuration, such as a proposal, passes its own.
type Aliases func(name string) *model.Alias

// InConfig looks aliases up in cfg alone.
func InConfig(cfg *model.Config) Aliases {
	return func(name string) *model.Alias {
		a, _ := cfg.Alias(name)
		return a
	}
}

func (l Aliases) find(name string) *model.Alias {
	if l == nil || name == "" {
		return nil
	}
	return l(name)
}

// AnyEndpoint reports in which address families e has no address constraint.
func AnyEndpoint(cfg *model.Config, alias Aliases, e model.Endpoint) (v4, v6 bool) {
	if e.Self {
		return false, false
	}
	if e.Alias != "" {
		a := alias.find(e.Alias)
		if a == nil || !a.Type.HoldsAddresses() {
			return false, false
		}
		if a.Fetched() {
			if e.NotAddresses || a.Keyed() {
				return false, false
			}
			_, _, z4, z6 := addrFlags(a.Written())
			return z4, z6
		}
		h4, h6, z4, z6 := addrFlags(a.Entries)
		if e.NotAddresses {
			return !h4, !h6
		}
		return z4, z6
	}
	addrs := e.Addresses
	if e.Peer != "" {
		if cfg == nil {
			return false, false
		}
		_, p, ok := cfg.Peer(e.Peer)
		if !ok || len(p.AllowedIPs) == 0 || len(p.Theirs) > 0 {
			return false, false
		}
		addrs = p.AllowedIPs
	}
	if len(addrs) == 0 {
		return true, true
	}
	h4, h6, z4, z6 := addrFlags(addrs)
	if e.NotAddresses {
		if !h4 && !h6 {
			return false, false
		}
		return !h4, !h6
	}
	return z4, z6
}

func addrFlags(addrs []string) (has4, has6, zero4, zero6 bool) {
	for _, s := range addrs {
		p, err := model.ParseAddress(s)
		if err != nil {
			continue
		}
		if p.Addr().Is4() {
			has4 = true
			if p.Bits() == 0 {
				zero4 = true
			}
		} else {
			has6 = true
			if p.Bits() == 0 {
				zero6 = true
			}
		}
	}
	return has4, has6, zero4, zero6
}

func zeroPrefix(s string) bool {
	p, err := netip.ParsePrefix(s)
	return err == nil && p.Bits() == 0
}

// routerAddrs are the addresses of the enabled interfaces.
func routerAddrs(cfg *model.Config) []netip.Addr {
	var out []netip.Addr
	for _, in := range cfg.Interfaces {
		if !in.Enabled {
			continue
		}
		for _, s := range []string{in.IPv4.Address, in.IPv6.Address} {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p.Addr())
			}
		}
	}
	return out
}

func destEntries(alias Aliases, d model.Endpoint) []string {
	out := slices.Clone(d.Addresses)
	if a := alias.find(d.Alias); a != nil {
		out = append(out, a.Written()...)
	}
	return out
}

// NamesRouter reports whether a destination is the router or lists one of its
// interface addresses, alone or inside a prefix. A /0 prefix is any. A zone
// is dropped, as the ruleset drops it, so a draft entry written with one
// still names the router.
func NamesRouter(cfg *model.Config, alias Aliases, d model.Endpoint) bool {
	if d.Self {
		return !d.NotAddresses
	}
	if d.NotAddresses {
		return false
	}
	routers := routerAddrs(cfg)
	return slices.ContainsFunc(destEntries(alias, d), func(s string) bool {
		return entryNamesRouter(s, routers)
	})
}

func entryNamesRouter(s string, routers []netip.Addr) bool {
	if len(routers) == 0 || !strings.ContainsAny(s, ".:") || zeroPrefix(s) {
		return false
	}
	if pf, err := netip.ParsePrefix(s); err == nil {
		return slices.ContainsFunc(routers, pf.Contains)
	}
	a, err := netip.ParseAddr(s)
	return err == nil && slices.Contains(routers, a.WithZone(""))
}

// CoversRouter reports whether a destination can include the router: the
// router itself, any address, everything but some addresses, an address the
// router holds, or an alias filled from a URL, a country or an AS number,
// which nothing here can read.
func CoversRouter(cfg *model.Config, alias Aliases, d model.Endpoint) bool {
	any4, any6 := AnyEndpoint(cfg, alias, d)
	switch {
	case d.Self:
		return !d.NotAddresses
	case d.NotAddresses, any4, any6:
		return true
	}
	if a := alias.find(d.Alias); a != nil && a.Fetched() {
		return true
	}
	return NamesRouter(cfg, alias, d)
}

// CoversManagement reports whether a rule can catch the web or SSH port on
// the router: its destination covers the router, its protocol carries TCP,
// and its ports hold a management port. It does not look at the action.
func CoversManagement(cfg *model.Config, alias Aliases, r *model.Rule) bool {
	if !reachesRouterTCP(cfg, alias, r) {
		return false
	}
	d := r.Destination
	ranges, all := portRanges(alias, d)
	return all || HoldsManagement(cfg, ranges, d.NotPorts)
}

// reachesRouterTCP is the destination and protocol half of CoversManagement.
func reachesRouterTCP(cfg *model.Config, alias Aliases, r *model.Rule) bool {
	if r.DestZone != "" || !CoversRouter(cfg, alias, r.Destination) {
		return false
	}
	switch r.Protocol {
	case model.ProtocolAny, model.ProtocolTCP, model.ProtocolTCPUDP:
		return true
	}
	return false
}

// portRanges are the destination ports an endpoint lists. All says it lists
// none, or names an alias nothing here can read, so any port may match.
func portRanges(alias Aliases, d model.Endpoint) (ranges []string, all bool) {
	switch {
	case d.PortAlias != "":
		ranges = aliasPorts(alias, d.PortAlias)
		return ranges, ranges == nil
	case len(d.Ports) > 0:
		return d.Ports, false
	}
	return nil, true
}

// managementPorts returns the web and SSH ports, with the defaults a zero
// means. A zero in Management only means there is no anti-lockout entry for
// the port, so the web UI and sshd still listen on their usual ones.
func managementPorts(cfg *model.Config) (web, ssh uint16) {
	mgmt := cfg.System.Management
	web, ssh = mgmt.WebPort, mgmt.SSHPort
	if web == 0 {
		web = model.DefaultWebPort
	}
	if ssh == 0 {
		ssh = model.DefaultSSHPort
	}
	return web, ssh
}

// HoldsManagement reports whether the ports hold the web or SSH port, or,
// inverted, leave one of them out.
func HoldsManagement(cfg *model.Config, ranges []string, not bool) bool {
	webPort, sshPort := managementPorts(cfg)
	web, ssh := holdsWebSSH(ranges, webPort, sshPort)
	return web != not || ssh != not
}

// holdsWebSSH reports whether ranges hold the web port and the SSH port in one
// pass over the entries.
func holdsWebSSH(ranges []string, webPort, sshPort uint16) (web, ssh bool) {
	for _, s := range ranges {
		pr, err := model.ParsePortRange(s)
		if err != nil {
			continue
		}
		if pr.Lo <= webPort && webPort <= pr.Hi {
			web = true
		}
		if pr.Lo <= sshPort && sshPort <= pr.Hi {
			ssh = true
		}
		if web && ssh {
			return true, true
		}
	}
	return web, ssh
}

// aliasPorts finds a ports alias. It is nil when there is none or the alias
// is fetched from a URL, which the caller reads as "might cover".
func aliasPorts(alias Aliases, name string) []string {
	a := alias.find(name)
	if a == nil || a.Type != model.AliasPorts || slices.ContainsFunc(a.Entries, model.IsURLEntry) {
		return nil
	}
	return a.Entries
}

package propose

import (
	"net/netip"
	"slices"
	"strings"

	"ostiole/internal/model"
	"ostiole/internal/rulecheck"
)

// Flags sets each item's risk flags from the proposed items, the draft, the
// leased devices, the addresses the context held and the question as typed.
// The model's own claims are never read. It replaces any earlier flags and
// fills each item's Invented list.
func Flags(draft *model.Config, p *Proposal, devs []Device, addrs AddrSet, question string) {
	if p == nil {
		return
	}
	if draft == nil {
		draft = &model.Config{}
	}
	static := staticAddrs(draft)
	leases := leasesOf(devs)
	typed, typedAs := questionLiterals(question)
	for i := range p.Items {
		it := &p.Items[i]
		it.Flags, it.Invented = nil, nil
		add := func(code, text string) { it.Flags = append(it.Flags, Flag{Code: code, Text: text}) }
		switch it.Kind {
		case KindRule:
			ruleFlags(draft, p, it.Rule, add)
		case KindPortForward:
			forwardFlags(draft, it.Forward, add)
		}
		var dynamic, named []Flag
		seen := map[netip.Prefix]bool{}
		for _, lit := range itemAddrs(it) {
			if strings.TrimSpace(lit) == "" {
				continue
			}
			invent := func() {
				if !slices.Contains(it.Invented, lit) {
					it.Invented = append(it.Invented, lit)
				}
			}
			c, ok := canon(lit)
			if !ok {
				invent()
				continue
			}
			// A prefix written with host bits names its network, but the
			// editor shows the host, so the question must have typed it so.
			if p, err := netip.ParsePrefix(strings.TrimSpace(lit)); err == nil && p != p.Masked() && !typedAs[p] {
				invent()
			}
			if seen[c] {
				continue
			}
			seen[c] = true
			if !addrs[c] && !typed[c] {
				invent()
			}
			a := c.Addr()
			lease, leased := leases[a]
			if !c.IsSingleIP() || !leased || static.has(a) {
				continue
			}
			dynamic = append(dynamic, Flag{FlagDynamicTarget, a.String() + " is a leased address with no static mapping, so this breaks when it changes."})
			if lease != "" && !typed[c] {
				named = append(named, Flag{FlagSelfNamedDevice, a.String() + " is leased to a device that calls itself " + lease + ". No static mapping or host override names this address."})
			}
		}
		it.Flags = append(append(it.Flags, dynamic...), named...)
		if len(it.Invented) > 0 {
			add(FlagInventedLiteral, "The model wrote its own address: "+strings.Join(it.Invented, ", ")+". Check it.")
		}
		if it.Kind == KindOutboundRule && draft.NAT.Outbound.Mode == model.OutboundDisabled {
			add(FlagNoEffect, "Outbound rules are only read in hybrid and manual mode; this router has outbound NAT disabled.")
		}
	}
}

// leasesOf maps each leased address to the name its client chose, empty when
// it chose none.
func leasesOf(devs []Device) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for _, d := range devs {
		name := bound(d.Name, maxDeviceName)
		for _, a := range d.Addrs {
			c, ok := canonAddr(a)
			if !ok {
				continue
			}
			if old, dup := out[c.Addr()]; !dup || old == "" {
				out[c.Addr()] = name
			}
		}
	}
	return out
}

// itemAddrs are the addresses and prefixes an item holds, as written.
func itemAddrs(it *Item) []string {
	var out []string
	switch it.Kind {
	case KindAlias:
		if it.Alias.Type == model.AliasHosts {
			for _, e := range it.Alias.Entries {
				if !model.IsURLEntry(e) {
					out = append(out, e)
				}
			}
		}
	case KindRule:
		out = append(slices.Clone(it.Rule.Source.Addresses), it.Rule.Destination.Addresses...)
	case KindPortForward:
		out = []string{it.Forward.Target}
	case KindOutboundRule:
		out = append(slices.Clone(it.Outbound.Source), it.Outbound.Destination...)
		if it.Outbound.Address != "" {
			out = append(out, it.Outbound.Address)
		}
	}
	return out
}

// forwardFlags: a forward translates every packet that enters its zone on
// its ports, the router's own included, so one on the web or SSH port takes
// that port from the router.
func forwardFlags(draft *model.Config, f *model.PortForward, add func(code, text string)) {
	h := rulecheck.CheckForward(draft, f)
	if h.OpensWAN {
		add(FlagOpensWAN, "Opens a port on this router's outside to a device inside.")
	}
	if h.MayLockOut {
		add(FlagMayLockOut, "Redirects connections to this router's own web or SSH port, which could cut off your access. Check it before applying.")
	}
}

func ruleFlags(draft *model.Config, p *Proposal, r *model.Rule, add func(code, text string)) {
	h := rulecheck.CheckRule(draft, func(name string) *model.Alias { return aliasOf(draft, p, name) }, r)
	if h.OpensWAN {
		add(FlagOpensWAN, "Lets traffic in from an external zone.")
	}
	if h.AnyToAny {
		add(FlagAnyToAny, "Matches any source and any destination.")
	}
	if h.RouterItself {
		add(FlagRouterItself, "The destination is this router itself.")
	}
	if h.MayLockOut {
		add(FlagMayLockOut, "Could cut off your access to this router. Check it before applying.")
	}
}

// aliasOf finds an alias by name in the draft, then among the proposed items.
func aliasOf(draft *model.Config, p *Proposal, name string) *model.Alias {
	if name == "" {
		return nil
	}
	if a, ok := draft.Alias(name); ok {
		return a
	}
	for _, it := range p.Items {
		if it.Kind == KindAlias && it.Alias.Name == name {
			return it.Alias
		}
	}
	return nil
}

type staticSet map[netip.Addr]bool

func (s staticSet) has(a netip.Addr) bool { return s[a.Unmap()] }

// staticAddrs are the addresses an admin pinned: static leases and host
// overrides. A host with none of them moves when its lease does.
func staticAddrs(c *model.Config) staticSet {
	out := staticSet{}
	add := func(s string) {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out[a.WithZone("").Unmap()] = true
		}
	}
	for _, l := range c.Services.DHCP.StaticLeases {
		add(l.IP)
		for _, a := range l.IPv6Addrs(c) {
			out[a.Unmap()] = true
		}
	}
	for _, h := range c.Services.DNS.HostOverrides {
		add(h.IP)
	}
	return out
}

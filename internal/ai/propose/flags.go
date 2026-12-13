package propose

import (
	"net/netip"
	"slices"
	"strings"

	"ostiole/internal/model"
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
	if z, ok := draft.Zone(f.Zone); ok && z.External {
		add(FlagOpensWAN, "Opens a port on this router's outside to a device inside.")
	}
	if f.Protocol != model.ProtocolUDP && holdsManagement(draft, f.Ports, false) {
		add(FlagMayLockOut, "Redirects connections to this router's own web or SSH port, which could cut off your access. Check it before applying.")
	}
}

func ruleFlags(draft *model.Config, p *Proposal, r *model.Rule, add func(code, text string)) {
	z, _ := draft.Zone(r.Zone)
	if r.Action == model.ActionAccept {
		if z != nil && z.External {
			add(FlagOpensWAN, "Lets traffic in from an external zone.")
		}
		if r.DestZone == "" && anyEndpoint(draft, p, r.Source) && anyEndpoint(draft, p, r.Destination) {
			add(FlagAnyToAny, "Matches any source and any destination.")
		}
	}
	if r.DestZone == "" && namesRouter(draft, p, r.Destination) {
		add(FlagRouterItself, "The destination is this router itself.")
	}
	if r.Action != model.ActionAccept && (z != nil && z.AntiLockout.Enabled || coversManagement(draft, p, r)) {
		add(FlagMayLockOut, "Could cut off your access to this router. Check it before applying.")
	}
}

// anyEndpoint is an endpoint with no address constraint, which includes a
// /0 prefix, listed directly or in its alias, and addresses not in a
// hand-written alias with no entries, which the ruleset matches as any.
func anyEndpoint(draft *model.Config, p *Proposal, e model.Endpoint) bool {
	if e.Self || e.Peer != "" {
		return false
	}
	if len(e.Addresses) == 0 && e.Alias == "" {
		return true
	}
	if e.NotAddresses {
		a := aliasOf(draft, p, e.Alias)
		return a != nil && a.Type == model.AliasHosts && !a.Fetched() && len(a.Entries) == 0
	}
	return slices.ContainsFunc(destEntries(draft, p, e), zeroPrefix)
}

func zeroPrefix(s string) bool {
	p, err := netip.ParsePrefix(s)
	return err == nil && p.Bits() == 0
}

func routerAddrs(draft *model.Config) []netip.Addr {
	var out []netip.Addr
	for _, in := range draft.Interfaces {
		for _, s := range []string{in.IPv4.Address, in.IPv6.Address} {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p.Addr())
			}
		}
	}
	return out
}

func destEntries(draft *model.Config, p *Proposal, d model.Endpoint) []string {
	out := slices.Clone(d.Addresses)
	if a := aliasOf(draft, p, d.Alias); a != nil {
		out = append(out, a.Written()...)
	}
	return out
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

// namesRouter reports whether a destination is the router or lists one of
// its interface addresses, alone or inside a prefix. A /0 prefix is any. A
// zone is dropped, as the ruleset drops it, so a draft entry written with
// one still names the router.
func namesRouter(draft *model.Config, p *Proposal, d model.Endpoint) bool {
	if d.Self {
		return !d.NotAddresses
	}
	if d.NotAddresses {
		return false
	}
	routers := routerAddrs(draft)
	return slices.ContainsFunc(destEntries(draft, p, d), func(s string) bool {
		if zeroPrefix(s) {
			return false
		}
		if pf, err := netip.ParsePrefix(s); err == nil {
			return slices.ContainsFunc(routers, pf.Contains)
		}
		a, err := netip.ParseAddr(s)
		return err == nil && slices.Contains(routers, a.WithZone(""))
	})
}

// coversRouter reports whether a destination can include the router: the
// router itself, any address, everything but some addresses, an address the
// router holds, or an alias filled from a URL, a country or an AS number,
// which nothing here can read.
func coversRouter(draft *model.Config, p *Proposal, d model.Endpoint) bool {
	switch {
	case d.Self:
		return !d.NotAddresses
	case d.NotAddresses, anyEndpoint(draft, p, d):
		return true
	}
	if a := aliasOf(draft, p, d.Alias); a != nil && a.Fetched() {
		return true
	}
	return namesRouter(draft, p, d)
}

// coversManagement reports whether a block rule can catch the web or SSH
// port on the router: its destination covers the router, its protocol
// carries TCP, and its ports hold a management port.
func coversManagement(draft *model.Config, p *Proposal, r *model.Rule) bool {
	d := r.Destination
	if r.DestZone != "" || !coversRouter(draft, p, d) {
		return false
	}
	switch r.Protocol {
	case model.ProtocolAny, model.ProtocolTCP, model.ProtocolTCPUDP:
	default:
		return false
	}
	var ranges []string
	switch {
	case d.PortAlias != "":
		ranges = aliasPorts(draft, p, d.PortAlias)
		if ranges == nil {
			return true
		}
	case len(d.Ports) > 0:
		ranges = d.Ports
	default:
		return true
	}
	return holdsManagement(draft, ranges, d.NotPorts)
}

// defaultSSHPort is where sshd answers when the draft names no port. A zero
// in Management only means there is no anti-lockout entry for the port, so
// the web UI and sshd still listen on their usual ones.
const defaultSSHPort = 22

// holdsManagement reports whether the ports hold the web or SSH port, or,
// inverted, leave one of them out.
func holdsManagement(draft *model.Config, ranges []string, not bool) bool {
	mgmt := draft.System.Management
	web, ssh := mgmt.WebPort, mgmt.SSHPort
	if web == 0 {
		web = model.DefaultWebPort
	}
	if ssh == 0 {
		ssh = defaultSSHPort
	}
	for _, port := range []uint16{web, ssh} {
		in := slices.ContainsFunc(ranges, func(s string) bool {
			pr, err := model.ParsePortRange(s)
			return err == nil && pr.Lo <= port && port <= pr.Hi
		})
		if in != not {
			return true
		}
	}
	return false
}

// aliasPorts finds a ports alias in the draft or among the proposed items.
// It is nil when there is none or the alias is fetched from a URL, which the
// caller reads as "might cover".
func aliasPorts(draft *model.Config, p *Proposal, name string) []string {
	a := aliasOf(draft, p, name)
	if a == nil || a.Type != model.AliasPorts || slices.ContainsFunc(a.Entries, model.IsURLEntry) {
		return nil
	}
	return a.Entries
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

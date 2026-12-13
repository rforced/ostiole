package rulecheck

import "ostiole/internal/model"

// acceptPorts says which of the web and SSH ports an accept rule lets through,
// as the renderer reads its ports. Unlike CoversManagement it does not read
// doubt as "covers": a hand-written ports alias with no entries matches no
// port, inverted it matches every port (emptyPortAlias in the renderer). An
// alias filled from a URL, a missing one and one of another type are read as
// holding every port, which only keeps an unchanged one from being the
// difference: losesPort does not take them as proof for the draft's rule.
// Whether the destination is the router is not asked here.
func acceptPorts(cfg *model.Config, alias Aliases, r *model.Rule) (web, ssh bool) {
	if r.DestZone != "" || !tcpCarrying(r.Protocol) {
		return false, false
	}
	d := r.Destination
	var ranges []string
	all := false
	switch {
	case d.PortAlias != "":
		a := alias.find(d.PortAlias)
		all = a == nil || a.Type != model.AliasPorts || a.Fetched()
		if !all {
			ranges = a.Entries
		}
	case len(d.Ports) > 0:
		ranges = d.Ports
	default:
		all = true
	}
	webPort, sshPort := managementPorts(cfg)
	return all || holdsPort(ranges, d.NotPorts, webPort), all || holdsPort(ranges, d.NotPorts, sshPort)
}

func tcpCarrying(p model.Protocol) bool {
	return p == model.ProtocolAny || p == model.ProtocolTCP || p == model.ProtocolTCPUDP
}

// losesPort reports whether the draft's rule lets through a management port
// less than the saved one did. A ports alias nothing here can read (filled from
// a URL, missing or of another type) proves no port is covered, so a draft rule
// that names one counts as losing the ports when it is not the saved rule's
// alias unchanged: another alias, another inversion, an alias whose entries
// differ. Not so when the entries written in a filled one, which a fetched list
// only adds to, still hold every port the saved rule let through.
func losesPort(saved, draft *model.Config, savedAlias, draftAlias Aliases, s, d *model.Rule) bool {
	sWeb, sSSH := acceptPorts(saved, savedAlias, s)
	dWeb, dSSH := acceptPorts(draft, draftAlias, d)
	if sWeb && !dWeb || sSSH && !dSSH {
		return true
	}
	name := d.Destination.PortAlias
	if name == "" || !unreadablePorts(draftAlias, name) || writtenHolds(draft, draftAlias, d, sWeb, sSSH) {
		return false
	}
	return name != s.Destination.PortAlias || d.Destination.NotPorts != s.Destination.NotPorts || aliasChanged(saved, draft, name)
}

// writtenHolds reports whether the draft rule names a ports alias, not
// inverted, whose written entries hold the web port when web is set and the SSH
// port when ssh is.
func writtenHolds(draft *model.Config, alias Aliases, d *model.Rule, web, ssh bool) bool {
	a := alias.find(d.Destination.PortAlias)
	if a == nil || a.Type != model.AliasPorts || d.Destination.NotPorts {
		return false
	}
	webPort, sshPort := managementPorts(draft)
	written := a.Written()
	return (!web || holdsPort(written, false, webPort)) && (!ssh || holdsPort(written, false, sshPort))
}

// unreadablePorts reports whether a ports alias is one nothing here can read.
func unreadablePorts(alias Aliases, name string) bool {
	a := alias.find(name)
	return a == nil || a.Type != model.AliasPorts || a.Fetched()
}

// destinationNarrowed reports whether the destination of the draft's rule, ports
// aside, changed in any way but plainly widening: its addresses, alias, the
// entries of that alias, Self, the inversion, its peer or the peer's allowed
// addresses. Widening is a destination that is open, or Self without the
// inversion, and keeps every address family the saved rule matched in.
func destinationNarrowed(saved, draft *model.Config, s, d *model.Rule) bool {
	was, now := s.Destination, d.Destination
	if same(addressPart(was), addressPart(now)) && !namesChangedAlias(saved, draft, model.Endpoint{Alias: now.Alias}) && !peerChanged(saved, draft, now) {
		return false
	}
	open := !now.NotAddresses && (now.Self || len(now.Addresses) == 0 && now.Alias == "" && now.Peer == "")
	if !open {
		return true
	}
	sv4, sv6 := liveFamilies(saved, s)
	dv4, dv6 := liveFamilies(draft, d)
	return sv4 && !dv4 || sv6 && !dv6
}

// addressPart is an endpoint less its ports.
func addressPart(e model.Endpoint) model.Endpoint {
	e.Ports, e.PortAlias, e.NotPorts = nil, "", false
	return e
}

// liveFamilies are the address families a rule can match in: those both of its
// ends can, as the renderer writes it once for each.
func liveFamilies(cfg *model.Config, r *model.Rule) (v4, v6 bool) {
	alias := InConfig(cfg)
	sv4, sv6 := endpointFamilies(cfg, alias, r.Source)
	dv4, dv6 := endpointFamilies(cfg, alias, r.Destination)
	return sv4 && dv4, sv6 && dv6
}

// endpointFamilies are the families an end can match: both for an open end, the
// router, an inverted end or one nothing here can read, none for a peer that is
// gone or has no addresses, otherwise those of the addresses it lists.
func endpointFamilies(cfg *model.Config, alias Aliases, e model.Endpoint) (v4, v6 bool) {
	switch {
	case e.Peer != "":
		// A peer that is gone or has no addresses matches nothing, inverted too.
		_, p, ok := cfg.Peer(e.Peer)
		switch {
		case !ok || len(p.AllowedIPs) == 0:
			return false, false
		case e.NotAddresses:
			return true, true
		}
		return familiesOf(p.AllowedIPs)
	case e.Self, e.NotAddresses:
		return true, true
	case e.Alias != "":
		a := alias.find(e.Alias)
		if a == nil || a.Fetched() {
			return true, true
		}
		return familiesOf(a.Entries)
	case len(e.Addresses) == 0:
		return true, true
	}
	return familiesOf(e.Addresses)
}

// familiesOf are the families of the addresses, read as the renderer reads
// them: an IPv4-mapped IPv6 address is an IPv6 one.
func familiesOf(addrs []string) (v4, v6 bool) {
	for _, s := range addrs {
		p, err := model.ParseAddress(s)
		if err != nil {
			continue
		}
		if p.Addr().Is4() {
			v4 = true
		} else {
			v6 = true
		}
	}
	return v4, v6
}

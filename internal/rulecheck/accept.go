package rulecheck

import "ostiole/internal/model"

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
func (p *pairCache) losesPort(s, d *model.Rule) bool {
	sWeb, sSSH := p.saved.acceptPorts(s)
	dWeb, dSSH := p.draft.acceptPorts(d)
	if sWeb && !dWeb || sSSH && !dSSH {
		return true
	}
	name := d.Destination.PortAlias
	if name == "" || !p.draft.unreadablePorts(name) || p.draft.writtenHolds(d, sWeb, sSSH) {
		return false
	}
	return name != s.Destination.PortAlias || d.Destination.NotPorts != s.Destination.NotPorts || p.aliasChanged(name)
}

// destinationNarrowed reports whether the destination of the draft's rule, ports
// aside, changed in any way but plainly widening: its addresses, alias, the
// entries of that alias, Self, the inversion, its peer or the peer's allowed
// addresses. Widening is a destination that is open, or Self without the
// inversion, and keeps every address family the saved rule matched in.
func (p *pairCache) destinationNarrowed(s, d *model.Rule) bool {
	was, now := s.Destination, d.Destination
	if same(addressPart(was), addressPart(now)) && !p.namesChangedAlias(model.Endpoint{Alias: now.Alias}) && !p.namesChangedPeer(now) {
		return false
	}
	open := !now.NotAddresses && (now.Self || len(now.Addresses) == 0 && now.Alias == "" && now.Peer == "")
	if !open {
		return true
	}
	sv4, sv6 := p.saved.liveFamilies(s)
	dv4, dv6 := p.draft.liveFamilies(d)
	return sv4 && !dv4 || sv6 && !dv6
}

// addressPart is an endpoint less its ports.
func addressPart(e model.Endpoint) model.Endpoint {
	e.Ports, e.PortAlias, e.NotPorts = nil, "", false
	return e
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

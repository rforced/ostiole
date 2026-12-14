package rulecheck

import (
	"net/netip"
	"slices"

	"ostiole/internal/model"
)

// aliasFacts holds the per-configuration facts derived from one alias so
// Risks, DraftRisks and Review parse each alias's entries at most once per
// call.
type aliasFacts struct {
	fetchedDone bool
	fetched     bool

	addrDone     bool
	has4, has6   bool
	zero4, zero6 bool
	namesRouter  bool

	portsDone  bool
	holdsWeb   bool
	holdsSSH   bool
	writtenWeb bool
	writtenSSH bool
}

// peerFacts holds the per-configuration facts derived from one WireGuard peer
// so Risks, DraftRisks and Review parse each peer's allowed IPs at most once
// per call.
type peerFacts struct {
	hasAllowed   bool
	mapped       bool
	addrDone     bool
	has4, has6   bool
	zero4, zero6 bool
}

// configCache holds per-configuration indexes and lazy per-alias and per-peer
// facts for one Risks, DraftRisks or Review call.
type configCache struct {
	cfg       *model.Config
	routers   []netip.Addr
	webPort   uint16
	sshPort   uint16
	aliases   map[string]*model.Alias
	zones     map[string]*model.Zone
	peers     map[string]*model.WireGuardPeer
	facts     map[string]*aliasFacts
	peerCache map[string]*peerFacts
}

func newConfigCache(cfg *model.Config) *configCache {
	if cfg == nil {
		return &configCache{}
	}
	web, ssh := managementPorts(cfg)
	aliases := make(map[string]*model.Alias, len(cfg.Aliases))
	for i := range cfg.Aliases {
		if _, dup := aliases[cfg.Aliases[i].Name]; !dup {
			aliases[cfg.Aliases[i].Name] = &cfg.Aliases[i]
		}
	}
	zones := make(map[string]*model.Zone, len(cfg.Zones))
	for i := range cfg.Zones {
		if _, dup := zones[cfg.Zones[i].Name]; !dup {
			zones[cfg.Zones[i].Name] = &cfg.Zones[i]
		}
	}
	peers := map[string]*model.WireGuardPeer{}
	for i := range cfg.Interfaces {
		in := &cfg.Interfaces[i]
		if in.WireGuard == nil {
			continue
		}
		for j := range in.WireGuard.Peers {
			p := &in.WireGuard.Peers[j]
			ref := model.PeerRef(in.Name, p.Name)
			if _, dup := peers[ref]; !dup {
				peers[ref] = p
			}
		}
	}
	return &configCache{
		cfg:       cfg,
		routers:   routerAddrs(cfg),
		webPort:   web,
		sshPort:   ssh,
		aliases:   aliases,
		zones:     zones,
		peers:     peers,
		facts:     map[string]*aliasFacts{},
		peerCache: map[string]*peerFacts{},
	}
}

func (c *configCache) peerHasAllowed(ref string) bool {
	p := c.peers[ref]
	return p != nil && len(p.AllowedIPs) > 0
}

func (c *configCache) peerAddrFacts(ref string) (*peerFacts, bool) {
	p := c.peers[ref]
	if p == nil {
		return nil, false
	}
	f := c.peerCache[ref]
	if f == nil {
		f = &peerFacts{
			hasAllowed: len(p.AllowedIPs) > 0,
			mapped:     len(p.Theirs) > 0,
		}
		c.peerCache[ref] = f
	}
	if !f.addrDone {
		f.addrDone = true
		if f.hasAllowed {
			f.has4, f.has6, f.zero4, f.zero6 = addrFlags(p.AllowedIPs)
		}
	}
	return f, true
}

func (c *configCache) aliasEntry(name string) *aliasFacts {
	f := c.facts[name]
	if f == nil {
		f = &aliasFacts{}
		c.facts[name] = f
	}
	return f
}

func (c *configCache) isFetched(a *model.Alias) bool {
	f := c.aliasEntry(a.Name)
	if !f.fetchedDone {
		f.fetchedDone = true
		f.fetched = a.Fetched()
	}
	return f.fetched
}

func (c *configCache) addrFacts(a *model.Alias) *aliasFacts {
	f := c.aliasEntry(a.Name)
	if f.addrDone {
		return f
	}
	f.addrDone = true
	written := a.Entries
	if c.isFetched(a) {
		written = a.Written()
		if a.Type.HoldsAddresses() && !a.Keyed() {
			_, _, f.zero4, f.zero6 = addrFlags(written)
		}
	} else {
		f.has4, f.has6, f.zero4, f.zero6 = addrFlags(a.Entries)
	}
	f.namesRouter = slices.ContainsFunc(written, func(s string) bool {
		return entryNamesRouter(s, c.routers)
	})
	return f
}

func (c *configCache) portFacts(a *model.Alias) *aliasFacts {
	f := c.aliasEntry(a.Name)
	if f.portsDone {
		return f
	}
	f.portsDone = true
	if a.Type == model.AliasPorts {
		if !c.isFetched(a) {
			f.holdsWeb, f.holdsSSH = holdsWebSSH(a.Entries, c.webPort, c.sshPort)
			f.writtenWeb, f.writtenSSH = f.holdsWeb, f.holdsSSH
		} else {
			f.writtenWeb, f.writtenSSH = holdsWebSSH(a.Written(), c.webPort, c.sshPort)
		}
	}
	return f
}

func (c *configCache) anyEndpoint(e model.Endpoint) (v4, v6 bool) {
	if e.Self {
		return false, false
	}
	if e.Alias != "" {
		a := c.aliases[e.Alias]
		if a == nil || !a.Type.HoldsAddresses() {
			return false, false
		}
		if c.isFetched(a) {
			if e.NotAddresses || a.Keyed() {
				return false, false
			}
			f := c.addrFacts(a)
			return f.zero4, f.zero6
		}
		f := c.addrFacts(a)
		if e.NotAddresses {
			return !f.has4, !f.has6
		}
		return f.zero4, f.zero6
	}
	if e.Peer != "" {
		f, ok := c.peerAddrFacts(e.Peer)
		if !ok || !f.hasAllowed || f.mapped {
			return false, false
		}
		if e.NotAddresses {
			if !f.has4 && !f.has6 {
				return false, false
			}
			return !f.has4, !f.has6
		}
		return f.zero4, f.zero6
	}
	return AnyEndpoint(c.cfg, nil, e)
}

func (c *configCache) namesRouter(d model.Endpoint) bool {
	if d.Self {
		return !d.NotAddresses
	}
	if d.NotAddresses {
		return false
	}
	if slices.ContainsFunc(d.Addresses, func(s string) bool { return entryNamesRouter(s, c.routers) }) {
		return true
	}
	if d.Alias != "" {
		if a := c.aliases[d.Alias]; a != nil {
			return c.addrFacts(a).namesRouter
		}
	}
	return false
}

func (c *configCache) coversRouter(d model.Endpoint) bool {
	any4, any6 := c.anyEndpoint(d)
	switch {
	case d.Self:
		return !d.NotAddresses
	case d.NotAddresses, any4, any6:
		return true
	}
	if a := c.aliases[d.Alias]; a != nil && c.isFetched(a) {
		return true
	}
	return c.namesRouter(d)
}

func (c *configCache) coversManagement(r *model.Rule) bool {
	if r.DestZone != "" || !tcpCarrying(r.Protocol) || !c.coversRouter(r.Destination) {
		return false
	}
	if name := r.Destination.PortAlias; name != "" {
		if a := c.aliases[name]; a != nil && a.Type == model.AliasPorts && a.Entries == nil {
			return true
		}
	}
	web, ssh := c.acceptPorts(r)
	return web || ssh
}

func (c *configCache) checkRule(r *model.Rule) RuleHits {
	var h RuleHits
	z := c.zones[r.Zone]
	if r.Action == model.ActionAccept {
		h.OpensWAN = z != nil && z.External
		sv4, sv6 := c.anyEndpoint(r.Source)
		dv4, dv6 := c.anyEndpoint(r.Destination)
		h.AnyToAny = r.DestZone == "" && ((sv4 && dv4) || (sv6 && dv6))
	}
	h.RouterItself = r.DestZone == "" && c.namesRouter(r.Destination)
	h.MayLockOut = r.Action != model.ActionAccept && (z != nil && z.AntiLockout.Enabled || c.coversManagement(r))
	return h
}

// acceptPorts reports which management ports r's destination ports reach, read
// as the renderer reads them: an empty or nil-entry written ports alias matches
// no port (or every port when inverted), while a fetched, missing or other-type
// alias reads as every port. Whether the destination is the router is not asked
// here. Unlike coversManagement, nil entries on a written ports alias are not
// treated as unreadable.
func (c *configCache) acceptPorts(r *model.Rule) (web, ssh bool) {
	if r.DestZone != "" || !tcpCarrying(r.Protocol) {
		return false, false
	}
	d := r.Destination
	switch {
	case d.PortAlias != "":
		if c.unreadablePorts(d.PortAlias) {
			return true, true
		}
		f := c.portFacts(c.aliases[d.PortAlias])
		return f.holdsWeb != d.NotPorts, f.holdsSSH != d.NotPorts
	case len(d.Ports) > 0:
		w, s := holdsWebSSH(d.Ports, c.webPort, c.sshPort)
		return w != d.NotPorts, s != d.NotPorts
	}
	return true, true
}

func (c *configCache) writtenHolds(d *model.Rule, web, ssh bool) bool {
	a := c.aliases[d.Destination.PortAlias]
	if a == nil || a.Type != model.AliasPorts || d.Destination.NotPorts {
		return false
	}
	f := c.portFacts(a)
	return (!web || f.writtenWeb) && (!ssh || f.writtenSSH)
}

func (c *configCache) unreadablePorts(name string) bool {
	a := c.aliases[name]
	return a == nil || a.Type != model.AliasPorts || c.isFetched(a)
}

func (c *configCache) liveFamilies(r *model.Rule) (v4, v6 bool) {
	sv4, sv6 := c.endpointFamilies(r.Source)
	dv4, dv6 := c.endpointFamilies(r.Destination)
	return sv4 && dv4, sv6 && dv6
}

func (c *configCache) endpointFamilies(e model.Endpoint) (v4, v6 bool) {
	if e.Peer != "" {
		if !c.peerHasAllowed(e.Peer) {
			return false, false
		}
		if e.NotAddresses {
			return true, true
		}
		f, _ := c.peerAddrFacts(e.Peer)
		return f.has4, f.has6
	}
	if !e.Self && !e.NotAddresses && e.Alias != "" {
		a := c.aliases[e.Alias]
		if a == nil || c.isFetched(a) {
			return true, true
		}
		f := c.addrFacts(a)
		return f.has4, f.has6
	}
	return endpointFamilies(c.cfg, nil, e)
}

type weakenedKey struct {
	name     string
	inverted bool
}

// pairCache memoises per-alias and per-peer comparisons between saved and draft
// for one DraftRisks call.
type pairCache struct {
	saved, draft *configCache
	changed      map[string]bool
	weakened     map[weakenedKey]bool
	peerDiff     map[string]bool
}

func newPairCache(saved, draft *configCache) *pairCache {
	return &pairCache{
		saved:    saved,
		draft:    draft,
		changed:  map[string]bool{},
		weakened: map[weakenedKey]bool{},
		peerDiff: map[string]bool{},
	}
}

func (p *pairCache) aliasChanged(name string) bool {
	if v, ok := p.changed[name]; ok {
		return v
	}
	was, now := p.saved.aliases[name], p.draft.aliases[name]
	var v bool
	if was == nil || now == nil {
		v = was != now
	} else {
		v = was.Type != now.Type || !slices.Equal(was.Entries, now.Entries)
	}
	p.changed[name] = v
	return v
}

func (p *pairCache) namesChangedAlias(ends ...model.Endpoint) bool {
	for _, e := range ends {
		for _, name := range []string{e.Alias, e.PortAlias} {
			if name != "" && p.aliasChanged(name) {
				return true
			}
		}
	}
	return false
}

func (p *pairCache) aliasWeakened(name string, inverted bool) bool {
	key := weakenedKey{name: name, inverted: inverted}
	if v, ok := p.weakened[key]; ok {
		return v
	}
	v := aliasWeakened(p.saved.cfg, p.draft.cfg, name, inverted)
	p.weakened[key] = v
	return v
}

func (p *pairCache) peerChanged(ref string) bool {
	if v, ok := p.peerDiff[ref]; ok {
		return v
	}
	was, okWas := p.saved.peers[ref]
	now, okNow := p.draft.peers[ref]
	v := okWas != okNow || okWas && (!slices.Equal(was.AllowedIPs, now.AllowedIPs) || !same(was.Theirs, now.Theirs))
	p.peerDiff[ref] = v
	return v
}

func (p *pairCache) namesChangedPeer(ends ...model.Endpoint) bool {
	for _, e := range ends {
		if e.Peer != "" && p.peerChanged(e.Peer) {
			return true
		}
	}
	return false
}

func (p *pairCache) referencesChanged(r *model.Rule) bool {
	return p.namesChangedAlias(r.Source, r.Destination) ||
		r.Schedule != "" && scheduleChanged(p.saved.cfg, p.draft.cfg, r.Schedule) ||
		p.namesChangedPeer(r.Source, r.Destination)
}

func (p *pairCache) blockReferencesWeakened(b *model.Rule) bool {
	for _, e := range []struct {
		name     string
		inverted bool
	}{
		{b.Source.Alias, b.Source.NotAddresses}, {b.Source.PortAlias, b.Source.NotPorts},
		{b.Destination.Alias, b.Destination.NotAddresses}, {b.Destination.PortAlias, b.Destination.NotPorts},
	} {
		if e.name != "" && p.aliasWeakened(e.name, e.inverted) {
			return true
		}
	}
	return b.Schedule != "" && scheduleChanged(p.saved.cfg, p.draft.cfg, b.Schedule) ||
		p.namesChangedPeer(b.Source, b.Destination)
}

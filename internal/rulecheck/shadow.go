package rulecheck

import (
	"net/netip"
	"slices"

	"ostiole/internal/model"
)

type addrKind uint8

const (
	addrOpen addrKind = iota
	addrLiteral
	addrOpaque
)

type portsKind uint8

const (
	portsAny portsKind = iota
	portsLiteral
	portsOpaque
)

type compiledAlias struct {
	typ          model.AliasType
	fetched      bool
	emptyWritten bool
	v4, v6       []netip.Prefix
	v4Set, v6Set prefixSet
	unreadable   bool
	ports        []model.PortRange
	portsBad     bool
}

type compiledAliases struct {
	cache  *configCache
	byName map[string]compiledAlias
}

type compiledAddr struct {
	kind         addrKind
	self         bool
	not          bool
	alias        string
	hasAddrs     bool
	v4, v6       []netip.Prefix
	v4Set, v6Set prefixSet
	live4        bool
	live6        bool
}

type compiledPorts struct {
	kind   portsKind
	not    bool
	alias  string
	ranges []model.PortRange
}

type compiledRule struct {
	rule     *model.Rule
	src, dst compiledAddr
	srcPorts compiledPorts
	dstPorts compiledPorts
	live4    bool
	live6    bool
}

// compileAliases prepares the shadow-proof alias sets and the shared
// configCache for one Review call.
func compileAliases(cfg *model.Config) *compiledAliases {
	cache := newConfigCache(cfg)
	byName := make(map[string]compiledAlias, len(cfg.Aliases))
	for i := range cfg.Aliases {
		a := cfg.Aliases[i]
		if _, dup := byName[a.Name]; dup {
			continue
		}
		fetched := cache.isFetched(&cfg.Aliases[i])
		ca := compiledAlias{
			typ:          a.Type,
			fetched:      fetched,
			emptyWritten: !fetched && len(a.Entries) == 0,
		}
		switch a.Type {
		case model.AliasHosts:
			ca.v4, ca.v6, ca.unreadable = parsePrefixes(a.Entries)
			if !ca.fetched && !ca.unreadable {
				ca.v4Set = makePrefixSet(ca.v4)
				ca.v6Set = makePrefixSet(ca.v6)
			}
		case model.AliasPorts:
			if !ca.fetched && len(a.Entries) > 0 {
				var ok bool
				ca.ports, ok = parsePortRanges(a.Entries)
				ca.portsBad = !ok
			}
		}
		byName[a.Name] = ca
	}
	return &compiledAliases{cache: cache, byName: byName}
}

// hasUnreadableAddr reports whether e holds an address the shadowing proof
// refuses to read, checking only e.Addresses and the entries of a hosts alias
// e names. GeoIP, ASN and ports aliases are never tested.
func hasUnreadableAddr(aliases *compiledAliases, e model.Endpoint) bool {
	if e.Self {
		return false
	}
	if e.Alias != "" {
		ca, ok := aliases.byName[e.Alias]
		return ok && ca.typ == model.AliasHosts && ca.unreadable
	}
	if e.Peer != "" {
		return false
	}
	for _, s := range e.Addresses {
		if !model.IsURLEntry(s) && isUnreadableAddr(s) {
			return true
		}
	}
	return false
}

// compileRule classifies r for the shadowing proof. A non-empty skip reason
// leaves r out of every pair as both A and B.
func compileRule(cfg *model.Config, aliases *compiledAliases, r *model.Rule) (compiledRule, string) {
	if !r.Enabled {
		return compiledRule{}, SkipDisabled
	}
	if hasUnreadableAddr(aliases, r.Source) || hasUnreadableAddr(aliases, r.Destination) {
		return compiledRule{}, SkipUnreadableAddr
	}
	if r.Schedule != "" {
		if _, ok := cfg.Schedule(r.Schedule); !ok {
			return compiledRule{}, SkipMatchesNothing
		}
	}
	if r.DestZone != "" && len(cfg.ZoneInterfaces(r.DestZone)) == 0 {
		return compiledRule{}, SkipMatchesNothing
	}

	srcPorts, skip := compilePorts(aliases, r.Source)
	if skip != "" {
		return compiledRule{}, skip
	}
	dstPorts, skip := compilePorts(aliases, r.Destination)
	if skip != "" {
		return compiledRule{}, skip
	}

	src, srcSkip := compileAddr(aliases, r.Source)
	dst, dstSkip := compileAddr(aliases, r.Destination)
	for _, s := range []string{srcSkip, dstSkip} {
		if s == SkipUnreadableAddr || s == SkipMatchesNothing {
			return compiledRule{}, s
		}
	}
	for _, s := range []string{srcSkip, dstSkip} {
		if s != "" {
			return compiledRule{}, s
		}
	}

	live4 := src.live4 && dst.live4
	live6 := src.live6 && dst.live6
	if !live4 && !live6 {
		return compiledRule{}, SkipMatchesNothing
	}

	if r.Gateway != "" {
		return compiledRule{}, SkipGateway
	}
	return compiledRule{
		rule:     r,
		src:      src,
		dst:      dst,
		srcPorts: srcPorts,
		dstPorts: dstPorts,
		live4:    live4,
		live6:    live6,
	}, ""
}

func compileAddr(aliases *compiledAliases, e model.Endpoint) (compiledAddr, string) {
	if e.Self {
		return compiledAddr{kind: addrOpaque, self: true, not: e.NotAddresses, live4: true, live6: true}, ""
	}
	if e.Alias != "" {
		ca, ok := aliases.byName[e.Alias]
		if !ok || !ca.typ.HoldsAddresses() {
			return compiledAddr{}, SkipUnreadableAddr
		}
		if ca.typ == model.AliasHosts {
			if ca.emptyWritten {
				if !e.NotAddresses {
					return compiledAddr{}, SkipMatchesNothing
				}
				// An inverted empty written hosts alias matches every address
				// in the renderer, but the proof keeps it opaque (passes only
				// as "the same").
				return compiledAddr{kind: addrOpaque, not: true, alias: e.Alias, live4: true, live6: true}, ""
			}
			if !ca.fetched && !e.NotAddresses {
				return compiledAddr{
					kind:  addrLiteral,
					alias: e.Alias,
					v4:    ca.v4,
					v6:    ca.v6,
					v4Set: ca.v4Set,
					v6Set: ca.v6Set,
					live4: len(ca.v4) > 0,
					live6: len(ca.v6) > 0,
				}, ""
			}
		}
		return compiledAddr{kind: addrOpaque, not: e.NotAddresses, alias: e.Alias, live4: true, live6: true}, ""
	}
	if e.Peer != "" {
		if !aliases.cache.peerHasAllowed(e.Peer) {
			return compiledAddr{}, SkipMatchesNothing
		}
		return compiledAddr{}, SkipPeer
	}
	if len(e.Addresses) == 0 {
		if e.NotAddresses {
			return compiledAddr{kind: addrOpaque, not: true, live4: true, live6: true}, ""
		}
		return compiledAddr{kind: addrOpen, live4: true, live6: true}, ""
	}
	v4, v6, unreadable := parsePrefixes(e.Addresses)
	if unreadable {
		return compiledAddr{}, SkipUnreadableAddr
	}
	if e.NotAddresses {
		return compiledAddr{
			kind:     addrOpaque,
			not:      true,
			hasAddrs: true,
			v4:       v4,
			v6:       v6,
			live4:    true,
			live6:    true,
		}, ""
	}
	return compiledAddr{
		kind:     addrLiteral,
		hasAddrs: true,
		v4:       v4,
		v6:       v6,
		v4Set:    makePrefixSet(v4),
		v6Set:    makePrefixSet(v6),
		live4:    len(v4) > 0,
		live6:    len(v6) > 0,
	}, ""
}

func compilePorts(aliases *compiledAliases, e model.Endpoint) (compiledPorts, string) {
	if e.PortAlias != "" {
		ca, ok := aliases.byName[e.PortAlias]
		if !ok || ca.typ != model.AliasPorts || ca.portsBad {
			return compiledPorts{}, SkipUnreadablePorts
		}
		if ca.emptyWritten {
			if !e.NotPorts {
				return compiledPorts{}, SkipMatchesNothing
			}
			return compiledPorts{kind: portsOpaque, not: true, alias: e.PortAlias}, ""
		}
		if ca.fetched || e.NotPorts {
			return compiledPorts{kind: portsOpaque, not: e.NotPorts, alias: e.PortAlias}, ""
		}
		return compiledPorts{kind: portsLiteral, alias: e.PortAlias, ranges: ca.ports}, ""
	}
	if len(e.Ports) == 0 {
		return compiledPorts{kind: portsAny}, ""
	}
	ranges, ok := parsePortRanges(e.Ports)
	if !ok {
		return compiledPorts{}, SkipUnreadablePorts
	}
	if e.NotPorts {
		return compiledPorts{kind: portsOpaque, not: true, ranges: ranges}, ""
	}
	return compiledPorts{kind: portsLiteral, ranges: ranges}, ""
}

type addrCacheKey struct {
	a, b string
	fam  uint8
}

type portsCacheKey struct {
	a, b string
}

// shadowCache memoises containment between pairs of aliases for one Review call.
type shadowCache struct {
	addr  map[addrCacheKey]bool
	ports map[portsCacheKey]bool
}

func (c *shadowCache) putAddr(key addrCacheKey, v bool) {
	if c.addr == nil {
		c.addr = map[addrCacheKey]bool{}
	}
	c.addr[key] = v
}

func (c *shadowCache) putPorts(key portsCacheKey, v bool) {
	if c.ports == nil {
		c.ports = map[portsCacheKey]bool{}
	}
	c.ports[key] = v
}

// shadows reports whether earlier rule a proves later rule b is never reached.
// Both rules must have passed compileRule and share a Zone. Set lookups and
// port binary searches increment *lookups; memo hits do not. Crossing
// maxLookups stops immediately with exhausted = true.
func shadows(cache *shadowCache, a, b compiledRule, lookups *int, maxLookups int) (covered, exhausted bool) {
	if a.rule.Zone != b.rule.Zone || a.rule.DestZone != b.rule.DestZone {
		return false, false
	}
	if a.rule.Schedule != "" || a.rule.Limit != nil {
		return false, false
	}
	if !protoCovers(a.rule.Protocol, b.rule.Protocol) {
		return false, false
	}
	if a.src.self != b.src.self || (a.src.self && a.src.not != b.src.not) {
		return false, false
	}
	if a.dst.self != b.dst.self || (a.dst.self && a.dst.not != b.dst.not) {
		return false, false
	}
	ok, exh := portsCovers(cache, a.srcPorts, b.srcPorts, lookups, maxLookups)
	if exh || !ok {
		return false, exh
	}
	ok, exh = portsCovers(cache, a.dstPorts, b.dstPorts, lookups, maxLookups)
	if exh || !ok {
		return false, exh
	}
	if !a.src.self {
		ok, exh = addrCovers(cache, a.src, b.src, b.live4, b.live6, lookups, maxLookups)
		if exh || !ok {
			return false, exh
		}
	}
	if !a.dst.self {
		ok, exh = addrCovers(cache, a.dst, b.dst, b.live4, b.live6, lookups, maxLookups)
		if exh || !ok {
			return false, exh
		}
	}
	return true, false
}

func protoCovers(a, b model.Protocol) bool {
	if a == model.ProtocolAny || a == b {
		return true
	}
	return a == model.ProtocolTCPUDP && (b == model.ProtocolTCP || b == model.ProtocolUDP)
}

func addrCovers(cache *shadowCache, a, b compiledAddr, live4, live6 bool, lookups *int, maxLookups int) (covered, exhausted bool) {
	if a.kind == addrOpen {
		return true, false
	}
	if sameAddr(a, b) {
		return true, false
	}
	if a.kind == addrLiteral && b.kind == addrLiteral {
		var key addrCacheKey
		memo := cache != nil && a.alias != "" && b.alias != ""
		if memo {
			var fam uint8
			if live4 {
				fam |= 1
			}
			if live6 {
				fam |= 2
			}
			key = addrCacheKey{a: a.alias, b: b.alias, fam: fam}
			if res, ok := cache.addr[key]; ok {
				return res, false
			}
		}
		if live4 {
			ok, exh := prefixesCovered(a.v4Set, b.v4, lookups, maxLookups)
			if exh {
				return false, true
			}
			if !ok {
				if memo {
					cache.putAddr(key, false)
				}
				return false, false
			}
		}
		if live6 {
			ok, exh := prefixesCovered(a.v6Set, b.v6, lookups, maxLookups)
			if exh {
				return false, true
			}
			if !ok {
				if memo {
					cache.putAddr(key, false)
				}
				return false, false
			}
		}
		if memo {
			cache.putAddr(key, true)
		}
		return true, false
	}
	return false, false
}

func sameAddr(a, b compiledAddr) bool {
	if a.not != b.not {
		return false
	}
	if a.alias != "" || b.alias != "" {
		return a.alias != "" && a.alias == b.alias
	}
	if a.hasAddrs && b.hasAddrs {
		return slices.Equal(a.v4, b.v4) && slices.Equal(a.v6, b.v6)
	}
	return false
}

func portsCovers(cache *shadowCache, a, b compiledPorts, lookups *int, maxLookups int) (covered, exhausted bool) {
	if a.kind == portsAny {
		return true, false
	}
	if samePorts(a, b) {
		return true, false
	}
	if !a.not && !b.not && a.kind == portsLiteral && b.kind == portsLiteral {
		var key portsCacheKey
		memo := cache != nil && a.alias != "" && b.alias != ""
		if memo {
			key = portsCacheKey{a: a.alias, b: b.alias}
			if res, ok := cache.ports[key]; ok {
				return res, false
			}
		}
		res, exh := portRangesCovered(a.ranges, b.ranges, lookups, maxLookups)
		if exh {
			return false, true
		}
		if memo {
			cache.putPorts(key, res)
		}
		return res, false
	}
	return false, false
}

func samePorts(a, b compiledPorts) bool {
	if a.not != b.not {
		return false
	}
	if a.alias != "" || b.alias != "" {
		return a.alias != "" && a.alias == b.alias
	}
	if len(a.ranges) > 0 && len(b.ranges) > 0 {
		return slices.Equal(a.ranges, b.ranges)
	}
	return false
}

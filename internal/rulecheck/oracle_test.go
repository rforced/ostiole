package rulecheck

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"ostiole/internal/model"
)

// packet is one concrete traffic sample in the oracle's packet universe.
type packet struct {
	fam     int
	proto   model.Protocol // tcp, udp, icmp, or "" (other protocol, matched by ProtocolAny)
	srcIP   netip.Addr
	dstIP   netip.Addr
	dstSelf bool
	srcPort uint16
	dstPort uint16
}

// oracleEnv assigns concrete runtime membership sets and gate states to
// fetched/keyed aliases so the oracle can evaluate opaque rules faithfully.
type oracleEnv struct {
	addrSet  map[string][]netip.Prefix
	portSet  map[string][]model.PortRange
	gateOpen map[string]bool
}

type oracleEnd struct {
	self       bool
	notAddr    bool
	unbounded  bool
	prefixes   []netip.Prefix
	live4      bool
	live6      bool
	notPorts   bool
	portsAny   bool
	portsEmpty bool
	ports      []model.PortRange
}

type oracleRule struct {
	active bool
	proto  model.Protocol
	src    oracleEnd
	dst    oracleEnd
}

// compileOracleRule compiles a generated rule for the packet evaluator.
// Schedule, Limit, DestZone, Gateway and Peer are not modelled here. They are
// covered by the tables in shadow_test.go. Any rule carrying one fails the
// test immediately instead of being evaluated inaccurately.
func compileOracleRule(t *testing.T, cfg *model.Config, env oracleEnv, r *model.Rule) oracleRule {
	t.Helper()
	if r.Schedule != "" || r.Limit != nil || r.DestZone != "" || r.Gateway != "" || r.Source.Peer != "" || r.Destination.Peer != "" {
		t.Fatalf("oracle evaluator does not support Schedule, Limit, DestZone, Gateway or Peer: %+v", r)
	}
	if !r.Enabled {
		return oracleRule{}
	}
	if !evalGate(cfg, env, r.Source) || !evalGate(cfg, env, r.Destination) {
		return oracleRule{}
	}
	if isEmptyWrittenPortAlias(cfg, r.Source) || isEmptyWrittenPortAlias(cfg, r.Destination) {
		return oracleRule{}
	}
	return oracleRule{
		active: true,
		proto:  r.Protocol,
		src:    compileOracleEnd(cfg, env, r.Source),
		dst:    compileOracleEnd(cfg, env, r.Destination),
	}
}

func compileOracleEnd(cfg *model.Config, env oracleEnv, e model.Endpoint) oracleEnd {
	oe := oracleEnd{self: e.Self, notAddr: e.NotAddresses, notPorts: e.NotPorts}
	switch {
	case e.Self:
		oe.live4, oe.live6 = true, true
	case e.Alias != "":
		if a, ok := cfg.Alias(e.Alias); ok {
			if a.Fetched() {
				oe.live4, oe.live6 = true, true
				oe.prefixes = env.addrSet[a.Name]
			} else {
				for _, s := range a.Entries {
					if p, err := model.ParseAddress(s); err == nil {
						oe.prefixes = append(oe.prefixes, p)
						if p.Addr().Is4() {
							oe.live4 = true
						} else {
							oe.live6 = true
						}
					}
				}
				if e.NotAddresses {
					oe.live4, oe.live6 = true, true
				}
			}
		}
	case len(e.Addresses) == 0:
		oe.unbounded = true
		oe.live4, oe.live6 = true, true
	default:
		for _, s := range e.Addresses {
			if p, err := model.ParseAddress(s); err == nil {
				oe.prefixes = append(oe.prefixes, p)
				if p.Addr().Is4() {
					oe.live4 = true
				} else {
					oe.live6 = true
				}
			}
		}
		if e.NotAddresses && (oe.live4 || oe.live6) {
			oe.live4, oe.live6 = true, true
		}
	}

	switch {
	case e.PortAlias != "":
		if a, ok := cfg.Alias(e.PortAlias); ok {
			switch {
			case a.Fetched():
				oe.ports = env.portSet[a.Name]
			case len(a.Entries) == 0:
				oe.portsEmpty = true
			default:
				for _, s := range a.Entries {
					if pr, err := model.ParsePortRange(s); err == nil {
						oe.ports = append(oe.ports, pr)
					}
				}
			}
		}
	case len(e.Ports) == 0:
		oe.portsAny = true
	default:
		for _, s := range e.Ports {
			if pr, err := model.ParsePortRange(s); err == nil {
				oe.ports = append(oe.ports, pr)
			}
		}
	}
	return oe
}

func (r oracleRule) matches(p packet) bool {
	if !r.active || !evalProto(r.proto, p.proto) {
		return false
	}
	// Renderer rule: a rule matches a packet only in a family both ends can match.
	if p.fam == 4 && (!r.src.live4 || !r.dst.live4) {
		return false
	}
	if p.fam == 6 && (!r.src.live6 || !r.dst.live6) {
		return false
	}
	if !r.src.matchAddr(p.srcIP, false) || !r.dst.matchAddr(p.dstIP, p.dstSelf) {
		return false
	}
	if r.proto == model.ProtocolTCP || r.proto == model.ProtocolUDP || r.proto == model.ProtocolTCPUDP {
		if !r.src.matchPort(p.srcPort) || !r.dst.matchPort(p.dstPort) {
			return false
		}
	}
	return true
}

func (e oracleEnd) matchAddr(ip netip.Addr, isLocal bool) bool {
	if e.self {
		return isLocal != e.notAddr
	}
	if e.unbounded {
		return true
	}
	fam4 := ip.Is4()
	hasFam := false
	matched := false
	for _, p := range e.prefixes {
		if p.Addr().Is4() != fam4 {
			continue
		}
		hasFam = true
		if p.Contains(ip) {
			matched = true
		}
	}
	if e.notAddr {
		if !hasFam {
			return true
		}
		return !matched
	}
	return matched
}

func (e oracleEnd) matchPort(port uint16) bool {
	if e.portsAny {
		return true
	}
	if e.portsEmpty {
		return e.notPorts
	}
	matched := slices.ContainsFunc(e.ports, func(pr model.PortRange) bool {
		return pr.Lo <= port && port <= pr.Hi
	})
	return matched != e.notPorts
}

func evalProto(ruleProto, pktProto model.Protocol) bool {
	switch ruleProto {
	case model.ProtocolAny:
		return true
	case model.ProtocolTCPUDP:
		return pktProto == model.ProtocolTCP || pktProto == model.ProtocolUDP
	default:
		return ruleProto == pktProto
	}
}

func evalGate(cfg *model.Config, env oracleEnv, e model.Endpoint) bool {
	if e.Alias != "" && e.NotAddresses && !e.Self {
		if a, ok := cfg.Alias(e.Alias); ok && a.Fetched() && !env.gateOpen[a.Name] {
			return false
		}
	}
	if e.PortAlias != "" && e.NotPorts {
		if a, ok := cfg.Alias(e.PortAlias); ok && a.Fetched() && !env.gateOpen[a.Name] {
			return false
		}
	}
	return true
}

func isEmptyWrittenPortAlias(cfg *model.Config, e model.Endpoint) bool {
	if e.PortAlias == "" || e.NotPorts {
		return false
	}
	a, ok := cfg.Alias(e.PortAlias)
	return ok && !a.Fetched() && len(a.Entries) == 0
}

// buildUniverse constructs a small packet universe tailored to the pair (a, b):
// for each prefix its first, last and neighbouring addresses; for each port
// range its ends and neighbours; uncovered addresses and ports of each family;
// router addresses for self; and each protocol.
func buildUniverse(cfg *model.Config, env oracleEnv, a, b *model.Rule) (v4s, v6s []netip.Addr, ports []uint16) {
	addAddr := func(ip netip.Addr) {
		if !ip.IsValid() || ip.Zone() != "" {
			return
		}
		if ip.Is4() {
			if !slices.Contains(v4s, ip) {
				v4s = append(v4s, ip)
			}
		} else if !slices.Contains(v6s, ip) {
			v6s = append(v6s, ip)
		}
	}
	addPrefix := func(p netip.Prefix) {
		first := p.Masked().Addr()
		last := lastAddr(p)
		addAddr(first)
		addAddr(last)
		if prev := first.Prev(); prev.IsValid() && prev.Is4() == first.Is4() {
			addAddr(prev)
		}
		if next := last.Next(); next.IsValid() && next.Is4() == last.Is4() {
			addAddr(next)
		}
	}
	addPort := func(port uint16) {
		if !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	collectEnd := func(e model.Endpoint) {
		for _, s := range e.Addresses {
			if p, err := model.ParseAddress(s); err == nil {
				addPrefix(p)
			}
		}
		if e.Alias != "" {
			if al, ok := cfg.Alias(e.Alias); ok {
				if al.Fetched() {
					for _, p := range env.addrSet[al.Name] {
						addPrefix(p)
					}
				} else {
					for _, s := range al.Entries {
						if p, err := model.ParseAddress(s); err == nil {
							addPrefix(p)
						}
					}
				}
			}
		}
		for _, s := range e.Ports {
			if pr, err := model.ParsePortRange(s); err == nil {
				addPort(pr.Lo)
				addPort(pr.Hi)
				if pr.Lo > 0 {
					addPort(pr.Lo - 1)
				}
				if pr.Hi < 65535 {
					addPort(pr.Hi + 1)
				}
			}
		}
		if e.PortAlias != "" {
			if al, ok := cfg.Alias(e.PortAlias); ok {
				var rs []model.PortRange
				if al.Fetched() {
					rs = env.portSet[al.Name]
				} else {
					for _, s := range al.Entries {
						if pr, err := model.ParsePortRange(s); err == nil {
							rs = append(rs, pr)
						}
					}
				}
				for _, pr := range rs {
					addPort(pr.Lo)
					addPort(pr.Hi)
					if pr.Lo > 0 {
						addPort(pr.Lo - 1)
					}
					if pr.Hi < 65535 {
						addPort(pr.Hi + 1)
					}
				}
			}
		}
	}

	collectEnd(a.Source)
	collectEnd(a.Destination)
	collectEnd(b.Source)
	collectEnd(b.Destination)

	// Router addresses and one uncovered address of each family.
	addAddr(netip.MustParseAddr("192.0.2.1"))
	addAddr(netip.MustParseAddr("2001:db8::1"))
	addAddr(netip.MustParseAddr("203.0.113.251"))
	addAddr(netip.MustParseAddr("2001:db8:ffff::1"))
	// Port 0 (for 1-65535 vs unconstrained) and an uncovered port.
	addPort(0)
	addPort(54321)
	return v4s, v6s, ports
}

func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	if p.Addr().Is4() {
		b := p.Addr().As4()
		hostBits := 32 - p.Bits()
		for i := range hostBits {
			bit := 31 - i
			b[bit/8] |= 1 << (7 - bit%8)
		}
		return netip.AddrFrom4(b)
	}
	b := p.Addr().As16()
	hostBits := 128 - p.Bits()
	for i := range hostBits {
		bit := 127 - i
		b[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom16(b)
}

func TestShadowOracleGeneratedPairs(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(20261214, 42))

	baseCfg := base()
	baseCfg.Aliases = []model.Alias{
		hostsAlias("h_v4", "192.0.2.0/24"),
		hostsAlias("h_v4_sub", "192.0.2.10/32"),
		hostsAlias("h_v6", "2001:db8::/32"),
		hostsAlias("h_v6_sub", "2001:db8::10/128"),
		hostsAlias("h_dual", "192.0.2.0/24", "2001:db8::/32"),
		hostsAlias("h_z4", "0.0.0.0/0"),
		hostsAlias("h_z6", "::/0"),
		{Name: "h_empty", Type: model.AliasHosts, Entries: []string{}},
		{Name: "h_fetched", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/a.txt"}},
		hostsAlias("h_mapped", "::ffff:192.0.2.1"),
		{Name: "g_de", Type: model.AliasGeoIP, Entries: []string{"de"}},
		{Name: "a_asn", Type: model.AliasASN, Entries: []string{"AS64500"}},
		portsAlias("p_web", "80", "443"),
		portsAlias("p_http", "80"),
		{Name: "p_empty", Type: model.AliasPorts, Entries: []string{}},
		{Name: "p_fetched", Type: model.AliasPorts, Entries: []string{"https://lists.example.com/p.txt"}},
	}

	env := oracleEnv{
		addrSet: map[string][]netip.Prefix{
			"h_fetched": {netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:2::/48")},
			"g_de":      {netip.MustParsePrefix("198.51.100.10/32")},
			"a_asn":     {netip.MustParsePrefix("203.0.113.0/28")},
		},
		portSet: map[string][]model.PortRange{
			"p_fetched": {{Lo: 8080, Hi: 8090}},
		},
		gateOpen: map[string]bool{
			"h_fetched": true,
			"g_de":      true,
			"a_asn":     false,
			"p_fetched": true,
		},
	}

	addrChoices := func(allowSelf bool) []model.Endpoint {
		out := []model.Endpoint{
			{},
			{Addresses: []string{"0.0.0.0/0"}},
			{Addresses: []string{"::/0"}},
			{Addresses: []string{"0.0.0.0/0", "::/0"}},
			{Addresses: []string{"192.0.2.0/24"}},
			{Addresses: []string{"192.0.2.10"}},
			{Addresses: []string{"192.0.2.0/25", "192.0.2.128/25"}},
			{Addresses: []string{"2001:db8::/32"}},
			{Addresses: []string{"2001:db8::10"}},
			{Addresses: []string{"192.0.2.10", "2001:db8::10"}},
			{Addresses: []string{"::ffff:192.0.2.1"}},
			{Addresses: []string{"192.0.2.0/24"}, NotAddresses: true},
			{Alias: "h_v4"},
			{Alias: "h_v4_sub"},
			{Alias: "h_v6"},
			{Alias: "h_dual"},
			{Alias: "h_z4"},
			{Alias: "h_z6"},
			{Alias: "h_empty"},
			{Alias: "h_empty", NotAddresses: true},
			{Alias: "h_fetched"},
			{Alias: "h_fetched", NotAddresses: true},
			{Alias: "h_mapped"},
			{Alias: "g_de"},
			{Alias: "a_asn", NotAddresses: true},
		}
		if allowSelf {
			out = append(out,
				model.Endpoint{Self: true},
				model.Endpoint{Self: true, NotAddresses: true},
			)
		}
		return out
	}

	portChoices := []struct {
		ports     []string
		portAlias string
		notPorts  bool
	}{
		{},
		{ports: []string{"80"}},
		{ports: []string{"80", "443"}},
		{ports: []string{"80-90"}},
		{ports: []string{"1-65535"}},
		{ports: []string{"80"}, notPorts: true},
		{portAlias: "p_web"},
		{portAlias: "p_http"},
		{portAlias: "p_empty"},
		{portAlias: "p_empty", notPorts: true},
		{portAlias: "p_fetched"},
		{portAlias: "p_fetched", notPorts: true},
	}

	protos := []model.Protocol{model.ProtocolAny, model.ProtocolTCP, model.ProtocolUDP, model.ProtocolTCPUDP, model.ProtocolICMP}
	srcChoices := addrChoices(false)
	dstChoices := addrChoices(true)

	genRule := func(id string) model.Rule {
		proto := protos[rng.IntN(len(protos))]
		r := rule(id, "lan", model.ActionAccept, proto)
		if rng.IntN(2) == 0 {
			r.Action = model.ActionDrop
		}
		r.Source = srcChoices[rng.IntN(len(srcChoices))]
		r.Destination = dstChoices[rng.IntN(len(dstChoices))]
		if proto == model.ProtocolTCP || proto == model.ProtocolUDP || proto == model.ProtocolTCPUDP {
			dp := portChoices[rng.IntN(len(portChoices))]
			r.Destination.Ports, r.Destination.PortAlias, r.Destination.NotPorts = dp.ports, dp.portAlias, dp.notPorts
			if rng.IntN(4) == 0 {
				sp := portChoices[rng.IntN(len(portChoices))]
				r.Source.Ports, r.Source.PortAlias, r.Source.NotPorts = sp.ports, sp.portAlias, sp.notPorts
			}
		}
		return r
	}

	narrowAddr := func(e model.Endpoint, allowSelf bool) model.Endpoint {
		if e.Self || e.NotAddresses {
			return e
		}
		if e.Alias == "" && len(e.Addresses) == 0 {
			// Open A: keep open, or narrow to a literal/alias choice (never Self, since A is not Self).
			c := srcChoices[rng.IntN(len(srcChoices))]
			if allowSelf && rng.IntN(8) == 0 {
				return model.Endpoint{Self: true}
			}
			return c
		}
		switch {
		case e.Alias == "h_v4" || slices.Equal(e.Addresses, []string{"192.0.2.0/24"}):
			opts := []model.Endpoint{
				e,
				{Addresses: []string{"192.0.2.10"}},
				{Alias: "h_v4_sub"},
			}
			return opts[rng.IntN(len(opts))]
		case e.Alias == "h_v6" || slices.Equal(e.Addresses, []string{"2001:db8::/32"}):
			opts := []model.Endpoint{
				e,
				{Addresses: []string{"2001:db8::10"}},
				{Alias: "h_v6_sub"},
			}
			return opts[rng.IntN(len(opts))]
		case e.Alias == "h_z4" || slices.Equal(e.Addresses, []string{"0.0.0.0/0"}):
			opts := []model.Endpoint{
				e,
				{Addresses: []string{"192.0.2.0/24"}},
				{Addresses: []string{"192.0.2.10"}},
				{Alias: "h_v4"},
				{}, // near-miss: open B under /0 A
			}
			return opts[rng.IntN(len(opts))]
		case e.Alias == "h_z6" || slices.Equal(e.Addresses, []string{"::/0"}):
			opts := []model.Endpoint{
				e,
				{Addresses: []string{"2001:db8::/32"}},
				{Addresses: []string{"2001:db8::10"}},
				{Alias: "h_v6"},
				{}, // near-miss: open B under /0 A
			}
			return opts[rng.IntN(len(opts))]
		case slices.Equal(e.Addresses, []string{"0.0.0.0/0", "::/0"}) || e.Alias == "h_dual":
			opts := []model.Endpoint{
				e,
				{Addresses: []string{"192.0.2.10", "2001:db8::10"}},
				{Addresses: []string{"192.0.2.10"}},
				{Addresses: []string{"2001:db8::10"}},
				{}, // near-miss: open B under both /0s
			}
			return opts[rng.IntN(len(opts))]
		}
		return e
	}

	narrowProto := func(p model.Protocol) model.Protocol {
		switch p {
		case model.ProtocolAny:
			return protos[rng.IntN(len(protos))]
		case model.ProtocolTCPUDP:
			opts := []model.Protocol{model.ProtocolTCPUDP, model.ProtocolTCP, model.ProtocolUDP}
			return opts[rng.IntN(len(opts))]
		}
		return p
	}

	narrowPorts := func(e *model.Endpoint, aEnd model.Endpoint) {
		if aEnd.NotPorts {
			e.Ports, e.PortAlias, e.NotPorts = aEnd.Ports, aEnd.PortAlias, aEnd.NotPorts
			return
		}
		if len(aEnd.Ports) == 0 && aEnd.PortAlias == "" {
			dp := portChoices[rng.IntN(len(portChoices))]
			e.Ports, e.PortAlias, e.NotPorts = dp.ports, dp.portAlias, dp.notPorts
			return
		}
		switch {
		case aEnd.PortAlias == "p_web" || slices.Equal(aEnd.Ports, []string{"80", "443"}):
			if rng.IntN(2) == 0 {
				e.Ports, e.PortAlias, e.NotPorts = []string{"80"}, "", false
			} else {
				e.Ports, e.PortAlias, e.NotPorts = nil, "p_http", false
			}
		case slices.Equal(aEnd.Ports, []string{"80-90"}) || slices.Equal(aEnd.Ports, []string{"1-65535"}):
			e.Ports, e.PortAlias, e.NotPorts = []string{"80"}, "", false
		default:
			e.Ports, e.PortAlias, e.NotPorts = aEnd.Ports, aEnd.PortAlias, aEnd.NotPorts
		}
	}

	deriveRule := func(id string, a model.Rule) model.Rule {
		proto := narrowProto(a.Protocol)
		b := rule(id, a.Zone, model.ActionDrop, proto)
		if rng.IntN(2) == 0 {
			b.Action = model.ActionAccept
		}
		b.Source = narrowAddr(a.Source, false)
		b.Destination = narrowAddr(a.Destination, true)
		b.Source.Ports, b.Source.PortAlias, b.Source.NotPorts = nil, "", false
		b.Destination.Ports, b.Destination.PortAlias, b.Destination.NotPorts = nil, "", false
		if proto == model.ProtocolTCP || proto == model.ProtocolUDP || proto == model.ProtocolTCPUDP {
			narrowPorts(&b.Destination, a.Destination)
			if len(a.Source.Ports) > 0 || a.Source.PortAlias != "" {
				narrowPorts(&b.Source, a.Source)
			}
		}
		return b
	}

	const trials = 1200
	claimed := 0
	for i := range trials {
		cfg := *baseCfg
		a := genRule("a")
		var b model.Rule
		if i%2 == 0 {
			b = deriveRule("b", a)
		} else {
			b = genRule("b")
		}
		cfg.Rules = []model.Rule{a, b}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("trial %d generated invalid config: %v\nA=%+v\nB=%+v", i, err, a, b)
		}
		rep, err := Review(t.Context(), &cfg)
		if err != nil {
			t.Fatalf("trial %d: Review: %v", i, err)
		}
		if len(shadowedPairs(rep)) == 0 {
			continue
		}
		claimed++
		oa := compileOracleRule(t, &cfg, env, &a)
		ob := compileOracleRule(t, &cfg, env, &b)
		v4s, v6s, ports := buildUniverse(&cfg, env, &a, &b)
		hasSrcPort := !oa.src.portsAny || !ob.src.portsAny
		hasDstPort := !oa.dst.portsAny || !ob.dst.portsAny
		checkFamily := func(fam int, addrs []netip.Addr) {
			for _, proto := range []model.Protocol{model.ProtocolTCP, model.ProtocolUDP, model.ProtocolICMP, ""} {
				spList, dpList := []uint16{0}, []uint16{0}
				if proto == model.ProtocolTCP || proto == model.ProtocolUDP {
					if hasSrcPort {
						spList = ports
					}
					if hasDstPort {
						dpList = ports
					}
				}
				for _, src := range addrs {
					for _, dst := range addrs {
						for _, dstSelf := range []bool{false, true} {
							for _, sp := range spList {
								for _, dp := range dpList {
									pkt := packet{fam: fam, proto: proto, srcIP: src, dstIP: dst, dstSelf: dstSelf, srcPort: sp, dstPort: dp}
									if ob.matches(pkt) && !oa.matches(pkt) {
										t.Fatalf("trial %d: proof claimed B shadowed by A, but packet %+v matches B and not A\nA=%+v\nB=%+v", i, pkt, a, b)
									}
								}
							}
						}
					}
				}
			}
		}
		checkFamily(4, v4s)
		checkFamily(6, v6s)
	}
	if claimed < 50 {
		t.Fatalf("oracle checked only %d shadowed claims out of %d trials; generator too sparse", claimed, trials)
	}

	// model.ParseAddress refuses zoned addresses, so test them separately
	// without Validate() to confirm Review never claims shadowed on them.
	for i, pair := range [][2]model.Endpoint{
		{{Addresses: []string{"fe80::1%eth0"}}, {Addresses: []string{"fe80::1%eth0"}}},
		{{}, {Addresses: []string{"fe80::1%eth0"}}},
		{{Addresses: []string{"fe80::1%eth0"}}, {}},
	} {
		cfg := *baseCfg
		a := rule(fmt.Sprintf("za-%d", i), "lan", model.ActionAccept, model.ProtocolAny)
		b := rule(fmt.Sprintf("zb-%d", i), "lan", model.ActionDrop, model.ProtocolAny)
		a.Source, b.Source = pair[0], pair[1]
		cfg.Rules = []model.Rule{a, b}
		rep, err := Review(t.Context(), &cfg)
		if err != nil {
			t.Fatalf("zoned pair %d: Review: %v", i, err)
		}
		if len(shadowedPairs(rep)) != 0 {
			t.Errorf("zoned pair %d claimed shadowed: %+v", i, rep.Findings)
		}
		if rep.NotJudged[SkipUnreadableAddr] == 0 {
			t.Errorf("zoned pair %d notJudged = %v, want %q > 0", i, rep.NotJudged, SkipUnreadableAddr)
		}
	}
}

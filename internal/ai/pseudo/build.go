package pseudo

import (
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"ostiole/internal/model"
)

var (
	portRe   = regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?$`)
	timeRe   = regexp.MustCompile(`^[0-2][0-9]:[0-5][0-9]$`)
	domainRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)
	weekdays = set("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
)

// Map holds the stand-ins of one request. It is not safe for concurrent use.
type Map struct {
	byTok        map[string]*entity
	count        map[Kind]int
	ents         []*entity
	overflow     bool
	overflowKind Kind

	zones, ifaces, aliases, scheds, gws, peers map[string]*entity
	nets                                       map[netip.Prefix]*entity
	addrs                                      map[netip.Addr]*entity
	ranges                                     map[string]*entity
	hostAddr                                   map[netip.Addr]*entity
	hex                                        map[string]*entity
	domains                                    map[string]*entity
	names                                      map[string]*entity
	hostLabel                                  map[string][]*entity
	subnets                                    []*entity

	idx        map[string][]*nameEntry
	private    map[string]bool
	maxWords   int
	ids        []*nameEntry
	leases     []*nameEntry
	deviceOver map[string]bool
	withheld   map[string]*entity
	held       []*entity

	rules, fwds, onats []item
	outMode            string
}

type item struct {
	line string
	refs []*entity
}

type nameEntry struct {
	ent   *entity
	admin bool
	rank  int
	label string
	words []string
	// gaps are the separators a client wrote between the words of its name.
	gaps []string
}

var kindRank = map[Kind]int{Zone: 0, Iface: 1, Alias: 2, Host: 3, Peer: 4, GW: 5, Sched: 6, Name: 7, Domain: 8, Rule: 9, Fwd: 9, ONat: 9}

// Build numbers every identifying value of the draft and the devices.
func Build(cfg *model.Config, devs []Device) *Map {
	if cfg == nil {
		cfg = &model.Config{}
	}
	m := &Map{
		byTok: map[string]*entity{}, count: map[Kind]int{},
		zones: map[string]*entity{}, ifaces: map[string]*entity{}, aliases: map[string]*entity{},
		scheds: map[string]*entity{}, gws: map[string]*entity{}, peers: map[string]*entity{},
		nets: map[netip.Prefix]*entity{}, addrs: map[netip.Addr]*entity{}, ranges: map[string]*entity{},
		hostAddr: map[netip.Addr]*entity{}, hex: map[string]*entity{}, domains: map[string]*entity{},
		names: map[string]*entity{}, hostLabel: map[string][]*entity{}, idx: map[string][]*nameEntry{}, deviceOver: map[string]bool{},
		private: map[string]bool{}, withheld: map[string]*entity{},
		outMode: string(cfg.NAT.Outbound.Mode),
	}
	m.buildZones(cfg)
	m.buildInterfaces(cfg)
	m.buildRoutes(cfg)
	m.buildDomains(cfg)
	m.buildHosts(cfg, devs)
	m.buildAliases(cfg)
	m.buildSchedules(cfg)
	m.buildGateways(cfg)
	m.buildPeers(cfg)
	m.buildItems(cfg)
	m.walk(reflectValue(cfg), "", "")
	m.finishLeases()
	m.finishIDs()
	return m
}

func (m *Map) buildZones(cfg *model.Config) {
	for _, z := range cfg.Zones {
		e := m.mint(Zone)
		e.name, e.external, e.kinds = z.Name, z.External, kindWordsOf(z.Name)
		if m.zones[z.Name] == nil {
			m.zones[z.Name] = e
		}
		m.addName(e, z.Name, true)
	}
}

func ifaceType(in model.Interface) string {
	switch {
	case in.WireGuard != nil:
		return "wireguard"
	case in.Tailscale != nil:
		return "tailscale"
	case in.OpenVPN != nil:
		return "openvpn"
	case in.PPPoE != nil:
		return "pppoe"
	case in.VLAN != nil:
		return "vlan"
	case in.Bridge != nil:
		return "bridge"
	case in.Bond != nil:
		return "bond"
	case in.Wireless != nil:
		return "wireless"
	}
	return "ethernet"
}

func (m *Map) buildInterfaces(cfg *model.Config) {
	for _, in := range cfg.Interfaces {
		e := m.mint(Iface)
		e.name, e.ifType = in.Name, ifaceType(in)
		e.zone = m.zones[in.Zone]
		if m.ifaces[in.Name] == nil {
			m.ifaces[in.Name] = e
		}
		m.addName(e, in.Name, true)
		for _, s := range []string{in.IPv4.Address, in.IPv6.Address} {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			p = normPrefix(p)
			if n := m.subnetNet(p.Masked()); n != nil {
				e.members = append(e.members, n)
			}
			a := m.addrEntity(p.Addr())
			if a.of == nil {
				a.of, a.ofIface = e, true
			}
		}
	}
}

func (m *Map) buildRoutes(cfg *model.Config) {
	for _, r := range cfg.Routes {
		if p, err := netip.ParsePrefix(r.Destination); err == nil {
			m.subnetNet(normPrefix(p).Masked())
		}
	}
}

func (m *Map) subnetNet(p netip.Prefix) *entity {
	if p.Bits() == 0 {
		return nil
	}
	e := m.netEntity(p)
	if !e.subnet {
		e.subnet = true
		m.subnets = append(m.subnets, e)
	}
	return e
}

func normPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
	}
	return netip.PrefixFrom(p.Addr().WithZone(""), p.Bits())
}

func normAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// netEntity returns the network of a prefix; a prefix written with host bits
// is its network.
func (m *Map) netEntity(p netip.Prefix) *entity {
	p = p.Masked()
	if e := m.nets[p]; e != nil {
		return e
	}
	e := m.mint(Net)
	e.prefix, e.name = p, p.String()
	e.in = m.containing(p.Addr(), p.Bits())
	m.nets[p] = e
	return e
}

func (m *Map) addrEntity(a netip.Addr) *entity {
	a = normAddr(a)
	if e := m.addrs[a]; e != nil {
		return e
	}
	e := m.mint(Addr)
	e.addr, e.name = a, a.String()
	e.in = m.containing(a, a.BitLen())
	m.addrs[a] = e
	return e
}

func (m *Map) rangeEntity(lo, hi netip.Addr) *entity {
	lit := normAddr(lo).String() + "-" + normAddr(hi).String()
	if e := m.ranges[lit]; e != nil {
		return e
	}
	e := m.mint(Addr)
	e.addr, e.literal, e.name = normAddr(lo), lit, lit
	e.in = m.containing(lo, lo.BitLen())
	m.ranges[lit] = e
	return e
}

// containing is the most specific subnet that holds an address or a network
// strictly smaller than it.
func (m *Map) containing(a netip.Addr, bits int) *entity {
	var best *entity
	for _, n := range m.subnets {
		if n.prefix.Bits() >= bits || !n.prefix.Contains(normAddr(a)) {
			continue
		}
		if best == nil || n.prefix.Bits() > best.prefix.Bits() {
			best = n
		}
	}
	return best
}

// refAddress maps a config string that sits where an address does to a
// token. Anything it cannot read becomes a NAME, never clear text.
func (m *Map) refAddress(s string) *entity {
	s = strings.TrimSpace(s)
	var e *entity
	if a, err := netip.ParseAddr(s); err == nil {
		a = normAddr(a)
		if h := m.hostAddr[a]; h != nil {
			e = h
		} else {
			e = m.addrEntity(a)
		}
	} else if p, err := netip.ParsePrefix(s); err == nil {
		e = m.netEntity(normPrefix(p))
	} else if lo, hi, ok := parseRange(s); ok {
		e = m.rangeEntity(lo, hi)
	} else {
		e = m.nameEntity(s)
	}
	return e
}

func parseRange(s string) (lo, hi netip.Addr, ok bool) {
	l, h, found := strings.Cut(s, "-")
	if !found {
		return
	}
	lo, err1 := netip.ParseAddr(strings.TrimSpace(l))
	hi, err2 := netip.ParseAddr(strings.TrimSpace(h))
	if err1 != nil || err2 != nil || lo.Is4() != hi.Is4() {
		return netip.Addr{}, netip.Addr{}, false
	}
	return lo, hi, true
}

func (m *Map) nameEntity(s string) *entity {
	key := strings.ToLower(strings.TrimSpace(foldText(s)))
	if e := m.names[key]; e != nil {
		return e
	}
	e := m.mint(Name)
	e.name = strings.TrimSpace(s)
	m.names[key] = e
	m.addName(e, e.name, true)
	return e
}

// usable returns the words a name is matched by, or nil when matching it would
// swallow plain words. A client's name is not matched when it starts or ends
// with a function word or is made of function and firewall words only.
func usable(text string, admin bool) []string {
	words := nameWords(text)
	if len(words) == 0 || len(words) == 1 && (functionWords[words[0]] || !admin && firewallWords[words[0]]) {
		return nil
	}
	if admin {
		return words
	}
	if functionWords[words[0]] || functionWords[words[len(words)-1]] {
		return nil
	}
	for _, w := range words {
		if !functionWords[w] && !firewallWords[w] {
			return words
		}
	}
	return nil
}

func (m *Map) addName(e *entity, text string, admin bool) {
	m.notePrivate(text)
	words := usable(text, admin)
	if words == nil {
		return
	}
	ne := &nameEntry{ent: e, admin: admin, rank: kindRank[e.kind], label: text, words: words, gaps: nameGaps(text)}
	if e.kind&(Rule|Fwd|ONat) != 0 {
		m.ids = append(m.ids, ne)
		return
	}
	add := m.index
	if !admin {
		// A client's name is indexed once every admin name is known.
		add = func(ne *nameEntry) { m.leases = append(m.leases, ne) }
	}
	add(ne)
	if strings.ContainsAny(text, "'’") {
		// "Anna's phone" is as often typed "Annas phone".
		joined := strings.NewReplacer("'", "", "’", "").Replace(text)
		if w := usable(joined, admin); w != nil {
			add(&nameEntry{ent: e, admin: admin, rank: ne.rank, label: text, words: w, gaps: nameGaps(joined)})
		}
	}
}

// nameGaps returns the separators between the words of a name, as nameWords
// splits it.
func nameGaps(text string) []string {
	var gaps []string
	var gap strings.Builder
	seen, in := false, false
	for _, r := range strings.ToLower(foldText(text)) {
		if isWordRune(r) {
			if !in && seen {
				gaps = append(gaps, gap.String())
				gap.Reset()
			}
			in, seen = true, true
			continue
		}
		in = false
		if seen {
			gap.WriteRune(r)
		}
	}
	return gaps
}

// finishLeases indexes the names clients chose. A name made only of function
// words, firewall words and admin names it holds whole is ordinary phrasing,
// or an admin's own name, so it is left out; one that holds an admin name
// could otherwise take the place of the operator's plain words. A word of a
// longer admin name the client's name does not hold whole is its own.
func (m *Map) finishLeases() {
	for _, ne := range m.leases {
		covered := make([]bool, len(ne.words))
		for i := range ne.words {
			for j := i + 1; j <= len(ne.words); j++ {
				if pickedAdmin(m.idx[strings.Join(ne.words[i:j], " ")]) {
					for k := i; k < j; k++ {
						covered[k] = true
					}
				}
			}
		}
		for i, w := range ne.words {
			if !covered[i] && !functionWords[w] && !firewallWords[w] {
				m.index(ne)
				break
			}
		}
	}
	m.leases = nil
}

func (m *Map) index(ne *nameEntry) {
	key := strings.Join(ne.words, " ")
	for _, o := range m.idx[key] {
		if o.ent == ne.ent {
			o.admin = o.admin || ne.admin
			return
		}
	}
	m.idx[key] = append(m.idx[key], ne)
	m.maxWords = max(m.maxWords, len(ne.words))
}

// finishIDs indexes rule, forward and outbound ids unless every word of one is
// already skipped or masked on its own, as in "allow-lan" on the default config.
func (m *Map) finishIDs() {
	for _, ne := range m.ids {
		redundant := true
		for _, w := range ne.words {
			if functionWords[w] || firewallWords[w] || len(m.idx[w]) > 0 {
				continue
			}
			redundant = false
		}
		if len(ne.words) > 1 && redundant {
			continue
		}
		m.index(ne)
	}
}

// pick chooses the entity a matched name stands for and says whether the
// choice was a tie between entities of one rank.
func pick(cands []*nameEntry) (*nameEntry, bool) {
	best := cands[0]
	tie := false
	for _, c := range cands[1:] {
		switch {
		case c.admin != best.admin:
			if c.admin {
				best, tie = c, false
			}
		case c.rank < best.rank:
			best, tie = c, false
		case c.rank == best.rank && c.ent != best.ent:
			tie = true
		}
	}
	return best, tie
}

func (m *Map) buildDomains(cfg *model.Config) {
	if h := cfg.System.Hostname; h != "" {
		if e := m.noteDomain(h); e != nil {
			e.router = true
		}
	}
	dns := cfg.Services.DNS
	m.noteDomain(dns.Domain)
	for _, o := range dns.HostOverrides {
		m.noteDomain(o.Domain)
	}
	for _, o := range dns.DomainOverrides {
		m.noteDomain(o.Domain)
	}
	for _, s := range cfg.Services.DHCP.Servers {
		m.noteDomain(s.Domain)
		for _, d := range s.SearchDomains {
			m.noteDomain(d)
		}
	}
	for _, s := range cfg.Services.DHCP.V6 {
		m.noteDomain(s.Domain)
		for _, d := range s.SearchDomains {
			m.noteDomain(d)
		}
	}
}

func (m *Map) noteDomain(s string) *entity {
	key := asciiName(strings.TrimPrefix(strings.TrimSpace(s), "*."))
	if key == "" || !domainRe.MatchString(key) {
		return nil
	}
	e := m.domains[key]
	if e == nil {
		e = m.mint(Domain)
		e.name = key
		m.domains[key] = e
		m.addName(e, key, true)
		if u, err := idnaProfile.ToUnicode(key); err == nil && u != key {
			m.addName(e, u, true)
		}
	}
	for _, a := range ancestors(key) {
		m.noteDomain(a)
	}
	return e
}

func (m *Map) buildHosts(cfg *model.Config, devs []Device) {
	order := 0
	for _, sl := range cfg.Services.DHCP.StaticLeases {
		h := m.findHost(cfg, sl.MAC, "", "", nil)
		if h == nil {
			h = m.newHost(Static, &order)
		}
		h.local = true
		m.noteMAC(h, sl.MAC)
		m.setAdminName(h, sl.Hostname)
		m.addStatic(h, sl.IP)
		for _, a := range sl.IPv6Addrs(cfg) {
			m.addStaticAddr(h, a)
		}
	}
	for _, o := range cfg.Services.DNS.HostOverrides {
		var h *entity
		if a, err := netip.ParseAddr(o.IP); err == nil {
			h = m.hostAddr[normAddr(a)]
		}
		if h == nil {
			h = m.newHost(Override, &order)
		}
		m.addStatic(h, o.IP)
		m.setAdminName(h, o.Hostname)
		for _, al := range o.Aliases {
			m.setAdminName(h, al)
		}
		if o.Domain != "" {
			m.hostDomain(h, o.Domain)
		} else {
			h.local = true
		}
	}
	ix := make([]int, len(devs))
	for i := range ix {
		ix[i] = i
	}
	sort.SliceStable(ix, func(a, b int) bool { return devLess(devs[ix[a]], devs[ix[b]]) })
	for pos, i := range ix {
		d := devs[i]
		// A source the server did not set is a client's name, the safe reading.
		adminSet := d.Source == Static || d.Source == Override
		h := m.findHost(cfg, d.MAC, d.DUID, d.Iface, d.Addrs)
		if h == nil {
			src := d.Source
			if !adminSet {
				src = Lease
			}
			h = m.newHost(src, &order)
			h.order = leaseOrder + pos
			if adminSet {
				h.order = 1000 + pos
			}
		}
		m.noteMAC(h, d.MAC)
		m.noteMAC(h, d.DUID)
		if d.Iface != "" && !slices.Contains(h.ifaces, d.Iface) {
			h.ifaces = append(h.ifaces, d.Iface)
		}
		if d.Seen.After(h.seen) {
			h.seen = d.Seen
		}
		h.local = h.local || d.Source == Static
		if !adminSet {
			if d.Name != "" && !slices.Contains(h.leases, d.Name) {
				if h.lease == "" {
					h.lease = d.Name
				}
				h.leases = append(h.leases, d.Name)
				m.addHostName(h, d.Name, false)
			}
			for _, a := range d.Addrs {
				m.addLease(h, a)
			}
			continue
		}
		m.setAdminName(h, d.Name)
		for _, a := range d.Addrs {
			m.addStaticAddr(h, a)
		}
	}
	dns := cfg.Services.DNS.Domain
	for _, h := range m.ents {
		if h.kind != Host {
			continue
		}
		if h.local {
			m.hostDomain(h, dns)
			for _, a := range append(append([]netip.Addr(nil), h.addrs...), h.leaseAddrs...) {
				if srv, ok := dhcpServer(cfg, a); ok {
					m.hostDomain(h, srv.domain)
				}
			}
		}
		if len(h.leases) == 0 {
			continue
		}
		// A name a client sends is answered only on a subnet whose server
		// registers names, under the local domain and the domain the server
		// hands out.
		for _, a := range h.leaseAddrs {
			if srv, ok := dhcpServer(cfg, a); ok && srv.registers {
				m.hostDomain(h, dns)
				m.hostDomain(h, srv.domain)
			}
		}
		// The server drops a client's dotted name unless its suffix is a domain
		// it serves; then the name is the label.
		for _, name := range h.leases {
			if l := asciiName(name); strings.Contains(l, ".") {
				i := strings.IndexByte(l, '.')
				if h.domains[l[i+1:]] && i > 0 {
					m.hostLabel[l[:i]] = append(m.hostLabel[l[:i]], h)
					m.addFirstLabel(h, name, false)
				}
			}
		}
	}
}

// hostDomain records a domain a host's name is registered under. A name
// resolves in a question only under one of them.
func (m *Map) hostDomain(h *entity, d string) {
	if k := asciiName(d); k != "" {
		if h.domains == nil {
			h.domains = map[string]bool{}
		}
		h.domains[k] = true
	}
}

type dhcpInfo struct {
	domain    string
	registers bool
}

// dhcpServer finds the server of the family of a that serves the subnet a is
// in, and says which domain it hands out and whether it answers the names
// clients send.
func dhcpServer(cfg *model.Config, a netip.Addr) (dhcpInfo, bool) {
	a = normAddr(a)
	for _, in := range cfg.Interfaces {
		s := in.IPv6.Address
		if a.Is4() {
			s = in.IPv4.Address
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || !normPrefix(p).Contains(a) {
			continue
		}
		if a.Is4() {
			for _, srv := range cfg.Services.DHCP.Servers {
				if srv.Interface == in.Name {
					return dhcpInfo{srv.Domain, srv.DNSRegistration}, true
				}
			}
			continue
		}
		for _, srv := range cfg.Services.DHCP.V6 {
			if srv.Interface == in.Name {
				return dhcpInfo{srv.Domain, srv.DNSRegistration}, true
			}
		}
	}
	return dhcpInfo{}, false
}

func devLess(a, b Device) bool {
	var x, y netip.Addr
	if len(a.Addrs) > 0 {
		x = a.Addrs[0]
	}
	if len(b.Addrs) > 0 {
		y = b.Addrs[0]
	}
	if c := x.Compare(y); c != 0 {
		return c < 0
	}
	if a.MAC != b.MAC {
		return a.MAC < b.MAC
	}
	return a.Name < b.Name
}

func (m *Map) newHost(src Source, order *int) *entity {
	e := m.mint(Host)
	e.source = src
	*order++
	e.order = *order
	return e
}

func (m *Map) findHost(cfg *model.Config, mac, duid, iface string, addrs []netip.Addr) *entity {
	// A MAC can be copied, so a lease that shows a known one on another link
	// stays its own host. With no link known on either side there is nothing
	// to tell them apart.
	if h, ok := normHex(mac); ok {
		if e := m.hex[h]; e != nil && e.kind == Host &&
			(sameLink(cfg, e, iface, addrs) || len(hostLinks(cfg, e)) == 0 && len(leaseLinks(cfg, iface, addrs)) == 0) {
			return e
		}
	}
	// A DUID is chosen by the client, so one that names another device's MAC
	// is joined to it only when it was served on the same link.
	if h, ok := normHex(duid); ok {
		for _, k := range []string{h, duidMAC(h)} {
			if e := m.hex[k]; k != "" && e != nil && e.kind == Host && sameLink(cfg, e, iface, addrs) {
				return e
			}
		}
	}
	for _, a := range addrs {
		if e := m.hostAddr[normAddr(a)]; e != nil {
			return e
		}
	}
	return nil
}

// linkOf names the interface whose address range holds a.
func linkOf(cfg *model.Config, a netip.Addr) string {
	a = normAddr(a)
	for _, in := range cfg.Interfaces {
		s := in.IPv6.Address
		if a.Is4() {
			s = in.IPv4.Address
		}
		if p, err := netip.ParsePrefix(s); err == nil && normPrefix(p).Contains(a) {
			return in.Name
		}
	}
	return ""
}

// sameLink reports whether a lease on iface or at addrs is on a link the host
// is already known on.
func sameLink(cfg *model.Config, h *entity, iface string, addrs []netip.Addr) bool {
	mine := leaseLinks(cfg, iface, addrs)
	for l := range hostLinks(cfg, h) {
		if mine[l] {
			return true
		}
	}
	return false
}

func leaseLinks(cfg *model.Config, iface string, addrs []netip.Addr) map[string]bool {
	out := map[string]bool{}
	if iface != "" {
		out[iface] = true
	}
	for _, a := range addrs {
		if l := linkOf(cfg, a); l != "" {
			out[l] = true
		}
	}
	return out
}

func hostLinks(cfg *model.Config, h *entity) map[string]bool {
	out := map[string]bool{}
	for _, i := range h.ifaces {
		out[i] = true
	}
	for _, a := range slices.Concat(h.addrs, h.leaseAddrs) {
		if l := linkOf(cfg, a); l != "" {
			out[l] = true
		}
	}
	return out
}

// duidMAC is the link-layer address inside an Ethernet DUID-LLT or DUID-LL,
// so a dual-stack client is one host.
func duidMAC(hx string) string {
	switch {
	case len(hx) == 28 && strings.HasPrefix(hx, "00010001"):
		return hx[16:]
	case len(hx) == 20 && strings.HasPrefix(hx, "00030001"):
		return hx[8:]
	}
	return ""
}

func (m *Map) noteMAC(h *entity, s string) {
	hx, ok := normHex(s)
	if !ok {
		return
	}
	if old := m.hex[hx]; old != nil && old != h {
		return
	}
	m.hex[hx] = h
	if l := duidMAC(hx); l != "" && m.hex[l] == nil {
		m.hex[l] = h
	}
	text := hexText(hx)
	if len(hx) == 12 {
		if !slices.Contains(h.macs, text) {
			h.macs = append(h.macs, text)
		}
	} else if !slices.Contains(h.duids, text) {
		h.duids = append(h.duids, text)
	}
}

func (m *Map) setAdminName(h *entity, name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	if h.admin == "" {
		h.admin = name
	}
	for _, k := range kindWordsOf(name) {
		if !slices.Contains(h.kinds, k) {
			h.kinds = append(h.kinds, k)
		}
	}
	m.addHostName(h, name, true)
}

func (m *Map) addHostName(h *entity, name string, admin bool) {
	m.addName(h, name, admin)
	l := asciiName(name)
	m.hostLabel[l] = append(m.hostLabel[l], h)
	if i := strings.IndexByte(l, '.'); i > 0 {
		if admin {
			m.hostLabel[l[:i]] = append(m.hostLabel[l[:i]], h)
			m.hostDomain(h, l[i+1:])
			m.addFirstLabel(h, name, true)
		}
	}
}

func (m *Map) addFirstLabel(h *entity, name string, admin bool) {
	if f := foldText(name); strings.IndexByte(f, '.') > 0 {
		m.addName(h, f[:strings.IndexByte(f, '.')], admin)
	}
}

func (m *Map) addStatic(h *entity, s string) {
	if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		m.addStaticAddr(h, a)
	}
}

func (m *Map) addStaticAddr(h *entity, a netip.Addr) {
	a = normAddr(a)
	if !slices.Contains(h.addrs, a) {
		h.addrs = append(h.addrs, a)
	}
	m.claim(h, a)
}

func (m *Map) addLease(h *entity, a netip.Addr) {
	a = normAddr(a)
	if !slices.Contains(h.leaseAddrs, a) {
		h.leaseAddrs = append(h.leaseAddrs, a)
	}
	m.claim(h, a)
}

func (m *Map) claim(h *entity, a netip.Addr) {
	if m.hostAddr[a] == nil {
		m.hostAddr[a] = h
	}
}

func (m *Map) buildAliases(cfg *model.Config) {
	for _, a := range cfg.Aliases {
		e := m.mint(Alias)
		e.name, e.aliasType, e.entries = a.Name, a.Type, len(a.Entries)
		if m.aliases[a.Name] == nil {
			m.aliases[a.Name] = e
		}
		m.addName(e, a.Name, true)
		switch a.Type {
		case model.AliasHosts:
			for _, s := range a.Entries {
				if model.IsURLEntry(s) {
					continue
				}
				e.members = append(e.members, m.refAddress(s))
			}
		case model.AliasPorts:
			for _, s := range a.Entries {
				s = strings.TrimSpace(s)
				if portRe.MatchString(s) {
					e.ports = append(e.ports, s)
				}
			}
		}
	}
}

func (m *Map) buildSchedules(cfg *model.Config) {
	for _, s := range cfg.Schedules {
		e := m.mint(Sched)
		e.name = s.Name
		for _, d := range s.Days {
			if d = strings.ToLower(d); weekdays[d] {
				e.days = append(e.days, d)
			}
		}
		if timeRe.MatchString(s.Start) && timeRe.MatchString(s.End) {
			e.start, e.end = s.Start, s.End
		}
		if m.scheds[s.Name] == nil {
			m.scheds[s.Name] = e
		}
		m.addName(e, s.Name, true)
	}
}

func (m *Map) buildGateways(cfg *model.Config) {
	for _, g := range cfg.Gateways {
		e := m.mint(GW)
		e.name, e.parent = g.Name, m.ifaces[g.Interface]
		if m.gws[g.Name] == nil {
			m.gws[g.Name] = e
		}
		m.addName(e, g.Name, true)
	}
	for _, g := range cfg.GatewayGroups {
		e := m.mint(GW)
		e.name = g.Name
		if m.gws[g.Name] == nil {
			m.gws[g.Name] = e
		}
		m.addName(e, g.Name, true)
	}
}

func (m *Map) buildPeers(cfg *model.Config) {
	for _, in := range cfg.Interfaces {
		if in.WireGuard == nil {
			continue
		}
		for _, p := range in.WireGuard.Peers {
			e := m.mint(Peer)
			e.name, e.parent = in.Name+"/"+p.Name, m.ifaces[in.Name]
			if m.peers[e.name] == nil {
				m.peers[e.name] = e
			}
			m.addName(e, e.name, true)
			m.addName(e, p.Name, true)
		}
	}
}

func publicAddr(a netip.Addr) bool { return model.PublicAddress(a) }

package propose

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ostiole/internal/model"
)

// MaxContext is the size, in bytes, the context text is trimmed toward. It
// leaves room for the system text and the question inside 48 KiB.
const MaxContext = 40 << 10

const (
	maxDescription = 200
	maxDeviceName  = 64
	maxName        = 64
	maxHostName    = 253
)

// Device is a DHCP lease the router serves, with the name its client chose.
type Device struct {
	Name  string
	Addrs []netip.Addr
	MAC   string
	// Iface is the interface the lease was served on, when known.
	Iface string
	// Seen is when the lease was last renewed; the zero time counts as oldest.
	Seen time.Time
}

// The values of a device's source and of who gave it its name.
const (
	sourceStatic   = "static mapping"
	sourceOverride = "host override"
	sourceLease    = "lease"
	namedByAdmin   = "admin"
	namedByDevice  = "device"
)

// ContextView is the redacted draft read through named fields only, as Context sends it.
type ContextView struct {
	Zones         []ZoneView      `json:"zones"`
	Interfaces    []InterfaceView `json:"interfaces"`
	Aliases       []AliasView     `json:"aliases,omitempty"`
	Schedules     []ScheduleView  `json:"schedules,omitempty"`
	Gateways      []GatewayView   `json:"gateways,omitempty"`
	GatewayGroups []GroupView     `json:"gatewayGroups,omitempty"`
	Peers         []PeerView      `json:"wireguardPeers,omitempty"`
	Rules         []RuleView      `json:"rules,omitempty"`
	PortForwards  []ForwardView   `json:"portForwards,omitempty"`
	Outbound      OutboundView    `json:"outboundNat"`
	OneToOne      []OneToOneView  `json:"oneToOneNat,omitempty"`
	Management    ManagementView  `json:"management"`
	Devices       []DeviceView    `json:"devices,omitempty"`
	LeftOut       map[string]int  `json:"left out,omitempty"`
}

// lost is what a row says about the values it did not send. They did not read
// as their kind (an address, a port, a name, a keyword), so what is left of
// the row is not the whole of it: an empty list or field on it is not "any".
type lost struct {
	Unparsed int `json:"unparsed,omitempty"`
}

// ZoneView is a zone and the interfaces in it.
type ZoneView struct {
	Name         string   `json:"name"`
	External     bool     `json:"external,omitempty"`
	AntiLockout  bool     `json:"antiLockout,omitempty"`
	DropSilently bool     `json:"dropSilently,omitempty"`
	Description  string   `json:"description,omitempty"`
	Interfaces   []string `json:"interfaces,omitempty"`
	lost
}

// InterfaceView is an interface with its zone, kind and static addresses.
type InterfaceView struct {
	Name        string   `json:"name"`
	Zone        string   `json:"zone,omitempty"`
	Type        string   `json:"type"`
	Addresses   []string `json:"addresses,omitempty"`
	Description string   `json:"description,omitempty"`
	lost
}

// AliasView is an alias; an entry that is a list URL is in ListsFrom as its host.
type AliasView struct {
	Name        string          `json:"name"`
	Type        model.AliasType `json:"type"`
	Description string          `json:"description,omitempty"`
	Entries     []string        `json:"entries"`
	ListsFrom   []string        `json:"listsFrom,omitempty"`
	lost
}

// ScheduleView is a schedule.
type ScheduleView struct {
	model.Schedule
	lost
}

// GatewayView is a gateway.
type GatewayView struct {
	Name      string `json:"name"`
	Interface string `json:"interface"`
	Address   string `json:"address,omitempty"`
	lost
}

// GroupView is a gateway group and its member gateways.
type GroupView struct {
	Name    string   `json:"name"`
	Members []string `json:"members"`
	lost
}

// PeerView is a WireGuard peer, named by its interface and its own name.
type PeerView struct {
	ID               string   `json:"id"`
	AllowedAddresses []string `json:"allowedAddresses"`
	lost
}

// RuleView is a filter rule as read through the slots' parsers.
type RuleView struct {
	model.Rule
	lost
}

// ForwardView is a port forward.
type ForwardView struct {
	model.PortForward
	lost
}

// OneToOneView is a 1:1 NAT mapping.
type OneToOneView struct {
	model.OneToOneNAT
	lost
}

// OutboundRuleView is an outbound NAT rule.
type OutboundRuleView struct {
	model.OutboundRule
	lost
}

// OutboundView is the outbound NAT mode and its rules.
type OutboundView struct {
	Mode  model.OutboundMode `json:"mode"`
	Rules []OutboundRuleView `json:"rules,omitempty"`
	lost
}

// ManagementView is the web and SSH ports.
type ManagementView struct {
	WebPort uint16 `json:"webPort"`
	SSHPort uint16 `json:"sshPort"`
}

// DeviceView is a static mapping, a host override or a lease, with who named it.
type DeviceView struct {
	Name      string   `json:"name,omitempty"`
	NamedBy   string   `json:"namedBy,omitempty"`
	Source    string   `json:"source"`
	Addresses []string `json:"addresses,omitempty"`
	MAC       string   `json:"mac,omitempty"`
	Interface string   `json:"interface,omitempty"`
	lost
}

// Context describes the draft and the devices for the model as compact JSON,
// trimmed toward MaxContext, and says which addresses and networks the text
// holds and whether anything was left out. It builds the text from named
// fields of the draft after Config.Redacted, never from a whole section, and
// reads a draft that does not validate.
func Context(cfg *model.Config, devs []Device) (text string, addrs AddrSet, truncated bool) {
	b := newBuilder(cfg.Redacted(), devs)
	t := b.fullTrim()
	named := false
	for {
		if b.minBytes(t) <= MaxContext {
			view := b.render(t)
			text = marshalView(view)
			if len(text) <= MaxContext {
				return text, view.addrSet(true), len(view.LeftOut) > 0
			}
		}
		if !named {
			named = true
			b.markNamed(t, b.fieldAddrs())
		}
		if !b.cut(t) {
			view := b.render(t)
			return marshalView(view), view.addrSet(true), true
		}
	}
}

// View is what Context's first pass renders, before any cut: every row. A caller that sends part of it bounds what it takes.
func View(cfg *model.Config, devs []Device) ContextView {
	b := newBuilder(cfg.Redacted(), devs)
	return b.render(b.fullTrim())
}

func marshalView(v ContextView) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	// A view of strings, numbers and booleans always marshals.
	_ = enc.Encode(v)
	return strings.TrimSuffix(buf.String(), "\n")
}

type deviceEntry struct {
	view  DeviceView
	first netip.Addr
}

type leaseEntry struct {
	view  DeviceView
	first netip.Addr
	addrs []netip.Addr
	iface string
	seen  time.Time
	named bool
}

// builder holds pre-parsed sections of the redacted draft and devices so the
// trim loop slices cached views instead of re-parsing every entry on each cut.
type builder struct {
	zones            []ZoneView
	interfaces       []InterfaceView
	aliases          []AliasView
	schedules        []ScheduleView
	gateways         []GatewayView
	gatewayGroups    []GroupView
	peers            []PeerView
	rules            []RuleView
	forwards         []ForwardView
	outboundMode     model.OutboundMode
	outboundUnparsed int
	outboundRules    []OutboundRuleView
	oneToOne         []OneToOneView
	management       ManagementView
	static           []deviceEntry
	leases           []leaseEntry
}

// trim says how much of each part a render keeps.
type trim struct {
	leases       []leaseEntry
	aliasEntries int // -1 keeps all
	noDesc       bool
	rules        int
	forwards     int
	outbound     int
	oneToOne     int
	static       int
	peers        int
	aliases      int
	schedules    int
}

func newBuilder(cfg *model.Config, devs []Device) *builder {
	if cfg == nil {
		cfg = &model.Config{}
	}
	b := &builder{
		zones:      make([]ZoneView, 0, len(cfg.Zones)),
		interfaces: make([]InterfaceView, 0, len(cfg.Interfaces)),
		management: ManagementView{WebPort: cfg.System.Management.WebPort, SSHPort: cfg.System.Management.SSHPort},
	}
	desc := func(s string) string { return bound(s, maxDescription) }
	var out reader
	b.outboundMode = keyword(&out, cfg.NAT.Outbound.Mode, model.OutboundModes)
	b.outboundUnparsed = out.unparsed
	for _, z := range cfg.Zones {
		var rd reader
		zv := ZoneView{Name: rd.name(z.Name), External: z.External, AntiLockout: z.AntiLockout.Enabled, DropSilently: z.DropSilently, Description: desc(z.Description)}
		for _, in := range cfg.Interfaces {
			if in.Zone == z.Name {
				if n := rd.name(in.Name); n != "" {
					zv.Interfaces = append(zv.Interfaces, n)
				}
			}
		}
		zv.Unparsed = rd.unparsed
		b.zones = append(b.zones, zv)
	}
	for _, in := range cfg.Interfaces {
		var rd reader
		iv := InterfaceView{Name: rd.name(in.Name), Zone: rd.name(in.Zone), Type: ifaceType(in), Description: desc(in.Description)}
		for _, a := range []struct {
			mode model.AddrMode
			text string
		}{{in.IPv4.Mode, in.IPv4.Address}, {in.IPv6.Mode, in.IPv6.Address}} {
			if a.mode != model.AddrStatic {
				continue
			}
			if s := rd.addr(a.text); s != "" {
				iv.Addresses = append(iv.Addresses, s)
			}
		}
		iv.Unparsed = rd.unparsed
		b.interfaces = append(b.interfaces, iv)
		if in.WireGuard != nil {
			for _, p := range in.WireGuard.Peers {
				var prd reader
				b.peers = append(b.peers, PeerView{ID: prd.peer(in.Name + "/" + p.Name), AllowedAddresses: prd.addrs(p.AllowedIPs), lost: lost{prd.unparsed}})
			}
		}
	}
	for _, a := range cfg.Aliases {
		b.aliases = append(b.aliases, parseAlias(a, desc))
	}
	for _, s := range cfg.Schedules {
		b.schedules = append(b.schedules, scheduleOf(s, desc))
	}
	for _, g := range cfg.Gateways {
		var rd reader
		b.gateways = append(b.gateways, GatewayView{Name: rd.name(g.Name), Interface: rd.name(g.Interface), Address: rd.addr(g.Address), lost: lost{rd.unparsed}})
	}
	for _, g := range cfg.GatewayGroups {
		var rd reader
		gv := GroupView{Name: rd.name(g.Name), Members: []string{}}
		for _, m := range g.Members {
			if n := rd.name(m.Gateway); n != "" {
				gv.Members = append(gv.Members, n)
			}
		}
		gv.Unparsed = rd.unparsed
		b.gatewayGroups = append(b.gatewayGroups, gv)
	}
	for _, r := range cfg.Rules {
		b.rules = append(b.rules, ruleOf(r, desc))
	}
	for _, f := range cfg.NAT.PortForwards {
		b.forwards = append(b.forwards, forwardOf(f, desc))
	}
	for _, o := range cfg.NAT.Outbound.Rules {
		b.outboundRules = append(b.outboundRules, outboundRuleOf(o, desc))
	}
	for _, o := range cfg.NAT.OneToOne {
		b.oneToOne = append(b.oneToOne, oneToOneOf(o, desc))
	}
	held := map[netip.Addr]bool{}
	local := model.NormalizeDomain(cfg.Services.DNS.Domain)
	for _, l := range cfg.Services.DHCP.StaticLeases {
		var rd reader
		v := DeviceView{Source: sourceStatic, MAC: macText(l.MAC), Addresses: []string{}}
		v.Name = bound(l.Hostname, maxDeviceName)
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(strings.TrimSpace(l.IP)); err == nil && a.Zone() == "" {
			addrs = append(addrs, a.Unmap())
			if name, ok := cfg.InterfaceFor(a); ok {
				v.Interface = rd.name(name)
			}
		}
		for _, a := range l.IPv6Addrs(cfg) {
			addrs = append(addrs, a.Unmap())
		}
		v.Unparsed = rd.unparsed
		v = finishDevice(v, addrs, namedByAdmin, held)
		b.static = append(b.static, deviceEntry{view: v, first: firstAddr(v)})
	}
	for _, h := range cfg.Services.DNS.HostOverrides {
		v := DeviceView{Source: sourceOverride, Name: bound(h.FQDN(local), maxDeviceName)}
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(strings.TrimSpace(h.IP)); err == nil && a.Zone() == "" {
			addrs = append(addrs, a.Unmap())
		}
		v = finishDevice(v, addrs, namedByAdmin, held)
		b.static = append(b.static, deviceEntry{view: v, first: firstAddr(v)})
	}
	for _, d := range devs {
		var rest []netip.Addr
		for _, a := range d.Addrs {
			if !a.IsValid() || a.Zone() != "" {
				continue
			}
			if a = a.Unmap(); !held[a] {
				rest = append(rest, a)
			}
		}
		if len(rest) == 0 {
			continue
		}
		var rd reader
		v := DeviceView{Source: sourceLease, Name: bound(d.Name, maxDeviceName), MAC: macText(d.MAC), Interface: rd.name(d.Iface)}
		v.Unparsed = rd.unparsed
		v = finishDevice(v, rest, namedByDevice, nil)
		parsed := parseAddrs(v.Addresses)
		var first netip.Addr
		if len(parsed) > 0 {
			first = parsed[0]
		}
		b.leases = append(b.leases, leaseEntry{view: v, first: first, addrs: parsed, iface: v.Interface, seen: d.Seen})
	}
	return b
}

// finishDevice sorts and prints the addresses, notes them as held when asked
// and says who named the device.
func finishDevice(v DeviceView, addrs []netip.Addr, namedBy string, held map[netip.Addr]bool) DeviceView {
	slices.SortFunc(addrs, netip.Addr.Compare)
	addrs = slices.Compact(addrs)
	v.Addresses = make([]string, 0, len(addrs))
	for _, a := range addrs {
		v.Addresses = append(v.Addresses, a.String())
		if held != nil {
			held[a] = true
		}
	}
	if v.Name != "" {
		v.NamedBy = namedBy
	}
	return v
}

func parseAddrs(list []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(list))
	for _, s := range list {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func macText(s string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return hw.String()
}

func (b *builder) fullTrim() *trim {
	return &trim{
		leases:       slices.Clone(b.leases),
		aliasEntries: -1,
		rules:        len(b.rules),
		forwards:     len(b.forwards),
		outbound:     len(b.outboundRules),
		oneToOne:     len(b.oneToOne),
		static:       len(b.static),
		peers:        len(b.peers),
		aliases:      len(b.aliases),
		schedules:    len(b.schedules),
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

// bound makes text of free text: control and format characters and the line
// and paragraph separators go, a line break is a space, and it is cut at n
// characters.
func bound(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > n {
		s = strings.TrimSpace(string([]rune(s)[:n]))
	}
	return s
}

// render builds the view the trim keeps. A count of what it left out goes in
// the view.
func (b *builder) render(t *trim) ContextView {
	left := map[string]int{}
	v := ContextView{
		Zones:         b.zones,
		Interfaces:    b.interfaces,
		Gateways:      b.gateways,
		GatewayGroups: b.gatewayGroups,
		Outbound:      OutboundView{Mode: b.outboundMode, lost: lost{b.outboundUnparsed}},
		Management:    b.management,
	}
	if t.noDesc {
		zones := slices.Clone(b.zones)
		for i := range zones {
			if zones[i].Description != "" {
				left["descriptions"]++
				zones[i].Description = ""
			}
		}
		v.Zones = zones
		ifaces := slices.Clone(b.interfaces)
		for i := range ifaces {
			if ifaces[i].Description != "" {
				left["descriptions"]++
				ifaces[i].Description = ""
			}
		}
		v.Interfaces = ifaces
	}
	if n := min(t.aliases, len(b.aliases)); n > 0 {
		keep := b.aliases[:n]
		if !t.noDesc && t.aliasEntries < 0 {
			v.Aliases = keep
		} else {
			out := slices.Clone(keep)
			for i := range out {
				if t.noDesc && out[i].Description != "" {
					left["descriptions"]++
					out[i].Description = ""
				}
				if lim := t.aliasEntries; lim >= 0 {
					left["aliasEntries"] += max(len(out[i].Entries)-lim, 0) + max(len(out[i].ListsFrom)-lim, 0)
					out[i].Entries = out[i].Entries[:min(lim, len(out[i].Entries))]
					if len(out[i].ListsFrom) > lim {
						out[i].ListsFrom = out[i].ListsFrom[:lim]
					}
				}
			}
			v.Aliases = out
		}
	}
	left["aliases"] = len(b.aliases) - len(v.Aliases)

	if n := min(t.schedules, len(b.schedules)); n > 0 {
		keep := b.schedules[:n]
		if !t.noDesc {
			v.Schedules = keep
		} else {
			out := slices.Clone(keep)
			for i := range out {
				if out[i].Description != "" {
					left["descriptions"]++
					out[i].Description = ""
				}
			}
			v.Schedules = out
		}
	}
	left["schedules"] = len(b.schedules) - len(v.Schedules)

	if n := min(t.peers, len(b.peers)); n > 0 {
		v.Peers = b.peers[:n]
	}
	left["peers"] = len(b.peers) - len(v.Peers)

	if n := min(t.rules, len(b.rules)); n > 0 {
		keep := b.rules[:n]
		if !t.noDesc {
			v.Rules = keep
		} else {
			out := slices.Clone(keep)
			for i := range out {
				if out[i].Description != "" {
					left["descriptions"]++
					out[i].Description = ""
				}
			}
			v.Rules = out
		}
	}
	left["rules"] = len(b.rules) - len(v.Rules)

	if n := min(t.forwards, len(b.forwards)); n > 0 {
		keep := b.forwards[:n]
		if !t.noDesc {
			v.PortForwards = keep
		} else {
			out := slices.Clone(keep)
			for i := range out {
				if out[i].Description != "" {
					left["descriptions"]++
					out[i].Description = ""
				}
			}
			v.PortForwards = out
		}
	}
	left["portForwards"] = len(b.forwards) - len(v.PortForwards)

	if n := min(t.outbound, len(b.outboundRules)); n > 0 {
		keep := b.outboundRules[:n]
		if !t.noDesc {
			v.Outbound.Rules = keep
		} else {
			out := slices.Clone(keep)
			for i := range out {
				if out[i].Description != "" {
					left["descriptions"]++
					out[i].Description = ""
				}
			}
			v.Outbound.Rules = out
		}
	}
	left["outboundRules"] = len(b.outboundRules) - len(v.Outbound.Rules)

	if n := min(t.oneToOne, len(b.oneToOne)); n > 0 {
		keep := b.oneToOne[:n]
		if !t.noDesc {
			v.OneToOne = keep
		} else {
			out := slices.Clone(keep)
			for i := range out {
				if out[i].Description != "" {
					left["descriptions"]++
					out[i].Description = ""
				}
			}
			v.OneToOne = out
		}
	}
	left["oneToOneRules"] = len(b.oneToOne) - len(v.OneToOne)

	nStatic := min(t.static, len(b.static))
	left["staticDevices"] = len(b.static) - nStatic
	left["leases"] = len(b.leases) - len(t.leases)
	if total := nStatic + len(t.leases); total > 0 {
		entries := make([]deviceEntry, 0, total)
		entries = append(entries, b.static[:nStatic]...)
		for _, l := range t.leases {
			entries = append(entries, deviceEntry{view: l.view, first: l.first})
		}
		slices.SortStableFunc(entries, compareDeviceEntry)
		v.Devices = make([]DeviceView, len(entries))
		for i, e := range entries {
			v.Devices[i] = e.view
		}
	}

	for k, n := range left {
		if n > 0 {
			if v.LeftOut == nil {
				v.LeftOut = map[string]int{}
			}
			v.LeftOut[k] = n
		}
	}
	return v
}

// fieldAddrs is the AddrSet of the untrimmed draft's own address fields,
// matching b.render(b.fullTrim()).addrSet(false) without cloning or sorting
// devices.
func (b *builder) fieldAddrs() AddrSet {
	return ContextView{
		Interfaces:   b.interfaces,
		Gateways:     b.gateways,
		Aliases:      b.aliases,
		Peers:        b.peers,
		Rules:        b.rules,
		PortForwards: b.forwards,
		Outbound:     OutboundView{Rules: b.outboundRules},
		OneToOne:     b.oneToOne,
	}.addrSet(false)
}

// minBytes returns a strict lower bound on len(marshalView(b.render(t))) so
// the trim loop skips cloning, sorting and JSON-encoding oversized views.
func (b *builder) minBytes(t *trim) int {
	n := 0
	for _, z := range b.zones {
		n += 2 + len(z.Name)
		if !t.noDesc {
			n += len(z.Description)
		}
	}
	for _, in := range b.interfaces {
		n += 2 + len(in.Name)
		if !t.noDesc {
			n += len(in.Description)
		}
	}
	for _, a := range b.aliases[:min(t.aliases, len(b.aliases))] {
		n += 2 + len(a.Name)
		if !t.noDesc {
			n += len(a.Description)
		}
		entries, lists := a.Entries, a.ListsFrom
		if lim := t.aliasEntries; lim >= 0 {
			entries = entries[:min(lim, len(entries))]
			if len(lists) > lim {
				lists = lists[:lim]
			}
		}
		for _, e := range entries {
			n += len(e) + 2
		}
		for _, h := range lists {
			n += len(h) + 2
		}
	}
	for _, s := range b.schedules[:min(t.schedules, len(b.schedules))] {
		n += 2 + len(s.Name)
		if !t.noDesc {
			n += len(s.Description)
		}
	}
	for _, p := range b.peers[:min(t.peers, len(b.peers))] {
		n += 2 + len(p.ID)
		for _, a := range p.AllowedAddresses {
			n += len(a) + 2
		}
	}
	for _, r := range b.rules[:min(t.rules, len(b.rules))] {
		n += 2 + len(r.ID)
		if !t.noDesc {
			n += len(r.Description)
		}
	}
	for _, f := range b.forwards[:min(t.forwards, len(b.forwards))] {
		n += 2 + len(f.ID)
		if !t.noDesc {
			n += len(f.Description)
		}
	}
	for _, o := range b.outboundRules[:min(t.outbound, len(b.outboundRules))] {
		n += 2 + len(o.ID)
		if !t.noDesc {
			n += len(o.Description)
		}
	}
	for _, o := range b.oneToOne[:min(t.oneToOne, len(b.oneToOne))] {
		n += 2 + len(o.ID)
		if !t.noDesc {
			n += len(o.Description)
		}
	}
	for _, s := range b.static[:min(t.static, len(b.static))] {
		n += 2 + len(s.view.Source) + len(s.view.Name)
		for _, a := range s.view.Addresses {
			n += len(a) + 2
		}
	}
	for _, l := range t.leases {
		n += 2 + len(l.view.Source) + len(l.view.Name)
		for _, a := range l.view.Addresses {
			n += len(a) + 2
		}
	}
	return n
}

// reader reads the values of one row by the parser of their kind and counts
// those that do not parse. They are not sent, and the row says how many.
type reader struct{ unparsed int }

// name reads a name: short text that is no URL (which holds a slash), no
// path and no account (which holds an at sign).
func (rd *reader) name(s string) string {
	s = bound(s, maxName)
	if strings.ContainsAny(s, "/@") {
		rd.unparsed++
		return ""
	}
	return s
}

// peer reads the id of a WireGuard peer, an interface name and a peer name
// with a slash between them.
func (rd *reader) peer(s string) string {
	iface, name, found := strings.Cut(s, "/")
	if !found {
		return rd.name(s)
	}
	return rd.name(iface) + "/" + rd.name(name)
}

// keyword reads a value that is one of a few words. Anything else is no
// value.
func keyword[T ~string](rd *reader, s T, known []T) T {
	s = T(strings.TrimSpace(string(s)))
	if s == "" || slices.Contains(known, s) {
		return s
	}
	rd.unparsed++
	return ""
}

// addr reads one address or prefix; an empty slot stays empty.
func (rd *reader) addr(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	t, ok := addrText(s)
	if !ok {
		rd.unparsed++
	}
	return t
}

// addrs reads a list of addresses and prefixes. A nil list stays nil, and a
// blank entry is dropped.
func (rd *reader) addrs(list []string) []string {
	if list == nil {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		if t := rd.addr(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ports reads a list of ports and port ranges.
func (rd *reader) ports(list []string) []string {
	if list == nil {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		if t, ok := entryText(model.AliasPorts, s); ok {
			out = append(out, t)
		} else {
			rd.unparsed++
		}
	}
	return out
}

func (rd *reader) port(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	t, ok := entryText(model.AliasPorts, s)
	if !ok {
		rd.unparsed++
		return ""
	}
	return t
}

func (rd *reader) clock(s string) string {
	m, err := model.ParseClock(s)
	if err != nil {
		rd.unparsed++
		return ""
	}
	return model.Clock(m)
}

func (rd *reader) endpoint(e model.Endpoint) model.Endpoint {
	e.Addresses = rd.addrs(e.Addresses)
	e.Alias, e.PortAlias = rd.name(e.Alias), rd.name(e.PortAlias)
	if e.Peer != "" {
		e.Peer = rd.peer(e.Peer)
	}
	e.Ports = rd.ports(e.Ports)
	return e
}

var rateUnits = []model.RateUnit{model.PerSecond, model.PerMinute, model.PerHour}

func ruleOf(r model.Rule, desc func(string) string) RuleView {
	var rd reader
	r.ID, r.Zone, r.DestZone = rd.name(r.ID), rd.name(r.Zone), rd.name(r.DestZone)
	r.Description = desc(r.Description)
	r.Action, r.Protocol = keyword(&rd, r.Action, actions), keyword(&rd, r.Protocol, ruleProtocols)
	r.Priority = keyword(&rd, r.Priority, model.Tiers)
	r.Source, r.Destination = rd.endpoint(r.Source), rd.endpoint(r.Destination)
	r.Schedule, r.Gateway = rd.name(r.Schedule), rd.name(r.Gateway)
	if r.Limit != nil {
		l := *r.Limit
		l.Unit = keyword(&rd, l.Unit, rateUnits)
		r.Limit = &l
	}
	return RuleView{Rule: r, lost: lost{rd.unparsed}}
}

func forwardOf(f model.PortForward, desc func(string) string) ForwardView {
	var rd reader
	f.ID, f.Zone = rd.name(f.ID), rd.name(f.Zone)
	f.Protocol, f.Priority = keyword(&rd, f.Protocol, fwdProtocols), keyword(&rd, f.Priority, model.Tiers)
	f.Description = desc(f.Description)
	f.Ports, f.Target, f.TargetPort = rd.ports(f.Ports), rd.addr(f.Target), rd.port(f.TargetPort)
	return ForwardView{PortForward: f, lost: lost{rd.unparsed}}
}

func outboundRuleOf(o model.OutboundRule, desc func(string) string) OutboundRuleView {
	var rd reader
	o.ID, o.Zone = rd.name(o.ID), rd.name(o.Zone)
	o.Description = desc(o.Description)
	o.Source, o.Destination, o.Address = rd.addrs(o.Source), rd.addrs(o.Destination), rd.addr(o.Address)
	return OutboundRuleView{OutboundRule: o, lost: lost{rd.unparsed}}
}

func oneToOneOf(o model.OneToOneNAT, desc func(string) string) OneToOneView {
	var rd reader
	o.ID, o.Zone = rd.name(o.ID), rd.name(o.Zone)
	o.Description = desc(o.Description)
	o.External, o.Internal = rd.addr(o.External), rd.addr(o.Internal)
	return OneToOneView{OneToOneNAT: o, lost: lost{rd.unparsed}}
}

func scheduleOf(s model.Schedule, desc func(string) string) ScheduleView {
	var rd reader
	s.Name = rd.name(s.Name)
	s.Description = desc(s.Description)
	if s.Days != nil {
		days := make([]string, 0, len(s.Days))
		for _, d := range s.Days {
			if day, ok := model.Weekday(d); ok {
				days = append(days, strings.ToLower(day))
			} else {
				rd.unparsed++
			}
		}
		s.Days = days
	}
	s.Start, s.End = rd.clock(s.Start), rd.clock(s.End)
	return ScheduleView{Schedule: s, lost: lost{rd.unparsed}}
}

// parseAlias reads each entry of an alias by the parser of its kind. An
// entry that is a URL gives its host and nothing else; any other entry that
// is no value of its kind is counted and not sent.
func parseAlias(a model.Alias, desc func(string) string) AliasView {
	var rd reader
	v := AliasView{Name: rd.name(a.Name), Type: keyword(&rd, a.Type, aliasTypes), Description: desc(a.Description), Entries: []string{}}
	for _, e := range a.Entries {
		switch {
		case model.IsURLEntry(e):
			if h := ListHost(e); !slices.Contains(v.ListsFrom, h) {
				v.ListsFrom = append(v.ListsFrom, h)
			}
		default:
			if s, ok := entryText(a.Type, e); ok {
				v.Entries = append(v.Entries, s)
			} else {
				rd.unparsed++
			}
		}
	}
	v.Unparsed = rd.unparsed
	return v
}

// entryText is the written form of an alias entry that reads as a value of
// the alias's kind.
func entryText(kind model.AliasType, e string) (string, bool) {
	e = strings.TrimSpace(e)
	switch kind {
	case model.AliasHosts:
		return addrText(e)
	case model.AliasPorts:
		pr, err := model.ParsePortRange(e)
		return pr.String(), err == nil
	case model.AliasGeoIP:
		if len(e) == 2 && asciiLetter(e[0]) && asciiLetter(e[1]) {
			return strings.ToLower(e), true
		}
	case model.AliasASN:
		n, err := model.ParseASN(e)
		return model.FormatASN(n), err == nil
	}
	return "", false
}

func asciiLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// ListHost gives the host of a list URL and nothing else: the entry must
// parse, have the scheme http or https, hold no white space and have a host
// that is a plain name or an IP literal. The result is the host in lower
// case, without a port and without a trailing dot; anything else gives "a
// URL".
func ListHost(entry string) string {
	const none = "a URL"
	if strings.ContainsFunc(entry, unicode.IsSpace) {
		return none
	}
	u, err := url.Parse(entry)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return none
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || len(host) > maxHostName || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") || strings.ContainsFunc(host, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '.' && r != '_' && r != ':'
	}) {
		return none
	}
	return host
}

func compareDeviceEntry(a, b deviceEntry) int {
	switch {
	case a.first.IsValid() && !b.first.IsValid():
		return -1
	case !a.first.IsValid() && b.first.IsValid():
		return 1
	}
	return cmp.Or(a.first.Compare(b.first), cmp.Compare(a.view.Name, b.view.Name), cmp.Compare(a.view.Source, b.view.Source), cmp.Compare(a.view.MAC, b.view.MAC))
}

func firstAddr(d DeviceView) netip.Addr {
	if len(d.Addresses) == 0 {
		return netip.Addr{}
	}
	a, _ := netip.ParseAddr(d.Addresses[0])
	return a
}

// addrSet is the addresses and networks in the view's address fields. The
// devices' own are left out when only the draft's fields are wanted.
func (v ContextView) addrSet(devices bool) AddrSet {
	out := AddrSet{}
	add := func(s string) {
		if p, ok := canon(s); ok {
			out[p] = true
		}
	}
	for _, in := range v.Interfaces {
		for _, s := range in.Addresses {
			add(s)
			if p, err := netip.ParsePrefix(s); err == nil {
				if host, ok := canonAddr(p.Addr()); ok {
					out[host] = true
				}
			}
		}
	}
	for _, g := range v.Gateways {
		add(g.Address)
	}
	for _, a := range v.Aliases {
		if a.Type == model.AliasHosts {
			for _, s := range a.Entries {
				add(s)
			}
		}
	}
	for _, p := range v.Peers {
		for _, s := range p.AllowedAddresses {
			add(s)
		}
	}
	endpoint := func(e model.Endpoint) {
		for _, s := range e.Addresses {
			add(s)
		}
	}
	for _, r := range v.Rules {
		endpoint(r.Source)
		endpoint(r.Destination)
	}
	for _, f := range v.PortForwards {
		add(f.Target)
	}
	for _, o := range v.Outbound.Rules {
		for _, s := range o.Source {
			add(s)
		}
		for _, s := range o.Destination {
			add(s)
		}
		add(o.Address)
	}
	for _, o := range v.OneToOne {
		add(o.External)
		add(o.Internal)
	}
	if devices {
		for _, d := range v.Devices {
			for _, s := range d.Addresses {
				add(s)
			}
		}
	}
	return out
}

// markNamed notes the leases whose address one of the draft's address fields
// names, which the cut keeps longest.
func (b *builder) markNamed(t *trim, fields AddrSet) {
	for i := range t.leases {
		l := &t.leases[i]
		l.named = slices.ContainsFunc(l.addrs, func(a netip.Addr) bool {
			p, ok := canonAddr(a)
			return ok && fields[p]
		})
	}
}

// cut takes the next step toward the cap, in a fixed order, and reports
// whether there was one. Every step goes down to none before the next starts.
func (b *builder) cut(t *trim) bool {
	switch {
	case len(t.leases) > 0:
		cutLeases(t)
	case t.aliasEntries != 0:
		switch t.aliasEntries {
		case -1:
			t.aliasEntries = 16
		case 16:
			t.aliasEntries = 4
		default:
			t.aliasEntries = 0
		}
	case !t.noDesc:
		t.noDesc = true
	case t.rules+t.forwards+t.outbound+t.oneToOne > 0:
		t.rules, t.forwards, t.outbound, t.oneToOne = t.rules/2, t.forwards/2, t.outbound/2, t.oneToOne/2
	case t.static > 0:
		t.static /= 2
	case t.peers > 0:
		t.peers /= 2
	case t.aliases+t.schedules > 0:
		t.aliases, t.schedules = t.aliases/2, t.schedules/2
	default:
		return false
	}
	return true
}

// cutLeases takes half of the leases no address field names, or half of all
// when every one is named. Each lease taken is the least recently renewed on
// the interface that holds the most, so a device that floods one network
// with leases crowds out that network's and no other's.
func cutLeases(t *trim) {
	pool := map[string][]int{}
	n := 0
	for _, named := range []bool{false, true} {
		for i, l := range t.leases {
			if l.named == named {
				pool[l.iface] = append(pool[l.iface], i)
				n++
			}
		}
		if n > 0 {
			break
		}
	}
	for _, idx := range pool {
		slices.SortFunc(idx, func(x, y int) int {
			return cmp.Or(t.leases[x].seen.Compare(t.leases[y].seen), cmp.Compare(t.leases[x].view.Addresses[0], t.leases[y].view.Addresses[0]))
		})
	}
	drop := map[int]bool{}
	for range (n + 1) / 2 {
		best, found := "", false
		for iface, idx := range pool {
			if len(idx) > 0 && (!found || len(idx) > len(pool[best]) || len(idx) == len(pool[best]) && iface < best) {
				best, found = iface, true
			}
		}
		if !found {
			break
		}
		drop[pool[best][0]] = true
		pool[best] = pool[best][1:]
	}
	kept := t.leases[:0:0]
	for i, l := range t.leases {
		if !drop[i] {
			kept = append(kept, l)
		}
	}
	t.leases = kept
}

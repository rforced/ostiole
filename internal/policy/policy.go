// Package policy turns per-rule gateway selection into kernel routing.
// The firewall marks a packet with the mark of the gateway or gateway
// group its rule chose; this package gives each of those marks a routing
// table holding the matching default route, and the ip rules that send
// marked packets there.
package policy

import (
	"net"
	"net/netip"
	"slices"
	"sort"

	"ostiole/internal/model"
)

// Tailscale puts its own ip rules at 5210, 5230, 5250 (bypass mark
// 0x80000/0xff0000) and 5270 (lookup 52). Ostiole sits ahead of them so an
// exit node's default route in table 52 never takes over the router:
// TailnetPriority keeps tailnet destinations in table 52 winning for
// everyone except tailscaled's own packets, and MainPriority jumps
// everything else over Tailscale's rules to the kernel's main lookup at
// 32766.
const (
	// TailnetPriority looks up Tailscale's table 52 without its default
	// route for every packet not carrying Tailscale's bypass mark.
	TailnetPriority = 4100

	// TranslatePriorityBase is where the rules of tunnels that show networks
	// under other prefixes start, one each. They come before every gateway's:
	// the real networks they route have this side's numbers, which the main
	// table would otherwise answer.
	TranslatePriorityBase = 4200

	// LinePriorityBase is where the lines' rules start, one each (ADR-0004).
	// They come before every gateway's, so an answer goes back out its line
	// even when a rule routed its connection's first packet elsewhere.
	LinePriorityBase = TranslatePriorityBase + model.MaxPolicyTargets

	// RulePriorityBase is where Ostiole's gateway ip rules start. Each target
	// uses two consecutive priorities.
	RulePriorityBase = 4500

	// SourcePriority holds the rules that keep WireGuard's answers on the line
	// a peer called: the suppress rules at it, the lookups one after. They come
	// after every gateway's, so a lookup a gateway's mark routes keeps it.
	SourcePriority = RulePriorityBase + 2*(model.MaxPolicyTargets+1)

	// MainPriority jumps every packet not carrying Tailscale's bypass mark
	// straight to the kernel's main lookup at 32766, past Tailscale's 5270.
	MainPriority = 5200
)

// Tailscale's routing constants and the kernel's main lookup priority.
const (
	tailscaleTable      = 52
	tailscaleBypassMark = 0x80000
	tailscaleBypassMask = 0xff0000
	mainRulePriority    = 32766

	// Earlier releases placed Ostiole's rules here; ownPriority still covers
	// both ranges so an upgrade removes them on the first pass and Clear
	// removes both old and new.
	oldTranslatePriorityBase = 21000
	oldRulePriorityBase      = 22000
)

// Hop is one gateway as the monitor currently sees it.
type Hop struct {
	Gateway string
	// Address is the resolved next hop (the gateway's typed address of either
	// family, or its learned IPv4 one); a gateway with neither Address nor
	// Address6 cannot carry traffic yet.
	Address string
	// Address6 is the learned IPv6 next hop of an address-less gateway.
	Address6  string `json:",omitempty"`
	Interface string
	// Device is a tunnel gateway: traffic goes into its interface with no
	// next hop, in the families V4 and V6 say it carries.
	Device bool
	V4     bool
	V6     bool
	// Online is the monitor's verdict. A gateway it has not probed yet
	// counts as online: a router that just booted should still route.
	Online bool
	// OnlineV4 and OnlineV6 are the verdict per family of a hop that is not a
	// tunnel; Online alone judges a tunnel.
	OnlineV4 bool `json:",omitempty"`
	OnlineV6 bool `json:",omitempty"`
}

// NewHop describes a gateway as a hop: a next hop at address, or for a
// tunnel gateway the tunnel itself.
func NewHop(cfg *model.Config, g model.Gateway, address string, online bool) Hop {
	h := Hop{Gateway: g.Name, Address: address, Interface: g.Interface, Online: online}
	if cfg.TunnelGateway(g) {
		h.Address, h.Device = "", true
		h.V4, h.V6 = cfg.TunnelFamilies(g)
		return h
	}
	h.OnlineV4 = h.address(true) != nil && online
	h.OnlineV6 = h.address(false) != nil && online
	return h
}

// NewFamilyHop describes a gateway as a hop with per-family next hops and verdicts.
func NewFamilyHop(cfg *model.Config, g model.Gateway, address, address6 string, onlineV4, onlineV6 bool) Hop {
	if cfg.TunnelGateway(g) {
		return NewHop(cfg, g, "", onlineV4 || onlineV6)
	}
	h := Hop{
		Gateway:   g.Name,
		Address:   address,
		Address6:  address6,
		Interface: g.Interface,
	}
	up4 := h.address(true) != nil && onlineV4
	up6 := h.address(false) != nil && onlineV6
	h.Online = up4 || up6
	h.OnlineV4 = up4
	h.OnlineV6 = up6
	return h
}

// usable reports whether the hop has somewhere to send traffic: a next
// hop in either family, or a tunnel.
func (h Hop) usable() bool { return h.Address != "" || h.Address6 != "" || h.Device }

// carries reports whether a tunnel hop takes traffic of a family.
func (h Hop) carries(v4 bool) bool {
	if v4 {
		return h.V4
	}
	return h.V6
}

// online reports whether a hop that is not a tunnel is online in a family.
func (h Hop) online(v4 bool) bool {
	if v4 {
		return h.OnlineV4
	}
	return h.OnlineV6
}

// address returns the hop's next-hop IP in the requested family, or nil.
func (h Hop) address(v4 bool) net.IP {
	if v4 {
		if ip := net.ParseIP(h.Address); ip != nil && ip.To4() != nil {
			return ip
		}
		return nil
	}
	if h.Address6 != "" {
		if ip := net.ParseIP(h.Address6); ip != nil && ip.To4() == nil {
			return ip
		}
		return nil
	}
	if ip := net.ParseIP(h.Address); ip != nil && ip.To4() == nil {
		return ip
	}
	return nil
}

// ActiveHop is one next hop a target currently sends a family's traffic to.
type ActiveHop struct {
	Address   string
	Interface string
}

// Target is one destination rules can route through: the mark the firewall
// sets, the routing table that answers it, and the gateways behind it.
type Target struct {
	Name  string `json:"name"`
	Group bool   `json:"group,omitempty"`
	Mark  uint32 `json:"mark"`
	Table int    `json:"table"`
	// Index is the target's number, the one in its mark and its table, and
	// it fixes the ip rule priorities.
	Index int `json:"index"`
	// Tiers holds the usable hops, best tier first. Hops inside one tier
	// are used together and the kernel spreads connections over them.
	Tiers [][]Hop `json:"tiers,omitempty"`
	// Block drops traffic when no hop is online, instead of letting it out
	// the ordinary default route. It is what a tunnel that must not leak
	// needs.
	Block bool `json:"block,omitempty"`
	// Networks, for a tunnel that shows its peers' networks under other
	// prefixes, are the real networks its table routes into Tunnel. Such
	// a target has no tiers.
	Networks []netip.Prefix `json:"networks,omitempty"`
	Tunnel   string         `json:"tunnel,omitempty"`
	// Line, for an interface in an external zone, is that interface
	// (ADR-0037). Its table copies the main table's routes out of it, and
	// the line's mark sends there the answers to what came in on it.
	Line string `json:"line,omitempty"`
	// IntoV4 and IntoV6 give a tunnel's line a default route into it in
	// those families: the main table has none out of a tunnel.
	IntoV4 bool `json:"-"`
	IntoV6 bool `json:"-"`
	// Ports are the listen ports of the tunnels that take calls. While the
	// line is Up, WireGuard's answers from its addresses on them leave by
	// it too.
	Ports []uint16 `json:"-"`
	Up    bool     `json:"-"`
}

// Lines are cfg's lines as targets (ADR-0037). up says whether the monitor
// has a gateway on a line answering, nil that every line counts as up.
// While a line has none, WireGuard's answers from its addresses follow the
// main table, so a tunnel this router dials can move to another line.
func Lines(cfg *model.Config, up func(iface string) bool) []Target {
	var ports []uint16
	for _, in := range cfg.Interfaces {
		if in.Enabled && in.WireGuard != nil && in.WireGuard.ListenPort != 0 {
			ports = append(ports, in.WireGuard.ListenPort)
		}
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	var out []Target
	for _, l := range cfg.ReplyLines() {
		t := Target{Name: l.Interface, Line: l.Interface, Mark: l.Mark, Table: l.Table, Index: l.Index,
			Up: up == nil || up(l.Interface)}
		// WireGuard answers from a line under it, never from a tunnel.
		if in, ok := cfg.Interface(l.Interface); ok && !in.Tunnel() && in.Tailscale == nil {
			t.Ports = ports
		}
		for _, g := range cfg.Gateways {
			if g.Enabled && g.Interface == l.Interface && cfg.TunnelGateway(g) {
				v4, v6 := cfg.TunnelFamilies(g)
				t.IntoV4, t.IntoV6 = t.IntoV4 || v4, t.IntoV6 || v6
			}
		}
		out = append(out, t)
	}
	return out
}

// Translations are the tunnels that show networks behind their peers
// under other prefixes, as targets whose tables route those networks into
// them.
func Translations(cfg *model.Config) []Target {
	var out []Target
	for _, tt := range cfg.TranslateTargets() {
		out = append(out, Target{
			Name: tt.Tunnel, Mark: tt.Mark, Table: tt.Table, Index: int(tt.Mark >> model.PolicyMarkShift),
			Networks: tt.Networks, Tunnel: tt.Tunnel,
		})
	}
	return out
}

// Priorities returns the ip rule priorities this target owns: the first
// consults the main table without its default route, the second is the
// policy table itself.
func (t Target) Priorities() (suppress, lookup int) {
	return RulePriorityBase + 2*t.Index, RulePriorityBase + 2*t.Index + 1
}

// Online reports whether any hop can carry traffic right now.
func (t Target) Online() bool {
	for _, tier := range t.Tiers {
		for _, h := range tier {
			if h.Device {
				if h.Online {
					return true
				}
				continue
			}
			if (h.address(true) != nil && h.online(true)) || (h.address(false) != nil && h.online(false)) {
				return true
			}
		}
	}
	return false
}

// ActiveHops returns the next hops the target currently uses, IPv4 first then IPv6.
func (t Target) ActiveHops() []ActiveHop {
	var out []ActiveHop
	for _, v4 := range []bool{true, false} {
		for _, tier := range t.Tiers {
			var found []ActiveHop
			tunnel := false
			for _, h := range tier {
				if h.Device {
					if !h.Online {
						continue
					}
					tunnel = true
					if h.carries(v4) {
						found = append(found, ActiveHop{Interface: h.Interface})
					}
					continue
				}
				if !h.online(v4) {
					continue
				}
				if ip := h.address(v4); ip != nil {
					found = append(found, ActiveHop{Address: ip.String(), Interface: h.Interface})
				}
			}
			if len(found) > 0 {
				for _, ah := range found {
					if !slices.Contains(out, ah) {
						out = append(out, ah)
					}
				}
				break
			}
			if tunnel {
				break
			}
		}
	}
	return out
}

// Plan pairs the marks the firewall hands out with the gateways behind
// them. hops says what the monitor knows about each gateway by name;
// gateways missing from it are unusable until one is resolved.
func Plan(cfg *model.Config, hops map[string]Hop) []Target {
	targets := cfg.PolicyTargets()
	out := make([]Target, 0, len(targets))
	for _, pt := range targets {
		t := Target{Name: pt.Name, Group: pt.Group, Mark: pt.Mark, Table: pt.Table,
			Index: int(pt.Mark >> model.PolicyMarkShift)}
		if !pt.Group {
			if h, ok := hops[pt.Name]; ok && h.usable() {
				t.Tiers = [][]Hop{{h}}
			}
			// A tunnel gateway on its own blocks when it is down: a way out
			// that falls back to the WAN leaks what it was meant to hide.
			// A fallback is a group with a WAN in a later tier.
			if g, ok := cfg.Gateway(pt.Name); ok && cfg.TunnelGateway(*g) {
				t.Block = true
			}
			out = append(out, t)
			continue
		}
		g, ok := cfg.GatewayGroup(pt.Name)
		if !ok {
			continue
		}
		t.Block = g.OnDown == model.OnDownBlock
		t.Tiers = tiers(g, hops)
		out = append(out, t)
	}
	return out
}

// tiers groups a gateway group's members by tier, best first, keeping only
// members the monitor has resolved an address for.
func tiers(g *model.GatewayGroup, hops map[string]Hop) [][]Hop {
	byTier := map[int][]Hop{}
	for _, m := range g.Members {
		h, ok := hops[m.Gateway]
		if !ok || !h.usable() {
			continue
		}
		byTier[m.Tier] = append(byTier[m.Tier], h)
	}
	levels := make([]int, 0, len(byTier))
	for tier := range byTier {
		levels = append(levels, tier)
	}
	sort.Ints(levels)
	out := make([][]Hop, 0, len(levels))
	for _, tier := range levels {
		out = append(out, byTier[tier])
	}
	return out
}

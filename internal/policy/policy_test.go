package policy

import (
	"net"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
)

func testConfig() *model.Config {
	return &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "primary", Enabled: true, Interface: "eth0"},
			{Name: "backup", Enabled: true, Interface: "eth1", Address: "198.51.100.1"},
			{Name: "parked", Enabled: false, Interface: "eth1", Address: "198.51.100.9"},
		},
		GatewayGroups: []model.GatewayGroup{
			{Name: "balanced", Enabled: true, Members: []model.GatewayMember{
				{Gateway: "primary", Tier: 0},
				{Gateway: "backup", Tier: 1},
			}},
			{Name: "tunnel", Enabled: true, OnDown: model.OnDownBlock, Members: []model.GatewayMember{
				{Gateway: "primary"},
				{Gateway: "backup"},
			}},
			{Name: "off", Members: []model.GatewayMember{{Gateway: "backup"}}},
		},
	}
}

func liveHops() map[string]Hop {
	return map[string]Hop{
		"primary": {Gateway: "primary", Address: "203.0.113.1", Interface: "eth0", Online: true, OnlineV4: true},
		"backup":  {Gateway: "backup", Address: "198.51.100.1", Interface: "eth1", Online: true, OnlineV4: true},
	}
}

func targetByName(targets []Target, name string) (Target, bool) {
	for _, t := range targets {
		if t.Name == name {
			return t, true
		}
	}
	return Target{}, false
}

// Marks and table ids come from the sorted list of enabled names, so the
// firewall and the routing tables agree without sharing state. The fourth
// name is number 5: 4 is reserved for Tailscale.
func TestPlanNumbersEnabledTargetsByName(t *testing.T) {
	t.Parallel()
	targets := Plan(testConfig(), liveHops())

	want := []struct {
		name  string
		mark  uint32
		table int
		index int
	}{
		{"backup", 0x10000, 2201, 1},
		{"balanced", 0x20000, 2202, 2},
		{"primary", 0x30000, 2203, 3},
		{"tunnel", 0x50000, 2205, 5},
	}
	if len(targets) != len(want) {
		t.Fatalf("planned %d targets, want %d: %+v", len(targets), len(want), targets)
	}
	for i, w := range want {
		got := targets[i]
		if got.Name != w.name || got.Mark != w.mark || got.Table != w.table || got.Index != w.index {
			t.Errorf("target %d = %+v, want %s mark 0x%x table %d index %d",
				i, got, w.name, w.mark, w.table, w.index)
		}
	}
	if _, ok := targetByName(targets, "parked"); ok {
		t.Error("a disabled gateway should get no mark")
	}
	if _, ok := targetByName(targets, "off"); ok {
		t.Error("a disabled group should get no mark")
	}
}

func TestPrioritiesDoNotOverlap(t *testing.T) {
	t.Parallel()
	seen := map[int]string{}
	for _, tg := range Plan(testConfig(), liveHops()) {
		suppress, lookup := tg.Priorities()
		for _, p := range []int{suppress, lookup} {
			if other, dup := seen[p]; dup {
				t.Errorf("priority %d is used by both %s and %s", p, other, tg.Name)
			}
			seen[p] = tg.Name
			if !ownPriority(p) {
				t.Errorf("priority %d for %s is outside the range Ostiole reconciles", p, tg.Name)
			}
		}
	}
}

func TestPlanGroupsMembersByTier(t *testing.T) {
	t.Parallel()
	tg, ok := targetByName(Plan(testConfig(), liveHops()), "balanced")
	if !ok {
		t.Fatal("group missing from the plan")
	}
	if len(tg.Tiers) != 2 {
		t.Fatalf("tiers = %+v, want one per tier", tg.Tiers)
	}
	if len(tg.Tiers[0]) != 1 || tg.Tiers[0][0].Gateway != "primary" {
		t.Errorf("best tier = %+v, want primary alone", tg.Tiers[0])
	}
	if len(tg.Tiers[1]) != 1 || tg.Tiers[1][0].Gateway != "backup" {
		t.Errorf("second tier = %+v, want backup", tg.Tiers[1])
	}
	if tg.Block {
		t.Error("a fallback group must not block")
	}
}

func TestPlanSharesOneTier(t *testing.T) {
	t.Parallel()
	tg, ok := targetByName(Plan(testConfig(), liveHops()), "tunnel")
	if !ok {
		t.Fatal("group missing from the plan")
	}
	if len(tg.Tiers) != 1 || len(tg.Tiers[0]) != 2 {
		t.Fatalf("tiers = %+v, want both members sharing one tier", tg.Tiers)
	}
	if !tg.Block {
		t.Error("a group set to block should say so")
	}
}

// A gateway the monitor has not resolved yet cannot carry traffic, and a
// plain gateway target without a hop leaves its table empty.
func TestPlanSkipsUnresolvedGateways(t *testing.T) {
	t.Parallel()
	hops := map[string]Hop{
		"backup": {Gateway: "backup", Address: "198.51.100.1", Interface: "eth1", Online: true, OnlineV4: true},
	}
	targets := Plan(testConfig(), hops)

	primary, _ := targetByName(targets, "primary")
	if len(primary.Tiers) != 0 {
		t.Errorf("unresolved gateway got hops: %+v", primary.Tiers)
	}
	if primary.Online() {
		t.Error("a target with no hops cannot be online")
	}
	balanced, _ := targetByName(targets, "balanced")
	if len(balanced.Tiers) != 1 || balanced.Tiers[0][0].Gateway != "backup" {
		t.Errorf("group tiers = %+v, want only the resolved member", balanced.Tiers)
	}
}

func TestOnlineFollowsHops(t *testing.T) {
	t.Parallel()
	hops := liveHops()
	hops["primary"] = Hop{Gateway: "primary", Address: "203.0.113.1", Interface: "eth0"}
	hops["backup"] = Hop{Gateway: "backup", Address: "198.51.100.1", Interface: "eth1"}
	tg, _ := targetByName(Plan(testConfig(), hops), "balanced")
	if tg.Online() {
		t.Error("every member is down, so the target is not online")
	}
}

// wayOutConfig is a router with a tunnel to a provider that carries IPv4,
// a gateway through it, and a group that falls back to the WAN.
func wayOutConfig() *model.Config {
	return &model.Config{
		Version: model.SchemaVersion,
		Interfaces: []model.Interface{{
			Name: "tun0", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "10.66.1.2/32"},
			WireGuard: &model.WireGuard{Peers: []model.WireGuardPeer{
				{Name: "provider", Enabled: true, AllowedIPs: []string{"0.0.0.0/0", "::/0"}},
			}},
		}},
		Gateways: []model.Gateway{
			{Name: "vpn", Enabled: true, Interface: "tun0", Monitor: "10.64.0.1"},
			{Name: "wan", Enabled: true, Interface: "wan0", Address: "203.0.113.1"},
			{Name: "wan6", Enabled: true, Interface: "wan0", Address: "2001:db8:1::1"},
		},
		GatewayGroups: []model.GatewayGroup{{Name: "private", Enabled: true, Members: []model.GatewayMember{
			{Gateway: "vpn", Tier: 1}, {Gateway: "wan", Tier: 2}, {Gateway: "wan6", Tier: 2},
		}}},
	}
}

// wayOutHops describes every gateway of wayOutConfig as the monitor would,
// the tunnel online or not.
func wayOutHops(cfg *model.Config, tunnelUp bool) map[string]Hop {
	hops := map[string]Hop{}
	for _, g := range cfg.Gateways {
		hops[g.Name] = NewHop(cfg, g, g.Address, g.Name != "vpn" || tunnelUp)
	}
	return hops
}

func TestNewHopMakesATunnelGatewayADevice(t *testing.T) {
	cfg := wayOutConfig()
	h := NewHop(cfg, cfg.Gateways[0], "10.66.1.1", true)
	if !h.Device || h.Address != "" || h.Interface != "tun0" {
		t.Errorf("tunnel hop = %+v, want the device with no next hop", h)
	}
	// The tunnel has no IPv6 address, so its peer's ::/0 carries nothing.
	if !h.V4 || h.V6 {
		t.Errorf("families = %v, %v; want IPv4 alone", h.V4, h.V6)
	}
	if w := NewHop(cfg, cfg.Gateways[1], "203.0.113.1", true); w.Device || w.Address != "203.0.113.1" {
		t.Errorf("WAN hop = %+v, want its next hop", w)
	}

	// A Tailscale exit-node gateway is a device hop in both families.
	tsCfg := &model.Config{
		Version: model.SchemaVersion,
		Interfaces: []model.Interface{{
			Name: model.TailscaleDevice, Enabled: true, Tailscale: &model.Tailscale{Port: 41641},
		}},
		Gateways: []model.Gateway{{
			Name: "amsterdam", Enabled: true, Interface: model.TailscaleDevice, ExitNode: "ams-1",
		}},
	}
	eh := NewHop(tsCfg, tsCfg.Gateways[0], "100.64.0.9", true)
	if !eh.Device || eh.Address != "" || eh.Interface != model.TailscaleDevice || !eh.V4 || !eh.V6 {
		t.Errorf("exit-node hop = %+v, want dual-stack device hop on %s", eh, model.TailscaleDevice)
	}
}

// A tunnel gateway on its own blocks while it is down, where an ordinary
// gateway falls back to the main table.
func TestPlanBlocksALoneTunnelGateway(t *testing.T) {
	cfg := wayOutConfig()
	targets := Plan(cfg, wayOutHops(cfg, false))
	vpn, _ := targetByName(targets, "vpn")
	if !vpn.Block {
		t.Error("a lone tunnel gateway would fall back to the WAN while down")
	}
	if len(vpn.Tiers) != 1 || !vpn.Tiers[0][0].Device {
		t.Errorf("tiers = %+v, want the tunnel", vpn.Tiers)
	}
	if vpn.Online() {
		t.Error("a tunnel gateway that is down counts as online")
	}
	if wan, _ := targetByName(targets, "wan"); wan.Block {
		t.Error("an ordinary gateway blocks")
	}
	private, _ := targetByName(targets, "private")
	if private.Block || len(private.Tiers) != 2 {
		t.Errorf("group = %+v, want two tiers falling back", private)
	}
	if !targetsOnline(Plan(cfg, wayOutHops(cfg, true)), "vpn") {
		t.Error("a tunnel gateway that is up counts as offline")
	}
}

func targetsOnline(targets []Target, name string) bool {
	t, ok := targetByName(targets, name)
	return ok && t.Online()
}

// Lines come numbered from the configuration with what their tables need:
// the listen ports whose answers stay on a line while it is up, and for a
// tunnel's line the families its table sends into the tunnel. A tunnel's
// line gets no ports, since WireGuard answers from the line under it.
func TestLinesCarryTheirPortsAndTunnels(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Zones:   []model.Zone{{Name: "wan", External: true}, {Name: "vpn", External: true}, {Name: "phones"}},
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true},
			{Name: "eth1", Zone: "wan", Enabled: true},
			{Name: "wg0", Zone: "phones", Enabled: true, WireGuard: &model.WireGuard{ListenPort: 51820}},
			{Name: "wg2", Zone: "phones", Enabled: true, WireGuard: &model.WireGuard{ListenPort: 443}},
			{Name: "wg3", Zone: "phones", WireGuard: &model.WireGuard{ListenPort: 51823}},
			{
				Name: "wg1", Zone: "vpn", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "10.66.1.2/32"}, IPv6: model.IPv6{Mode: model.AddrNone},
				WireGuard: &model.WireGuard{Peers: []model.WireGuardPeer{{
					Name: "provider", Enabled: true, AllowedIPs: []string{"0.0.0.0/0", "::/0"},
				}}},
			},
		},
		Gateways: []model.Gateway{{Name: "vpn", Enabled: true, Interface: "wg1"}},
	}
	lines := Lines(cfg, func(iface string) bool { return iface != "eth1" })
	if len(lines) != 3 {
		t.Fatalf("lines = %+v, want eth0, eth1 and wg1", lines)
	}
	for i, want := range []struct {
		line   string
		up     bool
		ports  []uint16
		v4, v6 bool
	}{
		{"eth0", true, []uint16{443, 51820}, false, false},
		{"eth1", false, []uint16{443, 51820}, false, false},
		{"wg1", true, nil, true, false},
	} {
		got := lines[i]
		if got.Line != want.line || got.Up != want.up || !slices.Equal(got.Ports, want.ports) ||
			got.IntoV4 != want.v4 || got.IntoV6 != want.v6 {
			t.Errorf("line %d = %+v, want %+v", i, got, want)
		}
		if got.Index != i+1 || got.Mark != uint32(i+1)<<model.ReplyMarkShift || got.Table != model.ReplyTableBase+i+1 {
			t.Errorf("%s is numbered %d, mark %#x, table %d", got.Line, got.Index, got.Mark, got.Table)
		}
	}
}

// Every rule Ostiole installs sits ahead of Tailscale's 5210-5270 block:
// the tailnet lookup at 4100, translations, lines, gateways, source rules,
// and the main jump at 5200. ownPriority covers all of them plus the
// earlier 21000/22000 ranges, and never covers Tailscale's priorities.
func TestLinePrioritiesSitBetweenTheOthers(t *testing.T) {
	t.Parallel()
	lastTranslation := TranslatePriorityBase + model.MaxPolicyTargets
	firstLine, lastLine := LinePriorityBase+1, LinePriorityBase+model.MaxReplyLines
	_, lastGateway := Target{Index: model.MaxPolicyTargets}.Priorities()
	if TailnetPriority >= TranslatePriorityBase || firstLine <= lastTranslation ||
		lastLine >= RulePriorityBase || SourcePriority <= lastGateway || SourcePriority+1 >= MainPriority {
		t.Errorf("tailnet %d, translations to %d, lines %d-%d, gateways %d-%d, sources %d-%d, main %d: out of order",
			TailnetPriority, lastTranslation, firstLine, lastLine,
			RulePriorityBase+2, lastGateway, SourcePriority, SourcePriority+1, MainPriority)
	}
	for _, p := range []int{
		TailnetPriority, TranslatePriorityBase + 1, firstLine, lastLine,
		RulePriorityBase + 2, lastGateway, SourcePriority, SourcePriority + 1, MainPriority,
		oldTranslatePriorityBase + 1, oldTranslatePriorityBase + model.MaxPolicyTargets + model.MaxReplyLines,
		oldRulePriorityBase + 2, oldRulePriorityBase + 2*(model.MaxPolicyTargets+1) + 1,
	} {
		if !ownPriority(p) {
			t.Errorf("priority %d is outside the range Ostiole reconciles", p)
		}
	}
	for _, p := range []int{5210, 5230, 5250, 5270, 32766} {
		if ownPriority(p) {
			t.Errorf("priority %d must not be touched by Ostiole", p)
		}
	}
}

func TestIPv6OnlyAndDualStackLearningHopsInPlan(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "dual", Enabled: true, Interface: "wan0"},
			{Name: "v6only", Enabled: true, Interface: "wan1"},
			{Name: "v4only", Enabled: true, Interface: "wan2", Address: "192.0.2.1"},
		},
		GatewayGroups: []model.GatewayGroup{
			{Name: "failover", Enabled: true, Members: []model.GatewayMember{
				{Gateway: "dual", Tier: 0},
				{Gateway: "v6only", Tier: 1},
			}},
		},
	}
	hops := map[string]Hop{
		"dual":   NewFamilyHop(cfg, cfg.Gateways[0], "198.51.100.1", "fe80::1", true, false),
		"v6only": NewFamilyHop(cfg, cfg.Gateways[1], "", "fe80::2", false, true),
		"v4only": NewFamilyHop(cfg, cfg.Gateways[2], "192.0.2.1", "", true, false),
	}
	targets := Plan(cfg, hops)

	v6only, ok := targetByName(targets, "v6only")
	if !ok || len(v6only.Tiers) != 1 || !v6only.Online() {
		t.Fatalf("v6only target = %+v, want usable and online", v6only)
	}
	if got := v6only.ActiveHops(); !slices.Equal(got, []ActiveHop{{Address: "fe80::2", Interface: "wan1"}}) {
		t.Errorf("v6only ActiveHops = %+v", got)
	}

	// Dual has IPv4 up and IPv6 down: failover routes IPv4 via tier 0 and IPv6 via tier 1.
	group, ok := targetByName(targets, "failover")
	if !ok || len(group.Tiers) != 2 || !group.Online() {
		t.Fatalf("failover target = %+v, want two tiers online", group)
	}
	want := []ActiveHop{
		{Address: "198.51.100.1", Interface: "wan0"},
		{Address: "fe80::2", Interface: "wan1"},
	}
	if got := group.ActiveHops(); !slices.Equal(got, want) {
		t.Errorf("failover ActiveHops = %+v, want %+v", got, want)
	}

	// Both families down takes the target offline.
	hops["dual"] = NewFamilyHop(cfg, cfg.Gateways[0], "198.51.100.1", "fe80::1", false, false)
	hops["v6only"] = NewFamilyHop(cfg, cfg.Gateways[1], "", "fe80::2", false, false)
	group, _ = targetByName(Plan(cfg, hops), "failover")
	if group.Online() || len(group.ActiveHops()) != 0 {
		t.Errorf("all-down failover = online:%v active:%+v, want offline and empty", group.Online(), group.ActiveHops())
	}
}

func TestSameRouteComparesMetricForBlackholesAndIPv6Default(t *testing.T) {
	t.Parallel()
	oldV4 := &netlink.Route{Family: unix.AF_INET, Table: 2201, Type: unix.RTN_BLACKHOLE, Priority: 0}
	wantV4 := &netlink.Route{Table: 2201, Dst: defaultDst(unix.AF_INET), Type: unix.RTN_BLACKHOLE, Priority: blockMetric}
	if sameRoute(oldV4, wantV4) {
		t.Error("old default-metric IPv4 blackhole matched standing blockMetric blackhole")
	}
	newV4 := &netlink.Route{Family: unix.AF_INET, Table: 2201, Type: unix.RTN_BLACKHOLE, Priority: blockMetric}
	if !sameRoute(newV4, wantV4) {
		t.Error("standing IPv4 blackhole did not match itself")
	}

	oldV6 := &netlink.Route{Family: unix.AF_INET6, Table: 2201, Type: unix.RTN_BLACKHOLE, Priority: 1024}
	wantV6 := &netlink.Route{Table: 2201, Dst: defaultDst(unix.AF_INET6), Type: unix.RTN_BLACKHOLE, Priority: blockMetric}
	if sameRoute(oldV6, wantV6) {
		t.Error("old default-metric IPv6 blackhole matched standing blockMetric blackhole")
	}
	newV6 := &netlink.Route{Family: unix.AF_INET6, Table: 2201, Type: unix.RTN_BLACKHOLE, Priority: blockMetric}
	if !sameRoute(newV6, wantV6) {
		t.Error("standing IPv6 blackhole did not match itself")
	}

	// Unicast IPv6 requested with Priority 0 reads back from kernel at 1024.
	kernV6 := &netlink.Route{Family: unix.AF_INET6, Table: 2201, Type: unix.RTN_UNICAST, LinkIndex: 2, Gw: net.ParseIP("fe80::1"), Priority: 1024}
	askV6 := &netlink.Route{Table: 2201, Dst: defaultDst(unix.AF_INET6), LinkIndex: 2, Gw: net.ParseIP("fe80::1")}
	if !sameRoute(kernV6, askV6) {
		t.Error("IPv6 unicast default route at kernel metric 1024 did not match Priority 0 request")
	}
}

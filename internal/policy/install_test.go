package policy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
)

func policyRules(t *testing.T) map[int]netlink.Rule {
	t.Helper()
	rules, err := netlink.Rules(unix.AF_INET)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	out := map[int]netlink.Rule{}
	for _, r := range rules {
		if ownPriority(r.Priority) {
			out[r.Priority] = r
		}
	}
	return out
}

func tableRoutes(t *testing.T, table int) []netlink.Route {
	t.Helper()
	routes, err := netlink.Routes(unix.AF_INET, netlink.RouteFilter{Table: table})
	if err != nil {
		t.Fatalf("list table %d: %v", table, err)
	}
	return routes
}

// TestSyncInstallsAndReconciles drives the installer against a real
// kernel: routes and rules appear, a second pass with the same plan
// changes nothing, failover rewrites the table, and a shrinking plan takes
// the leftovers away.
func TestSyncInstallsAndReconciles(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}

	netnstest.Dummy(t, "wan0", "203.0.113.2/24")
	netnstest.Dummy(t, "wan1", "198.51.100.2/24")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "primary", Enabled: true, Interface: "wan0", Address: "203.0.113.1"},
			{Name: "backup", Enabled: true, Interface: "wan1", Address: "198.51.100.1"},
		},
		GatewayGroups: []model.GatewayGroup{
			{Name: "failover", Enabled: true, Members: []model.GatewayMember{
				{Gateway: "primary", Tier: 0},
				{Gateway: "backup", Tier: 1},
			}},
		},
	}
	hops := map[string]Hop{
		"primary": {Gateway: "primary", Address: "203.0.113.1", Interface: "wan0", Online: true, OnlineV4: true},
		"backup":  {Gateway: "backup", Address: "198.51.100.1", Interface: "wan1", Online: true, OnlineV4: true},
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))

	targets := Plan(cfg, hops)
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("first sync: %v", err)
	}

	group, ok := targetByName(targets, "failover")
	if !ok {
		t.Fatal("group missing from the plan")
	}
	routes := tableRoutes(t, group.Table)
	if len(routes) != 1 || !routes[0].Gw.Equal(net.ParseIP("203.0.113.1")) {
		t.Fatalf("group table = %+v, want the best tier's gateway", routes)
	}

	// Two bracket rules (tailnet and main) plus two rules per target: the
	// main table without its default route, then the policy table.
	rules := policyRules(t)
	if len(rules) != 2+2*len(targets) {
		t.Fatalf("installed %d rules, want %d", len(rules), 2+2*len(targets))
	}
	suppress, lookup := group.Priorities()
	if r := rules[suppress]; r.Table != unix.RT_TABLE_MAIN || r.SuppressPrefixlen != 0 || r.Mark != group.Mark {
		t.Errorf("suppress rule = %+v, want main table with the default route hidden", r)
	}
	if r := rules[lookup]; r.Table != group.Table || r.Mark != group.Mark {
		t.Errorf("lookup rule = %+v, want table %d", r, group.Table)
	}
	if mask := rules[lookup].Mask; mask != model.PolicyMarkMask {
		t.Errorf("lookup rule mask = %v, want the Ostiole mark mask", rules[lookup].Mask)
	}

	// The kernel's copy has to compare equal to what the installer would
	// put there, or every pass would delete and reinstall the route and
	// leave a gap each time.
	want := inst.routeFor(group, unix.AF_INET)
	if kernel := tableRoutes(t, group.Table); !sameRoute(&kernel[0], want) {
		t.Errorf("the kernel's route %+v does not match the desired %+v, so policy routes would churn",
			kernel[0], want)
	}
	if kernel := policyRules(t)[lookup]; kernel != rulesFor(group, unix.AF_INET)[1] {
		t.Errorf("the kernel's ip rule %+v does not match the desired one, so rules would churn", kernel)
	}

	// Running again with the same plan must not disturb anything.
	before := tableRoutes(t, group.Table)[0]
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if after := tableRoutes(t, group.Table); len(after) != 1 || !sameRoute(&before, &after[0]) {
		t.Errorf("idempotent sync changed the route: %+v -> %+v", before, after)
	}

	// The best tier dies: the group falls to the next one.
	hops["primary"] = Hop{Gateway: "primary", Address: "203.0.113.1", Interface: "wan0"}
	if err := inst.Sync(Plan(cfg, hops)); err != nil {
		t.Fatalf("failover sync: %v", err)
	}
	routes = tableRoutes(t, group.Table)
	if len(routes) != 1 || !routes[0].Gw.Equal(net.ParseIP("198.51.100.1")) {
		t.Fatalf("after failover = %+v, want the backup gateway", routes)
	}
	primary, _ := targetByName(Plan(cfg, hops), "primary")
	if r := tableRoutes(t, primary.Table); len(r) != 0 {
		t.Errorf("a dead gateway kept its own table: %+v, want traffic to fall back", r)
	}

	// Removing the group takes its table and rules with it.
	cfg.GatewayGroups = nil
	if err := inst.Sync(Plan(cfg, hops)); err != nil {
		t.Fatalf("shrinking sync: %v", err)
	}
	if r := tableRoutes(t, group.Table); len(r) != 0 {
		t.Errorf("stale routes left behind: %+v", r)
	}
	if rules := policyRules(t); len(rules) != 4 {
		t.Errorf("rules after removal = %d, want the bracket pair plus the surviving gateway's pair", len(rules))
	}

	if err := inst.Clear(); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if rules := policyRules(t); len(rules) != 0 {
		t.Errorf("Clear left %d rules behind", len(rules))
	}
}

// A group set to block installs a blackhole rather than letting traffic
// out the ordinary default route, which is what keeps a tunnel from
// leaking while it is down.
func TestSyncBlocksWhenEveryMemberIsDown(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}

	netnstest.Dummy(t, "wan0", "203.0.113.2/24")
	cfg := &model.Config{
		Version:  model.SchemaVersion,
		Gateways: []model.Gateway{{Name: "vpn", Enabled: true, Interface: "wan0", Address: "203.0.113.1"}},
		GatewayGroups: []model.GatewayGroup{{
			Name: "novpnleak", Enabled: true, OnDown: model.OnDownBlock,
			Members: []model.GatewayMember{{Gateway: "vpn"}},
		}},
	}
	hops := map[string]Hop{"vpn": {Gateway: "vpn", Address: "203.0.113.1", Interface: "wan0"}}

	targets := Plan(cfg, hops)
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}
	group, _ := targetByName(targets, "novpnleak")
	routes := tableRoutes(t, group.Table)
	if len(routes) != 1 || routes[0].Type != unix.RTN_BLACKHOLE {
		t.Fatalf("table = %+v, want a blackhole route", routes)
	}

	// IPv6 is blocked too: a kill switch that only covers IPv4 is not one.
	v6, err := netlink.Routes(unix.AF_INET6, netlink.RouteFilter{Table: group.Table})
	if err != nil {
		t.Fatalf("list v6 table: %v", err)
	}
	if len(v6) != 1 || v6[0].Type != unix.RTN_BLACKHOLE {
		t.Errorf("IPv6 table = %+v, want a blackhole route", v6)
	}

	// When the tunnel comes back the real route takes precedence above the
	// standing blackhole at blockMetric.
	hops["vpn"] = Hop{Gateway: "vpn", Address: "203.0.113.1", Interface: "wan0", Online: true, OnlineV4: true}
	if err := inst.Sync(Plan(cfg, hops)); err != nil {
		t.Fatalf("recovery sync: %v", err)
	}
	routes = tableRoutes(t, group.Table)
	if !hasUnicastRoute(routes, func(r netlink.Route) bool { return r.Gw.Equal(net.ParseIP("203.0.113.1")) }) ||
		!hasStandingBlackhole(routes) {
		t.Errorf("after recovery = %+v, want unicast via 203.0.113.1 plus standing blackhole at %d", routes, blockMetric)
	}
}

func hasUnicastRoute(routes []netlink.Route, match func(netlink.Route) bool) bool {
	return slices.ContainsFunc(routes, func(r netlink.Route) bool { return routeType(&r) == unix.RTN_UNICAST && match(r) })
}

func hasStandingBlackhole(routes []netlink.Route) bool {
	return slices.ContainsFunc(routes, func(r netlink.Route) bool { return routeType(&r) == unix.RTN_BLACKHOLE && metric(&r) == blockMetric })
}

// forwarding makes the namespace a router. The kernel will not say where
// it would forward a packet until it forwards at all.
func forwarding(t *testing.T) {
	t.Helper()
	for _, key := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		if err := os.WriteFile("/proc/sys/net/"+key, []byte("1"), 0o600); err != nil {
			t.Fatalf("switch on %s: %v", key, err)
		}
	}
}

// addRoute puts a route in the main table, as networkd would.
func addRoute(t *testing.T, link netlink.Link, dst, gw string) {
	t.Helper()
	_, prefix, err := net.ParseCIDR(dst)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddRoute(netlink.Route{LinkIndex: link.Index, Dst: prefix, Gw: net.ParseIP(gw)}); err != nil {
		t.Fatalf("add %s via %s: %v", dst, gw, err)
	}
}

// forwardedBy asks the kernel where it would forward a packet from src that
// arrived on lan0 carrying mark. It answers with the next hop, empty for a
// destination on the link, and the table that decided.
func forwardedBy(t *testing.T, dst, src string, mark uint32) (string, int) {
	t.Helper()
	routes, err := netlink.RouteGet(netlink.RouteQuery{
		Dst: net.ParseIP(dst), Src: net.ParseIP(src), Iif: netnstest.Link(t, "lan0").Index, Mark: mark,
	})
	if err != nil {
		t.Fatalf("route to %s from %s with mark %#x: %v", dst, src, mark, err)
	}
	if len(routes) != 1 {
		t.Fatalf("route to %s = %+v, want one answer", dst, routes)
	}
	gw := ""
	if routes[0].Gw != nil {
		gw = routes[0].Gw.String()
	}
	return gw, routes[0].Table
}

// routeChanges runs f and returns what the kernel announced it changed in
// the policy tables meanwhile.
func routeChanges(t *testing.T, f func()) []netlink.RouteUpdate {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	updates, err := netlink.WatchRoutes(ctx)
	if err != nil {
		t.Fatalf("watch route changes: %v", err)
	}
	f()

	// The kernel announces changes in order, so once a route added after f
	// comes through, whatever f changed has come through before it.
	const markerTable = 100
	_, dst, _ := net.ParseCIDR("192.0.2.0/24")
	marker := netlink.Route{Table: markerTable, Dst: dst, Type: unix.RTN_BLACKHOLE}
	if err := netlink.AddRoute(marker); err != nil {
		t.Fatalf("add marker route: %v", err)
	}
	defer func() { _ = netlink.DeleteRoute(marker) }()
	var changes []netlink.RouteUpdate
	timeout := time.After(5 * time.Second)
	for {
		select {
		case u, ok := <-updates:
			if !ok {
				t.Fatal("the route watch ended early")
			}
			if u.Table == markerTable {
				return changes
			}
			if ownTable(u.Table) {
				changes = append(changes, u)
			}
		case <-timeout:
			t.Fatal("the kernel never announced the marker route")
		}
	}
}

// A packet the firewall marked for a gateway leaves through that gateway
// whatever the main table's default route says, while a marked packet for
// the LAN, or for a site behind a static route, goes where it always did.
// That is the suppress rule at work, and asking the kernel where it would
// forward each packet is the only way to see it.
func TestAMarkedPacketLeavesThroughItsGatewayWhileLocalTrafficStaysPut(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24")
	netnstest.Dummy(t, "wan1", "198.51.100.2/24")
	lan := netnstest.Dummy(t, "lan0", "192.168.1.1/24")
	forwarding(t)
	// The main table: the primary line carries the default route, and a
	// router on the LAN leads to another site.
	addRoute(t, wan0, "0.0.0.0/0", "203.0.113.1")
	addRoute(t, lan, "10.99.0.0/16", "192.168.1.254")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "primary", Enabled: true, Interface: "wan0", Address: "203.0.113.1"},
			{Name: "backup", Enabled: true, Interface: "wan1", Address: "198.51.100.1"},
		},
	}
	hops := map[string]Hop{
		"primary": {Gateway: "primary", Address: "203.0.113.1", Interface: "wan0", Online: true, OnlineV4: true},
		"backup":  {Gateway: "backup", Address: "198.51.100.1", Interface: "wan1", Online: true, OnlineV4: true},
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	targets := Plan(cfg, hops)
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}
	backup, _ := targetByName(targets, "backup")

	const host = "192.168.1.10"
	for _, c := range []struct {
		what  string
		dst   string
		mark  uint32
		gw    string
		table int
	}{
		{"unmarked traffic", "1.1.1.1", 0, "203.0.113.1", unix.RT_TABLE_MAIN},
		{"traffic marked for the backup", "1.1.1.1", backup.Mark, "198.51.100.1", backup.Table},
		{"traffic the shaper has prioritised too", "1.1.1.1", backup.Mark | 1<<model.ShapeMarkShift, "198.51.100.1", backup.Table},
		{"a marked packet for another LAN host", "192.168.1.20", backup.Mark, "", unix.RT_TABLE_MAIN},
		{"a marked packet for the site behind the LAN router", "10.99.1.1", backup.Mark, "192.168.1.254", unix.RT_TABLE_MAIN},
	} {
		if gw, table := forwardedBy(t, c.dst, host, c.mark); gw != c.gw || table != c.table {
			t.Errorf("%s to %s leaves via %q from table %d, want %q from table %d", c.what, c.dst, gw, table, c.gw, c.table)
		}
	}

	// With the backup dead, what was marked for it takes the main table's
	// default route rather than going nowhere.
	hops["backup"] = Hop{Gateway: "backup", Address: "198.51.100.1", Interface: "wan1"}
	if err := inst.Sync(Plan(cfg, hops)); err != nil {
		t.Fatalf("sync with the backup down: %v", err)
	}
	if gw, table := forwardedBy(t, "1.1.1.1", host, backup.Mark); gw != "203.0.113.1" || table != unix.RT_TABLE_MAIN {
		t.Errorf("traffic marked for a dead backup leaves via %q from table %d, want the primary from the main table", gw, table)
	}
}

// IPv6 is routed the same way, through the link-local next hop a router
// advertisement gives as well as through a global one, and the kernel's
// copy of an IPv6 route is what the next pass asks for, so it is left
// alone rather than put back every few seconds.
func TestMarkedIPv6LeavesThroughItsGateway(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "2001:db8:1::2/64")
	netnstest.Dummy(t, "wan1", "2001:db8:2::2/64")
	netnstest.Dummy(t, "lan0", "2001:db8:10::1/64")
	forwarding(t)
	addRoute(t, wan0, "::/0", "2001:db8:1::1")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "fibre", Enabled: true, Interface: "wan0", Address: "2001:db8:1::1"},
			{Name: "cable", Enabled: true, Interface: "wan1", Address: "fe80::1"},
		},
	}
	hops := map[string]Hop{
		"fibre": {Gateway: "fibre", Address: "2001:db8:1::1", Interface: "wan0", Online: true, OnlineV6: true},
		"cable": {Gateway: "cable", Address: "fe80::1", Interface: "wan1", Online: true, OnlineV6: true},
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	targets := Plan(cfg, hops)
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}
	fibre, _ := targetByName(targets, "fibre")
	cable, _ := targetByName(targets, "cable")

	const host = "2001:db8:10::10"
	for _, c := range []struct {
		what  string
		dst   string
		mark  uint32
		gw    string
		table int
	}{
		{"unmarked traffic", "2606:4700::1111", 0, "2001:db8:1::1", unix.RT_TABLE_MAIN},
		{"traffic marked for the cable line", "2606:4700::1111", cable.Mark, "fe80::1", cable.Table},
		{"traffic marked for the fibre line", "2606:4700::1111", fibre.Mark, "2001:db8:1::1", fibre.Table},
		{"a marked packet for another LAN host", "2001:db8:10::20", cable.Mark, "", unix.RT_TABLE_MAIN},
	} {
		if gw, table := forwardedBy(t, c.dst, host, c.mark); gw != c.gw || table != c.table {
			t.Errorf("%s to %s leaves via %q from table %d, want %q from table %d", c.what, c.dst, gw, table, c.gw, c.table)
		}
	}

	if changes := routeChanges(t, func() {
		if err := inst.Sync(targets); err != nil {
			t.Errorf("second sync: %v", err)
		}
	}); len(changes) != 0 {
		t.Errorf("a pass with nothing to do made %d changes to the policy tables, the first %+v", len(changes), changes[0])
	}
}

// Gateways that share a tier share the traffic: the kernel spreads flows
// over all of them, in both families. The kernel's copy of that route,
// next hops in the order it keeps them, is what the next pass asks for, so
// it is left alone rather than torn down and put back every few seconds.
func TestATierOfSeveralGatewaysSharesTheTrafficAndStaysPut(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	netnstest.Dummy(t, "wan0", "203.0.113.2/24", "2001:db8:1::2/64")
	netnstest.Dummy(t, "wan1", "198.51.100.2/24", "2001:db8:2::2/64")
	netnstest.Dummy(t, "lan0", "192.168.1.1/24", "2001:db8:10::1/64")
	forwarding(t)

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "fibre", Enabled: true, Interface: "wan0", Address: "203.0.113.1"},
			{Name: "cable", Enabled: true, Interface: "wan1", Address: "198.51.100.1"},
			{Name: "fibre6", Enabled: true, Interface: "wan0", Address: "2001:db8:1::1"},
			{Name: "cable6", Enabled: true, Interface: "wan1", Address: "2001:db8:2::1"},
		},
		GatewayGroups: []model.GatewayGroup{{Name: "shared", Enabled: true, Members: []model.GatewayMember{
			{Gateway: "fibre"}, {Gateway: "cable"}, {Gateway: "fibre6"}, {Gateway: "cable6"},
		}}},
	}
	hops := map[string]Hop{}
	for _, g := range cfg.Gateways {
		hops[g.Name] = NewHop(cfg, g, g.Address, true)
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	targets := Plan(cfg, hops)
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}
	shared, _ := targetByName(targets, "shared")

	for _, family := range []struct {
		name string
		host string
		dst  func(int) string
		hops []string
	}{
		{"IPv4", "192.168.1.10", func(i int) string { return fmt.Sprintf("198.18.%d.1", i) },
			[]string{"203.0.113.1", "198.51.100.1"}},
		{"IPv6", "2001:db8:10::10", func(i int) string { return fmt.Sprintf("2001:db8:ff:%x::1", i) },
			[]string{"2001:db8:1::1", "2001:db8:2::1"}},
	} {
		used := map[string]int{}
		for i := range 64 {
			gw, table := forwardedBy(t, family.dst(i), family.host, shared.Mark)
			if table != shared.Table {
				t.Fatalf("%s: marked traffic answered from table %d, want %d", family.name, table, shared.Table)
			}
			used[gw]++
		}
		for _, hop := range family.hops {
			if used[hop] == 0 {
				t.Errorf("%s: none of 64 flows left via %s, want the tier shared: %v", family.name, hop, used)
			}
		}
	}

	if changes := routeChanges(t, func() {
		if err := inst.Sync(targets); err != nil {
			t.Errorf("second sync: %v", err)
		}
	}); len(changes) != 0 {
		t.Errorf("a pass with nothing to do made %d changes to the policy tables, the first %+v", len(changes), changes[0])
	}
}

// wayOutNamespace lays out a router with a WAN carrying both families'
// default routes, a LAN, and a dummy link standing in for the tunnel:
// routing does not care what kind of device it is.
func wayOutNamespace(t *testing.T) (tun netlink.Link) {
	t.Helper()
	wan := netnstest.Dummy(t, "wan0", "203.0.113.2/24", "2001:db8:1::2/64")
	tun = netnstest.Dummy(t, "tun0", "10.66.1.2/32")
	netnstest.Dummy(t, "lan0", "192.168.1.1/24", "2001:db8:10::1/64")
	forwarding(t)
	addRoute(t, wan, "0.0.0.0/0", "203.0.113.1")
	addRoute(t, wan, "::/0", "2001:db8:1::1")
	return tun
}

// familyRoutes lists a policy table in one family.
func familyRoutes(t *testing.T, family, table int) []netlink.Route {
	t.Helper()
	routes, err := netlink.Routes(family, netlink.RouteFilter{Table: table})
	if err != nil {
		t.Fatalf("list table %d: %v", table, err)
	}
	return routes
}

// noChurn fails when a second pass with the same plan changes anything:
// the kernel's copy of each route has to read back as what is asked for.
func noChurn(t *testing.T, inst *Installer, targets []Target) {
	t.Helper()
	if changes := routeChanges(t, func() {
		if err := inst.Sync(targets); err != nil {
			t.Errorf("second sync: %v", err)
		}
	}); len(changes) != 0 {
		t.Errorf("a pass with nothing to do made %d changes to the policy tables, the first %+v", len(changes), changes[0])
	}
}

// A tunnel gateway sends what is marked for it into the tunnel with no
// next hop, and refuses the family the tunnel does not carry rather than
// let it out the WAN. Down, it blocks both. Every one of those routes
// reads back from the kernel as the installer asks for it, so none of
// them is put back every few seconds.
func TestATunnelGatewayRoutesIntoItsTunnelAndRefusesTheRest(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	tun := wayOutNamespace(t)
	cfg := wayOutConfig()
	cfg.GatewayGroups = nil
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	targets := Plan(cfg, wayOutHops(cfg, true))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}
	vpn, _ := targetByName(targets, "vpn")

	v4 := familyRoutes(t, unix.AF_INET, vpn.Table)
	if !hasUnicastRoute(v4, func(r netlink.Route) bool { return r.LinkIndex == tun.Index && r.Gw == nil }) ||
		!hasStandingBlackhole(v4) {
		t.Fatalf("IPv4 table = %+v, want the tunnel with no next hop plus standing blackhole at %d", v4, blockMetric)
	}
	routes, err := netlink.RouteGet(netlink.RouteQuery{
		Dst: net.ParseIP("1.1.1.1"), Src: net.ParseIP("192.168.1.10"),
		Iif: netnstest.Link(t, "lan0").Index, Mark: vpn.Mark,
	})
	if err != nil || len(routes) != 1 || routes[0].LinkIndex != tun.Index || routes[0].Table != vpn.Table {
		t.Errorf("marked traffic goes %+v (%v), want into the tunnel from table %d", routes, err, vpn.Table)
	}
	v6 := familyRoutes(t, unix.AF_INET6, vpn.Table)
	if !slices.ContainsFunc(v6, func(r netlink.Route) bool { return r.Type == unix.RTN_UNREACHABLE }) ||
		!hasStandingBlackhole(v6) {
		t.Errorf("IPv6 table = %+v, want unreachable plus standing blackhole at %d", v6, blockMetric)
	}
	noChurn(t, inst, targets)

	// Down, it blocks both families.
	targets = Plan(cfg, wayOutHops(cfg, false))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync with the tunnel down: %v", err)
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		if r := familyRoutes(t, family, vpn.Table); len(r) != 1 || r[0].Type != unix.RTN_BLACKHOLE {
			t.Errorf("family %d with the tunnel down = %+v, want a blackhole", family, r)
		}
	}
	noChurn(t, inst, targets)
}

// A group with the tunnel first and the WAN after it uses the tunnel for
// what it carries and refuses the rest while the tunnel is up; only when
// the tunnel is down does the WAN take both families.
func TestAGroupFallsBackFromTheTunnelOnlyWhenItIsDown(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	tun := wayOutNamespace(t)
	cfg := wayOutConfig()
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	targets := Plan(cfg, wayOutHops(cfg, true))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}
	private, _ := targetByName(targets, "private")
	if r := familyRoutes(t, unix.AF_INET, private.Table); len(r) != 1 || r[0].LinkIndex != tun.Index {
		t.Errorf("IPv4 with the tunnel up = %+v, want the tunnel", r)
	}
	if r := familyRoutes(t, unix.AF_INET6, private.Table); len(r) != 1 || r[0].Type != unix.RTN_UNREACHABLE {
		t.Errorf("IPv6 with the tunnel up = %+v, want it refused, not sent out the WAN", r)
	}

	targets = Plan(cfg, wayOutHops(cfg, false))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync with the tunnel down: %v", err)
	}
	if r := familyRoutes(t, unix.AF_INET, private.Table); len(r) != 1 || !r[0].Gw.Equal(net.ParseIP("203.0.113.1")) {
		t.Errorf("IPv4 with the tunnel down = %+v, want the WAN", r)
	}
	if r := familyRoutes(t, unix.AF_INET6, private.Table); len(r) != 1 || !r[0].Gw.Equal(net.ParseIP("2001:db8:1::1")) {
		t.Errorf("IPv6 with the tunnel down = %+v, want the WAN", r)
	}
	noChurn(t, inst, targets)
}

// A tunnel and a line in one tier share IPv4, one route with a hop that
// has no next hop beside one that has, and the kernel's copy of it is
// what the next pass asks for.
func TestATunnelSharesATierWithALine(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	tun := wayOutNamespace(t)
	cfg := wayOutConfig()
	cfg.GatewayGroups[0].Members = []model.GatewayMember{{Gateway: "vpn"}, {Gateway: "wan"}, {Gateway: "wan6"}}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	targets := Plan(cfg, wayOutHops(cfg, true))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}
	private, _ := targetByName(targets, "private")
	v4 := familyRoutes(t, unix.AF_INET, private.Table)
	if len(v4) != 1 || len(v4[0].MultiPath) != 2 {
		t.Fatalf("IPv4 = %+v, want one route over the tunnel and the line", v4)
	}
	devices := map[int]bool{}
	for _, h := range v4[0].MultiPath {
		devices[h.LinkIndex] = true
	}
	if !devices[tun.Index] {
		t.Errorf("IPv4 hops = %+v, want the tunnel among them", v4[0].MultiPath)
	}
	if v6 := familyRoutes(t, unix.AF_INET6, private.Table); len(v6) != 1 || !v6[0].Gw.Equal(net.ParseIP("2001:db8:1::1")) {
		t.Errorf("IPv6 = %+v, want the line alone, since the tunnel does not carry it", v6)
	}
	noChurn(t, inst, targets)
}

// A tunnel that shows its peer's networks under other prefixes routes the
// real ones into itself from a table of its own, asked before the main
// table: this side's LAN has the same numbers. A packet carrying the mark
// goes into the tunnel, one without it stays on the LAN, and a second
// pass changes nothing.
func TestATranslationRoutesItsRealNetworksIntoTheTunnel(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	tun := netnstest.Dummy(t, "wg2", "10.77.0.1/30")
	lan := netnstest.Dummy(t, "lan0", "192.168.1.1/24")
	netnstest.Dummy(t, "lan1", "192.168.9.1/24")
	forwarding(t)
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Interfaces: []model.Interface{{
			Name: "wg2", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "10.77.0.1/30"},
			WireGuard: &model.WireGuard{Peers: []model.WireGuardPeer{{
				Name: "cabin", Enabled: true, AllowedIPs: []string{"10.77.0.2/32", "192.168.1.0/24", "192.168.60.0/24"},
				Theirs: []model.NetMap{
					{Network: "192.168.1.0/24", As: "10.201.1.0/24"},
					{Network: "192.168.60.0/24", As: "10.201.60.0/24"},
				},
			}}},
		}},
	}
	targets := Translations(cfg)
	if len(targets) != 1 || len(targets[0].Networks) != 2 {
		t.Fatalf("translations = %+v, want wg2 with two networks", targets)
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	if err := inst.Sync(targets); err != nil {
		t.Fatal(err)
	}
	tr := targets[0]
	routes := familyRoutes(t, unix.AF_INET, tr.Table)
	if len(routes) != 2 || routes[0].LinkIndex != tun.Index || routes[1].LinkIndex != tun.Index {
		t.Fatalf("table %d = %+v, want both networks into the tunnel", tr.Table, routes)
	}
	if r, ok := policyRules(t)[TranslatePriorityBase+tr.Index]; !ok || r.Table != tr.Table || r.Mark != tr.Mark {
		t.Errorf("rules = %+v, want the translation's before the gateways'", policyRules(t))
	}

	src := "192.168.9.10"
	for _, c := range []struct {
		dst  string
		mark uint32
		link int
	}{
		{"192.168.1.9", tr.Mark, tun.Index},
		{"192.168.60.9", tr.Mark, tun.Index},
		{"192.168.1.9", 0, lan.Index},
	} {
		got, err := netlink.RouteGet(netlink.RouteQuery{
			Dst: net.ParseIP(c.dst), Src: net.ParseIP(src), Iif: netnstest.Link(t, "lan1").Index, Mark: c.mark,
		})
		if err != nil || len(got) != 1 || got[0].LinkIndex != c.link {
			t.Errorf("%s with mark %#x goes %+v (%v), want link %d", c.dst, c.mark, got, err, c.link)
		}
	}
	noChurn(t, inst, targets)
}

// ipNet parses a prefix for a route.
func ipNet(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// sourceRuleFrom reports whether a rule at SourcePriority matches from
// addr, in either family.
func sourceRuleFrom(t *testing.T, addr string) bool {
	t.Helper()
	want := netip.MustParseAddr(addr)
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.Rules(fam)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if r.Priority == SourcePriority && r.Src.Addr() == want {
				return true
			}
		}
	}
	return false
}

// A line's table holds the main table's routes out of the line, in both
// families and at their metrics: its own network, a static route through
// it and its default route. An answer with the line's mark leaves by it,
// even to a network the main table sends out another line, while traffic
// without one takes the main table's default; so does the router's own
// from the line's address and a tunnel's listen port while the line is up,
// and not from another port. A demotion moves the copy with the original,
// a pass with nothing to do changes nothing, and a line left without a
// default route hands its answers back to the main table.
func TestALinesTableCopiesItsRoutesFromTheMainTable(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24", "2001:db8:1::2/64")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24", "2001:db8:2::2/64")
	netnstest.Dummy(t, "lan0", "192.168.1.1/24", "2001:db8:10::1/64")
	forwarding(t)
	defaults := []netlink.Route{
		{LinkIndex: wan0.Index, Dst: ipNet(t, "0.0.0.0/0"), Gw: net.ParseIP("203.0.113.1"), Priority: 10},
		{LinkIndex: wan1.Index, Dst: ipNet(t, "0.0.0.0/0"), Gw: net.ParseIP("198.51.100.1"), Priority: 20},
		{LinkIndex: wan0.Index, Dst: ipNet(t, "::/0"), Gw: net.ParseIP("2001:db8:1::1"), Priority: 10},
		{LinkIndex: wan1.Index, Dst: ipNet(t, "::/0"), Gw: net.ParseIP("2001:db8:2::1"), Priority: 20},
	}
	for _, r := range append(defaults, netlink.Route{LinkIndex: wan1.Index, Dst: ipNet(t, "10.9.0.0/16"), Gw: net.ParseIP("198.51.100.254")}) {
		if err := netlink.AddRoute(r); err != nil {
			t.Fatalf("add %+v: %v", r, err)
		}
	}
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Zones:   []model.Zone{{Name: "wan", External: true}, {Name: "lan"}},
		Interfaces: []model.Interface{
			{Name: "wan0", Zone: "wan", Enabled: true},
			{Name: "wan1", Zone: "wan", Enabled: true},
			{Name: "lan0", Zone: "lan", Enabled: true},
			{Name: "wg0", Zone: "lan", Enabled: true, WireGuard: &model.WireGuard{ListenPort: 51820}},
		},
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	lines := Lines(cfg, nil)
	if err := inst.Sync(lines); err != nil {
		t.Fatal(err)
	}
	first, second := lines[0], lines[1]
	if got := familyRoutes(t, unix.AF_INET, second.Table); len(got) != 3 {
		t.Errorf("wan1's table = %+v, want its network, the static route and its default", got)
	}
	replies, err := Replies(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Reply{
		{Interface: "wan0", Table: first.Table, NextHops: []string{"203.0.113.1", "2001:db8:1::1"}},
		{Interface: "wan1", Table: second.Table, NextHops: []string{"198.51.100.1", "2001:db8:2::1"}},
	}; !slices.EqualFunc(replies, want, func(a, b Reply) bool {
		return a.Interface == b.Interface && a.Table == b.Table && slices.Equal(a.NextHops, b.NextHops)
	}) {
		t.Errorf("replies = %+v, want %+v", replies, want)
	}

	for _, c := range []struct {
		what     string
		dst, src string
		mark     uint32
		iif      bool
		sport    uint16
		gw       string
		table    int
	}{
		{"an answer to what came in on wan1", "1.1.1.1", "192.168.1.10", second.Mark, true, 0, "198.51.100.1", second.Table},
		{"traffic with no line", "1.1.1.1", "192.168.1.10", 0, true, 0, "203.0.113.1", unix.RT_TABLE_MAIN},
		{"an answer on wan0 to a network the main table sends out wan1", "10.9.1.1", "192.168.1.10", first.Mark, true, 0, "203.0.113.1", first.Table},
		{"an IPv6 answer to what came in on wan1", "2001:db8:ff::9", "2001:db8:10::10", second.Mark, true, 0, "2001:db8:2::1", second.Table},
		{"WireGuard answering from wan1's address", "1.1.1.1", "198.51.100.2", 0, false, 51820, "198.51.100.1", second.Table},
		{"another port on wan1's address", "1.1.1.1", "198.51.100.2", 0, false, 40000, "203.0.113.1", unix.RT_TABLE_MAIN},
		{"WireGuard answering from wan1's IPv6 address", "2001:db8:ff::9", "2001:db8:2::2", 0, false, 51820, "2001:db8:2::1", second.Table},
		{"WireGuard answering a LAN host from wan1's address", "192.168.1.10", "198.51.100.2", 0, false, 51820, "<nil>", unix.RT_TABLE_MAIN},
	} {
		q := netlink.RouteQuery{Dst: net.ParseIP(c.dst), Src: net.ParseIP(c.src), Mark: c.mark}
		if c.iif {
			q.Iif = netnstest.Link(t, "lan0").Index
		}
		if c.sport != 0 {
			q.IPProto, q.Sport = unix.IPPROTO_UDP, c.sport
		}
		got, err := netlink.RouteGet(q)
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: %+v, %v", c.what, got, err)
		}
		if got[0].Gw.String() != c.gw || got[0].Table != c.table {
			t.Errorf("%s leaves via %s from table %d, want via %s from table %d", c.what, got[0].Gw, got[0].Table, c.gw, c.table)
		}
	}
	noChurn(t, inst, lines)

	// wan1's gateway fails its monitor: the monitor demotes its default
	// route, and the copy follows it rather than staying at the old metric.
	demoted := defaults[1]
	demoted.Priority += 1_000_000
	if err := netlink.AppendRoute(demoted); err != nil {
		t.Fatal(err)
	}
	if err := netlink.DeleteRoute(defaults[1]); err != nil {
		t.Fatal(err)
	}
	if err := inst.Sync(lines); err != nil {
		t.Fatal(err)
	}
	routes := familyRoutes(t, unix.AF_INET, second.Table)
	if !slices.ContainsFunc(routes, func(r netlink.Route) bool { return isDefault(r.Dst) && r.Priority == demoted.Priority }) ||
		slices.ContainsFunc(routes, func(r netlink.Route) bool { return isDefault(r.Dst) && r.Priority == 20 }) {
		t.Errorf("after the demotion wan1's table = %+v, want its default at %d alone", routes, demoted.Priority)
	}
	noChurn(t, inst, lines)

	// A line nothing answers on keeps its table, but WireGuard's answers
	// from its addresses follow the main table again.
	down := Lines(cfg, func(iface string) bool { return iface != "wan1" })
	if err := inst.Sync(down); err != nil {
		t.Fatal(err)
	}
	if sourceRuleFrom(t, "198.51.100.2") || sourceRuleFrom(t, "2001:db8:2::2") {
		t.Error("WireGuard's answers from wan1 are still held on it with the line down")
	}
	if !sourceRuleFrom(t, "203.0.113.2") || !sourceRuleFrom(t, "2001:db8:1::2") {
		t.Error("WireGuard's answers from wan0 lost their rules with wan1 down")
	}

	// With no default route left out of wan1, its answers take the main
	// table's.
	if err := netlink.DeleteRoute(demoted); err != nil {
		t.Fatal(err)
	}
	if err := inst.Sync(down); err != nil {
		t.Fatal(err)
	}
	if gw, table := forwardedBy(t, "1.1.1.1", "192.168.1.10", second.Mark); gw != "203.0.113.1" || table != unix.RT_TABLE_MAIN {
		t.Errorf("with no default out of wan1 its answers leave via %s from table %d, want the main table's default", gw, table)
	}

	// Clearing takes the lines' tables and rules too.
	if err := inst.Clear(); err != nil {
		t.Fatal(err)
	}
	if routes := familyRoutes(t, unix.AF_INET, second.Table); len(routes) != 0 {
		t.Errorf("after clearing wan1's table = %+v", routes)
	}
	if sourceRuleFrom(t, "203.0.113.2") {
		t.Error("after clearing a source rule is left")
	}
}

// A tunnel's line gets a default route into the tunnel in the families it
// carries, since the main table has none out of a tunnel, and keeps it
// from one pass to the next.
func TestATunnelsLineRoutesIntoTheTunnel(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	tun := wayOutNamespace(t)
	line := Target{
		Name: "tun0", Line: "tun0", Index: 2, Mark: 2 << model.ReplyMarkShift, Table: model.ReplyTableBase + 2,
		IntoV4: true, IntoV6: true, Up: true,
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	if err := inst.Sync([]Target{line}); err != nil {
		t.Fatal(err)
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		routes := familyRoutes(t, family, line.Table)
		if !slices.ContainsFunc(routes, func(r netlink.Route) bool {
			return isDefault(r.Dst) && r.LinkIndex == tun.Index && r.Gw == nil
		}) {
			t.Errorf("family %d: the tunnel's table = %+v, want a default route into it", family, routes)
		}
	}
	noChurn(t, inst, []Target{line})
}

// Ostiole's bracket rules (4100 and 5200) keep Tailscale's table 52 default
// route from taking over the router while keeping tailnet destinations and
// tailscaled's own bypass-marked traffic working, sweep away rules left in
// the older 21000/22000 bands on upgrade, and leave Tailscale's 5210-5270
// rules untouched on both Sync and Clear.
func TestBracketKeepsTailscaleTable52FromTakingOver(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24", "2001:db8:1::2/64")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24", "2001:db8:2::2/64")
	ts := netnstest.Dummy(t, "tailscale0", "100.64.0.2/32", "fd7a:115c:a1e0::2/128")
	netnstest.Dummy(t, "lan0", "192.168.1.1/24", "2001:db8:10::1/64")
	forwarding(t)

	mainDefaults := []netlink.Route{
		{LinkIndex: wan0.Index, Dst: ipNet(t, "0.0.0.0/0"), Gw: net.ParseIP("203.0.113.1"), Priority: 10},
		{LinkIndex: wan0.Index, Dst: ipNet(t, "::/0"), Gw: net.ParseIP("2001:db8:1::1"), Priority: 10},
	}
	for _, r := range append(slices.Clone(mainDefaults),
		netlink.Route{LinkIndex: wan1.Index, Dst: ipNet(t, "0.0.0.0/0"), Gw: net.ParseIP("198.51.100.1"), Priority: 20},
		netlink.Route{LinkIndex: wan1.Index, Dst: ipNet(t, "::/0"), Gw: net.ParseIP("2001:db8:2::1"), Priority: 20},
		netlink.Route{Table: tailscaleTable, Dst: ipNet(t, "0.0.0.0/0"), LinkIndex: ts.Index},
		netlink.Route{Table: tailscaleTable, Dst: ipNet(t, "100.64.0.0/10"), LinkIndex: ts.Index},
		netlink.Route{Table: tailscaleTable, Dst: ipNet(t, "::/0"), LinkIndex: ts.Index},
		netlink.Route{Table: tailscaleTable, Dst: ipNet(t, "fd7a:115c:a1e0::/48"), LinkIndex: ts.Index},
	) {
		if err := netlink.AddRoute(r); err != nil {
			t.Fatalf("add route %+v: %v", r, err)
		}
	}

	// Seed Tailscale's ip rules (5210, 5230, 5270) and stale rules from an
	// earlier Ostiole release (21001, 22002) in both families.
	var tsRules []netlink.Rule
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		r5210 := netlink.NewRule()
		r5210.Family, r5210.Priority, r5210.Mark, r5210.Mask, r5210.Table = fam, 5210, tailscaleBypassMark, tailscaleBypassMask, unix.RT_TABLE_MAIN
		r5230 := netlink.NewRule()
		r5230.Family, r5230.Priority, r5230.Mark, r5230.Mask, r5230.Table = fam, 5230, tailscaleBypassMark, tailscaleBypassMask, unix.RT_TABLE_DEFAULT
		r5270 := netlink.NewRule()
		r5270.Family, r5270.Priority, r5270.Table = fam, 5270, tailscaleTable
		tsRules = append(tsRules, r5210, r5230, r5270)

		oldTrans := netlink.NewRule()
		oldTrans.Family, oldTrans.Priority, oldTrans.Mark, oldTrans.Mask, oldTrans.Table = fam, oldTranslatePriorityBase+1, 0x10000, model.PolicyMarkMask, 2201
		oldGw := netlink.NewRule()
		oldGw.Family, oldGw.Priority, oldGw.Mark, oldGw.Mask, oldGw.Table = fam, oldRulePriorityBase+2, 0x10000, model.PolicyMarkMask, 2201
		for _, r := range []netlink.Rule{r5210, r5230, r5270, oldTrans, oldGw} {
			if err := netlink.AddRule(r); err != nil {
				t.Fatalf("seed rule %+v: %v", r, err)
			}
		}
	}

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Zones:   []model.Zone{{Name: "wan", External: true}, {Name: "lan"}},
		Interfaces: []model.Interface{
			{Name: "wan0", Zone: "wan", Enabled: true},
			{Name: "wan1", Zone: "wan", Enabled: true},
			{Name: "lan0", Zone: "lan", Enabled: true},
		},
		Gateways: []model.Gateway{
			{Name: "backup", Enabled: true, Interface: "wan1", Address: "198.51.100.1"},
			{Name: "backup6", Enabled: true, Interface: "wan1", Address: "2001:db8:2::1"},
		},
	}
	hops := map[string]Hop{
		"backup":  {Gateway: "backup", Address: "198.51.100.1", Interface: "wan1", Online: true, OnlineV4: true},
		"backup6": {Gateway: "backup6", Address: "2001:db8:2::1", Interface: "wan1", Online: true, OnlineV6: true},
	}
	targets := append(Plan(cfg, hops), Lines(cfg, nil)...)
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}

	backup4, _ := targetByName(targets, "backup")
	backup6, _ := targetByName(targets, "backup6")
	var line1 Target
	for _, tg := range targets {
		if tg.Line == "wan1" {
			line1 = tg
		}
	}

	// Stale 21000/22000 rules are gone; Tailscale's 5210/5230/5270 and
	// Ostiole's 4100/5200 are in place in both families.
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		have, err := netlink.Rules(fam)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range have {
			if r.Priority >= oldTranslatePriorityBase && r.Priority < oldRulePriorityBase+512 {
				t.Errorf("family %d: stale rule survived Sync: %+v", fam, r)
			}
		}
		for _, want := range bracketRules(fam) {
			if !slices.Contains(have, want) {
				t.Errorf("family %d: missing bracket rule %+v", fam, want)
			}
		}
		for _, want := range tsRules {
			if want.Family == fam && !slices.Contains(have, want) {
				t.Errorf("family %d: Sync disturbed Tailscale rule %+v", fam, want)
			}
		}
	}

	for _, c := range []struct {
		what  string
		dst   string
		src   string
		mark  uint32
		table int
		link  int
	}{
		{"unmarked v4 internet", "1.1.1.1", "192.168.1.10", 0, unix.RT_TABLE_MAIN, wan0.Index},
		{"unmarked v6 internet", "2606:4700::1111", "2001:db8:10::10", 0, unix.RT_TABLE_MAIN, wan0.Index},
		{"unmarked v4 tailnet", "100.64.0.9", "192.168.1.10", 0, tailscaleTable, ts.Index},
		{"unmarked v6 tailnet", "fd7a:115c:a1e0::9", "2001:db8:10::10", 0, tailscaleTable, ts.Index},
		{"policy-marked v4 internet", "1.1.1.1", "192.168.1.10", backup4.Mark, backup4.Table, wan1.Index},
		{"policy-marked v6 internet", "2606:4700::1111", "2001:db8:10::10", backup6.Mark, backup6.Table, wan1.Index},
		{"policy-marked v4 tailnet stays on tailnet", "100.64.0.9", "192.168.1.10", backup4.Mark, tailscaleTable, ts.Index},
		{"line-marked v4 reply", "1.1.1.1", "192.168.1.10", line1.Mark, line1.Table, wan1.Index},
		{"line-marked v6 reply", "2606:4700::1111", "2001:db8:10::10", line1.Mark, line1.Table, wan1.Index},
		{"tailscale bypass-marked v4 to tailnet takes main", "100.64.0.9", "192.168.1.10", tailscaleBypassMark, unix.RT_TABLE_MAIN, wan0.Index},
		{"tailscale bypass-marked v6 to tailnet takes main", "fd7a:115c:a1e0::9", "2001:db8:10::10", tailscaleBypassMark, unix.RT_TABLE_MAIN, wan0.Index},
	} {
		got, err := netlink.RouteGet(netlink.RouteQuery{
			Dst: net.ParseIP(c.dst), Src: net.ParseIP(c.src), Iif: netnstest.Link(t, "lan0").Index, Mark: c.mark,
		})
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: %+v, %v", c.what, got, err)
		}
		if got[0].Table != c.table || got[0].LinkIndex != c.link {
			t.Errorf("%s: table %d link %d, want table %d link %d", c.what, got[0].Table, got[0].LinkIndex, c.table, c.link)
		}
	}

	// Second pass changes nothing (bracket rules read back equal).
	noChurn(t, inst, targets)

	// Without any default route in main, an unmarked lookup must be
	// unreachable — never silently fall through to table 52's exit-node default.
	for _, r := range append(mainDefaults,
		netlink.Route{LinkIndex: wan1.Index, Dst: ipNet(t, "0.0.0.0/0"), Gw: net.ParseIP("198.51.100.1"), Priority: 20},
		netlink.Route{LinkIndex: wan1.Index, Dst: ipNet(t, "::/0"), Gw: net.ParseIP("2001:db8:2::1"), Priority: 20},
	) {
		if err := netlink.DeleteRoute(r); err != nil {
			t.Fatalf("delete main default %+v: %v", r, err)
		}
	}
	for _, tc := range []struct{ dst, src string }{
		{"1.1.1.1", "192.168.1.10"},
		{"2606:4700::1111", "2001:db8:10::10"},
	} {
		if got, err := netlink.RouteGet(netlink.RouteQuery{
			Dst: net.ParseIP(tc.dst), Src: net.ParseIP(tc.src), Iif: netnstest.Link(t, "lan0").Index,
		}); err == nil {
			t.Errorf("with no default in main, lookup to %s fell through to %+v instead of failing", tc.dst, got)
		}
	}

	// Clear removes both bracket rules, new policy rules, and any leftover
	// old-band rule, while leaving Tailscale's 5210/5230/5270 untouched.
	stale := netlink.NewRule()
	stale.Family, stale.Priority, stale.Mark, stale.Mask, stale.Table = unix.AF_INET, oldRulePriorityBase+4, 0x20000, model.PolicyMarkMask, 2202
	if err := netlink.AddRule(stale); err != nil {
		t.Fatal(err)
	}
	if err := inst.Clear(); err != nil {
		t.Fatalf("clear: %v", err)
	}
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		have, err := netlink.Rules(fam)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range have {
			if ownPriority(r.Priority) {
				t.Errorf("family %d: Clear left rule %+v behind", fam, r)
			}
		}
		for _, want := range tsRules {
			if want.Family == fam && !slices.Contains(have, want) {
				t.Errorf("family %d: Clear disturbed Tailscale rule %+v", fam, want)
			}
		}
	}
}

// Learned IPv6 link-local next hops work per family across blocking groups,
// tier failover, IPv6-only gateways, IPv4-only gateways, multipath sharing,
// and next-hop changes from a new router advertisement.
func TestLearnedIPv6PerFamilyRoutingAndMultipath(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "192.0.2.2/25", "2001:db8:1::2/64")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24", "2001:db8:2::2/64")
	netnstest.Dummy(t, "lan0", "192.0.2.129/25", "2001:db8:10::1/64")
	forwarding(t)
	addRoute(t, wan0, "0.0.0.0/0", "192.0.2.1")
	addRoute(t, wan0, "::/0", "2001:db8:1::1")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "primary", Enabled: true, Interface: "wan0"},
			{Name: "backup", Enabled: true, Interface: "wan1"},
			{Name: "v6only", Enabled: true, Interface: "wan1"},
			{Name: "v4only", Enabled: true, Interface: "wan0", Address: "192.0.2.1"},
		},
		GatewayGroups: []model.GatewayGroup{
			{Name: "strict", Enabled: true, OnDown: model.OnDownBlock, Members: []model.GatewayMember{
				{Gateway: "primary", Tier: 0},
			}},
			{Name: "failover", Enabled: true, Members: []model.GatewayMember{
				{Gateway: "primary", Tier: 0},
				{Gateway: "backup", Tier: 1},
			}},
			{Name: "shared", Enabled: true, Members: []model.GatewayMember{
				{Gateway: "primary", Tier: 0},
				{Gateway: "backup", Tier: 0},
			}},
		},
	}

	hops := map[string]Hop{
		"primary": NewFamilyHop(cfg, cfg.Gateways[0], "192.0.2.1", "fe80::1", true, true),
		"backup":  NewFamilyHop(cfg, cfg.Gateways[1], "198.51.100.1", "fe80::2", true, true),
		"v6only":  NewFamilyHop(cfg, cfg.Gateways[2], "", "fe80::2", false, true),
		"v4only":  NewFamilyHop(cfg, cfg.Gateways[3], "192.0.2.1", "", true, false),
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	targets := Plan(cfg, hops)
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}
	strict, _ := targetByName(targets, "strict")
	failover, _ := targetByName(targets, "failover")
	shared, _ := targetByName(targets, "shared")
	v6only, _ := targetByName(targets, "v6only")
	v4only, _ := targetByName(targets, "v4only")

	// Blocking group with dual-stack learning gateway up: IPv6 is unicast above
	// the standing blackhole and link-local next hop has no RTNH_F_ONLINK.
	strict6 := familyRoutes(t, unix.AF_INET6, strict.Table)
	if !hasUnicastRoute(strict6, func(r netlink.Route) bool {
		return r.Gw.Equal(net.ParseIP("fe80::1")) && r.LinkIndex == wan0.Index && r.Flags&unix.RTNH_F_ONLINK == 0
	}) || !hasStandingBlackhole(strict6) {
		t.Fatalf("strict IPv6 = %+v, want unicast via fe80::1 dev wan0 (no onlink) plus standing blackhole at %d", strict6, blockMetric)
	}

	// IPv6-only learning gateway routes marked IPv6 traffic and leaves IPv4 empty.
	if gw, table := forwardedBy(t, "2001:db8:ff::1", "2001:db8:10::10", v6only.Mark); gw != "fe80::2" || table != v6only.Table {
		t.Errorf("v6only marked IPv6 = via %q table %d, want fe80::2 table %d", gw, table, v6only.Table)
	}
	if r4 := familyRoutes(t, unix.AF_INET, v6only.Table); len(r4) != 0 {
		t.Errorf("v6only IPv4 table = %+v, want empty", r4)
	}

	// IPv4-only gateway keeps today's behaviour: IPv6 table empty, falls through to main.
	if r6 := familyRoutes(t, unix.AF_INET6, v4only.Table); len(r6) != 0 {
		t.Errorf("v4only IPv6 table = %+v, want empty", r6)
	}
	if gw, table := forwardedBy(t, "2001:db8:ff::1", "2001:db8:10::10", v4only.Mark); gw != "2001:db8:1::1" || table != unix.RT_TABLE_MAIN {
		t.Errorf("v4only marked IPv6 = via %q table %d, want main table", gw, table)
	}

	// Two learning gateways in one tier share IPv6 by multipath with link-local hops.
	shared6 := familyRoutes(t, unix.AF_INET6, shared.Table)
	if len(shared6) != 1 || len(shared6[0].MultiPath) != 2 {
		t.Fatalf("shared IPv6 = %+v, want 2-hop multipath", shared6)
	}
	for _, nh := range shared6[0].MultiPath {
		if nh.Flags&unix.RTNH_F_ONLINK != 0 {
			t.Errorf("multipath link-local hop got RTNH_F_ONLINK: %+v", nh)
		}
	}
	used := map[string]int{}
	for i := range 64 {
		gw, table := forwardedBy(t, fmt.Sprintf("2001:db8:ee:%x::1", i), "2001:db8:10::10", shared.Mark)
		if table != shared.Table {
			t.Fatalf("shared IPv6 table = %d, want %d", table, shared.Table)
		}
		used[gw]++
	}
	for _, hop := range []string{"fe80::1", "fe80::2"} {
		if used[hop] == 0 {
			t.Errorf("multipath IPv6 never used %s: %v", hop, used)
		}
	}
	noChurn(t, inst, targets)

	// IPv6 leg dies on primary while IPv4 stays alive:
	// - strict (blocking, single tier): IPv6 blackholed, IPv4 stays on primary
	// - failover (2 tiers): IPv6 moves to backup, IPv4 stays on primary
	hops["primary"] = NewFamilyHop(cfg, cfg.Gateways[0], "192.0.2.1", "fe80::1", true, false)
	targets = Plan(cfg, hops)
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync with primary IPv6 down: %v", err)
	}
	if r6 := familyRoutes(t, unix.AF_INET6, strict.Table); len(r6) != 1 || r6[0].Type != unix.RTN_BLACKHOLE || metric(&r6[0]) != blockMetric {
		t.Errorf("strict IPv6 with IPv6 down = %+v, want blackhole at %d", r6, blockMetric)
	}
	if r4 := familyRoutes(t, unix.AF_INET, strict.Table); !hasUnicastRoute(r4, func(r netlink.Route) bool { return r.Gw.Equal(net.ParseIP("192.0.2.1")) }) ||
		!hasStandingBlackhole(r4) {
		t.Errorf("strict IPv4 with IPv6 down = %+v, want 192.0.2.1 plus standing blackhole at %d", r4, blockMetric)
	}
	if gw, table := forwardedBy(t, "2001:db8:ff::1", "2001:db8:10::10", failover.Mark); gw != "fe80::2" || table != failover.Table {
		t.Errorf("failover IPv6 = via %q table %d, want backup fe80::2 table %d", gw, table, failover.Table)
	}
	if gw, table := forwardedBy(t, "198.18.0.1", "192.0.2.140", failover.Mark); gw != "192.0.2.1" || table != failover.Table {
		t.Errorf("failover IPv4 = via %q table %d, want primary 192.0.2.1 table %d", gw, table, failover.Table)
	}
	noChurn(t, inst, targets)

	// New router advertisement changes backup's link-local next hop: route moves cleanly.
	hops["backup"] = NewFamilyHop(cfg, cfg.Gateways[1], "198.51.100.1", "fe80::9", true, true)
	targets = Plan(cfg, hops)
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync after RA change: %v", err)
	}
	if gw, table := forwardedBy(t, "2001:db8:ff::1", "2001:db8:10::10", failover.Mark); gw != "fe80::9" || table != failover.Table {
		t.Errorf("failover IPv6 after RA change = via %q table %d, want fe80::9 table %d", gw, table, failover.Table)
	}
	if r6 := familyRoutes(t, unix.AF_INET6, failover.Table); len(r6) != 1 || r6[0].LinkIndex != wan1.Index {
		t.Errorf("failover IPv6 route = %+v, want link wan1 (%d)", r6, wan1.Index)
	}
	noChurn(t, inst, targets)
}

// Two gateways on one link that share the same IPv6 next hop in one tier (a
// learning gateway plus a typed fe80::1 gateway) collapse to one hop instead
// of installing a duplicate IPv6 multipath route that the kernel refuses.
func TestDuplicateIPv6NextHopOnOneLinkInOneTier(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "192.0.2.2/25", "2001:db8:1::2/64")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24", "2001:db8:2::2/64")
	netnstest.Dummy(t, "lan0", "192.0.2.129/25", "2001:db8:10::1/64")
	forwarding(t)
	addRoute(t, wan1, "0.0.0.0/0", "198.51.100.1")
	addRoute(t, wan1, "::/0", "fe80::2")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "wan", Enabled: true, Interface: "wan0"},
			{Name: "wan6", Enabled: true, Interface: "wan0", Address: "fe80::1"},
		},
		GatewayGroups: []model.GatewayGroup{
			{Name: "strict", Enabled: true, OnDown: model.OnDownBlock, Members: []model.GatewayMember{
				{Gateway: "wan", Tier: 0},
				{Gateway: "wan6", Tier: 0},
			}},
		},
	}
	hops := map[string]Hop{
		"wan":  NewFamilyHop(cfg, cfg.Gateways[0], "192.0.2.1", "fe80::1", true, true),
		"wan6": NewFamilyHop(cfg, cfg.Gateways[1], "fe80::1", "", false, true),
	}
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	targets := Plan(cfg, hops)
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}
	strict, _ := targetByName(targets, "strict")
	if gw, table := forwardedBy(t, "2001:db8:ff::1", "2001:db8:10::10", strict.Mark); gw != "fe80::1" || table != strict.Table {
		t.Errorf("strict IPv6 = via %q table %d, want fe80::1 table %d", gw, table, strict.Table)
	}
	strict6 := familyRoutes(t, unix.AF_INET6, strict.Table)
	if !hasUnicastRoute(strict6, func(r netlink.Route) bool {
		return len(r.MultiPath) == 0 && r.LinkIndex == wan0.Index && r.Gw.Equal(net.ParseIP("fe80::1"))
	}) || !hasStandingBlackhole(strict6) {
		t.Errorf("strict IPv6 routes = %+v, want single unicast via fe80::1 dev wan0 plus blackhole at %d", strict6, blockMetric)
	}
	noChurn(t, inst, targets)
}

// assertBlocked checks that a marked packet is blackholed rather than falling
// through to the main table.
func assertBlocked(t *testing.T, dst, src string, mark uint32) {
	t.Helper()
	got, err := netlink.RouteGet(netlink.RouteQuery{
		Dst: net.ParseIP(dst), Src: net.ParseIP(src), Iif: netnstest.Link(t, "lan0").Index, Mark: mark,
	})
	if err == nil && (len(got) == 0 || got[0].Type != unix.RTN_BLACKHOLE) {
		t.Errorf("marked traffic to %s leaked: %+v, want blackholed", dst, got)
	}
}

// A blocking target keeps a standing blackhole at blockMetric beside its
// unicast route in both families: setting the link down blocks at once before
// and after Resync, bringing the link back restores routing, an old default-
// metric blackhole is converted cleanly, and a non-blocking target still falls
// back to the main table.
func TestBlockingTargetKeepsStandingBlackholeAcrossLinkDown(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "192.0.2.2/25", "2001:db8:1::2/64")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24", "2001:db8:2::2/64")
	netnstest.Dummy(t, "lan0", "192.0.2.129/25", "2001:db8:10::1/64")
	forwarding(t)
	addRoute(t, wan1, "0.0.0.0/0", "198.51.100.1")
	addRoute(t, wan1, "::/0", "fe80::2")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "primary", Enabled: true, Interface: "wan0"},
		},
		GatewayGroups: []model.GatewayGroup{
			{Name: "strict", Enabled: true, OnDown: model.OnDownBlock, Members: []model.GatewayMember{{Gateway: "primary"}}},
			{Name: "fallback", Enabled: true, Members: []model.GatewayMember{{Gateway: "primary"}}},
		},
	}
	hops := map[string]Hop{
		"primary": NewFamilyHop(cfg, cfg.Gateways[0], "192.0.2.1", "fe80::1", true, true),
	}
	targets := Plan(cfg, hops)
	strict, _ := targetByName(targets, "strict")
	fallback, _ := targetByName(targets, "fallback")

	// Seed an old-release default-metric blackhole in both families before the
	// first Sync: Sync must replace it with the standing blackhole at
	// blockMetric without colliding with the unicast route.
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		if err := netlink.AddRoute(netlink.Route{Table: strict.Table, Dst: defaultDst(family), Type: unix.RTN_BLACKHOLE}); err != nil {
			t.Fatalf("seed old blackhole family %d: %v", family, err)
		}
	}

	inst := NewInstaller(slog.New(slog.DiscardHandler))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync converting old blackhole: %v", err)
	}
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		routes := familyRoutes(t, fam, strict.Table)
		if !hasStandingBlackhole(routes) || len(routes) != 2 {
			t.Fatalf("family %d strict routes = %+v, want unicast plus blackhole at %d", fam, routes, blockMetric)
		}
	}
	if gw, table := forwardedBy(t, "198.18.0.1", "192.0.2.140", strict.Mark); gw != "192.0.2.1" || table != strict.Table {
		t.Fatalf("strict IPv4 up = via %q table %d, want 192.0.2.1", gw, table)
	}
	if gw, table := forwardedBy(t, "2001:db8:ff::1", "2001:db8:10::10", strict.Mark); gw != "fe80::1" || table != strict.Table {
		t.Fatalf("strict IPv6 up = via %q table %d, want fe80::1", gw, table)
	}
	noChurn(t, inst, targets)

	// Link goes down with no Resync: blocking target blocks both families at
	// once, while non-blocking target falls back to main (wan1).
	if err := netlink.SetLinkDown(wan0.Index); err != nil {
		t.Fatalf("set wan0 down: %v", err)
	}
	assertBlocked(t, "198.18.0.1", "192.0.2.140", strict.Mark)
	assertBlocked(t, "2001:db8:ff::1", "2001:db8:10::10", strict.Mark)
	if gw, table := forwardedBy(t, "198.18.0.1", "192.0.2.140", fallback.Mark); gw != "198.51.100.1" || table != unix.RT_TABLE_MAIN {
		t.Errorf("fallback IPv4 with link down = via %q table %d, want main via wan1", gw, table)
	}
	if gw, table := forwardedBy(t, "2001:db8:ff::1", "2001:db8:10::10", fallback.Mark); gw != "fe80::2" || table != unix.RT_TABLE_MAIN {
		t.Errorf("fallback IPv6 with link down = via %q table %d, want main via wan1", gw, table)
	}

	// After Resync while link is still down (unicast install refused), strict
	// remains blocked in both families.
	_ = inst.Sync(targets)
	assertBlocked(t, "198.18.0.1", "192.0.2.140", strict.Mark)
	assertBlocked(t, "2001:db8:ff::1", "2001:db8:10::10", strict.Mark)

	// Link and addresses come back: next Sync restores routing in both families.
	if err := netlink.SetLinkUp(wan0.Index); err != nil {
		t.Fatalf("set wan0 up: %v", err)
	}
	netnstest.AddAddr(t, wan0.Index, netip.MustParsePrefix("2001:db8:1::2/64"))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync after link up: %v", err)
	}
	if gw, table := forwardedBy(t, "198.18.0.1", "192.0.2.140", strict.Mark); gw != "192.0.2.1" || table != strict.Table {
		t.Errorf("strict IPv4 restored = via %q table %d, want 192.0.2.1", gw, table)
	}
	if gw, table := forwardedBy(t, "2001:db8:ff::1", "2001:db8:10::10", strict.Mark); gw != "fe80::1" || table != strict.Table {
		t.Errorf("strict IPv6 restored = via %q table %d, want fe80::1", gw, table)
	}
	noChurn(t, inst, targets)
}

// Converting a blocking target's table from an earlier release, which held a
// blackhole or a next hop with no metric and nothing under it, never leaves it
// empty: what is marked for it must not take another line meanwhile.
func TestConvertingABlockingTargetsTableNeverLeaks(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "192.0.2.2/25", "2001:db8:1::2/64")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24", "2001:db8:2::2/64")
	lan0 := netnstest.Dummy(t, "lan0", "192.0.2.129/25", "2001:db8:10::1/64")
	forwarding(t)
	addRoute(t, wan1, "0.0.0.0/0", "198.51.100.1")
	addRoute(t, wan1, "::/0", "fe80::2")

	cfg := &model.Config{
		Version:  model.SchemaVersion,
		Gateways: []model.Gateway{{Name: "primary", Enabled: true, Interface: "wan0"}},
		GatewayGroups: []model.GatewayGroup{
			{Name: "strict", Enabled: true, OnDown: model.OnDownBlock, Members: []model.GatewayMember{{Gateway: "primary"}}},
		},
	}
	targets := Plan(cfg, map[string]Hop{
		"primary": NewFamilyHop(cfg, cfg.Gateways[0], "192.0.2.1", "fe80::1", false, false),
	})
	strict, _ := targetByName(targets, "strict")
	inst := NewInstaller(slog.New(slog.DiscardHandler))
	if err := inst.Sync(targets); err != nil {
		t.Fatalf("sync: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, q := range []netlink.RouteQuery{
		{Dst: net.ParseIP("198.18.0.1"), Src: net.ParseIP("192.0.2.140"), Iif: lan0.Index, Mark: strict.Mark},
		{Dst: net.ParseIP("2001:db8:ff::1"), Src: net.ParseIP("2001:db8:10::10"), Iif: lan0.Index, Mark: strict.Mark},
	} {
		wg.Go(func() {
			lookups, leaks := 0, 0
			for {
				select {
				case <-stop:
					if leaks > 0 || lookups == 0 {
						t.Errorf("%d of %d lookups for %s left by the main table", leaks, lookups, q.Dst)
					}
					return
				default:
				}
				lookups++
				if got, err := netlink.RouteGet(q); err == nil && len(got) > 0 && got[0].LinkIndex == wan1.Index {
					leaks++
				}
			}
		})
	}

	standing := func(family int) netlink.Route {
		return netlink.Route{Table: strict.Table, Dst: defaultDst(family), Type: unix.RTN_BLACKHOLE, Priority: blockMetric}
	}
	hop := map[int]string{unix.AF_INET: "192.0.2.1", unix.AF_INET6: "fe80::1"}
	conversions := 0
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && !t.Failed(); conversions++ {
		for family, gw := range hop {
			old := netlink.Route{Table: strict.Table, Dst: defaultDst(family), Type: unix.RTN_BLACKHOLE}
			if conversions%2 == 1 {
				old.Type, old.LinkIndex, old.Gw = unix.RTN_UNICAST, wan0.Index, net.ParseIP(gw)
			}
			if err := netlink.AddRoute(old); err != nil {
				t.Errorf("seed the old route %+v: %v", old, err)
			}
			if err := netlink.DeleteRoute(standing(family)); err != nil {
				t.Errorf("remove the standing blackhole: %v", err)
			}
		}
		if err := inst.Sync(targets); err != nil {
			t.Errorf("sync: %v", err)
		}
		for family := range hop {
			if got := familyRoutes(t, family, strict.Table); len(got) != 1 || !hasStandingBlackhole(got) {
				t.Errorf("family %d after the conversion = %+v, want the standing blackhole alone", family, got)
			}
		}
	}
	close(stop)
	wg.Wait()
	t.Logf("%d conversions", conversions)
}

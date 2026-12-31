package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
	"ostiole/internal/policy"
)

type fakeProber struct {
	mu     sync.Mutex
	fail   map[string]bool
	err    map[string]error
	probes int
}

func (f *fakeProber) Probe(_ context.Context, address, _ string, _ time.Duration) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probes++
	if err := f.err[address]; err != nil {
		return 0, err
	}
	if f.fail[address] {
		return 0, errProbeTimeout{}
	}
	return 3 * time.Millisecond, nil
}

func noNeighbour(string, string) bool { return false }

func (f *fakeProber) setFail(address string, down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[address] = down
}

// fakeRouter keeps which gateways are demoted in which family, as the
// kernel does in the metric, and records the calls that moved something.
type fakeRouter struct {
	mu   sync.Mutex
	down map[string]bool
	// demoted and restored name the gateway of each call that moved
	// something; moves say which family too.
	demoted   []string
	restored  []string
	moves     []string
	forgotten []string
	// forgets are the gateways Forget was asked about, as it was asked.
	forgets   []Status
	resolveTo map[string]string
	resolve6  map[string]string
	// foreign is the metric of a default route no gateway owns, 0 for none.
	foreign int
}

func (f *fakeRouter) Demote(g Status, family string) (bool, error) {
	if neverProbedIn(g, family) {
		return false, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := g.Name + " " + family
	if f.down[key] {
		return false, nil
	}
	if f.down == nil {
		f.down = map[string]bool{}
	}
	f.down[key] = true
	f.demoted = append(f.demoted, g.Name)
	f.moves = append(f.moves, "demote "+key)
	return true, nil
}

func (f *fakeRouter) Restore(g Status, family string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := g.Name + " " + family
	if !f.down[key] {
		return false, nil
	}
	delete(f.down, key)
	f.restored = append(f.restored, g.Name)
	f.moves = append(f.moves, "restore "+key)
	return true, nil
}

func (f *fakeRouter) Forget(g Status) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !g.skipV4 {
		delete(f.down, g.Name+" "+FamilyIPv4)
	}
	if !g.skipV6 {
		delete(f.down, g.Name+" "+FamilyIPv6)
	}
	f.forgotten = append(f.forgotten, g.Name)
	f.forgets = append(f.forgets, g)
	return nil
}

// putBack does what networkd does on a lease renewal: the routes come back
// at their own metric, whatever the monitor made of them.
func (f *fakeRouter) putBack(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.down, name+" "+FamilyIPv4)
	delete(f.down, name+" "+FamilyIPv6)
}

func (f *fakeRouter) isDown(name, family string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.down[name+" "+family]
}

func (f *fakeRouter) moved() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.moves)
}

func (f *fakeRouter) Resolve(g Status) (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if g.Address != "" {
		if familyOf(g.Address) == FamilyIPv6 {
			return "", g.Address
		}
		return g.Address, ""
	}
	v4, v6 := f.resolveTo[g.Name], f.resolve6[g.Name]
	if g.skipV4 {
		v4 = ""
	}
	if g.skipV6 {
		v6 = ""
	}
	return v4, v6
}

// Carriers picks by metric as the kernel does, a family at a time. A
// demoted gateway's is its own plus DemoteMetric.
func (f *fakeRouter) Carriers(gs []Status) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, family := range families {
		name, best := "", f.foreign
		if best == 0 {
			best = math.MaxInt
		}
		for _, g := range gs {
			if !fakeServes(g, family) {
				continue
			}
			metric := g.Metric
			if f.down[g.Name+" "+family] {
				metric += DemoteMetric
			}
			if metric < best {
				name, best = g.Name, metric
			}
		}
		if name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out, nil
}

// fakeServes is which families NetlinkRouter.defaultRoutes finds a
// gateway's routes in.
func fakeServes(g Status, family string) bool {
	if family == FamilyIPv4 {
		return !g.skipV4 && (g.learned || g.Address == "" || familyOf(g.Address) == FamilyIPv4)
	}
	return !g.skipV6 && (g.learned || (g.Address != "" && familyOf(g.Address) == FamilyIPv6))
}

func (f *fakeRouter) setForeign(metric int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.foreign = metric
}

func (f *fakeRouter) calls() ([]string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.demoted...), append([]string(nil), f.restored...)
}

func newTestMonitor(t *testing.T) (*Monitor, *fakeProber, *fakeRouter) {
	t.Helper()
	p := &fakeProber{fail: map[string]bool{}}
	r := &fakeRouter{resolveTo: map[string]string{}}
	m := New(p, r, slog.New(slog.DiscardHandler))
	m.NeighbourAlive = noNeighbour
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "primary", Enabled: true, Interface: "eth0", Address: "203.0.113.1", Priority: 0},
		{Name: "backup", Enabled: true, Interface: "eth1", Address: "198.51.100.1", Priority: 1},
		{Name: "off", Enabled: false, Interface: "eth2", Address: "192.0.2.1"},
	}})
	return m, p, r
}

func tick(m *Monitor, times int) {
	for range times {
		m.Tick(context.Background())
	}
}

func TestMonitorTakesGatewaysUpAndDown(t *testing.T) {
	t.Parallel()
	m, prober, router := newTestMonitor(t)

	// Disabled gateways are not watched at all.
	if got := m.Statuses(); len(got) != 2 {
		t.Fatalf("statuses = %+v, want the two enabled gateways", got)
	}
	// One answer is not enough to call a gateway up.
	tick(m, 1)
	if s := m.Statuses()[0]; !s.Unknown {
		t.Errorf("after one probe: %+v, want still unknown", s)
	}
	tick(m, 1)
	statuses := m.Statuses()
	if !statuses[0].Online || statuses[0].Unknown || !statuses[0].Active {
		t.Errorf("primary = %+v, want online and active", statuses[0])
	}
	if statuses[1].Active {
		t.Errorf("backup should not be active while the primary is up: %+v", statuses[1])
	}
	if statuses[0].LatencyMS != 3 {
		t.Errorf("latency = %v, want 3ms", statuses[0].LatencyMS)
	}

	// Two losses are tolerated, the third takes it down and moves the route.
	prober.setFail("203.0.113.1", true)
	tick(m, 2)
	if s := m.Statuses()[0]; !s.Online {
		t.Errorf("two losses should not fail a gateway: %+v", s)
	}
	tick(m, 1)
	statuses = m.Statuses()
	if statuses[0].Online || !statuses[1].Active {
		t.Errorf("after three losses: %+v", statuses)
	}
	if statuses[0].LossPercent == 0 {
		t.Errorf("loss = %v, want some", statuses[0].LossPercent)
	}
	demoted, _ := router.calls()
	if len(demoted) != 1 || demoted[0] != "primary" {
		t.Errorf("demoted = %v, want the primary once", demoted)
	}

	// Recovery restores the route, and only once.
	prober.setFail("203.0.113.1", false)
	tick(m, 2)
	if s := m.Statuses()[0]; !s.Online || !s.Active {
		t.Errorf("recovered primary = %+v", s)
	}
	tick(m, 2)
	demoted, restored := router.calls()
	if len(restored) != 1 || restored[0] != "primary" || len(demoted) != 1 {
		t.Errorf("demoted = %v, restored = %v", demoted, restored)
	}
}

// A journal that keeps only warnings says when a gateway went down and
// when it came back, but not that it came up at start.
func TestAGatewayComingBackIsLoggedAtTheLevelOfGoingDown(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	p := &fakeProber{fail: map[string]bool{}}
	m := New(p, &fakeRouter{resolveTo: map[string]string{}},
		slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	m.NeighbourAlive = noNeighbour
	m.Configure(&model.Config{Gateways: []model.Gateway{{Name: "primary", Enabled: true, Interface: "eth0", Address: "203.0.113.1"}}})
	tick(m, RiseAfter)
	p.setFail("203.0.113.1", true)
	tick(m, FailAfter)
	p.setFail("203.0.113.1", false)
	tick(m, RiseAfter)
	got := buf.String()
	if strings.Count(got, "gateway is up") != 1 || !strings.Contains(got, "gateway is down") ||
		!strings.Contains(got, `msg="gateway is up again"`) || !strings.Contains(got, "down=") {
		t.Errorf("warnings:\n%s", got)
	}
}

// Active is what the kernel does with the traffic. A default route no
// gateway owns, at a lower metric, carries it however well the gateways
// answer; the live check had the API call the best of them active then.
func TestMonitorActiveFollowsTheKernel(t *testing.T) {
	t.Parallel()
	m, _, router := newTestMonitor(t)
	router.setForeign(5)
	tick(m, 2)
	for _, s := range m.Statuses() {
		if !s.Online || s.Active {
			t.Errorf("%s = %+v, want online and not active", s.Name, s)
		}
	}
	router.setForeign(0)
	tick(m, 1)
	if s := m.Statuses(); !s[0].Active || s[1].Active {
		t.Errorf("with the gateways' routes alone: %+v", s)
	}
}

func TestMonitorKeepsTheLastRoute(t *testing.T) {
	t.Parallel()
	m, prober, router := newTestMonitor(t)
	tick(m, 2)
	prober.setFail("203.0.113.1", true)
	prober.setFail("198.51.100.1", true)
	tick(m, 5)

	for _, s := range m.Statuses() {
		if s.Online {
			t.Errorf("%s should be down: %+v", s.Name, s)
		}
	}
	demoted, _ := router.calls()
	if len(demoted) > 1 {
		t.Errorf("demoted = %v, want at most one: the last route stays", demoted)
	}
}

// A router with one gateway has nowhere to fail over to, so its route is
// left alone however badly the probes go. The probing itself carries on:
// the dashboard still wants the latency and loss.
func TestMonitorLeavesASingleGatewayAlone(t *testing.T) {
	t.Parallel()
	p := &fakeProber{fail: map[string]bool{"203.0.113.1": true}}
	r := &fakeRouter{resolveTo: map[string]string{}}
	m := New(p, r, slog.New(slog.DiscardHandler))
	m.NeighbourAlive = noNeighbour
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "wan", Enabled: true, Interface: "eth0", Address: "203.0.113.1"},
		{Name: "off", Enabled: false, Interface: "eth1", Address: "198.51.100.1"},
	}})
	tick(m, 5)

	if s := m.Statuses()[0]; s.Online || s.Unknown || s.LossPercent == 0 {
		t.Errorf("the only gateway should still be probed and marked down: %+v", s)
	}
	if demoted, _ := r.calls(); len(demoted) != 0 {
		t.Errorf("demoted = %v, want nothing: there is nowhere to fail over to", demoted)
	}
}

// Losing the second gateway must not strand the first one without a
// default route. Only the demote half is held back on a single gateway, so
// one demoted while it had a partner is restored when that partner goes.
func TestRemovingTheSecondGatewayRestoresTheDemotedOne(t *testing.T) {
	t.Parallel()
	m, prober, router := newTestMonitor(t)
	tick(m, 2)
	prober.setFail("203.0.113.1", true)
	tick(m, 3)
	if demoted, _ := router.calls(); len(demoted) != 1 || demoted[0] != "primary" {
		t.Fatalf("demoted = %v, want the primary once", demoted)
	}

	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "primary", Enabled: true, Interface: "eth0", Address: "203.0.113.1", Priority: 0},
	}})
	tick(m, 1)
	if _, restored := router.calls(); len(restored) != 1 || restored[0] != "primary" {
		t.Errorf("restored = %v, want the primary back: it is the only gateway left", restored)
	}
}

func TestMonitorResolvesDynamicGateways(t *testing.T) {
	t.Parallel()
	p := &fakeProber{fail: map[string]bool{}}
	r := &fakeRouter{resolveTo: map[string]string{}}
	m := New(p, r, slog.New(slog.DiscardHandler))
	m.NeighbourAlive = noNeighbour
	m.Configure(&model.Config{Gateways: []model.Gateway{{Name: "wan", Enabled: true, Interface: "eth0"}}})

	// Without a next hop there is nothing to probe.
	tick(m, 3)
	if s := m.Statuses()[0]; s.Online || s.LastError == "" {
		t.Errorf("status without an address = %+v", s)
	}

	// Once DHCP provides one, the monitor picks it up.
	r.mu.Lock()
	r.resolveTo["wan"] = "192.0.2.254"
	r.mu.Unlock()
	tick(m, 2)
	if s := m.Statuses()[0]; !s.Online || s.Address != "192.0.2.254" {
		t.Errorf("status after resolution = %+v", s)
	}
}

func TestConfigureKeepsStateOfUnchangedGateways(t *testing.T) {
	t.Parallel()
	m, _, _ := newTestMonitor(t)
	tick(m, 2)
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "primary", Enabled: true, Interface: "eth0", Address: "203.0.113.1", Priority: 0},
		{Name: "backup", Enabled: true, Interface: "eth1", Address: "198.51.100.2", Priority: 1},
	}})
	statuses := m.Statuses()
	if !statuses[0].Online {
		t.Errorf("unchanged gateway lost its state: %+v", statuses[0])
	}
	if !statuses[1].Unknown {
		t.Errorf("gateway with a new address should start unknown: %+v", statuses[1])
	}
}

// TestICMPProbeInNamespace runs the real prober against a real kernel. It
// re-executes itself inside an unprivileged network namespace, where it
// has the raw socket capability without being root on the host.
func TestICMPProbeInNamespace(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}

	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("lo: %v", err)
	}
	if err := netlink.SetLinkUp(lo.Index); err != nil {
		t.Fatalf("bring lo up: %v", err)
	}
	rtt, err := NewICMPProber().Probe(context.Background(), "127.0.0.1", "lo", 2*time.Second)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if rtt <= 0 {
		t.Errorf("rtt = %v", rtt)
	}
	// An address that routes but answers nothing must time out rather than
	// hang. Anything in 127/8 is local and would reply, so route a
	// different range into the loopback, where the kernel drops it.
	_, dst, _ := net.ParseCIDR("10.254.0.0/16")
	if err := netlink.AddRoute(netlink.Route{LinkIndex: lo.Index, Dst: dst}); err != nil {
		t.Fatalf("add silent route: %v", err)
	}
	start := time.Now()
	if _, err := NewICMPProber().Probe(context.Background(), "10.254.0.1", "lo", 300*time.Millisecond); err == nil {
		t.Error("probe of a silent address succeeded")
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Errorf("probe waited %v, want the timeout to apply", waited)
	}
}

// fakeShaping records what the tick handed it and can be told to fail.
type fakeShaping struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (f *fakeShaping) Sync(cfg *model.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, cfg.System.Hostname)
	return f.err
}

func (f *fakeShaping) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// The tick puts the queues back as well as the routes, and it does so on a
// router with no gateways at all: a router that only caps its LAN still has
// to converge after a reboot or a link coming back.
func TestTickKeepsShapingInPlace(t *testing.T) {
	t.Parallel()
	sh := &fakeShaping{}
	cfg := &model.Config{Version: model.SchemaVersion, System: model.System{Hostname: "capped"}}
	m := &Monitor{
		Prober: &fakeProber{fail: map[string]bool{}}, Router: &fakeRouter{},
		Log: slog.New(slog.DiscardHandler), Shaping: sh,
		Source: func() *model.Config { return cfg }, NeighbourAlive: noNeighbour,
	}
	m.Tick(context.Background())
	if got := sh.seen(); len(got) != 1 || got[0] != "capped" {
		t.Fatalf("shaping sync calls = %v, want one for the saved configuration", got)
	}

	// A shaper that cannot do its job must not stop the probes.
	sh.err = errors.New("tc refused")
	m.Tick(context.Background())
	if got := len(sh.seen()); got != 2 {
		t.Errorf("shaping was called %d times, want 2", got)
	}
}

// fakePolicy records the plans the tick hands policy routing.
type fakePolicy struct {
	mu    sync.Mutex
	plans [][]policy.Target
}

func (f *fakePolicy) Sync(targets []policy.Target) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.plans = append(f.plans, targets)
	return nil
}

func (f *fakePolicy) last(t *testing.T) []policy.Target {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.plans) == 0 {
		t.Fatal("the tick handed policy routing nothing")
	}
	return f.plans[len(f.plans)-1]
}

// carrying names the next hop a policy target routes through: the first
// online hop of the best tier that has one, or nothing when the target
// falls back to the main table.
func carrying(plan []policy.Target, name string) string {
	for _, t := range plan {
		if t.Name != name {
			continue
		}
		for _, tier := range t.Tiers {
			for _, h := range tier {
				if h.Online {
					return h.Address
				}
			}
		}
	}
	return ""
}

// Policy routing follows the probes. Before any verdict every gateway
// counts, so a router that has just booted still routes; a gateway that
// takes its address from DHCP is routed through the address it was given;
// and rules sent through a group move to the next tier when its line dies
// and back when it recovers.
func TestPolicyRoutingFollowsTheProbes(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "fibre", Enabled: true, Interface: "eth0", Address: "203.0.113.1"},
			{Name: "lte", Enabled: true, Interface: "eth1", Priority: 1},
		},
		GatewayGroups: []model.GatewayGroup{{Name: "failover", Enabled: true, Members: []model.GatewayMember{
			{Gateway: "fibre"},
			{Gateway: "lte", Tier: 1},
		}}},
	}
	prober := &fakeProber{fail: map[string]bool{}}
	pol := &fakePolicy{}
	m := &Monitor{
		Prober: prober, Router: &fakeRouter{resolveTo: map[string]string{"lte": "198.51.100.1"}},
		Log: slog.New(slog.DiscardHandler), Policy: pol,
		Source: func() *model.Config { return cfg }, NeighbourAlive: noNeighbour,
	}

	tick(m, 1)
	plan := pol.last(t)
	if got := carrying(plan, "failover"); got != "203.0.113.1" {
		t.Errorf("before any verdict the group routes via %q, want its best tier", got)
	}
	if got := carrying(plan, "lte"); got != "198.51.100.1" {
		t.Errorf("the DHCP line routes via %q, want the address its lease gave", got)
	}

	prober.setFail("203.0.113.1", true)
	tick(m, FailAfter)
	plan = pol.last(t)
	if got := carrying(plan, "failover"); got != "198.51.100.1" {
		t.Errorf("with the fibre down the group routes via %q, want the next tier", got)
	}
	if got := carrying(plan, "fibre"); got != "" {
		t.Errorf("a dead line still routes its own rules via %q, want them back on the main table", got)
	}

	prober.setFail("203.0.113.1", false)
	tick(m, RiseAfter)
	if got := carrying(pol.last(t), "failover"); got != "203.0.113.1" {
		t.Errorf("with the fibre back the group routes via %q, want the fibre", got)
	}
}

// Every line goes to policy routing, up while a gateway on it answers or
// while no gateway watches it. Only WireGuard's answers heed that: a
// tunnel this router dials has to be able to follow the default route off
// a dead line.
func TestALineIsUpWhileAGatewayOnItAnswers(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Zones:   []model.Zone{{Name: "wan", External: true}},
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true},
			{Name: "eth1", Zone: "wan", Enabled: true},
			{Name: "eth2", Zone: "wan", Enabled: true},
		},
		Gateways: []model.Gateway{
			{Name: "fibre", Enabled: true, Interface: "eth0", Address: "203.0.113.1"},
			{Name: "lte", Enabled: true, Interface: "eth1", Address: "198.51.100.1", Priority: 1},
		},
	}
	prober := &fakeProber{fail: map[string]bool{}}
	pol := &fakePolicy{}
	m := &Monitor{
		Prober: prober, Router: &fakeRouter{}, Log: slog.New(slog.DiscardHandler), Policy: pol,
		Source: func() *model.Config { return cfg }, NeighbourAlive: noNeighbour,
	}
	up := func(iface string) bool {
		t.Helper()
		for _, target := range pol.last(t) {
			if target.Line == iface {
				return target.Up
			}
		}
		t.Fatalf("no line %s in the plan", iface)
		return false
	}

	tick(m, 1)
	for _, iface := range []string{"eth0", "eth1", "eth2"} {
		if !up(iface) {
			t.Errorf("%s is down before any verdict", iface)
		}
	}
	prober.setFail("198.51.100.1", true)
	tick(m, FailAfter)
	if up("eth1") {
		t.Error("eth1 is up with its only gateway down")
	}
	if !up("eth0") || !up("eth2") {
		t.Error("a line whose gateway answers, or that has none, went down")
	}
}

// A dead gateway's route that something puts back, networkd renewing a
// lease for one, is moved off again on the next tick.
func TestARouteThatComesBackIsMovedOffAgain(t *testing.T) {
	t.Parallel()
	m, prober, router := newTestMonitor(t)
	tick(m, 2)
	prober.setFail("203.0.113.1", true)
	tick(m, FailAfter)
	router.putBack("primary")
	tick(m, 1)
	if demoted, restored := router.calls(); len(demoted) != 2 || len(restored) != 0 {
		t.Errorf("demoted = %v, restored = %v, want the primary moved off twice", demoted, restored)
	}
}

// A gateway that is removed, disabled, or moved to another interface or
// address leaves routes nobody watches, so the router is asked to clear
// them. A new monitor address changes nothing about the routes.
func TestAGatewayNoLongerWatchedIsForgotten(t *testing.T) {
	t.Parallel()
	m, _, router := newTestMonitor(t)
	tick(m, 2)
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "primary", Enabled: true, Interface: "eth0", Address: "203.0.113.1", Monitor: "192.0.2.53"},
		{Name: "backup", Enabled: true, Interface: "eth1", Address: "198.51.100.9", Priority: 1},
	}})
	tick(m, 1)
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "primary", Enabled: false, Interface: "eth0", Address: "203.0.113.1"},
		{Name: "backup", Enabled: true, Interface: "eth1", Address: "198.51.100.9", Priority: 1},
	}})
	tick(m, 1)
	router.mu.Lock()
	defer router.mu.Unlock()
	if !slices.Equal(router.forgotten, []string{"backup", "primary"}) {
		t.Errorf("forgotten = %v, want the backup's old address, then the disabled primary", router.forgotten)
	}
}

// statusOf finds one gateway among the monitor's statuses.
func statusOf(t *testing.T, m *Monitor, name string) Status {
	t.Helper()
	for _, s := range m.Statuses() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no status for %s", name)
	return Status{}
}

// targetOf finds one policy target in a plan.
func targetOf(t *testing.T, plan []policy.Target, name string) policy.Target {
	t.Helper()
	for _, target := range plan {
		if target.Name == name {
			return target
		}
	}
	t.Fatalf("no target %s in the plan", name)
	return policy.Target{}
}

// A tunnel gateway is probed at the monitor beyond its tunnel and never
// touches the main table: it is not resolved, demoted, restored or active,
// and while it is down the one WAN of a router stays where it is. Policy
// routing sends its rules into the tunnel, and blocks them while it is
// down.
func TestATunnelGatewayIsProbedButNeverMovesTheDefaultRoute(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Interfaces: []model.Interface{{
			Name: "wg1", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "10.66.1.2/32"},
			WireGuard: &model.WireGuard{Peers: []model.WireGuardPeer{
				{Name: "provider", Enabled: true, AllowedIPs: []string{"0.0.0.0/0"}},
			}},
		}},
		Gateways: []model.Gateway{
			{Name: "wan", Enabled: true, Interface: "eth0", Address: "203.0.113.1"},
			{Name: "vpn", Enabled: true, Interface: "wg1", Monitor: "10.64.0.1"},
		},
	}
	prober := &fakeProber{fail: map[string]bool{}}
	// Were the tunnel gateway resolved like a DHCP line, it would get this.
	router := &fakeRouter{resolveTo: map[string]string{"vpn": "10.66.1.1"}}
	pol := &fakePolicy{}
	m := &Monitor{
		Prober: prober, Router: router, Log: slog.New(slog.DiscardHandler), Policy: pol,
		Source: func() *model.Config { return cfg }, NeighbourAlive: noNeighbour,
	}

	tick(m, RiseAfter)
	vpn := statusOf(t, m, "vpn")
	if !vpn.Tunnel || vpn.Address != "" || !vpn.Online || vpn.Active || vpn.Monitor != "10.64.0.1" {
		t.Errorf("tunnel gateway = %+v, want online, no next hop, not active", vpn)
	}
	if !statusOf(t, m, "wan").Active {
		t.Error("the WAN does not carry the default route beside a tunnel gateway")
	}
	target := targetOf(t, pol.last(t), "vpn")
	if !target.Block || len(target.Tiers) != 1 || !target.Tiers[0][0].Device || !target.Tiers[0][0].Online {
		t.Errorf("policy target = %+v, want the tunnel, online, blocking when down", target)
	}

	prober.setFail("10.64.0.1", true)
	tick(m, FailAfter)
	if statusOf(t, m, "vpn").Online {
		t.Error("the tunnel gateway stayed up with its monitor gone")
	}
	if target := targetOf(t, pol.last(t), "vpn"); target.Online() {
		t.Error("policy routing still sends traffic into a tunnel that is down")
	}
	demoted, restored := router.calls()
	if len(demoted) != 0 || slices.Contains(restored, "vpn") {
		t.Errorf("demoted %v, restored %v; want the main table left alone", demoted, restored)
	}

	// Gone from the configuration, it is not forgotten like a line either:
	// it has no routes in the main table to clear.
	cfg = &model.Config{Version: model.SchemaVersion, Gateways: cfg.Gateways[:1]}
	tick(m, 1)
	if slices.Contains(router.forgotten, "vpn") {
		t.Error("a removed tunnel gateway had the main table searched for its routes")
	}
}

// A policy route taken out between two ticks, as networkd does when an
// apply has it reconfigure a link, is put back at once from what the last
// probes found, without probing again.
func TestARemovedPolicyRouteIsPutBackWithoutWaitingForAProbe(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Version:  model.SchemaVersion,
		Gateways: []model.Gateway{{Name: "wan", Enabled: true, Interface: "eth0", Address: "203.0.113.1"}},
	}
	prober := &fakeProber{fail: map[string]bool{}}
	pol := &fakePolicy{}
	removed := make(chan struct{}, 1)
	m := &Monitor{
		Prober: prober, Router: &fakeRouter{resolveTo: map[string]string{}}, Log: slog.New(slog.DiscardHandler),
		Policy: pol, Interval: time.Hour, Source: func() *model.Config { return cfg },
		Removed:        func(context.Context) (<-chan struct{}, error) { return removed, nil },
		NeighbourAlive: noNeighbour,
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go m.Run(ctx)
	waitPlans := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			pol.mu.Lock()
			got := len(pol.plans)
			pol.mu.Unlock()
			if got >= n {
				return
			}
		}
		t.Fatalf("policy routing was synced fewer than %d times", n)
	}
	waitPlans(1)
	prober.mu.Lock()
	probes := prober.probes
	prober.mu.Unlock()

	removed <- struct{}{}
	waitPlans(2)
	prober.mu.Lock()
	defer prober.mu.Unlock()
	if prober.probes != probes {
		t.Errorf("putting the route back probed %d more times", prober.probes-probes)
	}
}

// Probes keep to their schedule however late the ticker lands. Each probe
// used to be scheduled from the tick that ran it, so the lateness added up.
func TestProbesKeepToTheirScheduleOnALateTicker(t *testing.T) {
	t.Parallel()
	p := &fakeProber{fail: map[string]bool{}}
	m := New(p, &fakeRouter{resolveTo: map[string]string{}}, slog.New(slog.DiscardHandler))
	m.NeighbourAlive = noNeighbour
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "wan", Enabled: true, Interface: "eth0", Address: "203.0.113.1", ProbeEverySeconds: 30},
	}})
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var clock time.Time
	m.Now = func() time.Time { return clock }
	for i := range 3600 {
		clock = start.Add(time.Duration(i)*time.Second + time.Duration(i%7)*50*time.Millisecond)
		m.tick(context.Background(), false)
	}
	if p.probes != 120 {
		t.Errorf("probes in an hour = %d, want 120", p.probes)
	}

	// A monitor that fell behind starts afresh rather than catching up.
	clock = clock.Add(10 * time.Minute)
	m.tick(context.Background(), false)
	clock = clock.Add(time.Second)
	m.tick(context.Background(), false)
	if p.probes != 121 {
		t.Errorf("probes after a pause = %d, want one more", p.probes)
	}
}

// A gateway whose address goes says so, not that it has none yet.
func TestALostAddressIsNotOneNotYetGiven(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	r := &fakeRouter{resolveTo: map[string]string{"wan": "192.0.2.254"}}
	m := New(&fakeProber{fail: map[string]bool{}}, r,
		slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	m.NeighbourAlive = noNeighbour
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "wan", Enabled: true, Interface: "eth0"},
		{Name: "lte", Enabled: true, Interface: "eth1", Priority: 1},
	}})
	tick(m, RiseAfter)
	r.mu.Lock()
	delete(r.resolveTo, "wan")
	r.mu.Unlock()
	tick(m, FailAfter)
	got := buf.String()
	if !strings.Contains(got, `msg="gateway is down" gateway=wan`) || !strings.Contains(got, `err="gateway address lost"`) {
		t.Errorf("the lost address logged:\n%s", got)
	}
	if !strings.Contains(got, `msg="gateway has not answered" gateway=lte`) || !strings.Contains(got, `err="no gateway address yet"`) {
		t.Errorf("the address never given logged:\n%s", got)
	}
}

type refusingPolicy struct{ err error }

func (f refusingPolicy) Sync(targets []policy.Target) error {
	for _, t := range targets {
		if t.Online() {
			return f.err
		}
	}
	return nil
}

// A line that loses its carrier between probes has the kernel refuse the
// policy route through its old next hop. That is the outage, which the
// probes report, so it stays out of the warnings; any other refusal does
// not.
func TestAnUnreachableNextHopWithoutAnAddressIsNoWarning(t *testing.T) {
	t.Parallel()
	refused := errors.Join(fmt.Errorf("install route in table 2201: %w", syscall.ENETUNREACH))
	for _, tc := range []struct {
		name string
		lose bool
		err  error
		warn bool
	}{
		{"address lost", true, refused, false},
		{"address still there", false, refused, true},
		{"another refusal", true, errors.Join(refused, errors.New("list ip rules: permission denied")), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			cfg := &model.Config{Version: model.SchemaVersion, Gateways: []model.Gateway{{Name: "wan", Enabled: true, Interface: "eth0"}}}
			r := &fakeRouter{resolveTo: map[string]string{"wan": "192.0.2.254"}}
			m := &Monitor{
				Prober: &fakeProber{fail: map[string]bool{}}, Router: r, Policy: refusingPolicy{tc.err},
				Log:    slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})),
				Source: func() *model.Config { return cfg },
			}
			tick(m, RiseAfter)
			buf.Reset()
			if tc.lose {
				r.mu.Lock()
				delete(r.resolveTo, "wan")
				r.mu.Unlock()
			}
			m.Resync()
			tick(m, 1)
			got := buf.String()
			if warned := strings.Contains(got, "level=WARN"); warned != tc.warn {
				t.Errorf("warned = %v, want %v:\n%s", warned, tc.warn, got)
			}
			if !tc.warn && !strings.Contains(got, `msg="policy routing waits for an address" gateway=wan interface=eth0`) {
				t.Errorf("no word of the wait:\n%s", got)
			}
		})
	}
}

func TestAnUnreachableIPv6NextHopWithoutAnAddressIsNoWarning(t *testing.T) {
	t.Parallel()
	linkDown := errors.Join(fmt.Errorf("install route in table 2201: %w: Nexthop device is not up", syscall.ENETDOWN))
	bothDown := errors.Join(
		fmt.Errorf("install route in table 2201: %w", syscall.ENETUNREACH),
		fmt.Errorf("install route in table 2201: %w: Nexthop device is not up", syscall.ENETDOWN),
	)
	for _, tc := range []struct {
		name      string
		v4Mode    model.AddrMode
		initialV4 string
		loseV6    bool
		err       error
		warn      bool
	}{
		{"v6-only lost with ENETDOWN", model.AddrNone, "", true, linkDown, false},
		{"v6-only still there with ENETDOWN", model.AddrNone, "", false, linkDown, true},
		{"dual-stack v6 lost while v4 stays", model.AddrDHCP, "192.0.2.1", true, bothDown, false},
		{"dual-stack both still there", model.AddrDHCP, "192.0.2.1", false, bothDown, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			cfg := &model.Config{
				Version: model.SchemaVersion,
				Interfaces: []model.Interface{{
					Name: "eth0", Zone: "wan", Enabled: true,
					IPv4: model.IPv4{Mode: tc.v4Mode},
					IPv6: model.IPv6{Mode: model.AddrSLAAC},
				}},
				Gateways: []model.Gateway{{Name: "wan", Enabled: true, Interface: "eth0"}},
			}
			r := &fakeRouter{
				resolveTo: map[string]string{},
				resolve6:  map[string]string{"wan": "fe80::1"},
			}
			if tc.initialV4 != "" {
				r.resolveTo["wan"] = tc.initialV4
			}
			m := &Monitor{
				Prober: &fakeProber{fail: map[string]bool{}}, Router: r, Policy: refusingPolicy{tc.err},
				Log:    slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})),
				Source: func() *model.Config { return cfg },
			}
			tick(m, RiseAfter)
			buf.Reset()
			if tc.loseV6 {
				r.mu.Lock()
				delete(r.resolve6, "wan")
				r.mu.Unlock()
			}
			m.Resync()
			got := buf.String()
			if warned := strings.Contains(got, "level=WARN"); warned != tc.warn {
				t.Errorf("warned = %v, want %v:\n%s", warned, tc.warn, got)
			}
			if !tc.warn && !strings.Contains(got, `msg="policy routing waits for an address" gateway=wan interface=eth0`) {
				t.Errorf("no word of the wait:\n%s", got)
			}
		})
	}
}

// An unplugged learning backup that never had a hop is not in the policy plan,
// so it must not hide a real ENETUNREACH fault on a static gateway.
func TestAnUnpluggedLearningBackupDoesNotSilenceStaticENETUNREACH(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.2/24"}},
			{Name: "eth1", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrSLAAC}},
		},
		Gateways: []model.Gateway{
			{Name: "static_wan", Enabled: true, Interface: "eth0", Address: "192.0.2.1"},
			{Name: "unplugged", Enabled: true, Interface: "eth1", Priority: 1},
		},
	}
	refused := errors.Join(fmt.Errorf("install route in table 2201: %w", syscall.ENETUNREACH))
	m := &Monitor{
		Prober: &fakeProber{fail: map[string]bool{}},
		Router: &fakeRouter{resolveTo: map[string]string{}},
		Policy: refusingPolicy{refused},
		Log:    slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})),
		Source: func() *model.Config { return cfg },
	}
	tick(m, RiseAfter)
	got := buf.String()
	if !strings.Contains(got, `level=WARN msg="could not update policy routing"`) {
		t.Errorf("unplugged learning backup silenced static ENETUNREACH:\n%s", got)
	}
	if strings.Contains(got, `msg="policy routing waits for an address"`) {
		t.Errorf("unplugged backup blamed for static fault:\n%s", got)
	}
}

// fakeExitNodes stands in for tailscaled in monitor tests.
type fakeExitNodes struct {
	mu       sync.Mutex
	ipv4     string
	running  bool
	active   bool
	setErr   error
	sets     []string
	resolves int
}

func (f *fakeExitNodes) Resolve(_ context.Context, _ string) (string, bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolves++
	return f.ipv4, f.running, f.active
}

func (f *fakeExitNodes) Set(_ context.Context, node string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets = append(f.sets, node)
	if f.setErr != nil {
		return f.setErr
	}
	f.active = true
	return nil
}

// An exit-node gateway stays offline while tailscaled is down or cannot
// resolve the peer, selects the exit node once tailscaled is Running
// without repeating Set once active, probes its tailnet IPv4 (or explicit
// monitor), logs Set errors once per change, and never touches the main
// table's default route.
func TestExitNodeGatewayResolvesSetsAndProbes(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Interfaces: []model.Interface{{
			Name: model.TailscaleDevice, Enabled: true, Tailscale: &model.Tailscale{Port: 41641},
		}},
		Gateways: []model.Gateway{
			{Name: "wan", Enabled: true, Interface: "eth0", Address: "203.0.113.1"},
			{Name: "amsterdam", Enabled: true, Interface: model.TailscaleDevice, ExitNode: "ams-1"},
		},
	}
	var logBuf bytes.Buffer
	prober := &fakeProber{fail: map[string]bool{}}
	router := &fakeRouter{}
	pol := &fakePolicy{}
	exits := &fakeExitNodes{}
	m := &Monitor{
		Prober: prober, Router: router, Policy: pol, ExitNodes: exits,
		Log:            slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})),
		Source:         func() *model.Config { return cfg },
		NeighbourAlive: noNeighbour,
	}

	// While tailscaled is not Running: Set is not called, probe has no
	// address, gateway stays down, and WAN stays active.
	tick(m, FailAfter)
	ams := statusOf(t, m, "amsterdam")
	if ams.Online || !ams.Tunnel || ams.ExitNode != "ams-1" || ams.Address != "" {
		t.Errorf("before tailscaled starts = %+v, want offline tunnel with exitNode ams-1", ams)
	}
	if len(exits.sets) != 0 {
		t.Errorf("Set called before tailscaled ran: %v", exits.sets)
	}

	// Tailscaled is Running, but Set fails: error is logged once across
	// repeated ticks until it changes.
	exits.mu.Lock()
	exits.running = true
	exits.setErr = errors.New("unknown exit node")
	exits.mu.Unlock()
	logBuf.Reset()
	tick(m, 3)
	if got := strings.Count(logBuf.String(), "could not select tailscale exit node"); got != 1 {
		t.Errorf("Set failure logged %d times, want 1:\n%s", got, logBuf.String())
	}

	// Set succeeds and peer resolves to 100.64.0.9: Set runs once, is not
	// repeated once active, and after RiseAfter probes the gateway is up.
	exits.mu.Lock()
	exits.setErr = nil
	exits.ipv4 = "100.64.0.9"
	exits.sets = nil
	exits.mu.Unlock()
	tick(m, RiseAfter+1)
	if len(exits.sets) != 1 || exits.sets[0] != "ams-1" {
		t.Errorf("Set calls = %v, want [ams-1] once", exits.sets)
	}
	ams = statusOf(t, m, "amsterdam")
	if !ams.Online || ams.Address != "100.64.0.9" || ams.Monitor != "100.64.0.9" || ams.Active {
		t.Errorf("online exit-node gateway = %+v", ams)
	}
	target := targetOf(t, pol.last(t), "amsterdam")
	if !target.Block || len(target.Tiers) != 1 || !target.Tiers[0][0].Device ||
		!target.Tiers[0][0].V4 || !target.Tiers[0][0].V6 || !target.Tiers[0][0].Online {
		t.Errorf("policy target = %+v, want dual-stack online blocking device hop", target)
	}

	// Explicit monitor probes that address instead of the tailnet IPv4.
	cfg.Gateways[1].Monitor = "1.1.1.1"
	prober.setFail("1.1.1.1", true)
	tick(m, FailAfter)
	if statusOf(t, m, "amsterdam").Online {
		t.Error("exit-node gateway stayed online when explicit monitor failed")
	}
	prober.setFail("1.1.1.1", false)
	tick(m, RiseAfter)
	ams = statusOf(t, m, "amsterdam")
	if !ams.Online || ams.Monitor != "1.1.1.1" || ams.Address != "100.64.0.9" {
		t.Errorf("with explicit monitor = %+v", ams)
	}

	demoted, restored := router.calls()
	if len(demoted) != 0 || slices.Contains(restored, "amsterdam") {
		t.Errorf("demoted %v, restored %v; exit-node gateway must never move default routes", demoted, restored)
	}
}

func TestExitNodeGatewayFailsDownImmediatelyWhenTailnetRemoved(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Interfaces: []model.Interface{{
			Name: model.TailscaleDevice, Enabled: true, Tailscale: &model.Tailscale{Port: 41641},
		}},
		Gateways: []model.Gateway{
			{Name: "wan", Enabled: true, Interface: "eth0", Address: "203.0.113.1"},
			{
				Name:              "amsterdam",
				Enabled:           true,
				Interface:         model.TailscaleDevice,
				ExitNode:          "ams-1",
				Monitor:           "1.1.1.1",
				ProbeEverySeconds: 60,
				DownAfterProbes:   3,
				UpAfterProbes:     2,
			},
		},
	}
	var logBuf bytes.Buffer
	prober := &strictProber{rtt: 10 * time.Millisecond}
	router := &fakeRouter{}
	pol := &fakePolicy{}
	exits := &fakeExitNodes{ipv4: "100.64.0.9", running: true}
	hist := NewHistory()
	clock := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var removed atomic.Bool

	m := &Monitor{
		Prober:         prober,
		Router:         router,
		Policy:         pol,
		ExitNodes:      exits,
		TailnetRemoved: removed.Load,
		History:        hist,
		Log:            slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})),
		Source:         func() *model.Config { return cfg },
		Now:            func() time.Time { return clock },
		NeighbourAlive: noNeighbour,
	}

	// Bring the exit node gateway online first.
	for range 2 {
		m.tick(context.Background(), false)
		clock = clock.Add(60 * time.Second)
	}
	if ams := statusOf(t, m, "amsterdam"); !ams.Online {
		t.Fatalf("expected online before removal: %+v", ams)
	}

	// Advance only 1 second (next probe is 59s away) and mark the router removed
	// while tailscaled still reports running=true, active=false (no peers).
	exits.mu.Lock()
	exits.ipv4 = ""
	exits.active = false
	exits.resolves = 0
	exits.sets = nil
	exits.mu.Unlock()
	prober.mu.Lock()
	prober.probed = nil
	prober.mu.Unlock()
	logBuf.Reset()
	removed.Store(true)

	// One tick takes it down immediately without waiting for DownAfter (3) or next probe (59s),
	// without calling Resolve, Set, or Prober, and without recording a probe in History.
	clock = clock.Add(time.Second)
	m.tick(context.Background(), false)
	ams := statusOf(t, m, "amsterdam")
	if ams.Online || ams.Unknown || ams.LastError != "removed from the tailnet" {
		t.Fatalf("after 1 removed tick = %+v, want down with removed error", ams)
	}
	if !strings.Contains(logBuf.String(), `err="removed from the tailnet"`) {
		t.Errorf("log missing removed error:\n%s", logBuf.String())
	}
	// Policy target marks exit node down on the same tick.
	if target := targetOf(t, pol.last(t), "amsterdam"); target.Tiers[0][0].Online {
		t.Errorf("policy target still online on removed tick: %+v", target)
	}

	// Two more ticks while still removed (including a scheduled probe tick): still no Resolve/Set/Probe.
	clock = clock.Add(60 * time.Second)
	m.tick(context.Background(), false)
	clock = clock.Add(60 * time.Second)
	m.tick(context.Background(), false)

	exits.mu.Lock()
	gotResolves, gotSets := exits.resolves, len(exits.sets)
	exits.mu.Unlock()
	if gotResolves != 0 || gotSets != 0 {
		t.Errorf("while removed: Resolve=%d, Set=%d; want 0, 0", gotResolves, gotSets)
	}
	prober.mu.Lock()
	gotProbed := append([]string(nil), prober.probed...)
	prober.mu.Unlock()
	if slices.Contains(gotProbed, "1.1.1.1") {
		t.Errorf("monitor 1.1.1.1 was probed while removed: %v", gotProbed)
	}

	// Probe history recorded no loss for the forced removed failures (only the 2 initial successes).
	if answered, lost, ok := hist.Probes("amsterdam", FamilyIPv4); !ok || answered != 2 || lost != 0 {
		t.Errorf("history Probes = (%d, %d, %v), want (2, 0, true)", answered, lost, ok)
	}

	// Once no longer removed, Resolve, Set and probing resume and UpAfter (2) answers bring it back.
	removed.Store(false)
	exits.mu.Lock()
	exits.ipv4 = "100.64.0.9"
	exits.mu.Unlock()
	clock = clock.Add(60 * time.Second)
	m.tick(context.Background(), false)
	if statusOf(t, m, "amsterdam").Online {
		t.Error("came back online after 1 answer, want UpAfter=2")
	}
	clock = clock.Add(60 * time.Second)
	m.tick(context.Background(), false)
	if !statusOf(t, m, "amsterdam").Online {
		t.Error("did not come back online after UpAfter=2 answers")
	}
	exits.mu.Lock()
	if exits.resolves == 0 || len(exits.sets) == 0 {
		t.Errorf("Resolve=%d Set=%v after recovery, want both resumed", exits.resolves, exits.sets)
	}
	exits.mu.Unlock()
}

type strictProber struct {
	mu     sync.Mutex
	probed []string
	rtt    time.Duration
}

func (p *strictProber) Probe(_ context.Context, address, _ string, _ time.Duration) (time.Duration, error) {
	if net.ParseIP(address) == nil {
		return 0, fmt.Errorf("invalid monitor address %q", address)
	}
	p.mu.Lock()
	p.probed = append(p.probed, address)
	rtt := p.rtt
	p.mu.Unlock()
	if rtt == 0 {
		rtt = 2 * time.Millisecond
	}
	return rtt, nil
}

func TestTargetsParsePaddedAddresses(t *testing.T) {
	t.Parallel()
	prober := &strictProber{rtt: 50 * time.Millisecond}
	router := &fakeRouter{
		resolveTo: map[string]string{"learned": "192.0.2.1"},
		resolve6:  map[string]string{"learned": "2001:db8::1"},
	}
	pol := &fakePolicy{}
	hist := NewHistory()
	var logBuf bytes.Buffer
	clock := time.Now().UTC().Truncate(time.Minute)
	cfg := &model.Config{
		Version: model.SchemaVersion,
		Gateways: []model.Gateway{
			{Name: "gw1", Enabled: true, Interface: "eth0", Address: " 198.51.100.1\n", Priority: 0},
			{Name: "gw2", Enabled: true, Interface: "eth1", Address: " 198.51.100.2\n", Monitor: " 192.0.2.53\n", Priority: 1},
			{Name: "learned", Enabled: true, Interface: "eth2", Monitor: " 2001:db8::53\n", Priority: 2},
		},
	}
	m := &Monitor{
		Prober: prober, Router: router, Policy: pol, History: hist,
		Now:            func() time.Time { return clock },
		Log:            slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})),
		Source:         func() *model.Config { return cfg },
		NeighbourAlive: noNeighbour,
	}
	tick(m, RiseAfter)

	for _, want := range []struct {
		name, addr, monitor string
	}{
		{"gw1", "198.51.100.1", "198.51.100.1"},
		{"gw2", "198.51.100.2", "192.0.2.53"},
		{"learned", "192.0.2.1", "2001:db8::53"},
	} {
		st := statusOf(t, m, want.name)
		if !st.Online || st.Address != want.addr || st.Monitor != want.monitor {
			t.Errorf("%s = %+v, want online addr=%q monitor=%q", want.name, st, want.addr, want.monitor)
		}
	}
	targets := pol.last(t)
	if hop := targetOf(t, targets, "gw1").Tiers[0][0].Address; hop != "198.51.100.1" {
		t.Errorf("gw1 policy hop = %q, want 198.51.100.1", hop)
	}
	if hop := targetOf(t, targets, "gw2").Tiers[0][0].Address; hop != "198.51.100.2" {
		t.Errorf("gw2 policy hop = %q, want 198.51.100.2", hop)
	}
	prober.mu.Lock()
	probed := slices.Clone(prober.probed)
	prober.mu.Unlock()
	for _, want := range []string{"198.51.100.1", "192.0.2.53", "2001:db8::53"} {
		if !slices.Contains(probed, want) {
			t.Errorf("probed %v missing %q", probed, want)
		}
	}

	clock = clock.Add(time.Minute)
	tick(m, 1)
	clock = clock.Add(time.Minute)
	tick(m, 1)
	strip := hist.Strip("gw2", clock, 10, 10, 1)
	sawSlow := false
	for _, c := range strip.Cells {
		if c.Kind == CellSlow {
			sawSlow = true
			break
		}
	}
	if !sawSlow {
		t.Errorf("strip for gw2 did not paint slow for padded monitor: %+v", strip.Cells)
	}

	eventsBefore := hist.Events.Newest()
	logBuf.Reset()
	cfg.Gateways[1].Address = "\t198.51.100.2 "
	cfg.Gateways[1].Monitor = "  192.0.2.53  "
	m.Configure(cfg)
	if st := statusOf(t, m, "gw2"); !st.Online || st.Unknown {
		t.Errorf("whitespace-only edit reset gw2 state: %+v", st)
	}
	if hist.Events.Newest() != eventsBefore || strings.Contains(logBuf.String(), "gateway monitor changed") {
		t.Errorf("whitespace-only edit logged monitor change: events=%d->%d log=%s", eventsBefore, hist.Events.Newest(), logBuf.String())
	}
}

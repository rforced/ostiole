package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
)

// addDefault installs a default route the way a network manager does.
func addDefault(t *testing.T, link netlink.Link, gw string, metric int, proto netlink.Protocol) {
	t.Helper()
	err := netlink.AddRoute(netlink.Route{
		LinkIndex: link.Index,
		Gw:        net.ParseIP(gw),
		Priority:  metric,
		Protocol:  proto,
	})
	if err != nil {
		t.Fatalf("add default via %s: %v", gw, err)
	}
}

// nextHop asks the kernel where it would send a packet for dst.
func nextHop(t *testing.T, dst string) string {
	t.Helper()
	routes, err := netlink.RouteGet(netlink.RouteQuery{Dst: net.ParseIP(dst)})
	if err != nil {
		t.Fatalf("route to %s: %v", dst, err)
	}
	if len(routes) != 1 || routes[0].Gw == nil {
		t.Fatalf("route to %s = %+v, want one through a gateway", dst, routes)
	}
	return routes[0].Gw.String()
}

// defaultOn returns the default route the main table holds on a link, or
// nil when there is none.
func defaultOn(t *testing.T, link netlink.Link, family int) *netlink.Route {
	t.Helper()
	routes, err := netlink.Routes(family, netlink.RouteFilter{LinkIndex: link.Index})
	if err != nil {
		t.Fatalf("list routes on %s: %v", link.Name, err)
	}
	for i := range routes {
		if routes[i].Gw != nil && (routes[i].Dst == nil || isDefault(routes[i].Dst)) {
			return &routes[i]
		}
	}
	return nil
}

// cable brings up a veth pair carrying addr on its near end. Taking the far
// end down takes the near end's carrier with it, the way a WAN port loses
// its link when the modem goes off or the cable comes out.
func cable(t *testing.T, name, far, addr string) (netlink.Link, netlink.Link) {
	t.Helper()
	if err := netlink.AddVeth(name, far); err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
	var links []netlink.Link
	for _, n := range []string{name, far} {
		link := netnstest.Link(t, n)
		if err := netlink.SetLinkUp(link.Index); err != nil {
			t.Fatalf("bring %s up: %v", n, err)
		}
		links = append(links, link)
	}
	if err := netlink.AddAddr(links[0].Index, netip.MustParsePrefix(addr)); err != nil {
		t.Fatalf("address %s on %s: %v", addr, name, err)
	}
	return links[0], links[1]
}

// When the primary line loses its link the kernel keeps its default route,
// marked linkdown and still preferred, so it is the monitor that moves the
// traffic to the backup, and back again once the line answers. What comes
// back is the route networkd installed, metric and all, so the priorities
// still order the gateways.
func TestLosingThePrimaryLinkMovesTrafficToTheBackupAndBack(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0, modem := cable(t, "wan0", "modem0", "203.0.113.2/24")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24")
	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_STATIC)
	addDefault(t, wan1, "198.51.100.1", 20, unix.RTPROT_STATIC)

	prober := &fakeProber{fail: map[string]bool{}}
	m := New(prober, NewNetlinkRouter(), slog.New(slog.DiscardHandler))
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "primary", Enabled: true, Interface: "wan0", Address: "203.0.113.1"},
		{Name: "backup", Enabled: true, Interface: "wan1", Address: "198.51.100.1", Priority: 1},
	}})
	tick(m, RiseAfter)
	if got := nextHop(t, "1.1.1.1"); got != "203.0.113.1" {
		t.Fatalf("with both lines up traffic leaves via %s, want the primary", got)
	}

	if err := netlink.SetLinkDown(modem.Index); err != nil {
		t.Fatalf("pull the cable: %v", err)
	}
	prober.setFail("203.0.113.1", true)
	tick(m, FailAfter)
	if got := nextHop(t, "1.1.1.1"); got != "198.51.100.1" {
		t.Fatalf("with the primary down traffic leaves via %s, want the backup", got)
	}

	if err := netlink.SetLinkUp(modem.Index); err != nil {
		t.Fatalf("plug the cable back in: %v", err)
	}
	prober.setFail("203.0.113.1", false)
	tick(m, RiseAfter)
	if got := nextHop(t, "1.1.1.1"); got != "203.0.113.1" {
		t.Fatalf("with the primary back traffic leaves via %s, want the primary", got)
	}
	if r := defaultOn(t, wan0, unix.AF_INET); r == nil || r.Priority != 10 || r.Protocol != unix.RTPROT_STATIC {
		t.Errorf("restored route = %+v, want networkd's metric 10 and protocol static", r)
	}
}

// A gateway that takes its next hop from the network is found through the
// lease's route. Demoting it keeps that route, below every other, along with
// the IPv6 route networkd gave the gateway's metric, and restoring puts both
// back exactly: the metric, the protocol the gateways page and the route
// sweep read, and the source address. An IPv6 route of another metric is
// another gateway's and stays where it is.
func TestADynamicGatewayKeepsItsLeaseRoutesWhileDemoted(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24", "2001:db8:1::2/64")
	err := netlink.AddRoute(netlink.Route{
		LinkIndex: wan0.Index,
		Gw:        net.ParseIP("203.0.113.1"),
		Src:       net.ParseIP("203.0.113.2"),
		Priority:  10,
		Protocol:  unix.RTPROT_DHCP,
	})
	if err != nil {
		t.Fatalf("add the lease's route: %v", err)
	}
	addDefault(t, wan0, "fe80::1", 10, unix.RTPROT_RA)
	addDefault(t, wan0, "fe80::9", 30, unix.RTPROT_STATIC)

	r := NewNetlinkRouter()
	addr, v6 := r.Resolve(Status{Name: "wan", Interface: "wan0", Metric: 10, learned: true})
	if addr != "203.0.113.1" || v6 != "fe80::1" {
		t.Fatalf("resolved %q and %q, want the lease's next hop and the advertised one at the gateway's metric", addr, v6)
	}
	// The monitor hands the router the address it resolved and the metric
	// networkd was told to give the gateway's routes. Each family moves on
	// its own.
	g := Status{Name: "wan", Interface: "wan0", Address: addr, Metric: 10, learned: true,
		Families: []FamilyStatus{{Family: FamilyIPv4, Address: addr}, {Family: FamilyIPv6, Address: v6}}}
	if moved, err := r.Demote(g, FamilyIPv4); err != nil || !moved {
		t.Fatalf("demote IPv4 = %v, %v", moved, err)
	}
	if route := defaultOn(t, wan0, unix.AF_INET); route == nil || route.Priority != DemoteMetric+10 ||
		route.Protocol != unix.RTPROT_DHCP || !route.Src.Equal(net.ParseIP("203.0.113.2")) {
		t.Fatalf("demoted lease route = %+v, want it kept at metric %d", route, DemoteMetric+10)
	}
	if got := metricsOn(t, wan0, unix.AF_INET6); !slices.Equal(got, []int{10, 30}) {
		t.Errorf("IPv6 metrics with IPv4 demoted = %v, want them untouched", got)
	}
	if moved, err := r.Demote(g, FamilyIPv6); err != nil || !moved {
		t.Fatalf("demote IPv6 = %v, %v", moved, err)
	}
	if got := metricsOn(t, wan0, unix.AF_INET6); !slices.Equal(got, []int{30, DemoteMetric + 10}) {
		t.Errorf("IPv6 metrics while demoted = %v, want the other gateway's 30 kept", got)
	}
	if moved, err := r.Restore(g, FamilyIPv6); err != nil || !moved {
		t.Fatalf("restore IPv6 = %v, %v", moved, err)
	}
	if got := metricsOn(t, wan0, unix.AF_INET); !slices.Equal(got, []int{DemoteMetric + 10}) {
		t.Errorf("IPv4 metrics with IPv6 restored = %v, want it still demoted", got)
	}
	if moved, err := r.Restore(g, FamilyIPv4); err != nil || !moved {
		t.Fatalf("restore IPv4 = %v, %v", moved, err)
	}
	route := defaultOn(t, wan0, unix.AF_INET)
	if route == nil || !route.Gw.Equal(net.ParseIP("203.0.113.1")) || route.Priority != 10 ||
		route.Protocol != unix.RTPROT_DHCP || !route.Src.Equal(net.ParseIP("203.0.113.2")) {
		t.Errorf("restored route = %+v, want the lease's route as it was", route)
	}
	if got := metricsOn(t, wan0, unix.AF_INET6); !slices.Equal(got, []int{10, 30}) {
		t.Errorf("IPv6 metrics restored = %v", got)
	}
}

// metricsOn lists the metrics of the default routes on a link, lowest first.
func metricsOn(t *testing.T, link netlink.Link, family int) []int {
	t.Helper()
	routes, err := netlink.Routes(family, netlink.RouteFilter{LinkIndex: link.Index})
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, r := range routes {
		if isUnicastDefault(r) {
			out = append(out, r.Priority)
		}
	}
	slices.Sort(out)
	return out
}

// farSide moves the far end of a cable into a namespace of its own, the
// provider's side of a WAN link. The cable end carries the gateway's
// address, and monitor is an address of the far side that sits beyond the
// gateway, the way a public resolver does: the far side answers ARP only
// for the cable's own address, so the monitor is reached through the
// gateway or not at all. Taking monitor away makes the line look dead.
func farSide(t *testing.T, end netlink.Link, gateway, monitor string) (take, give func()) {
	t.Helper()
	there := netnstest.NewNS(t)
	netnstest.Do(t, there, func() {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/all/arp_ignore", []byte("1"), 0o600); err != nil {
			t.Fatalf("arp_ignore on the far side: %v", err)
		}
	})
	if err := netlink.SetLinkNamespace(end.Index, int(there.Fd())); err != nil {
		t.Fatalf("move %s: %v", end.Name, err)
	}
	var lo netlink.Link
	netnstest.Do(t, there, func() {
		cable := netnstest.Link(t, end.Name)
		lo = netnstest.Link(t, "lo")
		for _, l := range []netlink.Link{cable, lo} {
			if err := netlink.SetLinkUp(l.Index); err != nil {
				t.Fatal(err)
			}
		}
		if err := netlink.AddAddr(cable.Index, netip.MustParsePrefix(gateway+"/24")); err != nil {
			t.Fatal(err)
		}
	})
	far := netip.MustParsePrefix(monitor + "/32")
	give = func() {
		netnstest.Do(t, there, func() {
			if err := netlink.AddAddr(lo.Index, far); err != nil && !errors.Is(err, unix.EEXIST) {
				t.Fatalf("give the far side %s: %v", monitor, err)
			}
		})
	}
	take = func() {
		netnstest.Do(t, there, func() {
			if err := netlink.DeleteAddr(lo.Index, far); err != nil {
				t.Fatalf("take %s from the far side: %v", monitor, err)
			}
		})
	}
	give()
	return take, give
}

// probing sends real echo requests to one address and answers for the rest.
type probing struct {
	real    Prober
	address string
}

func (p probing) Probe(ctx context.Context, address, iface string, timeout time.Duration) (time.Duration, error) {
	if address != p.address {
		return time.Millisecond, nil
	}
	return p.real.Probe(ctx, address, iface, timeout)
}

// A gateway watched through an address beyond it, as the dialog suggests,
// is still probed through its own line while it is demoted, so it is seen
// to come back and takes the traffic again. Taking its route away instead
// left the probe with nowhere to go, and the gateway stayed down for good.
func TestAGatewayWatchedBeyondItselfComesBack(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0, modem := cable(t, "wan0", "modem0", "203.0.113.2/24")
	take, give := farSide(t, modem, "203.0.113.1", "192.0.2.53")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24")
	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_STATIC)
	addDefault(t, wan1, "198.51.100.1", 20, unix.RTPROT_STATIC)

	m := New(probing{real: NewICMPProber(), address: "192.0.2.53"}, NewNetlinkRouter(), slog.New(slog.DiscardHandler))
	m.Timeout = 300 * time.Millisecond
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "primary", Enabled: true, Interface: "wan0", Address: "203.0.113.1", Monitor: "192.0.2.53"},
		{Name: "backup", Enabled: true, Interface: "wan1", Address: "198.51.100.1", Priority: 1},
	}})
	tick(m, RiseAfter)
	if s := m.Statuses()[0]; !s.Online {
		t.Fatalf("the primary never answered through its line: %+v", s)
	}

	take()
	tick(m, FailAfter)
	if got := nextHop(t, "1.1.1.1"); got != "198.51.100.1" {
		t.Fatalf("with the line dead traffic leaves via %s, want the backup", got)
	}

	give()
	tick(m, RiseAfter)
	if s := m.Statuses()[0]; !s.Online {
		t.Fatalf("the primary came back but the probe never saw it: %+v", s)
	}
	if got := nextHop(t, "1.1.1.1"); got != "203.0.113.1" {
		t.Errorf("with the line back traffic leaves via %s, want the primary", got)
	}
}

// Something can put a demoted route back at its own metric: networkd does
// on a lease renewal. The next demote moves it again, and nothing is moved
// twice.
func TestARouteThatComesBackWhileDemotedIsMovedAgain(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24")
	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_STATIC)
	r := NewNetlinkRouter()
	g := Status{Name: "primary", Interface: "wan0", Address: "203.0.113.1", Metric: 10}
	if moved, err := r.Demote(g, FamilyIPv4); err != nil || !moved {
		t.Fatalf("demote = %v, %v", moved, err)
	}
	if moved, err := r.Demote(g, FamilyIPv4); err != nil || moved {
		t.Errorf("demoting again = %v, %v, want nothing to move", moved, err)
	}

	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_STATIC)
	if moved, err := r.Demote(g, FamilyIPv4); err != nil || !moved {
		t.Fatalf("demote after the route came back = %v, %v", moved, err)
	}
	if got := metricsOn(t, wan0, unix.AF_INET); !slices.Equal(got, []int{DemoteMetric + 10}) {
		t.Errorf("metrics = %v, want the one demoted route", got)
	}

	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_STATIC)
	if moved, err := r.Restore(g, FamilyIPv4); err != nil || !moved {
		t.Fatalf("restore = %v, %v", moved, err)
	}
	if moved, err := r.Restore(g, FamilyIPv4); err != nil || moved {
		t.Errorf("restoring again = %v, %v, want nothing to move", moved, err)
	}
	if got := metricsOn(t, wan0, unix.AF_INET); !slices.Equal(got, []int{10}) {
		t.Errorf("metrics = %v, want the route back once", got)
	}
}

// The kernel's choice decides which gateway is active: the lowest metric
// among the main table's default routes, a demoted one's included, and a
// route no gateway owns can beat them all.
func TestCarriersAreWhatTheKernelPrefers(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24")
	lease := netnstest.Dummy(t, "wan2", "192.0.2.2/24")
	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_STATIC)
	addDefault(t, wan1, "198.51.100.1", 20, unix.RTPROT_STATIC)
	r := NewNetlinkRouter()
	gs := []Status{
		{Name: "primary", Interface: "wan0", Address: "203.0.113.1", Metric: 10},
		{Name: "backup", Interface: "wan1", Address: "198.51.100.1", Metric: 20},
	}
	carriers := func() []string {
		t.Helper()
		got, err := r.Carriers(gs)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := carriers(); !slices.Equal(got, []string{"primary"}) {
		t.Errorf("carriers = %v, want primary", got)
	}
	if _, err := r.Demote(gs[0], FamilyIPv4); err != nil {
		t.Fatal(err)
	}
	if got := carriers(); !slices.Equal(got, []string{"backup"}) {
		t.Errorf("with the primary demoted, carriers = %v, want backup", got)
	}
	addDefault(t, lease, "192.0.2.1", 5, unix.RTPROT_DHCP)
	if got := carriers(); len(got) != 0 {
		t.Errorf("under a lower route no gateway owns, carriers = %v, want none", got)
	}
}

// A gateway nobody watches any more leaves no demoted route behind, unless
// that route is the last default route there is, which goes back in.
func TestForgettingAGatewayClearsItsDemotedRoute(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24")
	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_STATIC)
	addDefault(t, wan1, "198.51.100.1", 20, unix.RTPROT_STATIC)
	r := NewNetlinkRouter()
	primary := Status{Name: "primary", Interface: "wan0", Address: "203.0.113.1", Metric: 10}
	backup := Status{Name: "backup", Interface: "wan1", Address: "198.51.100.1", Metric: 20}

	if _, err := r.Demote(primary, FamilyIPv4); err != nil {
		t.Fatal(err)
	}
	if err := r.Forget(primary); err != nil {
		t.Fatal(err)
	}
	if got := metricsOn(t, wan0, unix.AF_INET); len(got) != 0 {
		t.Errorf("metrics on wan0 = %v, want the demoted route gone: the backup carries on", got)
	}

	if _, err := r.Demote(backup, FamilyIPv4); err != nil {
		t.Fatal(err)
	}
	if err := r.Forget(backup); err != nil {
		t.Fatal(err)
	}
	if got := metricsOn(t, wan1, unix.AF_INET); !slices.Equal(got, []int{20}) {
		t.Errorf("metrics on wan1 = %v, want the last default route put back", got)
	}
}

// An IPv6 gateway, reached through the link-local next hop a router
// advertisement gives, is demoted and restored the same way, and only
// IPv6 moves: the line's IPv4 route belongs to another gateway entry.
func TestDemotingAnIPv6GatewayMovesOnlyIPv6(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24", "2001:db8:1::2/64")
	wan1 := netnstest.Dummy(t, "wan1", "2001:db8:2::2/64")
	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_STATIC)
	addDefault(t, wan0, "fe80::1", 10, unix.RTPROT_RA)
	addDefault(t, wan1, "fe80::2", 20, unix.RTPROT_RA)

	r := NewNetlinkRouter()
	g := Status{Name: "primary6", Interface: "wan0", Address: "fe80::1"}
	if _, err := r.Demote(g, FamilyIPv6); err != nil {
		t.Fatalf("demote: %v", err)
	}
	if got := nextHop(t, "2606:4700::1111"); got != "fe80::2" {
		t.Errorf("with the primary demoted IPv6 leaves via %s, want the backup", got)
	}
	if got := nextHop(t, "1.1.1.1"); got != "203.0.113.1" {
		t.Errorf("demoting the IPv6 gateway moved IPv4 to %s", got)
	}
	if _, err := r.Restore(g, FamilyIPv6); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got := nextHop(t, "2606:4700::1111"); got != "fe80::1" {
		t.Errorf("with the primary restored IPv6 leaves via %s, want the primary", got)
	}
}

// A gateway that learns its next hop and has no IPv4 lease is marked down
// without a probe ever being sent, which says nothing about the IPv6 line
// it also has, so its IPv6 route stays where it is.
func TestAGatewayWithNoLeaseLeavesItsIPv6RouteAlone(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "2001:db8:1::2/64")
	addDefault(t, wan0, "fe80::1", 10, unix.RTPROT_RA)
	r := NewNetlinkRouter()
	for _, family := range families {
		if moved, err := r.Demote(Status{Name: "wan", Interface: "wan0", Metric: 10, learned: true}, family); err != nil || moved {
			t.Errorf("demote %s = %v, %v, want nothing moved", family, moved, err)
		}
	}
	if got := metricsOn(t, wan0, unix.AF_INET6); !slices.Equal(got, []int{10}) {
		t.Errorf("IPv6 metrics = %v, want the route left at 10", got)
	}
}

func TestNeighbourAliveInNamespace(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	there := netnstest.NewNS(t)
	noDAD(t)
	netnstest.Do(t, there, func() { noDAD(t) })

	if err := netlink.AddVeth("wan0", "peer0"); err != nil {
		t.Fatalf("add veth: %v", err)
	}
	wan := netnstest.Link(t, "wan0")
	peer := netnstest.Link(t, "peer0")
	if err := netlink.SetLinkNamespace(peer.Index, int(there.Fd())); err != nil {
		t.Fatalf("move peer0: %v", err)
	}
	if err := netlink.SetLinkUp(wan.Index); err != nil {
		t.Fatal(err)
	}
	netnstest.AddAddr(t, wan.Index, netip.MustParsePrefix("192.0.2.2/24"))
	netnstest.AddAddr(t, wan.Index, netip.MustParsePrefix("fe80::2/64"))
	netnstest.Do(t, there, func() {
		p := netnstest.Link(t, "peer0")
		if err := netlink.SetLinkUp(p.Index); err != nil {
			t.Fatal(err)
		}
		netnstest.AddAddr(t, p.Index, netip.MustParsePrefix("192.0.2.1/24"))
		netnstest.AddAddr(t, p.Index, netip.MustParsePrefix("fe80::1/64"))
	})

	if _, err := NewICMPProber().Probe(context.Background(), "192.0.2.1", "wan0", 2*time.Second); err != nil {
		t.Fatalf("probe live IPv4 peer: %v", err)
	}
	if !neighbourAlive("wan0", "192.0.2.1") {
		t.Error("neighbourAlive = false for a live IPv4 peer, want true")
	}
	_, _ = NewICMPProber().Probe(context.Background(), "192.0.2.99", "wan0", 300*time.Millisecond)
	if neighbourAlive("wan0", "192.0.2.99") {
		t.Error("neighbourAlive = true for an unanswered IPv4 address, want false")
	}

	if _, err := NewICMPProber().Probe(context.Background(), "fe80::1", "wan0", 2*time.Second); err != nil {
		t.Fatalf("probe live IPv6 peer: %v", err)
	}
	if !neighbourAlive("wan0", "fe80::1") {
		t.Error("neighbourAlive = false for a live IPv6 link-local peer, want true")
	}
	_, _ = NewICMPProber().Probe(context.Background(), "fe80::99", "wan0", 300*time.Millisecond)
	if neighbourAlive("wan0", "fe80::99") {
		t.Error("neighbourAlive = true for an unanswered IPv6 link-local address, want false")
	}
}

func writeProcSys(t *testing.T, path, val string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(val), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// noDAD keeps duplicate address detection from holding IPv6 addresses
// tentative on links whose peer is not up yet. It covers links created or
// moved into the calling namespace afterwards.
func noDAD(t *testing.T) {
	t.Helper()
	for _, key := range []string{"all", "default"} {
		writeProcSys(t, "/proc/sys/net/ipv6/conf/"+key+"/accept_dad", "0")
	}
}

// On a link with a static IPv4 gateway beside one that learns IPv6, the
// learning one is skipped in IPv4: it never reads, claims or clears the
// static gateway's IPv4 route, and forgetting its IPv6 leaves IPv4 alone.
func TestALearningGatewayBesideAStaticOneLeavesItsFamilyAlone(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24", "2001:db8:1::2/64")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24", "2001:db8:2::2/64")
	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_STATIC)
	addDefault(t, wan0, "fe80::1", 10, unix.RTPROT_RA)
	addDefault(t, wan1, "198.51.100.1", 20, unix.RTPROT_STATIC)
	addDefault(t, wan1, "fe80::2", 20, unix.RTPROT_RA)
	r := NewNetlinkRouter()
	static := Status{Name: "v4", Interface: "wan0", Address: "203.0.113.1", Metric: 10, skipV6: true}
	learned := Status{Name: "v6", Interface: "wan0", Metric: 10, learned: true, skipV4: true,
		Families: []FamilyStatus{{Family: FamilyIPv6, Address: "fe80::1"}}}

	if v4, v6 := r.Resolve(learned); v4 != "" || v6 != "fe80::1" {
		t.Errorf("resolved %q and %q, want the advertised IPv6 next hop alone", v4, v6)
	}
	if got, err := r.Carriers([]Status{learned, static}); err != nil || !slices.Equal(got, []string{"v4", "v6"}) {
		t.Errorf("carriers = %v, %v, want the static gateway for IPv4", got, err)
	}

	if _, err := r.Demote(static, FamilyIPv4); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Demote(learned, FamilyIPv6); err != nil {
		t.Fatal(err)
	}
	if err := r.Forget(learned); err != nil {
		t.Fatal(err)
	}
	if got := metricsOn(t, wan0, unix.AF_INET); !slices.Equal(got, []int{DemoteMetric + 10}) {
		t.Errorf("IPv4 metrics on wan0 = %v, want the static gateway's demoted route kept", got)
	}
	if got := metricsOn(t, wan0, unix.AF_INET6); len(got) != 0 {
		t.Errorf("IPv6 metrics on wan0 = %v, want the forgotten demoted route gone", got)
	}
}

// One dual-stack static link has a gateway per family. With an IPv4 backup
// on another link, IPv6 going silent leaves the only IPv6 default route
// where it is, and IPv4 going silent moves IPv4 alone.
func TestADualStackLinkKeepsItsOnlyIPv6RouteWhenIPv6Dies(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	noDAD(t)
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24", "2001:db8:1::2/64")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24")
	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_STATIC)
	addDefault(t, wan0, "2001:db8:1::1", 10, unix.RTPROT_STATIC)
	addDefault(t, wan1, "198.51.100.1", 20, unix.RTPROT_STATIC)

	prober := &fakeProber{fail: map[string]bool{}}
	m := New(prober, NewNetlinkRouter(), slog.New(slog.DiscardHandler))
	m.NeighbourAlive = noNeighbour
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "v4", Enabled: true, Interface: "wan0", Address: "203.0.113.1"},
		{Name: "v6", Enabled: true, Interface: "wan0", Address: "2001:db8:1::1"},
		{Name: "backup", Enabled: true, Interface: "wan1", Address: "198.51.100.1", Priority: 1},
	}})
	tick(m, RiseAfter)
	prober.setFail("2001:db8:1::1", true)
	tick(m, FailAfter+1)
	if got := metricsOn(t, wan0, unix.AF_INET6); !slices.Equal(got, []int{10}) {
		t.Errorf("IPv6 metrics on wan0 = %v, want the only route left at 10", got)
	}
	if got := metricsOn(t, wan0, unix.AF_INET); !slices.Equal(got, []int{10}) {
		t.Errorf("IPv4 metrics on wan0 = %v, want IPv4 untouched", got)
	}

	prober.setFail("203.0.113.1", true)
	tick(m, FailAfter+1)
	if got := nextHop(t, "1.1.1.1"); got != "198.51.100.1" {
		t.Errorf("with IPv4 down traffic leaves via %s, want the backup", got)
	}
	if got := metricsOn(t, wan0, unix.AF_INET6); !slices.Equal(got, []int{10}) {
		t.Errorf("IPv6 metrics on wan0 = %v, want IPv6 left at 10", got)
	}
}

// A gateway on a disabled interface does not count as a failover partner in
// the kernel, even while a lingering default route sits on that link; once
// the backup interface is enabled failover works, and switching it off again
// restores a demoted primary route.
func TestAGatewayOnADisabledInterfaceNeverDemotesTheOnlyActiveWAN(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "203.0.113.2/24")
	wan1 := netnstest.Dummy(t, "wan1", "198.51.100.2/24")
	addDefault(t, wan0, "203.0.113.1", 10, unix.RTPROT_DHCP)
	addDefault(t, wan1, "198.51.100.1", 20, unix.RTPROT_DHCP)

	prober := &fakeProber{fail: map[string]bool{"203.0.113.1": true}}
	m := New(prober, NewNetlinkRouter(), slog.New(slog.DiscardHandler))
	m.NeighbourAlive = func(string, string) bool { return true }

	cfgWith := func(wan1On bool) *model.Config {
		return &model.Config{
			Interfaces: []model.Interface{
				{Name: "wan0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrDHCP}},
				{Name: "wan1", Zone: "wan", Enabled: wan1On, IPv4: model.IPv4{Mode: model.AddrDHCP}},
			},
			Gateways: []model.Gateway{
				{Name: "gw_wan0", Enabled: true, Interface: "wan0", Priority: 0},
				{Name: "gw_wan1", Enabled: true, Interface: "wan1", Priority: 1},
			},
		}
	}

	m.Configure(cfgWith(false))
	tick(m, FailAfter+1)
	if got := m.Statuses(); len(got) != 1 || got[0].Name != "gw_wan0" || !got[0].QuietNever {
		t.Fatalf("statuses with wan1 off = %+v, want only quiet gw_wan0", got)
	}
	if got := metricsOn(t, wan0, unix.AF_INET); !slices.Equal(got, []int{10}) {
		t.Fatalf("wan0 metrics with wan1 off = %v, want [10]", got)
	}

	m.Configure(cfgWith(true))
	tick(m, RiseAfter+1)
	if got := nextHop(t, "1.1.1.1"); got != "198.51.100.1" {
		t.Fatalf("with wan1 on traffic leaves via %s, want 198.51.100.1", got)
	}
	if got := metricsOn(t, wan0, unix.AF_INET); !slices.Equal(got, []int{DemoteMetric + 10}) {
		t.Fatalf("wan0 metrics with wan1 on = %v, want demoted", got)
	}

	m.Configure(cfgWith(false))
	tick(m, 1)
	if got := metricsOn(t, wan0, unix.AF_INET); !slices.Equal(got, []int{10}) {
		t.Errorf("wan0 metrics after wan1 off = %v, want restored to [10]", got)
	}
}

// pppd installs a device-only default route (`default dev ppp0 proto boot
// scope link`, Gw == nil) and puts the provider's far address on ppp0 as
// its peer. Resolve reads that peer address, Carriers marks the gateway
// active, Monitor fails over off ppp0 and restores it preserving proto boot
// and scope link, and Forget counts ppp0's device route as another default.
func TestPPPoEDeviceRouteResolvesCarriesFailsOverAndForgets(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	ppp0 := netnstest.Dummy(t, "ppp0")
	if err := netlink.AddPeerAddr(ppp0.Index, netip.MustParseAddr("198.51.100.10"), netip.MustParsePrefix("198.51.100.1/32")); err != nil {
		t.Fatalf("peer addr: %v", err)
	}
	if err := netlink.AddRoute(netlink.Route{
		Family:    unix.AF_INET,
		LinkIndex: ppp0.Index,
		Priority:  10,
		Protocol:  unix.RTPROT_BOOT,
		Scope:     unix.RT_SCOPE_LINK,
	}); err != nil {
		t.Fatalf("pppoe default route: %v", err)
	}
	wan1 := netnstest.Dummy(t, "wan1", "203.0.113.2/24")
	addDefault(t, wan1, "203.0.113.1", 20, unix.RTPROT_STATIC)

	r := NewNetlinkRouter()
	if v4, v6 := r.Resolve(Status{Name: "dsl", Interface: "ppp0", Metric: 10, learned: true, skipV6: true}); v4 != "198.51.100.1" || v6 != "" {
		t.Fatalf("Resolve(ppp0) = %q, %q, want peer 198.51.100.1", v4, v6)
	}

	prober := &fakeProber{fail: map[string]bool{}}
	m := New(prober, r, slog.New(slog.DiscardHandler))
	m.Configure(&model.Config{
		Interfaces: []model.Interface{
			{Name: "ppp0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrPPP}, IPv6: model.IPv6{Mode: model.AddrNone}, PPPoE: &model.PPPoE{Parent: "eth0", Username: "u", Password: "p"}},
			{Name: "wan1", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "203.0.113.2/24"}, IPv6: model.IPv6{Mode: model.AddrNone}},
		},
		Gateways: []model.Gateway{
			{Name: "dsl", Enabled: true, Interface: "ppp0", Priority: 0},
			{Name: "backup", Enabled: true, Interface: "wan1", Address: "203.0.113.1", Priority: 1},
		},
	})
	tick(m, RiseAfter)
	statuses := m.Statuses()
	if len(statuses) != 2 || statuses[0].Name != "dsl" || !statuses[0].Online || !statuses[0].Active || statuses[0].Address != "198.51.100.1" {
		t.Fatalf("statuses with dsl up = %+v, want dsl online, active, address 198.51.100.1", statuses)
	}

	// Failover demotes ppp0's device route and moves traffic to backup.
	prober.setFail("198.51.100.1", true)
	tick(m, FailAfter)
	if got := nextHop(t, "1.1.1.1"); got != "203.0.113.1" {
		t.Fatalf("with dsl down traffic leaves via %s, want backup 203.0.113.1", got)
	}
	statuses = m.Statuses()
	if statuses[0].Active || !statuses[1].Active {
		t.Fatalf("active flags while dsl down = %v, %v, want false, true", statuses[0].Active, statuses[1].Active)
	}

	// Recovery puts ppp0's device route back with proto boot and scope link.
	prober.setFail("198.51.100.1", false)
	tick(m, RiseAfter)
	outRoutes, err := netlink.RouteGet(netlink.RouteQuery{Dst: net.ParseIP("1.1.1.1")})
	if err != nil || len(outRoutes) != 1 || outRoutes[0].LinkIndex != ppp0.Index {
		t.Fatalf("after recovery route to 1.1.1.1 = %+v, %v, want out ppp0 (%d)", outRoutes, err, ppp0.Index)
	}
	pppRoutes, err := netlink.Routes(unix.AF_INET, netlink.RouteFilter{LinkIndex: ppp0.Index})
	if err != nil {
		t.Fatal(err)
	}
	var pppDef *netlink.Route
	for i := range pppRoutes {
		if isUnicastDefault(pppRoutes[i]) {
			pppDef = &pppRoutes[i]
		}
	}
	if pppDef == nil || pppDef.Gw != nil || pppDef.Priority != 10 || pppDef.Protocol != unix.RTPROT_BOOT || pppDef.Scope != unix.RT_SCOPE_LINK {
		t.Fatalf("restored ppp0 route = %+v, want device-only metric 10 proto boot scope link", pppDef)
	}
	if statuses = m.Statuses(); !statuses[0].Active {
		t.Fatalf("dsl not active after recovery: %+v", statuses)
	}

	// A blackhole default at a lower metric prevents Carriers from naming dsl.
	bh := netlink.Route{Family: unix.AF_INET, Priority: 5, Type: unix.RTN_BLACKHOLE}
	if err := netlink.AddRoute(bh); err != nil {
		t.Fatalf("add blackhole: %v", err)
	}
	if got, err := r.Carriers(statuses); err != nil || len(got) != 0 {
		t.Errorf("Carriers under blackhole = %v, %v, want empty", got, err)
	}
	if err := netlink.DeleteRoute(bh); err != nil {
		t.Fatalf("delete blackhole: %v", err)
	}

	// Forgetting a demoted backup removes it because ppp0's device route counts as another default.
	backupStatus := Status{Name: "backup", Interface: "wan1", Address: "203.0.113.1"}
	if _, err := r.Demote(backupStatus, FamilyIPv4); err != nil {
		t.Fatalf("demote backup: %v", err)
	}
	if err := r.Forget(backupStatus); err != nil {
		t.Fatalf("forget backup: %v", err)
	}
	if got := metricsOn(t, wan1, unix.AF_INET); len(got) != 0 {
		t.Errorf("wan1 metrics after Forget with ppp0 still present = %v, want empty", got)
	}

	// A metric-0 device route (pppd without defaultroute-metric) also demotes and restores cleanly.
	if err := netlink.DeleteRoute(*pppDef); err != nil {
		t.Fatalf("delete metric-10 route: %v", err)
	}
	if err := netlink.AddRoute(netlink.Route{
		Family:    unix.AF_INET,
		LinkIndex: ppp0.Index,
		Priority:  0,
		Protocol:  unix.RTPROT_BOOT,
		Scope:     unix.RT_SCOPE_LINK,
	}); err != nil {
		t.Fatalf("add metric-0 ppp0 route: %v", err)
	}
	dsl0 := Status{
		Name: "dsl", Interface: "ppp0", Address: "198.51.100.1", Metric: 10, learned: true, skipV6: true,
		Families: []FamilyStatus{{Family: FamilyIPv4, Address: "198.51.100.1"}},
	}
	if moved, err := r.Demote(dsl0, FamilyIPv4); err != nil || !moved {
		t.Fatalf("demote metric-0 ppp0 = %v, %v", moved, err)
	}
	if got, err := r.defaultRoutes(dsl0, FamilyIPv4); err != nil || len(got) != 1 || got[0].Priority != DemoteMetric {
		t.Fatalf("after demoting metric-0 ppp0 = %+v, %v, want single route at metric %d", got, err, DemoteMetric)
	}
	if moved, err := r.Restore(dsl0, FamilyIPv4); err != nil || !moved {
		t.Fatalf("restore metric-0 ppp0 = %v, %v", moved, err)
	}
	if got, err := r.defaultRoutes(dsl0, FamilyIPv4); err != nil || len(got) != 1 || got[0].Priority != 0 {
		t.Fatalf("after restoring metric-0 ppp0 = %+v, %v, want single route at metric 0", got, err)
	}

	// Multipath routes are never treated as single-link unicast defaults.
	if isUnicastDefault(netlink.Route{
		Type:      unix.RTN_UNICAST,
		LinkIndex: ppp0.Index,
		MultiPath: []netlink.Nexthop{{LinkIndex: ppp0.Index}},
	}) {
		t.Error("isUnicastDefault accepted a multipath route")
	}

	// When a link carries two peer addresses, Resolve prefers the peer matching route.Src.
	if err := netlink.AddPeerAddr(ppp0.Index, netip.MustParseAddr("198.51.100.20"), netip.MustParsePrefix("198.51.100.2/32")); err != nil {
		t.Fatalf("second peer addr: %v", err)
	}
	if err := netlink.DeleteRoute(netlink.Route{
		Family:    unix.AF_INET,
		LinkIndex: ppp0.Index,
		Priority:  0,
		Protocol:  unix.RTPROT_BOOT,
		Scope:     unix.RT_SCOPE_LINK,
	}); err != nil {
		t.Fatalf("delete metric-0 route: %v", err)
	}
	if err := netlink.AddRoute(netlink.Route{
		Family:    unix.AF_INET,
		LinkIndex: ppp0.Index,
		Src:       net.ParseIP("198.51.100.20"),
		Priority:  10,
		Protocol:  unix.RTPROT_BOOT,
		Scope:     unix.RT_SCOPE_LINK,
	}); err != nil {
		t.Fatalf("add sourced ppp0 route: %v", err)
	}
	if v4, _ := r.Resolve(Status{Name: "dsl", Interface: "ppp0", Metric: 10, learned: true, skipV6: true}); v4 != "198.51.100.2" {
		t.Errorf("Resolve with route.Src = %q, want peer 198.51.100.2", v4)
	}
}

// On a dual-stack PPPoE link, a kernel IPv6 RA route at metric 1024 (or a
// networkd RA route at g.Metric, or both) is resolved, carried, demoted,
// restored, and forgotten by NetlinkRouter without touching a static IPv6
// gateway on the same link. Non-PPPoE interfaces keep strict metric matching.
func TestDualStackPPPoEIPv6RoutesResolveCarryFailOverAndForget(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	noDAD(t)
	ppp0 := netnstest.Dummy(t, "ppp0")
	if err := netlink.AddPeerAddr(ppp0.Index, netip.MustParseAddr("198.51.100.10"), netip.MustParsePrefix("198.51.100.1/32")); err != nil {
		t.Fatalf("peer addr: %v", err)
	}
	netnstest.AddAddr(t, ppp0.Index, netip.MustParsePrefix("fe80::10/64"))
	netnstest.AddAddr(t, ppp0.Index, netip.MustParsePrefix("2001:db8:1::10/64"))
	if err := netlink.AddRoute(netlink.Route{
		Family:    unix.AF_INET,
		LinkIndex: ppp0.Index,
		Priority:  10,
		Protocol:  unix.RTPROT_BOOT,
		Scope:     unix.RT_SCOPE_LINK,
	}); err != nil {
		t.Fatalf("pppoe v4 default: %v", err)
	}
	// Kernel RA default route at 1024 alongside a static IPv6 sibling at 30.
	addDefault(t, ppp0, "fe80::1", 1024, unix.RTPROT_RA)
	addDefault(t, ppp0, "fe80::9", 30, unix.RTPROT_STATIC)

	// Non-PPPoE Ethernet link with a non-matching RA metric is still skipped when metric is 10.
	eth0 := netnstest.Dummy(t, "eth0", "2001:db8:2::2/64")
	netnstest.AddAddr(t, eth0.Index, netip.MustParsePrefix("fe80::2/64"))
	addDefault(t, eth0, "fe80::20", 1025, unix.RTPROT_RA)

	r := NewNetlinkRouter()
	if _, v6 := r.Resolve(Status{Name: "eth", Interface: "eth0", Metric: 10, learned: true, skipV4: true}); v6 != "" {
		t.Fatalf("non-PPPoE Resolve matched metric-1024 RA route: %q", v6)
	}

	prober := &fakeProber{fail: map[string]bool{}}
	m := New(prober, r, slog.New(slog.DiscardHandler))
	m.Configure(&model.Config{
		Interfaces: []model.Interface{
			{
				Name: "ppp0", Zone: "wan", Enabled: true,
				IPv4:  model.IPv4{Mode: model.AddrPPP},
				IPv6:  model.IPv6{Mode: model.AddrPPP},
				PPPoE: &model.PPPoE{Parent: "eth9", Username: "u", Password: "p", IPv6: true},
			},
			{
				Name: "eth0", Zone: "wan", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrNone},
				IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:2::2/64"},
			},
		},
		Gateways: []model.Gateway{
			{Name: "dsl", Enabled: true, Interface: "ppp0", Priority: 0},
			{Name: "backup6", Enabled: true, Interface: "eth0", Address: "fe80::20", Priority: 2},
		},
	})
	tick(m, RiseAfter)
	statuses := m.Statuses()
	if len(statuses) != 2 || statuses[0].Name != "dsl" || !statuses[0].Online {
		t.Fatalf("statuses = %+v, want dsl online", statuses)
	}
	var saw4, saw6 bool
	for _, f := range statuses[0].Families {
		if f.Family == FamilyIPv4 && f.Address == "198.51.100.1" && f.Online {
			saw4 = true
		}
		if f.Family == FamilyIPv6 && f.Address == "fe80::1" && f.Online {
			saw6 = true
		}
	}
	if !saw4 || !saw6 {
		t.Fatalf("dsl families = %+v, want both IPv4 198.51.100.1 and IPv6 fe80::1 online", statuses[0].Families)
	}

	// Demoting dsl IPv6 shifts metric 1024 -> DemoteMetric+1024 while leaving
	// static fe80::9 (metric 30) and IPv4 untouched.
	prober.setFail("fe80::1", true)
	tick(m, FailAfter)
	if got := metricsOn(t, ppp0, unix.AF_INET6); !slices.Equal(got, []int{30, DemoteMetric + 1024}) {
		t.Errorf("ppp0 IPv6 metrics after demote = %v, want [30 %d]", got, DemoteMetric+1024)
	}
	if got := metricsOn(t, ppp0, unix.AF_INET); !slices.Equal(got, []int{10}) {
		t.Errorf("ppp0 IPv4 metrics after IPv6 demote = %v, want [10]", got)
	}

	// Recovery restores metric 1024.
	prober.setFail("fe80::1", false)
	tick(m, RiseAfter)
	if got := metricsOn(t, ppp0, unix.AF_INET6); !slices.Equal(got, []int{30, 1024}) {
		t.Errorf("ppp0 IPv6 metrics after restore = %v, want [30 1024]", got)
	}

	// When both a networkd RA route (metric 10) and a kernel RA route (1024)
	// exist on ppp0, Resolve prefers metric 10, Carriers names dsl over a
	// metric-20 backup, and Demote shifts both routes so backup takes over.
	addDefault(t, ppp0, "fe80::11", 10, unix.RTPROT_RA)
	addDefault(t, eth0, "fe80::20", 20, unix.RTPROT_STATIC)
	dslStatus := Status{
		Name: "dsl", Interface: "ppp0", Metric: 10, learned: true, pppoe: true,
		Families: []FamilyStatus{{Family: FamilyIPv6, Address: "fe80::11"}},
	}
	if _, v6 := r.Resolve(dslStatus); v6 != "fe80::11" {
		t.Fatalf("Resolve with both metric 10 and 1024 = %q, want fe80::11", v6)
	}
	backupStatus := Status{Name: "backup6", Interface: "eth0", Address: "fe80::20", Metric: 20}
	if got, err := r.Carriers([]Status{dslStatus, backupStatus}); err != nil || !slices.Equal(got, []string{"dsl"}) {
		t.Errorf("Carriers with metric-10 ppp0 = %v, %v, want [dsl]", got, err)
	}
	if moved, err := r.Demote(dslStatus, FamilyIPv6); err != nil || !moved {
		t.Fatalf("Demote both RA routes = %v, %v", moved, err)
	}
	if got := metricsOn(t, ppp0, unix.AF_INET6); !slices.Equal(got, []int{30, DemoteMetric + 10, DemoteMetric + 1024}) {
		t.Errorf("ppp0 IPv6 metrics after demoting both RA routes = %v", got)
	}
	if got := nextHop(t, "2606:4700::1111"); got != "fe80::20" {
		t.Errorf("IPv6 next hop with dsl demoted = %s, want backup fe80::20", got)
	}
	if err := r.Forget(dslStatus); err != nil {
		t.Fatalf("Forget dsl: %v", err)
	}
	if got := metricsOn(t, ppp0, unix.AF_INET6); !slices.Equal(got, []int{30}) {
		t.Errorf("ppp0 IPv6 metrics after Forget = %v, want only static [30]", got)
	}

	// Device-only IPv6 RTPROT_BOOT route (Gw == nil, metric 1024) resolves peer via linkPeerIP.
	ppp1 := netnstest.Dummy(t, "ppp1")
	if err := netlink.AddPeerAddr(ppp1.Index, netip.MustParseAddr("fe80::100"), netip.MustParsePrefix("fe80::200/128")); err != nil {
		t.Fatalf("v6 peer addr: %v", err)
	}
	if err := netlink.AddRoute(netlink.Route{
		Family:    unix.AF_INET6,
		LinkIndex: ppp1.Index,
		Priority:  1024,
		Protocol:  unix.RTPROT_BOOT,
		Scope:     unix.RT_SCOPE_LINK,
	}); err != nil {
		t.Fatalf("v6 boot route: %v", err)
	}
	dslBoot := Status{
		Name: "dsl6", Interface: "ppp1", Metric: 10, learned: true, skipV4: true, pppoe: true,
		Families: []FamilyStatus{{Family: FamilyIPv6, Address: "fe80::200"}},
	}
	if v4, v6 := r.Resolve(dslBoot); v4 != "" || v6 != "fe80::200" {
		t.Fatalf("Resolve(device-only v6 boot) = %q, %q, want fe80::200", v4, v6)
	}
	if moved, err := r.Demote(dslBoot, FamilyIPv6); err != nil || !moved {
		t.Fatalf("Demote(device-only v6 boot) = %v, %v", moved, err)
	}
	if got := metricsOn(t, ppp1, unix.AF_INET6); !slices.Equal(got, []int{DemoteMetric + 1024}) {
		t.Errorf("ppp1 metrics after demote = %v, want [%d]", got, DemoteMetric+1024)
	}
	if moved, err := r.Restore(dslBoot, FamilyIPv6); err != nil || !moved {
		t.Fatalf("Restore(device-only v6 boot) = %v, %v", moved, err)
	}
	if got := metricsOn(t, ppp1, unix.AF_INET6); !slices.Equal(got, []int{1024}) {
		t.Errorf("ppp1 metrics after restore = %v, want [1024]", got)
	}
}

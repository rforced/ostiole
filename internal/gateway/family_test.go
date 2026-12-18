package gateway

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/model"
)

func wanLink(name string, v4, v6 model.AddrMode) model.Interface {
	return model.Interface{Name: name, Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: v4}, IPv6: model.IPv6{Mode: v6}}
}

// onLinks watches gateways on configured interfaces, so the monitor knows
// which families each carries the default route in.
func onLinks(t *testing.T, r *fakeRouter, ifaces []model.Interface, gws ...model.Gateway) (*Monitor, *fakeProber) {
	t.Helper()
	p := &fakeProber{fail: map[string]bool{}}
	m := New(p, r, slog.New(slog.DiscardHandler))
	m.History = NewHistory()
	m.NeighbourAlive = noNeighbour
	m.Configure(&model.Config{Interfaces: ifaces, Gateways: gws})
	return m, p
}

func gw(name, iface, addr string, priority int) model.Gateway {
	return model.Gateway{Name: name, Enabled: true, Interface: iface, Address: addr, Priority: priority}
}

func familyStatus(s Status, family string) *FamilyStatus {
	for i := range s.Families {
		if s.Families[i].Family == family {
			return &s.Families[i]
		}
	}
	return nil
}

func hasKind(m *Monitor, kind string) bool {
	return slices.ContainsFunc(kinds(m.History), func(k string) bool { return strings.HasPrefix(k, kind) })
}

// An IPv4 and an IPv6 gateway on one link are not two ways out: when one
// stops answering it is down, and its route stays, since no other gateway
// of its family could take it.
func TestOneDualStackLinkMovesNoRoute(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{resolveTo: map[string]string{}}
	ifaces := []model.Interface{wanLink("eth0", model.AddrStatic, model.AddrStatic), wanLink("eth1", model.AddrStatic, model.AddrNone)}
	m, p := onLinks(t, r, ifaces, gw("v4", "eth0", "192.0.2.1", 0), gw("v6", "eth0", "2001:db8::1", 0))
	tick(m, RiseAfter)
	p.setFail("2001:db8::1", true)
	tick(m, FailAfter+2)
	if s := statusOf(t, m, "v6"); s.Online || s.Unknown {
		t.Fatalf("v6 = %+v, want down", s)
	}
	if got := r.moved(); len(got) != 0 || hasKind(m, EventDemoted) {
		t.Fatalf("moves = %v, events = %v, want none", got, kinds(m.History))
	}

	// An IPv4 backup covers IPv4 alone.
	m.Configure(&model.Config{Interfaces: ifaces, Gateways: []model.Gateway{
		gw("v4", "eth0", "192.0.2.1", 0), gw("v6", "eth0", "2001:db8::1", 0), gw("backup", "eth1", "198.51.100.1", 1),
	}})
	p.setFail("192.0.2.1", true)
	tick(m, FailAfter+1)
	if got, want := r.moved(), []string{"demote v4 IPv4"}; !slices.Equal(got, want) || r.isDown("v6", FamilyIPv6) {
		t.Errorf("moves = %v, want %v", got, want)
	}
}

// A link that learns both families fails over in a family only where
// another gateway carries it.
func TestADualStackWANFailsOverOnlyWhereABackupServes(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{
		resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"},
		resolve6:  map[string]string{"wan1": "fe80::1"},
	}
	m, p := onLinks(t, r,
		[]model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrSLAAC), wanLink("eth1", model.AddrDHCP, model.AddrNone)},
		gw("wan1", "eth0", "", 0), gw("wan2", "eth1", "", 1))
	tick(m, RiseAfter)
	p.setFail("fe80::1", true)
	tick(m, FailAfter+1)
	if got := r.moved(); len(got) != 0 {
		t.Fatalf("with only IPv6 gone and no IPv6 backup, moves = %v", got)
	}
	p.setFail("192.0.2.1", true)
	tick(m, FailAfter+1)
	if got, want := r.moved(), []string{"demote wan1 IPv4"}; !slices.Equal(got, want) {
		t.Fatalf("with both gone, moves = %v, want %v", got, want)
	}
	p.setFail("192.0.2.1", false)
	p.setFail("fe80::1", false)
	tick(m, RiseAfter)
	if got, want := r.moved(), []string{"demote wan1 IPv4", "restore wan1 IPv4"}; !slices.Equal(got, want) {
		t.Errorf("with both back, moves = %v, want %v", got, want)
	}
}

func TestTwoDualStackWANsFailOverEachFamilyOnItsOwn(t *testing.T) {
	t.Parallel()
	ifaces := []model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrSLAAC), wanLink("eth1", model.AddrDHCP, model.AddrSLAAC)}
	r := &fakeRouter{
		resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"},
		resolve6:  map[string]string{"wan1": "fe80::1", "wan2": "fe80::2"},
	}
	m, p := onLinks(t, r, ifaces, gw("wan1", "eth0", "", 0), gw("wan2", "eth1", "", 1))
	tick(m, RiseAfter)
	p.setFail("fe80::1", true)
	tick(m, FailAfter+1)
	if got, want := r.moved(), []string{"demote wan1 IPv6"}; !slices.Equal(got, want) {
		t.Fatalf("moves = %v, want %v", got, want)
	}
	if !slices.Contains(kinds(m.History), EventDemoted+" "+FamilyIPv6) {
		t.Errorf("events = %v, want IPv6 set aside", kinds(m.History))
	}
	p.setFail("fe80::1", false)
	tick(m, RiseAfter)
	if got, want := r.moved(), []string{"demote wan1 IPv6", "restore wan1 IPv6"}; !slices.Equal(got, want) {
		t.Errorf("moves = %v, want %v", got, want)
	}

	// A backup with no IPv6 route yet is no IPv6 backup.
	r2 := &fakeRouter{resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"}, resolve6: map[string]string{"wan1": "fe80::1"}}
	m2, p2 := onLinks(t, r2, ifaces, gw("wan1", "eth0", "", 0), gw("wan2", "eth1", "", 1))
	tick(m2, RiseAfter)
	p2.setFail("fe80::1", true)
	tick(m2, FailAfter+1)
	if got := r2.moved(); len(got) != 0 {
		t.Errorf("with no IPv6 route on the backup, moves = %v", got)
	}
}

// A monitor of its own judges a gateway in every family it has a route in.
func TestAnExplicitMonitorJudgesTheFamiliesWithARoute(t *testing.T) {
	t.Parallel()
	monitored := gw("wan1", "eth0", "", 0)
	monitored.Monitor = "192.0.2.53"
	for _, c := range []struct {
		name   string
		backup model.AddrMode
		want   []string
	}{
		{"a dual-stack backup", model.AddrSLAAC, []string{"demote wan1 IPv4", "demote wan1 IPv6"}},
		{"an IPv4 backup", model.AddrNone, []string{"demote wan1 IPv4"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := &fakeRouter{
				resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"},
				resolve6:  map[string]string{"wan1": "fe80::1", "wan2": "fe80::2"},
			}
			m, p := onLinks(t, r,
				[]model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrSLAAC), wanLink("eth1", model.AddrDHCP, c.backup)},
				monitored, gw("wan2", "eth1", "", 1))
			tick(m, RiseAfter)
			p.setFail("192.0.2.53", true)
			tick(m, FailAfter+1)
			if got := r.moved(); !slices.Equal(got, c.want) {
				t.Errorf("moves = %v, want %v", got, c.want)
			}
		})
	}
}

// A backup judged by an IPv4 monitor, with no IPv6 route, is no IPv6
// backup however well its monitor answers.
func TestAMonitoredBackupWithNoIPv6RouteIsNoIPv6Backup(t *testing.T) {
	t.Parallel()
	backup := gw("wan2", "eth1", "", 1)
	backup.Monitor = "192.0.2.53"
	r := &fakeRouter{
		resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"},
		resolve6:  map[string]string{"wan1": "fe80::1"},
	}
	m, p := onLinks(t, r,
		[]model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrSLAAC), wanLink("eth1", model.AddrDHCP, model.AddrSLAAC)},
		gw("wan1", "eth0", "", 0), backup)
	tick(m, RiseAfter)
	p.setFail("fe80::1", true)
	tick(m, FailAfter+1)
	if got := r.moved(); len(got) != 0 {
		t.Errorf("moves = %v, want IPv6 left on wan1", got)
	}
}

// A monitored gateway with no IPv6 route sets none aside when its monitor
// fails, so none is put back either, before or after a route turns up.
func TestAMonitoredGatewayWithNoIPv6RouteNotesNoIPv6Move(t *testing.T) {
	t.Parallel()
	monitored := gw("wan1", "eth0", "", 0)
	monitored.Monitor = "192.0.2.53"
	r := &fakeRouter{
		resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"},
		resolve6:  map[string]string{"wan2": "fe80::2"},
	}
	m, p := onLinks(t, r,
		[]model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrSLAAC), wanLink("eth1", model.AddrDHCP, model.AddrSLAAC)},
		monitored, gw("wan2", "eth1", "", 1))
	tick(m, RiseAfter)
	p.setFail("192.0.2.53", true)
	tick(m, FailAfter+1)
	p.setFail("192.0.2.53", false)
	tick(m, RiseAfter)
	r.mu.Lock()
	r.resolve6["wan1"] = "fe80::1"
	r.mu.Unlock()
	tick(m, 2)
	want := []string{EventDown, EventDemoted + " " + FamilyIPv4, EventUp, EventRestored + " " + FamilyIPv4}
	if got := kinds(m.History); !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
	if got, want := r.moved(), []string{"demote wan1 IPv4", "restore wan1 IPv4"}; !slices.Equal(got, want) {
		t.Errorf("moves = %v, want %v", got, want)
	}
}

// A route networkd puts back while its gateway is down, its advertisement
// gone meanwhile, is set aside again at the next sync, not the next probe.
func TestARouteBackBeforeTheNextProbeIsSetAsideAgain(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	r := &fakeRouter{
		resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"},
		resolve6:  map[string]string{"wan1": "fe80::1", "wan2": "fe80::2"},
	}
	slow := gw("wan1", "eth0", "", 0)
	slow.ProbeEverySeconds = 300
	m, p := onLinks(t, r,
		[]model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrSLAAC), wanLink("eth1", model.AddrDHCP, model.AddrSLAAC)},
		slow, gw("wan2", "eth1", "", 1))
	m.Now = clock
	tick(m, RiseAfter)
	p.setFail("fe80::1", true)
	tick(m, FailAfter+1)
	if !r.isDown("wan1", FamilyIPv6) {
		t.Fatalf("moves = %v, want IPv6 set aside", r.moved())
	}
	r.mu.Lock()
	delete(r.resolve6, "wan1")
	r.mu.Unlock()
	tick(m, 1)
	if f := familyStatus(statusOf(t, m, "wan1"), FamilyIPv6); f == nil || f.Address != "" {
		t.Fatalf("wan1 IPv6 = %+v, want the leg kept with its next hop gone", f)
	}
	r.putBack("wan1")
	mu.Lock()
	now = now.Add(syncEvery)
	mu.Unlock()
	m.tick(context.Background(), false)
	if !r.isDown("wan1", FamilyIPv6) {
		t.Errorf("moves = %v, want IPv6 set aside again", r.moved())
	}
	if r.isDown("wan1", FamilyIPv4) {
		t.Error("IPv4, which answers, was set aside")
	}
}

// A family a gateway stops carrying the default route in leaves no demoted
// route behind, found at the metric it had, and its next hop goes with it.
func TestAFamilyDroppedFromAGatewayIsClearedUp(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{
		resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"},
		resolve6:  map[string]string{"wan1": "fe80::1", "wan2": "fe80::2"},
	}
	ifaces := func(v4, v6 model.AddrMode) []model.Interface {
		return []model.Interface{wanLink("eth0", v4, v6), wanLink("eth1", model.AddrDHCP, model.AddrSLAAC)}
	}
	m, p := onLinks(t, r, ifaces(model.AddrDHCP, model.AddrSLAAC), gw("wan1", "eth0", "", 0), gw("wan2", "eth1", "", 1))
	tick(m, RiseAfter)
	p.setFail("fe80::1", true)
	tick(m, FailAfter+1)
	if !r.isDown("wan1", FamilyIPv6) {
		t.Fatalf("moves = %v, want IPv6 set aside", r.moved())
	}

	// IPv6 goes static, the priority changes with it: the route was put
	// down at the old metric, and only IPv6 is cleared.
	moved := gw("wan1", "eth0", "", 3)
	m.Configure(&model.Config{Interfaces: ifaces(model.AddrDHCP, model.AddrStatic), Gateways: []model.Gateway{moved, gw("wan2", "eth1", "", 1)}})
	tick(m, 1)
	r.mu.Lock()
	forgets := slices.Clone(r.forgets)
	r.mu.Unlock()
	if len(forgets) != 1 || forgets[0].Name != "wan1" || !forgets[0].skipV4 || forgets[0].skipV6 || forgets[0].Metric != 10 {
		t.Fatalf("forgets = %+v, want wan1's IPv6 alone at metric 10", forgets)
	}
	if r.isDown("wan1", FamilyIPv6) {
		t.Error("the dropped family's route is still set aside")
	}

	// IPv6 goes static again on a fresh state, its monitor changed in the
	// same apply: the demoted route is found at the metric it had.
	m.Configure(&model.Config{Interfaces: ifaces(model.AddrDHCP, model.AddrSLAAC), Gateways: []model.Gateway{gw("wan1", "eth0", "", 0), gw("wan2", "eth1", "", 1)}})
	tick(m, FailAfter+1)
	if !r.isDown("wan1", FamilyIPv6) {
		t.Fatalf("moves = %v, want IPv6 set aside again", r.moved())
	}
	watched := gw("wan1", "eth0", "", 3)
	watched.Monitor = "192.0.2.53"
	m.Configure(&model.Config{Interfaces: ifaces(model.AddrDHCP, model.AddrStatic), Gateways: []model.Gateway{watched, gw("wan2", "eth1", "", 1)}})
	tick(m, 1)
	r.mu.Lock()
	forgets = slices.Clone(r.forgets)
	r.mu.Unlock()
	if len(forgets) != 2 || !forgets[1].skipV4 || forgets[1].skipV6 || forgets[1].Metric != 10 {
		t.Fatalf("forgets = %+v, want wan1's IPv6 alone at metric 10 again", forgets)
	}
	if r.isDown("wan1", FamilyIPv6) {
		t.Error("the dropped family's route is still set aside after a monitor change")
	}

	// IPv4 goes static: the learned IPv4 next hop is no longer the
	// gateway's at once, not at its next probe.
	if s := statusOf(t, m, "wan1"); s.Address != "192.0.2.1" {
		t.Fatalf("wan1 = %+v, want it at its learned IPv4 next hop", s)
	}
	m.Configure(&model.Config{Interfaces: ifaces(model.AddrStatic, model.AddrSLAAC), Gateways: []model.Gateway{watched, gw("wan2", "eth1", "", 1)}})
	if s := statusOf(t, m, "wan1"); s.Address == "192.0.2.1" {
		t.Errorf("wan1 = %+v, still at the IPv4 next hop it no longer has", s)
	}
}

// Configure runs on every apply while the monitor ticks. Run with -race.
func TestConfigureWhileTicking(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{
		resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"},
		resolve6:  map[string]string{"wan1": "fe80::1", "wan2": "fe80::2"},
	}
	cfg := func(v6 model.AddrMode, priority int) *model.Config {
		c := &model.Config{
			Interfaces: []model.Interface{
				wanLink("eth0", model.AddrDHCP, v6), wanLink("eth1", model.AddrDHCP, model.AddrSLAAC),
				{Name: model.TailscaleDevice, Enabled: true, Tailscale: &model.Tailscale{Port: 41641}},
			},
			Gateways: []model.Gateway{gw("wan1", "eth0", "", priority), gw("wan2", "eth1", "", 1)},
		}
		if priority != 0 {
			c.Gateways = append(c.Gateways, model.Gateway{Name: "exit", Enabled: true, Interface: model.TailscaleDevice, ExitNode: "node-1"})
		}
		return c
	}
	m, p := onLinks(t, r, cfg(model.AddrSLAAC, 0).Interfaces, cfg(model.AddrSLAAC, 0).Gateways...)
	m.ExitNodes = &fakeExitNodes{ipv4: "100.64.0.1", running: true, active: true}
	p.setFail("fe80::1", true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 200 {
			if i%2 == 0 {
				m.Configure(cfg(model.AddrStatic, 2))
			} else {
				m.Configure(cfg(model.AddrSLAAC, 0))
			}
		}
	}()
	for range 50 {
		m.Tick(context.Background())
		m.Statuses()
	}
	<-done
}

// A gateway that nothing could take over from in a family is quiet about a
// next hop there that drops its probes while its neighbour entry is live.
// Each gateway of a dual-stack link is the only one of its family.
func TestEachGatewayOfOneDualStackLinkIsQuietAboutASilentNextHop(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	p := &fakeProber{fail: map[string]bool{"192.0.2.1": true, "2001:db8::1": true}}
	m := New(p, &fakeRouter{resolveTo: map[string]string{}}, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})))
	m.History = NewHistory()
	m.NeighbourAlive = func(string, string) bool { return true }
	ifaces := []model.Interface{wanLink("eth0", model.AddrStatic, model.AddrStatic), wanLink("eth1", model.AddrStatic, model.AddrNone)}
	m.Configure(&model.Config{Interfaces: ifaces, Gateways: []model.Gateway{gw("v4", "eth0", "192.0.2.1", 0), gw("v6", "eth0", "2001:db8::1", 0)}})
	tick(m, FailAfter)
	for _, name := range []string{"v4", "v6"} {
		if s := statusOf(t, m, name); !s.NeverAnswered || !s.QuietNever {
			t.Errorf("%s = %+v, want quiet", name, s)
		}
	}
	if got := log.String(); got != "" {
		t.Errorf("warnings for next hops that drop probes:\n%s", got)
	}

	// With an IPv4 backup the IPv4 gateway's silence matters; IPv6's does not.
	m.Configure(&model.Config{Interfaces: ifaces, Gateways: []model.Gateway{
		gw("v4", "eth0", "192.0.2.1", 0), gw("v6", "eth0", "2001:db8::1", 0), gw("backup", "eth1", "198.51.100.1", 1),
	}})
	if s := statusOf(t, m, "v4"); s.QuietNever {
		t.Errorf("v4 = %+v, want it no longer quiet", s)
	}
	if s := statusOf(t, m, "v6"); !s.QuietNever {
		t.Errorf("v6 = %+v, want it still quiet", s)
	}
}

// A dual-stack gateway with an IPv4 backup is quiet about its IPv6 next
// hop, the only one of its family, and not about itself.
func TestAGatewaySoleInOneFamilyIsQuietAboutThatFamilyAlone(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	p := &fakeProber{fail: map[string]bool{"fe80::1": true}}
	r := &fakeRouter{resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"}, resolve6: map[string]string{"wan1": "fe80::1"}}
	m := New(p, r, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo})))
	m.History = NewHistory()
	m.NeighbourAlive = func(string, string) bool { return true }
	m.Configure(&model.Config{
		Interfaces: []model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrSLAAC), wanLink("eth1", model.AddrDHCP, model.AddrNone)},
		Gateways:   []model.Gateway{gw("wan1", "eth0", "", 0), gw("wan2", "eth1", "", 1)},
	})
	tick(m, FailAfter+1)
	got := log.String()
	if !strings.Contains(got, `level=INFO msg="gateway has not answered in a family"`) || strings.Contains(got, `level=WARN msg="gateway has not answered in a family"`) {
		t.Errorf("journal:\n%s", got)
	}

	// Silent in both, it is not quiet: IPv4 has a backup to fail over to.
	log.Reset()
	p2 := &fakeProber{fail: map[string]bool{"fe80::1": true, "192.0.2.1": true}}
	m2 := New(p2, r, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo})))
	m2.History = NewHistory()
	m2.NeighbourAlive = func(string, string) bool { return true }
	m2.Configure(&model.Config{
		Interfaces: []model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrSLAAC), wanLink("eth1", model.AddrDHCP, model.AddrNone)},
		Gateways:   []model.Gateway{gw("wan1", "eth0", "", 0), gw("wan2", "eth1", "", 1)},
	})
	tick(m2, FailAfter)
	if s := statusOf(t, m2, "wan1"); !s.NeverAnswered || s.QuietNever {
		t.Errorf("wan1 = %+v, want it not quiet", s)
	}
	if got := log.String(); !strings.Contains(got, `level=WARN msg="gateway has not answered" gateway=wan1`) {
		t.Errorf("journal:\n%s", got)
	}
}

// A dual-stack gateway whose IPv4 lease has not come yet, beside an IPv4
// backup, is not quiet about itself when its IPv6 next hop drops probes:
// IPv4 could still fail over to it or from it.
func TestAGatewayWithOnlyItsSoleFamilyUpIsNotQuietAboutItself(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	p := &fakeProber{fail: map[string]bool{"fe80::1": true}}
	r := &fakeRouter{resolveTo: map[string]string{"wan2": "198.51.100.1"}, resolve6: map[string]string{"wan1": "fe80::1"}}
	m := New(p, r, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo})))
	m.History = NewHistory()
	m.NeighbourAlive = func(string, string) bool { return true }
	m.Configure(&model.Config{
		Interfaces: []model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrSLAAC), wanLink("eth1", model.AddrDHCP, model.AddrNone)},
		Gateways:   []model.Gateway{gw("wan1", "eth0", "", 0), gw("wan2", "eth1", "", 1)},
	})
	tick(m, FailAfter)
	if s := statusOf(t, m, "wan1"); !s.NeverAnswered || s.QuietNever {
		t.Errorf("wan1 = %+v, want it not quiet", s)
	}
	if got := log.String(); !strings.Contains(got, `level=WARN msg="gateway has not answered" gateway=wan1`) {
		t.Errorf("journal:\n%s", got)
	}
}

// Removing the only other IPv6 gateway puts a dead gateway's IPv6 route
// back, with nothing to fail over to, while an IPv4 backup keeps its IPv4
// route set aside.
func TestLosingTheOnlyIPv6PartnerRestoresIPv6Alone(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{
		resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1", "wan3": "203.0.113.1"},
		resolve6:  map[string]string{"wan1": "fe80::1", "wan2": "fe80::2"},
	}
	ifaces := []model.Interface{
		wanLink("eth0", model.AddrDHCP, model.AddrSLAAC), wanLink("eth1", model.AddrDHCP, model.AddrSLAAC),
		wanLink("eth2", model.AddrDHCP, model.AddrNone),
	}
	m, p := onLinks(t, r, ifaces, gw("wan1", "eth0", "", 0), gw("wan2", "eth1", "", 1), gw("wan3", "eth2", "", 2))
	tick(m, RiseAfter)
	p.setFail("192.0.2.1", true)
	p.setFail("fe80::1", true)
	tick(m, FailAfter+1)
	if !r.isDown("wan1", FamilyIPv4) || !r.isDown("wan1", FamilyIPv6) {
		t.Fatalf("moves = %v, want both families set aside", r.moved())
	}
	m.Configure(&model.Config{Interfaces: ifaces, Gateways: []model.Gateway{gw("wan1", "eth0", "", 0), gw("wan3", "eth2", "", 2)}})
	tick(m, 1)
	if r.isDown("wan1", FamilyIPv6) {
		t.Errorf("moves = %v, want IPv6 put back with no partner left", r.moved())
	}
	if !r.isDown("wan1", FamilyIPv4) {
		t.Errorf("moves = %v, want IPv4 still set aside behind wan3", r.moved())
	}
	if hasKind(m, EventRestored) {
		t.Errorf("events = %v, want no recovery noted", kinds(m.History))
	}
}

// A gateway whose interface is switched off is neither probed nor counted as
// a failover partner: the sole active WAN stays quiet when its hop drops
// ICMP, the skipped gateway's history is kept, and switching the interface
// back on resumes failover.
func TestAGatewayOnADisabledInterfaceIsNotAFailoverPartner(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	p := &fakeProber{fail: map[string]bool{"192.0.2.1": true}}
	r := &fakeRouter{resolveTo: map[string]string{"wan1": "192.0.2.1", "wan2": "198.51.100.1"}}
	m := New(p, r, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})))
	m.History = NewHistory()
	m.NeighbourAlive = func(string, string) bool { return true }

	off := wanLink("eth1", model.AddrDHCP, model.AddrNone)
	off.Enabled = false
	offStatic := wanLink("eth2", model.AddrStatic, model.AddrNone)
	offStatic.Enabled = false
	gws := []model.Gateway{
		gw("wan1", "eth0", "", 0),
		gw("wan2", "eth1", "", 1),
		gw("wan3", "eth2", "203.0.113.1", 2),
	}
	m.Configure(&model.Config{
		Interfaces: []model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrNone), off, offStatic},
		Gateways:   gws,
	})
	tick(m, FailAfter+1)
	if got := m.Statuses(); len(got) != 1 || got[0].Name != "wan1" {
		t.Fatalf("statuses = %+v, want only wan1", got)
	}
	if s := statusOf(t, m, "wan1"); !s.NeverAnswered || !s.QuietNever {
		t.Errorf("wan1 = %+v, want quiet never-answered", s)
	}
	if r.isDown("wan1", FamilyIPv4) {
		t.Errorf("wan1 was demoted with only disabled-interface backups: %v", r.moved())
	}
	if got := log.String(); got != "" {
		t.Errorf("warnings for a sole active gateway:\n%s", got)
	}
	p.mu.Lock()
	probesOff := p.probes
	p.mu.Unlock()
	if want := FailAfter + 1; probesOff != want {
		t.Errorf("probes with disabled backups = %d, want %d (only wan1)", probesOff, want)
	}

	// Bring eth1 on: wan2 starts probing, records history, and takes over.
	on := wanLink("eth1", model.AddrDHCP, model.AddrNone)
	m.Configure(&model.Config{
		Interfaces: []model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrNone), on, offStatic},
		Gateways:   gws,
	})
	tick(m, RiseAfter+1)
	if !r.isDown("wan1", FamilyIPv4) {
		t.Fatalf("moves = %v, want wan1 demoted once eth1 is on", r.moved())
	}
	if ans, _, ok := m.History.Probes("wan2", FamilyIPv4); !ok || ans == 0 {
		t.Fatal("want history samples recorded for wan2 while eth1 is on")
	}

	// Switch eth1 back off: wan2 stops probing without losing its history,
	// and wan1 gets its route back because nothing is left to fail over to.
	m.Configure(&model.Config{
		Interfaces: []model.Interface{wanLink("eth0", model.AddrDHCP, model.AddrNone), off, offStatic},
		Gateways:   gws,
	})
	tick(m, 1)
	if got := m.Statuses(); len(got) != 1 || got[0].Name != "wan1" {
		t.Fatalf("statuses after switching eth1 off = %+v, want only wan1", got)
	}
	if r.isDown("wan1", FamilyIPv4) {
		t.Errorf("moves = %v, want wan1 restored once eth1 is off", r.moved())
	}
	if ans, _, ok := m.History.Probes("wan2", FamilyIPv4); !ok || ans == 0 {
		t.Error("switching eth1 off dropped wan2's history")
	}
	r.mu.Lock()
	forgotten := slices.Clone(r.forgotten)
	r.mu.Unlock()
	if !slices.Contains(forgotten, "wan2") {
		t.Errorf("forgotten = %v, want wan2 cleaned up when eth1 turned off", forgotten)
	}
}

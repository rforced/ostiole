package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"ostiole/internal/gateway"
	"ostiole/internal/model"
	"ostiole/internal/policy"
)

type fakeStatuses []gateway.Status

func (f fakeStatuses) Statuses() []gateway.Status { return f }

func (fakeStatuses) PolicyHops(*model.Config) map[string]policy.Hop { return nil }

func gatewayHistoryAt(now time.Time) *gateway.History {
	h := gateway.NewHistory()
	start := now.Add(-3 * time.Minute).Truncate(time.Minute)
	for i := range 12 {
		h.Probe("gw_eth0", gateway.FamilyIPv4, "", start.Add(time.Duration(i*5)*time.Second), 4*time.Millisecond, i != 0)
	}
	h.Advance(now)
	h.Note(gateway.Event{Time: now.Add(-48 * time.Hour), Gateway: "gw_eth0", Kind: gateway.EventDown})
	h.Note(gateway.Event{Gateway: "gw_eth0", Kind: gateway.EventUp, For: 30})
	h.Note(gateway.Event{Gateway: "lte", Kind: gateway.EventNever, Error: "timeout"})
	return h
}

func TestAGatewaysHistoryIsReadOverAWindow(t *testing.T) {
	t.Parallel()
	h := gatewayHistoryAt(time.Now())
	srv, _ := filesServer(t, starter(), func(d *Deps) { d.GatewayHistory = h })
	read := func(window string) gatewayHistory {
		t.Helper()
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/gateways/gw_eth0/history?window="+window, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", window, resp.StatusCode, raw)
		}
		var out gatewayHistory
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	day := read("24h")
	if len(day.Families) != 1 || day.Families[0].Sent != 12 || day.Families[0].Points[0].Answered != true {
		t.Errorf("a day = %+v", day)
	}
	if len(day.Events) != 1 || day.Events[0].Kind != gateway.EventUp {
		t.Errorf("a day's events = %+v, want the one in the day", day.Events)
	}
	if month := read("30d"); len(month.Events) != 2 {
		t.Errorf("a month's events = %+v", month.Events)
	}
	if resp, _ := do(t, srv, http.MethodGet, "/api/v1/gateways/gw_eth0/history?window=1y", nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a year: %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodGet, "/api/v1/gateways/nobody/history", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown gateway: %d", resp.StatusCode)
	}
}

func TestTheGatewaysEventsArePagedAndSearched(t *testing.T) {
	t.Parallel()
	h := gatewayHistoryAt(time.Now())
	srv, _ := filesServer(t, starter(), func(d *Deps) { d.GatewayHistory = h })
	if p := readPage[gateway.Event](t, srv, "/api/v1/gateways/events"); len(p.Entries) != 3 || p.Entries[0].Gateway != "lte" {
		t.Errorf("every event = %+v", p.Entries)
	}
	if p := readPage[gateway.Event](t, srv, "/api/v1/gateways/events?gateway=gw_eth0"); len(p.Entries) != 2 {
		t.Errorf("one gateway's = %+v", p.Entries)
	}
	if p := readPage[gateway.Event](t, srv, "/api/v1/gateways/events?q=up+again"); len(p.Entries) != 1 {
		t.Errorf("searched = %+v", p.Entries)
	}
}

func TestWithoutAHistoryTheGatewaysPagesAreUnavailable(t *testing.T) {
	t.Parallel()
	srv := newTestServerWith(t, func(*Deps) {})
	for _, path := range []string{"/api/v1/gateways/gw_eth0/history", "/api/v1/gateways/events"} {
		if resp, _ := do(t, srv, http.MethodGet, path, nil); resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
}

func TestGatewayMetricsCarryEachFamily(t *testing.T) {
	t.Parallel()
	h := gateway.NewHistory()
	now := time.Now()
	h.Probe("gw_eth0", gateway.FamilyIPv4, "", now, 4*time.Millisecond, true)
	h.Probe("gw_eth0", gateway.FamilyIPv4, "", now, 0, false)
	h.Probe("gw_eth0", gateway.FamilyIPv6, "", now, 6*time.Millisecond, true)
	statuses := fakeStatuses{{Name: "gw_eth0", Interface: "eth0", Online: true, Families: []gateway.FamilyStatus{
		{Family: gateway.FamilyIPv4, LatencyMS: 4, LossPercent: 50}, {Family: gateway.FamilyIPv6, LatencyMS: 6},
	}}}
	srv := withTokens(t, func(d *Deps) { d.Gateways, d.GatewayHistory = statuses, h })
	secret := mintToken(t, srv, "prometheus", "viewer")
	resp, raw := withToken(t, srv, http.MethodGet, "/metrics", secret)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics: %d %s", resp.StatusCode, raw)
	}
	body := string(raw)
	for _, want := range []string{
		`ostiole_gateway_up{gateway="gw_eth0",interface="eth0"} 1`,
		`ostiole_gateway_latency_seconds{gateway="gw_eth0",interface="eth0",family="IPv6"} 0.006`,
		`ostiole_gateway_loss_ratio{gateway="gw_eth0",interface="eth0",family="IPv4"} 0.5`,
		"# TYPE ostiole_gateway_probes_total counter",
		`ostiole_gateway_probes_total{gateway="gw_eth0",interface="eth0",family="IPv4",result="lost"} 1`,
		`ostiole_gateway_probes_total{gateway="gw_eth0",interface="eth0",family="IPv6",result="answered"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics are missing %s", want)
		}
	}
}

// A gateway that never answered says so on its card and warns nobody: its
// next hop may just not answer pings.
func TestOnlyAGatewayThatAnsweredBeforeWarnsWhenDown(t *testing.T) {
	t.Parallel()
	statuses := fakeStatuses{
		{Name: "wan", Interface: "eth0", Monitor: "203.0.113.1", LastError: "timeout"},
		{Name: "lte", Interface: "eth2", Monitor: "198.51.100.1", NeverAnswered: true, LastError: "timeout"},
	}
	srv := newTestServerWith(t, func(d *Deps) { d.Gateways = statuses })
	var titles []string
	for _, w := range getOverview(t, srv).Warnings {
		if w.Kind == "gateway-down" {
			titles = append(titles, w.Title)
		}
	}
	if len(titles) != 1 || titles[0] != "Gateway wan is down" {
		t.Errorf("warnings = %v", titles)
	}
}

// A gateway over its thresholds warns, a family a sentence that says how long
// it was judged over, and those warnings become notices as the others do.
func TestASlowOrLossyGatewayWarns(t *testing.T) {
	t.Parallel()
	statuses := fakeStatuses{
		{Name: "wan", Interface: "eth0", Online: true, Span: 300,
			Slow: []gateway.Over{{Family: "IPv4", LatencyMS: 312.4, Limit: 200, Span: 300}},
			Lossy: []gateway.Over{
				{Family: "IPv4", LossPercent: 25, Limit: 10, Span: 300}, {Family: "IPv6", LossPercent: 100, Limit: 10, Span: 300},
			},
		},
		{Name: "lte", Interface: "eth1", Online: true, Span: 60,
			Slow: []gateway.Over{{Family: "IPv4", LatencyMS: 640, Limit: 500, Span: 60}}},
	}
	srv := newTestServerWith(t, func(d *Deps) { d.Gateways = statuses })
	ov := getOverview(t, srv)
	if w := warning(ov, "gateway-slow"); w == nil || w.Title != "Gateway wan is slow" ||
		w.Detail != "IPv4 took 312 ms on average over the last 5 minutes, above 200 ms." {
		t.Errorf("slow = %+v", w)
	}
	if w := warning(ov, "gateway-lossy"); w == nil || w.Title != "Gateway wan is losing packets" ||
		w.Detail != "IPv4 lost 25% of its probes over the last 5 minutes, above 10%. "+
			"IPv6 lost 100% of its probes over the last 5 minutes, above 10%." {
		t.Errorf("lossy = %+v", w)
	}
	var lte *Warning
	for i, w := range ov.Warnings {
		if w.Title == "Gateway lte is slow" {
			lte = &ov.Warnings[i]
		}
	}
	if lte == nil || lte.Detail != "IPv4 took 640 ms on average over the last minute, above 500 ms." {
		t.Errorf("slow over a minute = %+v", lte)
	}
	if w := warning(ov, "gateway-down"); w != nil {
		t.Errorf("down = %+v", w)
	}
}

// The dashboard's strips judge each gateway against its own thresholds, over
// the minutes its status says it is judged over.
func TestEachWatchedGatewayHasAStrip(t *testing.T) {
	t.Parallel()
	h := gateway.NewHistory()
	now := time.Now()
	start := now.Add(-2 * time.Minute).Truncate(time.Minute)
	for i := range 12 {
		h.Probe("gw_eth0", gateway.FamilyIPv4, "", start.Add(time.Duration(i*5)*time.Second), 300*time.Millisecond, true)
		h.Mark("gw_eth0", gateway.StateUp, "", start.Add(time.Duration(i*5)*time.Second))
	}
	// A minute that lost one of its two probes is lossy alone, and not in a
	// window of five.
	for _, name := range []string{"gw_eth0", "lte"} {
		for i := range 2 {
			at := start.Add(time.Minute + time.Duration(i*30)*time.Second)
			h.Probe(name, gateway.FamilyIPv4, "", at, 4*time.Millisecond, i == 1)
			h.Mark(name, gateway.StateUp, "", at)
		}
	}
	h.Advance(now)
	cfg := starter()
	off := 0
	cfg.Gateways[0].SlowAboveMS = &off
	statuses := fakeStatuses{
		{Name: "gw_eth0", Interface: "eth0", Online: true, Span: 300, Families: []gateway.FamilyStatus{{Family: gateway.FamilyIPv4}}},
		{Name: "lte", Interface: "eth1", Online: true, Span: 60, Families: []gateway.FamilyStatus{{Family: gateway.FamilyIPv4}}},
	}
	srv, _ := filesServer(t, cfg, func(d *Deps) { d.Gateways, d.GatewayHistory = statuses, h })
	resp, raw := do(t, srv, http.MethodGet, "/api/v1/gateways/strips", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("strips: %d %s", resp.StatusCode, raw)
	}
	var strips []gatewayStrip
	if err := json.Unmarshal(raw, &strips); err != nil {
		t.Fatal(err)
	}
	if len(strips) != 2 || strips[0].Name != "gw_eth0" || strips[0].Families != 1 || len(strips[0].Cells) != gateway.StripCells ||
		strips[0].WorstLatencyMS != 300 {
		t.Fatalf("strips = %+v", strips)
	}
	for _, c := range strips[0].Cells {
		if c.Kind == gateway.CellSlow || c.Kind == gateway.CellLossy {
			t.Errorf("gw_eth0, slow off and judged over five minutes, drew %+v", c)
		}
	}
	lossy := 0
	for _, c := range strips[1].Cells {
		if c.Kind == gateway.CellLossy {
			lossy++
		}
	}
	if lossy != 1 {
		t.Errorf("lte, judged a minute at a time, drew %d lossy cells, want 1", lossy)
	}
}

func TestGatewaySuggestMonitorEndpoint(t *testing.T) {
	t.Parallel()
	cfg := starter()
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{
			Name: "wg0", Zone: "wan", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "10.66.0.2/32"},
			IPv6: model.IPv6{Mode: model.AddrNone},
			WireGuard: &model.WireGuard{
				PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				Peers: []model.WireGuardPeer{{
					Name:       "p",
					Enabled:    true,
					PublicKey:  "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
					AllowedIPs: []string{"0.0.0.0/0"},
				}},
			},
		},
		model.Interface{
			Name: model.TailscaleDevice, Zone: "wan", Enabled: true,
			IPv4:      model.IPv4{Mode: model.AddrNone},
			IPv6:      model.IPv6{Mode: model.AddrNone},
			Tailscale: &model.Tailscale{Port: 41641},
		},
		model.Interface{
			Name: "ovpn0", Zone: "wan", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrNone},
			IPv6: model.IPv6{Mode: model.AddrNone},
			OpenVPN: &model.OpenVPN{
				Remotes: []model.OpenVPNRemote{{Host: "vpn.example", Port: 1194, Proto: "udp"}},
				CAPEM:   "-----BEGIN CERTIFICATE-----\nTGFi\n-----END CERTIFICATE-----\n",
			},
		},
		model.Interface{
			Name: "br0", Zone: "wan", Enabled: true,
			IPv4:   model.IPv4{Mode: model.AddrDHCP},
			IPv6:   model.IPv6{Mode: model.AddrNone},
			Bridge: &model.Bridge{Members: []string{"eth2"}},
		},
	)
	cfg.Services.DNS.Upstreams = []string{"9.9.9.9", "2620:fe::fe"}

	var gotOpts gateway.SuggestOptions
	var fakeErr error
	srv, _ := filesServer(t, cfg, func(d *Deps) {
		d.SuggestMonitor = func(_ context.Context, opts gateway.SuggestOptions) (*gateway.MonitorSuggestion, error) {
			gotOpts = opts
			if fakeErr != nil {
				return nil, fakeErr
			}
			if opts.Interface == "no-such-iface99" {
				return nil, fmt.Errorf("interface %s: link not found", opts.Interface)
			}
			return &gateway.MonitorSuggestion{
				Interface: opts.Interface,
				Family:    opts.Family,
				Target:    opts.Target,
				Suggested: &gateway.SuggestedHop{Address: "192.168.10.1", TTL: 2, RTTMS: 0.4},
				Hops:      []gateway.TraceHop{{TTL: 2, Address: "192.168.10.1", TraceRTTMS: 0.5, EchoOK: true, RTTMS: 0.4}},
				Note:      "Provider router at hop 2; it may rate-limit ping or change over time.",
			}, nil
		}
	})

	// Happy path uses DNS upstream default target.
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/gateways/suggest-monitor", suggestMonitorRequest{
		Interface: "eth0", Address: "172.16.0.1",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("happy path: %d %s", resp.StatusCode, raw)
	}
	var sug gateway.MonitorSuggestion
	if err := json.Unmarshal(raw, &sug); err != nil {
		t.Fatal(err)
	}
	if sug.Suggested == nil || sug.Suggested.Address != "192.168.10.1" || gotOpts.Target != "9.9.9.9" || gotOpts.Family != gateway.FamilyIPv4 {
		t.Errorf("got suggestion=%+v opts=%+v", sug, gotOpts)
	}

	// Addressed gateway on a WireGuard interface is not a tunnel gateway (matches UI).
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/gateways/suggest-monitor", suggestMonitorRequest{
		Interface: "wg0", Address: "10.66.0.1",
	})
	if resp.StatusCode != http.StatusOK {
		t.Errorf("addressed wg0 gateway: %d %s, want 200", resp.StatusCode, raw)
	}

	// Bad requests: missing/lo/unknown interface, tunnel without address, Tailscale, bad targets, family mismatch.
	bad := []suggestMonitorRequest{
		{Interface: ""},
		{Interface: "lo"},
		{Interface: "no-such-iface99"},
		{Interface: "wg0"},
		{Interface: "ovpn0"},
		{Interface: "ovpn0", Address: "10.8.0.1"},
		{Interface: "eth2"},
		{Interface: model.TailscaleDevice},
		{Interface: model.TailscaleDevice, Address: "100.64.0.1"},
		{Interface: "eth0", Target: "127.0.0.1"},
		{Interface: "eth0", Family: gateway.FamilyIPv6, Target: "fe80::1%eth0"},
		{Interface: "eth0", Family: gateway.FamilyIPv6, Target: "::ffff:9.9.9.9"},
		{Interface: "eth0", Address: "172.16.0.1", Family: gateway.FamilyIPv6},
	}
	for _, req := range bad {
		resp, raw = do(t, srv, http.MethodPost, "/api/v1/gateways/suggest-monitor", req)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("bad request %+v: %d %s, want 400", req, resp.StatusCode, raw)
		}
	}

	// EPERM maps to 503 via diagError.
	fakeErr = errors.New("icmp socket: socket: operation not permitted")
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/gateways/suggest-monitor", suggestMonitorRequest{Interface: "eth0"})
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("EPERM: %d %s, want 503", resp.StatusCode, raw)
	}

	// Rate limit (6 per minute; 4 calls already counted above: happy path, wg0, no-such-iface99, EPERM).
	fakeErr = nil
	for range 2 {
		resp, raw = do(t, srv, http.MethodPost, "/api/v1/gateways/suggest-monitor", suggestMonitorRequest{Interface: "eth0"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("within limit: %d %s", resp.StatusCode, raw)
		}
	}
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/gateways/suggest-monitor", suggestMonitorRequest{Interface: "eth0"})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("7th call: %d %s, want 429", resp.StatusCode, raw)
	}
}

// A down gateway's warning says its traffic moves only where another
// gateway of its family could take it.
func TestADownGatewaySaysWhereItsTrafficGoes(t *testing.T) {
	t.Parallel()
	link := func(name string, v4, v6 model.AddrMode) model.Interface {
		return model.Interface{Name: name, Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: v4}, IPv6: model.IPv6{Mode: v6}}
	}
	gw := func(name, iface, addr string) model.Gateway {
		return model.Gateway{Name: name, Enabled: true, Interface: iface, Address: addr}
	}
	for _, c := range []struct {
		name   string
		cfg    *model.Config
		status gateway.Status
		want   string
	}{
		{"one dual-stack link", &model.Config{
			Interfaces: []model.Interface{link("eth0", model.AddrStatic, model.AddrStatic)},
			Gateways:   []model.Gateway{gw("v4", "eth0", "192.0.2.1"), gw("v6", "eth0", "2001:db8::1")},
		}, gateway.Status{Name: "v6"}, "."},
		{"two IPv4 gateways", &model.Config{
			Interfaces: []model.Interface{link("eth0", model.AddrStatic, model.AddrNone), link("eth1", model.AddrStatic, model.AddrNone)},
			Gateways:   []model.Gateway{gw("wan", "eth0", "192.0.2.1"), gw("lte", "eth1", "198.51.100.1")},
		}, gateway.Status{Name: "wan"}, ". Traffic uses the next gateway that answers."},
		{"a dual-stack WAN and an IPv4 backup", &model.Config{
			Interfaces: []model.Interface{link("eth0", model.AddrDHCP, model.AddrSLAAC), link("eth1", model.AddrDHCP, model.AddrNone)},
			Gateways:   []model.Gateway{gw("wan", "eth0", ""), gw("lte", "eth1", "")},
		}, gateway.Status{Name: "wan"}, ". IPv4 traffic uses the next gateway that answers."},
		{"a tunnel", &model.Config{
			Interfaces: []model.Interface{link("eth0", model.AddrStatic, model.AddrNone), link("eth1", model.AddrStatic, model.AddrNone)},
			Gateways:   []model.Gateway{gw("wan", "eth0", "192.0.2.1"), gw("lte", "eth1", "198.51.100.1")},
		}, gateway.Status{Name: "wan", Tunnel: true}, "."},
		{"no configuration", nil, gateway.Status{Name: "wan"}, "."},
	} {
		if got := failsOverTo(c.cfg, c.status); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

type stubPolicyProber struct{ fail map[string]bool }

func (p stubPolicyProber) Probe(_ context.Context, addr, iface string, _ time.Duration) (time.Duration, error) {
	if p.fail[iface+"/"+addr] || p.fail[addr] {
		return 0, os.ErrDeadlineExceeded
	}
	return time.Millisecond, nil
}

type stubPolicyRouter struct {
	v4, v6 map[string]string
}

func (r stubPolicyRouter) Demote(gateway.Status, string) (bool, error)  { return false, nil }
func (r stubPolicyRouter) Restore(gateway.Status, string) (bool, error) { return false, nil }
func (r stubPolicyRouter) Forget(gateway.Status) error                  { return nil }
func (r stubPolicyRouter) Carriers([]gateway.Status) ([]string, error)  { return nil, nil }
func (r stubPolicyRouter) Resolve(g gateway.Status) (string, string) {
	return r.v4[g.Name], r.v6[g.Name]
}

func TestPolicyStatusListsBothFamiliesAndPerFamilyFailover(t *testing.T) {
	t.Parallel()
	cfg := starter()
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{Name: "eth2", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrSLAAC}},
		model.Interface{Name: "eth3", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrSLAAC}},
		model.Interface{Name: "eth4", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:4::2/64"}},
	)
	cfg.Interfaces[0].IPv4 = model.IPv4{Mode: model.AddrDHCP}
	cfg.Interfaces[0].IPv6 = model.IPv6{Mode: model.AddrSLAAC}
	cfg.Gateways = []model.Gateway{
		{Name: "primary", Enabled: true, Interface: cfg.Interfaces[0].Name, Priority: 0},
		{Name: "backup", Enabled: true, Interface: "eth2", Monitor: "192.0.2.53", Priority: 1},
		{Name: "v6only", Enabled: true, Interface: "eth3", Priority: 2},
		{Name: "global6", Enabled: true, Interface: "eth4", Address: "2001:db8:4::1", Priority: 3},
	}
	cfg.GatewayGroups = []model.GatewayGroup{
		{Name: "failover", Enabled: true, Members: []model.GatewayMember{
			{Gateway: "primary", Tier: 0},
			{Gateway: "backup", Tier: 1},
		}},
		{Name: "shared", Enabled: true, Members: []model.GatewayMember{
			{Gateway: "backup", Tier: 0},
			{Gateway: "v6only", Tier: 0},
		}},
	}

	prober := stubPolicyProber{fail: map[string]bool{cfg.Interfaces[0].Name + "/fe80::1": true}}
	router := stubPolicyRouter{
		v4: map[string]string{"primary": "192.0.2.1", "backup": "198.51.100.1"},
		v6: map[string]string{"primary": "fe80::1", "backup": "fe80::1", "v6only": "fe80::1", "global6": "2001:db8:4::1"},
	}
	mon := gateway.New(prober, router, slog.New(slog.DiscardHandler))
	mon.NeighbourAlive = func(string, string) bool { return false }
	mon.Configure(cfg)
	for range gateway.FailAfter {
		mon.Tick(context.Background())
	}

	srv, _ := filesServer(t, cfg, func(d *Deps) { d.Gateways = mon })
	resp, raw := do(t, srv, http.MethodGet, "/api/v1/policy", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/policy: %d %s", resp.StatusCode, raw)
	}
	var targets []policyTarget
	if err := json.Unmarshal(raw, &targets); err != nil {
		t.Fatalf("decode policy: %v", err)
	}
	byName := map[string]policyTarget{}
	for _, pt := range targets {
		byName[pt.Name] = pt
	}

	// Backup has an explicit IPv4 monitor; link-local IPv6 carries %iface, IPv4 stays bare.
	if got, want := byName["backup"].NextHops, []string{"198.51.100.1", "fe80::1%eth2"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("backup nextHops = %v, want %v", got, want)
	}
	// Primary's IPv6 leg died while IPv4 answered: primary lists IPv4 alone.
	if got, want := byName["primary"].NextHops, []string{"192.0.2.1"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("primary nextHops = %v, want %v", got, want)
	}
	// Failover group takes IPv4 from primary (tier 0) and IPv6 from backup (tier 1), IPv4 first.
	if got, want := byName["failover"].NextHops, []string{"192.0.2.1", "fe80::1%eth2"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("failover nextHops = %v, want %v", got, want)
	}
	// Shared tier with same link-local on two links distinguishes each by %iface.
	if got, want := byName["shared"].NextHops, []string{"198.51.100.1", "fe80::1%eth2", "fe80::1%eth3"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("shared nextHops = %v, want %v", got, want)
	}
	// Global IPv6 address stays bare (no %iface).
	if got, want := byName["global6"].NextHops, []string{"2001:db8:4::1"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("global6 nextHops = %v, want %v", got, want)
	}
	// Additive JSON check: existing hop fields keep names, Address6/OnlineV4/OnlineV6 are present.
	if !strings.Contains(string(raw), `"Address":"198.51.100.1"`) || !strings.Contains(string(raw), `"Address6":"fe80::1"`) ||
		!strings.Contains(string(raw), `"OnlineV4":true`) || !strings.Contains(string(raw), `"OnlineV6":true`) {
		t.Errorf("policy JSON missing expected hop fields:\n%s", raw)
	}

	// When primary's silent IPv6 next hop has a live neighbour entry, the page
	// reflects Monitor.PolicyHops and keeps primary's IPv6 up.
	mon.NeighbourAlive = func(iface, addr string) bool { return iface == cfg.Interfaces[0].Name && addr == "fe80::1" }
	resp, raw = do(t, srv, http.MethodGet, "/api/v1/policy", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/policy with live neighbour: %d %s", resp.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, &targets); err != nil {
		t.Fatalf("decode policy: %v", err)
	}
	for _, pt := range targets {
		byName[pt.Name] = pt
	}
	wantPrimary := []string{"192.0.2.1", "fe80::1%" + cfg.Interfaces[0].Name}
	if got := byName["primary"].NextHops; strings.Join(got, ",") != strings.Join(wantPrimary, ",") {
		t.Errorf("primary nextHops with live neighbour = %v, want %v", got, wantPrimary)
	}
}

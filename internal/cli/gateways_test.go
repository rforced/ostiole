package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ostiole/internal/gateway"
	"ostiole/internal/model"
	"ostiole/internal/store"
)

type cliFakeProber struct {
	fail map[string]bool
}

func (p cliFakeProber) Probe(_ context.Context, addr, _ string, _ time.Duration) (time.Duration, error) {
	if p.fail[addr] {
		return 0, errors.New("timeout")
	}
	return 2 * time.Millisecond, nil
}

type cliFakeRouter struct {
	v4, v6 map[string]string
}

func (r cliFakeRouter) Resolve(g gateway.Status) (string, string) {
	if g.Address != "" {
		if strings.Contains(g.Address, ":") {
			return "", g.Address
		}
		return g.Address, ""
	}
	return r.v4[g.Name], r.v6[g.Name]
}
func (cliFakeRouter) Demote(gateway.Status, string) (bool, error)  { return false, nil }
func (cliFakeRouter) Restore(gateway.Status, string) (bool, error) { return false, nil }
func (cliFakeRouter) Forget(gateway.Status) error                  { return nil }
func (cliFakeRouter) Carriers([]gateway.Status) ([]string, error) {
	return nil, nil
}

func saveTestConfig(t *testing.T, cfg *model.Config) *globals {
	t.Helper()
	dir := t.TempDir()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, store.ConfigFile), raw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return &globals{configDir: dir}
}

func TestGatewaysFooterHintReadsConfiguredMonitor(t *testing.T) {
	origProber, origRouter := gatewayProber, gatewayRouter
	t.Cleanup(func() { gatewayProber, gatewayRouter = origProber, origRouter })

	gatewayProber = func() gateway.Prober {
		return cliFakeProber{fail: map[string]bool{"192.0.2.1": true, "198.51.100.53": true}}
	}
	gatewayRouter = func() gateway.Router { return cliFakeRouter{} }

	// Sole unmonitored gateway with 100% loss prints the suggest hint, even
	// alongside an enabled gateway on a disabled interface.
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "10.0.0.1/24", WAN: "eth0"})
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name: "eth2", Zone: "wan", Enabled: false, IPv4: model.IPv4{Mode: model.AddrDHCP},
	})
	cfg.Gateways = []model.Gateway{
		{Name: "wan", Enabled: true, Interface: "eth0", Address: "192.0.2.1"},
		{Name: "backup_off", Enabled: true, Interface: "eth2"},
	}
	g := saveTestConfig(t, cfg)
	cmd := newGatewaysCmd(g)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--probes", "1"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("gateways: %v", err)
	}
	if !strings.Contains(out.String(), `ostiole gateways suggest wan`) {
		t.Errorf("missing suggest hint:\n%s", out.String())
	}

	// With an explicit monitor configured, the hint is omitted.
	cfg.Gateways[0].Monitor = "198.51.100.53"
	g = saveTestConfig(t, cfg)
	cmd = newGatewaysCmd(g)
	out.Reset()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--probes", "1"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("gateways with monitor: %v", err)
	}
	if strings.Contains(out.String(), "ostiole gateways suggest") {
		t.Errorf("unexpected hint when monitor is configured:\n%s", out.String())
	}

	// Missing lease reports no next hop rather than blaming ping.
	cfg.Gateways = []model.Gateway{{Name: "wan", Enabled: true, Interface: "eth0"}}
	g = saveTestConfig(t, cfg)
	cmd = newGatewaysCmd(g)
	out.Reset()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--probes", "1"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("gateways without lease: %v", err)
	}
	if !strings.Contains(out.String(), "hint: no next hop yet; check the line or its lease.") || strings.Contains(out.String(), "ostiole gateways suggest") {
		t.Errorf("missing-lease hint:\n%s", out.String())
	}
}

func TestGatewaysSuggestCommand(t *testing.T) {
	origProber, origRouter, origSuggest := gatewayProber, gatewayRouter, suggestGatewayMonitor
	t.Cleanup(func() {
		gatewayProber, gatewayRouter, suggestGatewayMonitor = origProber, origRouter, origSuggest
	})

	var gotOpts gateway.SuggestOptions
	suggestGatewayMonitor = func(_ context.Context, opts gateway.SuggestOptions) (*gateway.MonitorSuggestion, error) {
		gotOpts = opts
		return &gateway.MonitorSuggestion{
			Interface: opts.Interface,
			Family:    opts.Family,
			Target:    opts.Target,
			Suggested: &gateway.SuggestedHop{Address: "192.168.10.1", TTL: 2, RTTMS: 0.5},
			Hops:      []gateway.TraceHop{{TTL: 2, Address: "192.168.10.1", TraceRTTMS: 0.6, EchoOK: true, RTTMS: 0.5}},
			Note:      "Provider router at hop 2; it may rate-limit ping or change over time.",
		}, nil
	}

	// Dual-stack learning gateway where IPv6 loses 100% picks IPv6 after one tick.
	gatewayProber = func() gateway.Prober { return cliFakeProber{fail: map[string]bool{"fe80::1": true}} }
	gatewayRouter = func() gateway.Router {
		return cliFakeRouter{v4: map[string]string{"wan": "192.0.2.1"}, v6: map[string]string{"wan": "fe80::1"}}
	}
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "10.0.0.1/24", WAN: "eth0"})
	cfg.Services.DNS.Upstreams = []string{"9.9.9.9", "2620:fe::fe"}
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{
			Name: "wg0", Enabled: true,
			WireGuard: &model.WireGuard{Peers: []model.WireGuardPeer{{Name: "p", Enabled: true, AllowedIPs: []string{"0.0.0.0/0"}}}},
		},
		model.Interface{Name: model.TailscaleDevice, Enabled: true, Tailscale: &model.Tailscale{Port: 41641}},
		model.Interface{Name: "eth2", Zone: "wan", Enabled: false, IPv4: model.IPv4{Mode: model.AddrDHCP}},
		model.Interface{Name: "br0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrDHCP}, Bridge: &model.Bridge{Members: []string{"eth3"}}},
	)
	cfg.Gateways = []model.Gateway{
		{Name: "wan", Enabled: true, Interface: "eth0"},
		{Name: "vpn", Enabled: true, Interface: "wg0", Monitor: "10.64.0.1"},
		{Name: "ts", Enabled: true, Interface: model.TailscaleDevice, ExitNode: "ams-1"},
		{Name: "backup_off", Enabled: true, Interface: "eth2"},
	}
	g := saveTestConfig(t, cfg)

	// Omitting name selects the sole enabled non-tunnel gateway ("wan") and picks IPv6.
	cmd := newGatewaysCmd(g)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"suggest"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("suggest: %v", err)
	}
	if gotOpts.Interface != "eth0" || gotOpts.Family != gateway.FamilyIPv6 || gotOpts.Target != "2620:fe::fe" {
		t.Errorf("opts = %+v, want eth0 IPv6 2620:fe::fe", gotOpts)
	}
	if !strings.Contains(out.String(), "suggested monitor address: 192.168.10.1") {
		t.Errorf("text output:\n%s", out.String())
	}

	// JSON output with explicit family and target.
	cmd = newGatewaysCmd(g)
	out.Reset()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"suggest", "wan", "--family", "IPv4", "--target", "192.0.2.9", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("suggest --json: %v", err)
	}
	var parsed gateway.MonitorSuggestion
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("json parse: %v\n%s", err, out.String())
	}
	if parsed.Family != gateway.FamilyIPv4 || parsed.Target != "192.0.2.9" || parsed.Suggested == nil {
		t.Errorf("json result = %+v", parsed)
	}

	// Tunnel, Tailscale, and enslaved port gateways are refused, including via --interface override.
	for _, args := range [][]string{
		{"suggest", "vpn"},
		{"suggest", "ts"},
		{"suggest", "wan", "--interface", "wg0"},
		{"suggest", "wan", "--interface", model.TailscaleDevice},
		{"suggest", "wan", "--interface", "eth3"},
	} {
		cmd = newGatewaysCmd(g)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil {
			t.Errorf("suggest %v succeeded, want tunnel refusal", args)
		}
	}

	// Overriding --interface to another non-tunnel link drops the named gateway's address.
	cfg.Gateways[0].Address = "192.0.2.1"
	g = saveTestConfig(t, cfg)
	gotOpts = gateway.SuggestOptions{}
	cmd = newGatewaysCmd(g)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"suggest", "wan", "--interface", "eth1"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("suggest with --interface override: %v", err)
	}
	if gotOpts.Interface != "eth1" || gotOpts.GatewayAddress != "" {
		t.Errorf("override opts = %+v, want interface eth1 and empty gateway address", gotOpts)
	}
}

func TestPolicyHopsSkipsDisabledInterface(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.2/24"}},
			{Name: "eth1", Zone: "wan", Enabled: false, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.2/24"}},
			{Name: "wg0", Zone: "vpn", Enabled: false, WireGuard: &model.WireGuard{}},
		},
		Gateways: []model.Gateway{
			{Name: "wan", Enabled: true, Interface: "eth0", Address: "192.0.2.1"},
			{Name: "backup_off", Enabled: true, Interface: "eth1", Address: "198.51.100.1"},
			{Name: "vpn_off", Enabled: true, Interface: "wg0", Monitor: "10.64.0.1"},
		},
	}
	hops := policyHops(t.Context(), cfg)
	if _, ok := hops["wan"]; !ok {
		t.Fatalf("hops = %+v, want wan", hops)
	}
	for _, skipped := range []string{"backup_off", "vpn_off"} {
		if _, ok := hops[skipped]; ok {
			t.Errorf("hops included disabled-interface gateway %q: %+v", skipped, hops)
		}
	}
}

func TestWriteDetectedFormatsDeviceOnlyRoutes(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Interfaces: []model.Interface{
			{
				Name: "ppp0", Zone: "wan", Enabled: true,
				IPv4:  model.IPv4{Mode: model.AddrPPP},
				IPv6:  model.IPv6{Mode: model.AddrNone},
				PPPoE: &model.PPPoE{Parent: "eth0", Username: "u", Password: "p"},
			},
		},
	}
	var out bytes.Buffer
	writeDetected(&out, cfg, []gateway.Detected{
		{Interface: "ppp0", Family: gateway.FamilyIPv4, Metric: 10, Protocol: "boot"},
		{Interface: "", Family: gateway.FamilyIPv4, Metric: 20, Protocol: "boot"},
		{Address: "203.0.113.1", Interface: "eth0", Family: gateway.FamilyIPv4, Metric: 30, Protocol: "dhcp", Configured: "wan"},
	})
	text := out.String()
	for _, want := range []string{
		"dev ppp0",
		"gw_ppp0 would cover it",
		"\n-  ",
		"203.0.113.1",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("writeDetected output missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "dev  ") || strings.Contains(text, "on  can") {
		t.Errorf("writeDetected emitted empty-interface text:\n%s", text)
	}
}

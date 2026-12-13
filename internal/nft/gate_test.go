package nft

import (
	"strings"
	"testing"

	"ostiole/internal/model"
)

const gateGeo = "meta mark @alias_geo_ready "

// linesWith returns the lines of a ruleset that hold the text.
func linesWith(ruleset, text string) []string {
	var out []string
	for line := range strings.Lines(ruleset) {
		if strings.Contains(line, text) {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}

func geoAlias() model.Alias {
	return model.Alias{Name: "geo", Type: model.AliasHosts, Entries: []string{"https://example.invalid/geo.txt"}}
}

func renderGated(t *testing.T, cfg *model.Config, feeds map[string][]string) string {
	t.Helper()
	got, err := RenderWithFeeds(cfg, feeds)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// every line holds the gate, and there is at least one.
func allGated(t *testing.T, lines []string, gate, what string) {
	t.Helper()
	if len(lines) == 0 {
		t.Fatalf("%s: no lines", what)
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, gate) {
			t.Errorf("%s is not gated: %s", what, l)
		}
	}
}

func noneGated(t *testing.T, lines []string, what string) {
	t.Helper()
	if len(lines) == 0 {
		t.Fatalf("%s: no lines", what)
	}
	for _, l := range lines {
		if strings.Contains(l, "_ready") {
			t.Errorf("%s is gated: %s", what, l)
		}
	}
}

func TestTheGateHoldsItsElementOnlyForAKnownList(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/proxy.json")
	cfg.Aliases = append(cfg.Aliases, geoAlias())
	cfg.Rules = append(cfg.Rules, model.Rule{ID: "drop-foreign", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
		Source: model.Endpoint{Alias: "geo", NotAddresses: true}})
	gateOf := func(ruleset string) string {
		_, rest, ok := strings.Cut(ruleset, "set alias_geo_ready {")
		if !ok {
			t.Fatalf("no gate:\n%s", ruleset)
		}
		body, _, _ := strings.Cut(rest, "\n\t}")
		return body
	}
	for name, tc := range map[string]struct {
		feeds  map[string][]string
		filled bool
	}{
		"unknown":         {nil, false},
		"known":           {map[string][]string{"geo": {"192.0.2.0/24"}}, true},
		"known and empty": {map[string][]string{"geo": {}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := renderGated(t, cfg, tc.feeds)
			body := gateOf(got)
			if strings.Contains(body, "auto-merge") || strings.Contains(body, "comment") || !strings.Contains(body, "type mark") {
				t.Errorf("the gate's definition: %s", body)
			}
			if filled := strings.Contains(body, "elements = { "+gateElement+" }"); filled != tc.filled {
				t.Errorf("filled %v, want %v: %s", filled, tc.filled, body)
			}
			allGated(t, linesWith(got, `"id:drop-foreign"`), gateGeo, "the rule")
		})
	}
}

func TestInvertedFetchedPortsAreGated(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/proxy.json")
	cfg.Aliases = append(cfg.Aliases, model.Alias{Name: "svc", Type: model.AliasPorts, Entries: []string{"https://example.invalid/ports.txt"}})
	cfg.Aliases = append(cfg.Aliases, geoAlias())
	cfg.Rules = append(cfg.Rules,
		model.Rule{ID: "not-svc-tcp", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{PortAlias: "svc", NotPorts: true}},
		model.Rule{ID: "not-svc-both", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCPUDP,
			Destination: model.Endpoint{PortAlias: "svc", NotPorts: true}},
		model.Rule{ID: "reject-not-svc", Enabled: true, Zone: "wan", Action: model.ActionReject, Protocol: model.ProtocolTCPUDP,
			Destination: model.Endpoint{PortAlias: "svc", NotPorts: true}},
		model.Rule{ID: "reject-not-geo", Enabled: true, Zone: "wan", Action: model.ActionReject, Protocol: model.ProtocolAny,
			Source: model.Endpoint{Alias: "geo", NotAddresses: true}})
	got := renderGated(t, cfg, nil)
	gate := "meta mark @alias_svc_ready "
	tcp := linesWith(got, `"id:not-svc-tcp"`)
	allGated(t, tcp, gate, "tcp")
	if !strings.Contains(tcp[0], "tcp dport != @alias_svc_ports") {
		t.Errorf("tcp: %s", tcp[0])
	}
	both := linesWith(got, `"id:not-svc-both"`)
	allGated(t, both, gate, "tcp+udp")
	if !strings.Contains(both[0], "th dport != @alias_svc_ports") {
		t.Errorf("tcp+udp: %s", both[0])
	}
	for id, gate := range map[string]string{"reject-not-svc": gate, "reject-not-geo": gateGeo} {
		rej := linesWith(got, `"id:`+id+`"`)
		if len(rej) < 2 {
			t.Fatalf("%s should be written in halves: %q", id, rej)
		}
		allGated(t, rej, gate, id)
	}
}

func TestOneGatePerAliasARuleInverts(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/proxy.json")
	cfg.Aliases = append(cfg.Aliases, geoAlias(),
		model.Alias{Name: "asn", Type: model.AliasHosts, Entries: []string{"https://example.invalid/asn.txt"}})
	cfg.Rules = append(cfg.Rules,
		model.Rule{ID: "both-ends", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolAny,
			Source: model.Endpoint{Alias: "geo", NotAddresses: true}, Destination: model.Endpoint{Alias: "geo", NotAddresses: true}},
		model.Rule{ID: "two-aliases", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolAny,
			Source: model.Endpoint{Alias: "geo", NotAddresses: true}, Destination: model.Endpoint{Alias: "asn", NotAddresses: true}})
	got := renderGated(t, cfg, nil)
	for _, l := range linesWith(got, `"id:both-ends"`) {
		if strings.Count(l, "@alias_geo_ready") != 1 {
			t.Errorf("one alias at both ends should be gated once: %s", l)
		}
	}
	allGated(t, linesWith(got, `"id:two-aliases"`), "meta mark @alias_geo_ready meta mark @alias_asn_ready ", "two aliases")
}

func TestARulesLimitAndLogLinesAreGated(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/proxy.json")
	cfg.Aliases = append(cfg.Aliases, geoAlias())
	cfg.Rules = append(cfg.Rules,
		model.Rule{ID: "limited", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Source: model.Endpoint{Alias: "geo", NotAddresses: true}, Limit: &model.RateLimit{Rate: 10, PerSource: true}},
		model.Rule{ID: "logged", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP, Log: true,
			Source: model.Endpoint{Alias: "geo", NotAddresses: true}})
	got := renderGated(t, cfg, nil)
	allGated(t, linesWith(got, `"limit:limited"`), gateGeo, "the limit line")
	allGated(t, linesWith(got, `"id:limited"`), gateGeo, "the limited rule")
	allGated(t, linesWith(got, `"id:log:logged"`), gateGeo, "the sampled log")
	allGated(t, linesWith(got, `"id:logged"`), gateGeo, "the logged rule")
}

func TestAProxyAccessLineIsGated(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/proxy.json")
	if !cfg.ProxyEnabled() {
		t.Fatal("the fixture has the proxy off")
	}
	cfg.Aliases = append(cfg.Aliases, geoAlias())
	cfg.Services.Proxy.Access = append(cfg.Services.Proxy.Access, model.ProxyAccess{ID: "pa-geo", Enabled: true, Zone: "wan",
		Ports: []string{model.ProxyPortHTTPS}, Source: model.Endpoint{Alias: "geo", NotAddresses: true}, Action: model.ActionDrop})
	got := renderGated(t, cfg, nil)
	allGated(t, linesWith(got, `"proxy:pa-geo"`), gateGeo, "the access line")
}

// A rule that routes what is not in a list through a gateway keeps marking
// while the list is unknown, so its traffic never leaves by the default
// route unmarked. Its filter line and the lines that stand in its way are
// gated like any other.
func TestPolicyRoutingMarksWhileTheListIsUnknown(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/policy.json")
	cfg.Aliases = append(cfg.Aliases, geoAlias())
	var rules []model.Rule
	for _, r := range cfg.Rules {
		switch r.ID {
		case "lan-default":
			r.Destination = model.Endpoint{Alias: "geo", NotAddresses: true}
			rules = append(rules,
				model.Rule{ID: "lan-direct", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny,
					Destination: model.Endpoint{Alias: "geo", NotAddresses: true}, Source: model.Endpoint{Addresses: []string{"192.0.2.7"}}})
		case "guest-out-parked":
			r.Destination = model.Endpoint{Alias: "geo", NotAddresses: true}
		}
		rules = append(rules, r)
	}
	cfg.Rules = rules
	got := renderGated(t, cfg, nil)
	noneGated(t, linesWith(got, `"policy:lan-default"`), "the marking line")
	allGated(t, linesWith(got, `"id:lan-default"`), gateGeo, "the filter line")
	allGated(t, linesWith(got, `"no-policy:lan-direct"`), gateGeo, "a no-policy line with no gateway")
	allGated(t, linesWith(got, `"no-policy:guest-out-parked"`), gateGeo, "a no-policy line with its gateway off")
}

func TestOnlyAnInvertedFetchedAliasIsGated(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/proxy.json")
	cfg.Aliases = append(cfg.Aliases, geoAlias(),
		model.Alias{Name: "office", Type: model.AliasHosts, Entries: []string{"198.51.100.7", "https://example.invalid/office.txt"}},
		model.Alias{Name: "written", Type: model.AliasHosts, Entries: []string{"198.51.100.9"}})
	cfg.Rules = append(cfg.Rules,
		model.Rule{ID: "in-geo", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Source: model.Endpoint{Alias: "geo"}},
		model.Rule{ID: "not-office", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Source: model.Endpoint{Alias: "office", NotAddresses: true}},
		model.Rule{ID: "not-written", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Source: model.Endpoint{Alias: "written", NotAddresses: true}})
	got := renderGated(t, cfg, nil)
	noneGated(t, linesWith(got, `"id:in-geo"`), "a use that does not invert")
	allGated(t, linesWith(got, `"id:not-office"`), "meta mark @alias_office_ready ", "written entries beside a URL")
	noneGated(t, linesWith(got, `"id:not-written"`), "a hand-written alias")
	if strings.Contains(got, "alias_written_ready") {
		t.Errorf("a hand-written alias has a gate:\n%s", got)
	}
}

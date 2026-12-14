package rulecheck

import (
	"slices"
	"testing"

	"ostiole/internal/model"
)

func shadowedPairs(rep Report) [][2]string {
	var out [][2]string
	for _, f := range rep.Findings {
		if f.Code == CodeShadowed && len(f.Items) == 2 {
			out = append(out, [2]string{f.Items[0].ID, f.Items[1].ID})
		}
	}
	return out
}

func reviewPair(t *testing.T, setup func(*model.Config), a, b model.Rule) Report {
	t.Helper()
	cfg := base()
	if setup != nil {
		setup(cfg)
	}
	a.ID, b.ID = "a", "b"
	if a.Zone == "" {
		a.Zone = "lan"
	}
	if b.Zone == "" {
		b.Zone = "lan"
	}
	if a.Action == "" {
		a.Action = model.ActionAccept
	}
	if b.Action == "" {
		b.Action = model.ActionDrop
	}
	if a.Protocol == "" {
		a.Protocol = model.ProtocolAny
	}
	if b.Protocol == "" {
		b.Protocol = model.ProtocolAny
	}
	a.Enabled, b.Enabled = true, true
	cfg.Rules = []model.Rule{a, b}
	rep, err := Review(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	return rep
}

func TestShadowProofAddressesAndFamilies(t *testing.T) {
	t.Parallel()
	aliases := func(cfg *model.Config) {
		cfg.Aliases = []model.Alias{
			hostsAlias("z4", "0.0.0.0/0"),
			hostsAlias("z6", "::/0"),
			hostsAlias("both_z", "0.0.0.0/0", "::/0"),
			hostsAlias("net4", "192.0.2.0/24"),
			hostsAlias("host4", "192.0.2.7"),
			hostsAlias("net6", "2001:db8::/32"),
			hostsAlias("empty_hosts"),
			{Name: "fetched_hosts", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/a.txt"}},
			{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"de"}},
			{Name: "asns", Type: model.AliasASN, Entries: []string{"AS64500"}},
			hostsAlias("mapped_alias", "::ffff:192.0.2.1"),
			hostsAlias("zoned_alias", "fe80::1%eth0"),
		}
		cfg.Aliases[6].Entries = []string{}
	}

	for _, tc := range []struct {
		name        string
		a, b        model.Rule
		wantShadow  bool
		wantSkipped string
	}{
		{
			name: "0.0.0.0/0 does not shadow IPv6",
			a:    model.Rule{Source: model.Endpoint{Addresses: []string{"0.0.0.0/0"}}},
			b:    model.Rule{Source: model.Endpoint{Addresses: []string{"2001:db8::/32"}}},
		},
		{
			name: "0.0.0.0/0 does not shadow open source",
			a:    model.Rule{Source: model.Endpoint{Addresses: []string{"0.0.0.0/0"}}},
			b:    model.Rule{},
		},
		{
			name: "0.0.0.0/0 does not shadow dual-stack list",
			a:    model.Rule{Source: model.Endpoint{Addresses: []string{"0.0.0.0/0"}}},
			b:    model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.7", "2001:db8::7"}}},
		},
		{
			name: "::/0 does not shadow IPv4",
			a:    model.Rule{Source: model.Endpoint{Addresses: []string{"::/0"}}},
			b:    model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.0/24"}}},
		},
		{
			name: "::/0 does not shadow open source",
			a:    model.Rule{Source: model.Endpoint{Addresses: []string{"::/0"}}},
			b:    model.Rule{},
		},
		{
			name: "::/0 does not shadow dual-stack list",
			a:    model.Rule{Source: model.Endpoint{Addresses: []string{"::/0"}}},
			b:    model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.7", "2001:db8::7"}}},
		},
		{
			name: "0.0.0.0/0 inside an alias does not shadow open source",
			a:    model.Rule{Source: model.Endpoint{Alias: "z4"}},
			b:    model.Rule{},
		},
		{
			name: "::/0 inside an alias does not shadow IPv4",
			a:    model.Rule{Source: model.Endpoint{Alias: "z6"}},
			b:    model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.7"}}},
		},
		{
			name: "both /0s together still do not shadow an open B",
			a:    model.Rule{Source: model.Endpoint{Addresses: []string{"0.0.0.0/0", "::/0"}}},
			b:    model.Rule{},
		},
		{
			name: "both /0s in an alias still do not shadow an open B",
			a:    model.Rule{Source: model.Endpoint{Alias: "both_z"}},
			b:    model.Rule{},
		},
		{
			name: "literal A does not shadow B with no addresses",
			a:    model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.0/24"}}},
			b:    model.Rule{},
		},
		{
			name:       "v4 prefix covers v4 host when B is live in v4 only",
			a:          model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.0/24"}}},
			b:          model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.7"}}, Destination: model.Endpoint{Addresses: []string{"198.51.100.0/24"}}},
			wantShadow: true,
		},
		{
			name:       "literal alias covers narrower literal alias",
			a:          model.Rule{Source: model.Endpoint{Alias: "net4"}},
			b:          model.Rule{Source: model.Endpoint{Alias: "host4"}},
			wantShadow: true,
		},
		{
			name: "no union of A prefixes is worked out",
			a:    model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.0/25", "192.0.2.128/25"}}},
			b:    model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.0/24"}}},
		},
		{
			name:        "IPv4-mapped address in A against v4 in B is not judged",
			a:           model.Rule{Source: model.Endpoint{Addresses: []string{"::ffff:192.0.2.1"}}},
			b:           model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.1"}}},
			wantSkipped: SkipUnreadableAddr,
		},
		{
			name:        "IPv4-mapped address in B against v4 CIDR in A is not judged",
			a:           model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.0/24"}}},
			b:           model.Rule{Source: model.Endpoint{Addresses: []string{"::ffff:192.0.2.1"}}},
			wantSkipped: SkipUnreadableAddr,
		},
		{
			name:        "IPv4-mapped address in alias is not judged",
			a:           model.Rule{Source: model.Endpoint{Alias: "mapped_alias"}},
			b:           model.Rule{Source: model.Endpoint{Alias: "mapped_alias"}},
			wantSkipped: SkipUnreadableAddr,
		},
		{
			name:        "zoned address in rule is not judged even when identical",
			a:           model.Rule{Source: model.Endpoint{Addresses: []string{"fe80::1%eth0"}}},
			b:           model.Rule{Source: model.Endpoint{Addresses: []string{"fe80::1%eth0"}}},
			wantSkipped: SkipUnreadableAddr,
		},
		{
			name:        "zoned address in hosts alias is not judged even when identical",
			a:           model.Rule{Source: model.Endpoint{Alias: "zoned_alias"}},
			b:           model.Rule{Source: model.Endpoint{Alias: "zoned_alias"}},
			wantSkipped: SkipUnreadableAddr,
		},
		{
			name:        "cross-family A (v4 src, v6 dst) is not judged",
			a:           model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.1"}}, Destination: model.Endpoint{Addresses: []string{"2001:db8::1"}}},
			b:           model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.1"}}},
			wantSkipped: SkipMatchesNothing,
		},
		{
			name:        "cross-family B (v4 src, v6 dst) is not judged",
			a:           model.Rule{},
			b:           model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.1"}}, Destination: model.Endpoint{Addresses: []string{"2001:db8::1"}}},
			wantSkipped: SkipMatchesNothing,
		},
		{
			name:       "self on both with same not=false passes",
			a:          model.Rule{Destination: model.Endpoint{Self: true}},
			b:          model.Rule{Destination: model.Endpoint{Self: true}},
			wantShadow: true,
		},
		{
			name:       "self on both with same not=true passes",
			a:          model.Rule{Destination: model.Endpoint{Self: true, NotAddresses: true}},
			b:          model.Rule{Destination: model.Endpoint{Self: true, NotAddresses: true}},
			wantShadow: true,
		},
		{
			name: "self on both with different not flags does not shadow",
			a:    model.Rule{Destination: model.Endpoint{Self: true}},
			b:    model.Rule{Destination: model.Endpoint{Self: true, NotAddresses: true}},
		},
		{
			name: "self on B only does not shadow even with open A",
			a:    model.Rule{},
			b:    model.Rule{Destination: model.Endpoint{Self: true}},
		},
		{
			name: "self on A only does not shadow",
			a:    model.Rule{Destination: model.Endpoint{Self: true}},
			b:    model.Rule{},
		},
		{
			name:        "empty written hosts alias matches nothing",
			a:           model.Rule{},
			b:           model.Rule{Source: model.Endpoint{Alias: "empty_hosts"}},
			wantSkipped: SkipMatchesNothing,
		},
		{
			name: "inverted empty hosts alias is opaque, never open for A",
			a:    model.Rule{Source: model.Endpoint{Alias: "empty_hosts", NotAddresses: true}},
			b:    model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.7"}}},
		},
		{
			name:       "inverted empty hosts alias passes as the same",
			a:          model.Rule{Source: model.Endpoint{Alias: "empty_hosts", NotAddresses: true}},
			b:          model.Rule{Source: model.Endpoint{Alias: "empty_hosts", NotAddresses: true}},
			wantShadow: true,
		},
		{
			name:       "same geoip alias passes as the same and is judged",
			a:          model.Rule{Source: model.Endpoint{Alias: "countries"}},
			b:          model.Rule{Source: model.Endpoint{Alias: "countries"}},
			wantShadow: true,
		},
		{
			name:       "same asn alias passes as the same and is judged",
			a:          model.Rule{Source: model.Endpoint{Alias: "asns"}},
			b:          model.Rule{Source: model.Endpoint{Alias: "asns"}},
			wantShadow: true,
		},
		{
			name: "geoip alias on A does not shadow literal B",
			a:    model.Rule{Source: model.Endpoint{Alias: "countries"}},
			b:    model.Rule{Source: model.Endpoint{Addresses: []string{"192.0.2.7"}}},
		},
		{
			name:       "same fetched hosts alias passes as the same",
			a:          model.Rule{Source: model.Endpoint{Alias: "fetched_hosts"}},
			b:          model.Rule{Source: model.Endpoint{Alias: "fetched_hosts"}},
			wantShadow: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := reviewPair(t, aliases, tc.a, tc.b)
			got := len(shadowedPairs(rep)) > 0
			if got != tc.wantShadow {
				t.Errorf("shadowed = %v, want %v (findings=%+v, notJudged=%v)", got, tc.wantShadow, rep.Findings, rep.NotJudged)
			}
			if tc.wantSkipped != "" && rep.NotJudged[tc.wantSkipped] == 0 {
				t.Errorf("notJudged = %v, want %q > 0", rep.NotJudged, tc.wantSkipped)
			}
		})
	}
}

func TestShadowProofPortsProtocolsAndSkips(t *testing.T) {
	t.Parallel()
	setup := func(cfg *model.Config) {
		cfg.Aliases = []model.Alias{
			portsAlias("web", "80", "443", "8000-8100"),
			{Name: "empty_ports", Type: model.AliasPorts, Entries: []string{}},
			{Name: "fetched_ports", Type: model.AliasPorts, Entries: []string{"https://lists.example.com/p.txt"}},
			{Name: "bad_ports", Type: model.AliasPorts, Entries: []string{"not-a-port"}},
			hostsAlias("some_hosts", "192.0.2.1"),
		}
		cfg.Schedules = []model.Schedule{{Name: "work", Start: "09:00", End: "17:00"}}
		cfg.Gateways = []model.Gateway{{Name: "gw1", Enabled: true, Interface: "eth0"}}
		cfg.Interfaces = append(cfg.Interfaces, model.Interface{
			Name: "wg0", Enabled: true, Zone: "lan",
			WireGuard: &model.WireGuard{
				Peers: []model.WireGuardPeer{
					{Name: "laptop", Enabled: true, AllowedIPs: []string{"198.51.100.2/32"}},
					{Name: "empty", Enabled: true},
				},
			},
		})
	}

	for _, tc := range []struct {
		name        string
		a, b        model.Rule
		wantShadow  bool
		wantSkipped string
	}{
		{
			name:       "ports alias of literal ranges resolves",
			a:          model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "web"}},
			b:          model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"443", "8050-8060"}}},
			wantShadow: true,
		},
		{
			name: "B with no ports is never inside A with 1-65535",
			a:    model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"1-65535"}}},
			b:    model.Rule{Protocol: model.ProtocolTCP},
		},
		{
			name: "fetched ports alias does not resolve",
			a:    model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "fetched_ports"}},
			b:    model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"80"}}},
		},
		{
			name:       "same fetched ports alias passes",
			a:          model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "fetched_ports"}},
			b:          model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "fetched_ports"}},
			wantShadow: true,
		},
		{
			name:        "empty written ports alias matches nothing",
			a:           model.Rule{Protocol: model.ProtocolTCP},
			b:           model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "empty_ports"}},
			wantSkipped: SkipMatchesNothing,
		},
		{
			name: "inverted empty written ports alias is opaque, not any",
			a:    model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "empty_ports", NotPorts: true}},
			b:    model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"80"}}},
		},
		{
			name:       "same inverted empty written ports alias passes",
			a:          model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "empty_ports", NotPorts: true}},
			b:          model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "empty_ports", NotPorts: true}},
			wantShadow: true,
		},
		{
			name:       "tcp+udp covers tcp",
			a:          model.Rule{Protocol: model.ProtocolTCPUDP},
			b:          model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"443"}}},
			wantShadow: true,
		},
		{
			name: "tcp+udp does not cover icmp",
			a:    model.Rule{Protocol: model.ProtocolTCPUDP},
			b:    model.Rule{Protocol: model.ProtocolICMP},
		},
		{
			name: "schedule on A prevents shadowing",
			a:    model.Rule{Schedule: "work"},
			b:    model.Rule{},
		},
		{
			name:       "schedule on B is still shadowed",
			a:          model.Rule{},
			b:          model.Rule{Schedule: "work"},
			wantShadow: true,
		},
		{
			name: "limit on A prevents shadowing",
			a:    model.Rule{Limit: &model.RateLimit{Rate: 10}},
			b:    model.Rule{},
		},
		{
			name:        "DestZone with no enabled interfaces matches nothing",
			a:           model.Rule{DestZone: "ops"},
			b:           model.Rule{DestZone: "ops"},
			wantSkipped: SkipMatchesNothing,
		},
		{
			name:       "same DestZone with enabled interfaces shadows",
			a:          model.Rule{DestZone: "wan"},
			b:          model.Rule{DestZone: "wan"},
			wantShadow: true,
		},
		{
			name: "different DestZone does not shadow",
			a:    model.Rule{DestZone: "wan"},
			b:    model.Rule{},
		},
		{
			name:        "rule naming a WireGuard peer is not judged",
			a:           model.Rule{Source: model.Endpoint{Peer: "wg0/laptop"}},
			b:           model.Rule{Source: model.Endpoint{Peer: "wg0/laptop"}},
			wantSkipped: SkipPeer,
		},
		{
			name:        "peer with no addresses matches nothing",
			a:           model.Rule{Source: model.Endpoint{Peer: "wg0/empty"}},
			b:           model.Rule{},
			wantSkipped: SkipMatchesNothing,
		},
		{
			name:        "gone peer matches nothing",
			a:           model.Rule{Source: model.Endpoint{Peer: "wg0/gone"}},
			b:           model.Rule{},
			wantSkipped: SkipMatchesNothing,
		},
		{
			name:        "rule with gateway is not judged",
			a:           model.Rule{Gateway: "gw1"},
			b:           model.Rule{},
			wantSkipped: SkipGateway,
		},
		{
			name:        "unreadable literal port is skipped as unreadable_ports",
			a:           model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"not-a-port"}}},
			b:           model.Rule{Protocol: model.ProtocolTCP},
			wantSkipped: SkipUnreadablePorts,
		},
		{
			name:        "ports alias with unreadable entry is skipped as unreadable_ports",
			a:           model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "bad_ports"}},
			b:           model.Rule{Protocol: model.ProtocolTCP},
			wantSkipped: SkipUnreadablePorts,
		},
		{
			name:        "missing ports alias is skipped as unreadable_ports",
			a:           model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "missing_ports"}},
			b:           model.Rule{Protocol: model.ProtocolTCP},
			wantSkipped: SkipUnreadablePorts,
		},
		{
			name:        "wrong-type alias in PortAlias is skipped as unreadable_ports",
			a:           model.Rule{Protocol: model.ProtocolTCP, Destination: model.Endpoint{PortAlias: "some_hosts"}},
			b:           model.Rule{Protocol: model.ProtocolTCP},
			wantSkipped: SkipUnreadablePorts,
		},
		{
			name:        "missing address alias is skipped as unreadable_address",
			a:           model.Rule{Source: model.Endpoint{Alias: "missing_hosts"}},
			b:           model.Rule{},
			wantSkipped: SkipUnreadableAddr,
		},
		{
			name:        "wrong-type alias in Alias is skipped as unreadable_address",
			a:           model.Rule{Source: model.Endpoint{Alias: "web"}},
			b:           model.Rule{},
			wantSkipped: SkipUnreadableAddr,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := reviewPair(t, setup, tc.a, tc.b)
			got := len(shadowedPairs(rep)) > 0
			if got != tc.wantShadow {
				t.Errorf("shadowed = %v, want %v (findings=%+v, notJudged=%v)", got, tc.wantShadow, rep.Findings, rep.NotJudged)
			}
			if tc.wantSkipped != "" && rep.NotJudged[tc.wantSkipped] == 0 {
				t.Errorf("notJudged = %v, want %q > 0", rep.NotJudged, tc.wantSkipped)
			}
		})
	}
}

func TestShadowDisabledRuleNotJudged(t *testing.T) {
	t.Parallel()
	cfg := base()
	a := rule("a", "lan", model.ActionAccept, model.ProtocolAny)
	a.Enabled = false
	b := rule("b", "lan", model.ActionDrop, model.ProtocolAny)
	cfg.Rules = []model.Rule{a, b}
	rep, err := Review(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if len(shadowedPairs(rep)) != 0 {
		t.Errorf("disabled rule shadowed another: %+v", rep.Findings)
	}
	if rep.NotJudged[SkipDisabled] != 1 {
		t.Errorf("notJudged[disabled] = %d, want 1", rep.NotJudged[SkipDisabled])
	}
}

func TestShadowReasonOverriddenVsRepeats(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.Rules = []model.Rule{
		rule("a", "lan", model.ActionAccept, model.ProtocolTCP),
		rule("b", "lan", model.ActionAccept, model.ProtocolTCP),
		rule("c", "lan", model.ActionDrop, model.ProtocolTCP),
	}
	rep, err := Review(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	find := func(id string) *ReviewFinding {
		for i := range rep.Findings {
			f := &rep.Findings[i]
			if f.Code == CodeShadowed && len(f.Items) > 0 && f.Items[0].ID == id {
				return f
			}
		}
		return nil
	}
	fb := find("b")
	if fb == nil || fb.Reason != ReasonRepeats || fb.Level != LevelNote {
		t.Fatalf("b finding = %+v, want shadowed/repeats/note", fb)
	}
	if !slices.Equal(fb.Actions, []ReviewAction{{Action: ActionRemove, Kind: KindRule, ID: "b"}}) {
		t.Errorf("b actions = %+v, want remove only", fb.Actions)
	}
	fc := find("c")
	if fc == nil || fc.Reason != ReasonOverridden || fc.Level != LevelWarning {
		t.Fatalf("c finding = %+v, want shadowed/overridden/warning", fc)
	}
	if len(fc.Items) != 2 || fc.Items[1].ID != "a" {
		t.Errorf("c items = %+v, want [c, a]", fc.Items)
	}
}

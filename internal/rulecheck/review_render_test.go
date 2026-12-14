package rulecheck

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"ostiole/internal/model"
)

// Drift guard for the shadowing proof (§8.1, §13): each "matches nothing" case
// renders no nft rule (a skipped comment at most), an inverted empty address
// alias renders with no address match, 0.0.0.0/0 renders an ip rule only, and
// ::ffff:192.0.2.1 renders an ip6 rule.
func TestReviewDriftGuardAgainstRenderer(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.Aliases = []model.Alias{
		{Name: "empty_hosts", Type: model.AliasHosts, Entries: []string{}},
		{Name: "empty_ports", Type: model.AliasPorts, Entries: []string{}},
	}
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name: "wg0", Enabled: true, Zone: "lan",
		IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"},
		IPv6: model.IPv6{Mode: model.AddrNone},
		WireGuard: &model.WireGuard{
			PrivateKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
			Peers: []model.WireGuardPeer{
				{
					Name:       "laptop",
					Enabled:    true,
					PublicKey:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
					AllowedIPs: []string{"198.51.100.2/32"},
				},
			},
		},
	})

	emptyPorts := rule("empty-ports", "lan", model.ActionAccept, model.ProtocolTCP)
	emptyPorts.Destination = model.Endpoint{PortAlias: "empty_ports"}

	emptyHosts := rule("empty-hosts", "lan", model.ActionAccept, model.ProtocolAny)
	emptyHosts.Source = model.Endpoint{Alias: "empty_hosts"}

	peerRule := rule("peer-rule", "lan", model.ActionAccept, model.ProtocolAny)
	peerRule.Source = model.Endpoint{Peer: "wg0/laptop"}

	emptyDestZone := rule("empty-destzone", "lan", model.ActionAccept, model.ProtocolAny)
	emptyDestZone.DestZone = "ops"

	crossFamily := rule("cross-family", "lan", model.ActionAccept, model.ProtocolAny)
	crossFamily.Source = model.Endpoint{Addresses: []string{"192.0.2.1"}}
	crossFamily.Destination = model.Endpoint{Addresses: []string{"2001:db8::1"}}

	invEmptyHosts := rule("inv-empty-hosts", "lan", model.ActionAccept, model.ProtocolAny)
	invEmptyHosts.Source = model.Endpoint{Alias: "empty_hosts", NotAddresses: true}

	v4Zero := rule("v4-zero", "lan", model.ActionAccept, model.ProtocolAny)
	v4Zero.Source = model.Endpoint{Addresses: []string{"0.0.0.0/0"}}

	mapped := rule("v4-mapped", "lan", model.ActionAccept, model.ProtocolAny)
	mapped.Source = model.Endpoint{Addresses: []string{"::ffff:192.0.2.1"}}

	cfg.Rules = []model.Rule{
		emptyPorts, emptyHosts, peerRule, emptyDestZone, crossFamily,
		invEmptyHosts, v4Zero, mapped,
	}

	// Each "matches nothing" case writes no nft rule and is marked skipped.
	for _, id := range []string{"empty-ports", "empty-hosts", "empty-destzone", "cross-family"} {
		lines, skipped := ruleLines(t, cfg, id)
		if len(lines) != 0 || !skipped {
			t.Errorf("%s: lines = %q, skipped = %v, want no nft rule and skipped comment", id, lines, skipped)
		}
	}

	// Inverted empty hosts alias writes one rule with no address match.
	lines, _ := ruleLines(t, cfg, "inv-empty-hosts")
	if len(lines) != 1 || strings.Contains(lines[0], "saddr") || strings.Contains(lines[0], "nfproto") {
		t.Errorf("inv-empty-hosts: lines = %q, want one rule with no address match", lines)
	}

	// 0.0.0.0/0 writes an ip rule only (never ip6).
	lines, _ = ruleLines(t, cfg, "v4-zero")
	if len(lines) != 1 || !strings.Contains(lines[0], "ip saddr 0.0.0.0/0") || strings.Contains(lines[0], "ip6") {
		t.Errorf("v4-zero: lines = %q, want one ip rule only", lines)
	}

	// ::ffff:192.0.2.1 writes an ip6 rule.
	lines, _ = ruleLines(t, cfg, "v4-mapped")
	if len(lines) != 1 || !strings.Contains(lines[0], "ip6 saddr") {
		t.Errorf("v4-mapped: lines = %q, want one ip6 rule", lines)
	}

	// Review agrees on the not-judged counts: 4 matches_nothing, 1 peer, 1 unreadable_address.
	rep, err := Review(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if rep.NotJudged[SkipMatchesNothing] != 4 {
		t.Errorf("notJudged[matches_nothing] = %d, want 4 (all: %v)", rep.NotJudged[SkipMatchesNothing], rep.NotJudged)
	}
	if rep.NotJudged[SkipPeer] != 1 {
		t.Errorf("notJudged[peer] = %d, want 1 (all: %v)", rep.NotJudged[SkipPeer], rep.NotJudged)
	}
	if rep.NotJudged[SkipUnreadableAddr] != 1 {
		t.Errorf("notJudged[unreadable_address] = %d, want 1 (all: %v)", rep.NotJudged[SkipUnreadableAddr], rep.NotJudged)
	}
}

package rulecheck

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
)

func actionNames(actions []ReviewAction) []string {
	out := make([]string, len(actions))
	for i, a := range actions {
		out[i] = a.Action
	}
	return out
}

func TestReviewLevelsAndActions(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.Aliases = []model.Alias{
		{Name: "empty_hosts", Type: model.AliasHosts, Entries: []string{}},
		hostsAlias("dual_hosts", "192.0.2.0/24", "2001:db8::/32"),
		{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"de"}},
		{Name: "asns", Type: model.AliasASN, Entries: []string{"AS64500"}},
		{Name: "fetched", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/list.txt"}},
	}
	wgWAN := model.Interface{
		Name: "wg0", Enabled: true, Zone: "wan",
		IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"},
		IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:2::1/64"},
		WireGuard: &model.WireGuard{
			PrivateKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
			Peers: []model.WireGuardPeer{
				{
					Name:       "dual",
					Enabled:    true,
					PublicKey:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
					AllowedIPs: []string{"198.51.100.2/32", "2001:db8:2::2/128"},
				},
			},
		},
	}
	cfg.Interfaces = append(cfg.Interfaces, wgWAN)

	// WAN accepts: inverted empty hosts (warning), zoned source (warning),
	// geoip (note), asn (note), fetched (note), wide (one wan_open/wide warning).
	wanInvEmpty := rule("wan-inv-empty", "wan", model.ActionAccept, model.ProtocolTCP)
	wanInvEmpty.Source = model.Endpoint{Alias: "empty_hosts", NotAddresses: true}
	wanInvEmpty.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}

	wanZoned := rule("wan-zoned", "wan", model.ActionAccept, model.ProtocolTCP)
	wanZoned.Source = model.Endpoint{Addresses: []string{"fe80::1%eth0"}}
	wanZoned.Destination = model.Endpoint{Addresses: []string{"2001:db8::80"}, Ports: []string{"443"}}

	wanGeo := rule("wan-geo", "wan", model.ActionAccept, model.ProtocolTCP)
	wanGeo.Source = model.Endpoint{Alias: "countries"}
	wanGeo.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}

	wanASN := rule("wan-asn", "wan", model.ActionAccept, model.ProtocolTCP)
	wanASN.Source = model.Endpoint{Alias: "asns"}
	wanASN.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}

	wanFetched := rule("wan-fetched", "wan", model.ActionAccept, model.ProtocolTCP)
	wanFetched.Source = model.Endpoint{Alias: "fetched"}
	wanFetched.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}

	wanInvGeo := rule("wan-inv-geo", "wan", model.ActionAccept, model.ProtocolTCP)
	wanInvGeo.Source = model.Endpoint{Alias: "countries", NotAddresses: true}
	wanInvGeo.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}

	wanInvASN := rule("wan-inv-asn", "wan", model.ActionAccept, model.ProtocolTCP)
	wanInvASN.Source = model.Endpoint{Alias: "asns", NotAddresses: true}
	wanInvASN.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}

	wanInvFetched := rule("wan-inv-fetched", "wan", model.ActionAccept, model.ProtocolTCP)
	wanInvFetched.Source = model.Endpoint{Alias: "fetched", NotAddresses: true}
	wanInvFetched.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}

	wanInvWritten := rule("wan-inv-written", "wan", model.ActionAccept, model.ProtocolTCP)
	wanInvWritten.Source = model.Endpoint{Addresses: []string{"192.0.2.0/24", "2001:db8::/32"}, NotAddresses: true}
	wanInvWritten.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}

	wanInvHosts := rule("wan-inv-hosts", "wan", model.ActionAccept, model.ProtocolTCP)
	wanInvHosts.Source = model.Endpoint{Alias: "dual_hosts", NotAddresses: true}
	wanInvHosts.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}

	wanInvPeer := rule("wan-inv-peer", "wan", model.ActionAccept, model.ProtocolTCP)
	wanInvPeer.Source = model.Endpoint{Peer: "wg0/dual", NotAddresses: true}
	wanInvPeer.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}

	wanWide := rule("wan-wide", "wan", model.ActionAccept, model.ProtocolAny)

	// Wide rule with DestZone is neither wide nor any_to_any.
	lanOut := rule("lan-out", "lan", model.ActionAccept, model.ProtocolAny)
	lanOut.DestZone = "wan"

	// Wide rule in internal zone is a note, sorted last.
	lanWide := rule("lan-wide", "lan", model.ActionAccept, model.ProtocolAny)

	// Overridden drop under an accept: remove, edit, move_above.
	// One covers management ports (warn: may_lock_out), one does not (no warn).
	// Uses the router's LAN address rather than Self, because §8.1 requires
	// Self on both rules or on neither for shadowing.
	dropMgmt := rule("drop-mgmt", "lan", model.ActionDrop, model.ProtocolTCP)
	dropMgmt.Destination = model.Endpoint{Addresses: []string{"192.0.2.1"}, Ports: []string{"22"}}

	dropOther := rule("drop-other", "lan", model.ActionDrop, model.ProtocolTCP)
	dropOther.Destination = model.Endpoint{Addresses: []string{"198.51.100.80"}, Ports: []string{"8080"}}

	// Overridden accept under a drop: remove and edit only, NO move_above.
	opsDrop := rule("ops-drop", "ops", model.ActionDrop, model.ProtocolTCP)
	opsAccept := rule("ops-accept", "ops", model.ActionAccept, model.ProtocolTCP)
	opsAccept.Destination = model.Endpoint{Addresses: []string{"198.51.100.90"}, Ports: []string{"80"}}

	cfg.Rules = []model.Rule{
		wanInvEmpty, wanZoned, wanGeo, wanASN, wanFetched, wanInvGeo, wanInvASN, wanInvFetched, wanInvWritten, wanInvHosts, wanInvPeer, wanWide,
		lanOut, lanWide, dropMgmt, dropOther,
		opsDrop, opsAccept,
	}
	cfg.NAT.PortForwards = []model.PortForward{
		{ID: "pf1", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"443"}, Target: "192.0.2.80"},
	}
	cfg.NAT.OneToOne = []model.OneToOneNAT{
		{ID: "oto1", Enabled: true, Zone: "wan", External: "203.0.113.10", Internal: "192.0.2.90"},
	}
	cfg.Services.UPnP.Enabled = true

	rep, err := Review(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}

	byCodeAndID := func(code, id string) *ReviewFinding {
		for i := range rep.Findings {
			f := &rep.Findings[i]
			if f.Code != code {
				continue
			}
			if id == "" && len(f.Items) == 0 {
				return f
			}
			if len(f.Items) > 0 && f.Items[0].ID == id {
				return f
			}
		}
		return nil
	}

	if f := byCodeAndID(CodeWANOpen, "wan-inv-empty"); f == nil || f.Level != LevelWarning {
		t.Errorf("wan-inv-empty = %+v, want wan_open warning", f)
	}
	if f := byCodeAndID(CodeWANOpen, "wan-zoned"); f == nil || f.Level != LevelWarning {
		t.Errorf("wan-zoned = %+v, want wan_open warning", f)
	}
	if f := byCodeAndID(CodeWANOpen, "wan-geo"); f == nil || f.Level != LevelNote || f.Reason != ReasonLimited {
		t.Errorf("wan-geo = %+v, want wan_open/limited note", f)
	}
	if f := byCodeAndID(CodeWANOpen, "wan-asn"); f == nil || f.Level != LevelNote || f.Reason != ReasonLimited {
		t.Errorf("wan-asn = %+v, want wan_open/limited note", f)
	}
	if f := byCodeAndID(CodeWANOpen, "wan-fetched"); f == nil || f.Level != LevelNote || f.Reason != ReasonLimited {
		t.Errorf("wan-fetched = %+v, want wan_open/limited note", f)
	}
	for _, id := range []string{"wan-inv-geo", "wan-inv-asn", "wan-inv-fetched", "wan-inv-written", "wan-inv-hosts", "wan-inv-peer"} {
		if f := byCodeAndID(CodeWANOpen, id); f == nil || f.Level != LevelWarning || f.Reason != ReasonAnySource {
			t.Errorf("%s = %+v, want wan_open/any_source warning", id, f)
		}
	}
	if f := byCodeAndID(CodeWANOpen, "wan-wide"); f == nil || f.Level != LevelWarning || f.Reason != ReasonWide {
		t.Errorf("wan-wide = %+v, want wan_open/wide warning", f)
	}
	if f := byCodeAndID(CodeWide, "wan-wide"); f != nil {
		t.Errorf("wan-wide reported twice as wide: %+v", f)
	}

	// Standalone draft with wg0 in zone wan and wan-inv-peer passes Validate.
	peerCfg := base()
	peerCfg.Interfaces = append(peerCfg.Interfaces, wgWAN)
	peerCfg.Rules = []model.Rule{wanInvPeer}
	if err := peerCfg.Validate(); err != nil {
		t.Fatalf("wan-inv-peer draft Validate: %v", err)
	}
	peerRep, err := Review(t.Context(), peerCfg)
	if err != nil {
		t.Fatalf("wan-inv-peer Review: %v", err)
	}
	if len(peerRep.Findings) != 1 || peerRep.Findings[0].Code != CodeWANOpen || peerRep.Findings[0].Reason != ReasonAnySource || peerRep.Findings[0].Level != LevelWarning {
		t.Errorf("wan-inv-peer standalone findings = %+v, want one wan_open/any_source warning", peerRep.Findings)
	}
	if f := byCodeAndID(CodeWide, "lan-out"); f != nil {
		t.Errorf("rule with DestZone flagged wide: %+v", f)
	}
	if CheckRule(cfg, InConfig(cfg), &lanOut).AnyToAny {
		t.Errorf("rule with DestZone flagged AnyToAny")
	}

	// Overridden drop covering management ports: move_above carries warn: may_lock_out.
	fMgmt := byCodeAndID(CodeShadowed, "drop-mgmt")
	if fMgmt == nil || fMgmt.Reason != ReasonOverridden || fMgmt.Level != LevelWarning {
		t.Fatalf("drop-mgmt = %+v, want shadowed/overridden warning", fMgmt)
	}
	if !slices.Equal(actionNames(fMgmt.Actions), []string{ActionRemove, ActionEdit, ActionMoveAbove}) {
		t.Errorf("drop-mgmt actions = %+v, want remove, edit, move_above", fMgmt.Actions)
	}
	moveMgmt := fMgmt.Actions[2]
	if moveMgmt.ID != "drop-mgmt" || moveMgmt.Above != "lan-wide" || moveMgmt.Warn != CodeMayLockOut {
		t.Errorf("drop-mgmt move_above = %+v, want id=drop-mgmt above=lan-wide warn=may_lock_out", moveMgmt)
	}

	// Overridden drop NOT covering management ports: move_above carries no warn.
	fOther := byCodeAndID(CodeShadowed, "drop-other")
	if fOther == nil || !slices.Equal(actionNames(fOther.Actions), []string{ActionRemove, ActionEdit, ActionMoveAbove}) {
		t.Fatalf("drop-other = %+v, want remove, edit, move_above", fOther)
	}
	if fOther.Actions[2].Warn != "" {
		t.Errorf("drop-other move_above warn = %q, want empty", fOther.Actions[2].Warn)
	}

	// Overridden accept under drop: remove and edit ONLY, no move_above.
	fAcc := byCodeAndID(CodeShadowed, "ops-accept")
	if fAcc == nil || fAcc.Reason != ReasonOverridden {
		t.Fatalf("ops-accept = %+v, want shadowed/overridden", fAcc)
	}
	if !slices.Equal(actionNames(fAcc.Actions), []string{ActionRemove, ActionEdit}) {
		t.Errorf("ops-accept actions = %+v, want remove and edit only (no move_above)", fAcc.Actions)
	}

	// Port forward, 1:1 NAT, UPnP each emit wan_open warning with edit action.
	if f := byCodeAndID(CodeWANOpen, "pf1"); f == nil || f.Level != LevelWarning ||
		!slices.Equal(f.Actions, []ReviewAction{{Action: ActionEdit, Kind: KindPortForward, ID: "pf1"}}) {
		t.Errorf("pf1 = %+v", f)
	}
	if f := byCodeAndID(CodeWANOpen, "oto1"); f == nil || f.Level != LevelWarning ||
		!slices.Equal(f.Actions, []ReviewAction{{Action: ActionEdit, Kind: KindOneToOne, ID: "oto1"}}) {
		t.Errorf("oto1 = %+v", f)
	}
	if f := byCodeAndID(CodeWANOpen, ""); f == nil || f.Level != LevelWarning || f.Reason != ReasonUPnP ||
		!slices.Equal(f.Actions, []ReviewAction{{Action: ActionEdit, Kind: KindUPnP, ID: ""}}) {
		t.Errorf("upnp = %+v", f)
	}

	// Ordering: all warnings before all notes, and internal wide note is LAST (J4).
	seenNote := false
	for _, f := range rep.Findings {
		if f.Level == LevelNote {
			seenNote = true
		} else if seenNote {
			t.Errorf("warning %+v appeared after a note", f)
		}
	}
	last := rep.Findings[len(rep.Findings)-1]
	if last.Code != CodeWide || last.Level != LevelNote || len(last.Items) != 1 || last.Items[0].ID != "lan-wide" {
		t.Errorf("last finding = %+v, want internal wide note for lan-wide", last)
	}
}

func TestReviewTextContainsOnlyIDsAndNames(t *testing.T) {
	t.Parallel()
	const (
		descMarker = "MARKER_DESC_SECRET"
		addrMarker = "198.51.100.77"
		portMarker = "54321"
		urlSecret  = "MARKER_URL_TOKEN"
	)
	cfg := base()
	cfg.Aliases = []model.Alias{
		{Name: "feed", Type: model.AliasHosts, Entries: []string{"https://user:" + urlSecret + "@lists.example.net/l.txt?k=" + urlSecret}},
	}
	a := rule("r1", "wan", model.ActionAccept, model.ProtocolTCP)
	a.Description = descMarker
	a.Source = model.Endpoint{Alias: "feed"}
	a.Destination = model.Endpoint{Addresses: []string{addrMarker}, Ports: []string{portMarker}}

	b := rule("r2", "wan", model.ActionDrop, model.ProtocolTCP)
	b.Description = descMarker
	b.Source = model.Endpoint{Alias: "feed"}
	b.Destination = model.Endpoint{Addresses: []string{addrMarker}, Ports: []string{portMarker}}

	c := rule("r3", "lan", model.ActionAccept, model.ProtocolAny)
	c.Description = descMarker

	cfg.Rules = []model.Rule{a, b, c}
	cfg.NAT.PortForwards = []model.PortForward{
		{ID: "pf1", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{portMarker}, Target: addrMarker, Description: descMarker},
	}
	cfg.NAT.OneToOne = []model.OneToOneNAT{
		{ID: "oto1", Enabled: true, Zone: "wan", External: "203.0.113.5", Internal: addrMarker, Description: descMarker},
	}
	cfg.Services.UPnP.Enabled = true

	rep, err := Review(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("expected findings")
	}
	for _, f := range rep.Findings {
		for _, marker := range []string{descMarker, addrMarker, portMarker, urlSecret} {
			if strings.Contains(f.Text, marker) {
				t.Errorf("finding %s text leaked %q: %q", f.Code, marker, f.Text)
			}
		}
	}
}

func TestReviewCapsFindingsAtMaxFindingsWarningsFirst(t *testing.T) {
	t.Parallel()
	cfg := base()
	// 150 internal wide notes + 100 WAN open warnings = 250 findings -> capped at 200,
	// with all 100 warnings kept ahead of the notes.
	for i := range 150 {
		r := rule(fmt.Sprintf("lan-%03d", i), "lan", model.ActionAccept, model.ProtocolAny)
		cfg.Rules = append(cfg.Rules, r)
	}
	for i := range 100 {
		r := rule(fmt.Sprintf("wan-%03d", i), "wan", model.ActionAccept, model.ProtocolTCP)
		r.Destination = model.Endpoint{Addresses: []string{fmt.Sprintf("192.0.2.%d", (i%200)+1)}, Ports: []string{fmt.Sprintf("%d", 1000+i)}}
		cfg.Rules = append(cfg.Rules, r)
	}
	rep, err := Review(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if len(rep.Findings) != MaxFindings {
		t.Fatalf("len(findings) = %d, want %d", len(rep.Findings), MaxFindings)
	}
	warnings := 0
	for _, f := range rep.Findings {
		if f.Level == LevelWarning {
			warnings++
		}
	}
	if warnings != 100 {
		t.Errorf("warnings = %d, want all 100 preserved", warnings)
	}
}

func TestReviewPairBudget(t *testing.T) {
	t.Parallel()
	cfg := base()
	// 210 distinct rules in one zone need 210*209/2 = 21945 pairs > MaxRulePairs (20000).
	for i := range 210 {
		r := rule(fmt.Sprintf("r-%03d", i), "lan", model.ActionAccept, model.ProtocolTCP)
		r.Destination = model.Endpoint{Addresses: []string{"198.51.100.10"}, Ports: []string{fmt.Sprintf("%d", 1000+i)}}
		cfg.Rules = append(cfg.Rules, r)
	}
	rep, err := Review(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if !rep.PairBudgetExhausted {
		t.Error("PairBudgetExhausted = false, want true")
	}
	if rep.NotJudged[SkipPairBudget] == 0 {
		t.Errorf("notJudged[%q] = 0, want > 0", SkipPairBudget)
	}
}

func TestReviewOverriddenDropWarnMatchesCoversManagement(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.Aliases = []model.Alias{
		hostsAlias("router_ip", "192.0.2.1"),
		hostsAlias("other_ip", "198.51.100.80"),
		portsAlias("ssh_port", "22"),
		portsAlias("other_port", "8080"),
	}
	all := rule("lan-all", "lan", model.ActionAccept, model.ProtocolAny)
	drops := []model.Rule{
		{ID: "drop-alias-mgmt-1", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Alias: "router_ip", PortAlias: "ssh_port"}},
		{ID: "drop-alias-mgmt-2", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Alias: "router_ip", PortAlias: "ssh_port"}},
		{ID: "drop-alias-udp", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolUDP,
			Destination: model.Endpoint{Alias: "router_ip", PortAlias: "ssh_port"}},
		{ID: "drop-alias-other", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Alias: "other_ip", PortAlias: "ssh_port"}},
		{ID: "drop-alias-port", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Alias: "router_ip", PortAlias: "other_port"}},
		{ID: "drop-inline-mgmt", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{"192.0.2.1"}, Ports: []string{"8443"}}},
		{ID: "drop-inline-other", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{"198.51.100.80"}, Ports: []string{"443"}}},
	}
	cfg.Rules = append([]model.Rule{all}, drops...)

	rep, err := Review(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	lookup := InConfig(cfg)
	ruleByID := make(map[string]*model.Rule, len(cfg.Rules))
	for i := range cfg.Rules {
		ruleByID[cfg.Rules[i].ID] = &cfg.Rules[i]
	}
	checked := 0
	for _, f := range rep.Findings {
		if f.Code != CodeShadowed || f.Reason != ReasonOverridden {
			continue
		}
		r := ruleByID[f.Items[0].ID]
		want := ""
		if CoversManagement(cfg, lookup, r) {
			want = CodeMayLockOut
		}
		var got string
		for _, act := range f.Actions {
			if act.Action == ActionMoveAbove {
				got = act.Warn
			}
		}
		if got != want {
			t.Errorf("%s: move_above warn = %q, want %q", r.ID, got, want)
		}
		checked++
	}
	if checked != len(drops) {
		t.Fatalf("checked %d overridden drops, want %d", checked, len(drops))
	}
}

func TestAnyEndpointCompiledMatchesAnyEndpoint(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.Aliases = []model.Alias{
		hostsAlias("v4_only", "192.0.2.0/24"),
		hostsAlias("v6_only", "2001:db8::/32"),
		hostsAlias("dual", "192.0.2.1", "2001:db8::1"),
		hostsAlias("z4", "0.0.0.0/0", "192.0.2.1"),
		hostsAlias("z6", "::/0"),
		hostsAlias("z_both", "0.0.0.0/0", "::/0"),
		{Name: "empty_hosts", Type: model.AliasHosts, Entries: []string{}},
		hostsAlias("mapped", "::ffff:192.0.2.1"),
		hostsAlias("unreadable_z4", "::ffff:192.0.2.1", "0.0.0.0/0"),
		hostsAlias("unreadable_z6", "fe80::1%eth0", "::/0"),
		hostsAlias("spaced_z4", " 0.0.0.0/0 ", " 192.0.2.1 "),
		hostsAlias("spaced_v6", " 2001:db8::1 "),
		hostsAlias("unmasked_z4", "192.0.2.5/0"),
		hostsAlias("unmasked_z6", "2001:db8::5/0"),
		{Name: "fetched", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/a.txt"}},
		{Name: "fetched_z4", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/a.txt", "0.0.0.0/0"}},
		{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"de"}},
		{Name: "asns", Type: model.AliasASN, Entries: []string{"AS64500"}},
		portsAlias("web", "80", "443"),
	}
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name: "wg0", Enabled: true, Zone: "lan",
		WireGuard: &model.WireGuard{
			Peers: []model.WireGuardPeer{
				{Name: "open_v4", Enabled: true, AllowedIPs: []string{"0.0.0.0/0"}},
				{Name: "open_v6", Enabled: true, AllowedIPs: []string{"::/0"}},
				{Name: "narrow", Enabled: true, AllowedIPs: []string{"198.51.100.2/32"}},
				{Name: "dual", Enabled: true, AllowedIPs: []string{"198.51.100.3/32", "2001:db8:2::3/128"}},
				{Name: "theirs", Enabled: true, AllowedIPs: []string{"0.0.0.0/0"}, Theirs: []model.NetMap{{Network: "198.51.100.0/24", As: "203.0.113.0/24"}}},
				{Name: "empty", Enabled: true},
				{Name: "bad", Enabled: true, AllowedIPs: []string{"not-an-ip"}},
			},
		},
	})

	pool := []string{
		"192.0.2.1",
		"192.0.2.0/24",
		"0.0.0.0/0",
		"192.0.2.5/0",
		" 0.0.0.0/0 ",
		" 192.0.2.2 ",
		"2001:db8::1",
		"2001:db8::/32",
		"::/0",
		"2001:db8::5/0",
		" ::/0 ",
		"::ffff:192.0.2.1",
		"fe80::1%eth0",
		"not-an-ip",
		"https://lists.example.com/a.txt",
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 30 {
		n := rng.IntN(5)
		entries := make([]string, n)
		for j := range n {
			entries[j] = pool[rng.IntN(len(pool))]
		}
		cfg.Aliases = append(cfg.Aliases, model.Alias{
			Name:    fmt.Sprintf("gen_%02d", i),
			Type:    model.AliasHosts,
			Entries: entries,
		})
	}

	aliases := compileAliases(cfg)
	lookup := InConfig(cfg)

	endpoints := []model.Endpoint{
		{},
		{Self: true},
		{Self: true, NotAddresses: true},
		{Addresses: []string{"192.0.2.0/24"}},
		{Addresses: []string{"192.0.2.0/24"}, NotAddresses: true},
		{Addresses: []string{"0.0.0.0/0"}},
		{Addresses: []string{"::/0"}},
		{Addresses: []string{" 0.0.0.0/0 "}},
		{Addresses: []string{"192.0.2.5/0"}},
		{Addresses: []string{"2001:db8::5/0"}},
		{Addresses: []string{"not-an-ip"}, NotAddresses: true},
		{Peer: "wg0/open_v4"},
		{Peer: "wg0/open_v6"},
		{Peer: "wg0/narrow", NotAddresses: true},
		{Peer: "wg0/dual", NotAddresses: true},
		{Peer: "wg0/theirs"},
		{Peer: "wg0/empty"},
		{Peer: "wg0/bad", NotAddresses: true},
		{Peer: "wg0/missing"},
		{Alias: "missing"},
		{Alias: "missing", NotAddresses: true},
	}
	for _, a := range cfg.Aliases {
		endpoints = append(endpoints,
			model.Endpoint{Alias: a.Name},
			model.Endpoint{Alias: a.Name, NotAddresses: true},
		)
	}
	peerNames := []string{"wg0/open_v4", "wg0/open_v6", "wg0/narrow", "wg0/dual", "wg0/theirs", "wg0/empty", "wg0/bad", "wg0/missing"}
	for range 500 {
		var e model.Endpoint
		e.NotAddresses = rng.IntN(2) == 0
		switch rng.IntN(5) {
		case 0:
			// Empty endpoint.
		case 1:
			e.Self = true
		case 2:
			if rng.IntN(10) == 0 {
				e.Alias = "missing"
			} else {
				e.Alias = cfg.Aliases[rng.IntN(len(cfg.Aliases))].Name
			}
		case 3:
			e.Peer = peerNames[rng.IntN(len(peerNames))]
		case 4:
			n := rng.IntN(5)
			addrs := make([]string, n)
			for j := range n {
				addrs[j] = pool[rng.IntN(len(pool))]
			}
			e.Addresses = addrs
		}
		endpoints = append(endpoints, e)
	}
	for _, e := range endpoints {
		w4, w6 := AnyEndpoint(cfg, lookup, e)
		g4, g6 := anyEndpointCompiled(cfg, aliases, e)
		if g4 != w4 || g6 != w6 {
			t.Errorf("endpoint %+v: anyEndpointCompiled = (%v, %v), want (%v, %v)", e, g4, g6, w4, w6)
		}
	}
}

func TestCoversManagementCompiledMatchesCoversManagement(t *testing.T) {
	t.Parallel()
	cfg := router()
	cfg.Aliases = []model.Alias{
		hostsAlias("router_v4", "192.0.2.1"),
		hostsAlias("router_v6", "2001:db8::1"),
		hostsAlias("router_net", "192.0.2.0/24"),
		hostsAlias("other_v4", "198.51.100.7"),
		hostsAlias("z4", "0.0.0.0/0"),
		{Name: "empty_hosts", Type: model.AliasHosts, Entries: []string{}},
		{Name: "fetched_hosts", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/a.txt"}},
		{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"de"}},
		{Name: "asns", Type: model.AliasASN, Entries: []string{"AS64500"}},
		portsAlias("mgmt_ports", "22", "9443"),
		portsAlias("ssh_only", "20-30"),
		portsAlias("web_only", "9000-9999"),
		portsAlias("other_ports", "80", "443"),
		{Name: "empty_ports", Type: model.AliasPorts, Entries: []string{}},
		{Name: "nil_ports", Type: model.AliasPorts},
		{Name: "fetched_ports", Type: model.AliasPorts, Entries: []string{"https://lists.example.com/p.txt"}},
		{Name: "bad_ports_with_ssh", Type: model.AliasPorts, Entries: []string{"bogus", "22"}},
		{Name: "bad_ports_with_custom", Type: model.AliasPorts, Entries: []string{"bogus", "8443"}},
		{Name: "bad_ports_only", Type: model.AliasPorts, Entries: []string{"bogus"}},
	}
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name: "wg0", Enabled: true, Zone: "lan",
		WireGuard: &model.WireGuard{
			Peers: []model.WireGuardPeer{
				{Name: "open_v4", Enabled: true, AllowedIPs: []string{"0.0.0.0/0"}},
				{Name: "narrow", Enabled: true, AllowedIPs: []string{"198.51.100.2/32"}},
			},
		},
	})

	addrPool := []string{
		"192.0.2.1",
		"2001:db8::1",
		"2001:db8::1%eth1",
		"192.0.2.0/24",
		"198.51.100.7",
		"0.0.0.0/0",
		"::/0",
		"::ffff:192.0.2.1",
		"not-an-ip",
		"https://lists.example.com/a.txt",
	}
	portPool := []string{
		"22",
		"9443",
		"20-30",
		"9000-9500",
		"2222",
		"8443",
		"2200-2250",
		"8400-8500",
		"80",
		"443",
		"8000-8100",
		"bogus",
		"https://lists.example.com/p.txt",
	}
	rng := rand.New(rand.NewPCG(3, 4))
	for i := range 20 {
		n := rng.IntN(5)
		entries := make([]string, n)
		for j := range n {
			entries[j] = addrPool[rng.IntN(len(addrPool))]
		}
		cfg.Aliases = append(cfg.Aliases, model.Alias{
			Name:    fmt.Sprintf("gen_h_%02d", i),
			Type:    model.AliasHosts,
			Entries: entries,
		})
	}
	for i := range 20 {
		var entries []string
		if rng.IntN(6) != 0 {
			n := rng.IntN(5)
			entries = make([]string, n)
			for j := range n {
				entries[j] = portPool[rng.IntN(len(portPool))]
			}
		}
		cfg.Aliases = append(cfg.Aliases, model.Alias{
			Name:    fmt.Sprintf("gen_p_%02d", i),
			Type:    model.AliasPorts,
			Entries: entries,
		})
	}

	lookup := InConfig(cfg)
	protos := []model.Protocol{model.ProtocolAny, model.ProtocolTCP, model.ProtocolUDP, model.ProtocolTCPUDP, model.ProtocolICMP}
	destZones := []string{"", "wan"}
	peers := []string{"wg0/open_v4", "wg0/narrow", "wg0/missing"}
	mgmtPool := []model.Management{
		{WebPort: model.DefaultWebPort, SSHPort: model.DefaultSSHPort},
		{WebPort: 8443, SSHPort: 2222},
		{WebPort: 0, SSHPort: 0},
		{WebPort: 8443, SSHPort: 0},
		{WebPort: 0, SSHPort: 2222},
	}

	for _, mgmt := range mgmtPool {
		cfg.System.Management = mgmt
		aliases := compileAliases(cfg)
		for _, pa := range []string{"bad_ports_with_ssh", "bad_ports_with_custom", "bad_ports_only"} {
			for _, notPorts := range []bool{false, true} {
				r := model.Rule{
					Zone:        "lan",
					Action:      model.ActionDrop,
					Protocol:    model.ProtocolTCP,
					Destination: model.Endpoint{Self: true, PortAlias: pa, NotPorts: notPorts},
				}
				if got, want := coversManagementCompiled(cfg, aliases, &r), CoversManagement(cfg, lookup, &r); got != want {
					t.Errorf("mgmt %+v rule %+v: coversManagementCompiled = %v, want %v", mgmt, r, got, want)
				}
			}
		}
		for range 200 {
			var d model.Endpoint
			d.NotAddresses = rng.IntN(2) == 0
			d.NotPorts = rng.IntN(2) == 0
			switch rng.IntN(5) {
			case 0:
			case 1:
				d.Self = true
			case 2:
				if rng.IntN(10) == 0 {
					d.Alias = "missing"
				} else {
					d.Alias = cfg.Aliases[rng.IntN(len(cfg.Aliases))].Name
				}
			case 3:
				d.Peer = peers[rng.IntN(len(peers))]
			case 4:
				n := rng.IntN(4)
				d.Addresses = make([]string, n)
				for j := range n {
					d.Addresses[j] = addrPool[rng.IntN(len(addrPool))]
				}
			}
			switch rng.IntN(3) {
			case 0:
			case 1:
				if rng.IntN(10) == 0 {
					d.PortAlias = "missing"
				} else {
					d.PortAlias = cfg.Aliases[rng.IntN(len(cfg.Aliases))].Name
				}
			case 2:
				n := rng.IntN(4)
				d.Ports = make([]string, n)
				for j := range n {
					d.Ports[j] = portPool[rng.IntN(len(portPool))]
				}
			}
			r := model.Rule{
				Zone:        "lan",
				DestZone:    destZones[rng.IntN(len(destZones))],
				Action:      model.ActionDrop,
				Protocol:    protos[rng.IntN(len(protos))],
				Destination: d,
			}
			want := CoversManagement(cfg, lookup, &r)
			got := coversManagementCompiled(cfg, aliases, &r)
			if got != want {
				t.Errorf("mgmt %+v rule %+v: coversManagementCompiled = %v, want %v", mgmt, r, got, want)
			}
		}
	}
}

func timeBound() time.Duration {
	if raceEnabled {
		return 10 * time.Second
	}
	return time.Second
}

func benchmarkIPs(n int) []string {
	out := make([]string, n)
	for i := range n {
		out[i] = fmt.Sprintf("198.18.%d.%d/32", i/256, i%256)
	}
	return out
}

func TestReviewLargeAliasesShadowBounded(t *testing.T) {
	t.Parallel()
	const n = 20000
	shared := benchmarkIPs(n - 1)
	aEntries := append(slices.Clone(shared), "198.19.0.1/32")
	bEntries := append(slices.Clone(shared), "198.19.0.2/32")

	for _, tc := range []struct {
		name       string
		rangePorts bool
	}{
		{name: "shared ports", rangePorts: false},
		{name: "overlapping ports memoised", rangePorts: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := base()
			cfg.Aliases = []model.Alias{
				{Name: "a", Type: model.AliasHosts, Entries: aEntries},
				{Name: "b", Type: model.AliasHosts, Entries: bEntries},
			}
			for i := range 200 {
				r := rule(fmt.Sprintf("r-%03d", i), "lan", model.ActionAccept, model.ProtocolTCP)
				if tc.rangePorts {
					if i < 100 {
						r.Source = model.Endpoint{Alias: "a"}
						r.Destination = model.Endpoint{Ports: []string{"1000-2000"}}
					} else {
						r.Source = model.Endpoint{Alias: "b"}
						r.Destination = model.Endpoint{Ports: []string{fmt.Sprintf("%d", 1000+i)}}
					}
				} else {
					if i%2 == 0 {
						r.Source = model.Endpoint{Alias: "a"}
					} else {
						r.Action = model.ActionDrop
						r.Source = model.Endpoint{Alias: "b"}
					}
					r.Destination = model.Endpoint{Ports: []string{"443"}}
				}
				cfg.Rules = append(cfg.Rules, r)
			}
			start := time.Now()
			rep, err := Review(t.Context(), cfg)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("Review: %v", err)
			}
			t.Logf("%s: Review took %s (findings=%d)", tc.name, elapsed, len(rep.Findings))
			if limit := timeBound(); elapsed >= limit {
				t.Fatalf("Review took %s, want < %s", elapsed, limit)
			}
		})
	}
}

func TestReviewLiteralIPv6WorkBounded(t *testing.T) {
	t.Parallel()
	cfg := base()
	for i := range 201 {
		addrs := make([]string, 0, 252)
		addrs = append(addrs, "2000::/3")
		for j := range 250 {
			addrs = append(addrs, fmt.Sprintf("2001:db8:%x::%x/128", i+1, j+1))
		}
		addrs = append(addrs, fmt.Sprintf("4000::%x/128", i+1))
		r := rule(fmt.Sprintf("v6-%03d", i), "lan", model.ActionAccept, model.ProtocolAny)
		r.Source = model.Endpoint{Addresses: addrs}
		cfg.Rules = append(cfg.Rules, r)
	}
	start := time.Now()
	rep, err := Review(t.Context(), cfg)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	t.Logf("201 literal IPv6 rules: Review took %s (exhausted=%v, notJudged=%v)", elapsed, rep.PairBudgetExhausted, rep.NotJudged)
	if limit := timeBound(); elapsed >= limit {
		t.Fatalf("Review took %s, want < %s", elapsed, limit)
	}
	complete := !rep.PairBudgetExhausted && rep.NotJudged[SkipPairBudget] == 0
	exhausted := rep.PairBudgetExhausted && rep.NotJudged[SkipPairBudget] > 0
	if !complete && !exhausted {
		t.Fatalf("report must be complete or explicitly marked exhausted: PairBudgetExhausted=%v, notJudged=%v", rep.PairBudgetExhausted, rep.NotJudged)
	}
}

func TestReviewOverriddenDropsWarnBounded(t *testing.T) {
	t.Parallel()
	t.Run("hosts alias distinct ports", func(t *testing.T) {
		t.Parallel()
		cfg := base()
		cfg.Aliases = []model.Alias{
			{Name: "big", Type: model.AliasHosts, Entries: benchmarkIPs(42000)},
		}
		cfg.Rules = append(cfg.Rules, rule("allow-all", "lan", model.ActionAccept, model.ProtocolAny))
		for i := range 200 {
			r := rule(fmt.Sprintf("drop-%04d", i), "lan", model.ActionDrop, model.ProtocolTCP)
			r.Destination = model.Endpoint{Alias: "big", Ports: []string{fmt.Sprintf("%d", 1000+i)}}
			cfg.Rules = append(cfg.Rules, r)
		}
		start := time.Now()
		rep, err := Review(t.Context(), cfg)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Review: %v", err)
		}
		t.Logf("42k hosts alias x 200 distinct-port drops: Review took %s (findings=%d)", elapsed, len(rep.Findings))
		if limit := timeBound(); elapsed >= limit {
			t.Fatalf("Review took %s, want < %s", elapsed, limit)
		}
		if len(rep.Findings) != MaxFindings {
			t.Errorf("findings = %d, want %d", len(rep.Findings), MaxFindings)
		}
	})

	t.Run("ports alias distinct addresses", func(t *testing.T) {
		t.Parallel()
		cfg := base()
		bigPorts := make([]string, 120000)
		for i := range bigPorts {
			bigPorts[i] = fmt.Sprintf("%d", 10000+(i%50000))
		}
		cfg.Aliases = []model.Alias{
			{Name: "bigp", Type: model.AliasPorts, Entries: bigPorts},
		}
		cfg.Rules = append(cfg.Rules, rule("allow-all", "lan", model.ActionAccept, model.ProtocolAny))
		for i := range 200 {
			r := rule(fmt.Sprintf("drop-%04d", i), "lan", model.ActionDrop, model.ProtocolTCP)
			r.Destination = model.Endpoint{
				Addresses: []string{"192.0.2.1", fmt.Sprintf("198.51.100.%d", (i%250)+1)},
				PortAlias: "bigp",
			}
			cfg.Rules = append(cfg.Rules, r)
		}
		start := time.Now()
		rep, err := Review(t.Context(), cfg)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Review: %v", err)
		}
		t.Logf("120k ports alias x 200 router-dest drops: Review took %s (findings=%d)", elapsed, len(rep.Findings))
		if limit := timeBound(); elapsed >= limit {
			t.Fatalf("Review took %s, want < %s", elapsed, limit)
		}
		if len(rep.Findings) != MaxFindings {
			t.Errorf("findings = %d, want %d", len(rep.Findings), MaxFindings)
		}
		for _, f := range rep.Findings {
			for _, a := range f.Actions {
				if a.Warn != "" {
					t.Fatalf("unexpected warn %q on %+v", a.Warn, f)
				}
			}
		}
	})
}

func TestReviewLargeAliasAcceptsBounded(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.Aliases = []model.Alias{
		{Name: "big", Type: model.AliasHosts, Entries: benchmarkIPs(40000)},
	}
	for i := range 4000 {
		r := rule(fmt.Sprintf("wan-%04d", i), "wan", model.ActionAccept, model.ProtocolTCP)
		r.Source = model.Endpoint{Alias: "big"}
		r.Destination = model.Endpoint{Alias: "big", Ports: []string{fmt.Sprintf("%d", 1000+(i%50000))}}
		cfg.Rules = append(cfg.Rules, r)
	}
	start := time.Now()
	rep, err := Review(t.Context(), cfg)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	t.Logf("40k alias x 4000 WAN accepts: Review took %s (findings=%d)", elapsed, len(rep.Findings))
	if limit := timeBound(); elapsed >= limit {
		t.Fatalf("Review took %s, want < %s", elapsed, limit)
	}
	if len(rep.Findings) != MaxFindings {
		t.Errorf("findings = %d, want %d", len(rep.Findings), MaxFindings)
	}
}

func TestReviewLargePeerAcceptsBounded(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name: "wg0", Enabled: true, Zone: "lan",
		IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"},
		IPv6: model.IPv6{Mode: model.AddrNone},
		WireGuard: &model.WireGuard{
			PrivateKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
			Peers: []model.WireGuardPeer{
				{
					Name:       "p",
					Enabled:    true,
					PublicKey:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
					AllowedIPs: benchmarkIPs(30000),
				},
			},
		},
	})
	for i := range 4000 {
		r := rule(fmt.Sprintf("lan-%04d", i), "lan", model.ActionAccept, model.ProtocolTCP)
		r.Source = model.Endpoint{Peer: "wg0/p"}
		r.Destination = model.Endpoint{Ports: []string{"443"}}
		cfg.Rules = append(cfg.Rules, r)
	}
	// Validate is skipped here because validator.endpoint currently calls
	// WireGuardPeer.TakesDefaultRoute per rule (~3s on this shape).
	start := time.Now()
	rep, err := Review(t.Context(), cfg)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	t.Logf("30k peer allowedIPs x 4000 LAN accepts: Review took %s (notJudged=%v)", elapsed, rep.NotJudged)
	if limit := timeBound(); elapsed >= limit {
		t.Fatalf("Review took %s, want < %s", elapsed, limit)
	}
	if rep.NotJudged[SkipPeer] != 4000 {
		t.Errorf("notJudged[peer] = %d, want 4000", rep.NotJudged[SkipPeer])
	}
}

func TestReviewCancelledContextStopsEarly(t *testing.T) {
	t.Parallel()
	cfg := base()
	for i := range 10 {
		r := rule(fmt.Sprintf("r-%02d", i), "lan", model.ActionAccept, model.ProtocolTCP)
		r.Destination = model.Endpoint{Ports: []string{fmt.Sprintf("%d", 1000+i)}}
		cfg.Rules = append(cfg.Rules, r)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rep, err := Review(ctx, cfg)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if !rep.PairBudgetExhausted {
		t.Error("PairBudgetExhausted = false on cancelled context, want true")
	}
	if rep.NotJudged[SkipPairBudget] != 9 {
		t.Errorf("notJudged[%q] = %d, want 9", SkipPairBudget, rep.NotJudged[SkipPairBudget])
	}
}

package explain

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai/propose"
	"ostiole/internal/fwlog"
	"ostiole/internal/logring"
	"ostiole/internal/model"
)

func TestLogSubjectGolden(t *testing.T) {
	cfg, devs := fixture(t)
	v := propose.View(cfg, devs)
	entry := fwlog.Entry{
		Stamp:    logring.Stamp{Seq: 7, Time: time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)},
		Prefix:   "ostiole:r:guest-drop:drop: ",
		RuleID:   "guest-drop",
		Kind:     "rule",
		Action:   "drop",
		InIface:  "eth2",
		OutIface: "eth1",
		Family:   "ipv4",
		Proto:    "tcp",
		Src:      "192.0.2.50",
		Dst:      "192.0.2.12",
		SrcPort:  51234,
		DstPort:  631,
		TCPFlags: "SYN",
		Length:   60,
	}
	s := Log(entry, cfg, v, nil, false)
	if s.Truncated {
		t.Error("small log entry was reported as cut")
	}
	if !slices.Equal(s.Facts, []string{logFactNow}) {
		t.Errorf("facts = %q, want %q", s.Facts, []string{logFactNow})
	}
	if strings.Contains(s.Text, "ostiole:r:") || strings.Contains(s.Text, `"seq"`) || strings.Contains(s.Text, `"length"`) {
		t.Errorf("subject holds raw prefix, seq or length: %s", s.Text)
	}
	golden(t, "subject-log.golden.json", s.Text+"\n")
}

func TestLogSubjectSmallestWhenOverCap(t *testing.T) {
	cfg, devs := fixture(t)
	entry := fwlog.Entry{
		Stamp:   logring.Stamp{Seq: 12, Time: time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)},
		Prefix:  "ostiole:r:guest-drop:drop: ",
		RuleID:  "guest-drop",
		Kind:    "rule",
		Action:  "drop",
		InIface: "eth2",
		Family:  "ipv4",
		Proto:   "tcp",
		Src:     "192.0.2.50",
		Dst:     "192.0.2.12",
		DstPort: 443,
	}
	s := Log(entry, cfg, propose.View(cfg, devs), nil, true)
	if !s.Truncated {
		t.Error("overCap = true did not set Truncated")
	}
	if !slices.Equal(s.Facts, []string{logFactNow}) {
		t.Errorf("facts = %q", s.Facts)
	}
	keys := decodeSubject(t, s)
	if len(keys) != 1 || keys["entry"] == nil {
		t.Errorf("overCap subject holds %d keys (%v), want entry alone", len(keys), keys)
	}
	if strings.Contains(s.Text, "ostiole:r:") {
		t.Errorf("overCap subject holds raw prefix: %s", s.Text)
	}
}

func TestLogSubjectWorkedOutValues(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.System.Timezone = "America/New_York"
	cfg.Aliases = append(cfg.Aliases,
		model.Alias{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"de"}},
		model.Alias{Name: "asns", Type: model.AliasASN, Entries: []string{"AS64500"}},
		model.Alias{Name: "other_hosts", Type: model.AliasHosts, Entries: []string{"198.51.100.99"}},
	)
	cfg.Rules[len(cfg.Rules)-1].Source.Addresses = hosts(70)
	v := propose.View(cfg, devs)

	// Entry with no out interface, a live DHCP router address on Dst, a private
	// ULA source, a matched rule whose source list exceeds 50, and timezone conversion.
	entry := fwlog.Entry{
		Stamp:   logring.Stamp{Seq: 9, Time: time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)},
		Kind:    "rule",
		RuleID:  "guest-drop",
		Action:  "drop",
		InIface: "eth2",
		Family:  "ipv6",
		Proto:   "proto-41",
		Src:     "fd00:db8::5",
		Dst:     "203.0.113.55",
	}
	live := []netip.Prefix{netip.MustParsePrefix("203.0.113.55/24")}
	s := Log(entry, cfg, v, live, false)
	if !s.Truncated {
		t.Error("70-address matched rule did not set Truncated")
	}
	var got struct {
		Zone        string `json:"zone"`
		OutNote     string `json:"outNote"`
		LocalTime   string `json:"localTime"`
		Source      logAddrView
		Destination logAddrView
		MatchedRule propose.RuleView `json:"matchedRule"`
		LeftOut     map[string]int   `json:"left out"`
	}
	if err := json.Unmarshal([]byte(s.Text), &got); err != nil {
		t.Fatal(err)
	}
	if got.Zone != "guest" {
		t.Errorf("zone = %q, want guest", got.Zone)
	}
	if got.OutNote != "to the router itself, or not yet routed" {
		t.Errorf("outNote = %q", got.OutNote)
	}
	if got.LocalTime != "Saturday 09:30:00 EST (2026-12-12)" {
		t.Errorf("localTime = %q, want EST conversion", got.LocalTime)
	}
	if got.Source.Scope != "private" {
		t.Errorf("source scope = %q, want private", got.Source.Scope)
	}
	if got.Destination.Scope != "this router" {
		t.Errorf("destination scope = %q, want this router (from live links)", got.Destination.Scope)
	}
	wantAliases := map[string]string{"printers": "unknown", "countries": "unknown", "asns": "unknown"}
	if !reflect.DeepEqual(got.Source.Aliases, wantAliases) {
		t.Errorf("source aliases = %v, want %v", got.Source.Aliases, wantAliases)
	}
	if len(got.MatchedRule.Source.Addresses) != 50 || got.LeftOut["matchedRule.source.addresses"] != 20 {
		t.Errorf("matchedRule cap: len=%d leftOut=%v", len(got.MatchedRule.Source.Addresses), got.LeftOut)
	}
}

func TestLogSubjectMissingRuleProxyAndUnparsedFacts(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Services.Proxy = model.Proxy{
		Enabled: true,
		Access: []model.ProxyAccess{{
			ID: "office", Enabled: true, Zone: "wan", Action: model.ActionDrop,
			Ports: []string{"https"}, Description: "SECRET_PROXY_DESC",
			Source: model.Endpoint{Addresses: []string{"203.0.113.10"}},
		}},
	}
	// Put an unparsed value on the matched rule and an unparsed interface on a lease device.
	cfg.Rules[len(cfg.Rules)-1].Source.Addresses = []string{"2001:db8::1%eth0"}
	devs = append(devs, propose.Device{Name: "phone", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.60")}, Iface: "eth1/bad"})
	v := propose.View(cfg, devs)

	// Missing rule.
	missing := Log(fwlog.Entry{Kind: "rule", RuleID: "gone", Action: "drop", Family: "ipv4", Src: "192.0.2.10", Dst: "198.51.100.2"}, cfg, v, nil, false)
	if !strings.Contains(missing.Text, `"ruleNote":"the rule that matched is no longer in the configuration"`) {
		t.Errorf("missing rule subject = %s", missing.Text)
	}

	// Proxy entry sends no proxy access fields (neither description nor ruleId).
	proxy := Log(fwlog.Entry{Kind: "proxy", RuleID: "office", Action: "drop", Family: "ipv4", Src: "203.0.113.10", Dst: "192.0.2.1"}, cfg, v, nil, false)
	if !strings.Contains(proxy.Text, `"ruleNote":"matched a reverse proxy access rule; its entries are not sent"`) ||
		strings.Contains(proxy.Text, "SECRET_PROXY_DESC") ||
		strings.Contains(proxy.Text, `"ruleId"`) ||
		strings.Contains(proxy.Text, "office") {
		t.Errorf("proxy subject = %s", proxy.Text)
	}

	// Matched rule and lease device carry view rows, namedBy, and add the unread fact.
	both := Log(fwlog.Entry{Kind: "rule", RuleID: "guest-drop", Action: "drop", Family: "ipv4", Src: "192.0.2.60", Dst: "192.0.2.10"}, cfg, v, nil, false)
	wantFacts := []string{
		logFactNow,
		"2 values of this item could not be read and were not sent. The explanation does not cover them.",
	}
	if !slices.Equal(both.Facts, wantFacts) {
		t.Errorf("facts = %q, want %q", both.Facts, wantFacts)
	}
	if !strings.Contains(both.Text, `"namedBy":"device"`) || !strings.Contains(both.Text, `"namedBy":"admin"`) {
		t.Errorf("expected both device and admin namedBy in %s", both.Text)
	}

	// Alias map caps at 50 entries and records overflow.
	for i := range 60 {
		cfg.Aliases = append(cfg.Aliases, model.Alias{Name: fmt.Sprintf("geo_%02d", i), Type: model.AliasGeoIP, Entries: []string{"de"}})
	}
	many := Log(fwlog.Entry{Kind: "zone-drop", Zone: "wan", Action: "drop", Family: "ipv4", Src: "192.0.2.12", Dst: "198.51.100.2"}, cfg, v, nil, false)
	if !many.Truncated || !strings.Contains(many.Text, `"source.aliases":`) || !strings.Contains(many.Text, `"printers":"in"`) {
		t.Errorf("many aliases subject = %s (truncated=%v)", many.Text, many.Truncated)
	}

	// Disabled incoming interface does not supply a zone.
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "eth9", Enabled: false, Zone: "lan"})
	disabled := Log(fwlog.Entry{Kind: "block-private", Action: "drop", InIface: "eth9", Family: "ipv4", Src: "10.0.0.5", Dst: "192.0.2.1"}, cfg, v, nil, false)
	if strings.Contains(disabled.Text, `"zone":`) {
		t.Errorf("disabled interface supplied zone in %s", disabled.Text)
	}
}

func TestLogAddrScope(t *testing.T) {
	cfg, _ := fixture(t)
	live := []netip.Prefix{
		netip.MustParsePrefix("203.0.113.55/24"),
		netip.MustParsePrefix("198.51.100.1/31"),
	}
	routerIPs, broadcasts := routerAddrsAndBroadcasts(cfg, live)
	// Also test precedence when a router/link list includes a loopback or link-local IP.
	routerIPs[netip.MustParseAddr("127.0.0.1")] = true
	routerIPs[netip.MustParseAddr("fe80::1")] = true

	for _, tc := range []struct {
		addr string
		want string
	}{
		{"0.0.0.0", "unspecified"},
		{"::", "unspecified"},
		{"255.255.255.255", "broadcast"},
		{"192.0.2.255", "broadcast"},   // directed broadcast of configured eth1 (192.0.2.1/24)
		{"203.0.113.255", "broadcast"}, // directed broadcast of live 203.0.113.55/24
		{"198.51.100.1", "this router"},
		{"198.51.100.0", "public"}, // /31 is point-to-point, not broadcast
		{"224.0.0.251", "multicast"},
		{"239.255.255.250", "multicast"},
		{"ff02::1", "multicast"},
		{"ff05::2", "multicast"},
		{"127.0.0.1", "loopback"},
		{"::1", "loopback"},
		{"169.254.1.1", "link-local"},
		{"fe80::1", "link-local"},
		{"192.0.2.1", "this router"},
		{"203.0.113.55", "this router"},
		{"10.0.0.5", "private"},
		{"100.64.0.5", "shared"},
		{"100.127.255.254", "shared"},
		{"fd00:db8::5", "private"},
		{"198.51.100.20", "public"},
		{"2001:db8:9::5", "public"},
		{"::ffff:10.0.0.5", "ipv4-mapped"},
		{"::ffff:192.0.2.1", "ipv4-mapped"},
		{"::ffff:0.0.0.0", "ipv4-mapped"},
		{"::ffff:127.0.0.1", "ipv4-mapped"},
	} {
		got := addrScope(netip.MustParseAddr(tc.addr), routerIPs, broadcasts)
		if got != tc.want {
			t.Errorf("addrScope(%s) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

func TestLogSubjectIPv4MappedMatchesNoDeviceOrAlias(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Aliases = append(cfg.Aliases,
		model.Alias{Name: "lanhosts", Type: model.AliasHosts, Entries: []string{"10.0.0.0/24"}},
		model.Alias{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"de"}},
	)
	devs = append(devs, propose.Device{
		Name:  "tablet",
		MAC:   "02:00:00:00:00:05",
		Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.5")},
		Iface: "eth1",
	})
	v := propose.View(cfg, devs)

	// Forged IPv6 block-impossible packet arriving on WAN with an IPv4-mapped
	// source must not unmap to the household device or any alias.
	entry := fwlog.Entry{
		Stamp:   logring.Stamp{Seq: 41, Time: time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)},
		Kind:    "block-impossible",
		Action:  "drop",
		InIface: "eth0",
		Family:  "ipv6",
		Proto:   "tcp",
		Src:     "::ffff:10.0.0.5",
		Dst:     "2001:db8::1",
		DstPort: 443,
	}
	s := Log(entry, cfg, v, nil, false)
	var got struct {
		Source *logAddrView `json:"source"`
	}
	if err := json.Unmarshal([]byte(s.Text), &got); err != nil {
		t.Fatal(err)
	}
	if got.Source == nil || got.Source.Scope != "ipv4-mapped" {
		t.Fatalf("source = %+v, want scope ipv4-mapped", got.Source)
	}
	if got.Source.Device != nil {
		t.Errorf("ipv4-mapped source matched device %+v, want nil", got.Source.Device)
	}
	if len(got.Source.Aliases) != 0 {
		t.Errorf("ipv4-mapped source matched aliases %v, want empty", got.Source.Aliases)
	}
	if strings.Contains(s.Text, "tablet") || strings.Contains(s.Text, "02:00:00:00:00:05") {
		t.Errorf("ipv4-mapped subject leaked LAN device: %s", s.Text)
	}
}

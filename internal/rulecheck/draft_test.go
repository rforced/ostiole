package rulecheck

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"ostiole/internal/model"
)

// wanAccept is an accept on the wan limited to one network and one host.
func wanAccept(id string) model.Rule {
	r := rule(id, "wan", model.ActionAccept, model.ProtocolTCP)
	r.Source = model.Endpoint{Addresses: []string{"198.51.100.0/24"}}
	r.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}
	return r
}

func TestDraftRisksNewAndNewlyEnabledItems(t *testing.T) {
	t.Parallel()
	saved := base()
	off := wanAccept("was-off")
	off.Enabled = false
	saved.Rules = []model.Rule{wanAccept("standing"), off}
	saved.NAT.PortForwards = []model.PortForward{{ID: "f-old", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"8080"}}}

	draft := draftOf(t, saved, func(c *model.Config) {
		c.Rules[1].Enabled = true
		c.Rules = append(c.Rules, wanAccept("added"))
		c.NAT.PortForwards = append(c.NAT.PortForwards, model.PortForward{ID: "f-new", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"8081"}})
	})
	got := DraftRisks(saved, draft)
	want := []string{"rule/was-off:opens_wan", "rule/added:opens_wan", "portForward/f-new:opens_wan"}
	if s := summary(got); !slices.Equal(s, want) {
		t.Errorf("risks = %v, want %v", s, want)
	}
	wantNothing(t, "the draft is the saved configuration", DraftRisks(saved, draftOf(t, saved, nil)))
}

func TestDraftRisksAZoneTurnedExternalOpensItsUnchangedRules(t *testing.T) {
	t.Parallel()
	saved := base()
	r := rule("ops-in", "ops", model.ActionAccept, model.ProtocolTCP)
	r.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}}
	saved.Rules = []model.Rule{r}
	saved.NAT.PortForwards = []model.PortForward{{ID: "f-ops", Enabled: true, Zone: "ops", Protocol: model.ProtocolTCP, Ports: []string{"8080"}}}
	saved.NAT.OneToOne = []model.OneToOneNAT{{ID: "m-ops", Enabled: true, Zone: "ops"}}
	wantNothing(t, "an internal zone", Risks(saved))

	draft := draftOf(t, saved, func(c *model.Config) { c.Zones[2].External = true })
	got := DraftRisks(saved, draft)
	want := []string{"rule/ops-in:opens_wan", "portForward/f-ops:opens_wan", "oneToOne/m-ops:opens_wan"}
	if s := summary(got); !slices.Equal(s, want) {
		t.Errorf("risks = %v, want %v", s, want)
	}
}

func TestDraftRisksAWideningKeepsTheStandingRisk(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Rules = []model.Rule{wanAccept("open-web"), wanAccept("other")}
	wantNothing(t, "an unchanged accept in an unchanged zone", DraftRisks(saved, draftOf(t, saved, nil)))

	draft := draftOf(t, saved, func(c *model.Config) {
		c.Rules[0].Source = model.Endpoint{Addresses: []string{"0.0.0.0/0"}}
	})
	got := DraftRisks(saved, draft)
	if s := summary(got); !slices.Equal(s, []string{"rule/open-web:opens_wan"}) {
		t.Errorf("a widened accept = %v", s)
	}

	reordered := draftOf(t, saved, func(c *model.Config) { c.Rules[0], c.Rules[1] = c.Rules[1], c.Rules[0] })
	wantNothing(t, "a reorder", DraftRisks(saved, reordered))

	empty := draftOf(t, saved, func(c *model.Config) { c.Rules[0].Source.Addresses = []string{} })
	if len(DraftRisks(saved, empty)) == 0 {
		t.Error("an accept that lost its source stays in view")
	}
}

func TestDraftRisksAnAliasEditReachesTheManagementPorts(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Aliases = []model.Alias{portsAlias("svc", "8080"), portsAlias("unrelated", "1")}
	block := rule("wan-block", "wan", model.ActionDrop, model.ProtocolTCP)
	block.Destination = model.Endpoint{Self: true, PortAlias: "svc"}
	untouched := wanAccept("untouched")
	saved.Rules = []model.Rule{block, untouched}

	draft := draftOf(t, saved, func(c *model.Config) { c.Aliases[0].Entries = []string{"8080", "22"} })
	got := DraftRisks(saved, draft)
	// An entry added to a plain list blocks more, so the accept after it is not freed.
	wantCodes(t, "the alias now holds the SSH port", got, KindRule, "wan-block", CodeMayLockOut, CodeRouterItself)
	wantCodes(t, "a rule that names no alias", got, KindRule, "untouched")

	other := draftOf(t, saved, func(c *model.Config) { c.Aliases[1].Entries = []string{"2"} })
	wantNothing(t, "an alias no rule names", DraftRisks(saved, other))
}

func TestDraftRisksAHostsAliasEditKeepsAWANAcceptInView(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Aliases = []model.Alias{hostsAlias("friends", "198.51.100.0/24")}
	r := wanAccept("friends-in")
	r.Source = model.Endpoint{Alias: "friends"}
	saved.Rules = []model.Rule{r}
	draft := draftOf(t, saved, func(c *model.Config) { c.Aliases[0].Entries = []string{"0.0.0.0/0"} })
	wantCodes(t, "the alias now holds a /0", DraftRisks(saved, draft), KindRule, "friends-in", CodeOpensWAN)
}

func TestDraftRisksThatNeedNoRule(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.NAT.OneToOne = []model.OneToOneNAT{{ID: "m-old", Enabled: true, Zone: "wan", External: "198.51.100.9", Internal: "192.0.2.51"}}
	saved.Services.UPnP = model.UPnP{Enabled: true, IGD: true}

	same := draftOf(t, saved, nil)
	wantNothing(t, "UPnP and a mapping left alone", DraftRisks(saved, same))

	tuned := draftOf(t, saved, func(c *model.Config) { c.Services.UPnP.DefaultDeny = true })
	if s := summary(DraftRisks(saved, tuned)); !slices.Equal(s, []string{"upnp/:opens_wan"}) {
		t.Errorf("UPnP edited = %v", s)
	}
	moved := draftOf(t, saved, func(c *model.Config) { c.NAT.OneToOne[0].Internal = "192.0.2.52" })
	if s := summary(DraftRisks(saved, moved)); !slices.Equal(s, []string{"oneToOne/m-old:opens_wan"}) {
		t.Errorf("a mapping edited = %v", s)
	}

	onFromOff := draftOf(t, base(), func(c *model.Config) { c.Services.UPnP.Enabled = true })
	if s := summary(DraftRisks(base(), onFromOff)); !slices.Equal(s, []string{"upnp/:opens_wan"}) {
		t.Errorf("UPnP turned on = %v", s)
	}
	forward := draftOf(t, base(), func(c *model.Config) {
		c.NAT.PortForwards = []model.PortForward{{ID: "f-web", Enabled: true, Zone: "lan", Protocol: model.ProtocolTCP, Ports: []string{"9443"}}}
	})
	if s := summary(DraftRisks(base(), forward)); !slices.Equal(s, []string{"portForward/f-web:may_lock_out"}) {
		t.Errorf("a forward on the web port = %v", s)
	}
}

func TestDraftRisksOfADisabledItemAreNone(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Rules = []model.Rule{wanAccept("open-web")}
	saved.NAT.PortForwards = []model.PortForward{{ID: "f", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"8080"}}}
	saved.Services.UPnP.Enabled = true
	draft := draftOf(t, saved, func(c *model.Config) {
		c.Rules[0].Enabled = false
		c.NAT.PortForwards[0].Enabled = false
		c.Services.UPnP.Enabled = false
	})
	got := DraftRisks(saved, draft)
	if s := summary(got); !slices.Equal(s, []string{"rule/open-web:closes"}) {
		t.Errorf("everything disabled = %v, want only the note that an accept closed", s)
	}
}

func TestDraftRisksWithNothingSaved(t *testing.T) {
	t.Parallel()
	draft := base()
	draft.Rules = []model.Rule{wanAccept("open-web")}
	draft.System.Management.WebPort = 8443
	for _, saved := range []*model.Config{nil, {}} {
		got := DraftRisks(saved, draft)
		if s := summary(got); !slices.Equal(s, []string{"rule/open-web:opens_wan"}) {
			t.Errorf("saved %v: risks = %v", saved, s)
		}
	}
	if got := DraftRisks(base(), nil); got == nil || len(got) != 0 {
		t.Errorf("no draft = %#v, want an empty list", got)
	}
}

func TestDraftRisksIsTheSameCallTwice(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Rules = []model.Rule{adminAccept("keep-in", "ops"), wanAccept("old")}
	draft := draftOf(t, saved, func(c *model.Config) {
		c.Rules = []model.Rule{wanAccept("new"), wanAccept("old")}
		c.Rules[1].Source = model.Endpoint{}
		c.System.Management.SSHPasswords = false
	})
	first, second := summary(DraftRisks(saved, draft)), summary(DraftRisks(saved, draft))
	if !slices.Equal(first, second) || len(first) == 0 {
		t.Errorf("risks = %v then %v", first, second)
	}
}

func TestDraftRisksAWidenedScheduleOrPeerKeepsAWANAcceptInView(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Schedules = []model.Schedule{{Name: "night", Start: "23:00", End: "23:05"}}
	saved.Interfaces = append(saved.Interfaces, model.Interface{Name: "wg0", Zone: "ops", Enabled: true, WireGuard: &model.WireGuard{
		Peers: []model.WireGuardPeer{{Name: "laptop", Enabled: true, AllowedIPs: []string{"198.51.100.7/32"}}},
	}})
	timed := wanAccept("timed")
	timed.Schedule = "night"
	viaPeer := wanAccept("via-peer")
	viaPeer.Source = model.Endpoint{Peer: "wg0/laptop"}
	saved.Rules = []model.Rule{timed, viaPeer}
	wantNothing(t, "nothing changed", DraftRisks(saved, draftOf(t, saved, nil)))

	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		id   string
	}{
		{"the schedule widened", func(c *model.Config) { c.Schedules[0].End = "23:59" }, "timed"},
		{"the peer widened", func(c *model.Config) { c.Interfaces[2].WireGuard.Peers[0].AllowedIPs = []string{"0.0.0.0/0"} }, "via-peer"},
	} {
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		if s := summary(got); !slices.Equal(s, []string{"rule/" + tc.id + ":opens_wan"}) {
			t.Errorf("%s: risks = %v", tc.name, s)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
	}{
		{"a schedule description", func(c *model.Config) { c.Schedules[0].Description = "Night" }},
		{"a peer description", func(c *model.Config) { c.Interfaces[2].WireGuard.Peers[0].Description = "Laptop" }},
		{"a peer's preshared key", func(c *model.Config) { c.Interfaces[2].WireGuard.Peers[0].PresharedKey = "c2VjcmV0" }},
	} {
		wantNothing(t, tc.name, DraftRisks(saved, draftOf(t, saved, tc.edit)))
	}
}

// A secret in a list URL decides nothing: the answer is the same for the
// credential in the saved configuration and for any guess at it.
func TestDraftRisksNeverDependOnASecret(t *testing.T) {
	t.Parallel()
	const credentialed = "https://user:S3CRET@lists.example.net/block.txt?apikey=S3CRET"
	saved := base()
	saved.Aliases = []model.Alias{{Name: "feeds", Type: model.AliasHosts, Entries: []string{credentialed, "198.51.100.0/24"}}}
	r := wanAccept("feed-in")
	r.Source = model.Endpoint{Alias: "feeds"}
	saved.Rules = []model.Rule{r}
	saved.Interfaces = append(saved.Interfaces, model.Interface{Name: "wg0", Zone: "ops", Enabled: true, WireGuard: &model.WireGuard{
		PrivateKey: "private", Peers: []model.WireGuardPeer{{Name: "laptop", Enabled: true, PresharedKey: "shared", AllowedIPs: []string{"198.51.100.7/32"}}},
	}})

	shown := saved.Redacted()
	wantNothing(t, "the configuration a viewer was shown", DraftRisks(saved, shown))
	for _, guess := range []string{credentialed, "https://user:guess@lists.example.net/block.txt?apikey=guess", "https://lists.example.net/block.txt?apikey="} {
		draft := draftOf(t, shown, func(c *model.Config) { c.Aliases[0].Entries[0] = guess })
		wantNothing(t, "a guess at "+guess, DraftRisks(saved, draft))
	}
	rotated := draftOf(t, saved, func(c *model.Config) {
		c.Aliases[0].Entries[0] = "https://user:N3W@lists.example.net/block.txt?apikey=N3W"
		c.Interfaces[2].WireGuard.PrivateKey = "rotated"
		c.Interfaces[2].WireGuard.Peers[0].PresharedKey = "rotated"
	})
	wantNothing(t, "a secret rotated", DraftRisks(saved, rotated))

	moved := draftOf(t, saved, func(c *model.Config) { c.Aliases[0].Entries[0] = "https://lists.example.net/other.txt?apikey=S3CRET" })
	wantCodes(t, "a list URL whose path changed", DraftRisks(saved, moved), KindRule, "feed-in", CodeOpensWAN)
}

func TestCachedCheckRuleMatchesCheckRule(t *testing.T) {
	t.Parallel()
	cfg := router()
	cfg.Aliases = []model.Alias{
		hostsAlias("v4_only", "198.51.100.0/24"),
		hostsAlias("z4", "0.0.0.0/0"),
		hostsAlias("router_ip", "192.0.2.1"),
		{Name: "empty_hosts", Type: model.AliasHosts},
		{Name: "fetched_hosts", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/a.txt", "192.0.2.1"}},
		{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"de"}},
		portsAlias("mgmt_ports", "22", "9443"),
		portsAlias("web_ports", "80", "443"),
		{Name: "empty_ports", Type: model.AliasPorts, Entries: []string{}},
		{Name: "nil_ports", Type: model.AliasPorts},
		{Name: "fetched_ports", Type: model.AliasPorts, Entries: []string{"https://lists.example.com/p.txt"}},
	}
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name: "wg0", Enabled: true, Zone: "lan",
		WireGuard: &model.WireGuard{
			Peers: []model.WireGuardPeer{
				{Name: "open", Enabled: true, AllowedIPs: []string{"0.0.0.0/0"}},
				{Name: "narrow", Enabled: true, AllowedIPs: []string{"198.51.100.0/24"}},
				{Name: "bare", Enabled: true},
				{Name: "mapped", Enabled: true, AllowedIPs: []string{"0.0.0.0/0"}, Theirs: []model.NetMap{{Network: "198.51.100.0/24", As: "203.0.113.0/24"}}},
			},
		},
	})
	rules := []model.Rule{
		{ID: "r1", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP, Source: model.Endpoint{Alias: "v4_only"}, Destination: model.Endpoint{Alias: "v4_only"}},
		{ID: "r2", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny, Source: model.Endpoint{Alias: "z4"}, Destination: model.Endpoint{Alias: "z4"}},
		{ID: "r3", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny, Source: model.Endpoint{Alias: "v4_only", NotAddresses: true}},
		{ID: "r4", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Alias: "router_ip", PortAlias: "mgmt_ports"}},
		{ID: "r5", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Alias: "router_ip", PortAlias: "web_ports"}},
		{ID: "r6", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Alias: "router_ip", PortAlias: "web_ports", NotPorts: true}},
		{ID: "r7", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Alias: "fetched_hosts", PortAlias: "fetched_ports"}},
		{ID: "r8", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Alias: "empty_hosts", NotAddresses: true, PortAlias: "empty_ports", NotPorts: true}},
		{ID: "r9", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP, Source: model.Endpoint{Alias: "countries", NotAddresses: true}},
		{ID: "r10", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Self: true, PortAlias: "nil_ports"}},
		{ID: "r11", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Self: true, PortAlias: "nil_ports", NotPorts: true}},
		{ID: "r12", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Self: true, NotAddresses: true, PortAlias: "mgmt_ports"}},
		{ID: "r13", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny, Source: model.Endpoint{Peer: "wg0/open"}, Destination: model.Endpoint{Peer: "wg0/open"}},
		{ID: "r14", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny, Source: model.Endpoint{Peer: "wg0/narrow", NotAddresses: true}},
		{ID: "r15", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny, Source: model.Endpoint{Peer: "wg0/bare"}, Destination: model.Endpoint{Peer: "wg0/bare", NotAddresses: true}},
		{ID: "r16", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny, Source: model.Endpoint{Peer: "wg0/mapped"}, Destination: model.Endpoint{Peer: "wg0/mapped", NotAddresses: true}},
	}
	lookup := InConfig(cfg)
	cache := newConfigCache(cfg)
	for i := range rules {
		r := &rules[i]
		want := CheckRule(cfg, lookup, r)
		got := cache.checkRule(r)
		if got != want {
			t.Errorf("%s: cached checkRule = %+v, want %+v", r.ID, got, want)
		}
	}
}

func TestAcceptPortsMatchesRendererReading(t *testing.T) {
	t.Parallel()
	cfg := router()
	cfg.Aliases = []model.Alias{
		{Name: "empty_ports", Type: model.AliasPorts, Entries: []string{}},
		{Name: "nil_ports", Type: model.AliasPorts},
		{Name: "fetched_ports", Type: model.AliasPorts, Entries: []string{"https://lists.example.com/p.txt"}},
	}
	cache := newConfigCache(cfg)
	for _, tc := range []struct {
		name     string
		alias    string
		notPorts bool
		web, ssh bool
	}{
		{"empty", "empty_ports", false, false, false},
		{"inverted empty", "empty_ports", true, true, true},
		{"nil entries", "nil_ports", false, false, false},
		{"inverted nil entries", "nil_ports", true, true, true},
		{"fetched", "fetched_ports", false, true, true},
		{"inverted fetched", "fetched_ports", true, true, true},
		{"missing", "missing_ports", false, true, true},
	} {
		r := model.Rule{
			Zone:        "ops",
			Action:      model.ActionAccept,
			Protocol:    model.ProtocolTCP,
			Destination: model.Endpoint{Self: true, PortAlias: tc.alias, NotPorts: tc.notPorts},
		}
		web, ssh := cache.acceptPorts(&r)
		if web != tc.web || ssh != tc.ssh {
			t.Errorf("%s: acceptPorts = (%v, %v), want (%v, %v)", tc.name, web, ssh, tc.web, tc.ssh)
		}
	}
}

func TestDraftRisksLargeAliasAcceptsBounded(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Aliases = []model.Alias{
		{Name: "big", Type: model.AliasHosts, Entries: benchmarkIPs(40000)},
	}
	for i := range 4000 {
		r := rule(fmt.Sprintf("wan-%04d", i), "wan", model.ActionAccept, model.ProtocolTCP)
		r.Source = model.Endpoint{Alias: "big"}
		r.Destination = model.Endpoint{Alias: "big", Ports: []string{fmt.Sprintf("%d", 1000+(i%50000))}}
		saved.Rules = append(saved.Rules, r)
	}
	draft := draftOf(t, saved, func(c *model.Config) {
		added := rule("wan-new", "wan", model.ActionAccept, model.ProtocolTCP)
		added.Source = model.Endpoint{Alias: "big"}
		added.Destination = model.Endpoint{Alias: "big", Ports: []string{"443"}}
		c.Rules = append(c.Rules, added)
	})

	start := time.Now()
	got := DraftRisks(saved, draft)
	elapsed := time.Since(start)
	t.Logf("40k alias x 4000 WAN accepts: DraftRisks took %s (risks=%d)", elapsed, len(got))
	if limit := timeBound(); elapsed >= limit {
		t.Fatalf("DraftRisks took %s, want < %s", elapsed, limit)
	}
	if s := summary(got); !slices.Equal(s, []string{"rule/wan-new:opens_wan"}) {
		t.Errorf("risks = %v, want [rule/wan-new:opens_wan]", s)
	}
}

func TestDraftRisksLargePeerBounded(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Interfaces = append(saved.Interfaces, model.Interface{
		Name: "wg0", Zone: "wan", Enabled: true,
		WireGuard: &model.WireGuard{
			Peers: []model.WireGuardPeer{{
				Name:       "big",
				Enabled:    true,
				AllowedIPs: benchmarkIPs(30000),
			}},
		},
	})
	for i := range 5000 {
		r := rule(fmt.Sprintf("peer-%04d", i), "wan", model.ActionAccept, model.ProtocolTCP)
		r.Source = model.Endpoint{Peer: "wg0/big"}
		r.Destination = model.Endpoint{Self: true, Ports: []string{"22", "9443"}}
		saved.Rules = append(saved.Rules, r)
	}
	draft := draftOf(t, saved, nil)

	start := time.Now()
	got := DraftRisks(saved, draft)
	elapsed := time.Since(start)
	t.Logf("30k peer x 5000 WAN management accepts: DraftRisks took %s (risks=%d)", elapsed, len(got))
	if limit := timeBound(); elapsed >= limit {
		t.Fatalf("DraftRisks took %s, want < %s", elapsed, limit)
	}
	if len(got) != 0 {
		t.Errorf("unchanged peer risks = %d, want 0", len(got))
	}
	pc := newPairCache(newConfigCache(saved), newConfigCache(draft))
	if lost, _ := lostAccepts(pc); len(lost) != 0 {
		t.Errorf("lostAccepts = %d, want 0", len(lost))
	}
	if len(pc.peerDiff) != 1 || pc.peerDiff["wg0/big"] {
		t.Errorf("peerDiff = %v, want one cached false entry for wg0/big", pc.peerDiff)
	}
}

func TestDraftRisksRemovedBlocksBounded(t *testing.T) {
	t.Parallel()
	saved := base()
	const n = 9000
	for i := range n {
		b := rule(fmt.Sprintf("drop-%04d", i), "wan", model.ActionDrop, model.ProtocolTCP)
		b.Source = model.Endpoint{Addresses: []string{"198.51.100.0/24"}}
		b.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{fmt.Sprintf("%d", 1000+(i%50000))}}
		saved.Rules = append(saved.Rules, b)
	}
	saved.Rules = append(saved.Rules, wanAccept("allow-web"))
	draft := draftOf(t, saved, func(c *model.Config) {
		c.Rules = c.Rules[n:]
	})

	start := time.Now()
	got := DraftRisks(saved, draft)
	elapsed := time.Since(start)
	t.Logf("%d removed blocks: DraftRisks took %s (risks=%d)", n, elapsed, len(got))
	if limit := timeBound(); elapsed >= limit {
		t.Fatalf("DraftRisks took %s, want < %s", elapsed, limit)
	}
	if len(got) != n {
		t.Errorf("removed blocks risks = %d, want %d", len(got), n)
	}
}

func TestDraftRisksWeakenedAliasBlocksBounded(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Aliases = []model.Alias{
		{Name: "big", Type: model.AliasHosts, Entries: benchmarkIPs(40000)},
	}
	const n = 4000
	for i := range n {
		b := rule(fmt.Sprintf("drop-%04d", i), "wan", model.ActionDrop, model.ProtocolTCP)
		b.Source = model.Endpoint{Alias: "big"}
		b.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{fmt.Sprintf("%d", 1000+(i%50000))}}
		saved.Rules = append(saved.Rules, b)
	}
	saved.Rules = append(saved.Rules, wanAccept("allow-web"))
	draft := draftOf(t, saved, func(c *model.Config) {
		c.Aliases[0].Entries = c.Aliases[0].Entries[:len(c.Aliases[0].Entries)-1]
	})

	start := time.Now()
	got := DraftRisks(saved, draft)
	elapsed := time.Since(start)
	t.Logf("40k alias weakened x %d blocks: DraftRisks took %s (risks=%d)", n, elapsed, len(got))
	if limit := timeBound(); elapsed >= limit {
		t.Fatalf("DraftRisks took %s, want < %s", elapsed, limit)
	}
	if len(got) != n {
		t.Errorf("weakened alias blocks risks = %d, want %d", len(got), n)
	}
}

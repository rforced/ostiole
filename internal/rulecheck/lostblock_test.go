package rulecheck

import (
	"testing"

	"ostiole/internal/model"
)

// blockSaved has a wan drop followed by a wan accept.
func blockSaved() *model.Config {
	cfg := base()
	block := rule("drop-bad", "wan", model.ActionDrop, model.ProtocolTCP)
	block.Source = model.Endpoint{Addresses: []string{"198.51.100.0/24"}}
	block.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}
	cfg.Rules = []model.Rule{block, wanAccept("allow-web")}
	return cfg
}

func TestLostBlockOpensWANWhenAnAcceptFollows(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
	}{
		{"removed", func(c *model.Config) { c.Rules = c.Rules[1:] }},
		{"disabled", func(c *model.Config) { c.Rules[0].Enabled = false }},
		{"changed", func(c *model.Config) { c.Rules[0].Source = model.Endpoint{Addresses: []string{"198.51.100.0/25"}} }},
		{"a port changed", func(c *model.Config) { c.Rules[0].Destination.Ports = []string{"8443"} }},
		{"turned into an accept", func(c *model.Config) { c.Rules[0].Action = model.ActionAccept }},
		{"moved to another zone", func(c *model.Config) { c.Rules[0].Zone = "lan" }},
	} {
		saved := blockSaved()
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		if codes := codesOf(got, KindRule, "drop-bad"); !hasCode(codes, CodeOpensWAN) {
			t.Errorf("%s: drop-bad has %v, want opens_wan (%v)", tc.name, codes, summary(got))
		}
	}
}

func TestLostBlockChangesThatHoldTheSameTrafficBackAreNothing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
	}{
		{"turned into a reject", func(c *model.Config) { c.Rules[0].Action = model.ActionReject }},
		{"logging turned on", func(c *model.Config) { c.Rules[0].Log = true }},
		{"a priority", func(c *model.Config) { c.Rules[0].Priority = model.Tier("high") }},
		{"a gateway", func(c *model.Config) { c.Rules[0].Gateway = "gw_eth0" }},
		{"a new description", func(c *model.Config) { c.Rules[0].Description = "Known bad network" }},
	} {
		saved := blockSaved()
		wantNothing(t, tc.name, DraftRisks(saved, draftOf(t, saved, tc.edit)))
	}
	saved := blockSaved()
	saved.Rules[0].Action = model.ActionReject
	wantNothing(t, "a reject turned into a drop", DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Rules[0].Action = model.ActionDrop })))
}

// namedBlockSaved is a wan block that names an alias, a schedule and a peer,
// followed by an accept.
func namedBlockSaved() *model.Config {
	cfg := blockSaved()
	cfg.Aliases = []model.Alias{hostsAlias("bad", "198.51.100.0/24", "203.0.113.0/24")}
	cfg.Schedules = []model.Schedule{{Name: "night", Start: "22:00", End: "06:00"}}
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "wg0", Zone: "ops", Enabled: true, WireGuard: &model.WireGuard{
		Peers: []model.WireGuardPeer{{Name: "laptop", Enabled: true, AllowedIPs: []string{"192.0.2.0/25", "192.0.2.200/32"}}},
	}})
	byAlias, bySchedule, byPeer := cfg.Rules[0], cfg.Rules[0], cfg.Rules[0]
	byAlias.ID, byAlias.Source = "by-alias", model.Endpoint{Alias: "bad"}
	bySchedule.ID, bySchedule.Schedule = "by-schedule", "night"
	byPeer.ID, byPeer.Source = "by-peer", model.Endpoint{Peer: "wg0/laptop"}
	cfg.Rules = []model.Rule{byAlias, bySchedule, byPeer, cfg.Rules[1]}
	return cfg
}

func TestLostBlockThroughWhatItNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		id   string
	}{
		{"an alias loses a network", func(c *model.Config) { c.Aliases[0].Entries = c.Aliases[0].Entries[:1] }, "by-alias"},
		{"an alias is emptied", func(c *model.Config) { c.Aliases[0].Entries = nil }, "by-alias"},
		{"a schedule's window narrows", func(c *model.Config) { c.Schedules[0].Start = "23:30" }, "by-schedule"},
		{"a peer loses an address", func(c *model.Config) { c.Interfaces[2].WireGuard.Peers[0].AllowedIPs = []string{"192.0.2.0/25"} }, "by-peer"},
		{"a peer is gone", func(c *model.Config) { c.Interfaces[2].WireGuard.Peers = nil }, "by-peer"},
	} {
		saved := namedBlockSaved()
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		wantCodes(t, tc.name, got, KindRule, tc.id, CodeOpensWAN)
		if len(got) != 1 {
			t.Errorf("%s: risks = %v, want only that one", tc.name, summary(got))
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
	}{
		{"an alias description", func(c *model.Config) { c.Aliases[0].Description = "Bad networks" }},
		{"a schedule description", func(c *model.Config) { c.Schedules[0].Description = "At night" }},
		{"a peer's description", func(c *model.Config) { c.Interfaces[2].WireGuard.Peers[0].Description = "Laptop" }},
		{"an alias no block names", func(c *model.Config) { c.Aliases = append(c.Aliases, hostsAlias("other", "192.0.2.1")) }},
	} {
		saved := namedBlockSaved()
		wantNothing(t, tc.name, DraftRisks(saved, draftOf(t, saved, tc.edit)))
	}
}

// aliasBlockSaved is a wan block on each of four lists, followed by an accept:
// a plain and an inverted hosts alias, and a plain and an inverted ports alias.
func aliasBlockSaved() *model.Config {
	cfg := blockSaved()
	cfg.Aliases = []model.Alias{
		hostsAlias("bad", "198.51.100.0/24", "203.0.113.0/24"),
		hostsAlias("good", "192.0.2.0/24", "203.0.113.0/24"),
		portsAlias("shut", "22", "80"),
		portsAlias("open", "443", "8443"),
	}
	base := cfg.Rules[0]
	plain, inverted, shut, open := base, base, base, base
	plain.ID, plain.Source = "plain", model.Endpoint{Alias: "bad"}
	inverted.ID, inverted.Source = "inverted", model.Endpoint{Alias: "good", NotAddresses: true}
	shut.ID, shut.Destination = "shut", model.Endpoint{Addresses: []string{"192.0.2.80"}, PortAlias: "shut"}
	open.ID, open.Destination = "open", model.Endpoint{Addresses: []string{"192.0.2.80"}, PortAlias: "open", NotPorts: true}
	cfg.Rules = []model.Rule{plain, inverted, shut, open, cfg.Rules[1]}
	return cfg
}

func TestLostBlockAnAliasEditedInTheDirectionThatLetsMoreThrough(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		id   string
		lost bool
	}{
		{"a plain list loses an entry", func(c *model.Config) { c.Aliases[0].Entries = []string{"198.51.100.0/24"} }, "plain", true},
		{"a plain list is emptied", func(c *model.Config) { c.Aliases[0].Entries = nil }, "plain", true},
		{"a plain list turns into one fetched from a URL", func(c *model.Config) {
			c.Aliases[0].Entries = append(c.Aliases[0].Entries, "https://lists.example.net/bad.txt")
		}, "plain", true},
		{"a plain list changes its type", func(c *model.Config) { c.Aliases[0].Type = model.AliasGeoIP }, "plain", true},
		{"a plain list gains an entry", func(c *model.Config) {
			c.Aliases[0].Entries = append(c.Aliases[0].Entries, "192.0.2.0/24")
		}, "plain", false},
		{"a plain list is respelled", func(c *model.Config) { c.Aliases[0].Entries = []string{"203.0.113.0/24", "198.51.100.5/24"} }, "plain", false},
		{"an inverted list gains an entry", func(c *model.Config) {
			c.Aliases[1].Entries = append(c.Aliases[1].Entries, "198.51.100.0/24")
		}, "inverted", true},
		{"an inverted list loses an entry", func(c *model.Config) { c.Aliases[1].Entries = []string{"192.0.2.0/24"} }, "inverted", false},
		{"an inverted list is emptied", func(c *model.Config) { c.Aliases[1].Entries = nil }, "inverted", false},
		{"a plain ports list loses a port", func(c *model.Config) { c.Aliases[2].Entries = []string{"22"} }, "shut", true},
		{"a plain ports list gains a port", func(c *model.Config) { c.Aliases[2].Entries = []string{"22", "80", "8080"} }, "shut", false},
		{"a plain ports list is respelled", func(c *model.Config) { c.Aliases[2].Entries = []string{"22-22", "80"} }, "shut", false},
		{"an inverted ports list gains a port", func(c *model.Config) { c.Aliases[3].Entries = []string{"443", "8443", "9443"} }, "open", true},
		{"an inverted ports list loses a port", func(c *model.Config) { c.Aliases[3].Entries = []string{"443"} }, "open", false},
	} {
		saved := aliasBlockSaved()
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		if codes := codesOf(got, KindRule, tc.id); hasCode(codes, CodeOpensWAN) != tc.lost {
			t.Errorf("%s: %s has %v, want opens_wan = %v (%v)", tc.name, tc.id, codes, tc.lost, summary(got))
		}
		for _, r := range got {
			if r.ID != tc.id {
				t.Errorf("%s: also raised %s/%s", tc.name, r.Kind, r.ID)
			}
		}
	}
}

func TestLostBlockWhereTheZoneChainAcceptsAfterTheRules(t *testing.T) {
	t.Parallel()
	alone := func(zone string) *model.Config {
		cfg := blockSaved()
		cfg.Rules = cfg.Rules[:1]
		cfg.Rules[0].Zone = zone
		return cfg
	}
	proxyOn := func(zone string, action model.Action, enabled bool) func(*model.Config) {
		return func(c *model.Config) {
			c.Services.Proxy = model.Proxy{Enabled: true, Sites: []model.ProxySite{{ID: "site", Enabled: true}},
				Access: []model.ProxyAccess{{ID: "web", Enabled: enabled, Zone: zone, Action: action}}}
		}
	}
	wireguard := func(port uint16, enabled bool) func(*model.Config) {
		return func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, model.Interface{Name: "wg0", Zone: "ops", Enabled: enabled, WireGuard: &model.WireGuard{ListenPort: port}})
		}
	}
	tailscale := func(port uint16) func(*model.Config) {
		return func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, model.Interface{Name: "tailscale0", Zone: "ops", Enabled: true, Tailscale: &model.Tailscale{Port: port}})
		}
	}
	upnp := func(external string, igd bool) func(*model.Config) {
		return func(c *model.Config) {
			c.Services.UPnP = model.UPnP{Enabled: true, IGD: igd, ExternalInterface: external}
		}
	}
	for _, tc := range []struct {
		name  string
		zone  string
		setup func(*model.Config)
		live  bool
	}{
		{"a proxy access entry that accepts", "wan", proxyOn("wan", model.ActionAccept, true), true},
		{"a proxy access entry that drops", "wan", proxyOn("wan", model.ActionDrop, true), false},
		{"a proxy access entry that is off", "wan", proxyOn("wan", model.ActionAccept, false), false},
		{"a proxy access entry in another zone", "wan", proxyOn("lan", model.ActionAccept, true), false},
		{"a WireGuard listen port on the external zone", "wan", wireguard(51820, true), true},
		{"a WireGuard tunnel with no listen port", "wan", wireguard(0, true), false},
		{"a WireGuard tunnel that is off", "wan", wireguard(51820, false), false},
		{"a WireGuard listen port and an internal zone", "ops", wireguard(51820, true), false},
		{"a Tailscale port on the external zone", "wan", tailscale(41641), true},
		{"a Tailscale interface with no port", "wan", tailscale(0), false},
		{"UPnP with its external interface in the zone", "wan", upnp("eth0", true), true},
		{"UPnP with only PCP", "wan", func(c *model.Config) { upnp("eth0", false)(c); c.Services.UPnP.PCP = true }, true},
		{"UPnP with neither protocol", "wan", upnp("eth0", false), false},
		{"UPnP with its external interface in another zone", "wan", upnp("eth1", true), false},
		{"UPnP with no external interface", "wan", upnp("", true), false},
	} {
		saved := alone(tc.zone)
		tc.setup(saved)
		got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Rules = nil }))
		codes := codesOf(got, KindRule, "drop-bad")
		if tc.live && len(codes) != 1 || !tc.live && len(codes) != 0 {
			t.Errorf("%s: codes %v, want live = %v (%v)", tc.name, codes, tc.live, summary(got))
		}
	}

	// A WAN with no enabled interface takes no dial-ins and no proxy entries.
	saved := alone("wan")
	wireguard(51820, true)(saved)
	saved.Interfaces[1].Enabled = false
	wantNothing(t, "a zone with no enabled interface", DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Rules = nil })))
}

func TestLostBlockNeedsSomethingToBecomeLive(t *testing.T) {
	t.Parallel()
	remove := func(c *model.Config) { c.Rules = c.Rules[1:] }

	alone := blockSaved()
	alone.Rules = alone.Rules[:1]
	wantNothing(t, "nothing after it and no forward", DraftRisks(alone, draftOf(t, alone, func(c *model.Config) { c.Rules = nil })))

	before := blockSaved()
	before.Rules[0], before.Rules[1] = before.Rules[1], before.Rules[0]
	wantNothing(t, "the accept comes before the block", DraftRisks(before, draftOf(t, before, func(c *model.Config) { c.Rules = c.Rules[:1] })))

	otherZone := blockSaved()
	other := wanAccept("allow-lan")
	other.Zone = "lan"
	otherZone.Rules = []model.Rule{otherZone.Rules[0], other}
	if got := DraftRisks(otherZone, draftOf(t, otherZone, remove)); codesOf(got, KindRule, "drop-bad") != nil {
		t.Errorf("an accept in another zone: %v", summary(got))
	}

	disabled := blockSaved()
	disabled.Rules[1].Enabled = false
	wantNothing(t, "the accept after it is disabled", DraftRisks(disabled, draftOf(t, disabled, remove)))

	forward := blockSaved()
	forward.Rules = forward.Rules[:1]
	forward.NAT.PortForwards = []model.PortForward{{ID: "f", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"8080"}}}
	got := DraftRisks(forward, draftOf(t, forward, func(c *model.Config) { c.Rules = nil }))
	wantCodes(t, "a port forward in the zone", got, KindRule, "drop-bad", CodeOpensWAN)

	mapping := blockSaved()
	mapping.Rules = mapping.Rules[:1]
	mapping.NAT.OneToOne = []model.OneToOneNAT{{ID: "m", Enabled: true, Zone: "wan", External: "198.51.100.9", Internal: "192.0.2.51"}}
	got = DraftRisks(mapping, draftOf(t, mapping, func(c *model.Config) { c.Rules = nil }))
	wantCodes(t, "a 1:1 mapping in the zone", got, KindRule, "drop-bad", CodeOpensWAN)

	newAccept := blockSaved()
	newAccept.Rules = newAccept.Rules[:1]
	got = DraftRisks(newAccept, draftOf(t, newAccept, func(c *model.Config) { c.Rules = []model.Rule{wanAccept("brand-new")} }))
	wantCodes(t, "an accept new in the draft", got, KindRule, "drop-bad", CodeOpensWAN)
}

func TestLostBlockThatOnlyMovedIsAReorder(t *testing.T) {
	t.Parallel()
	saved := blockSaved()
	moved := draftOf(t, saved, func(c *model.Config) { c.Rules[0], c.Rules[1] = c.Rules[1], c.Rules[0] })
	wantNothing(t, "the block moved below the accept", DraftRisks(saved, moved))
}

func TestLostBlockIgnoresADescription(t *testing.T) {
	t.Parallel()
	saved := blockSaved()
	saved.Rules[0].Description = "Known bad network"
	draft := draftOf(t, saved, func(c *model.Config) { c.Rules[0].Description = "Bad network" })
	got := DraftRisks(saved, draft)
	if codes := codesOf(got, KindRule, "drop-bad"); hasCode(codes, CodeOpensWAN) || hasCode(codes, CodeOpens) {
		t.Errorf("a new description = %v", summary(got))
	}
}

func TestLostBlockInAnInternalZoneIsANote(t *testing.T) {
	t.Parallel()
	saved := blockSaved()
	for i := range saved.Rules {
		saved.Rules[i].Zone = "ops"
	}
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Rules = c.Rules[1:] }))
	wantCodes(t, "an internal zone", got, KindRule, "drop-bad", CodeOpens)

	zoneTurnedExternal := draftOf(t, saved, func(c *model.Config) { c.Rules = c.Rules[1:]; c.Zones[2].External = true })
	got = DraftRisks(saved, zoneTurnedExternal)
	wantCodes(t, "a zone the draft turned external", got, KindRule, "drop-bad", CodeOpensWAN)
}

func TestLostBlockOfADisabledBlockIsNothing(t *testing.T) {
	t.Parallel()
	saved := blockSaved()
	saved.Rules[0].Enabled = false
	wantNothing(t, "a block that was off", DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Rules = c.Rules[1:] })))
}

func TestClosesNotes(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Rules = []model.Rule{wanAccept("allow-web"), wanAccept("allow-more")}
	saved.Rules[1].Zone = "lan"
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		want []string
	}{
		{"an accept removed", func(c *model.Config) { c.Rules = c.Rules[1:] }, []string{"rule/allow-web:closes"}},
		{"an accept disabled", func(c *model.Config) { c.Rules[1].Enabled = false }, []string{"rule/allow-more:closes"}},
		{"an accept turned into a drop", func(c *model.Config) { c.Rules[0].Action = model.ActionDrop }, []string{"rule/allow-web:closes"}},
		{"a drop added on the wan", func(c *model.Config) {
			d := rule("new-drop", "wan", model.ActionDrop, model.ProtocolTCP)
			d.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}}
			c.Rules = append(c.Rules, d)
		}, []string{"rule/new-drop:closes"}},
		{"a drop added in a zone with anti-lockout", func(c *model.Config) {
			d := rule("new-drop", "lan", model.ActionDrop, model.ProtocolTCP)
			d.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}}
			c.Rules = append(c.Rules, d)
		}, []string{"rule/new-drop:may_lock_out"}},
	} {
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		if s := summary(got); len(s) != len(tc.want) || (len(s) > 0 && s[0] != tc.want[0]) {
			t.Errorf("%s: %v, want %v", tc.name, s, tc.want)
		}
	}
}

func TestLostBlockAnAliasRespelledOrWithTwinURLs(t *testing.T) {
	t.Parallel()
	saved := aliasBlockSaved()
	saved.Aliases = []model.Alias{
		{Name: "bad", Type: model.AliasGeoIP, Entries: []string{"de", "FR"}},
		{Name: "asns", Type: model.AliasASN, Entries: []string{"15169", "AS64500"}},
		{Name: "feeds", Type: model.AliasHosts, Entries: []string{
			"https://user:one@lists.example.net/block.txt?apikey=one", "https://user:two@lists.example.net/block.txt?apikey=two", "198.51.100.0/24"}},
		hostsAlias("good", "192.0.2.0/24"), portsAlias("shut", "22"), portsAlias("open", "443"),
	}
	asn, feeds := saved.Rules[0], saved.Rules[0]
	asn.ID, asn.Source = "by-asn", model.Endpoint{Alias: "asns"}
	feeds.ID, feeds.Source = "by-feeds", model.Endpoint{Alias: "feeds"}
	saved.Rules = []model.Rule{saved.Rules[0], asn, feeds, saved.Rules[len(saved.Rules)-1]}
	saved.Rules[0].Source = model.Endpoint{Alias: "bad"}
	saved.Rules[0].ID = "by-country"

	respelled := draftOf(t, saved, func(c *model.Config) {
		c.Aliases[0].Entries = []string{"DE", " fr"}
		c.Aliases[1].Entries = []string{"as15169", "AS64500"}
	})
	wantNothing(t, "a country code and an AS number respelled", DraftRisks(saved, respelled))

	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		id   string
	}{
		{"a country removed", func(c *model.Config) { c.Aliases[0].Entries = []string{"de"} }, "by-country"},
		{"an AS number removed", func(c *model.Config) { c.Aliases[1].Entries = []string{"AS15169"} }, "by-asn"},
		{"one of two URLs that differ only in a credential removed", func(c *model.Config) {
			c.Aliases[2].Entries = []string{"https://user:one@lists.example.net/block.txt?apikey=one", "198.51.100.0/24"}
		}, "by-feeds"},
	} {
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		wantCodes(t, tc.name, got, KindRule, tc.id, CodeOpensWAN)
	}
	// The same twin listed twice is the same list.
	same := draftOf(t, saved, func(c *model.Config) {
		c.Aliases[2].Entries = []string{"https://user:two@lists.example.net/block.txt?apikey=two", "https://user:one@lists.example.net/block.txt?apikey=one", "198.51.100.0/24"}
	})
	wantNothing(t, "the credentials swapped", DraftRisks(saved, same))
}

func TestLostBlockADuplicateEntryRemovedHoldsTheSameBack(t *testing.T) {
	t.Parallel()
	saved := aliasBlockSaved()
	saved.Aliases[0].Entries = []string{"198.51.100.7", "198.51.100.7/32", "203.0.113.0/24", "203.0.113.0/24"}
	saved.Aliases[2].Entries = []string{"22", "22", "80"}
	wantNothing(t, "a duplicate address and a duplicate port removed", DraftRisks(saved, draftOf(t, saved, func(c *model.Config) {
		c.Aliases[0].Entries = []string{"198.51.100.7", "203.0.113.0/24"}
		c.Aliases[2].Entries = []string{"22", "80"}
	})))
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) {
		c.Aliases[0].Entries = []string{"203.0.113.0/24", "203.0.113.0/24"}
	}))
	wantCodes(t, "both spellings of an address removed", got, KindRule, "plain", CodeOpensWAN)
}

func TestEndpointFamiliesOfAPeerThatIsGoneOrHasNoAddresses(t *testing.T) {
	t.Parallel()
	cfg := router()
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "wg0", Zone: "lan", Enabled: true, WireGuard: &model.WireGuard{
		Peers: []model.WireGuardPeer{{Name: "laptop", Enabled: true, AllowedIPs: []string{"192.0.2.0/25"}}, {Name: "bare", Enabled: true}},
	}})
	for _, tc := range []struct {
		name   string
		e      model.Endpoint
		v4, v6 bool
	}{
		{"a peer with an IPv4 network", model.Endpoint{Peer: "wg0/laptop"}, true, false},
		{"the same, inverted, matches both families", model.Endpoint{Peer: "wg0/laptop", NotAddresses: true}, true, true},
		{"a peer with no addresses", model.Endpoint{Peer: "wg0/bare"}, false, false},
		{"a peer with no addresses, inverted, matches nothing", model.Endpoint{Peer: "wg0/bare", NotAddresses: true}, false, false},
		{"a peer that is gone, inverted, matches nothing", model.Endpoint{Peer: "wg0/gone", NotAddresses: true}, false, false},
	} {
		v4, v6 := endpointFamilies(cfg, InConfig(cfg), tc.e)
		if v4 != tc.v4 || v6 != tc.v6 {
			t.Errorf("%s: families = %v, %v, want %v, %v", tc.name, v4, v6, tc.v4, tc.v6)
		}
	}
}

func TestRedactedNeverFallsBackToTheRawConfiguration(t *testing.T) {
	t.Parallel()
	got := redacted(nil)
	if got == nil || len(got.Zones) != 0 || len(got.Rules) != 0 {
		t.Errorf("redacted(nil) = %+v, want an empty configuration", got)
	}
}

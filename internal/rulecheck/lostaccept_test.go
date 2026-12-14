package rulecheck

import (
	"testing"

	"ostiole/internal/model"
)

// lostSaved is a router whose ops zone has no anti-lockout and lets anybody
// reach the management ports through "admin".
func lostSaved() *model.Config {
	cfg := base()
	cfg.Aliases = []model.Alias{hostsAlias("admins", "203.0.113.0/24", "198.51.100.0/24")}
	cfg.Schedules = []model.Schedule{{Name: "office", Days: []string{"monday"}, Start: "09:00", End: "17:00"}}
	cfg.Rules = []model.Rule{adminAccept("admin", "ops"), wanAccept("other")}
	return cfg
}

func TestLostAcceptRaisesMayLockOutWithoutAntiLockout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
	}{
		{"removed", func(c *model.Config) { c.Rules = c.Rules[1:] }},
		{"disabled", func(c *model.Config) { c.Rules[0].Enabled = false }},
		{"turned into a drop", func(c *model.Config) { c.Rules[0].Action = model.ActionDrop }},
		{"turned into a reject", func(c *model.Config) { c.Rules[0].Action = model.ActionReject }},
		{"narrowed off the ports", func(c *model.Config) { c.Rules[0].Destination.Ports = []string{"8080"} }},
		{"UDP only", func(c *model.Config) { c.Rules[0].Protocol = model.ProtocolUDP }},
		{"another destination", func(c *model.Config) {
			c.Rules[0].Destination = model.Endpoint{Addresses: []string{"198.51.100.7"}, Ports: []string{"22"}}
		}},
		{"a destination zone", func(c *model.Config) { c.Rules[0].DestZone = "wan" }},
		{"a source that is narrower", func(c *model.Config) { c.Rules[0].Source = model.Endpoint{Addresses: []string{"203.0.113.0/24"}} }},
		{"a source that is another alias", func(c *model.Config) { c.Rules[0].Source = model.Endpoint{Alias: "admins"} }},
		{"a source with a port", func(c *model.Config) { c.Rules[0].Source = model.Endpoint{Ports: []string{"1024-65535"}} }},
		{"an inverted source", func(c *model.Config) {
			c.Rules[0].Source = model.Endpoint{Addresses: []string{"203.0.113.0/24"}, NotAddresses: true}
		}},
		{"a schedule gained", func(c *model.Config) { c.Rules[0].Schedule = "office" }},
		{"a limit gained", func(c *model.Config) { c.Rules[0].Limit = &model.RateLimit{Rate: 5, Unit: model.PerMinute} }},
		{"moved to another zone", func(c *model.Config) { c.Rules[0].Zone = "lan" }},
	} {
		saved := lostSaved()
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		if codes := codesOf(got, KindRule, "admin"); !hasCode(codes, CodeMayLockOut) || hasCode(codes, CodeCloses) {
			t.Errorf("%s: admin has codes %v, want may_lock_out and no note", tc.name, codes)
		}
	}
}

func TestLostAcceptChangedAfterItHadASourceOrLimit(t *testing.T) {
	t.Parallel()
	saved := lostSaved()
	saved.Rules[0].Source = model.Endpoint{Alias: "admins"}
	saved.Rules[0].Schedule = "office"
	saved.Rules[0].Limit = &model.RateLimit{Rate: 10, Unit: model.PerMinute}
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		lost bool
	}{
		{"nothing", func(*model.Config) {}, false},
		{"the alias loses a network", func(c *model.Config) { c.Aliases[0].Entries = []string{"203.0.113.0/24"} }, true},
		{"the alias gains a network", func(c *model.Config) { c.Aliases[0].Entries = append(c.Aliases[0].Entries, "192.0.2.0/24") }, true},
		{"the source becomes open", func(c *model.Config) { c.Rules[0].Source = model.Endpoint{} }, false},
		{"the schedule is dropped", func(c *model.Config) { c.Rules[0].Schedule = "" }, false},
		{"the schedule's window changes", func(c *model.Config) { c.Schedules[0].End = "12:00" }, true},
		{"the schedule's description changes", func(c *model.Config) { c.Schedules[0].Description = "Opening hours" }, false},
		{"the limit is dropped", func(c *model.Config) { c.Rules[0].Limit = nil }, false},
		{"the limit is the same", func(c *model.Config) { c.Rules[0].Limit = &model.RateLimit{Rate: 10, Unit: model.PerMinute} }, false},
		{"the limit is lower", func(c *model.Config) { c.Rules[0].Limit.Rate = 2 }, true},
	} {
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		if codes := codesOf(got, KindRule, "admin"); tc.lost && !hasCode(codes, CodeMayLockOut) || !tc.lost && (hasCode(codes, CodeMayLockOut) || hasCode(codes, CodeCloses)) {
			t.Errorf("%s: codes %v, want lost = %v", tc.name, codes, tc.lost)
		}
	}
}

func hasCode(codes []string, code string) bool {
	for _, c := range codes {
		if c == code {
			return true
		}
	}
	return false
}

func TestLostAcceptLeftAloneRaisesNothing(t *testing.T) {
	t.Parallel()
	saved := lostSaved()
	saved.Rules[0].Source = model.Endpoint{Addresses: []string{"203.0.113.0/24"}}
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
	}{
		{"nothing", func(*model.Config) {}},
		{"the source turned open", func(c *model.Config) { c.Rules[0].Source = model.Endpoint{} }},
		{"a wider port range", func(c *model.Config) { c.Rules[0].Destination.Ports = []string{"1-65535"} }},
		{"no ports at all", func(c *model.Config) { c.Rules[0].Destination.Ports = nil }},
		{"logging on", func(c *model.Config) { c.Rules[0].Log = true }},
		{"the protocol widened", func(c *model.Config) { c.Rules[0].Protocol = model.ProtocolAny }},
		{"an unrelated rule removed", func(c *model.Config) { c.Rules = c.Rules[:1] }},
		{"moved below another rule", func(c *model.Config) { c.Rules[0], c.Rules[1] = c.Rules[1], c.Rules[0] }},
	} {
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		for _, code := range codesOf(got, KindRule, "admin") {
			if code == CodeMayLockOut || code == CodeCloses {
				t.Errorf("%s: admin has %v", tc.name, codesOf(got, KindRule, "admin"))
			}
		}
	}
}

func TestLostAcceptWithAntiLockoutIsOnlyANote(t *testing.T) {
	t.Parallel()
	saved := lostSaved()
	saved.Zones[2].AntiLockout = model.AntiLockout{Enabled: true}
	remove := func(c *model.Config) { c.Rules = c.Rules[1:] }
	got := DraftRisks(saved, draftOf(t, saved, remove))
	wantCodes(t, "anti-lockout with no sources", got, KindRule, "admin", CodeCloses)

	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		want []string
	}{
		{"a source list", func(c *model.Config) { c.Zones[2].AntiLockout.Sources = []string{"203.0.113.0/24"} }, []string{CodeMayLockOut}},
		{"the SSH port at zero", func(c *model.Config) { c.System.Management.SSHPort = 0 }, []string{CodeMayLockOut}},
		{"the web port at zero", func(c *model.Config) { c.System.Management.WebPort = 0 }, []string{CodeMayLockOut}},
		{"anti-lockout off", func(c *model.Config) { c.Zones[2].AntiLockout.Enabled = false }, []string{CodeMayLockOut}},
		{"the zone deleted", func(c *model.Config) { c.Zones = c.Zones[:2] }, []string{CodeMayLockOut}},
	} {
		got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { remove(c); tc.edit(c) }))
		wantCodes(t, tc.name, got, KindRule, "admin", tc.want...)
	}

	only22 := lostSaved()
	only22.Zones[2].AntiLockout = model.AntiLockout{Enabled: true}
	only22.Rules[0].Destination.Ports = []string{"22"}
	got = DraftRisks(only22, draftOf(t, only22, func(c *model.Config) { remove(c); c.System.Management.WebPort = 0 }))
	wantCodes(t, "the web port at zero and a rule that covered only SSH", got, KindRule, "admin", CodeCloses)
	got = DraftRisks(only22, draftOf(t, only22, func(c *model.Config) { remove(c); c.System.Management.SSHPort = 0 }))
	wantCodes(t, "the SSH port at zero and a rule that covered SSH", got, KindRule, "admin", CodeMayLockOut)
}

func TestLostAcceptThatNeverReachedTheManagementPorts(t *testing.T) {
	t.Parallel()
	saved := base()
	web := rule("web", "ops", model.ActionAccept, model.ProtocolTCP)
	web.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}
	toSelf := rule("dns", "ops", model.ActionAccept, model.ProtocolUDP)
	toSelf.Destination = model.Endpoint{Self: true, Ports: []string{"53"}}
	saved.Aliases = []model.Alias{{Name: "unset", Type: model.AliasPorts}}
	nullPorts := rule("unset-ports", "ops", model.ActionAccept, model.ProtocolTCP)
	nullPorts.Destination = model.Endpoint{Self: true, PortAlias: "unset"}
	saved.Rules = []model.Rule{web, toSelf, nullPorts}
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Rules = nil }))
	if s := summary(got); len(s) != 3 || s[0] != "rule/web:closes" || s[1] != "rule/dns:closes" || s[2] != "rule/unset-ports:closes" {
		t.Errorf("three accepts removed = %v, want a closes note for each and no lock-out", s)
	}
}

func TestLostAcceptOfARuleThatNamesAnAliasForItsPorts(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Aliases = []model.Alias{portsAlias("mgmt", "22", "9443")}
	r := rule("admin", "ops", model.ActionAccept, model.ProtocolTCP)
	r.Destination = model.Endpoint{Self: true, PortAlias: "mgmt"}
	saved.Rules = []model.Rule{r}
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Aliases[0].Entries = []string{"8080"} }))
	wantCodes(t, "the ports alias loses both", got, KindRule, "admin", CodeMayLockOut, CodeRouterItself)
}

func wantMayLockOut(t *testing.T, name string, risks []Risk) {
	t.Helper()
	if codes := codesOf(risks, KindRule, "admin"); !hasCode(codes, CodeMayLockOut) || hasCode(codes, CodeCloses) {
		t.Errorf("%s: admin has codes %v, want may_lock_out and no note (%v)", name, codes, summary(risks))
	}
}

func wantNoLoss(t *testing.T, name string, risks []Risk) {
	t.Helper()
	if codes := codesOf(risks, KindRule, "admin"); hasCode(codes, CodeMayLockOut) || hasCode(codes, CodeCloses) {
		t.Errorf("%s: admin has codes %v, want neither may_lock_out nor a note (%v)", name, codes, summary(risks))
	}
}

func TestLostAcceptLosingOneOfTheTwoManagementPorts(t *testing.T) {
	t.Parallel()
	fetchedPorts := func(c *model.Config) {
		c.Aliases = []model.Alias{{Name: "feed", Type: model.AliasPorts, Entries: []string{"https://lists.example.net/ports.txt"}}}
		c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias = nil, "feed"
	}
	writtenPortsAlias := func(c *model.Config) {
		c.Aliases = []model.Alias{portsAlias("mgmt", "22", "9443")}
		c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias = nil, "mgmt"
	}
	for _, tc := range []struct {
		name  string
		setup func(*model.Config)
		edit  func(*model.Config)
		lost  bool
	}{
		{"the web port dropped", nil, func(c *model.Config) { c.Rules[0].Destination.Ports = []string{"22"} }, true},
		{"the SSH port dropped", nil, func(c *model.Config) { c.Rules[0].Destination.Ports = []string{"9443"} }, true},
		{"one port swapped for another", nil, func(c *model.Config) { c.Rules[0].Destination.Ports = []string{"22", "8080"} }, true},
		{"a range that holds both", nil, func(c *model.Config) { c.Rules[0].Destination.Ports = []string{"20-30", "9000-9999"} }, false},
		{"every port", nil, func(c *model.Config) { c.Rules[0].Destination.Ports = nil }, false},
		{"the web port changes with the rule", nil, func(c *model.Config) { c.System.Management.WebPort = 9444 }, true},
		{"a ports alias with the two ports", func(c *model.Config) {
			c.Aliases = []model.Alias{portsAlias("mgmt", "22", "9443")}
		}, func(c *model.Config) { c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias = nil, "mgmt" }, false},
		{"a ports alias that loses a port", func(c *model.Config) {
			c.Aliases = []model.Alias{portsAlias("mgmt", "22", "9443")}
			c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias = nil, "mgmt"
		}, func(c *model.Config) { c.Aliases[0].Entries = []string{"22"} }, true},
		{"a hand-written ports alias with no entries key", func(c *model.Config) {
			c.Aliases = []model.Alias{{Name: "unset", Type: model.AliasPorts}}
		}, func(c *model.Config) { c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias = nil, "unset" }, true},
		{"a hand-written ports alias with no entries key, inverted, which matches every port", func(c *model.Config) {
			c.Aliases = []model.Alias{{Name: "unset", Type: model.AliasPorts}}
		}, func(c *model.Config) {
			c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias, c.Rules[0].Destination.NotPorts = nil, "unset", true
		}, false},
		{"a hand-written ports alias with no entries", func(c *model.Config) {
			c.Aliases = []model.Alias{{Name: "none", Type: model.AliasPorts, Entries: []string{}}}
		}, func(c *model.Config) { c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias = nil, "none" }, true},
		{"the same, inverted, which matches every port", func(c *model.Config) {
			c.Aliases = []model.Alias{{Name: "none", Type: model.AliasPorts, Entries: []string{}}}
		}, func(c *model.Config) {
			c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias, c.Rules[0].Destination.NotPorts = nil, "none", true
		}, false},
		{"written ports turned into a ports alias filled from a URL", func(c *model.Config) {
			c.Aliases = []model.Alias{{Name: "feed", Type: model.AliasPorts, Entries: []string{"https://lists.example.net/ports.txt"}}}
		}, func(c *model.Config) { c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias = nil, "feed" }, true},
		{"a ports alias filled from a URL, left as it was", fetchedPorts, func(*model.Config) {}, false},
		{"a ports alias filled from a URL, another URL", fetchedPorts, func(c *model.Config) {
			c.Aliases[0].Entries = []string{"https://lists.example.net/ports-v2.txt"}
		}, true},
		{"a ports alias filled from a URL, another alias", func(c *model.Config) {
			fetchedPorts(c)
			c.Aliases = append(c.Aliases, model.Alias{Name: "other", Type: model.AliasPorts, Entries: []string{"https://lists.example.net/other.txt"}})
		}, func(c *model.Config) { c.Rules[0].Destination.PortAlias = "other" }, true},
		{"a mixed ports alias that loses its written ports", func(c *model.Config) {
			c.Aliases = []model.Alias{{Name: "feed", Type: model.AliasPorts, Entries: []string{"https://lists.example.net/ports.txt", "22", "9443"}}}
			c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias = nil, "feed"
		}, func(c *model.Config) { c.Aliases[0].Entries = []string{"https://lists.example.net/ports.txt"} }, true},
		{"a ports alias filled from a URL, inverted", fetchedPorts, func(c *model.Config) { c.Rules[0].Destination.NotPorts = true }, true},
		{"a written ports alias that gains a URL and keeps both ports", writtenPortsAlias, func(c *model.Config) {
			c.Aliases[0].Entries = append(c.Aliases[0].Entries, "https://lists.example.net/ports.txt")
		}, false},
		{"the same, with the web port a range", writtenPortsAlias, func(c *model.Config) {
			c.Aliases[0].Entries = []string{"https://lists.example.net/ports.txt", "22", "9000-9999"}
		}, false},
		{"a written ports alias that gains a URL and drops a port", writtenPortsAlias, func(c *model.Config) {
			c.Aliases[0].Entries = []string{"22", "https://lists.example.net/ports.txt"}
		}, true},
		{"a written ports alias that gains a URL, inverted", writtenPortsAlias, func(c *model.Config) {
			c.Aliases[0].Entries = append(c.Aliases[0].Entries, "https://lists.example.net/ports.txt")
			c.Rules[0].Destination.NotPorts = true
		}, true},
		{"a ports alias that is no ports alias any more", func(c *model.Config) {
			c.Aliases = []model.Alias{portsAlias("mgmt", "22", "9443")}
			c.Rules[0].Destination.Ports, c.Rules[0].Destination.PortAlias = nil, "mgmt"
		}, func(c *model.Config) { c.Aliases[0].Type = model.AliasHosts }, true},
	} {
		saved := lostSaved()
		if tc.setup != nil {
			tc.setup(saved)
		}
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		if tc.lost {
			wantMayLockOut(t, tc.name, got)
		} else {
			wantNoLoss(t, tc.name, got)
		}
	}
}

func TestLostAcceptWhoseDestinationChanged(t *testing.T) {
	t.Parallel()
	toRouterV4 := func(c *model.Config) {
		c.Rules[0].Source = model.Endpoint{Addresses: []string{"198.51.100.0/24"}}
	}
	dest := func(e model.Endpoint) func(*model.Config) {
		return func(c *model.Config) {
			e.Ports = c.Rules[0].Destination.Ports
			c.Rules[0].Destination = e
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(*model.Config)
		edit  func(*model.Config)
		lost  bool
	}{
		{"inverted around the router's outside address", nil, dest(model.Endpoint{Addresses: []string{"198.51.100.1"}, NotAddresses: true}), true},
		{"Self inverted", nil, dest(model.Endpoint{Self: true, NotAddresses: true}), true},
		{"an IPv6 address for an IPv4-only source", toRouterV4, dest(model.Endpoint{Addresses: []string{"2001:db8::1"}}), true},
		{"an IPv6 /0 for an IPv4-only source", toRouterV4, dest(model.Endpoint{Addresses: []string{"::/0"}}), true},
		{"one address of the router", nil, dest(model.Endpoint{Addresses: []string{"192.0.2.1"}}), true},
		{"an IPv4 /0, which drops IPv6", nil, dest(model.Endpoint{Addresses: []string{"0.0.0.0/0"}}), true},
		{"a list filled from a URL", func(c *model.Config) {
			c.Aliases = []model.Alias{{Name: "feed", Type: model.AliasHosts, Entries: []string{"https://lists.example.net/hosts.txt"}}}
		}, dest(model.Endpoint{Alias: "feed"}), true},
		{"a WireGuard peer", func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, model.Interface{Name: "wg0", Zone: "lan", Enabled: true, WireGuard: &model.WireGuard{
				Peers: []model.WireGuardPeer{{Name: "laptop", Enabled: true, AllowedIPs: []string{"192.0.2.0/25"}}}}})
		}, dest(model.Endpoint{Peer: "wg0/laptop"}), true},
		{"Self written as the open destination", nil, dest(model.Endpoint{}), false},
		{"Self left as it was", nil, func(*model.Config) {}, false},
		{"an address of the router widened to Self", func(c *model.Config) {
			c.Rules[0].Destination.Self, c.Rules[0].Destination.Addresses = false, []string{"192.0.2.1"}
		}, dest(model.Endpoint{Self: true}), false},
		{"an address of the router widened to every destination", func(c *model.Config) {
			c.Rules[0].Destination.Self, c.Rules[0].Destination.Addresses = false, []string{"192.0.2.1"}
		}, dest(model.Endpoint{}), false},
		{"an alias that loses the router", func(c *model.Config) {
			c.Aliases = []model.Alias{hostsAlias("self_addrs", "192.0.2.1", "2001:db8::1")}
			c.Rules[0].Destination.Self, c.Rules[0].Destination.Alias = false, "self_addrs"
		}, func(c *model.Config) { c.Aliases[0].Entries = []string{"198.51.100.1"} }, true},
		{"an alias that gains an address", func(c *model.Config) {
			c.Aliases = []model.Alias{hostsAlias("self_addrs", "192.0.2.1", "2001:db8::1")}
			c.Rules[0].Destination.Self, c.Rules[0].Destination.Alias = false, "self_addrs"
		}, func(c *model.Config) { c.Aliases[0].Entries = append(c.Aliases[0].Entries, "192.0.2.77") }, true},
	} {
		saved := lostSaved()
		if tc.setup != nil {
			tc.setup(saved)
		}
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		if tc.lost {
			wantMayLockOut(t, tc.name, got)
		} else {
			wantNoLoss(t, tc.name, got)
		}
	}
}

func TestLostAcceptWhoseSourcePeerLostAnAddress(t *testing.T) {
	t.Parallel()
	saved := lostSaved()
	saved.Interfaces = append(saved.Interfaces, model.Interface{Name: "wg0", Zone: "ops", Enabled: true, WireGuard: &model.WireGuard{
		Peers: []model.WireGuardPeer{{Name: "laptop", Enabled: true, AllowedIPs: []string{"192.0.2.0/25", "192.0.2.200/32"}}},
	}})
	saved.Rules[0].Source = model.Endpoint{Peer: "wg0/laptop"}
	wantNoLoss(t, "nothing changed", DraftRisks(saved, draftOf(t, saved, nil)))
	wantMayLockOut(t, "a peer that loses an address", DraftRisks(saved, draftOf(t, saved, func(c *model.Config) {
		c.Interfaces[2].WireGuard.Peers[0].AllowedIPs = []string{"192.0.2.0/25"}
	})))
}

func TestWideningADestinationKeepsEveryFamily(t *testing.T) {
	t.Parallel()
	cfg := lostSaved()
	was := rule("admin", "ops", model.ActionAccept, model.ProtocolTCP)
	was.Source = model.Endpoint{Addresses: []string{"198.51.100.0/24"}}
	was.Destination = model.Endpoint{Addresses: []string{"192.0.2.1"}, Ports: []string{"22"}}
	now := was
	now.Destination = model.Endpoint{Self: true, Ports: []string{"22"}}
	pc := newPairCache(newConfigCache(cfg), newConfigCache(cfg))
	if pc.destinationNarrowed(&was, &now) {
		t.Error("an address widened to Self narrows it")
	}
	now.Source = model.Endpoint{Addresses: []string{"2001:db8::/32"}}
	if !pc.destinationNarrowed(&was, &now) {
		t.Error("a widened destination with a source that lost its only family does not narrow it")
	}
	now.Source = model.Endpoint{}
	if pc.destinationNarrowed(&was, &now) {
		t.Error("a widened destination with an open source narrows it")
	}
}

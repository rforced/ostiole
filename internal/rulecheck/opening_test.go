package rulecheck

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
)

// openingSaved is a router whose wan zone has an interface, no anti-lockout
// and no rules, and whose lan zone has anti-lockout and no rules. Zones are wan,
// lan and ops, in that order; interfaces eth1 (lan) and eth0 (wan).
func openingSaved() *model.Config {
	cfg := base()
	cfg.Interfaces[1].BlockPrivate = false
	return cfg
}

func TestOpeningAnOutsideInterfaceMovedInside(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		want bool
	}{
		{"moved to an inside zone", func(c *model.Config) { c.Interfaces[1].Zone = "ops" }, true},
		{"moved to a zone with anti-lockout", func(c *model.Config) { c.Interfaces[1].Zone = "lan" }, true},
		{"left in no zone, which drops all it receives", func(c *model.Config) { c.Interfaces[1].Zone = "" }, false},
		{"its zone is no longer external", func(c *model.Config) { c.Zones[0].External = false }, true},
		{"moved to another external zone", func(c *model.Config) {
			c.Zones = append(c.Zones, model.Zone{Name: "wan2", External: true})
			c.Interfaces[1].Zone = "wan2"
		}, false},
		{"turned off", func(c *model.Config) { c.Interfaces[1].Enabled = false }, false},
		{"removed", func(c *model.Config) { c.Interfaces = c.Interfaces[:1] }, false},
		{"an inside interface moved to another inside zone", func(c *model.Config) { c.Interfaces[0].Zone = "ops" }, false},
		{"an inside interface moved to the outside", func(c *model.Config) { c.Interfaces[0].Zone = "wan" }, false},
	} {
		saved := openingSaved()
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		codes := codesOf(got, KindInterface, "eth0")
		if tc.want {
			wantCodes(t, tc.name, got, KindInterface, "eth0", CodeOpensWAN)
		} else if len(codes) != 0 {
			t.Errorf("%s: eth0 has %v", tc.name, codes)
		}
	}

	// An interface that was off did not face the outside.
	saved := openingSaved()
	saved.Interfaces[1].Enabled = false
	wantNothing(t, "an interface that was off", DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Interfaces[1].Zone = "ops" })))
}

func TestOpeningAnUplinkChangedToPPPoEIsNothing(t *testing.T) {
	t.Parallel()
	saved := openingSaved()
	draft := draftOf(t, saved, func(c *model.Config) {
		c.Interfaces[1].Zone = ""
		c.Interfaces = append(c.Interfaces, model.Interface{Name: "ppp0", Zone: "wan", Enabled: true,
			PPPoE: &model.PPPoE{Parent: "eth0"}, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}})
	})
	wantNothing(t, "eth0 under a PPPoE session in wan", DraftRisks(saved, draft))
}

func TestOpeningAnInterfaceMovedInsideAlsoJoiningThePrivateBlockedListIsOneRisk(t *testing.T) {
	t.Parallel()
	saved := openingSaved()
	saved.Interfaces[1].BlockPrivate = true
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Interfaces[1].Zone = "lan" }))
	wantCodes(t, "moved into a zone with anti-lockout", got, KindInterface, "eth0", CodeOpensWAN, CodeMayLockOut)
	if len(got) != 1 {
		t.Errorf("risks = %v", summary(got))
	}
}

func TestOpeningAntiLockoutOnAnOutsideZone(t *testing.T) {
	t.Parallel()
	listed := func(c *model.Config) {
		c.Zones[0].AntiLockout = model.AntiLockout{Enabled: true, Sources: []string{"203.0.113.0/24"}}
	}
	for _, tc := range []struct {
		name  string
		setup func(*model.Config)
		edit  func(*model.Config)
		want  bool
	}{
		{"turned on", nil, func(c *model.Config) { c.Zones[0].AntiLockout.Enabled = true }, true},
		{"turned on with sources", nil, func(c *model.Config) { listed(c) }, true},
		{"turned on with one management port at zero", nil, func(c *model.Config) {
			c.Zones[0].AntiLockout.Enabled = true
			c.System.Management.SSHPort = 0
		}, true},
		{"turned on with both management ports at zero", nil, func(c *model.Config) {
			c.Zones[0].AntiLockout.Enabled = true
			c.System.Management.WebPort, c.System.Management.SSHPort = 0, 0
		}, false},
		{"a source added", listed, func(c *model.Config) {
			c.Zones[0].AntiLockout.Sources = []string{"203.0.113.0/24", "198.51.100.0/24"}
		}, true},
		{"a source replaced", listed, func(c *model.Config) { c.Zones[0].AntiLockout.Sources = []string{"198.51.100.0/24"} }, true},
		{"the list emptied", listed, func(c *model.Config) { c.Zones[0].AntiLockout.Sources = nil }, true},
		{"a source respelled", listed, func(c *model.Config) { c.Zones[0].AntiLockout.Sources = []string{"203.0.113.0/24"} }, false},
		{"a source removed", func(c *model.Config) {
			listed(c)
			c.Zones[0].AntiLockout.Sources = []string{"203.0.113.0/24", "198.51.100.0/24"}
		}, func(c *model.Config) { c.Zones[0].AntiLockout.Sources = []string{"203.0.113.0/24"} }, false},
		{"the ports no longer zero", func(c *model.Config) {
			listed(c)
			c.System.Management.WebPort, c.System.Management.SSHPort = 0, 0
		}, func(c *model.Config) { c.System.Management.WebPort = 9443 }, true},
		{"a description", listed, func(c *model.Config) { c.Zones[0].Description = "Internet" }, false},
		{"left as it was", listed, func(*model.Config) {}, false},
		{"turned off", listed, func(c *model.Config) { c.Zones[0].AntiLockout.Enabled = false }, false},
	} {
		saved := openingSaved()
		if tc.setup != nil {
			tc.setup(saved)
		}
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		if codes := codesOf(got, KindZone, "wan"); slices.Contains(codes, CodeOpensWAN) != tc.want {
			t.Errorf("%s: wan has %v, want opens_wan = %v", tc.name, codes, tc.want)
		}
	}
}

func TestOpeningAnAntiLockoutZoneTurnedOutside(t *testing.T) {
	t.Parallel()
	saved := openingSaved()
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Zones[1].External = true }))
	wantCodes(t, "lan with anti-lockout and no rules", got, KindZone, "lan", CodeOpensWAN)
	if len(got) != 1 {
		t.Errorf("risks = %v, want the zone alone", summary(got))
	}

	// A zone that is outside and has anti-lockout is one risk, whatever else
	// the draft did to it, and its accept rules are the ones of their own.
	withRule := openingSaved()
	r := rule("lan-in", "lan", model.ActionAccept, model.ProtocolTCP)
	r.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}
	withRule.Rules = []model.Rule{r}
	got = DraftRisks(withRule, draftOf(t, withRule, func(c *model.Config) {
		c.Zones[1].External = true
		c.Zones[1].AntiLockout.Sources = []string{"203.0.113.0/24"}
	}))
	if s := summary(got); !slices.Equal(s, []string{"rule/lan-in:opens_wan", "zone/lan:opens_wan,may_lock_out"}) {
		t.Errorf("risks = %v", s)
	}

	wanNew := openingSaved()
	got = DraftRisks(wanNew, draftOf(t, wanNew, func(c *model.Config) {
		c.Zones = append(c.Zones, model.Zone{Name: "wan2", External: true, AntiLockout: model.AntiLockout{Enabled: true}})
		c.Interfaces = append(c.Interfaces, model.Interface{Name: "eth3", Zone: "wan2", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}})
	}))
	wantCodes(t, "a new external zone with anti-lockout and an interface", got, KindZone, "wan2", CodeOpensWAN)

	// With no enabled interface the renderer writes no accept, so nothing is open.
	noInterface := openingSaved()
	wantNothing(t, "a new external zone with anti-lockout and no interface", DraftRisks(noInterface, draftOf(t, noInterface, func(c *model.Config) {
		c.Zones = append(c.Zones, model.Zone{Name: "wan2", External: true, AntiLockout: model.AntiLockout{Enabled: true}})
	})))
}

func TestOpeningAntiLockoutOnAnInsideZoneIsNothingNew(t *testing.T) {
	t.Parallel()
	saved := openingSaved()
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
	}{
		{"turned on", func(c *model.Config) { c.Zones[2].AntiLockout = model.AntiLockout{Enabled: true} }},
		{"turned on with sources", func(c *model.Config) {
			c.Zones[2].AntiLockout = model.AntiLockout{Enabled: true, Sources: []string{"203.0.113.0/24"}}
		}},
	} {
		wantNothing(t, tc.name, DraftRisks(saved, draftOf(t, saved, tc.edit)))
	}
	listed := openingSaved()
	listed.Zones[1].AntiLockout.Sources = []string{"203.0.113.0/24"}
	wantNothing(t, "a source added on an inside zone", DraftRisks(listed, draftOf(t, listed, func(c *model.Config) {
		c.Zones[1].AntiLockout.Sources = []string{"203.0.113.0/24", "198.51.100.0/24"}
	})))
	wantNothing(t, "a list emptied on an inside zone", DraftRisks(listed, draftOf(t, listed, func(c *model.Config) { c.Zones[1].AntiLockout.Sources = nil })))
}

func TestOpeningAManagementPortThatWasZero(t *testing.T) {
	t.Parallel()
	onWAN := func(web, ssh uint16) func(*model.Config) {
		return func(c *model.Config) {
			c.Zones[0].AntiLockout = model.AntiLockout{Enabled: true}
			c.System.Management.WebPort, c.System.Management.SSHPort = web, ssh
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(*model.Config)
		edit  func(*model.Config)
		want  bool
	}{
		{"the web port from zero to the default", onWAN(0, 22), func(c *model.Config) { c.System.Management.WebPort = model.DefaultWebPort }, true},
		{"the web port from zero to another", onWAN(0, 22), func(c *model.Config) { c.System.Management.WebPort = 8443 }, true},
		{"the SSH port from zero to the default", onWAN(model.DefaultWebPort, 0), func(c *model.Config) { c.System.Management.SSHPort = 22 }, true},
		{"a port that moves to another number", onWAN(model.DefaultWebPort, 22), func(c *model.Config) { c.System.Management.SSHPort = 2222 }, false},
		{"a port that goes to zero", onWAN(model.DefaultWebPort, 22), func(c *model.Config) { c.System.Management.SSHPort = 0 }, false},
	} {
		saved := openingSaved()
		tc.setup(saved)
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		codes := codesOf(got, KindZone, "wan")
		if slices.Contains(codes, CodeOpensWAN) != tc.want {
			t.Errorf("%s: wan has %v, want opens_wan = %v (%v)", tc.name, codes, tc.want, summary(got))
		}
	}
}

func TestOpeningAnInterfaceMovedIntoAnOutsideZoneWithAntiLockout(t *testing.T) {
	t.Parallel()
	saved := openingSaved()
	saved.Zones = append(saved.Zones, model.Zone{Name: "wan2", External: true, AntiLockout: model.AntiLockout{Enabled: true}})
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Interfaces[1].Zone = "wan2" }))
	wantCodes(t, "eth0 moved from a bare uplink zone", got, KindZone, "wan2", CodeOpensWAN)
	if codes := codesOf(got, KindInterface, "eth0"); len(codes) != 0 {
		t.Errorf("an outside interface moved to another outside zone: %v", codes)
	}

	// The interface was open on both zones' terms already: nothing is newly open.
	both := openingSaved()
	both.Zones[0].AntiLockout = model.AntiLockout{Enabled: true}
	both.Zones = append(both.Zones, model.Zone{Name: "wan2", External: true, AntiLockout: model.AntiLockout{Enabled: true}})
	wantNothing(t, "an interface between two zones with the same terms", DraftRisks(both, draftOf(t, both, func(c *model.Config) { c.Interfaces[1].Zone = "wan2" })))

	// Moving it to a zone that lets in any source widens what a list let in.
	listed := openingSaved()
	listed.Zones[0].AntiLockout = model.AntiLockout{Enabled: true, Sources: []string{"203.0.113.0/24"}}
	listed.Zones = append(listed.Zones, model.Zone{Name: "wan2", External: true, AntiLockout: model.AntiLockout{Enabled: true}})
	got = DraftRisks(listed, draftOf(t, listed, func(c *model.Config) { c.Interfaces[1].Zone = "wan2" }))
	wantCodes(t, "an interface moved to a zone that takes any source", got, KindZone, "wan2", CodeOpensWAN)
}

func TestOpeningNamesTheManagementPortsThatAreOpen(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		web, ssh uint16
		want     string
	}{
		{model.DefaultWebPort, 22, "web and SSH ports"},
		{model.DefaultWebPort, 0, "web port"},
		{0, 22, "SSH port"},
	} {
		saved := openingSaved()
		saved.System.Management.WebPort, saved.System.Management.SSHPort = tc.web, tc.ssh
		got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Zones[0].AntiLockout = model.AntiLockout{Enabled: true} }))
		if len(got) != 1 || !strings.Contains(got[0].Text, "router's "+tc.want+" open") {
			t.Errorf("ports %d and %d: %+v, want the sentence to name the %s", tc.web, tc.ssh, got, tc.want)
		}
	}
}

// bridgeOf is an enabled interface that owns the named ports, in a zone, or with
// none when the zone is empty (which is how a bridge under another is written).
func bridgeOf(name, zone string, members ...string) model.Interface {
	return model.Interface{Name: name, Zone: zone, Enabled: true, Bridge: &model.Bridge{Members: members},
		IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}}
}

func bondOf(name, zone string, members ...string) model.Interface {
	return model.Interface{Name: name, Zone: zone, Enabled: true, Bond: &model.Bond{Members: members, Mode: "active-backup"},
		IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}}
}

// portless takes the zone and the addresses off eth0, as validation asks of a port.
func portless(c *model.Config) {
	c.Interfaces[1].Zone = ""
	c.Interfaces[1].IPv4 = model.IPv4{Mode: model.AddrNone}
	c.Interfaces[1].IPv6 = model.IPv6{Mode: model.AddrNone}
}

func TestOpeningAnUplinkPortEnslavedUnderAnInteriorMaster(t *testing.T) {
	t.Parallel()
	wantOpened := func(name string, edit func(*model.Config), zone string) {
		t.Helper()
		saved := openingSaved()
		got := DraftRisks(saved, draftOf(t, saved, edit))
		wantCodes(t, name, got, KindInterface, "eth0", CodeOpensWAN)
		if len(got) != 1 || got[0].Zone != zone {
			t.Errorf("%s: risks = %+v, want eth0 in %s alone", name, got, zone)
		}
	}
	wantQuiet := func(name string, edit func(*model.Config)) {
		t.Helper()
		saved := openingSaved()
		wantNothing(t, name, DraftRisks(saved, draftOf(t, saved, edit)))
	}

	wantOpened("a LAN bridge that lists the port, which has no zone", func(c *model.Config) {
		portless(c)
		c.Interfaces = append(c.Interfaces, bridgeOf("br0", "lan", "eth0"))
	}, "lan")
	wantOpened("a LAN bridge that lists a port the configuration does not", func(c *model.Config) {
		c.Interfaces = append(c.Interfaces[:1], bridgeOf("br0", "lan", "eth0"))
	}, "lan")
	wantOpened("a bond of the port under a LAN bridge", func(c *model.Config) {
		portless(c)
		c.Interfaces = append(c.Interfaces, bondOf("bond0", "", "eth0"), bridgeOf("br0", "lan", "bond0"))
	}, "lan")
	wantOpened("a LAN bond", func(c *model.Config) {
		portless(c)
		c.Interfaces = append(c.Interfaces, bondOf("bond0", "ops", "eth0"))
	}, "ops")
	wantOpened("a PPPoE session in a LAN zone", func(c *model.Config) {
		portless(c)
		c.Interfaces = append(c.Interfaces, model.Interface{Name: "ppp0", Zone: "lan", Enabled: true, PPPoE: &model.PPPoE{Parent: "eth0"},
			IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}})
	}, "lan")

	wantQuiet("a WAN bridge that lists the port", func(c *model.Config) {
		portless(c)
		c.Interfaces = append(c.Interfaces, bridgeOf("brw", "wan", "eth0"))
	})
	wantQuiet("a bond of the port under a WAN bridge", func(c *model.Config) {
		portless(c)
		c.Interfaces = append(c.Interfaces, bondOf("bond0", "", "eth0"), bridgeOf("brw", "wan", "bond0"))
	})
	wantQuiet("a WAN bond", func(c *model.Config) {
		portless(c)
		c.Interfaces = append(c.Interfaces, bondOf("bond0", "wan", "eth0"))
	})
	wantQuiet("a LAN bridge that is switched off", func(c *model.Config) {
		portless(c)
		br := bridgeOf("br0", "lan", "eth0")
		br.Enabled = false
		c.Interfaces = append(c.Interfaces, br)
	})
	wantQuiet("a bridge under a master that is switched off", func(c *model.Config) {
		portless(c)
		top := bridgeOf("br0", "lan", "bond0")
		top.Enabled = false
		c.Interfaces = append(c.Interfaces, bondOf("bond0", "", "eth0"), top)
	})
	wantQuiet("a port that nothing owns and that has no zone", portless)
	wantQuiet("two bridges that list each other", func(c *model.Config) {
		portless(c)
		c.Interfaces = append(c.Interfaces, bridgeOf("a", "", "b"), bridgeOf("b", "", "a", "eth0"))
	})
}

func TestOpeningAPortThatWasUnderAnOutsideMaster(t *testing.T) {
	t.Parallel()
	saved := openingSaved()
	saved.Interfaces = append(saved.Interfaces[:1], bridgeOf("brw", "wan"), bondOf("bondw", "", "eth0"))
	saved.Interfaces[1].Bridge.Members = []string{"bondw"}
	saved.Interfaces = append(saved.Interfaces, bridgeOf("br0", "lan"))
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) {
		c.Interfaces[1].Bridge.Members = nil
		c.Interfaces[3].Bridge.Members = []string{"bondw"}
	}))
	if s := summary(got); !slices.Equal(s, []string{"interface/bondw:opens_wan"}) {
		t.Errorf("a bond moved from an outside bridge to an inside one: risks = %v, want the bond alone", s)
	}

	// A port listed nowhere but under an outside bridge.
	unlisted := openingSaved()
	unlisted.Interfaces = append(unlisted.Interfaces[:1], bridgeOf("brw", "wan", "eth0"), bridgeOf("br0", "lan"))
	got = DraftRisks(unlisted, draftOf(t, unlisted, func(c *model.Config) {
		c.Interfaces[1].Bridge.Members = nil
		c.Interfaces[2].Bridge.Members = []string{"eth0"}
	}))
	wantCodes(t, "a port nobody listed, moved to an inside bridge", got, KindInterface, "eth0", CodeOpensWAN)
}

// wizardSaved is a two-interface router (eth1 on the lan, eth0 on the wan) set up for management from the WAN, as the
// wizard writes it, with the source list the zone has when sources are given.
func wizardSaved(sources ...string) *model.Config {
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0", ManagementFromWAN: true})
	cfg.Zones[0].AntiLockout.Sources = sources
	return cfg
}

func pppoeOf(name, zone, parent string) model.Interface {
	return model.Interface{Name: name, Zone: zone, Enabled: true, PPPoE: &model.PPPoE{Parent: parent},
		IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}}
}

func vlanOf(name, zone, parent string) model.Interface {
	return model.Interface{Name: name, Zone: zone, Enabled: true, VLAN: &model.VLAN{Parent: parent, ID: 7},
		IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}}
}

type uplink struct {
	name string
	edit func(*model.Config)
}

// uplinks are the shapes the wizard's wan link can take over eth0 alone, the
// plain link first.
func uplinks() []uplink {
	over := func(ifs ...model.Interface) func(*model.Config) {
		return func(c *model.Config) {
			portless(c)
			c.Interfaces = append(c.Interfaces, ifs...)
		}
	}
	return []uplink{
		{"the plain link", func(*model.Config) {}},
		{"PPPoE", over(pppoeOf("ppp0", "wan", "eth0"))},
		{"PPPoE renamed", over(pppoeOf("ppp1", "wan", "eth0"))},
		{"a VLAN", over(vlanOf("eth0.7", "wan", "eth0"))},
		{"a bridge", over(bridgeOf("brw", "wan", "eth0"))},
		{"a bridge renamed", over(bridgeOf("br9", "wan", "eth0"))},
		{"a bond", over(bondOf("bondw", "wan", "eth0"))},
		{"PPPoE over a VLAN", over(vlanOf("eth0.7", "", "eth0"), pppoeOf("ppp0", "wan", "eth0.7"))},
		{"a bridge over a bond", over(bondOf("bondw", "", "eth0"), bridgeOf("brw", "wan", "bondw"))},
	}
}

func TestOpeningAnUplinkThatChangesShapeKeepsTheDoorItHad(t *testing.T) {
	t.Parallel()
	for _, from := range uplinks() {
		for _, to := range uplinks() {
			for _, sources := range [][]string{nil, {"203.0.113.0/24"}} {
				saved := draftOf(t, wizardSaved(sources...), from.edit)
				draft := draftOf(t, wizardSaved(sources...), to.edit)
				wantNothing(t, from.name+" to "+to.name+" with sources "+strings.Join(sources, ","), DraftRisks(saved, draft))
			}
		}
	}

	// A switch that also lets more sources in is an opening, either way.
	listed := wizardSaved("203.0.113.0/24")
	open := func(c *model.Config) { c.Zones[0].AntiLockout.Sources = nil }
	for _, u := range uplinks()[1:] {
		forward := draftOf(t, listed, func(c *model.Config) { u.edit(c); open(c) })
		wantCodes(t, "to "+u.name+", the list emptied", DraftRisks(listed, forward), KindZone, "wan", CodeOpensWAN)
		back := draftOf(t, listed, u.edit)
		wantCodes(t, "back from "+u.name+", the list emptied", DraftRisks(back, draftOf(t, listed, open)), KindZone, "wan", CodeOpensWAN)
	}
}

func TestOpeningALinkJoinedToAnOpenUplink(t *testing.T) {
	t.Parallel()
	listed := []string{"203.0.113.0/24"}
	eth2In := func(z model.Zone) func(*model.Config) {
		return func(c *model.Config) {
			if _, ok := c.Zone(z.Name); !ok {
				c.Zones = append(c.Zones, z)
			}
			c.Interfaces = append(c.Interfaces, model.Interface{Name: "eth2", Zone: z.Name, Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrNone}})
		}
	}
	wan2 := func(al model.AntiLockout) model.Zone {
		return model.Zone{Name: "wan2", External: true, AntiLockout: al}
	}
	for _, tc := range []struct {
		name    string
		sources []string
		setup   func(*model.Config)
		want    bool
	}{
		{"a link the configuration does not list", nil, nil, true},
		{"a link in an outside zone with no anti-lockout", nil, eth2In(wan2(model.AntiLockout{})), true},
		{"a link let in from fewer sources", nil, eth2In(wan2(model.AntiLockout{Enabled: true, Sources: listed})), true},
		{"a link from an inside zone", nil, eth2In(model.Zone{Name: "ops"}), true},
		{"a link open alike", nil, eth2In(wan2(model.AntiLockout{Enabled: true})), false},
		{"a link open to the same sources", listed, eth2In(wan2(model.AntiLockout{Enabled: true, Sources: listed})), false},
		{"a link open to any, joined to an uplink with a list", listed, eth2In(wan2(model.AntiLockout{Enabled: true})), false},
	} {
		for _, master := range []func(string, string, ...string) model.Interface{bridgeOf, bondOf} {
			saved := wizardSaved(tc.sources...)
			if tc.setup != nil {
				tc.setup(saved)
			}
			got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) {
				portless(c)
				if in, ok := c.Interface("eth2"); ok {
					in.Zone, in.IPv4 = "", model.IPv4{Mode: model.AddrNone}
				}
				c.Interfaces = append(c.Interfaces, master("upw", "wan", "eth0", "eth2"))
			}))
			if codes := codesOf(got, KindZone, "wan"); slices.Contains(codes, CodeOpensWAN) != tc.want {
				t.Errorf("%s: wan has %v, want opens_wan = %v (%v)", tc.name, codes, tc.want, summary(got))
			}
		}
	}
}

func TestOpeningAVLANReadsAsItsParent(t *testing.T) {
	t.Parallel()
	saved := wizardSaved()
	wantNothing(t, "a VLAN beside a parent that keeps its door", DraftRisks(saved, draftOf(t, saved, func(c *model.Config) {
		c.Interfaces = append(c.Interfaces, vlanOf("eth0.7", "wan", "eth0"))
	})))
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) {
		c.Interfaces = append(c.Interfaces, vlanOf("eth1.7", "wan", "eth1"))
	}))
	wantCodes(t, "a VLAN in wan over the lan link", got, KindZone, "wan", CodeOpensWAN)

	listed := wizardSaved("203.0.113.0/24")
	got = DraftRisks(listed, draftOf(t, listed, func(c *model.Config) {
		c.Zones = append(c.Zones, model.Zone{Name: "wan2", External: true, AntiLockout: model.AntiLockout{Enabled: true}})
		c.Interfaces = append(c.Interfaces, vlanOf("eth0.7", "wan2", "eth0"))
	}))
	wantCodes(t, "a VLAN beside its parent in a zone that takes any source", got, KindZone, "wan2", CodeOpensWAN)
	if codes := codesOf(got, KindZone, "wan"); len(codes) != 0 {
		t.Errorf("the parent's zone kept its terms: wan has %v", codes)
	}
}

// vlanTagged is vlanOf with another ID.
func vlanTagged(name, zone, parent string, id uint16) model.Interface {
	in := vlanOf(name, zone, parent)
	in.VLAN.ID = id
	return in
}

// vlanTrunk is the wizard's router with eth0 in no zone and its VLAN 7 in wan,
// which holds the door.
func vlanTrunk() *model.Config {
	cfg := wizardSaved()
	portless(cfg)
	cfg.Interfaces = append(cfg.Interfaces, vlanTagged("eth0.7", "wan", "eth0", 7))
	return cfg
}

// wantZoneOpened checks that a zone has opens_wan among its codes, or has not.
func wantZoneOpened(t *testing.T, name string, risks []Risk, zone string, want bool) {
	t.Helper()
	if codes := codesOf(risks, KindZone, zone); slices.Contains(codes, CodeOpensWAN) != want {
		t.Errorf("%s: zone %s has %v, want opens_wan = %v (%v)", name, zone, codes, want, summary(risks))
	}
}

func TestOpeningASiblingVLANIsANewDoor(t *testing.T) {
	t.Parallel()
	wan2 := model.Zone{Name: "wan2", External: true, AntiLockout: model.AntiLockout{Enabled: true}}
	trunk := vlanTrunk()

	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		zone string
		want bool
	}{
		{"another VLAN in a new outside zone that takes any source", func(c *model.Config) {
			c.Zones = append(c.Zones, wan2)
			c.Interfaces = append(c.Interfaces, vlanTagged("eth0.8", "wan2", "eth0", 8))
		}, "wan2", true},
		{"another VLAN in the same zone", func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, vlanTagged("eth0.8", "wan", "eth0", 8))
		}, "wan", true},
		{"the VLAN with another ID", func(c *model.Config) { c.Interfaces[len(c.Interfaces)-1].VLAN.ID = 8 }, "wan", true},
		{"the same VLAN renamed", func(c *model.Config) { c.Interfaces[len(c.Interfaces)-1].Name = "vl7" }, "wan", false},
		{"the same VLAN in a new outside zone that takes any source", func(c *model.Config) {
			c.Zones = append(c.Zones, wan2)
			c.Interfaces = append(c.Interfaces, vlanTagged("vl7", "wan2", "eth0", 7))
		}, "wan2", false},
		{"the parent itself in the zone", func(c *model.Config) {
			c.Interfaces[1].Zone = "wan"
			c.Interfaces[1].IPv4 = model.IPv4{Mode: model.AddrDHCP}
		}, "wan", false},
		{"the VLAN over a bridge of its parent", func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, bridgeOf("brw", "", "eth0"))
			c.Interfaces[len(c.Interfaces)-2].VLAN.Parent = "brw"
		}, "wan", false},
	} {
		wantZoneOpened(t, tc.name, DraftRisks(trunk, draftOf(t, trunk, tc.edit)), tc.zone, tc.want)
	}
}

func TestOpeningVLANsUnderOneBridgeAreEachADoor(t *testing.T) {
	t.Parallel()
	under := func(c *model.Config, members ...string) {
		in, _ := c.Interface("eth0.7")
		in.Zone = ""
		if _, ok := c.Interface("eth0.8"); !ok {
			c.Interfaces = append(c.Interfaces, vlanTagged("eth0.8", "", "eth0", 8))
		}
		if br, ok := c.Interface("brw"); ok {
			br.Bridge.Members = members
			return
		}
		c.Interfaces = append(c.Interfaces, bridgeOf("brw", "wan", members...))
	}

	saved := vlanTrunk()
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { under(c, "eth0.7", "eth0.8") }))
	wantZoneOpened(t, "VLAN 8 joined to the bridge that holds VLAN 7", got, "wan", true)
	got = DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { under(c, "eth0.7") }))
	wantNothing(t, "VLAN 7 alone under a bridge", got)

	both := draftOf(t, saved, func(c *model.Config) { under(c, "eth0.7", "eth0.8") })
	wantNothing(t, "the members reordered", DraftRisks(both, draftOf(t, both, func(c *model.Config) { under(c, "eth0.8", "eth0.7") })))
	wantNothing(t, "a member removed", DraftRisks(both, draftOf(t, both, func(c *model.Config) { under(c, "eth0.8") })))
}

func TestOpeningNestedVLANsAreReadOuterToInner(t *testing.T) {
	t.Parallel()
	wan2 := model.Zone{Name: "wan2", External: true, AntiLockout: model.AntiLockout{Enabled: true}}
	nested := func(wanOn string) *model.Config {
		cfg := wizardSaved()
		portless(cfg)
		zone := func(name string) string {
			if name == wanOn {
				return "wan"
			}
			return ""
		}
		cfg.Interfaces = append(cfg.Interfaces,
			vlanTagged("eth0.10", zone("eth0.10"), "eth0", 10),
			vlanTagged("eth0.10.20", zone("eth0.10.20"), "eth0.10", 20))
		return cfg
	}

	inner := nested("eth0.10.20")
	got := DraftRisks(inner, draftOf(t, inner, func(c *model.Config) {
		c.Zones = append(c.Zones, wan2)
		c.Interfaces = append(c.Interfaces, vlanTagged("eth0.10.30", "wan2", "eth0.10", 30))
	}))
	wantZoneOpened(t, "a sibling of the inner VLAN in a new zone", got, "wan2", true)
	got = DraftRisks(inner, draftOf(t, inner, func(c *model.Config) {
		c.Zones = append(c.Zones, wan2)
		c.Interfaces = append(c.Interfaces, vlanTagged("eth0.20", "wan2", "eth0", 20))
	}))
	wantZoneOpened(t, "the inner ID as an outer VLAN", got, "wan2", true)

	outer := nested("eth0.10")
	wantNothing(t, "the door moved from the VLAN to the one nested in it", DraftRisks(outer, draftOf(t, outer, func(c *model.Config) {
		in, _ := c.Interface("eth0.10")
		in.Zone = ""
		in, _ = c.Interface("eth0.10.20")
		in.Zone = "wan"
	})))
	wantNothing(t, "the door moved back", DraftRisks(inner, draftOf(t, inner, func(c *model.Config) {
		in, _ := c.Interface("eth0.10.20")
		in.Zone = ""
		in, _ = c.Interface("eth0.10")
		in.Zone = "wan"
	})))
}

func TestOpeningAVLANWalkPastItsBoundRaises(t *testing.T) {
	t.Parallel()
	// Each level holds two VLANs over the next one, so the tag stacks double.
	tower := func(levels int) *model.Config {
		cfg := wizardSaved()
		portless(cfg)
		for i := 0; i < levels; i++ {
			zone, next := "", fmt.Sprintf("b%d", i+1)
			if i == 0 {
				zone = "wan"
			}
			a, b := fmt.Sprintf("v%da", i), fmt.Sprintf("v%db", i)
			cfg.Interfaces = append(cfg.Interfaces, bridgeOf(fmt.Sprintf("b%d", i), zone, a, b),
				vlanTagged(a, "", next, uint16(2*i+1)), vlanTagged(b, "", next, uint16(2*i+2)))
		}
		cfg.Interfaces = append(cfg.Interfaces, bridgeOf(fmt.Sprintf("b%d", levels), "", "eth0"))
		return cfg
	}
	small, deep := tower(6), tower(16)
	wantNothing(t, "a tower within the bound, unchanged", DraftRisks(small, draftOf(t, small, nil)))
	wantZoneOpened(t, "a tower past the bound, unchanged", DraftRisks(deep, draftOf(t, deep, nil)), "wan", true)

	loop := wizardSaved()
	portless(loop)
	loop.Interfaces = append(loop.Interfaces, bridgeOf("brw", "wan", "brw.7"), vlanTagged("brw.7", "", "brw", 7))
	if got := newLinks(loop).arrivals("brw"); len(got) != 0 {
		t.Errorf("a bridge whose member is a VLAN over it has arrivals %v, want none", got)
	}
}

func TestOpeningTheWiderSourcesOfAVLANAreNotHiddenByItsParent(t *testing.T) {
	t.Parallel()
	listed := []string{"198.51.100.0/24"}
	saved := wizardSaved()
	saved.Zones = append(saved.Zones, model.Zone{Name: "wan2", External: true, AntiLockout: model.AntiLockout{Enabled: true, Sources: listed}})
	saved.Interfaces = append(saved.Interfaces, vlanTagged("eth0.7", "wan2", "eth0", 7))

	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Zones[len(c.Zones)-1].AntiLockout.Sources = nil }))
	wantZoneOpened(t, "the VLAN's list emptied beside an any-source parent", got, "wan2", true)
	wantZoneOpened(t, "the VLAN's list emptied beside an any-source parent", got, "wan", false)

	got = DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Zones[len(c.Zones)-1].AntiLockout.Sources = []string{"192.0.2.0/24"} }))
	wantZoneOpened(t, "the VLAN's list swapped", got, "wan2", true)
	wantNothing(t, "the same VLAN, unchanged", DraftRisks(saved, draftOf(t, saved, nil)))
}

func TestOpeningAPortFromAnotherOutsideZoneIsItsOwnRisk(t *testing.T) {
	t.Parallel()
	saved := openingSaved()
	saved.Zones = append(saved.Zones, model.Zone{Name: "wan2", External: true})
	saved.Interfaces = append(saved.Interfaces, bridgeOf("brl", "wan2"))
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) {
		portless(c)
		c.Interfaces[len(c.Interfaces)-1].Bridge.Members = []string{"eth0"}
		c.Interfaces[len(c.Interfaces)-1].Zone = "lan"
	}))
	wantCodes(t, "the wan uplink put under a bridge that went inside", got, KindInterface, "eth0", CodeOpensWAN)
	wantCodes(t, "the bridge that went inside", got, KindInterface, "brl", CodeOpensWAN)
}

func TestOpeningAnOutsideBridgeMovedInsideIsOneRisk(t *testing.T) {
	t.Parallel()
	flat := openingSaved()
	portless(flat)
	flat.Interfaces = append(flat.Interfaces, bridgeOf("brw", "wan", "eth0", "eth2", "eth3"))
	nested := wizardSaved()
	portless(nested)
	nested.Interfaces = append(nested.Interfaces, bondOf("bondw", "", "eth0", "eth2"), bridgeOf("brw", "wan", "bondw", "eth3"))
	for _, saved := range []*model.Config{flat, nested} {
		for _, tc := range []struct {
			name string
			edit func(*model.Config)
		}{
			{"moved to lan", func(c *model.Config) { c.Interfaces[len(c.Interfaces)-1].Zone = "lan" }},
			{"its zone no longer external", func(c *model.Config) { c.Zones[0].External = false }},
		} {
			got := DraftRisks(saved, draftOf(t, saved, tc.edit))
			if s := summary(got); !slices.Equal(s, []string{"interface/brw:opens_wan"}) {
				t.Errorf("%s: risks = %v, want the bridge alone", tc.name, s)
			}
		}
	}
}

func TestOpeningTurningOffBridgeVLANFilteringOpensAVLANOnIt(t *testing.T) {
	t.Parallel()
	saved := wizardSaved()
	portless(saved)
	br := bridgeOf("brw", "", "eth0")
	br.Bridge.VLANFiltering = true
	saved.Interfaces = append(saved.Interfaces, br, vlanTagged("brw.7", "wan", "brw", 7))

	if got := newLinks(saved).arrivals("brw.7"); len(got) != 0 {
		t.Errorf("VLAN on a VLAN-filtering bridge has arrivals %v, want none", got)
	}
	draft := draftOf(t, saved, func(c *model.Config) {
		in, _ := c.Interface("brw")
		in.Bridge.VLANFiltering = false
	})
	wantZoneOpened(t, "turning off VLANFiltering on a bridge under a wan VLAN", DraftRisks(saved, draft), "wan", true)
	wantNothing(t, "turning on VLANFiltering on a bridge under a wan VLAN", DraftRisks(draft, saved))
}

func TestOpeningVLANFilteringBridgeStillPassesUntaggedAndMemberVLAN(t *testing.T) {
	t.Parallel()
	untagged := wizardSaved()
	portless(untagged)
	br := bridgeOf("brw", "wan", "eth0")
	br.Bridge.VLANFiltering = true
	untagged.Interfaces = append(untagged.Interfaces, br)
	if got := newLinks(untagged).arrivals("brw"); !slices.Equal(got, []arrival{{"eth0", ""}}) {
		t.Errorf("untagged arrivals on a filtering bridge = %v, want eth0", got)
	}
	wantNothing(t, "turning off VLANFiltering on a bridge that is already in wan", DraftRisks(untagged, draftOf(t, untagged, func(c *model.Config) {
		in, _ := c.Interface("brw")
		in.Bridge.VLANFiltering = false
	})))

	both := draftOf(t, untagged, func(c *model.Config) {
		c.Interfaces = append(c.Interfaces, vlanTagged("brw.7", "wan", "brw", 7))
	})
	wantNothing(t, "turning off VLANFiltering when the bridge itself is also in wan", DraftRisks(both, draftOf(t, both, func(c *model.Config) {
		in, _ := c.Interface("brw")
		in.Bridge.VLANFiltering = false
	})))

	under := wizardSaved()
	portless(under)
	brUnder := bridgeOf("brw", "wan", "eth0.7")
	brUnder.Bridge.VLANFiltering = true
	under.Interfaces = append(under.Interfaces, vlanTagged("eth0.7", "", "eth0", 7), brUnder)
	if got := newLinks(under).arrivals("brw"); !slices.Equal(got, []arrival{{"eth0", "7"}}) {
		t.Errorf("filtering bridge over a VLAN port = %v, want eth0 tag 7", got)
	}
}

func TestOpeningPPPoEOverVLANOnFilteringBridge(t *testing.T) {
	t.Parallel()
	saved := wizardSaved()
	portless(saved)
	br := bridgeOf("brw", "", "eth0")
	br.Bridge.VLANFiltering = true
	saved.Interfaces = append(saved.Interfaces,
		br,
		vlanTagged("brw.7", "", "brw", 7),
		model.Interface{
			Name: "ppp0", Zone: "wan", Enabled: true,
			PPPoE: &model.PPPoE{Parent: "brw.7"},
			IPv4:  model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone},
		},
	)
	draft := draftOf(t, saved, func(c *model.Config) {
		in, _ := c.Interface("brw")
		in.Bridge.VLANFiltering = false
	})
	wantZoneOpened(t, "turning off VLANFiltering under PPPoE over VLAN", DraftRisks(saved, draft), "wan", true)
}

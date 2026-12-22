package explain

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/ai/propose"
	"ostiole/internal/model"
	"ostiole/internal/rulecheck"
)

// cloneConfig is a deep copy of cfg, through its JSON.
func cloneConfig(t *testing.T, cfg *model.Config) *model.Config {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var out model.Config
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

// draftOf is the fixture as saved and a copy of it that edit has changed.
func draftOf(t *testing.T, edit func(*model.Config)) (saved, draft *model.Config) {
	t.Helper()
	saved, _ = fixture(t)
	draft = cloneConfig(t, saved)
	edit(draft)
	return saved, draft
}

// parsedDraft is a draft's subject read back.
type parsedDraft struct {
	Changes  []map[string]any `json:"changes"`
	Sections map[string]int   `json:"sections"`
	Risks    []map[string]any `json:"risks"`
	LeftOut  map[string]int   `json:"left out"`
}

func parseDraft(t *testing.T, s Subject) parsedDraft {
	t.Helper()
	var out parsedDraft
	dec := json.NewDecoder(strings.NewReader(s.Text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("the subject is not a draft's: %v\n%s", err, s.Text)
	}
	return out
}

func buildOK(t *testing.T, saved, draft *model.Config) (Subject, parsedDraft) {
	t.Helper()
	s, err := Draft(saved, draft, false)
	if err != nil {
		t.Fatal(err)
	}
	return s, parseDraft(t, s)
}

// changesOf are the changes of one part of the view.
func (p parsedDraft) changesOf(in string) []map[string]any {
	var out []map[string]any
	for _, c := range p.Changes {
		if c["in"] == in {
			out = append(out, c)
		}
	}
	return out
}

// v6hosts are n addresses of the documentation range 2001:db8::/32.
func v6hosts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("2001:db8::%x", i+1)
	}
	return out
}

func strs(v any) []string {
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}

func TestDraftSubjectGolden(t *testing.T) {
	saved, draft := draftOf(t, func(c *model.Config) {
		c.Rules[len(c.Rules)-2].Description = "Print from the lan, not the guests"
		c.Rules = append(c.Rules, model.Rule{ID: "dns-in", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolUDP,
			Destination: model.Endpoint{Ports: []string{"53"}}})
		c.Aliases[0].Entries = append(c.Aliases[0].Entries, "192.0.2.13")
		c.Aliases[0].Entries = c.Aliases[0].Entries[1:]
		c.System.Management.WebPort = 8444
		c.Services.DHCP.StaticLeases[0].IP = "192.0.2.11"
	})
	risks := []risk{
		{Kind: "rule", ID: "dns-in", Zone: "lan", Codes: []string{"closes"}, Text: "Rule dns-in accepts traffic in lan."},
		{Kind: "management", ID: "webPort", Codes: []string{"may_lock_out"}, Text: "The web port changed."},
	}
	s, err := buildDraft(saved, draft, risks, false)
	if err != nil {
		t.Fatal(err)
	}
	if s.Truncated || len(s.Facts) != 0 {
		t.Errorf("truncated %v, facts %q", s.Truncated, s.Facts)
	}
	golden(t, "subject-draft.golden.json", s.Text+"\n")
}

func TestDraftOfNothingOrOfASecretAloneIsNothingToExplain(t *testing.T) {
	saved, _ := fixture(t)
	if _, err := Draft(saved, cloneConfig(t, saved), false); !errors.Is(err, ErrNothingToExplain) {
		t.Errorf("an unchanged draft: %v", err)
	}
	saved, draft := draftOf(t, func(*model.Config) {})
	for _, c := range []*model.Config{saved, draft} {
		c.Interfaces = append(c.Interfaces, model.Interface{Name: "ppp0", Zone: "wan", Enabled: true, PPPoE: &model.PPPoE{Parent: "eth0", Username: "anna-isp"}},
			model.Interface{Name: "wg0", Zone: "lan", Enabled: true, WireGuard: &model.WireGuard{PrivateKey: "key-one",
				Peers: []model.WireGuardPeer{{Name: "phone", PresharedKey: "psk-one", AllowedIPs: []string{"198.51.100.2/32"}}}}})
		c.Notifications.Email.Password = "mail-one"
		c.Backup.Remote.Secret = "bucket-one"
		c.Crons = append(c.Crons, model.Cron{ID: "save", Enabled: true, Schedule: "@daily", Kind: model.CronBackup, Passphrase: "cron-one"})
		c.Aliases[0].Entries = append(c.Aliases[0].Entries, "https://user:one@feeds.example.net/list.txt?apikey=one#frag")
	}
	draft.Interfaces[len(draft.Interfaces)-2].PPPoE.Password = "changed"
	draft.Interfaces[len(draft.Interfaces)-1].WireGuard.PrivateKey = "key-two"
	draft.Interfaces[len(draft.Interfaces)-1].WireGuard.Peers[0].PresharedKey = "psk-two"
	draft.Notifications.Email.Password = "mail-two"
	draft.Backup.Remote.Secret = "bucket-two"
	draft.Crons[len(draft.Crons)-1].Passphrase = "cron-two"
	last := &draft.Aliases[0].Entries[len(draft.Aliases[0].Entries)-1]
	*last = "https://other:two@feeds.example.net/list.txt?apikey=two#frag"
	if _, err := Draft(saved, draft, false); !errors.Is(err, ErrNothingToExplain) {
		t.Errorf("a draft that changes only secrets: %v", err)
	}
	// The same URL with another path is a change, with no value, and it is counted.
	*last = "https://other:two@feeds.example.net/other.txt?apikey=two#frag"
	s, p := buildOK(t, saved, draft)
	got := p.changesOf("aliases")
	if len(got) != 1 || got[0]["field"] != "list URL" || got[0]["id"] != "printers" || got[0]["old"] != nil || got[0]["new"] != nil || p.Sections["aliases"] != 1 {
		t.Errorf("changes = %v, sections = %v", p.Changes, p.Sections)
	}
	if strings.Contains(s.Text, "other.txt") || strings.Contains(s.Text, "list.txt") {
		t.Errorf("a path of a list URL is in the subject: %s", s.Text)
	}
}

func TestDraftZoneDropSilentlyIsExplained(t *testing.T) {
	saved, draft := draftOf(t, func(c *model.Config) {
		c.Zones[1].DropSilently = true
	})
	_, p := buildOK(t, saved, draft)
	got := p.changesOf("zones")
	if len(got) != 1 || got[0]["id"] != saved.Zones[1].Name || got[0]["field"] != "dropSilently" || got[0]["new"] != true {
		t.Errorf("changes = %v, sections = %v", p.Changes, p.Sections)
	}
}

func TestDraftSettingsTheViewDoesNotHoldAreOnlyCounted(t *testing.T) {
	cases := []struct {
		name    string
		section string
		edit    func(*model.Config)
	}{
		{"a static mapping", "services.dhcp", func(c *model.Config) { c.Services.DHCP.StaticLeases[0].IP = "192.0.2.11" }},
		{"a host override", "services.dns", func(c *model.Config) {
			c.Services.DNS.HostOverrides = append(c.Services.DNS.HostOverrides, model.HostOverride{Hostname: "nas", IP: "192.0.2.20"})
		}},
		{"a notification address", "notifications", func(c *model.Config) { c.Notifications.Email.To = []string{"ops@example.com"} }},
		{"a PPPoE user", "interfaces", func(c *model.Config) { c.Interfaces[len(c.Interfaces)-1].PPPoE.Username = "ben-isp" }},
		{"a cron's command", "crons", func(c *model.Config) { c.Crons[len(c.Crons)-1].Command = "/usr/bin/other" }},
		{"an anti-lockout source", "zones", func(c *model.Config) { c.Zones[0].AntiLockout.Sources = []string{"192.0.2.99"} }},
		{"SSH passwords", "system.management", func(c *model.Config) { c.System.Management.SSHPasswords = true }},
		{"a gateway group's on-down", "gatewayGroups", func(c *model.Config) { c.GatewayGroups[len(c.GatewayGroups)-1].OnDown = model.OnDownFallback }},
	}
	for _, tc := range cases {
		saved, draft := draftOf(t, func(*model.Config) {})
		for _, c := range []*model.Config{saved, draft} {
			c.Interfaces = append(c.Interfaces, model.Interface{Name: "ppp0", Zone: "wan", Enabled: true, PPPoE: &model.PPPoE{Parent: "eth0", Username: "anna-isp"}})
			c.Crons = append(c.Crons, model.Cron{ID: "run", Enabled: true, Schedule: "@daily", Kind: model.CronCommand, Command: "/usr/bin/true"})
			c.GatewayGroups = append(c.GatewayGroups, model.GatewayGroup{Name: "uplinks", Enabled: true, Members: []model.GatewayMember{{Gateway: "isp"}}})
		}
		tc.edit(draft)
		s, p := buildOK(t, saved, draft)
		if p.Sections[tc.section] < 1 || len(p.Changes) != 0 {
			t.Errorf("%s: sections %v, changes %v", tc.name, p.Sections, p.Changes)
		}
		if strings.Contains(s.Text, "ops@example.com") || strings.Contains(s.Text, "ben-isp") || strings.Contains(s.Text, "192.0.2.99") || strings.Contains(s.Text, "/usr/bin/other") {
			t.Errorf("%s: a value is in the subject: %s", tc.name, s.Text)
		}
	}
}

func TestSectionOfReadsOnlyTheNameAndLeavesTheIdentityKeyInTheRestOfThePath(t *testing.T) {
	for path, want := range map[string]string{
		"interfaces[eth0.100].description":                 "interfaces",
		"services.dns.hostOverrides[nas.example.com].ip":   "services.dns",
		"services.dhcp.staticLeases[00:00:5e:00:53:01].ip": "services.dhcp",
		"rules (order)":                        "rules",
		"rules[lan-print].source.addresses[0]": "rules",
		"nat.portForwards[web].target":         "nat.portForwards",
		"system.management.webPort":            "system.management",
		"system.hostname":                      "system.hostname",
		"services":                             "services",
		"servicesx.dns":                        otherSection,
		"nas.example.com":                      otherSection,
		"bogus[x]":                             otherSection,
		"":                                     otherSection,
	} {
		if got := sectionOf(path); got != want {
			t.Errorf("sectionOf(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestACountUnderANameOutsideTheListFailsTheCall(t *testing.T) {
	if err := checkSections(map[string]int{"services.dns": 2, "rules": 1, otherSection: 1}); err != nil {
		t.Error(err)
	}
	err := checkSections(map[string]int{"nas.example.com": 1})
	if err == nil || strings.Contains(err.Error(), "nas") {
		t.Errorf("err = %v", err)
	}
}

// The closed list comes from model.Config's own fields and is pinned: a field
// added to the model adds a name that goes out, and is read here first.
func TestSectionNamesArePinnedAgainstTheModel(t *testing.T) {
	golden(t, "sections.golden.txt", strings.Join(sectionNames(), "\n")+"\n")
	raw, err := json.Marshal(model.Starter(model.StarterOptions{Hostname: "gate", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0", Services: true}))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for key, v := range doc {
		if !slices.Contains(sectionNames(), key) {
			t.Errorf("the top-level key %q is in no section", key)
		}
		if obj, ok := v.(map[string]any); ok {
			for child := range obj {
				if name := key + "." + child; !slices.Contains(sectionNames(), name) {
					t.Errorf("%q is in no section", name)
				}
			}
		}
	}
}

func TestDraftSectionsHoldNoIdentityKeyOrPath(t *testing.T) {
	saved, draft := draftOf(t, func(c *model.Config) {
		c.Interfaces = append(c.Interfaces, model.Interface{Name: "eth0.100", Zone: "lan", Enabled: true, VLAN: &model.VLAN{Parent: "eth1", ID: 100}})
		c.Services.DNS.HostOverrides = append(c.Services.DNS.HostOverrides, model.HostOverride{Hostname: "nas", Domain: "example.com", IP: "192.0.2.20"})
		c.Rules[0], c.Rules[1] = c.Rules[1], c.Rules[0]
	})
	s, p := buildOK(t, saved, draft)
	text, _, _ := strings.Cut(strings.SplitAfter(s.Text, `"sections":`)[1], `"risks"`)
	for _, banned := range []string{"eth0", "nas", "(order)", "example.com", "hostOverrides", "["} {
		if strings.Contains(text, banned) {
			t.Errorf("the sections hold %q: %s", banned, text)
		}
	}
	if p.Sections["interfaces"] < 1 || p.Sections["services.dns"] < 1 || p.Sections["rules"] < 1 {
		t.Errorf("sections = %v", p.Sections)
	}
	for name := range p.Sections {
		if name != otherSection && !slices.Contains(sectionNames(), name) {
			t.Errorf("%q is not in the list", name)
		}
	}
}

func TestAReorderOnlyDraftCountsUnderRulesAndHasTheOrderInPartOne(t *testing.T) {
	saved, draft := draftOf(t, func(*model.Config) {})
	for _, c := range []*model.Config{saved, draft} {
		c.Rules = append(c.Rules, model.Rule{ID: "lan-web", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"80"}}})
	}
	n := len(draft.Rules)
	draft.Rules[n-1], draft.Rules[n-3] = draft.Rules[n-3], draft.Rules[n-1]
	_, p := buildOK(t, saved, draft)
	if p.Sections["rules"] != 1 || len(p.Sections) != 1 {
		t.Errorf("sections = %v", p.Sections)
	}
	got := p.changesOf("rules")
	if len(got) < 1 || got[0]["change"] != changeOrder {
		t.Errorf("changes = %v", p.Changes)
	}
}

func TestNothingSavedYetComparesAgainstAnEmptyConfiguration(t *testing.T) {
	draft, _ := fixture(t)
	for _, saved := range []*model.Config{nil, {}} {
		s, p := buildOK(t, saved, draft)
		added := 0
		for _, c := range p.Changes {
			if c["change"] == changeRowAdded {
				added++
			}
		}
		if added == 0 || len(p.Sections) == 0 || !strings.Contains(s.Text, `"id":"lan-print"`) {
			t.Errorf("saved %v: %d rows added, sections %v", saved, added, p.Sections)
		}
	}
}

func TestAnAddressPutAtTheHeadOfALongAliasIsOneChange(t *testing.T) {
	saved, draft := draftOf(t, func(*model.Config) {})
	saved.Aliases[0].Entries = hosts(200)
	draft.Aliases[0].Entries = append([]string{"192.0.2.250"}, hosts(200)...)
	s, p := buildOK(t, saved, draft)
	got := p.changesOf("aliases")
	if len(p.Changes) != 1 || len(got) != 1 || !slices.Equal(strs(got[0]["values added"]), []string{"192.0.2.250"}) || got[0]["values removed"] != nil || s.Truncated {
		t.Errorf("changes = %v, truncated %v", p.Changes, s.Truncated)
	}
	// The same entries in another order are no change in part one.
	draft.Aliases[0].Entries = slices.Clone(hosts(200))
	slices.Reverse(draft.Aliases[0].Entries)
	if _, p := buildOK(t, saved, draft); len(p.Changes) != 0 {
		t.Errorf("a reordered list: %v", p.Changes)
	}
}

func TestAChangeAtTheFiftyFirstEntryIsFound(t *testing.T) {
	saved, draft := draftOf(t, func(*model.Config) {})
	saved.Aliases[0].Entries = hosts(100)
	draft.Aliases[0].Entries = hosts(100)
	draft.Aliases[0].Entries[50] = "192.0.2.251"
	_, p := buildOK(t, saved, draft)
	got := p.changesOf("aliases")
	if len(got) != 1 || !slices.Equal(strs(got[0]["values added"]), []string{"192.0.2.251"}) || !slices.Equal(strs(got[0]["values removed"]), []string{hosts(100)[50]}) {
		t.Errorf("changes = %v", p.Changes)
	}
}

func TestAnAddedAliasOfAHundredEntriesIsOneChangeWithFiftyValuesAndACount(t *testing.T) {
	saved, draft := draftOf(t, func(c *model.Config) {
		c.Aliases = append(c.Aliases, model.Alias{Name: "many", Type: model.AliasHosts, Entries: hosts(100)})
	})
	s, p := buildOK(t, saved, draft)
	got := p.changesOf("aliases")
	if len(got) != 1 || got[0]["change"] != changeRowAdded || !s.Truncated {
		t.Fatalf("changes = %v, truncated %v", p.Changes, s.Truncated)
	}
	row := got[0]["row"].(map[string]any)
	if len(strs(row["entries"])) != 50 || got[0]["left out"].(map[string]any)["entries"] != float64(50) {
		t.Errorf("row = %v, left out = %v", row, got[0]["left out"])
	}
}

func TestAddedValuesAndRemovedValuesAreEachCappedAtFiftyWithACount(t *testing.T) {
	saved, draft := draftOf(t, func(*model.Config) {})
	saved.Aliases[0].Entries = hosts(10)
	draft.Aliases[0].Entries = append(slices.Clone(hosts(10)[:5]), v6hosts(150)...)
	s, p := buildOK(t, saved, draft)
	got := p.changesOf("aliases")
	if len(got) != 1 || len(strs(got[0]["values added"])) != 50 || len(strs(got[0]["values removed"])) != 5 || !s.Truncated {
		t.Fatalf("changes = %v", p.Changes)
	}
	if want := map[string]any{"values added": float64(100)}; !reflect.DeepEqual(got[0]["left out"], want) {
		t.Errorf("left out = %v", got[0]["left out"])
	}
}

func TestTwoPeersOfOneNameOnTwoTunnelsPairEachWithItsOwn(t *testing.T) {
	saved, draft := draftOf(t, func(*model.Config) {})
	for _, c := range []*model.Config{saved, draft} {
		for _, name := range []string{"wg0", "wg1"} {
			c.Interfaces = append(c.Interfaces, model.Interface{Name: name, Zone: "lan", Enabled: true, WireGuard: &model.WireGuard{
				Peers: []model.WireGuardPeer{{Name: "phone", AllowedIPs: []string{"198.51.100.2/32"}}}}})
		}
	}
	draft.Interfaces[len(draft.Interfaces)-1].WireGuard.Peers[0].AllowedIPs = []string{"198.51.100.2/32", "198.51.100.3/32"}
	_, p := buildOK(t, saved, draft)
	got := p.changesOf("wireguardPeers")
	if len(got) != 1 || got[0]["id"] != "wg1/phone" || !slices.Equal(strs(got[0]["values added"]), []string{"198.51.100.3/32"}) || len(p.Changes) != 1 {
		t.Errorf("changes = %v", p.Changes)
	}
}

func TestDraftOrderListsTheRowsWhoseNeighbourAboveChanged(t *testing.T) {
	rule := func(id, zone string) model.Rule {
		return model.Rule{ID: id, Enabled: true, Zone: zone, Action: model.ActionAccept, Protocol: model.ProtocolTCP}
	}
	build := func(was, now []model.Rule) parsedDraft {
		saved, draft := draftOf(t, func(*model.Config) {})
		saved.Rules, draft.Rules = was, now
		_, p := buildOK(t, saved, draft)
		return p
	}
	orders := func(p parsedDraft) []map[string]any {
		var out []map[string]any
		for _, c := range p.Changes {
			if c["change"] == changeOrder {
				out = append(out, c)
			}
		}
		return out
	}

	// Two rules swapped on a router of 500: one change, not two orders.
	var many []model.Rule
	for i := range 500 {
		many = append(many, rule(fmt.Sprintf("r%03d", i), "lan"))
	}
	swapped := slices.Clone(many)
	swapped[100], swapped[101] = swapped[101], swapped[100]
	got := orders(build(many, swapped))
	if len(got) != 1 || !slices.Equal(strs(got[0]["ids"]), []string{"r101", "r100", "r102"}) {
		t.Errorf("a swap: %v", got)
	}

	// Two swapped and one added in the same draft: the swapped rows, and none for sitting under the new rule.
	was := []model.Rule{rule("a", "lan"), rule("b", "lan"), rule("c", "lan"), rule("d", "lan")}
	now := []model.Rule{rule("x", "lan"), rule("b", "lan"), rule("a", "lan"), rule("c", "lan"), rule("d", "lan")}
	got = orders(build(was, now))
	if len(got) != 1 || !slices.Equal(strs(got[0]["ids"]), []string{"b", "a", "c"}) {
		t.Errorf("a swap and an add: %v", got)
	}

	// A rule deleted above others, and a rule added among them, list none.
	if got := orders(build(was, []model.Rule{was[1], was[2], was[3]})); len(got) != 0 {
		t.Errorf("a delete above: %v", got)
	}
	if got := orders(build(was, []model.Rule{was[0], rule("x", "lan"), was[1], was[2], was[3]})); len(got) != 0 {
		t.Errorf("an add among: %v", got)
	}

	// Rules of two zones are worked out zone by zone, and a move between the lists is no order.
	wasZ := []model.Rule{rule("a", "lan"), rule("b", "guest"), rule("c", "lan"), rule("d", "guest")}
	nowZ := []model.Rule{rule("a", "lan"), rule("d", "guest"), rule("c", "lan"), rule("b", "guest")}
	got = orders(build(wasZ, nowZ))
	if len(got) != 1 || got[0]["zone"] != "guest" || !slices.Equal(strs(got[0]["ids"]), []string{"d", "b"}) {
		t.Errorf("two zones: %v", got)
	}
}

func TestDraftCapsChangesAtAHundredAndTheItemsARiskNamesComeFirst(t *testing.T) {
	saved, draft := draftOf(t, func(c *model.Config) {
		for i := range 150 {
			c.Rules = append(c.Rules, model.Rule{ID: fmt.Sprintf("r%03d", i), Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP})
		}
		c.Aliases = append(c.Aliases, model.Alias{Name: "r148", Type: model.AliasHosts, Entries: []string{"192.0.2.1"}})
		c.System.Management.WebPort = 8444
	})
	// A risk names an item by kind and id: a zone called r148 is not the rule called r148, and a
	// management port has no id in the view but its field.
	risks := []risk{
		{Kind: "rule", ID: "r149", Codes: []string{"opens_wan"}, Text: "y"},
		{Kind: "management", ID: "webPort", Codes: []string{"may_lock_out"}, Text: "z"},
		{Kind: "zone", ID: "r148", Codes: []string{"opens_wan"}, Text: "x"},
		{Kind: "upnp", Codes: []string{"opens_wan"}, Text: "u"},
		{Kind: "service", ID: "dns", Zone: "wan", Codes: []string{"opens_wan"}, Text: "s"},
	}
	for _, c := range []struct {
		overCap bool
		kept    int
	}{{false, 100}, {true, 20}} {
		s, err := buildDraft(saved, draft, risks, c.overCap)
		if err != nil {
			t.Fatal(err)
		}
		p := parseDraft(t, s)
		if total := 152; len(p.Changes) != c.kept || !s.Truncated || p.LeftOut["changes"] != total-c.kept {
			t.Errorf("overCap %v: %d changes, left out %v, truncated %v", c.overCap, len(p.Changes), p.LeftOut, s.Truncated)
		}
		first := []any{p.Changes[0]["field"], p.Changes[0]["id"], p.Changes[1]["field"], p.Changes[1]["id"]}
		if p.Changes[0]["in"] != "management" || first[0] != "webPort" || p.Changes[1]["id"] != "r149" {
			t.Errorf("overCap %v: the first changes are %v and %v, want the management port and rule r149", c.overCap, p.Changes[0], p.Changes[1])
		}
		if len(p.Risks) != 5 || p.Risks[0]["kind"] != "management" || p.Risks[4]["kind"] != "service" {
			t.Errorf("overCap %v: risks = %v", c.overCap, p.Risks)
		}
		if p.Changes[2]["id"] != "r000" {
			t.Errorf("overCap %v: the third change is %v, want the first of the rules", c.overCap, p.Changes[2])
		}
	}
}

func TestDraftRisksAreRankedWithTheLockOutFirstAndCapped(t *testing.T) {
	saved, draft := draftOf(t, func(c *model.Config) { c.Rules[0].Description = "changed" })
	risks := []risk{
		{Kind: "rule", ID: "n1", Codes: []string{"closes"}, Text: "note"},
		{Kind: "rule", ID: "w1", Codes: []string{"opens_wan"}, Text: "wan"},
		{Kind: "rule", ID: "a1", Codes: []string{"any_to_any"}, Text: "wide"},
	}
	for i := range 80 {
		risks = append(risks, risk{Kind: "rule", ID: fmt.Sprintf("m%02d", i), Codes: []string{"opens", "may_lock_out"}, Text: "lock"})
	}
	s, err := buildDraft(saved, draft, risks, false)
	if err != nil {
		t.Fatal(err)
	}
	p := parseDraft(t, s)
	if len(p.Risks) != 50 || p.LeftOut["risks"] != 33 || !s.Truncated {
		t.Fatalf("%d risks, left out %v, truncated %v", len(p.Risks), p.LeftOut, s.Truncated)
	}
	if p.Risks[0]["id"] != "m00" || p.Risks[49]["id"] != "m49" {
		t.Errorf("the order is %v ... %v", p.Risks[0]["id"], p.Risks[49]["id"])
	}
	small, err := buildDraft(saved, draft, risks, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := parseDraft(t, small); len(got.Risks) != 20 || got.LeftOut["risks"] != 63 {
		t.Errorf("the smallest subject: %d risks, left out %v", len(got.Risks), got.LeftOut)
	}
	// Under the cap the lock-outs come first, then the warning on the wan, the wide check and the note.
	few := append(slices.Clone(risks[:3]), risks[3:5]...)
	s, err = buildDraft(saved, draft, few, false)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range parseDraft(t, s).Risks {
		ids = append(ids, r["id"].(string))
	}
	if !slices.Equal(ids, []string{"m00", "m01", "w1", "a1", "n1"}) {
		t.Errorf("order = %v", ids)
	}
}

func TestDraftBoundsEveryTextOfARisk(t *testing.T) {
	saved, draft := draftOf(t, func(c *model.Config) { c.Rules[0].Description = "changed" })
	long := strings.Repeat("x", 500)
	s, err := buildDraft(saved, draft, []risk{{Kind: "rule", ID: long, Zone: "z\u202e\n", Codes: []string{"opens"}, Text: long}}, false)
	if err != nil {
		t.Fatal(err)
	}
	p := parseDraft(t, s)
	if p.Risks[0]["id"] != strings.Repeat("x", 64) || len(p.Risks[0]["text"].(string)) != 300 || p.Risks[0]["zone"] != "z" || !s.Truncated {
		t.Errorf("risk = %v, truncated %v", p.Risks[0], s.Truncated)
	}
}

func TestDraftNoticesAListURLThatChangedWhateverElseHappenedToTheAlias(t *testing.T) {
	const a, b = "https://a.example.net/v1.txt", "https://b.example.net/extra.txt"
	for _, tc := range []struct {
		name      string
		was, now  []string
		wantURL   bool
		wantHosts bool
	}{
		{"the path of one URL", []string{a}, []string{"https://a.example.net/v2.txt"}, true, false},
		{"the path of one URL and another host added", []string{a}, []string{"https://a.example.net/v2.txt", b}, true, true},
		{"another host added alone", []string{a}, []string{a, b}, false, true},
		{"another host removed alone", []string{a, b}, []string{a}, false, true},
		{"a second URL of the same host", []string{a}, []string{a, "https://a.example.net/more.txt"}, true, false},
		{"the host of the one URL", []string{a}, []string{"https://c.example.net/v1.txt"}, false, true},
		{"a secret alone", []string{"https://u:one@a.example.net/v1.txt?apikey=one"}, []string{"https://u:two@a.example.net/v1.txt?apikey=two", a + "x"}, true, false},
	} {
		saved, draft := draftOf(t, func(*model.Config) {})
		saved.Aliases[0].Entries, draft.Aliases[0].Entries = tc.was, tc.now
		_, p := buildOK(t, saved, draft)
		urls, hosts := false, false
		for _, c := range p.changesOf("aliases") {
			urls = urls || c["field"] == "list URL"
			hosts = hosts || c["field"] == "listsFrom"
		}
		if urls != tc.wantURL || hosts != tc.wantHosts {
			t.Errorf("%s: list URL %v, listsFrom %v; changes %v", tc.name, urls, hosts, p.Changes)
		}
	}
}

func TestDraftOfNoDraftIsNothingToExplain(t *testing.T) {
	saved, _ := fixture(t)
	if _, err := Draft(saved, nil, false); !errors.Is(err, ErrNothingToExplain) {
		t.Errorf("err = %v", err)
	}
	if _, err := Draft(nil, nil, false); !errors.Is(err, ErrNothingToExplain) {
		t.Errorf("err = %v", err)
	}
	if _, err := DraftWithRisks(saved, nil, nil, false); !errors.Is(err, ErrNothingToExplain) {
		t.Errorf("DraftWithRisks nil draft = %v", err)
	}
}

func TestDraftWithRisksMatchesDraft(t *testing.T) {
	saved, draft := draftOf(t, func(c *model.Config) {
		c.Rules = append(c.Rules, model.Rule{ID: "wan-web", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Ports: []string{"8080"}}})
	})
	risks := rulecheck.DraftRisks(saved, draft)
	for _, overCap := range []bool{false, true} {
		want, err := Draft(saved, draft, overCap)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DraftWithRisks(saved, draft, risks, overCap)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("overCap=%v: DraftWithRisks = %+v, want %+v", overCap, got, want)
		}
	}
}

// A draft that rotates the secret in a list URL, behind a rule that opens the
// wan, and edits something else, puts neither a risk nor a change in the
// subject: the risks are read from the redacted configurations too.
func TestDraftRisksDoNotDependOnASecret(t *testing.T) {
	saved, draft := draftOf(t, func(*model.Config) {})
	for _, c := range []*model.Config{saved, draft} {
		c.Aliases = append(c.Aliases, model.Alias{Name: "feeds", Type: model.AliasHosts, Entries: []string{"https://user:one@feeds.example.net/list.txt?apikey=one"}})
		c.Rules = append(c.Rules, model.Rule{ID: "wan-feeds", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Source: model.Endpoint{Alias: "feeds"}, Destination: model.Endpoint{Ports: []string{"8080"}}})
	}
	draft.Aliases[len(draft.Aliases)-1].Entries = []string{"https://user:two@feeds.example.net/list.txt?apikey=two"}
	draft.Aliases[1].Description = "Another edit"
	s, p := buildOK(t, saved, draft)
	if len(p.Risks) != 0 {
		t.Errorf("risks = %v", p.Risks)
	}
	if got := p.changesOf("aliases"); len(got) != 1 || got[0]["id"] != "webports" || p.Sections["aliases"] != 1 || strings.Contains(s.Text, "wan-feeds") {
		t.Errorf("changes = %v, sections = %v", p.Changes, p.Sections)
	}
}

func TestDraftWithRowsThatDidNotReadAddsTheFixedFact(t *testing.T) {
	saved, draft := draftOf(t, func(c *model.Config) {
		c.Rules[len(c.Rules)-2].Description = "Changed"
	})
	if s, _ := buildOK(t, saved, draft); len(s.Facts) != 0 {
		t.Errorf("facts = %q with every row read", s.Facts)
	}
	for _, c := range []struct {
		n    int
		want string
	}{
		{1, "1 row holds values that could not be read. A change to it is not in this explanation."},
		{2, "2 rows hold values that could not be read. A change to one of them is not in this explanation."},
	} {
		saved, draft := draftOf(t, func(c *model.Config) { c.Rules[len(c.Rules)-2].Description = "Changed" })
		bad := []string{"not-an-address", "192.0.2.300"}
		for i := range c.n {
			// One row that is read badly on both sides, and one that only the draft has.
			draft.Rules[len(draft.Rules)-2+i].Source.Addresses = bad
			if i == 0 {
				saved.Rules[len(saved.Rules)-2].Source.Addresses = bad[:1]
			}
		}
		s, p := buildOK(t, saved, draft)
		if !slices.Equal(s.Facts, []string{c.want}) {
			t.Errorf("%d rows: facts = %q", c.n, s.Facts)
		}
		if strings.Contains(s.Text, "not-an-address") {
			t.Errorf("a value that did not read is in the subject: %s", s.Text)
		}
		if c.n == 1 {
			// The count that changed shows as a change.
			found := false
			for _, ch := range p.changesOf("rules") {
				found = found || ch["field"] == "unparsed" && ch["old"] == float64(1) && ch["new"] == float64(2)
			}
			if !found {
				t.Errorf("no change of unparsed: %v", p.Changes)
			}
		}
	}
}

// Every list of plain strings in the view is compared as a set, whatever its
// field: one value put at the head of each gives one change, with that value
// added, and the view holds no other kind of list besides its rows.
func TestEveryListOfStringsOfTheViewComparesAsASet(t *testing.T) {
	type leaf struct{ path []string }
	var leaves []leaf
	var walk func(rt reflect.Type, path []string)
	walk = func(rt reflect.Type, path []string) {
		for rt.Kind() == reflect.Pointer {
			rt = rt.Elem()
		}
		switch rt.Kind() {
		case reflect.Struct:
			for i := range rt.NumField() {
				f := rt.Field(i)
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				switch {
				case name == "-" || name == "devices" || name == "left out":
				case f.Anonymous && name == "":
					walk(f.Type, path)
				case !f.IsExported():
				case name == "":
					walk(f.Type, append(slices.Clone(path), f.Name))
				default:
					walk(f.Type, append(slices.Clone(path), name))
				}
			}
		case reflect.Slice:
			switch elem := rt.Elem(); {
			case elem.Kind() == reflect.String:
				leaves = append(leaves, leaf{slices.Clone(path)})
			case indirect(elem).Kind() == reflect.Struct:
				walk(elem, path)
			default:
				t.Errorf("%s is a list of %s, which no comparison here knows", strings.Join(path, "."), elem)
			}
		}
	}
	walk(reflect.TypeFor[propose.ContextView](), nil)
	if len(leaves) < 12 {
		t.Fatalf("%d lists of strings found; the walk is broken", len(leaves))
	}
	// The comparison works on the JSON of a row, so a list is found by its place in it.
	for _, l := range leaves {
		field := strings.Join(l.path[1:], ".")
		was, now := map[string]any{}, map[string]any{}
		set := func(row map[string]any, values []any) {
			cur := row
			for _, p := range l.path[1 : len(l.path)-1] {
				next := map[string]any{}
				cur[p] = next
				cur = next
			}
			cur[l.path[len(l.path)-1]] = values
		}
		if len(l.path) < 2 {
			continue
		}
		set(was, []any{"b", "c"})
		set(now, []any{"a", "b", "c"})
		var out []change
		(&comparer{}).fields(&out, change{In: l.path[0], ID: "x", Change: changeChanged}, "", was, now)
		if len(out) != 1 || !slices.Equal(out[0].Added, []string{"a"}) || len(out[0].Removed) != 0 || out[0].Field != field {
			t.Errorf("%s: %+v", strings.Join(l.path, "."), out)
		}
	}
}

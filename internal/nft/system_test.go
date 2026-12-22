package nft

import (
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
)

// chainComments maps each chain in a rendered ruleset to the comments of
// the rules in it, which is what the counter keys are made of.
func chainComments(t *testing.T, ruleset string) map[string][]string {
	t.Helper()
	open := regexp.MustCompile(`^\tchain (\S+) \{$`)
	comment := regexp.MustCompile(`comment "([^"]+)"`)
	out := map[string][]string{}
	chain := ""
	for line := range strings.SplitSeq(ruleset, "\n") {
		if m := open.FindStringSubmatch(line); m != nil {
			chain = m[1]
			out[chain] = nil
			continue
		}
		if line == "\t}" {
			chain = ""
			continue
		}
		if chain == "" {
			continue
		}
		if m := comment.FindStringSubmatch(line); m != nil {
			out[chain] = append(out[chain], m[1])
		}
	}
	return out
}

// Every row has to describe a rule that is in the ruleset: its counter keys
// name a chain and a comment that the rendered text carries, its zones are
// zones the configuration has, and the rows come in evaluation order. This
// is what keeps the rules page honest when the renderer changes.
func TestSystemRulesMatchRuleset(t *testing.T) {
	t.Parallel()
	for _, in := range goldenCases(t) {
		name := strings.TrimSuffix(filepath.Base(in), ".json")
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := loadConfig(t, in)
			out, err := Build(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			comments := chainComments(t, out.Ruleset)
			zones := map[string]bool{}
			for _, z := range cfg.Zones {
				zones[z.Name] = false
			}
			rank := -1
			for i, row := range out.System {
				if r := chainRank(row.Chain); r < rank {
					t.Errorf("row %d (%s) is in chain %s, out of evaluation order", i, row.Description, row.Chain)
				} else {
					rank = r
				}
				if row.Action == "" || row.Protocol == "" || row.Source == "" || row.Destination == "" || row.Description == "" {
					t.Errorf("row %d has an empty column: %+v", i, row)
				}
				for _, z := range row.Zones {
					if _, ok := zones[z]; !ok {
						t.Errorf("row %d (%s) names zone %q, which does not exist", i, row.Description, z)
					}
				}
				// A row below a zone's own rules names that one zone. There
				// can be more than one of them — the port scan tally sits
				// where refused traffic lands, under the rules — so what is
				// checked is that the last of them closes the zone.
				switch {
				case !row.After:
				case len(row.Zones) != 1:
					t.Errorf("row %d (%s) is below a zone's rules but names %v", i, row.Description, row.Zones)
				default:
					closed := closesZone(row)
					zones[row.Zones[0]] = closed
					if closed {
						z, _ := cfg.Zone(row.Zones[0])
						want := "drop"
						if z.Refuses() {
							want = "reject"
						}
						if row.Action != want {
							t.Errorf("row %d (%s) for zone %s has action %q, want %q", i, row.Description, z.Name, row.Action, want)
						}
					}
				}
				for _, key := range row.Keys {
					chain, comment, ok := strings.Cut(key, "/")
					if !ok {
						t.Errorf("row %d (%s) has key %q without a chain", i, row.Description, key)
						continue
					}
					if !slices.Contains(comments[chain], comment) {
						t.Errorf("row %d (%s) counts %q, but chain %s carries no such comment", i, row.Description, key, chain)
					}
				}
			}
			for z, ended := range zones {
				if !ended {
					t.Errorf("zone %s has no closing row, or something follows it", z)
				}
			}
		})
	}
}

// closesZone reports whether a row is the one that counts what no rule
// matched, which is what has to come last in a zone.
func closesZone(row SystemRule) bool {
	for _, key := range row.Keys {
		if strings.HasSuffix(key, "/zone-unmatched") || strings.HasSuffix(key, "/zone-default") {
			return true
		}
	}
	return false
}

// rowZones names the zone of each row with the description, in order. A
// rule written per zone has rows that name one zone each.
func rowZones(t *testing.T, rows []SystemRule, description string) string {
	t.Helper()
	var zones []string
	for _, r := range rows {
		if r.Description != description {
			continue
		}
		if len(r.Zones) != 1 {
			t.Errorf("%q is listed on %v, want one zone", description, r.Zones)
		}
		zones = append(zones, strings.Join(r.Zones, "+"))
	}
	return strings.Join(zones, ",")
}

func findRow(rows []SystemRule, description string) (SystemRule, bool) {
	for _, r := range rows {
		if r.Description == description {
			return r, true
		}
	}
	return SystemRule{}, false
}

func TestSystemRulesFull(t *testing.T) {
	t.Parallel()
	rows, err := SystemRules(loadConfig(t, "testdata/full.json"), nil)
	if err != nil {
		t.Fatal(err)
	}

	lockout, ok := findRow(rows, "Anti-lockout, keeps the web UI and SSH reachable")
	if !ok {
		t.Fatal("no anti-lockout row")
	}
	if got, want := strings.Join(lockout.Zones, ","), "lan"; got != want {
		t.Errorf("anti-lockout zones = %q, want %q", got, want)
	}
	if lockout.Destination != "this router : 8443, 22" {
		t.Errorf("anti-lockout destination = %q", lockout.Destination)
	}
	if lockout.Setting != "zone" {
		t.Errorf("anti-lockout setting = %q", lockout.Setting)
	}

	// The DNS service listens on every internal interface unless told
	// otherwise, so every internal zone's tab has a row of its own.
	if got, want := rowZones(t, rows, "DNS queries"), "lan,dmz"; got != want {
		t.Errorf("dns zones = %q, want %q", got, want)
	}

	// A zone that refuses or logs its own drops counts them under
	// zone-default; the rest keep a tally of what fell through under
	// zone-unmatched.
	tails := map[string]string{}
	for _, r := range rows {
		if r.After {
			tails[r.Zones[0]] = r.Keys[0]
		}
	}
	if tails["lan"] != "zone_lan/zone-default" || tails["dmz"] != "zone_dmz/zone-default" || tails["wan"] != "zone_wan/zone-unmatched" {
		t.Errorf("zone tails = %v", tails)
	}

	// Nothing here is scoped to no zone at all but the replies, the raw
	// chain, which runs ahead of the zones, and what forward does to every
	// packet before it asks where one came from.
	ahead := map[string]bool{"forward/" + kindHopByHop: true, "forward/mss-clamp": true}
	for _, r := range rows {
		if r.Keys != nil && len(r.Zones) == 0 && !strings.HasPrefix(r.Description, "Replies") && r.Chain != RawChain && !ahead[r.Keys[0]] {
			t.Errorf("row %q counts packets but names no zone", r.Description)
		}
	}
}

func TestSystemRulesDNSEnforcement(t *testing.T) {
	t.Parallel()
	rows, err := SystemRules(loadConfig(t, "testdata/dns-blocking.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The redirect happens before routing, so it is the first thing shown
	// after the raw chain, which runs before connection tracking.
	first := slices.IndexFunc(rows, func(r SystemRule) bool { return r.Chain != RawChain })
	if first < 0 || rows[first].Action != "redirect" || rows[first].Chain != "nat_prerouting" {
		t.Errorf("first row after the raw chain = %d of %+v, want the DNS redirect", first, rows)
	}
	for _, want := range []string{"DNS over TLS", "DNS over HTTPS servers", "Forward DNS queries to this router"} {
		r, ok := findRow(rows, want)
		if !ok {
			t.Errorf("no %q row", want)
			continue
		}
		if r.Source != "not @resolver_exempt" {
			t.Errorf("%s source = %q, want the exempt alias excluded", want, r.Source)
		}
		if got := strings.Join(r.Zones, ","); got != "lan" {
			t.Errorf("%s zones = %q, want lan", want, got)
		}
		if r.Setting != "enforcement" {
			t.Errorf("%s setting = %q", want, r.Setting)
		}
	}
	for want, dest := range map[string]string{
		"DNS over TLS":                       "not @resolver_allowed : 853",
		"DNS over HTTPS servers":             "@doh_servers not @resolver_allowed",
		"Forward DNS queries to this router": "not this router or @resolver_allowed : 53",
	} {
		if r, ok := findRow(rows, want); ok && r.Destination != dest {
			t.Errorf("%s destination = %q, want %q", want, r.Destination, dest)
		}
	}
}

// Time is served on every enabled interface outside an external zone,
// and the rows say where, so the rules page can link to the NTP page.
func TestSystemRulesNTP(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/ntp.json")
	rows, err := SystemRules(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := findRow(rows, "NTP requests")
	if !ok {
		t.Fatal("no row for serving time")
	}
	if got := rowZones(t, rows, "NTP requests"); got != "lan,lab" {
		t.Errorf("zones = %q, want lan,lab: not wan, which is external", got)
	}
	if r.Setting != "ntp" || r.Protocol != "udp" || r.Destination != "this router : 123" {
		t.Errorf("row = %+v", r)
	}

	cfg.Services.NTP.Serve = false
	rows, err = SystemRules(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findRow(rows, "NTP requests"); ok {
		t.Error("a router that serves no time still opens udp/123")
	}
}

func TestSystemRulesBlockedSourcesCountBothChains(t *testing.T) {
	t.Parallel()
	rows, err := SystemRules(loadConfig(t, "testdata/blocked-sources.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := findRow(rows, "Block bogon sources, set on eth0")
	if !ok {
		t.Fatal("no bogon row")
	}
	if got, want := strings.Join(r.Keys, " "), "input/block-bogons forward/block-bogons"; got != want {
		t.Errorf("keys = %q, want %q", got, want)
	}
	if got := strings.Join(r.Zones, ","); got != "wan" {
		t.Errorf("zones = %q, want wan", got)
	}
}

// Every rule of its own the NAT page lists is a line in nat_postrouting, and
// every such line is listed, in the same order. The rows are recorded where
// the lines are written; this keeps it so when the renderer changes.
func TestSystemNATMatchesRuleset(t *testing.T) {
	t.Parallel()
	for _, in := range goldenCases(t) {
		name := strings.TrimSuffix(filepath.Base(in), ".json")
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := loadConfig(t, in)
			out, err := Build(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			var lines []string
			for _, c := range chainComments(t, out.Ruleset)["nat_postrouting"] {
				if strings.HasPrefix(c, "auto-nat:") || strings.HasPrefix(c, "peer-nat:") || strings.HasPrefix(c, "tunnel-v6:") ||
					strings.HasPrefix(c, "tunnel-nat:") || strings.HasPrefix(c, "translate:") {
					// A peer's maps write one line a map; the row counts them all.
					if key := "nat_postrouting/" + c; len(lines) == 0 || lines[len(lines)-1] != key {
						lines = append(lines, key)
					}
				}
			}
			var keys []string
			for i, row := range out.NAT {
				key := ""
				if len(row.Keys) == 1 {
					key = row.Keys[0]
				}
				switch {
				case strings.HasPrefix(key, "nat_postrouting/tunnel-nat:"):
					// A tunnel gateway's: its tunnel, in the tunnel's zone.
					name := strings.TrimPrefix(key, "nat_postrouting/tunnel-nat:")
					if in, ok := cfg.Interface(name); !ok || row.Zone != in.Zone || !slices.Equal(row.Interfaces, []string{name}) {
						t.Errorf("row %d = %+v, want tunnel %s", i, row, name)
					}
				case strings.HasPrefix(key, "nat_postrouting/translate:"):
					// A peer's shown networks: its tunnel, in the tunnel's zone.
					ref := strings.TrimPrefix(key, "nat_postrouting/translate:")
					if in, _, ok := cfg.Peer(ref); !ok || row.Zone != in.Zone || !slices.Equal(row.Interfaces, []string{in.Name}) {
						t.Errorf("row %d = %+v, want the tunnel of %s", i, row, ref)
					}
				case strings.HasPrefix(key, "nat_postrouting/peer-nat:"):
					// A peer's Translate: its tunnel, in the tunnel's zone.
					ref := strings.TrimPrefix(key, "nat_postrouting/peer-nat:")
					if in, _, ok := cfg.Peer(ref); !ok || row.Zone != in.Zone || !slices.Equal(row.Interfaces, []string{in.Name}) {
						t.Errorf("row %d = %+v, want the tunnel of %s", i, row, ref)
					}
				default:
					if z, ok := cfg.Zone(row.Zone); !ok || !z.External {
						t.Errorf("row %d names %q, which is not an external zone", i, row.Zone)
					}
					if want := cfg.ZoneInterfaces(row.Zone); !slices.Equal(row.Interfaces, want) {
						t.Errorf("row %d lists links %v, the zone has %v", i, row.Interfaces, want)
					}
				}
				if row.Source == "" || row.Destination == "" {
					t.Errorf("row %d has an empty column: %+v", i, row)
				}
				keys = append(keys, row.Keys...)
			}
			if !slices.Equal(keys, lines) {
				t.Errorf("the rows count %v, the chain has %v", keys, lines)
			}
		})
	}
}

// Automatic and hybrid mode masquerade each external zone that has a link
// up; manual and disabled write nothing of their own.
func TestSystemNATFollowsTheMode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode  model.OutboundMode
		zones []string
	}{
		{model.OutboundAutomatic, []string{"wan", "wan2"}},
		{model.OutboundHybrid, []string{"wan", "wan2"}},
		{model.OutboundManual, nil},
		{model.OutboundDisabled, nil},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			t.Parallel()
			cfg := loadConfig(t, "testdata/minimal.json")
			cfg.NAT.Outbound.Mode = tc.mode
			// wan3 is external but has no link up, so it has no rule to show.
			cfg.Zones = append(cfg.Zones,
				model.Zone{Name: "wan2", External: true},
				model.Zone{Name: "wan3", External: true})
			cfg.Interfaces = append(cfg.Interfaces,
				model.Interface{Name: "eth2", Zone: "wan2", Enabled: true, IPv4: model.IPv4{Mode: "dhcp"}, IPv6: model.IPv6{Mode: "none"}},
				model.Interface{Name: "eth3", Zone: "wan3", Enabled: false, IPv4: model.IPv4{Mode: "dhcp"}, IPv6: model.IPv6{Mode: "none"}})
			out, err := Build(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			var zones []string
			for _, row := range out.NAT {
				zones = append(zones, row.Zone)
			}
			if !slices.Equal(zones, tc.zones) {
				t.Fatalf("rows for %v, want %v", zones, tc.zones)
			}
			if len(out.NAT) > 0 {
				want := SystemNAT{
					Zone: "wan", Interfaces: []string{"eth0"}, Source: "any IPv4", Destination: "anywhere",
					Keys: []string{"nat_postrouting/auto-nat:wan"},
				}
				if !reflect.DeepEqual(out.NAT[0], want) {
					t.Errorf("row = %+v, want %+v", out.NAT[0], want)
				}
			}
		})
	}
}

// A group set to block lists its kill switch on the tabs of the zones whose
// rules route through it, and links to Routing. A group no rule uses has
// nothing to hold and no row.
func TestSystemRulesKillSwitch(t *testing.T) {
	t.Parallel()
	rows, err := SystemRules(loadConfig(t, "testdata/policy.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var found []SystemRule
	for _, r := range rows {
		if len(r.Keys) == 1 && strings.HasPrefix(r.Keys[0], "forward/kill-switch:") {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("kill switch rows = %+v, want one, for wan2_only", found)
	}
	r := found[0]
	if r.Keys[0] != "forward/kill-switch:wan2_only" || r.Chain != "forward" || r.Action != "drop" {
		t.Errorf("row = %+v", r)
	}
	if got := strings.Join(r.Zones, ","); got != "guest" {
		t.Errorf("zones = %q, want guest", got)
	}
	if r.Source != "routed through wan2_only" || r.Destination != "out eth0" || r.Setting != "routing" {
		t.Errorf("source %q, destination %q, setting %q", r.Source, r.Destination, r.Setting)
	}
}

package nft

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
)

// An anonymous set is loaded as written, so a repeated or nested prefix in
// it would be left to the nft of the day to refuse: each family comes back
// sorted, with a prefix another one covers dropped.
func TestCollapseFamilies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		in     []string
		v4, v6 []string
	}{
		{"none", nil, nil, nil},
		{"empty", []string{}, nil, nil},
		{"one host", []string{"192.0.2.10"}, []string{"192.0.2.10"}, nil},
		{"duplicates", []string{"192.0.2.10", "192.0.2.10", "192.0.2.0/24", "192.0.2.0/24"}, []string{"192.0.2.0/24"}, nil},
		{"a host written two ways", []string{"192.0.2.10/32", "192.0.2.10"}, []string{"192.0.2.10"}, nil},
		{"host bits are masked", []string{"198.51.100.9/24", "198.51.100.0/24"}, []string{"198.51.100.0/24"}, nil},
		{"a host inside a network", []string{"203.0.113.7", "203.0.113.0/24"}, []string{"203.0.113.0/24"}, nil},
		{"a network inside a network", []string{"203.0.113.64/26", "203.0.113.0/24", "203.0.113.128/25"}, []string{"203.0.113.0/24"}, nil},
		{"nested three deep", []string{"10.1.2.3", "10.0.0.0/8", "10.1.0.0/16"}, []string{"10.0.0.0/8"}, nil},
		{"neighbours both stay", []string{"203.0.113.128/25", "203.0.113.0/25"}, []string{"203.0.113.0/25", "203.0.113.128/25"}, nil},
		{"sorted by address", []string{"203.0.113.0/24", "198.51.100.0/24", "10.9.0.1"}, []string{"10.9.0.1", "198.51.100.0/24", "203.0.113.0/24"}, nil},
		{"a host past a network", []string{"192.0.2.0/25", "192.0.2.200"}, []string{"192.0.2.0/25", "192.0.2.200"}, nil},
		{"mixed families", []string{"2001:db8:a::5", "192.0.2.10", "2001:db8:a::/48", "192.0.2.0/24", "2001:db8:b::7"},
			[]string{"192.0.2.0/24"}, []string{"2001:db8:a::/48", "2001:db8:b::7"}},
		{"a v4 network does not cover a v6 host", []string{"0.0.0.0/8", "::1"}, []string{"0.0.0.0/8"}, []string{"::1"}},
		{"a v4 /0 holds every v4 and no v6", []string{"192.0.2.10", "0.0.0.0/0", "2001:db8::/32"}, []string{"0.0.0.0/0"}, []string{"2001:db8::/32"}},
		{"a v6 /0 holds every v6 and no v4", []string{"2001:db8::5", "::/0", "192.0.2.10", "fe80::/10"}, []string{"192.0.2.10"}, []string{"::/0"}},
		{"both /0", []string{"::/0", "0.0.0.0/0", "0.0.0.0/0", "192.0.2.1"}, []string{"0.0.0.0/0"}, []string{"::/0"}},
		{"an address that does not parse is left to validation", []string{"nope", "192.0.2.1"}, []string{"192.0.2.1"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := slices.Clone(tc.in)
			v4, v6 := collapseFamilies(in)
			if !slices.Equal(v4, tc.v4) || !slices.Equal(v6, tc.v6) {
				t.Errorf("collapseFamilies(%q) = %q, %q; want %q, %q", tc.in, v4, v6, tc.v4, tc.v6)
			}
			if !slices.Equal(in, tc.in) {
				t.Errorf("the list was changed: %q, was %q", in, tc.in)
			}
		})
	}
}

// A zone's source list becomes one accept for each family in it, behind the
// zone's flood hold and ahead of its chain, under the one comment the
// counters already sum.
func TestAntiLockoutSourcesRenderOneAcceptPerFamily(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/anti-lockout-sources.json")
	out, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	input := baseChain(t, out, "input")
	for _, want := range []string{
		`iifname "eth0" ip saddr { 198.51.100.0/24, 203.0.113.0/24 } tcp dport { 9443, 22 } counter accept comment "anti-lockout:wan"`,
		`iifname "eth1" ip saddr 192.0.2.10 tcp dport { 9443, 22 } counter accept comment "anti-lockout:mgmt"`,
		`iifname "eth1" ip6 saddr { 2001:db8:a::/48, 2001:db8:b::7 } tcp dport { 9443, 22 } counter accept comment "anti-lockout:mgmt"`,
		`iifname "eth2" tcp dport { 9443, 22 } counter accept comment "anti-lockout:lan"`,
	} {
		if !strings.Contains(input, want) {
			t.Errorf("input lacks %q:\n%s", want, input)
		}
	}
	// A list with only IPv4 leaves IPv6 management closed: one accept, and
	// it names its sources.
	if n := strings.Count(input, `comment "anti-lockout:wan"`); n != 1 || strings.Contains(input, `iifname "eth0" tcp dport { 9443, 22 } counter accept`) {
		t.Errorf("the wan has %d management accepts, or one past its sources:\n%s", n, input)
	}
	flood := strings.Index(input, `comment "anti-lockout-flood:wan"`)
	accept := strings.Index(input, `comment "anti-lockout:wan"`)
	zones := strings.Index(input, "jump zone_wan")
	if flood < 0 || flood > accept || accept > zones {
		t.Errorf("flood hold %d, accept %d, zone chain %d: want them in that order", flood, accept, zones)
	}

	rows, err := SystemRules(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{}
	for _, r := range rows {
		if r.Description == "Anti-lockout, keeps the web UI and SSH reachable" {
			sources[r.Zones[0]] = r.Source
		}
	}
	want := map[string]string{
		"wan":  "198.51.100.0/24, 203.0.113.0/24 (IPv6 closed)",
		"mgmt": "192.0.2.10, 2001:db8:a::/48, 2001:db8:b::7",
		"lan":  "any",
	}
	for zone, text := range want {
		if sources[zone] != text {
			t.Errorf("source of %s = %q, want %q", zone, sources[zone], text)
		}
	}
}

func TestAntiLockoutSourcesOfOneFamilyNameTheOtherClosed(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/anti-lockout-sources-ipv6.json")
	rows, err := SystemRules(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Description == "Anti-lockout, keeps the web UI and SSH reachable" {
			if r.Source != "2001:db8:c::/64 (IPv4 closed)" {
				t.Errorf("source = %q", r.Source)
			}
			return
		}
	}
	t.Error("no anti-lockout row")
}

// The fallback never opens management wider than the configuration: each
// zone keeps its own sources, and an external zone answers no DHCP.
func TestFallbackKeepsEachZonesSources(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/anti-lockout-sources.json")
	out := Fallback(cfg, nil)
	for _, want := range []string{
		`iifname "eth0" ip saddr { 198.51.100.0/24, 203.0.113.0/24 } tcp dport { 9443, 22 } accept comment "fallback:management"`,
		`iifname "eth1" ip saddr 192.0.2.10 tcp dport { 9443, 22 } accept comment "fallback:management"`,
		`iifname "eth1" ip6 saddr { 2001:db8:a::/48, 2001:db8:b::7 } tcp dport { 9443, 22 } accept comment "fallback:management"`,
		`iifname "eth2" tcp dport { 9443, 22 } accept comment "fallback:management"`,
		`iifname { "eth1", "eth2" } udp dport { 67, 547 } accept comment "fallback:dhcp"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fallback lacks %q:\n%s", want, out)
		}
	}
	for line := range strings.SplitSeq(out, "\n") {
		if strings.Contains(line, `"eth0"`) && (strings.Contains(line, "fallback:dhcp") ||
			strings.Contains(line, "fallback:management") && !strings.Contains(line, " ip saddr ")) {
			t.Errorf("the external zone is open past its sources or answers DHCP: %s", line)
		}
	}
}

// A zone with no list stays open from any address on its interfaces; one
// that is external and open gets no DHCP accept, where the old fallback
// opened those ports on a wan with anti-lockout.
func TestFallbackWithAnOpenZoneAndAnExternalOne(t *testing.T) {
	t.Parallel()
	cfg := loadConfig(t, "testdata/anti-lockout-sources.json")
	cfg.Zones[0].AntiLockout.Sources = nil
	cfg.Zones[1].AntiLockout.Sources = []string{"192.0.2.10"}
	out := Fallback(cfg, nil)
	for _, want := range []string{
		`iifname "eth0" tcp dport { 9443, 22 } accept comment "fallback:management"`,
		`iifname "eth1" ip saddr 192.0.2.10 tcp dport { 9443, 22 } accept comment "fallback:management"`,
		`iifname "eth2" tcp dport { 9443, 22 } accept comment "fallback:management"`,
		`iifname { "eth1", "eth2" } udp dport { 67, 547 } accept comment "fallback:dhcp"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fallback lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, `"eth1" ip6 saddr`) {
		t.Errorf("an IPv4-only list opened IPv6 management:\n%s", out)
	}

	// A configuration with only an external zone has no DHCP accept at all.
	cfg = loadConfig(t, "testdata/anti-lockout-sources-ipv6.json")
	out = Fallback(cfg, nil)
	if strings.Contains(out, "udp dport { 67, 547 }") {
		t.Errorf("an external zone answers DHCP:\n%s", out)
	}
	if want := `iifname "eth0" ip6 saddr 2001:db8:c::/64 tcp dport { 9443, 22 } accept comment "fallback:management"`; !strings.Contains(out, want) {
		t.Errorf("fallback lacks %q:\n%s", want, out)
	}
}

// Every fallback the tests above read loads on a kernel.
func TestFallbackWithSourcesLoadsInKernel(t *testing.T) {
	x := namespaced(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open := loadConfig(t, "testdata/anti-lockout-sources.json")
	open.Zones[0].AntiLockout = model.AntiLockout{Enabled: true}
	for name, cfg := range map[string]*model.Config{
		"sources":      loadConfig(t, "testdata/anti-lockout-sources.json"),
		"ipv6 only":    loadConfig(t, "testdata/anti-lockout-sources-ipv6.json"),
		"an open zone": open,
	} {
		ruleset := Fallback(cfg, []uint16{9443, 22})
		if err := x.Check(ctx, ruleset); err != nil {
			t.Fatalf("nft -c rejected the fallback for %s:\n%v\n--- ruleset ---\n%s", name, err, ruleset)
		}
	}
}

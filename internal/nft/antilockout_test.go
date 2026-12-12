package nft

import (
	"context"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
)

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
		`iifname "eth0" ip saddr { 203.0.113.0/24, 203.0.113.7, 203.0.113.0/24, 198.51.100.0/24 } tcp dport { 9443, 22 } counter accept comment "anti-lockout:wan"`,
		`iifname "eth1" ip saddr 192.0.2.10 tcp dport { 9443, 22 } counter accept comment "anti-lockout:mgmt"`,
		`iifname "eth1" ip6 saddr { 2001:db8:a::/48, 2001:db8:a::5, 2001:db8:b::7 } tcp dport { 9443, 22 } counter accept comment "anti-lockout:mgmt"`,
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
		"wan":  "203.0.113.0/24, 203.0.113.7, 203.0.113.0/24, 198.51.100.0/24 (IPv6 closed)",
		"mgmt": "192.0.2.10, 2001:db8:a::/48, 2001:db8:a::5, 2001:db8:b::7",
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
		`iifname "eth0" ip saddr { 203.0.113.0/24, 203.0.113.7, 203.0.113.0/24, 198.51.100.0/24 } tcp dport { 9443, 22 } accept comment "fallback:management"`,
		`iifname "eth1" ip saddr 192.0.2.10 tcp dport { 9443, 22 } accept comment "fallback:management"`,
		`iifname "eth1" ip6 saddr { 2001:db8:a::/48, 2001:db8:a::5, 2001:db8:b::7 } tcp dport { 9443, 22 } accept comment "fallback:management"`,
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

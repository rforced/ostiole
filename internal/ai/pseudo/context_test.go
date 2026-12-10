package pseudo

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
)

func lines(s string) []string { return strings.Split(strings.TrimSpace(s), "\n") }

func hasLine(t *testing.T, ctx, line string) {
	t.Helper()
	if !slices.Contains(lines(ctx), line) {
		t.Errorf("missing line %q in:\n%s", line, ctx)
	}
}

func TestContextShape(t *testing.T) {
	cfg, devs := fixture()
	m := Build(cfg, devs[:12])
	ctx, truncated := m.Context()
	if truncated {
		t.Error("nothing is cut at this size")
	}
	for _, l := range []string{
		"ZONE_1 (internal, kind: lan)", "ZONE_3 (external, kind: wan)", "IFACE_3 (vlan)", "IFACE_4 (wireguard)",
		"NET_1 (ipv4, /28)", "HOST_1 (static, kind: nas)", "HOST_2 (static)", "HOST_3 (static, kind: printer)",
		"ALIAS_2 (ports, 3 entries: 80, 443, 8000-8100)", "DOMAIN_1 (this router's name)",
		"SCHED_1 (monday, friday, 18:00-22:00)",
		"IFACE_2 is in ZONE_1", "NET_3 is IFACE_2's subnet", "GW_1 is on IFACE_1", "PEER_1 is on IFACE_4",
		"Outbound NAT mode: hybrid",
		"RULE_1: ZONE_1, accept, any, from any, to any, enabled",
		"RULE_2: ZONE_2, accept, tcp, from NET_5, to HOST_1, ports 443, schedule SCHED_1, enabled",
		"FWD_1: ZONE_3, tcp, ports 443, to HOST_1 port 8443, enabled",
	} {
		hasLine(t, ctx, l)
	}
	for _, bad := range []string{"lists.example.org", "countries", "geoip: de", " de,", "bad.txt"} {
		if strings.Contains(ctx, bad) {
			t.Errorf("context holds %q", bad)
		}
	}
	if !strings.Contains(ctx, "ALIAS_3 (hosts, 3 entries)") || !strings.Contains(ctx, "ALIAS_4 (geoip, 2 entries)") {
		t.Errorf("an alias gives its type and count:\n%s", ctx)
	}
	if !strings.Contains(ctx, "ALIAS_3 contains ADDR_") {
		t.Errorf("URL entries are counted but never listed:\n%s", ctx)
	}
	i, j, k := strings.Index(ctx, "Entities:"), strings.Index(ctx, "Relations:"), strings.Index(ctx, "Existing items:")
	if i != 0 || i >= j || j >= k {
		t.Error("blocks are in order")
	}
}

func TestOrderOfRulesPerZone(t *testing.T) {
	cfg, devs := fixture()
	ctx, _ := Build(cfg, devs[:3]).Context()
	var order []string
	for _, l := range lines(ctx) {
		if strings.HasPrefix(l, "RULE_") {
			order = append(order, l[:6])
		}
	}
	if want := []string{"RULE_1", "RULE_2", "RULE_4", "RULE_3"}; !slices.Equal(order, want) {
		t.Errorf("rules are listed zone by zone, in the zones' order: %v", order)
	}
}

func TestDefaultConfigLan(t *testing.T) {
	cfg := model.Starter(model.StarterOptions{Hostname: "router", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", Services: true})
	m := Build(cfg, nil)
	lan := tokenFor(t, m, Zone, "lan")
	got := ask(t, m, "let lan reach the printer on 631")
	if got != "let "+lan+" reach the printer on 631" {
		t.Errorf("the word is the zone: %q", got)
	}
	if strings.Contains(got, "DOMAIN_") {
		t.Errorf("no DOMAIN for a one-label domain: %q", got)
	}
	got = ask(t, m, "allow ssh to the router")
	router := tokenFor(t, m, Domain, "router")
	if got != "allow ssh to the "+router {
		t.Errorf("the router's name: %q", got)
	}
	ctx, _ := m.Context()
	hasLine(t, ctx, router+" (this router's name)")
	if got := ask(t, m, "reach foo.lan and lan"); !strings.HasSuffix(got, " and "+lan) || !strings.HasPrefix(got, "reach NAME_") {
		t.Errorf("dotted under the one-label domain: %q", got)
	}
	if strings.Contains(ask(t, m, "allow-lan"), "allow-lan") {
		t.Error("a rule id is masked")
	}
	if got := ask(t, m, "allow lan to any"); got != "allow "+lan+" to any" {
		t.Errorf("the default rule id does not swallow the sentence: %q", got)
	}
}

func TestKindWords(t *testing.T) {
	for in, want := range map[string][]string{
		"GuestWifi":         {"guest", "wifi"},
		"iot-cam":           {"iot"},
		"Media_Server.home": {"media", "server", "home"},
		"zorblax":           nil,
		"nas nas":           {"nas"},
	} {
		if got := kindWordsOf(in); !slices.Equal(got, want) {
			t.Errorf("kindWordsOf(%q) = %v, want %v", in, got, want)
		}
	}
	cfg, devs := fixture()
	ctx, _ := Build(cfg, devs[:12]).Context()
	hasLine(t, ctx, "HOST_2 (static)")
	for _, w := range []string{"sealed", "thermostat", "closet", "Hearth", "Anna", "supper", "inkjets", "secrets", "Radio net", "tin of"} {
		if strings.Contains(ctx, w) {
			t.Errorf("a description word %q is in the outgoing text", w)
		}
	}
	for _, l := range lines(ctx) {
		if strings.HasPrefix(l, "HOST_") && strings.Contains(l, "lease") && strings.Contains(l, "kind:") {
			t.Errorf("a lease-only host has no kind words: %s", l)
		}
	}
}

func TestCaps(t *testing.T) {
	cfg, devs := fixture()
	m := Build(cfg, devs)
	last := devs[len(devs)-1]
	out := ask(t, m, "allow "+last.Name+" and "+last.Addrs[0].String()+" to reach it")
	ctx, truncated := m.Context()
	if !truncated {
		t.Error("500 leases are over the cap")
	}
	host := tokenFor(t, m, Host, last.Name)
	if !strings.HasPrefix(out, "allow "+host+" and ADDR_") {
		t.Fatalf("question: %q", out)
	}
	var entity, rel bool
	for _, l := range lines(ctx) {
		entity = entity || l == host+" (lease)"
		rel = rel || strings.HasPrefix(l, host+" is in NET_")
	}
	if !entity || !rel {
		t.Errorf("the named host past the cap keeps its lines (entity %v, relation %v)", entity, rel)
	}
	addr := strings.Fields(out)[3]
	hasLine(t, ctx, addr+" is "+host+"'s address")
	n := 0
	for _, l := range lines(ctx) {
		if strings.HasPrefix(l, "HOST_") && strings.Contains(l, " (") {
			n++
		}
	}
	if n > MaxHosts+10 || n < MaxHosts {
		t.Errorf("host lines: %d", n)
	}
	if !strings.Contains(ctx, " more hosts not shown") {
		t.Error("a cut block says so")
	}
	if len(ctx) > ContextBudget {
		t.Errorf("context is %d bytes", len(ctx))
	}
	fresh := Build(cfg, devs)
	c2, _ := fresh.Context()
	if strings.Contains(c2, host+" (lease)") {
		t.Error("an unnamed host past the cap is not listed")
	}
}

func TestRuleCap(t *testing.T) {
	cfg := &model.Config{Zones: []model.Zone{{Name: "lan"}}}
	for i := range 350 {
		cfg.Rules = append(cfg.Rules, model.Rule{ID: fmt.Sprintf("r%d", i), Zone: "lan", Enabled: true, Action: model.ActionAccept, Protocol: model.ProtocolTCP})
	}
	ctx, truncated := Build(cfg, nil).Context()
	if !truncated || strings.Count(ctx, "RULE_") != MaxItems {
		t.Errorf("truncated %v, %d rule lines", truncated, strings.Count(ctx, "RULE_"))
	}
	hasLine(t, ctx, "50 more not shown")
}

func TestBudgetShrinks(t *testing.T) {
	cfg, _ := fixture()
	var devs []Device
	for i := range 400 {
		devs = append(devs, Device{Name: fmt.Sprintf("some-long-device-name-%04d", i), MAC: fmt.Sprintf("00:00:5e:01:%02x:%02x", i/256, i%256), Source: Static})
	}
	for i := range 300 {
		cfg.Rules = append(cfg.Rules, model.Rule{ID: fmt.Sprintf("rule-%d", i), Zone: "lan", Enabled: true,
			Source: model.Endpoint{Addresses: []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "198.51.100.4", "198.51.100.5"}}})
	}
	ctx, truncated := Build(cfg, devs).Context()
	if len(ctx) > ContextBudget || !truncated {
		t.Errorf("%d bytes, truncated %v", len(ctx), truncated)
	}
}

func TestDeterminism(t *testing.T) {
	cfg, devs := fixture()
	small := devs[:30]
	rev := slices.Clone(small)
	slices.Reverse(rev)
	q := "allow kids-tablet and 192.168.1.50 and 2001:db8::9 and nas.lan to reach 00:00:5e:00:53:99 on 443"
	var sums []string
	var texts []string
	for _, d := range [][]Device{small, small, rev} {
		m := Build(cfg, d)
		qt, _, err := m.Question(q)
		if err != nil {
			t.Fatal(err)
		}
		ctx, _ := m.Context()
		texts = append(texts, qt)
		sums = append(sums, fmt.Sprintf("%x", sha256.Sum256([]byte(qt+"\n"+ctx))))
	}
	if sums[0] != sums[1] || texts[0] != texts[1] {
		t.Error("the same input gives different text")
	}
	full1, full2 := Build(cfg, devs), Build(cfg, devs)
	c1, _ := full1.Context()
	c2, _ := full2.Context()
	if c1 != c2 {
		t.Error("the same input, capped, gives different text")
	}
	if sums[0] != sums[2] {
		t.Error("the order of the devices changes the text")
	}
}

func TestOverflowRefuses(t *testing.T) {
	var devs []Device
	for i := range 10_001 {
		devs = append(devs, Device{Name: fmt.Sprintf("d%d", i), MAC: fmt.Sprintf("00:00:5e:02:%02x:%02x", i/256, i%256), Source: Lease})
	}
	m := Build(&model.Config{}, devs)
	refused(t, m, "anything")
}

func TestNilConfig(t *testing.T) {
	m := Build(nil, nil)
	if got := ask(t, m, "hello world"); got != "hello world" {
		t.Errorf("%q", got)
	}
	if ctx, _ := m.Context(); !strings.Contains(ctx, "Entities:") {
		t.Error("empty context")
	}
}

func TestOddValuesNeverGoOutAsText(t *testing.T) {
	cfg := &model.Config{
		System: model.System{Hostname: "gw.example.org"},
		Zones:  []model.Zone{{Name: "lan"}},
		Interfaces: []model.Interface{
			{Name: "bond0", Zone: "lan", Bond: &model.Bond{}},
			{Name: "ts0", Tailscale: &model.Tailscale{Hostname: "tail-box"}},
			{Name: "ppp0", PPPoE: &model.PPPoE{Username: "isp-login-42"}},
			{Name: "br0", Bridge: &model.Bridge{}},
		},
		Aliases: []model.Alias{{Name: "weird", Type: model.AliasHosts, Entries: []string{"foo bar", "198.51.100.9"}}},
		Rules: []model.Rule{
			{ID: "odd-one", Zone: "nowhere", DestZone: "elsewhere", Action: "yeet", Protocol: "gre",
				Source:      model.Endpoint{Addresses: []string{"not-an-address", "198.51.100.1-198.51.100.9", "2001:db8::/32"}, Ports: []string{"http"}, NotPorts: true, Peer: "wg9/ghost"},
				Destination: model.Endpoint{Self: true, Alias: "missing", PortAlias: "gone"}, Schedule: "never", Gateway: "nogw", Log: true},
		},
		NAT: model.NAT{PortForwards: []model.PortForward{{ID: "pf-odd", Zone: "lan", Ports: []string{"8080", "ssh"}, Target: "somewhere", TargetPort: "alt"}}},
	}
	ctx, _ := Build(cfg, nil).Context()
	for _, bad := range []string{"not-an-address", "http", "nowhere", "elsewhere", "yeet", "gre", "ghost", "missing", "gone", "never", "nogw",
		"foo bar", "somewhere", "ssh", "alt", "tail-box", "isp-login-42", "odd-one", "pf-odd", "gw.example"} {
		if strings.Contains(ctx, bad) {
			t.Errorf("%q is in the context:\n%s", bad, ctx)
		}
	}
	for _, want := range []string{"IFACE_1 (bond)", "IFACE_2 (tailscale)", "IFACE_3 (pppoe)", "IFACE_4 (bridge)", "unknown, unknown"} {
		if !strings.Contains(ctx, want) {
			t.Errorf("missing %q:\n%s", want, ctx)
		}
	}
}

func TestBareDUIDOfDigitsOnly(t *testing.T) {
	devs := []Device{{Name: "plain-duid", DUID: "00:03:00:01:00:00:00:00:00:01", Source: Lease}}
	m := Build(&model.Config{}, devs)
	if got := ask(t, m, "x 00030001000000000001 y"); got != "x HOST_1 y" {
		t.Errorf("a known DUID of digits only: %q", got)
	}
	if got := ask(t, m, "x 00030001000000000002 y"); hexToken(got) || strings.Contains(got, "0003") {
		t.Errorf("an unknown digit string is no DUID and is withheld: %q", got)
	}
}

func TestStaticV6HostPart(t *testing.T) {
	cfg, _ := fixture()
	m := Build(cfg, nil)
	nas, _ := m.Resolve(tokenFor(t, m, Host, "nas"), Host)
	var got []string
	for _, a := range nas.Addrs {
		got = append(got, a.String())
	}
	if !slices.Equal(got, []string{"192.168.1.10", "2001:db8:1::10"}) {
		t.Errorf("the host part belongs to the prefix on the lease's own interface: %v", got)
	}
}

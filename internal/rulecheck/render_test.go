package rulecheck

import (
	"strings"
	"testing"

	"ostiole/internal/model"
	"ostiole/internal/nft"
)

// ruleLines are the lines the renderer wrote for a rule, and whether it said
// it skipped the rule.
func ruleLines(t *testing.T, cfg *model.Config, id string) (lines []string, skipped bool) {
	t.Helper()
	text, err := nft.Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(text) {
		switch {
		case strings.Contains(line, `comment "id:`+id+`"`):
			lines = append(lines, line)
		case strings.Contains(line, "# rule "+id+" skipped"):
			skipped = true
		}
	}
	return lines, skipped
}

// The empty-alias readings of §7.1 are the renderer's. Each case renders a
// rule the checks read and compares what nft writes with what they say.
func TestEmptyAliasReadingsAgreeWithTheRenderer(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.Aliases = []model.Alias{
		hostsAlias("nobody"),
		{Name: "noports", Type: model.AliasPorts, Entries: []string{}},
		{Name: "unset", Type: model.AliasPorts},
		portsAlias("web", "9443"),
	}
	toSelf := func(id string, action model.Action, d model.Endpoint) model.Rule {
		d.Self = true
		r := rule(id, "wan", action, model.ProtocolTCP)
		r.Destination = d
		return r
	}
	fromHosts := func(id string, e model.Endpoint) model.Rule {
		r := rule(id, "wan", model.ActionAccept, model.ProtocolTCP)
		r.Source = e
		r.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}
		return r
	}
	cfg.Rules = []model.Rule{
		toSelf("ports-none", model.ActionDrop, model.Endpoint{PortAlias: "noports"}),
		toSelf("ports-none-inverted", model.ActionDrop, model.Endpoint{PortAlias: "noports", NotPorts: true}),
		toSelf("ports-unset", model.ActionDrop, model.Endpoint{PortAlias: "unset"}),
		toSelf("ports-web", model.ActionDrop, model.Endpoint{PortAlias: "web"}),
		fromHosts("hosts-none", model.Endpoint{Alias: "nobody"}),
		fromHosts("hosts-none-inverted", model.Endpoint{Alias: "nobody", NotAddresses: true}),
		fromHosts("v4-zero", model.Endpoint{Addresses: []string{"0.0.0.0/0"}}),
		fromHosts("v6-zero", model.Endpoint{Addresses: []string{"::/0"}}),
	}
	cfg.Rules[len(cfg.Rules)-1].Destination.Addresses = []string{"2001:db8::80"}
	alias := InConfig(cfg)

	// A written ports alias with nothing in it matches no port, so the rule is
	// skipped, and CoversManagement says "does not cover". Inverted, the rule
	// matches every port and covers.
	if lines, skipped := ruleLines(t, cfg, "ports-none"); len(lines) != 0 || !skipped {
		t.Errorf("an empty ports alias: lines %q, skipped %v", lines, skipped)
	}
	if CoversManagement(cfg, alias, ruleNamed(cfg, "ports-none")) {
		t.Error("an empty ports alias covers the management ports")
	}
	lines, _ := ruleLines(t, cfg, "ports-none-inverted")
	if len(lines) != 1 || strings.Contains(lines[0], "dport") {
		t.Errorf("an inverted empty ports alias: %q, want one rule with no port match", lines)
	}
	if !CoversManagement(cfg, alias, ruleNamed(cfg, "ports-none-inverted")) {
		t.Error("an inverted empty ports alias does not cover the management ports")
	}

	// A ports alias with no entries key at all is skipped as well, and the
	// check reads it as "might cover": the one over-warning that stays.
	if lines, skipped := ruleLines(t, cfg, "ports-unset"); len(lines) != 0 || !skipped {
		t.Errorf("a ports alias with no entries: lines %q, skipped %v", lines, skipped)
	}
	if !CoversManagement(cfg, alias, ruleNamed(cfg, "ports-unset")) {
		t.Error("a ports alias with no entries is read as not covering")
	}
	if lines, _ := ruleLines(t, cfg, "ports-web"); len(lines) != 1 || !strings.Contains(lines[0], "dport") {
		t.Errorf("a ports alias with the web port: %q", lines)
	}

	// Addresses in an empty hosts alias are none: the rule is skipped. Addresses
	// not in it are every address: one rule with no address match, and "any".
	if lines, skipped := ruleLines(t, cfg, "hosts-none"); len(lines) != 0 || !skipped {
		t.Errorf("an empty hosts alias: lines %q, skipped %v", lines, skipped)
	}
	if v4, v6 := AnyEndpoint(cfg, alias, ruleNamed(cfg, "hosts-none").Source); v4 || v6 {
		t.Error("an empty hosts alias is read as any")
	}
	lines, _ = ruleLines(t, cfg, "hosts-none-inverted")
	if len(lines) != 1 || strings.Contains(lines[0], "saddr") || strings.Contains(lines[0], "nfproto") {
		t.Errorf("an inverted empty hosts alias: %q, want one rule with no source match", lines)
	}
	inverted := ruleNamed(cfg, "hosts-none-inverted").Source
	if v4, v6 := AnyEndpoint(cfg, alias, inverted); !v4 || !v6 || !CoversRouter(cfg, alias, inverted) {
		t.Error("an inverted empty hosts alias is not read as any")
	}

	// A /0 of one family is any for a warning, and the renderer writes it for
	// that family alone.
	lines, _ = ruleLines(t, cfg, "v4-zero")
	if len(lines) != 1 || !strings.Contains(lines[0], "ip saddr 0.0.0.0/0") || strings.Contains(lines[0], "ip6") {
		t.Errorf("0.0.0.0/0: %q, want one IPv4 rule", lines)
	}
	lines, _ = ruleLines(t, cfg, "v6-zero")
	if len(lines) != 1 || !strings.Contains(lines[0], "ip6 saddr ::/0") {
		t.Errorf("::/0: %q, want one IPv6 rule", lines)
	}
	if v4, v6 := AnyEndpoint(cfg, alias, ruleNamed(cfg, "v4-zero").Source); !v4 || v6 {
		t.Errorf("0.0.0.0/0 is read as any in IPv4 %v, IPv6 %v, want IPv4 only", v4, v6)
	}
	if v4, v6 := AnyEndpoint(cfg, alias, ruleNamed(cfg, "v6-zero").Source); v4 || !v6 {
		t.Errorf("::/0 is read as any in IPv4 %v, IPv6 %v, want IPv6 only", v4, v6)
	}
}

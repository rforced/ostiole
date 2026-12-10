package propose

import (
	"reflect"
	"strings"
	"testing"

	"ostiole/internal/model"
)

func ruleItem(zone string, f func(*model.Rule)) Item {
	r := &model.Rule{Enabled: true, Zone: zone, Action: model.ActionAccept, Protocol: model.ProtocolTCP}
	if f != nil {
		f(r)
	}
	return Item{Kind: KindRule, Rule: r}
}

func aliasItem(name string, typ model.AliasType, entries ...string) Item {
	return Item{Kind: KindAlias, Alias: &model.Alias{Name: name, Type: typ, Entries: entries}}
}

func TestCheckGoodProposal(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.NAT.Outbound.Mode = model.OutboundHybrid
	p := &Proposal{Items: []Item{
		aliasItem("web_hosts", model.AliasHosts, "192.168.1.10", "203.0.113.9"),
		ruleItem("guest", func(r *model.Rule) { r.Destination = model.Endpoint{Alias: "web_hosts", Ports: []string{"443"}} }),
		{Kind: KindPortForward, Forward: &model.PortForward{Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"443"}, Target: "192.168.1.10"}},
		{Kind: KindOutboundRule, Outbound: &model.OutboundRule{Enabled: true, Zone: "wan", Source: []string{"192.168.1.0/24"}}},
	}}
	if got := Check(cfg, p); got != nil {
		t.Errorf("issues = %v", got)
	}
}

func TestCheckIssuesAreLocatedInTheirItem(t *testing.T) {
	cfg, _ := fixture(t)
	p := &Proposal{Items: []Item{
		aliasItem("printers", model.AliasHosts, "192.168.1.99"),
		ruleItem("guest", func(r *model.Rule) { r.Destination = model.Endpoint{Alias: "nope", Ports: []string{"99999"}} }),
		{Kind: KindPortForward, Forward: &model.PortForward{Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"443"}, Target: "192.168.1.1-192.168.1.9"}},
		aliasItem("ok_ports", model.AliasPorts, "80"),
	}}
	got := Check(cfg, p)
	paths := map[string]bool{}
	for _, i := range got {
		paths[i.Path] = true
		if strings.Contains(i.Path, "[") && !strings.HasPrefix(i.Path, "items[") {
			t.Errorf("an item path leaked the list index: %v", i)
		}
	}
	for _, want := range []string{"items[0].name", "items[1].destination.alias", "items[1].destination.ports[0]", "items[2].target"} {
		if !paths[want] {
			t.Errorf("no issue at %s in %v", want, got)
		}
	}
	if len(got) != 4 {
		t.Errorf("issues = %v", got)
	}
}

func TestCheckIgnoresWhatTheDraftAlreadyHad(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Rules[0].Destination.Ports = []string{"99999"}
	if len(Check(cfg, &Proposal{})) != 0 {
		t.Fatal("an empty proposal added issues")
	}
	good := &Proposal{Items: []Item{ruleItem("lan", func(r *model.Rule) { r.Destination.Ports = []string{"22"} })}}
	if got := Check(cfg, good); got != nil {
		t.Errorf("a fault the draft had shifted or reappeared: %v", got)
	}
	bad := &Proposal{Items: []Item{ruleItem("lan", func(r *model.Rule) { r.Destination.Ports = []string{"0"} })}}
	got := Check(cfg, bad)
	if len(got) != 1 || got[0].Path != "items[0].destination.ports[0]" {
		t.Errorf("issues = %v", got)
	}
}

func TestCheckLeavesTheDraftAlone(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Rules = append(make([]model.Rule, 0, len(cfg.Rules)+4), cfg.Rules...)
	cfg.Aliases = append(make([]model.Alias, 0, len(cfg.Aliases)+4), cfg.Aliases...)
	rules, aliases := len(cfg.Rules), len(cfg.Aliases)
	Check(cfg, &Proposal{Items: []Item{ruleItem("lan", nil), aliasItem("extra", model.AliasPorts, "81")}})
	if len(cfg.Rules) != rules || len(cfg.Aliases) != aliases {
		t.Fatal("the draft's lists grew")
	}
	if !reflect.DeepEqual(cfg.Rules[:rules+1][rules], model.Rule{}) || !reflect.DeepEqual(cfg.Aliases[:aliases+1][aliases], model.Alias{}) {
		t.Error("an append wrote into the draft's backing arrays")
	}
}

func TestCheckAutomaticModeRefusesAnEnabledOutboundRule(t *testing.T) {
	cfg, _ := fixture(t)
	p := &Proposal{Items: []Item{{Kind: KindOutboundRule, Outbound: &model.OutboundRule{Enabled: true, Zone: "wan"}}}}
	got := Check(cfg, p)
	if len(got) != 1 || got[0].Path != "items[0]" || !strings.Contains(got[0].Message, "automatic mode") {
		t.Errorf("issues = %v", got)
	}
}

func TestLocateKeepsMessageOnlyForOtherItems(t *testing.T) {
	roots := []placed{{"rules[3]", 1}, {"aliases[1]", 0}}
	cases := []struct{ in, out string }{
		{"rules[3]", "items[1]"}, {"rules[3].source.addresses[2]", "items[1].source.addresses[2]"},
		{"rules[30].zone", ""}, {"rules[2].zone", ""}, {"zones[0].name", ""}, {"aliases[1].entries[0]", "items[0].entries[0]"},
	}
	for _, c := range cases {
		got := locate(model.Issue{Path: c.in, Message: "m"}, roots)
		if got.Path != c.out || got.Message != "m" {
			t.Errorf("locate(%q) = %+v, want path %q", c.in, got, c.out)
		}
	}
}

func TestCheckRefusesAliasURLs(t *testing.T) {
	cfg, _ := fixture(t)
	p := &Proposal{Items: []Item{
		aliasItem("bad_hosts", model.AliasHosts, "203.0.113.9", "https://example.com/bad.txt"),
		aliasItem("bad_ports", model.AliasPorts, "http://example.com/ports.txt"),
		aliasItem("fine_ports", model.AliasPorts, "80"),
	}}
	got := Check(cfg, p)
	if len(got) != 2 || got[0].Path != "items[0].entries[1]" || got[1].Path != "items[1].entries[0]" {
		t.Fatalf("issues = %v", got)
	}
	for _, i := range got {
		if !strings.Contains(i.Message, "fetch") || strings.Contains(i.Message, "example.com") {
			t.Errorf("message = %q", i.Message)
		}
	}
}

func TestCheckRefusesEveryEnabledOutboundRuleInAutomaticMode(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.NAT.Outbound.Rules = []model.OutboundRule{{ID: "old", Enabled: true, Zone: "wan"}}
	rule := func(enabled bool) Item {
		return Item{Kind: KindOutboundRule, Outbound: &model.OutboundRule{Enabled: enabled, Zone: "wan"}}
	}
	got := Check(cfg, &Proposal{Items: []Item{rule(true), rule(false), rule(true)}})
	if len(got) != 2 || got[0].Path != "items[0]" || got[1].Path != "items[2]" || !strings.Contains(got[0].Message, "automatic") {
		t.Errorf("the validator reports only the first enabled rule, which the draft's own rule already hides: %v", got)
	}
}

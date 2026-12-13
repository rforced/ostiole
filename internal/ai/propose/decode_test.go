package propose

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"ostiole/internal/model"
)

func TestDecodeRoundTrip(t *testing.T) {
	cfg, _ := fixture(t)
	body := reply(t, "NEW_1 holds nas for guest.",
		ruleWire("guest", func(r *wireRule) {
			r.Source = ep(func(e *wireEndpoint) { e.Addresses = []string{"192.168.1.0/24"} })
			r.Destination = ep(func(e *wireEndpoint) { e.Alias, e.Ports = "NEW_1", []string{"443"} })
			r.Schedule, r.Log, r.Description, r.PlaceAfter = "evenings", true, "for NEW_1", "top"
		}),
		aliasWire("NEW_1", "web_hosts", "hosts", "192.168.1.10", "192.168.1.0/24", "203.0.113.9"),
		ruleWire("lan", func(r *wireRule) {
			r.Protocol, r.Action = "udp", "drop"
			r.Destination = ep(func(e *wireEndpoint) { e.PortAlias = "webports" })
			r.PlaceAfter = "lan-dns"
		}),
		wireItem{Kind: KindPortForward, PortForward: &wireForward{Zone: "wan", Protocol: "tcp", Ports: []string{"443"}, Target: "192.168.1.10", TargetPort: "8443", Reflection: true}},
		wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: "wan", Source: []string{"192.168.1.0/24"}, Address: "203.0.113.11"}},
	)
	p, err := Decode(body, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.Explanation != "web_hosts holds nas for guest." {
		t.Errorf("explanation = %q", p.Explanation)
	}
	wantRule := &model.Rule{Enabled: true, Zone: "guest", Action: model.ActionAccept, Protocol: model.ProtocolTCP, Log: true,
		Schedule: "evenings", Description: "for web_hosts",
		Source:      model.Endpoint{Addresses: []string{"192.168.1.0/24"}},
		Destination: model.Endpoint{Alias: "web_hosts", Ports: []string{"443"}}}
	wantAlias := &model.Alias{Name: "web_hosts", Type: model.AliasHosts,
		Entries: []string{"192.168.1.10", "192.168.1.0/24", "203.0.113.9"}}
	wantDrop := &model.Rule{Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolUDP,
		Destination: model.Endpoint{PortAlias: "webports"}}
	wantFwd := &model.PortForward{Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"443"},
		Target: "192.168.1.10", TargetPort: "8443", Reflection: true}
	wantOut := &model.OutboundRule{Enabled: true, Zone: "wan", Source: []string{"192.168.1.0/24"}, Address: "203.0.113.11"}
	if len(p.Items) != 5 {
		t.Fatalf("items = %d", len(p.Items))
	}
	for i, c := range []struct {
		got, want any
		place     string
	}{{p.Items[0].Rule, wantRule, "top"}, {p.Items[1].Alias, wantAlias, ""}, {p.Items[2].Rule, wantDrop, "lan-dns"},
		{p.Items[3].Forward, wantFwd, ""}, {p.Items[4].Outbound, wantOut, ""}} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("item %d = %+v, want %+v", i, c.got, c.want)
		}
		if p.Items[i].PlaceAfter != c.place || p.Items[i].Value() != c.got {
			t.Errorf("item %d place %q or value wrong", i, p.Items[i].PlaceAfter)
		}
		if p.Items[i].Invented != nil {
			t.Errorf("item %d: Decode cannot know what is invented: %v", i, p.Items[i].Invented)
		}
	}
}

func TestDecodeRefusals(t *testing.T) {
	cfg, _ := fixture(t)
	dstAddr := func(v string) wireItem {
		return ruleWire("guest", func(r *wireRule) { r.Destination = ep(func(e *wireEndpoint) { e.Addresses = []string{v} }) })
	}
	many := make([]string, maxAddresses+1)
	for i := range many {
		many[i] = "203.0.113.1"
	}
	tooMany := make([]wireItem, MaxItems+1)
	for i := range tooMany {
		tooMany[i] = aliasWire("NEW_"+string(rune('1'+i)), "a", "ports", "80")
	}
	cases := []struct {
		name string
		body []byte
		want Reason
	}{
		{"a zone that is not in the draft", reply(t, "", ruleWire("nowhere", nil)), ReasonBadReference},
		{"a device name in a zone slot", reply(t, "", ruleWire("nas", nil)), ReasonBadReference},
		{"an empty zone", reply(t, "", ruleWire(" ", nil)), ReasonBadReference},
		{"a zone name in an address slot", reply(t, "", dstAddr("guest")), ReasonBadReply},
		{"a net as a forward target", reply(t, "", fwdWire("lan", "192.168.1.0/24")), ReasonBadReply},
		{"a name where a zone belongs, wrong case", reply(t, "", ruleWire("LAN", nil)), ReasonBadReference},
		{"NEW_k not declared", reply(t, "", ruleWire("guest", func(r *wireRule) { r.Destination.Alias = "NEW_2" })), ReasonBadReference},
		{"NEW_k declared twice", reply(t, "", aliasWire("NEW_1", "a", "ports", "80"), aliasWire("NEW_1", "b", "ports", "81")), ReasonBadReference},
		{"NEW_k in an address slot", reply(t, "", aliasWire("NEW_1", "a", "ports", "80"), dstAddr("NEW_1")), ReasonBadReply},
		{"a ref that is not NEW_k", reply(t, "", aliasWire("web", "a", "ports", "80")), ReasonBadReply},
		{"a name in an address slot", reply(t, "", dstAddr("the nas")), ReasonBadReply},
		{"a device name in an address slot", reply(t, "", dstAddr("nas")), ReasonBadReply},
		{"a domain in an address slot", reply(t, "", dstAddr("example.com")), ReasonBadReply},
		{"a URL outside an alias", reply(t, "", dstAddr("https://example.com/list.txt")), ReasonBadReply},
		{"a range in an address slot", reply(t, "", dstAddr("192.0.2.1-192.0.2.9")), ReasonBadReply},
		{"bad action", reply(t, "", ruleWire("guest", func(r *wireRule) { r.Action = "allow" })), ReasonBadReply},
		{"bad protocol", reply(t, "", ruleWire("guest", func(r *wireRule) { r.Protocol = "gre" })), ReasonBadReply},
		{"forward with any protocol", reply(t, "", wireItem{Kind: KindPortForward, PortForward: &wireForward{Zone: "guest", Protocol: "any", Target: "192.168.1.10"}}), ReasonBadReply},
		{"bad alias type", reply(t, "", aliasWire("NEW_1", "a", "urls")), ReasonBadReply},
		{"placeAfter in another zone", reply(t, "", ruleWire("guest", func(r *wireRule) { r.PlaceAfter = "lan-dns" })), ReasonBadReference},
		{"placeAfter that is not a rule", reply(t, "", ruleWire("guest", func(r *wireRule) { r.PlaceAfter = "guest" })), ReasonBadReference},
		{"placeAfter a rule id that is not in the draft", reply(t, "", ruleWire("guest", func(r *wireRule) { r.PlaceAfter = "no-such-rule" })), ReasonBadReference},
		{"placeAfter free text", reply(t, "", ruleWire("guest", func(r *wireRule) { r.PlaceAfter = "after the first" })), ReasonBadReference},
		{"kind and object disagree", reply(t, "", wireItem{Kind: KindRule, Alias: &wireAlias{Ref: "NEW_1", Name: "a", Type: "ports"}}), ReasonBadReply},
		{"two objects", reply(t, "", wireItem{Kind: KindAlias, Alias: &wireAlias{Ref: "NEW_1", Name: "a", Type: "ports"}, Rule: &wireRule{}}), ReasonBadReply},
		{"unknown kind", reply(t, "", wireItem{Kind: "natOneToOne"}), ReasonBadReply},
		{"an empty alias name", reply(t, "", aliasWire("NEW_1", " ", "ports", "80")), ReasonBadReply},
		{"too many items", reply(t, "", tooMany...), ReasonBadReply},
		{"too many addresses", reply(t, "", ruleWire("guest", func(r *wireRule) { r.Destination.Addresses = many })), ReasonBadReply},
		{"a zone in an alias slot", reply(t, "", ruleWire("guest", func(r *wireRule) { r.Source.Alias = "guest" })), ReasonBadReference},
		{"an alias that is not in the draft", reply(t, "", ruleWire("guest", func(r *wireRule) { r.Destination.Alias = "mystery" })), ReasonBadReference},
		{"a port alias that is not in the draft", reply(t, "", ruleWire("guest", func(r *wireRule) { r.Destination.PortAlias = "mystery" })), ReasonBadReference},
		{"a host in a destZone slot", reply(t, "", ruleWire("guest", func(r *wireRule) { r.DestZone = "nas" })), ReasonBadReference},
		{"a zone in a schedule slot", reply(t, "", ruleWire("guest", func(r *wireRule) { r.Schedule = "guest" })), ReasonBadReference},
		{"a schedule that is not in the draft", reply(t, "", ruleWire("guest", func(r *wireRule) { r.Schedule = "mornings" })), ReasonBadReference},
		{"a forward in an unknown zone", reply(t, "", fwdWire("nowhere", "192.168.1.10")), ReasonBadReference},
		{"a forward target with a suffix", reply(t, "", fwdWire("guest", "192.168.1.10/32")), ReasonBadReply},
		{"a forward target that is a prefix", reply(t, "", fwdWire("guest", "192.168.1.0/24")), ReasonBadReply},
		{"an outbound rule in an unknown zone", reply(t, "", wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: "nowhere"}}), ReasonBadReference},
		{"an outbound source that is a name", reply(t, "", wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: "guest", Source: []string{"lan"}}}), ReasonBadReply},
		{"an outbound address that is a net", reply(t, "", wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: "guest", Address: "203.0.113.0/24"}}), ReasonBadReply},
		{"too many alias entries", reply(t, "", aliasWire("NEW_1", "a", "ports", make([]string, maxAliasItems+1)...)), ReasonBadReply},
		{"an overlong port", reply(t, "", ruleWire("guest", func(r *wireRule) { r.Destination.Ports = []string{strings.Repeat("1", maxText+1)} })), ReasonBadReply},
		{"unknown field", []byte(`{"items":[],"warnings":[],"explanation":"","extra":1}`), ReasonBadReply},
		{"unknown nested field", []byte(`{"items":[{"kind":"alias","alias":{"ref":"NEW_1","name":"a","type":"ports","entries":[],"description":"","x":1},"rule":null,"portForward":null,"outboundRule":null}],"warnings":[],"explanation":""}`), ReasonBadReply},
		{"items missing", []byte(`{"warnings":[],"explanation":"x"}`), ReasonBadReply},
		{"items null", []byte(`{"items":null,"warnings":[],"explanation":"x"}`), ReasonBadReply},
		{"wrong type", []byte(`{"items":"none","warnings":[],"explanation":""}`), ReasonBadReply},
		{"garbage", []byte("I cannot help with that."), ReasonBadReply},
		{"a fence is not stripped here", []byte("```json\n{}\n```"), ReasonBadReply},
		{"empty", nil, ReasonBadReply},
		{"trailing data", append(reply(t, ""), []byte(`{}`)...), ReasonBadReply},
		{"truncated", reply(t, "x")[:20], ReasonTruncated},
		{"cut at a key", []byte(`{"items":[`), ReasonTruncated},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := Decode(c.body, cfg)
			if p != nil {
				t.Errorf("a refused reply gave a proposal: %+v", p)
			}
			wantReason(t, err, c.want)
			for _, leaked := range []string{"nowhere", "mystery", "example.com", "the nas"} {
				if strings.Contains(err.Error(), leaked) {
					t.Errorf("the error holds reply text: %v", err)
				}
			}
		})
	}
}

func TestDecodeRefusesAZonedAddressInEverySlot(t *testing.T) {
	cfg, _ := fixture(t)
	for _, z := range []string{"fe80::1%eth0", "2001:db8:1::50%x", "fe80::1%"} {
		slots := map[string]wireItem{
			"rule source": ruleWire("guest", func(r *wireRule) { r.Source = ep(func(e *wireEndpoint) { e.Addresses = []string{z} }) }),
			"rule destination": ruleWire("guest", func(r *wireRule) {
				r.Destination = ep(func(e *wireEndpoint) { e.Addresses = []string{"203.0.113.1", z} })
			}),
			"hosts alias entry":    aliasWire("NEW_1", "a", "hosts", "203.0.113.1", z),
			"forward target":       fwdWire("guest", z),
			"outbound source":      {Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: "guest", Source: []string{z}}},
			"outbound destination": {Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: "guest", Destination: []string{z}}},
			"outbound address":     {Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: "guest", Address: z}},
		}
		for slot, it := range slots {
			t.Run(z+" in "+slot, func(t *testing.T) {
				p, err := Decode(reply(t, "", it), cfg)
				if p != nil {
					t.Errorf("a zoned address gave a proposal: %+v", p)
				}
				wantReason(t, err, ReasonBadReply)
			})
		}
	}
}

func TestDecodeEmptyAnswer(t *testing.T) {
	cfg, _ := fixture(t)
	p, err := Decode(reply(t, "Which zone do you mean?"), cfg)
	if err != nil || len(p.Items) != 0 || p.Explanation != "Which zone do you mean?" {
		t.Fatalf("p = %+v, err = %v", p, err)
	}
	if _, err := Decode(reply(t, "Which zone do you mean?"), nil); err != nil {
		t.Errorf("a nil draft is an empty one: %v", err)
	}
}

func TestDecodeFreeText(t *testing.T) {
	cfg, _ := fixture(t)
	body, _ := json.Marshal(wireReply{
		Items:       []wireItem{aliasWire("NEW_1", "ports_guest", "ports", "80")},
		Warnings:    []string{"opens guest to nas", "", "ZONE_1 and xNEW_1 stay", "line\none\x00two\u202ethree", "sep\u2028arated\u2029here"},
		Explanation: "a\nb NEW_1 " + strings.Repeat("x", 600),
	})
	p, err := Decode(body, cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"opens guest to nas", "ZONE_1 and xNEW_1 stay", "line onetwothree", "separatedhere"}
	if !reflect.DeepEqual(p.Warnings, want) {
		t.Errorf("warnings = %q, want %q", p.Warnings, want)
	}
	if !strings.HasPrefix(p.Explanation, "a\nb ports_guest xxx") || len([]rune(p.Explanation)) != maxText {
		t.Errorf("explanation = %q (%d runes)", p.Explanation, len([]rune(p.Explanation)))
	}
}

func TestDecodeNewRefBindsInAnyOrder(t *testing.T) {
	cfg, _ := fixture(t)
	body := reply(t, "",
		ruleWire("guest", func(r *wireRule) {
			r.Destination = ep(func(e *wireEndpoint) { e.Alias, e.PortAlias = "NEW_1", "NEW_2" })
		}),
		aliasWire("NEW_2", "mail_ports", "ports", "25", "587"),
		aliasWire("NEW_1", "mail_hosts", "hosts", "203.0.113.25"))
	p, err := Decode(body, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if d := p.Items[0].Rule.Destination; d.Alias != "mail_hosts" || d.PortAlias != "mail_ports" {
		t.Errorf("destination = %+v", d)
	}
}

func TestDecodeADeclaredRefWinsOverADraftAliasOfTheSameName(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Aliases = append(cfg.Aliases, model.Alias{Name: "NEW_1", Type: model.AliasHosts, Entries: []string{"192.0.2.1"}})
	slot := ruleWire("guest", func(r *wireRule) { r.Destination.Alias = "NEW_1" })
	p, err := Decode(reply(t, "", slot, aliasWire("NEW_1", "mine", "hosts", "203.0.113.5")), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Items[0].Rule.Destination.Alias; got != "mine" {
		t.Errorf("the slot = %q, want the reply's alias", got)
	}
	p, err = Decode(reply(t, "", slot), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Items[0].Rule.Destination.Alias; got != "NEW_1" {
		t.Errorf("with no ref declared the slot = %q, want the draft's alias", got)
	}
}

func TestDecodeTakesAnyNameFromTheDraft(t *testing.T) {
	cfg, _ := fixture(t)
	p, err := Decode(reply(t, "",
		ruleWire("guest", func(r *wireRule) {
			r.DestZone, r.Schedule = "wan", "evenings"
			r.Source.Alias, r.Destination.PortAlias = "printers", "webports"
		})), cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := p.Items[0].Rule
	if r.DestZone != "wan" || r.Schedule != "evenings" || r.Source.Alias != "printers" || r.Destination.PortAlias != "webports" {
		t.Errorf("rule = %+v", r)
	}
}

func TestDecodeTextShapedLikeAnOldStandInIsPlain(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Services.DHCP.StaticLeases = append(cfg.Services.DHCP.StaticLeases, model.StaticLease{MAC: "00:00:5e:00:53:09", IP: "192.168.1.70", Hostname: "HOST_1"})
	p, err := Decode(reply(t, "ZONE_1 and HOST_999 and NEW_7 are names, ALIAS_2_x too",
		aliasWire("NEW_1", "ports_zone_1", "ports", "ZONE_1", "HOST_12345"),
		ruleWire("guest", func(r *wireRule) { r.Destination.Ports = []string{"NET_4"}; r.Description = "see ADDR_3" })), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if want := "ZONE_1 and HOST_999 and NEW_7 are names, ALIAS_2_x too"; p.Explanation != want {
		t.Errorf("explanation = %q", p.Explanation)
	}
	if got := p.Items[0].Alias.Entries; !reflect.DeepEqual(got, []string{"ZONE_1", "HOST_12345"}) {
		t.Errorf("entries = %v", got)
	}
	if got := p.Items[1].Rule; got.Destination.Ports[0] != "NET_4" || got.Description != "see ADDR_3" {
		t.Errorf("rule = %+v", got)
	}
}

func TestDecodeNameThatLooksLikeARef(t *testing.T) {
	cfg, _ := fixture(t)
	p, err := Decode(reply(t, "NEW_1 is odd, and so is NEW_1_x"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.Explanation != "NEW_1 is odd, and so is NEW_1_x" {
		t.Errorf("explanation = %q: a ref that was not declared is text", p.Explanation)
	}
}

func TestDecodeFreeTextRefsNextToUnderscores(t *testing.T) {
	cfg, _ := fixture(t)
	p, err := Decode(reply(t, "Allow NEW_1, nas_only and (NEW_1) but not my_NEW_1 or NEW_1_x or xNEW_1 or NEW_12 or NEW_1abc", aliasWire("NEW_1", "box", "ports", "80")), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Allow box, nas_only and (box) but not my_NEW_1 or NEW_1_x or xNEW_1 or NEW_12 or NEW_1abc"; p.Explanation != want {
		t.Errorf("explanation = %q, want %q", p.Explanation, want)
	}
}

func TestDecodeKeepsTopAndBottomAsKeywords(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Rules = append(cfg.Rules, model.Rule{ID: "top", Enabled: true, Zone: "guest", Action: model.ActionDrop, Protocol: model.ProtocolAny})
	for place, want := range map[string]string{"top": "top", "bottom": "", "": "", "guest-drop": "guest-drop"} {
		p, err := Decode(reply(t, "", ruleWire("guest", func(r *wireRule) { r.PlaceAfter = place })), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Items[0].PlaceAfter; got != want {
			t.Errorf("placeAfter %q = %q, want %q", place, got, want)
		}
	}
}

func TestDecodeLetsAURLThroughToCheck(t *testing.T) {
	cfg, _ := fixture(t)
	for _, typ := range []string{"hosts", "ports"} {
		p, err := Decode(reply(t, "", aliasWire("NEW_1", "listed", typ, "https://example.com/list.txt")), cfg)
		if err != nil {
			t.Fatalf("%s alias: Decode refused a URL before Check could: %v", typ, err)
		}
		issues := Check(cfg, p)
		if len(issues) == 0 || !strings.Contains(issues[len(issues)-1].Message, "does not add list URLs") {
			t.Errorf("%s alias: issues = %v", typ, issues)
		}
	}
}

func TestDecodeAliasNameIsTidied(t *testing.T) {
	cfg, _ := fixture(t)
	p, err := Decode(reply(t, "", aliasWire("NEW_1", " my\u200b_list\n ", "ports", "80")), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Items[0].Alias.Name; got != "my_list" {
		t.Errorf("name = %q", got)
	}
}

func TestDecodeDeduplicatesAddresses(t *testing.T) {
	cfg, _ := fixture(t)
	p, err := Decode(reply(t, "", aliasWire("NEW_1", "dup", "hosts", "203.0.113.0/24", " 203.0.113.0/24", "203.0.113.1")), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Items[0].Alias.Entries; !reflect.DeepEqual(got, []string{"203.0.113.0/24", "203.0.113.1"}) {
		t.Errorf("entries = %v", got)
	}
}

func TestTidy(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"a\u200bb\u202ec\u2066d\ufeffe", "abcde"},
		{"a\u2028b\u2029c", "abc"},
		{"bad\xffbytes", "badbytes"},
		{"tab\there", "tab here"},
		{"nul\x00l", "null"},
		{"allow\rall", "allow all"},
		{"one\r\ntwo", "one two"},
	} {
		if got := tidy(c.in, false); got != c.want {
			t.Errorf("tidy(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := tidy("a\nb", true); got != "a\nb" {
		t.Errorf("multiline = %q", got)
	}
	if got := tidy("one\r\ntwo\rthree", true); got != "one\ntwo three" {
		t.Errorf("multiline with carriage returns = %q", got)
	}
}

func TestCleanNeverShortens(t *testing.T) {
	long := strings.Repeat("x", maxText*3)
	if got := Clean(long, false); got != long {
		t.Errorf("Clean cut a %d character text to %d", len(long), len(got))
	}
	if got := tidy(long, false); len([]rune(got)) != maxText {
		t.Errorf("tidy kept %d characters, want %d", len([]rune(got)), maxText)
	}
	for _, c := range []struct {
		in        string
		multiline bool
		want      string
	}{
		{" a\u202eb\x00c\u200bd ", false, "abcd"},
		{"one\ntwo\tthree", false, "one two three"},
		{"one\ntwo\tthree", true, "one\ntwo three"},
		{"bad\xffbytes\u2028\u2029", true, "badbytes"},
		{"allow\rall", false, "allow all"},
		{"one\r\ntwo\rthree", true, "one\ntwo three"},
		{"one\r\ntwo", false, "one two"},
	} {
		if got := Clean(c.in, c.multiline); got != c.want {
			t.Errorf("Clean(%q, %v) = %q, want %q", c.in, c.multiline, got, c.want)
		}
		if got, want := tidy(c.in, c.multiline), Clean(c.in, c.multiline); got != want {
			t.Errorf("tidy(%q, %v) = %q, Clean gives %q", c.in, c.multiline, got, want)
		}
	}
}

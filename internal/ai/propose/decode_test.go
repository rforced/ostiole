package propose

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"ostiole/internal/ai/pseudo"
	"ostiole/internal/model"
)

func TestDecodeRoundTrip(t *testing.T) {
	_, m := fixture(t)
	guest, lan, wan := find(t, m, pseudo.Zone, "guest"), find(t, m, pseudo.Zone, "lan"), find(t, m, pseudo.Zone, "wan")
	nas, lanNet := find(t, m, pseudo.Host, "nas"), find(t, m, pseudo.Net, "192.168.1.0/24")
	body := reply(t, "NEW_1 holds "+nas+" for "+guest+".",
		ruleWire(guest, func(r *wireRule) {
			r.Source = ep(func(e *wireEndpoint) { e.Addresses = []string{lanNet} })
			r.Destination = ep(func(e *wireEndpoint) { e.Alias, e.Ports = "NEW_1", []string{"443"} })
			r.Schedule, r.Log, r.Description, r.PlaceAfter = find(t, m, pseudo.Sched, "evenings"), true, "for NEW_1", "top"
		}),
		aliasWire("NEW_1", "web_hosts", "hosts", nas, lanNet, "203.0.113.9"),
		ruleWire(lan, func(r *wireRule) {
			r.Protocol, r.Action = "udp", "drop"
			r.Destination = ep(func(e *wireEndpoint) { e.PortAlias = find(t, m, pseudo.Alias, "webports") })
			r.PlaceAfter = find(t, m, pseudo.Rule, "lan-dns")
		}),
		wireItem{Kind: KindPortForward, PortForward: &wireForward{Zone: wan, Protocol: "tcp", Ports: []string{"443"}, Target: nas, TargetPort: "8443", Reflection: true}},
		wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: wan, Source: []string{lanNet}, Address: "203.0.113.11"}},
	)
	p, err := Decode(body, m)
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
		Entries: []string{"192.168.1.10", "2001:db8:1::10", "192.168.1.0/24", "203.0.113.9"}}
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
	}
	if got := p.Items[1].Invented; !reflect.DeepEqual(got, []string{"203.0.113.9"}) {
		t.Errorf("alias invented = %v", got)
	}
	if got := p.Items[4].Invented; !reflect.DeepEqual(got, []string{"203.0.113.11"}) {
		t.Errorf("outbound invented = %v", got)
	}
	if len(p.Items[0].Invented) != 0 {
		t.Errorf("a stand-in is not invented: %v", p.Items[0].Invented)
	}
}

func TestDecodeRefusals(t *testing.T) {
	_, m := fixture(t)
	guest, lan := find(t, m, pseudo.Zone, "guest"), find(t, m, pseudo.Zone, "lan")
	nas, lanNet := find(t, m, pseudo.Host, "nas"), find(t, m, pseudo.Net, "192.168.1.0/24")
	dstAddr := func(v string) wireItem {
		return ruleWire(guest, func(r *wireRule) { r.Destination = ep(func(e *wireEndpoint) { e.Addresses = []string{v} }) })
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
		{"unknown stand-in", reply(t, "", dstAddr("HOST_999")), ReasonUnknownStandin},
		{"wrong kind in a zone slot", reply(t, "", ruleWire(nas, nil)), ReasonUnknownStandin},
		{"wrong kind in an address slot", reply(t, "", dstAddr(guest)), ReasonUnknownStandin},
		{"a net as a forward target", reply(t, "", fwdWire(lan, lanNet)), ReasonUnknownStandin},
		{"a name where a zone belongs", reply(t, "", ruleWire("lan", nil)), ReasonUnknownStandin},
		{"unknown stand-in in free text", reply(t, "see HOST_999"), ReasonUnknownStandin},
		{"unknown stand-in next to an underscore", reply(t, "use ZONE_99_net"), ReasonUnknownStandin},
		{"a stand-in with a leading zero", reply(t, "see HOST_012"), ReasonUnknownStandin},
		{"a stand-in with too many digits", reply(t, "see HOST_12345"), ReasonUnknownStandin},
		{"NEW_k next to an underscore, undeclared", reply(t, "use NEW_7_x"), ReasonBadReference},
		{"a token and an underscore in a port slot", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.Ports = []string{"HOST_1_80"} })), ReasonBadReply},
		{"NEW_k not declared", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.Alias = "NEW_2" })), ReasonBadReference},
		{"NEW_k declared twice", reply(t, "", aliasWire("NEW_1", "a", "ports", "80"), aliasWire("NEW_1", "b", "ports", "81")), ReasonBadReference},
		{"NEW_k undeclared in free text", reply(t, "use NEW_3", aliasWire("NEW_1", "a", "ports", "80")), ReasonBadReference},
		{"NEW_k in an address slot", reply(t, "", aliasWire("NEW_1", "a", "ports", "80"), dstAddr("NEW_1")), ReasonBadReply},
		{"a ref that is not NEW_k", reply(t, "", aliasWire("web", "a", "ports", "80")), ReasonBadReply},
		{"token with a prefix length", reply(t, "", dstAddr(nas+"/24")), ReasonBadReply},
		{"token with a suffix", reply(t, "", dstAddr(lanNet+" and more")), ReasonBadReply},
		{"token with a prefix", reply(t, "", dstAddr("x"+nas)), ReasonBadReply},
		{"two tokens in one value", reply(t, "", dstAddr(nas+","+lanNet)), ReasonBadReply},
		{"a name in an address slot", reply(t, "", dstAddr("the nas")), ReasonBadReply},
		{"a domain in an address slot", reply(t, "", dstAddr("example.com")), ReasonBadReply},
		{"a URL outside an alias", reply(t, "", dstAddr("https://example.com/list.txt")), ReasonBadReply},
		{"token in a port slot", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.Ports = []string{"HOST_1"} })), ReasonBadReply},
		{"token in an enum slot", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Action = "ZONE_1" })), ReasonBadReply},
		{"bad action", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Action = "allow" })), ReasonBadReply},
		{"bad protocol", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Protocol = "gre" })), ReasonBadReply},
		{"forward with any protocol", reply(t, "", wireItem{Kind: KindPortForward, PortForward: &wireForward{Zone: guest, Protocol: "any", Target: nas}}), ReasonBadReply},
		{"bad alias type", reply(t, "", aliasWire("NEW_1", "a", "urls")), ReasonBadReply},
		{"token in a ports alias", reply(t, "", aliasWire("NEW_1", "a", "ports", "HOST_1")), ReasonBadReply},
		{"placeAfter in another zone", reply(t, "", ruleWire(guest, func(r *wireRule) { r.PlaceAfter = find(t, m, pseudo.Rule, "lan-dns") })), ReasonBadReference},
		{"placeAfter that is not a rule", reply(t, "", ruleWire(guest, func(r *wireRule) { r.PlaceAfter = guest })), ReasonUnknownStandin},
		{"placeAfter free text", reply(t, "", ruleWire(guest, func(r *wireRule) { r.PlaceAfter = "after the first" })), ReasonUnknownStandin},
		{"kind and object disagree", reply(t, "", wireItem{Kind: KindRule, Alias: &wireAlias{Ref: "NEW_1", Name: "a", Type: "ports"}}), ReasonBadReply},
		{"two objects", reply(t, "", wireItem{Kind: KindAlias, Alias: &wireAlias{Ref: "NEW_1", Name: "a", Type: "ports"}, Rule: &wireRule{}}), ReasonBadReply},
		{"unknown kind", reply(t, "", wireItem{Kind: "natOneToOne"}), ReasonBadReply},
		{"an empty alias name", reply(t, "", aliasWire("NEW_1", " ", "ports", "80")), ReasonBadReply},
		{"too many items", reply(t, "", tooMany...), ReasonBadReply},
		{"too many addresses", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.Addresses = many })), ReasonBadReply},
		{"a zone in an alias slot", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Source.Alias = guest })), ReasonUnknownStandin},
		{"a host in a destZone slot", reply(t, "", ruleWire(guest, func(r *wireRule) { r.DestZone = nas })), ReasonUnknownStandin},
		{"a zone in a schedule slot", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Schedule = guest })), ReasonUnknownStandin},
		{"a bad source endpoint", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Source.Addresses = []string{"HOST_999"} })), ReasonUnknownStandin},
		{"a token with a suffix in a port alias slot", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.PortAlias = nas + "/x" })), ReasonBadReply},
		{"a forward in an unknown zone", reply(t, "", fwdWire("ZONE_999", nas)), ReasonUnknownStandin},
		{"a forward target with a suffix", reply(t, "", fwdWire(guest, nas+"/32")), ReasonBadReply},
		{"a forward target that is a prefix", reply(t, "", fwdWire(guest, "192.168.1.0/24")), ReasonBadReply},
		{"a forward port with a token", reply(t, "", wireItem{Kind: KindPortForward, PortForward: &wireForward{Zone: guest, Protocol: "tcp", Target: nas, TargetPort: "ALIAS_1"}}), ReasonBadReply},
		{"forward ports with a token", reply(t, "", wireItem{Kind: KindPortForward, PortForward: &wireForward{Zone: guest, Protocol: "tcp", Ports: []string{"NET_1"}, Target: nas}}), ReasonBadReply},
		{"an outbound rule in an unknown zone", reply(t, "", wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: "wan"}}), ReasonUnknownStandin},
		{"an outbound source that is a name", reply(t, "", wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: guest, Source: []string{"lan"}}}), ReasonBadReply},
		{"an outbound destination that is a zone", reply(t, "", wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: guest, Destination: []string{lan}}}), ReasonUnknownStandin},
		{"an outbound address that is a net", reply(t, "", wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: guest, Address: lanNet}}), ReasonUnknownStandin},
		{"an outbound address that is not one", reply(t, "", wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: guest, Address: "203.0.113.0/24"}}), ReasonBadReply},
		{"too many alias entries", reply(t, "", aliasWire("NEW_1", "a", "ports", make([]string, maxAliasItems+1)...)), ReasonBadReply},
		{"an overlong port", reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.Ports = []string{strings.Repeat("1", maxText+1)} })), ReasonBadReply},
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
			p, err := Decode(c.body, m)
			if p != nil {
				t.Errorf("a refused reply gave a proposal: %+v", p)
			}
			wantReason(t, err, c.want)
			if strings.Contains(err.Error(), "999") || strings.Contains(err.Error(), "example.com") {
				t.Errorf("the error holds reply text: %v", err)
			}
		})
	}
}

func TestDecodeEmptyAnswer(t *testing.T) {
	_, m := fixture(t)
	p, err := Decode(reply(t, "Which zone do you mean?"), m)
	if err != nil || len(p.Items) != 0 || p.Explanation != "Which zone do you mean?" {
		t.Fatalf("p = %+v, err = %v", p, err)
	}
}

func TestDecodeFreeText(t *testing.T) {
	_, m := fixture(t)
	guest, nas := find(t, m, pseudo.Zone, "guest"), find(t, m, pseudo.Host, "nas")
	_, err := Decode(reply(t, "", aliasWire("NEW_1", "HOST_999", "ports", "80")), m)
	wantReason(t, err, ReasonUnknownStandin)
	body, _ := json.Marshal(wireReply{
		Items:       []wireItem{aliasWire("NEW_1", "ports_"+strings.ToLower(guest[:4]), "ports", "80")},
		Warnings:    []string{"opens " + guest + " to " + nas, "", "TCP_1 and xHOST_1 stay", "line\none\x00two\u202ethree"},
		Explanation: "a\nb NEW_1 " + strings.Repeat("x", 600),
	})
	p, err := Decode(body, m)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"opens guest to nas", "TCP_1 and xHOST_1 stay", "line onetwothree"}
	if !reflect.DeepEqual(p.Warnings, want) {
		t.Errorf("warnings = %q, want %q", p.Warnings, want)
	}
	if !strings.HasPrefix(p.Explanation, "a\nb ports_zone xxx") || len([]rune(p.Explanation)) != maxText {
		t.Errorf("explanation = %q (%d runes)", p.Explanation, len([]rune(p.Explanation)))
	}
}

func TestDecodeNewRefBindsInAnyOrder(t *testing.T) {
	_, m := fixture(t)
	guest := find(t, m, pseudo.Zone, "guest")
	body := reply(t, "",
		ruleWire(guest, func(r *wireRule) {
			r.Destination = ep(func(e *wireEndpoint) { e.Alias, e.PortAlias = "NEW_1", "NEW_2" })
		}),
		aliasWire("NEW_2", "mail_ports", "ports", "25", "587"),
		aliasWire("NEW_1", "mail_hosts", "hosts", "203.0.113.25"))
	p, err := Decode(body, m)
	if err != nil {
		t.Fatal(err)
	}
	if d := p.Items[0].Rule.Destination; d.Alias != "mail_hosts" || d.PortAlias != "mail_ports" {
		t.Errorf("destination = %+v", d)
	}
}

func TestDecodeHostAddresses(t *testing.T) {
	_, m := fixture(t)
	guest, wan := find(t, m, pseudo.Zone, "guest"), find(t, m, pseudo.Zone, "wan")
	nas, tablet := find(t, m, pseudo.Host, "nas"), find(t, m, pseudo.Host, "tablet")
	q, _, err := m.Question("allow 192.168.1.10 and 192.0.2.7 in")
	if err != nil {
		t.Fatal(err)
	}
	one := tokenInText.FindAllString(q, -1)
	if len(one) != 2 || !strings.HasPrefix(one[0], "ADDR_") {
		t.Fatalf("question = %q", q)
	}
	p, err := Decode(reply(t, "",
		ruleWire(guest, func(r *wireRule) {
			r.Destination.Addresses = []string{nas, tablet, one[0], one[1], "::/0"}
		}),
		fwdWire(wan, nas)), m)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.168.1.10", "2001:db8:1::10", "192.168.1.50", "192.0.2.7", "::/0"}
	if got := p.Items[0].Rule.Destination.Addresses; !reflect.DeepEqual(got, want) {
		t.Errorf("addresses = %v, want %v", got, want)
	}
	if got := p.Items[0].Invented; !reflect.DeepEqual(got, []string{"::/0"}) {
		t.Errorf("invented = %v", got)
	}
	if got := p.Items[1].Forward.Target; got != "192.168.1.10" {
		t.Errorf("a forward target is one address, the first IPv4: %q", got)
	}
}

func TestDecodeInventedLiterals(t *testing.T) {
	_, m := fixture(t)
	guest, wan := find(t, m, pseudo.Zone, "guest"), find(t, m, pseudo.Zone, "wan")
	p, err := Decode(reply(t, "",
		aliasWire("NEW_1", "bad_list", "hosts", "https://example.com/bad.txt", "203.0.113.0/24", "203.0.113.0/24"),
		wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: wan, Destination: []string{"198.51.100.0/24", "2001:db8::1"}}},
		fwdWire(guest, "192.0.2.5")), m)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range [][]string{{"https://example.com/bad.txt", "203.0.113.0/24"}, {"198.51.100.0/24", "2001:db8::1"}, {"192.0.2.5"}} {
		if !reflect.DeepEqual(p.Items[i].Invented, want) {
			t.Errorf("item %d invented = %v, want %v", i, p.Items[i].Invented, want)
		}
	}
	if got := p.Items[0].Alias.Entries; len(got) != 2 {
		t.Errorf("a repeated entry was kept: %v", got)
	}
	for _, bad := range []string{"192.168.1.5/", "192.168.1", "1.2.3.4-", "-1.2.3.4", "fe80::/129", "192.0.2.1-192.0.2.9"} {
		_, err := Decode(reply(t, "", fwdWire(guest, bad)), m)
		wantReason(t, err, ReasonBadReply)
	}
}

func TestDecodeNameThatLooksLikeARef(t *testing.T) {
	cfg, _ := fixture(t)
	devs := []pseudo.Device{{Name: "NEW_1", Addrs: []netip.Addr{addr("192.168.1.60")}, Source: pseudo.Lease}}
	m := pseudo.Build(cfg, devs)
	host := find(t, m, pseudo.Host, "NEW_1")
	p, err := Decode(reply(t, host+" is odd"), m)
	if err != nil {
		t.Fatal(err)
	}
	if p.Explanation != "NEW_1 is odd" {
		t.Errorf("explanation = %q: a name put in free text is never read again", p.Explanation)
	}
}

func TestDecodeRefusesARuleNamedLikeAKeyword(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Rules = append(cfg.Rules, model.Rule{ID: "top", Enabled: true, Zone: "guest", Action: model.ActionDrop, Protocol: model.ProtocolAny})
	m := pseudo.Build(cfg, nil)
	guest := find(t, m, pseudo.Zone, "guest")
	_, err := Decode(reply(t, "", ruleWire(guest, func(r *wireRule) { r.PlaceAfter = find(t, m, pseudo.Rule, "top") })), m)
	wantReason(t, err, ReasonBadReference)
}

func TestDecodeKeepsARangeTheUserTyped(t *testing.T) {
	_, m := fixture(t)
	guest := find(t, m, pseudo.Zone, "guest")
	q, _, err := m.Question("allow 192.0.2.1-192.0.2.9 in")
	if err != nil {
		t.Fatal(err)
	}
	tok := tokenInText.FindString(q)
	p, err := Decode(reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.Addresses = []string{tok} })), m)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Items[0].Rule.Destination.Addresses; !reflect.DeepEqual(got, []string{"192.0.2.1-192.0.2.9"}) {
		t.Fatalf("addresses = %v", got)
	}
	cfg, _ := fixture(t)
	if got := Check(cfg, p); len(got) != 1 || got[0].Path != "items[0].destination.addresses[0]" {
		t.Errorf("the validators say what is wrong with it: %v", got)
	}
}

func TestDecodeFreeTextTokensNextToUnderscores(t *testing.T) {
	_, m := fixture(t)
	nas := find(t, m, pseudo.Host, "nas")
	p, err := Decode(reply(t, "Allow "+nas+"_only and my_"+nas+" and NEW_1_x, not x"+nas, aliasWire("NEW_1", "box", "ports", "80")), m)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Allow nas_only and my_nas and box_x, not x" + nas; p.Explanation != want {
		t.Errorf("explanation = %q, want %q", p.Explanation, want)
	}
}

// withheldMap asks a question whose unknown words are withheld and returns
// the map and each word's stand-in.
func withheldMap(t *testing.T, words ...string) (*pseudo.Map, map[string]string) {
	t.Helper()
	_, m := fixture(t)
	if _, _, err := m.Question("allow " + strings.Join(words, " and ") + " to reach the printers"); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, w := range m.Masked() {
		out[w.Word] = w.StandIn
	}
	if len(out) != len(words) {
		t.Fatalf("masked = %v", m.Masked())
	}
	return m, out
}

func TestDecodeRefusesAWithheldWordInATypedSlot(t *testing.T) {
	m, w := withheldMap(t, "xyzzyplugh")
	tok := w["xyzzyplugh"]
	guest := find(t, m, pseudo.Zone, "guest")
	cases := map[string][]byte{
		"zone":        reply(t, "", ruleWire(tok, nil)),
		"destZone":    reply(t, "", ruleWire(guest, func(r *wireRule) { r.DestZone = tok })),
		"alias":       reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.Alias = tok })),
		"port alias":  reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.PortAlias = tok })),
		"schedule":    reply(t, "", ruleWire(guest, func(r *wireRule) { r.Schedule = tok })),
		"placeAfter":  reply(t, "", ruleWire(guest, func(r *wireRule) { r.PlaceAfter = tok })),
		"address":     reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.Addresses = []string{tok} })),
		"target":      reply(t, "", fwdWire(guest, tok)),
		"forward":     reply(t, "", fwdWire(tok, "192.0.2.5")),
		"outbound":    reply(t, "", wireItem{Kind: KindOutboundRule, OutboundRule: &wireOutbound{Zone: guest, Source: []string{tok}}}),
		"alias entry": reply(t, "", aliasWire("NEW_1", "a", "hosts", tok)),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(body, m)
			wantReason(t, err, ReasonBadReference)
		})
	}
	_, err := Decode(reply(t, "", ruleWire(guest, func(r *wireRule) { r.Destination.Ports = []string{tok} })), m)
	wantReason(t, err, ReasonBadReply)
}

func TestDecodeMapsAWithheldWordBackInFreeText(t *testing.T) {
	m, w := withheldMap(t, "Xyzzyplugh")
	p, err := Decode(reply(t, w["Xyzzyplugh"]+" is a word I cannot see"), m)
	if err != nil || p.Explanation != "Xyzzyplugh is a word I cannot see" {
		t.Fatalf("p = %+v, err = %v", p, err)
	}
}

func TestDecodeAcceptsAWithheldWordAsAWholeAliasName(t *testing.T) {
	m, w := withheldMap(t, "Rosebud", "rose-bud")
	body := reply(t, "saved as "+w["Rosebud"]+".",
		aliasWire("NEW_1", w["Rosebud"], "ports", "80"),
		ruleWire(find(t, m, pseudo.Zone, "guest"), func(r *wireRule) { r.Destination.Alias = "NEW_1" }))
	p, err := Decode(body, m)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Items[0].Alias.Name; got != "rosebud" {
		t.Errorf("name = %q: alias names are lower case", got)
	}
	if got := p.Items[1].Rule.Destination.Alias; got != "rosebud" {
		t.Errorf("a rule's reference = %q", got)
	}
	if p.Explanation != "saved as Rosebud." {
		t.Errorf("explanation = %q: free text gives the word as typed", p.Explanation)
	}
	cfg, _ := fixture(t)
	if got := Check(cfg, &Proposal{Items: p.Items[:1]}); got != nil {
		t.Errorf("issues = %v", got)
	}

	p, err = Decode(reply(t, "", aliasWire("NEW_1", w["rose-bud"], "ports", "80")), m)
	if err != nil {
		t.Fatal(err)
	}
	if got := Check(cfg, p); len(got) != 1 || got[0].Path != "items[0].name" {
		t.Errorf("the validator judges the word: %v", got)
	}
}

func TestDecodeRefusesAWithheldWordInsideALongerAliasName(t *testing.T) {
	m, w := withheldMap(t, "Rosebud")
	for _, name := range []string{w["Rosebud"] + "_lists", "my_" + w["Rosebud"], w["Rosebud"] + " " + w["Rosebud"]} {
		_, err := Decode(reply(t, "", aliasWire("NEW_1", name, "ports", "80")), m)
		wantReason(t, err, ReasonBadReference)
	}
}

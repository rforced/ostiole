package explain

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/ai/propose"
	"ostiole/internal/model"
)

func decodeSubject(t *testing.T, s Subject) map[string]json.RawMessage {
	t.Helper()
	var out map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s.Text), &out); err != nil {
		t.Fatalf("the subject is not a JSON object: %v\n%s", err, s.Text)
	}
	return out
}

func TestItemSubjectsGolden(t *testing.T) {
	cfg, devs := fixture(t)
	v := propose.View(cfg, devs)
	for _, c := range []struct {
		name   string
		kind   Kind
		target string
	}{
		{"subject-rule.golden.json", KindRule, "lan-print"},
		{"subject-alias.golden.json", KindAlias, "printers"},
	} {
		s, ok := Item(c.kind, v, c.target)
		if !ok {
			t.Fatalf("%s: no such item", c.target)
		}
		if s.Truncated || len(s.Facts) != 0 {
			t.Errorf("%s: truncated %v, facts %q", c.target, s.Truncated, s.Facts)
		}
		golden(t, c.name, s.Text+"\n")
	}
}

func TestItemFindsByIDOrNameAndNothingElse(t *testing.T) {
	cfg, devs := fixture(t)
	v := propose.View(cfg, devs)
	for _, c := range []struct {
		kind   Kind
		target string
		ok     bool
	}{
		{KindRule, "lan-print", true},
		{KindRule, "guest-drop", true},
		{KindRule, "printers", false},
		{KindRule, "", false},
		{KindRule, "LAN-PRINT", false},
		{KindAlias, "printers", true},
		{KindAlias, "lan-print", false},
		{KindAlias, "", false},
		{KindDraft, "lan-print", false},
	} {
		if _, ok := Item(c.kind, v, c.target); ok != c.ok {
			t.Errorf("Item(%s, %q) found = %v, want %v", c.kind, c.target, ok, c.ok)
		}
	}
}

func TestItemHoldsOneRowOnly(t *testing.T) {
	cfg, devs := fixture(t)
	s, _ := Item(KindRule, propose.View(cfg, devs), "lan-print")
	for _, other := range []string{"guest-drop", "tablet", "webports", "192.0.2.10", "nas"} {
		if strings.Contains(s.Text, other) {
			t.Errorf("the rule's subject holds %q", other)
		}
	}
	if keys := decodeSubject(t, s); len(keys) != 1 || keys["rule"] == nil {
		t.Errorf("the subject holds %d keys, want the rule alone", len(keys))
	}
}

func TestItemCapsAListAtFiftyValuesAndSaysHowManyWereLeftOut(t *testing.T) {
	cfg, devs := fixture(t)
	rule := &cfg.Rules[len(cfg.Rules)-2]
	rule.Source.Addresses = hosts(120)
	rule.Destination.Ports = nil
	for i := range 80 {
		rule.Destination.Ports = append(rule.Destination.Ports, fmt.Sprint(2000+i))
	}
	cfg.Aliases[0].Entries = append(hosts(200), "https://lists.example.net/printers.txt")
	v := propose.View(cfg, devs)

	s, ok := Item(KindRule, v, "lan-print")
	if !ok || !s.Truncated {
		t.Fatalf("ok = %v, truncated = %v", ok, s.Truncated)
	}
	var got struct {
		Rule struct {
			Source      struct{ Addresses []string } `json:"source"`
			Destination struct{ Ports []string }     `json:"destination"`
		} `json:"rule"`
		LeftOut map[string]int `json:"left out"`
	}
	if err := json.Unmarshal([]byte(s.Text), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Rule.Source.Addresses) != 50 || len(got.Rule.Destination.Ports) != 50 {
		t.Errorf("lists hold %d and %d values", len(got.Rule.Source.Addresses), len(got.Rule.Destination.Ports))
	}
	if want := map[string]int{"source.addresses": 70, "destination.ports": 30}; !reflect.DeepEqual(got.LeftOut, want) {
		t.Errorf("left out = %v, want %v", got.LeftOut, want)
	}

	s, ok = Item(KindAlias, v, "printers")
	if !ok || !s.Truncated {
		t.Fatalf("alias: ok = %v, truncated = %v", ok, s.Truncated)
	}
	var al struct {
		Alias   struct{ Entries, ListsFrom []string } `json:"alias"`
		LeftOut map[string]int                        `json:"left out"`
	}
	if err := json.Unmarshal([]byte(s.Text), &al); err != nil {
		t.Fatal(err)
	}
	if len(al.Alias.Entries) != 50 || !reflect.DeepEqual(al.Alias.ListsFrom, []string{"lists.example.net"}) || !reflect.DeepEqual(al.LeftOut, map[string]int{"entries": 150}) {
		t.Errorf("alias = %v, left out = %v", al.Alias, al.LeftOut)
	}

	if len(v.Rules[len(v.Rules)-2].Source.Addresses) != 120 || len(v.Aliases[0].Entries) != 200 {
		t.Error("the cap changed the view it read")
	}
}

func TestItemCapIsExactlyFifty(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Aliases[0].Entries = hosts(50)
	s, _ := Item(KindAlias, propose.View(cfg, devs), "printers")
	if s.Truncated || strings.Contains(s.Text, "left out") {
		t.Errorf("a list of 50 values was cut: %s", s.Text)
	}
	cfg.Aliases[0].Entries = hosts(51)
	s, _ = Item(KindAlias, propose.View(cfg, devs), "printers")
	if !s.Truncated || !strings.Contains(s.Text, `"left out":{"entries":1}`) {
		t.Errorf("a list of 51 values was not cut by one: %s", s.Text)
	}
}

func TestItemWithValuesThatDidNotReadAddsTheFixedFact(t *testing.T) {
	cfg, devs := fixture(t)
	ruleIdx := len(cfg.Rules) - 2
	for _, c := range []struct {
		bad  []string
		want string
	}{
		{nil, ""},
		{[]string{"not-an-address"}, "1 value of this item could not be read and was not sent. The explanation does not cover it."},
		{[]string{"not-an-address", "also bad", "192.0.2.300"}, "3 values of this item could not be read and were not sent. The explanation does not cover them."},
	} {
		cfg.Rules[ruleIdx].Source.Addresses = append([]string{"192.0.2.99"}, c.bad...)
		cfg.Aliases[0].Entries = append([]string{"192.0.2.99"}, c.bad...)
		v := propose.View(cfg, devs)
		for _, target := range []struct {
			kind Kind
			name string
		}{{KindRule, "lan-print"}, {KindAlias, "printers"}} {
			s, ok := Item(target.kind, v, target.name)
			if !ok {
				t.Fatal("not found")
			}
			var got []string
			if c.want != "" {
				got = []string{c.want}
			}
			if !slices.Equal(s.Facts, got) {
				t.Errorf("%s with %d unread: facts = %q, want %q", target.kind, len(c.bad), s.Facts, got)
			}
			if want := len(c.bad); want > 0 && !strings.Contains(s.Text, fmt.Sprintf(`"unparsed":%d`, want)) {
				t.Errorf("%s: the subject does not carry its unparsed count: %s", target.kind, s.Text)
			}
			for _, b := range c.bad {
				if strings.Contains(s.Text, b) {
					t.Errorf("%s: the subject holds the unread value %q", target.kind, b)
				}
			}
		}
	}
}

func TestItemOfARuleCarriesItsLimitAndCountsAUnitItCannotRead(t *testing.T) {
	cfg, devs := fixture(t)
	rule := &cfg.Rules[len(cfg.Rules)-2]
	rule.Limit = &model.RateLimit{Rate: 5, Unit: model.PerMinute, Burst: 10}
	s, _ := Item(KindRule, propose.View(cfg, devs), "lan-print")
	if !strings.Contains(s.Text, `"limit":{"rate":5`) || !strings.Contains(s.Text, `"unit":"minute"`) || len(s.Facts) != 0 {
		t.Errorf("the limit is not in the subject: %s", s.Text)
	}
	rule.Limit.Unit = "fortnight"
	s, _ = Item(KindRule, propose.View(cfg, devs), "lan-print")
	if strings.Contains(s.Text, "fortnight") || !strings.Contains(s.Text, `"unparsed":1`) || len(s.Facts) != 1 {
		t.Errorf("a unit that did not read was sent or not counted: %s", s.Text)
	}
}

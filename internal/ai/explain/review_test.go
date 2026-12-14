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

func TestReviewSubjectGolden(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Rules = []model.Rule{
		{ID: "lan-all", Description: "Allow LAN out", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny},
		{ID: "lan-block-web", Description: "Block web host", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{"198.51.100.80"}, Ports: []string{"443"}}},
		{ID: "wan-ssh", Description: "SSH from office", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Source: model.Endpoint{Addresses: []string{"203.0.113.10"}}, Destination: model.Endpoint{Ports: []string{"22"}}},
		{ID: "lan-off", Enabled: false, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP},
	}
	cfg.NAT.PortForwards = []model.PortForward{
		{ID: "pf-web", Description: "Web server", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"8080"}, Target: "192.0.2.20"},
	}
	cfg.NAT.OneToOne = nil
	cfg.Services.UPnP = model.UPnP{Enabled: true, IGD: true, ExternalInterface: "eth0"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the golden fixture is not valid: %v", err)
	}
	rep, err := rulecheck.Review(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Review(rep, propose.View(cfg, nil), false)
	if err != nil {
		t.Fatal(err)
	}
	if s.Truncated || len(s.Facts) != 0 {
		t.Errorf("truncated %v, facts %q", s.Truncated, s.Facts)
	}
	golden(t, "subject-review.golden.json", s.Text+"\n")
}

func TestReviewWithNoFindingsIsNothingToExplain(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Rules = []model.Rule{
		{ID: "lan-web", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"443"}}},
	}
	cfg.NAT.PortForwards = nil
	cfg.NAT.OneToOne = nil
	cfg.Services.UPnP.Enabled = false
	rep, err := rulecheck.Review(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("expected clean report, got %+v", rep.Findings)
	}
	if _, err := Review(rep, propose.View(cfg, nil), false); !errors.Is(err, ErrNothingToExplain) {
		t.Errorf("err = %v, want ErrNothingToExplain", err)
	}
}

func TestReviewCapsFindingsAtThirtyAndTenWhenOverCapAndKeepsRules(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Rules = []model.Rule{
		{ID: "lan-all", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny},
	}
	for i := range 35 {
		cfg.Rules = append(cfg.Rules, model.Rule{
			ID: fmt.Sprintf("drop-%02d", i), Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Ports: []string{fmt.Sprint(2000 + i)}},
		})
	}
	rep, err := rulecheck.Review(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	// 35 shadowed warnings + 1 wide note = 36 findings.
	if len(rep.Findings) != 36 {
		t.Fatalf("findings = %d, want 36", len(rep.Findings))
	}
	v := propose.View(cfg, nil)

	for _, c := range []struct {
		overCap  bool
		wantLen  int
		wantLeft int
	}{
		{false, 30, 6},
		{true, 10, 26},
	} {
		s, err := Review(rep, v, c.overCap)
		if err != nil {
			t.Fatalf("overCap=%v: %v", c.overCap, err)
		}
		if !s.Truncated {
			t.Errorf("overCap=%v: truncated = false, want true", c.overCap)
		}
		var got struct {
			Findings []struct {
				Code  string             `json:"code"`
				Level string             `json:"level"`
				Rules []propose.RuleView `json:"rules"`
			} `json:"findings"`
			LeftOut map[string]int `json:"left out"`
		}
		if err := json.Unmarshal([]byte(s.Text), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Findings) != c.wantLen {
			t.Errorf("overCap=%v: got %d findings, want %d", c.overCap, len(got.Findings), c.wantLen)
		}
		if !reflect.DeepEqual(got.LeftOut, map[string]int{"findings": c.wantLeft}) {
			t.Errorf("overCap=%v: left out = %v, want %d", c.overCap, got.LeftOut, c.wantLeft)
		}
		for i, f := range got.Findings {
			if f.Code != rulecheck.CodeShadowed || f.Level != rulecheck.LevelWarning {
				t.Errorf("overCap=%v finding %d: %s/%s, want shadowed/warning", c.overCap, i, f.Code, f.Level)
			}
			// Even in the smallest subject, every shadowed finding carries both rules (B then A).
			if len(f.Rules) != 2 || f.Rules[0].ID != fmt.Sprintf("drop-%02d", i) || f.Rules[1].ID != "lan-all" {
				t.Errorf("overCap=%v finding %d: rules = %+v", c.overCap, i, f.Rules)
			}
		}
	}
}

func TestReviewCarriesOneToOneRowAndCapsListsAtFifty(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Rules = []model.Rule{
		{
			ID: "wan-many", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Source: model.Endpoint{Addresses: hosts(75)}, Destination: model.Endpoint{Ports: []string{"443"}},
		},
	}
	cfg.NAT.PortForwards = nil
	cfg.NAT.OneToOne = []model.OneToOneNAT{
		{ID: "oto-1", Description: "Mail host", Enabled: true, Zone: "wan", External: "203.0.113.20", Internal: "192.0.2.20"},
	}
	cfg.Services.UPnP.Enabled = false

	rep, err := rulecheck.Review(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	v := propose.View(cfg, nil)
	s, err := Review(rep, v, false)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Truncated {
		t.Error("a 75-address list in a finding's rule did not set truncated")
	}
	var got struct {
		Findings []struct {
			Code     string                 `json:"code"`
			Reason   string                 `json:"reason"`
			Rules    []propose.RuleView     `json:"rules"`
			OneToOne []propose.OneToOneView `json:"oneToOneNat"`
			LeftOut  map[string]int         `json:"left out"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(s.Text), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 2 {
		t.Fatalf("findings = %d, want 2: %s", len(got.Findings), s.Text)
	}
	// Warning (1:1) comes before note (limited WAN rule).
	if got.Findings[0].Reason != rulecheck.ReasonOneToOne || len(got.Findings[0].OneToOne) != 1 || got.Findings[0].OneToOne[0].ID != "oto-1" {
		t.Errorf("first finding = %+v", got.Findings[0])
	}
	if len(got.Findings[1].Rules) != 1 || len(got.Findings[1].Rules[0].Source.Addresses) != 50 {
		t.Errorf("second finding rules = %+v", got.Findings[1].Rules)
	}
	if !reflect.DeepEqual(got.Findings[1].LeftOut, map[string]int{"source.addresses": 25}) {
		t.Errorf("second finding left out = %v, want source.addresses:25", got.Findings[1].LeftOut)
	}
	if len(v.Rules[0].Source.Addresses) != 75 {
		t.Error("the cap mutated the view it read")
	}
}

func TestReviewWithUnparsedValuesAddsFixedFactAndDeduplicates(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Rules = []model.Rule{
		{
			ID: "wan-zoned", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Source:      model.Endpoint{Addresses: []string{"2001:db8::1%eth0"}},
			Destination: model.Endpoint{Ports: []string{"443"}},
		},
	}
	cfg.NAT.PortForwards = nil
	cfg.NAT.OneToOne = nil
	cfg.Services.UPnP.Enabled = false
	rep, err := rulecheck.Review(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	v := propose.View(cfg, nil)
	s, err := Review(rep, v, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1 value of this item could not be read and was not sent. The explanation does not cover it."}
	if !slices.Equal(s.Facts, want) {
		t.Errorf("facts = %q, want %q", s.Facts, want)
	}
	if !strings.Contains(s.Text, `"unparsed":1`) || strings.Contains(s.Text, "2001:db8::1%eth0") {
		t.Errorf("subject = %s", s.Text)
	}

	// Same unparsed rule referenced by two findings is counted once, and plural wording applies above 1.
	cfg.Rules[0].Source.Addresses = []string{"2001:db8::1%eth0", "2001:db8::2%eth0"}
	rep2 := rulecheck.Report{
		Findings: []rulecheck.ReviewFinding{
			{Code: rulecheck.CodeWANOpen, Reason: rulecheck.ReasonAnySource, Level: rulecheck.LevelWarning,
				Items: []rulecheck.ReviewItem{{Kind: rulecheck.KindRule, ID: "wan-zoned", Zone: "wan"}}, Text: "first"},
			{Code: rulecheck.CodeWide, Reason: rulecheck.ReasonWide, Level: rulecheck.LevelNote,
				Items: []rulecheck.ReviewItem{{Kind: rulecheck.KindRule, ID: "wan-zoned", Zone: "wan"}}, Text: "second"},
		},
	}
	s2, err := Review(rep2, propose.View(cfg, nil), false)
	if err != nil {
		t.Fatal(err)
	}
	want2 := []string{"2 values of this item could not be read and were not sent. The explanation does not cover them."}
	if !slices.Equal(s2.Facts, want2) {
		t.Errorf("deduplicated facts = %q, want %q", s2.Facts, want2)
	}
}

func TestReviewCarriesPairBudgetExhaustedAndNotJudged(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Rules = []model.Rule{
		{ID: "wan-open", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"443"}}},
	}
	rep := rulecheck.Report{
		Findings: []rulecheck.ReviewFinding{
			{Code: rulecheck.CodeWANOpen, Reason: rulecheck.ReasonAnySource, Level: rulecheck.LevelWarning,
				Items: []rulecheck.ReviewItem{{Kind: rulecheck.KindRule, ID: "wan-open", Zone: "wan"}},
				Text:  "Rule wan-open lets traffic in from any source on the external zone wan."},
		},
		NotJudged:           map[string]int{rulecheck.SkipPairBudget: 5, rulecheck.SkipDisabled: 0},
		PairBudgetExhausted: true,
	}
	s, err := Review(rep, propose.View(cfg, nil), false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Text, `"pairBudgetExhausted":true`) || !strings.Contains(s.Text, `"too_many_rules":5`) || strings.Contains(s.Text, `"disabled"`) {
		t.Errorf("subject = %s", s.Text)
	}
}

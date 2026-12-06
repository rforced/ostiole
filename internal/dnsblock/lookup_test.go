package dnsblock

import (
	"slices"
	"testing"

	"ostiole/internal/model"
)

func TestLookupSaysWhichListAndPrefersTheDenyList(t *testing.T) {
	cfg := testConfig()
	cfg.Blocking.Deny = []string{"www.ads.example.com"}
	c := testCache(t)

	f := Lookup(OptionsFor(cfg), c, "deep.ads.example.com")
	if !f.Blocked || f.Reason != ReasonList || f.Matched != "ads.example.com" {
		t.Errorf("list lookup = %+v", f)
	}
	if !slices.Contains(f.Lists, "ads") {
		t.Errorf("Lists = %v; want ads among them", f.Lists)
	}

	// The deny entry is the more specific one, so it is the one reported.
	f = Lookup(OptionsFor(cfg), c, "www.ads.example.com")
	if !f.Blocked || f.Reason != ReasonDeny || f.Matched != "www.ads.example.com" {
		t.Errorf("deny lookup = %+v", f)
	}
}

// The most specific entry decides, whichever list or deny entry comes
// first.
func TestLookupTakesTheMostSpecificEntry(t *testing.T) {
	split := NewCache(t.TempDir())
	for name, names := range map[string][]string{"parent": {"example.com"}, "child": {"ads.example.com"}} {
		if err := split.Save(Meta{Name: name}, names); err != nil {
			t.Fatal(err)
		}
	}
	o := OptionsFor(testConfig())
	for _, lists := range [][]string{{"parent", "child"}, {"child", "parent"}} {
		o.Lists = lists
		if f := Lookup(o, split, "x.ads.example.com"); f.Reason != ReasonList || f.Matched != "ads.example.com" || len(f.Lists) != 2 {
			t.Errorf("lists %v: %+v", lists, f)
		}
	}
	o.Lists = nil
	o.Deny = []string{"example.com", "ads.example.com"}
	if f := Lookup(o, split, "x.ads.example.com"); f.Reason != ReasonDeny || f.Matched != "ads.example.com" {
		t.Errorf("deny: %+v", f)
	}
}

// A deny entry above a list's more specific one blocks the name too, so
// the list is not its only reason.
func TestLookupSaysWhenMoreThanAListBlocks(t *testing.T) {
	c := testCache(t)
	cfg := testConfig()
	cfg.Blocking.Deny = []string{"example.com"}
	if f := Lookup(OptionsFor(cfg), c, "x.ads.example.com"); f.Reason != ReasonList || !f.Others {
		t.Errorf("%+v", f)
	}
	if f := Lookup(OptionsFor(testConfig()), c, "x.ads.example.com"); f.Others {
		t.Errorf("lists alone: %+v", f)
	}
}

// With the lists off the deny list and the canary still answer, and a name
// nothing names is reported as "the lists are off", not "no list has it".
func TestLookupWithListsOff(t *testing.T) {
	cfg := testConfig()
	cfg.Blocking.Enabled = false
	cfg.Blocking.Deny = []string{"typed.example.com"}
	cfg.Blocking.Enforce.FirefoxCanary = true
	c := testCache(t)

	if f := Lookup(OptionsFor(cfg), c, "ads.example.com"); f.Blocked || f.Reason != ReasonListsOff {
		t.Errorf("a list name with the lists off = %+v", f)
	}
	if f := Lookup(OptionsFor(cfg), c, "sub.typed.example.com"); !f.Blocked || f.Reason != ReasonDeny {
		t.Errorf("a denied name with the lists off = %+v", f)
	}
	if f := Lookup(OptionsFor(cfg), c, FirefoxCanary); !f.Blocked || f.Reason != ReasonCanary {
		t.Errorf("the canary with the lists off = %+v", f)
	}
}

// With the DNS server off nothing is blocked, whatever else is set.
func TestLookupWithDNSOff(t *testing.T) {
	cfg := testConfig()
	cfg.Services.DNS.Enabled = false
	cfg.Blocking.Deny = []string{"typed.example.com"}
	c := testCache(t)
	for _, name := range []string{"ads.example.com", "typed.example.com"} {
		if f := Lookup(OptionsFor(cfg), c, name); f.Blocked || f.Reason != ReasonOff {
			t.Errorf("%s with the DNS server off = %+v", name, f)
		}
	}
}

// An AI list is named like any list, leaves its services' neighbours
// alone, and follows its own switch and the lists' one.
func TestLookupNamesTheAIList(t *testing.T) {
	cfg := testConfig()
	cfg.Blocking.Lists = append(cfg.Blocking.Lists, model.BlockList{Name: "ai", Enabled: true, AIServices: []string{"anthropic_api"}})
	c := testCache(t)
	f := Lookup(OptionsFor(cfg), c, "api.anthropic.com")
	if !f.Blocked || f.Reason != ReasonList || f.Matched != "api.anthropic.com" || !slices.Equal(f.Lists, []string{"ai"}) || f.Others {
		t.Errorf("AI list lookup = %+v", f)
	}
	if f := Lookup(OptionsFor(cfg), c, "www.anthropic.com"); f.Blocked {
		t.Errorf("a name beside the API was blocked: %+v", f)
	}
	cfg.Blocking.Lists[2].Enabled = false
	if f := Lookup(OptionsFor(cfg), c, "api.anthropic.com"); f.Blocked {
		t.Errorf("a list switched off blocked: %+v", f)
	}
	cfg.Blocking.Lists[2].Enabled = true
	cfg.Blocking.Enabled = false
	if f := Lookup(OptionsFor(cfg), c, "api.anthropic.com"); f.Blocked || f.Reason != ReasonListsOff {
		t.Errorf("with the lists off: %+v", f)
	}
}

// The most specific entry decides between an AI list and a cached one, and
// every list that has the name is named.
func TestLookupWeighsAnAIListLikeAnyList(t *testing.T) {
	c := testCache(t)
	for _, tc := range []struct {
		ai, matched string
	}{
		{"example.com", "ads.example.com"},
		{"x.ads.example.com", "x.ads.example.com"},
	} {
		o := OptionsFor(testConfig())
		o.Lists = append(o.Lists, "ai")
		o.AILists = []AIList{{Name: "ai", Domains: []string{tc.ai}}}
		f := Lookup(o, c, "x.ads.example.com")
		if f.Reason != ReasonList || f.Matched != tc.matched || !slices.Equal(f.Lists, []string{"ads", "malware", "ai"}) || f.Others {
			t.Errorf("AI list on %s: %+v", tc.ai, f)
		}
	}
}

// The options carry each AI list's names, so a table that changes in a
// release changes the options, which is what drift compares.
func TestOptionsCarryTheAIListsNames(t *testing.T) {
	cfg := testConfig()
	cfg.Blocking.Lists = append(cfg.Blocking.Lists,
		model.BlockList{Name: "ai", Enabled: true, AIServices: []string{"perplexity", "gone"}},
		model.BlockList{Name: "off", AIServices: []string{"poe"}})
	o := OptionsFor(cfg)
	if len(o.AILists) != 1 || o.AILists[0].Name != "ai" || !slices.Equal(o.AILists[0].Domains, []string{"perplexity.ai", "pplx.ai"}) {
		t.Errorf("AILists = %+v", o.AILists)
	}
	if !slices.Equal(o.Lists, []string{"ads", "malware", "ai"}) {
		t.Errorf("Lists = %v", o.Lists)
	}
	if _, ok := o.AIDomains("ads"); ok {
		t.Error("a cached list read as an AI list")
	}
}

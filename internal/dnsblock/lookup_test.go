package dnsblock

import (
	"slices"
	"testing"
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

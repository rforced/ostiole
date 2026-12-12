package report

import (
	"slices"
	"strings"
	"testing"
)

func TestTemplateTableIsTyped(t *testing.T) {
	typed := []argKind{aNum, aDur, aClock, aWord, aBytes, aRatio, aFlag, aName, aTitle}
	var titled []string
	for id, tm := range templates {
		for i, k := range tm.args {
			if !slices.Contains(typed, k) {
				t.Errorf("template %s argument %d has the type %d, which is outside the typed set", id, i, k)
			}
			if k == aTitle {
				titled = append(titled, id)
			}
		}
		if tm.id != id {
			t.Errorf("template %s is keyed %s", tm.id, id)
		}
		for name, segs := range map[string][]seg{"full": tm.full, "notice": tm.notice, "digest": tm.digest} {
			if err := checkSlots(segs, tm.args); err != nil {
				t.Errorf("template %s %s: %v", id, name, err)
			}
		}
	}
	// A warning's title is the one free string, and it has no digest form.
	if !slices.Equal(titled, []string{"warning"}) {
		t.Errorf("templates with a free title argument: %v", titled)
	}
}

// Every notice text keeps personal names out by its own wording; the noun
// fallback is only a second line.
func TestNoticeNeverFallsBackToTheNoun(t *testing.T) {
	r := buildFull()
	for _, tx := range []string{r.Notice().Text()} {
		for _, noun := range []string{"a client", "a device"} {
			if strings.Contains(tx, noun) {
				t.Errorf("a notice template rendered a personal name as %q:\n%s", noun, tx)
			}
		}
	}
}

func TestTemplateLanguage(t *testing.T) {
	segs, err := parseSegs("a {0} b{1?, x {1#time|times}}{2!none}")
	if err != nil {
		t.Fatal(err)
	}
	c := rctx{view: vFull, to: at(9, 0)}
	render := func(args ...arg) string {
		var b strings.Builder
		c.render(segs, args, &b)
		return b.String()
	}
	if got := render(num(4), num(1), flag(true)); got != "a 4 b, x 1 time" {
		t.Errorf("got %q", got)
	}
	if got := render(num(4), num(3), flag(false)); got != "a 4 b, x 3 timesnone" {
		t.Errorf("got %q", got)
	}
	if got := render(num(4), num(0), flag(false)); got != "a 4 bnone" {
		t.Errorf("got %q", got)
	}
	for _, bad := range []string{"{", "{x}", "{0", "{0#one}", "{0*}", "{?x}"} {
		if _, err := parseSegs(bad); err == nil {
			t.Errorf("parseSegs(%q) did not fail", bad)
		}
	}
	if err := checkSlots(mustSegs("x", "{3}"), []argKind{aNum}); err == nil {
		t.Error("a slot past the arguments passed")
	}
	if err := checkSlots(mustSegs("x", "{0#a|b}"), []argKind{aName}); err == nil {
		t.Error("a noun on a name passed")
	}
}

func TestAddRefusesTheWrongArguments(t *testing.T) {
	for name, f := range map[string]func(){
		"count":  func() { (&secb{}).add("uplinks.slow", LevelInfo, gateway("a")) },
		"type":   func() { (&secb{}).add("uplinks.slow", LevelInfo, num(1), num(1)) },
		"nosuch": func() { (&secb{}).add("no.such", LevelInfo) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s did not panic", name)
				}
			}()
			f()
		}()
	}
}

func TestEnumWordsAreClosed(t *testing.T) {
	if got := word(warnKinds, "gateway-down").s; got != "gateway-down" {
		t.Errorf("known kind = %q", got)
	}
	if got := word(warnKinds, "a free\nstring 192.0.2.1").s; got != "other" {
		t.Errorf("unknown kind = %q", got)
	}
	if got := word(verdicts, "").s; got != "other" {
		t.Errorf("empty verdict = %q", got)
	}
}

func TestRenderViewsOfOneTemplate(t *testing.T) {
	tm := mustTmpl("waf.client.top")
	args := []arg{client("198.51.100.7"), num(10), num(40)}
	for v, want := range map[view]string{
		vFull:   "client 198.51.100.7 made 10 of the 40 blocked requests",
		vNotice: "the busiest client made 10 of the 40 blocked requests",
		vDigest: "client 198.51.100.7 made 10 of the 40 blocked requests",
	} {
		var seen []nameArg
		c := rctx{view: v, to: at(9, 0), seen: func(n nameArg) { seen = append(seen, n) }}
		if got, ok := tm.text(c, args); !ok || got != want {
			t.Errorf("view %d: %q, %v", v, got, ok)
		}
		if want := v == vDigest; (len(seen) == 1 && seen[0].label == "198.51.100.7" && seen[0].kind == nClient) != want || !want && len(seen) != 0 {
			t.Errorf("view %d: names seen %+v", v, seen)
		}
	}
	if _, ok := mustTmpl("waf.client").text(rctx{view: vNotice, to: at(9, 0)}, args); ok {
		t.Error("the other clients appear in a notice")
	}
	if _, ok := mustTmpl("devices.count").text(rctx{view: vFull, to: at(9, 0)}, []arg{num(1)}); ok {
		t.Error("the device count appears in the full view")
	}
	if _, ok := mustTmpl("devices.count").text(rctx{view: vDigest, to: at(9, 0)}, []arg{num(1)}); ok {
		t.Error("the device count appears in the digest")
	}
}

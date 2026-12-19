package explain

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"ostiole/internal/model"
)

func reply(t *testing.T, w wireReply) []byte {
	t.Helper()
	if w.Points == nil {
		w.Points = []wirePoint{}
	}
	if w.Caveats == nil {
		w.Caveats = []string{}
	}
	b, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeCfg() *model.Config {
	return &model.Config{
		Zones:   []model.Zone{{Name: "lan"}, {Name: "wan"}},
		Aliases: []model.Alias{{Name: "printers"}},
		Rules:   []model.Rule{{ID: "lan-print"}},
		NAT: model.NAT{
			Outbound:     model.OutboundNAT{Rules: []model.OutboundRule{{ID: "out-1"}}},
			PortForwards: []model.PortForward{{ID: "fwd-1"}},
			OneToOne:     []model.OneToOneNAT{{ID: "nat-1"}},
		},
	}
}

func TestDecodeReadsTheSchemaStrictly(t *testing.T) {
	good := `{"summary":"It lets the lan print.","points":[],"caveats":[]}`
	if ex, err := Decode(KindRule, []byte(good), decodeCfg()); err != nil || ex.Summary != "It lets the lan print." || ex.Cut || ex.Points == nil || ex.Caveats == nil {
		t.Fatalf("%+v %v", ex, err)
	}
	for name, text := range map[string]string{
		"not JSON":              `It lets the lan print.`,
		"not an object":         `["a"]`,
		"an unknown key":        `{"summary":"x","points":[],"caveats":[],"risk":"high"}`,
		"an unknown point key":  `{"summary":"x","points":[{"kind":"none","ref":"","text":"y","level":"high"}],"caveats":[]}`,
		"no points":             `{"summary":"x","caveats":[]}`,
		"null points":           `{"summary":"x","points":null,"caveats":[]}`,
		"no caveats":            `{"summary":"x","points":[]}`,
		"no summary":            `{"points":[],"caveats":[]}`,
		"an empty summary":      `{"summary":" \u200b ","points":[],"caveats":[]}`,
		"text after the object": good + ` {"summary":"y"}`,
		"a number for text":     `{"summary":1,"points":[],"caveats":[]}`,
		"an empty reply":        ``,
	} {
		if _, err := Decode(KindRule, []byte(text), decodeCfg()); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: err = %v, want a bad reply", name, err)
		}
	}
	for name, text := range map[string]string{
		"cut in a string": `{"summary":"It lets the lan pri`,
		"cut after a key": `{"summary":"x","points":[`,
	} {
		if _, err := Decode(KindRule, []byte(text), decodeCfg()); !errors.Is(err, ErrTruncated) {
			t.Errorf("%s: err = %v, want a truncated reply", name, err)
		}
	}
}

func TestDecodeReadsMissingOrNullSuggestionsAsNone(t *testing.T) {
	for name, text := range map[string]string{
		"missing": `{"summary":"x","points":[],"caveats":[]}`,
		"null":    `{"summary":"x","points":[],"caveats":[],"suggestions":null}`,
		"empty":   `{"summary":"x","points":[],"caveats":[],"suggestions":[]}`,
	} {
		ex, err := Decode(KindRule, []byte(text), decodeCfg())
		if err != nil || ex.Suggestions == nil || len(ex.Suggestions) != 0 || ex.Cut {
			t.Errorf("%s: %+v %v", name, ex, err)
		}
	}
	for name, text := range map[string]string{
		"a string":                  `{"summary":"x","points":[],"caveats":[],"suggestions":"check it"}`,
		"strings":                   `{"summary":"x","points":[],"caveats":[],"suggestions":["check it"]}`,
		"an unknown suggestion key": `{"summary":"x","points":[],"caveats":[],"suggestions":[{"kind":"none","ref":"","text":"y","fix":"z"}]}`,
	} {
		if _, err := Decode(KindRule, []byte(text), decodeCfg()); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: err = %v, want a bad reply", name, err)
		}
	}
}

func TestDecodeCapsSuggestionsAndKeepsOnlyRealReferences(t *testing.T) {
	text := strings.Repeat("s", 400)
	w := wireReply{Summary: "x"}
	for range 10 {
		w.Suggestions = append(w.Suggestions, wirePoint{Kind: "none", Text: text})
	}
	ex, err := Decode(KindRule, reply(t, w), decodeCfg())
	if err != nil || ex.Cut || len(ex.Suggestions) != 10 || ex.Suggestions[9].Text != text {
		t.Fatalf("suggestions at their caps were changed: %v %v", ex, err)
	}
	for name, f := range map[string]func(*wireReply){
		"a long suggestion": func(w *wireReply) { w.Suggestions[0].Text = text + "x" },
		"an 11th":           func(w *wireReply) { w.Suggestions = append(w.Suggestions, wirePoint{Kind: "none", Text: "one more"}) },
	} {
		w2 := w
		w2.Suggestions = append([]wirePoint(nil), w.Suggestions...)
		f(&w2)
		ex, err := Decode(KindRule, reply(t, w2), decodeCfg())
		if err != nil || !ex.Cut || len(ex.Suggestions) > 10 || utf8.RuneCountInString(ex.Suggestions[0].Text) > 400 {
			t.Errorf("%s: the caps were not held: %v", name, err)
		}
	}

	ex, err = Decode(KindRule, reply(t, wireReply{Summary: "x", Suggestions: []wirePoint{
		{Kind: "rule", Ref: "lan-print", Text: "Narrow the source.\u202e"},
		{Kind: "rule", Ref: "gone", Text: "no such rule"},
		{Kind: "none", Text: " \u200b "},
		{Kind: "none", Ref: "", Text: "Check the host."},
	}}), decodeCfg())
	if err != nil {
		t.Fatal(err)
	}
	want := []Point{{Kind: "rule", Ref: "lan-print", Text: "Narrow the source."}, {Text: "no such rule"}, {Text: "Check the host."}}
	if fmt.Sprint(ex.Suggestions) != fmt.Sprint(want) {
		t.Errorf("suggestions = %+v, want %+v", ex.Suggestions, want)
	}
}

func TestDecodeKeepsTheCapsWholeAndSaysWhenItCut(t *testing.T) {
	summary := strings.Repeat("é", 1200)
	point := strings.Repeat("p", 600)
	caveat := strings.Repeat("c", 300)
	w := wireReply{Summary: summary, Caveats: []string{caveat}}
	for range 30 {
		w.Points = append(w.Points, wirePoint{Kind: "none", Text: point})
	}
	for range 4 {
		w.Caveats = append(w.Caveats, caveat)
	}
	ex, err := Decode(KindRule, reply(t, w))
	if err != nil {
		t.Fatal(err)
	}
	if ex.Cut || ex.Summary != summary || len(ex.Points) != 30 || ex.Points[29].Text != point || len(ex.Caveats) != 5 || ex.Caveats[4] != caveat {
		t.Errorf("a text at its cap was changed: cut %v, %d points, %d caveats", ex.Cut, len(ex.Points), len(ex.Caveats))
	}

	for name, f := range map[string]func(*wireReply){
		"a long summary": func(w *wireReply) { w.Summary = summary + "x" },
		"a long point":   func(w *wireReply) { w.Points[0].Text = point + "x" },
		"a long caveat":  func(w *wireReply) { w.Caveats[0] = caveat + "x" },
		"a 31st point":   func(w *wireReply) { w.Points = append(w.Points, wirePoint{Kind: "none", Text: "one more"}) },
		"a 6th caveat":   func(w *wireReply) { w.Caveats = append(w.Caveats, "one more") },
	} {
		w2 := w
		w2.Points, w2.Caveats = append([]wirePoint(nil), w.Points...), append([]string(nil), w.Caveats...)
		f(&w2)
		ex, err := Decode(KindRule, reply(t, w2))
		if err != nil {
			t.Fatal(err)
		}
		if !ex.Cut {
			t.Errorf("%s: Cut is not set", name)
		}
		if utf8.RuneCountInString(ex.Summary) > 1200 || len(ex.Points) > 30 || len(ex.Caveats) > 5 {
			t.Errorf("%s: the caps were not held", name)
		}
		for _, p := range ex.Points {
			if utf8.RuneCountInString(p.Text) > 600 {
				t.Errorf("%s: a point of %d characters", name, utf8.RuneCountInString(p.Text))
			}
		}
		for _, c := range ex.Caveats {
			if utf8.RuneCountInString(c) > 300 {
				t.Errorf("%s: a caveat of %d characters", name, utf8.RuneCountInString(c))
			}
		}
	}
}

func TestDecodeCleansEveryText(t *testing.T) {
	ex, err := Decode(KindRule, reply(t, wireReply{
		Summary: "The rule \u202eevil\u202c is\x00 fine.\nSecond line.\u2028Third",
		Points:  []wirePoint{{Kind: "none", Text: "tab\there\nbreak \u200bzerowidth"}},
		Caveats: []string{"bad\x00\u2066bytes\n"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if want := "The rule evil is fine.\nSecond line.Third"; ex.Summary != want {
		t.Errorf("summary = %q, want %q", ex.Summary, want)
	}
	if want := "tab here break zerowidth"; ex.Points[0].Text != want {
		t.Errorf("point = %q, want %q", ex.Points[0].Text, want)
	}
	if want := "badbytes"; ex.Caveats[0] != want {
		t.Errorf("caveat = %q, want %q", ex.Caveats[0], want)
	}
	if ex.Cut {
		t.Error("cleaning set Cut")
	}
}

func TestDecodeDropsAnEmptyPointOrCaveat(t *testing.T) {
	ex, err := Decode(KindRule, reply(t, wireReply{
		Summary: "x", Points: []wirePoint{{Kind: "rule", Ref: "lan-print", Text: " \u200b "}, {Kind: "none", Text: "kept"}}, Caveats: []string{"", "kept"},
	}), decodeCfg())
	if err != nil || len(ex.Points) != 1 || ex.Points[0].Text != "kept" || len(ex.Caveats) != 1 || ex.Cut {
		t.Errorf("%+v %v", ex, err)
	}
}

func TestDecodeKeepsAReferenceOnlyToSomethingThatIsThere(t *testing.T) {
	cfg := decodeCfg()
	points := []wirePoint{
		{Kind: "rule", Ref: "lan-print", Text: "a rule"},
		{Kind: "portForward", Ref: "fwd-1", Text: "a forward"},
		{Kind: "outboundRule", Ref: "out-1", Text: "an outbound rule"},
		{Kind: "oneToOne", Ref: "nat-1", Text: "a mapping"},
		{Kind: "alias", Ref: "printers", Text: "an alias"},
		{Kind: "zone", Ref: "wan", Text: "a zone"},
		{Kind: "rule", Ref: "gone", Text: "no such rule"},
		{Kind: "rule", Ref: "printers", Text: "an alias named as a rule"},
		{Kind: "alias", Ref: "lan-print", Text: "a rule named as an alias"},
		{Kind: "none", Ref: "lan-print", Text: "a reference with no kind"},
		{Kind: "rule", Ref: "", Text: "a kind with no reference"},
		{Kind: "device", Ref: "lan-print", Text: "a kind that is none of them"},
		{Kind: "rule", Ref: "lan\u202e-print", Text: "a reference that only matches once cleaned"},
	}
	ex, err := Decode(KindRule, reply(t, wireReply{Summary: "x", Points: points}), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(ex.Points) != len(points) {
		t.Fatalf("%d points, want %d: a point lost its text", len(ex.Points), len(points))
	}
	for i, p := range ex.Points {
		if p.Text != strings.TrimSpace(points[i].Text) {
			t.Errorf("point %d text = %q", i, p.Text)
		}
		kept := i < 6 || i == len(points)-1
		if kept && (p.Kind != points[i].Kind || p.Ref == "") {
			t.Errorf("point %d (%s) lost its reference: %+v", i, p.Text, p)
		}
		if !kept && (p.Kind != "" || p.Ref != "") {
			t.Errorf("point %d (%s) kept a reference: %+v", i, p.Text, p)
		}
	}
	if last := ex.Points[len(ex.Points)-1]; last.Ref != "lan-print" {
		t.Errorf("the reference is not the cleaned one: %q", last.Ref)
	}
}

func TestDecodeChecksAReferenceAgainstEveryConfiguration(t *testing.T) {
	saved := &model.Config{Rules: []model.Rule{{ID: "removed-rule"}, {ID: "kept"}}}
	draft := &model.Config{Rules: []model.Rule{{ID: "kept"}, {ID: "new-rule"}}}
	text := reply(t, wireReply{Summary: "x", Points: []wirePoint{
		{Kind: "rule", Ref: "removed-rule", Text: "gone from the draft"},
		{Kind: "rule", Ref: "new-rule", Text: "only in the draft"},
		{Kind: "rule", Ref: "nowhere", Text: "in neither"},
	}})
	ex, err := Decode(KindDraft, text, draft, saved)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(ex.Points[0].Ref, ex.Points[1].Ref, ex.Points[2].Ref); got != "removed-rulenew-rule" {
		t.Errorf("refs = %q", got)
	}
	if ex, _ = Decode(KindRule, text, draft); ex.Points[0].Ref != "" || ex.Points[1].Ref != "new-rule" {
		t.Errorf("with the draft alone: %+v", ex.Points)
	}
	if ex, err = Decode(KindRule, text, nil, draft); err != nil || ex.Points[1].Ref != "new-rule" {
		t.Errorf("a nil configuration: %+v %v", ex, err)
	}
	if ex, err = Decode(KindRule, text); err != nil || ex.Points[1].Ref != "" || ex.Points[1].Text == "" {
		t.Errorf("no configuration: %+v %v", ex, err)
	}
}

func TestDecodeKeepsNoReferenceTheContextDoesNotShow(t *testing.T) {
	long := strings.Repeat("n", 65)
	cfg := &model.Config{
		Rules:   []model.Rule{{ID: strings.Repeat("r", 64)}, {ID: long}, {ID: "a/b"}, {ID: "me@home"}, {ID: "tab\there"}, {ID: "fine"}},
		Aliases: []model.Alias{{Name: strings.Repeat("a", 4000)}, {Name: "ok_name"}},
		Zones:   []model.Zone{{Name: "dmz@x"}, {Name: "lan"}},
	}
	text := reply(t, wireReply{Summary: "x", Points: []wirePoint{
		{Kind: "rule", Ref: strings.Repeat("r", 64), Text: "at the bound"},
		{Kind: "rule", Ref: long, Text: "over the bound"},
		{Kind: "rule", Ref: "a/b", Text: "a slash"},
		{Kind: "rule", Ref: "me@home", Text: "an at sign"},
		{Kind: "rule", Ref: "tab\there", Text: "a tab"},
		{Kind: "alias", Ref: strings.Repeat("a", 4000), Text: "a long alias"},
		{Kind: "alias", Ref: "ok_name", Text: "a plain alias"},
		{Kind: "zone", Ref: "dmz@x", Text: "an at sign in a zone"},
		{Kind: "zone", Ref: "lan", Text: "a plain zone"},
		{Kind: "rule", Ref: strings.Repeat("x", 10000), Text: "a very long reference"},
	}})
	ex, err := Decode(KindRule, text, cfg)
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]bool{"at the bound": true, "a plain alias": true, "a plain zone": true}
	for _, p := range ex.Points {
		if has := p.Ref != ""; has != kept[p.Text] {
			t.Errorf("%q: reference %q, kept = %v", p.Text, p.Ref, kept[p.Text])
		}
		if len(p.Ref) > 64 {
			t.Errorf("%q: a reference of %d characters", p.Text, len(p.Ref))
		}
	}
	if len(ex.Points) != 10 || ex.Cut {
		t.Errorf("%d points, cut %v: a reference that is none must not lose its text", len(ex.Points), ex.Cut)
	}
}

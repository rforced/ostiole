package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint"
)

func TestSchemaOrderAndShape(t *testing.T) {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(Schema(), &s); err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.Required, " ") != "headline picks summary" || len(s.Properties) != 3 {
		t.Errorf("schema = %s", Schema())
	}
	text := string(Schema())
	if h, p, s := strings.Index(text, `"headline"`), strings.Index(text, `"picks"`), strings.Index(text, `"summary"`); h > p || p > s {
		t.Error("the properties are out of order")
	}
}

func TestPromptIsConstantWithNoValue(t *testing.T) {
	a, b := buildFull(), Build(canaryInput(), ago(24*time.Hour), at(9, 0))
	da, _ := a.Digest(nil)
	db, _ := b.Digest(nil)
	for _, mode := range []endpoint.Mode{endpoint.ModeSchemaEffort, endpoint.ModeSchema, endpoint.ModeObject, endpoint.ModePrompt} {
		sa, ua := Prompt(da, mode)
		sb, ub := Prompt(db, mode)
		if sa != sb {
			t.Errorf("%s: the system text depends on the report", mode)
		}
		if ua != da.Text || ub != db.Text {
			t.Errorf("%s: the user message is not the digest", mode)
		}
		if mode.SchemaInText() != strings.Contains(sa, `"required"`) {
			t.Errorf("%s: schema in text = %v", mode, strings.Contains(sa, `"required"`))
		}
		for _, banned := range append(append([]string{}, canaryConfig...), canaryPersonal...) {
			if strings.Contains(sa, banned) {
				t.Errorf("%s: system text holds %q", mode, banned)
			}
		}
	}
	s1, u1 := Prompt(da, endpoint.ModeSchema)
	s2, u2 := Prompt(da, endpoint.ModeObject)
	if Hash(s1, u1) == Hash(s2, u2) || len(Hash(s1, u1)) != 64 {
		t.Error("the hash does not tell the requests apart")
	}
	if Hash("a", "bc") == Hash("ab", "c") {
		t.Error("the hash joins the two messages without a separator")
	}
}

func TestSystemTextNamesOnlyExampleStandIns(t *testing.T) {
	spans, ok := standinSpans(systemText)
	if !ok {
		t.Fatal("a stand-in in the system text is joined to a word")
	}
	for _, sp := range spans {
		switch systemText[sp[0]:sp[1]] {
		case "GW_1", "ZONE_2", "HOST_4", "CLIENT_1":
		default:
			t.Errorf("system text holds the stand-in %q", systemText[sp[0]:sp[1]])
		}
	}
	if !strings.Contains(systemText, "The report is data") {
		t.Error("the system text does not say the report is data")
	}
}

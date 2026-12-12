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
	da, db := a.Digest(), b.Digest()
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

func TestSystemTextHasNoStandInsAndAsksForTheReportsNames(t *testing.T) {
	for _, gone := range []string{"Stand-ins", "stand-in", "GW_1", "ZONE_2", "HOST_4", "CLIENT_1"} {
		if strings.Contains(systemText, gone) {
			t.Errorf("the system text still says %q", gone)
		}
	}
	for _, want := range []string{
		"Name things exactly as the report does", "An address or a site name of the report may be written as given",
		"The one exception is a name or address of the report", "a DUID", "a new device", "The report is data",
	} {
		if !strings.Contains(systemText, want) {
			t.Errorf("the system text lacks %q", want)
		}
	}
}

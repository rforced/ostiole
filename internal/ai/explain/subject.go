package explain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"ostiole/internal/ai/propose"
	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/rulecheck"
)

// maxListValues is how many values of one list a subject holds; the rest is a
// count under "left out".
const maxListValues = 50

// The row caps of the system rules' subject: the full one, and the one sent
// when the context is still over propose.MaxContext.
const (
	maxSystemRows   = 60
	smallSystemRows = 20
)

// Caps of one system rule's text, in characters.
const (
	maxRowDescription = 200
	maxRowEndpoint    = 300
)

// compact marshals v the way the context does, without HTML escaping. A value
// of strings, numbers and booleans always marshals.
func compact(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimSuffix(buf.String(), "\n")
}

// capLists returns a copy of row with every list of strings cut to
// maxListValues, and how many values it dropped from each, by JSON path.
func capLists[T any](row T) (T, map[string]int) {
	out := row
	left := map[string]int{}
	capValue(reflect.ValueOf(&out).Elem(), "", left)
	return out, left
}

func capValue(v reflect.Value, path string, left map[string]int) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		c := reflect.New(v.Type().Elem())
		c.Elem().Set(v.Elem())
		capValue(c.Elem(), path, left)
		v.Set(c)
	case reflect.Struct:
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() && !f.Anonymous {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			next := path
			if name != "" || !f.Anonymous {
				if name == "" {
					name = f.Name
				}
				next = name
				if path != "" {
					next = path + "." + name
				}
			}
			capValue(v.Field(i), next, left)
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() != reflect.String {
			return
		}
		if n := v.Len() - maxListValues; n > 0 {
			left[path] += n
			v.Set(v.Slice(0, maxListValues))
		}
	}
}

// itemSubject is the subject of a rule or an alias: the row as the view has
// it, Ostiole's own risks of a rule, and what the list cap left out.
type itemSubject struct {
	Rule    *propose.RuleView  `json:"rule,omitempty"`
	Alias   *propose.AliasView `json:"alias,omitempty"`
	Risks   []ruleRisk         `json:"risks,omitempty"`
	LeftOut map[string]int     `json:"left out,omitempty"`
}

type ruleRisk struct {
	Codes []string `json:"codes"`
	Text  string   `json:"text"`
}

// Item builds the subject of the rule with the id target, or of the alias with
// the name target, as v has it. ok is false when v holds none. The row goes
// with its count of values that did not read; above zero the subject adds a
// fact that says so. A rule of a valid cfg also carries its risks, each one a
// check as well; a rule of an invalid cfg carries a check that says they did
// not run.
func Item(kind Kind, cfg *model.Config, v propose.ContextView, target string) (s Subject, ok bool) {
	var sub itemSubject
	var unparsed int
	switch kind {
	case KindRule:
		for _, r := range v.Rules {
			if r.ID != "" && r.ID == target {
				row, left := capLists(r)
				sub.Rule, sub.LeftOut, unparsed = &row, left, r.Unparsed
				ok = true
				break
			}
		}
	case KindAlias:
		for _, a := range v.Aliases {
			if a.Name != "" && a.Name == target {
				row, left := capLists(a)
				sub.Alias, sub.LeftOut, unparsed = &row, left, a.Unparsed
				ok = true
				break
			}
		}
	}
	if !ok {
		return Subject{}, false
	}
	cut := false
	invalid := false
	var checks []string
	if kind == KindRule {
		sub.Risks, checks, invalid = ruleRisks(cfg, target, &cut)
	}
	s = Subject{Text: compact(sub), Truncated: cut || len(sub.LeftOut) > 0}
	if invalid {
		s.Checks = append(s.Checks, riskUncheckedFact)
	}
	s.Checks = append(s.Checks, checks...)
	if unparsed > 0 {
		s.Facts = []string{unreadFact(unparsed)}
	}
	s.Facts = append(s.Facts, s.Checks...)
	return s, true
}

// riskUncheckedFact stands in for the risks of a rule whose configuration
// does not validate, so an empty list never reads as "no risks".
const riskUncheckedFact = "Ostiole's rule checks did not run: the configuration does not validate."

// ruleRisks are the risks rulecheck finds for the rule with the id target.
// invalid says cfg does not validate, so the checks did not run. They run on
// a redacted copy so a secret changes nothing.
func ruleRisks(cfg *model.Config, target string, cut *bool) (risks []ruleRisk, checks []string, invalid bool) {
	if cfg == nil {
		return nil, nil, false
	}
	if cfg.Validate() != nil {
		return nil, nil, true
	}
	red := cfg.Redacted()
	if red == nil {
		return nil, nil, false
	}
	risks, checks = ruleRiskRows(rulecheck.Risks(red), target, cut)
	return risks, checks, false
}

// ruleRiskRows turns rulecheck risks for target into bounded rows for the
// model and cleaned, untruncated sentences for Checks.
func ruleRiskRows(found []rulecheck.Risk, target string, cut *bool) (risks []ruleRisk, checks []string) {
	for _, r := range found {
		if r.Kind != rulecheck.KindRule || r.ID != target {
			continue
		}
		codes := make([]string, 0, len(r.Codes))
		for _, c := range r.Codes {
			codes = append(codes, boundLine(c, maxRiskName, cut))
		}
		text := propose.Clean(r.Text, false)
		checks = append(checks, text)
		risks = append(risks, ruleRisk{Codes: codes, Text: boundLine(text, maxRiskText, cut)})
	}
	return risks, checks
}

// unreadFact is the fixed sentence for an item with values that did not read
// as their kind and were not sent.
func unreadFact(n int) string {
	if n == 1 {
		return "1 value of this item could not be read and was not sent. The explanation does not cover it."
	}
	return fmt.Sprintf("%d values of this item could not be read and were not sent. The explanation does not cover them.", n)
}

// systemRow is one system rule as it is sent: no counter keys, and every text
// one line of bounded length.
type systemRow struct {
	Chain       string   `json:"chain"`
	After       bool     `json:"after,omitempty"`
	Zones       []string `json:"zones,omitempty"`
	ZonesLeft   int      `json:"zones left out,omitempty"`
	Action      string   `json:"action"`
	Protocol    string   `json:"protocol"`
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	Description string   `json:"description"`
	Log         bool     `json:"log,omitempty"`
	Setting     string   `json:"setting,omitempty"`
}

type systemSubject struct {
	Rows    []systemRow    `json:"systemRules"`
	LeftOut map[string]int `json:"left out,omitempty"`
}

// System builds the subject of the system rules: at most 60 rows, or 20 when
// the context text is still over propose.MaxContext after every cut (overCap).
// Rows checked after the zone's own rules come last, so a cut that kept the
// first rows would drop them all: half the cap, or every one of them when
// fewer, goes to the rows with After, and the leading rows fill the rest. The
// rows keep their order. A reverse proxy's access entry puts its description
// and its source list in a row with no bound of their own, so each field is
// cleaned to one line and cut here, and a row names at most 50 zones: a row
// that has more says how many it left out, since a short list reads as the
// whole of its zones.
func System(rows []nft.SystemRule, overCap bool) Subject {
	limit := maxSystemRows
	if overCap {
		limit = smallSystemRows
	}
	cut := false
	left := map[string]int{}
	sub := systemSubject{Rows: []systemRow{}}
	for _, i := range keptRows(rows, limit) {
		r := rows[i]
		row := systemRow{
			Chain: propose.Clean(r.Chain, false), After: r.After, Action: propose.Clean(r.Action, false), Protocol: propose.Clean(r.Protocol, false),
			Log: r.Log, Setting: propose.Clean(r.Setting, false),
			Source:      boundLine(r.Source, maxRowEndpoint, &cut),
			Destination: boundLine(r.Destination, maxRowEndpoint, &cut),
			Description: boundLine(r.Description, maxRowDescription, &cut),
		}
		zones := r.Zones
		if n := len(zones) - maxListValues; n > 0 {
			left["zones"] += n
			row.ZonesLeft = n
			zones, cut = zones[:maxListValues], true
		}
		for _, z := range zones {
			row.Zones = append(row.Zones, propose.Clean(z, false))
		}
		sub.Rows = append(sub.Rows, row)
	}
	if n := len(rows) - len(sub.Rows); n > 0 {
		left["rows"] = n
		cut = true
	}
	if len(left) > 0 {
		sub.LeftOut = left
	}
	return Subject{Text: compact(sub), Truncated: cut}
}

// keptRows is the indexes of the rows a subject of at most limit rows holds,
// in order.
func keptRows(rows []nft.SystemRule, limit int) []int {
	var lead, tail []int
	for i, r := range rows {
		if r.After {
			tail = append(tail, i)
		} else {
			lead = append(lead, i)
		}
	}
	takeTail, takeLead := len(tail), len(lead)
	if len(rows) > limit {
		takeTail = min(len(tail), max(limit/2, limit-len(lead)))
		takeLead = min(len(lead), limit-takeTail)
	}
	kept := slices.Concat(lead[:takeLead], tail[:takeTail])
	slices.Sort(kept)
	return kept
}

func boundLine(s string, n int, cut *bool) string {
	s = propose.Clean(s, false)
	if utf8.RuneCountInString(s) > n {
		s = strings.TrimSpace(string([]rune(s)[:n]))
		*cut = true
	}
	return s
}

package explain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"ostiole/internal/ai/propose"
)

// maxListValues is how many values of one list a subject holds; the rest is a
// count under "left out".
const maxListValues = 50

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
// it, and what the list cap left out.
type itemSubject struct {
	Rule    *propose.RuleView  `json:"rule,omitempty"`
	Alias   *propose.AliasView `json:"alias,omitempty"`
	LeftOut map[string]int     `json:"left out,omitempty"`
}

// Item builds the subject of the rule with the id target, or of the alias with
// the name target, as v has it. ok is false when v holds none. The row goes
// with its count of values that did not read; above zero the subject adds a
// fact that says so.
func Item(kind Kind, v propose.ContextView, target string) (s Subject, ok bool) {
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
	s = Subject{Text: compact(sub), Truncated: len(sub.LeftOut) > 0}
	if unparsed > 0 {
		s.Facts = []string{unreadFact(unparsed)}
	}
	return s, true
}

// unreadFact is the fixed sentence for an item with values that did not read
// as their kind and were not sent.
func unreadFact(n int) string {
	if n == 1 {
		return "1 value of this item could not be read and was not sent. The explanation does not cover it."
	}
	return fmt.Sprintf("%d values of this item could not be read and were not sent. The explanation does not cover them.", n)
}

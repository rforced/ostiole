package explain

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"

	"ostiole/internal/diff"
	"ostiole/internal/model"
)

// otherSection counts a change whose path is in no section.
const otherSection = "other"

// jsonFields is the JSON names of the fields of a struct type, the fields of an
// embedded struct without a name of its own among them.
func jsonFields(t reflect.Type) []string {
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch {
		case name == "-":
		case f.Anonymous && name == "" && indirect(f.Type).Kind() == reflect.Struct:
			out = append(out, jsonFields(indirect(f.Type))...)
		case !f.IsExported():
		case name == "":
			out = append(out, f.Name)
		default:
			out = append(out, name)
		}
	}
	return out
}

func indirect(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

// sectionNames is the closed list of parts of the configuration a count may
// name: each top-level key of model.Config, and for a top-level key that is a
// struct, each of its keys as "key.child". It comes from the type, so a name
// that leaves is a name of the model and never text of a configuration.
var sectionNames = sync.OnceValue(func() []string {
	var out []string
	root := reflect.TypeFor[model.Config]()
	for i := range root.NumField() {
		f := root.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" || name == "" || !f.IsExported() {
			continue
		}
		out = append(out, name)
		if t := indirect(f.Type); t.Kind() == reflect.Struct {
			for _, child := range jsonFields(t) {
				out = append(out, name+"."+child)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
})

// sectionOf is the longest section name the path starts with and that the
// path leaves at a dot, a bracket, a space or its end; a path that starts
// with none is "other". Nothing of the path after the name is read: an
// identity key in it, such as a host name or a MAC, stays there.
func sectionOf(path string) string {
	best := otherSection
	n := 0
	for _, s := range sectionNames() {
		if len(s) > n && strings.HasPrefix(path, s) && (len(path) == len(s) || strings.IndexByte(".[ ", path[len(s)]) >= 0) {
			best, n = s, len(s)
		}
	}
	return best
}

// sectionCounts is how many settings changed in each part of the
// configuration, by section name. The two configurations are compared
// redacted, so a password, a key, a token or a secret inside a list URL is
// never a change, and only a name and a number come out of the comparison.
func sectionCounts(saved, draft *model.Config) (map[string]int, error) {
	changes, err := diff.Compare(saved.Redacted(), draft.Redacted())
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, c := range changes {
		counts[sectionOf(c.Path)]++
	}
	return counts, checkSections(counts)
}

// checkSections refuses a count under a name that is not in the closed list.
func checkSections(counts map[string]int) error {
	for name := range counts {
		if name != otherSection && !slices.Contains(sectionNames(), name) {
			return errors.New("explain: a count is under a name that is no section of the configuration")
		}
	}
	return nil
}

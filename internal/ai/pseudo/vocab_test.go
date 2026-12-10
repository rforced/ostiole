package pseudo_test

import (
	"strings"
	"testing"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/propose"
	"ostiole/internal/ai/pseudo"
)

// The fixed text the model reads uses only words on a safe list, in every
// request mode. The two modes that put the schema in the text add a paragraph
// of prose, which is checked; the schema's own property names, a constant that
// holds no name of this router, are cut before the check.
func TestModelVocabularyOfThePrompt(t *testing.T) {
	withheld := "A NAME_k marked withheld is a word you may not see. Do not guess what it is. " +
		"If the request depends on it, say so in the explanation and propose nothing for that part."
	for _, mode := range endpoint.Modes() {
		system, _ := propose.Prompt("", "", mode)
		if mode.SchemaInText() {
			prose, schema, ok := strings.Cut(system, "{")
			if !ok || !strings.Contains(schema, "additionalProperties") {
				t.Fatalf("%s: no schema in the text", mode)
			}
			system = prose
		}
		if w := pseudo.UnsafeWords(system + "\n" + withheld); len(w) > 0 {
			t.Errorf("%s: the system prompt uses words on no safe list: %v", mode, w)
		}
	}
}

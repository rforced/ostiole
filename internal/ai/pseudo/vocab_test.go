package pseudo_test

import (
	"testing"

	"ostiole/internal/ai/propose"
	"ostiole/internal/ai/pseudo"
)

func TestModelVocabularyOfThePrompt(t *testing.T) {
	system, _ := propose.Prompt("", "")
	withheld := "A NAME_k marked withheld is a word you may not see. Do not guess what it is. " +
		"If the request depends on it, say so in the explanation and propose nothing for that part."
	if w := pseudo.UnsafeWords(system + "\n" + withheld); len(w) > 0 {
		t.Errorf("the system prompt uses words on no safe list: %v", w)
	}
}

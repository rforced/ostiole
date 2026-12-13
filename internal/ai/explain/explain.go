// Package explain builds what the AI explanations send and reads what they
// get back: a subject per kind, the prompts, the reply schema and the strict
// decode of the reply. It writes no configuration; the model's text is prose
// and references only.
package explain

// Kind is what an explanation is about.
type Kind string

// The kinds. The subject builders and prompts of draft, review and log come
// with the features that use them.
const (
	KindDraft  Kind = "draft"
	KindRule   Kind = "rule"
	KindAlias  Kind = "alias"
	KindSystem Kind = "system"
	KindReview Kind = "review"
	KindLog    Kind = "log"
)

// ParseKind reads a kind as the API names it.
func ParseKind(s string) (Kind, bool) {
	switch k := Kind(s); k {
	case KindDraft, KindRule, KindAlias, KindSystem, KindReview, KindLog:
		return k, true
	}
	return "", false
}

// Point is one thing the explanation says. Kind and Ref name the item it is
// about, both empty when it is about none.
type Point struct {
	Kind string
	Ref  string
	Text string
}

// Explanation is a decoded reply. Cut says a cap shortened or dropped some of
// the model's text.
type Explanation struct {
	Summary string
	Points  []Point
	Caveats []string
	Cut     bool
}

// Subject is what follows the context in the user message: compact JSON,
// whether a cap cut it, and the fixed sentences the server says beside the
// model's text about what was sent.
type Subject struct {
	Text      string
	Truncated bool
	Facts     []string
}

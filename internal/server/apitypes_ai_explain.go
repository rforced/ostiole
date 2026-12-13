package server

import "reflect"

func init() {
	aiAPITypes = append(aiAPITypes,
		reflect.TypeFor[aiExplainRequest](),
		reflect.TypeFor[aiExplainReply](),
		reflect.TypeFor[aiExplainPoint](),
	)
}

// aiExplainRequest asks for an explanation or, on the preview route, for the
// text one would send. Kind says what is explained: draft, rule, alias or
// system (review and log come with their own features). Config is the
// browser's draft; the draft's explanation reads the saved configuration
// itself. Target is a rule's id or an alias's name, and only for those two
// kinds. PreviewHash is the hash of a preview the person read; when what would
// go out has changed since, nothing is sent and the answer is 409 with the new
// preview. The preview route ignores it.
type aiExplainRequest struct {
	Kind        string       `json:"kind"`
	Config      *draftConfig `json:"config"`
	Target      string       `json:"target,omitempty"`
	PreviewHash string       `json:"previewHash,omitempty"`
}

// aiExplainStatus is how an explanation ended.
type aiExplainStatus string

// The ways an explanation ends with a 200.
const (
	// aiExplained has a summary, points and caveats.
	aiExplained aiExplainStatus = "explained"
	// aiExplainFailed is a reply that could not be used: Reason is refused,
	// truncated_reply or bad_reply.
	aiExplainFailed aiExplainStatus = "failed"
)

// aiExplainPoint is one thing the explanation says. Kind and Ref name the
// item it is about (rule, portForward, outboundRule, oneToOne, alias or zone,
// and its id or name) and are both empty when it is about none, or about
// something the configuration does not hold.
type aiExplainPoint struct {
	Kind string `json:"kind"`
	Ref  string `json:"ref"`
	Text string `json:"text"`
}

// aiExplainReply is the answer to an explanation. Facts are sentences the
// server adds about what was sent, such as values of the item that did not
// read: its own words, never the model's, and there on a failed reply too.
// Summary, Points and Caveats are the model's text, cleaned and capped. Cut
// says a cap shortened or dropped some of it, and Truncated that a cap cut
// what was sent. Usage is there whenever the model answered. A failed reply
// has Reason and none of the model's text.
type aiExplainReply struct {
	Status    aiExplainStatus  `json:"status"`
	Reason    string           `json:"reason,omitempty"`
	Model     string           `json:"model"`
	Usage     *aiUsage         `json:"usage,omitempty"`
	Truncated bool             `json:"truncated"`
	Cut       bool             `json:"cut"`
	Facts     []string         `json:"facts"`
	Summary   string           `json:"summary"`
	Points    []aiExplainPoint `json:"points"`
	Caveats   []string         `json:"caveats"`
}

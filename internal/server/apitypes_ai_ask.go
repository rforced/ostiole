package server

import (
	"reflect"

	"ostiole/internal/ai/propose"
	"ostiole/internal/model"
)

func init() {
	aiAPITypes = append(aiAPITypes,
		reflect.TypeFor[aiPreviewRequest](),
		reflect.TypeFor[aiPreviewReply](),
		reflect.TypeFor[aiAskRequest](),
		reflect.TypeFor[aiAskReply](),
		reflect.TypeFor[aiStaleReply](),
		reflect.TypeFor[aiItem](),
		reflect.TypeFor[aiUsage](),
		reflect.TypeFor[propose.Flag](),
	)
}

// aiPreviewRequest asks for the text a question would send. Config is the
// browser's draft, so a name it has not saved is known.
type aiPreviewRequest struct {
	Question string       `json:"question"`
	Config   *draftConfig `json:"config"`
}

// aiPreviewReply is the exact text that would go out, system text, context
// and question, and its SHA-256. Truncated says a cap cut the context. Facts
// are Ostiole's own checks of an explanation's subject, never the notes on
// what was sent; they come alone, with no text or hash, to a caller who
// cannot send.
type aiPreviewReply struct {
	Text      string   `json:"text"`
	Hash      string   `json:"hash"`
	Truncated bool     `json:"truncated"`
	Facts     []string `json:"facts,omitempty"`
}

// aiAskRequest sends a question. PreviewHash is the hash of a preview the
// person read; when what would go out has changed since, nothing is sent and
// the answer is 409 with the new preview.
type aiAskRequest struct {
	Question    string       `json:"question"`
	Config      *draftConfig `json:"config"`
	PreviewHash string       `json:"previewHash,omitempty"`
}

// aiStaleReply is the 409 for a preview hash that no longer matches.
type aiStaleReply struct {
	Error   string         `json:"error"`
	Code    string         `json:"code"`
	Preview aiPreviewReply `json:"preview"`
}

// aiAskStatus is how an ask ended.
type aiAskStatus string

// The ways an ask ends with a 200.
const (
	// aiAskProposal has items that passed validation.
	aiAskProposal aiAskStatus = "proposal"
	// aiAskEmpty is the model asking back or declining: no items.
	aiAskEmpty aiAskStatus = "empty"
	// aiAskInvalid is items the validators refused: Issues says where.
	aiAskInvalid aiAskStatus = "invalid"
	// aiAskFailed is a reply that could not be used: Reason is bad_reply,
	// bad_reference, truncated_reply or refused.
	aiAskFailed aiAskStatus = "failed"
)

// aiUsage is what the endpoint counted for the call; zeros when it sent no
// usage.
type aiUsage struct {
	In  int64 `json:"in"`
	Out int64 `json:"out"`
}

// aiItem is one proposed addition. Value is the model type of its kind, ready
// for the editor dialog: an Alias, a Rule, a PortForward or an OutboundRule.
// A rule's PlaceAfter is top, empty for the end, or the id of a rule in its
// zone. Flags are the risks the server found; Invented lists the addresses
// the model wrote that are in neither the context nor the question.
type aiItem struct {
	Kind       string         `json:"kind"`
	Value      any            `json:"value"`
	PlaceAfter string         `json:"placeAfter,omitempty"`
	Flags      []propose.Flag `json:"flags"`
	Invented   []string       `json:"invented"`
}

// aiAskReply is the answer to an ask. Items and Warnings come with a
// proposal, Explanation with a proposal or an empty answer, Issues with an
// invalid one and Reason with a failed one. Usage is there whenever the model
// answered. Truncated says a cap cut the context that was sent.
type aiAskReply struct {
	Status      aiAskStatus   `json:"status"`
	Model       string        `json:"model"`
	Truncated   bool          `json:"truncated"`
	Explanation string        `json:"explanation,omitempty"`
	Warnings    []string      `json:"warnings,omitempty"`
	Items       []aiItem      `json:"items,omitempty"`
	Issues      []model.Issue `json:"issues,omitempty"`
	Reason      string        `json:"reason,omitempty"`
	Usage       *aiUsage      `json:"usage,omitempty"`
}

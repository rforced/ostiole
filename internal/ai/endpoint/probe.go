package endpoint

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
)

// Mode is the request shape an endpoint accepts for a structured reply.
type Mode string

// The five modes, in the order Probe tries them.
const (
	// ModeSchemaEffort sends the schema as a strict json_schema, the
	// reasoning_effort and max_tokens.
	ModeSchemaEffort Mode = "schema-effort"
	// ModeSchemaCompletionEffort sends the schema as a strict json_schema,
	// the reasoning_effort and max_completion_tokens.
	ModeSchemaCompletionEffort Mode = "schema-completion-effort"
	// ModeSchema sends the schema as a strict json_schema and
	// max_completion_tokens, with no reasoning_effort.
	ModeSchema Mode = "schema"
	// ModeObject sends response_format json_object and max_tokens.
	ModeObject Mode = "object"
	// ModePrompt sends no reply format.
	ModePrompt Mode = "prompt"
)

var ladder = [...]Mode{ModeSchemaEffort, ModeSchemaCompletionEffort, ModeSchema, ModeObject, ModePrompt}

// Modes lists the five modes in the order Probe tries them.
func Modes() []Mode { return slices.Clone(ladder[:]) }

// Valid reports whether m is one of the five modes.
func (m Mode) Valid() bool {
	switch m {
	case ModeSchemaEffort, ModeSchemaCompletionEffort, ModeSchema, ModeObject, ModePrompt:
		return true
	}
	return false
}

// SchemaInText says the endpoint was not given the schema as a reply format,
// so the caller has to put it in the messages: the client never edits one.
func (m Mode) SchemaInText() bool { return m == ModeObject || m == ModePrompt }

// SendsSchema says the request carries the schema as its reply format.
func (m Mode) SendsSchema() bool {
	return m == ModeSchemaEffort || m == ModeSchemaCompletionEffort || m == ModeSchema
}

// SendsEffort says the request carries the reasoning effort and its cap.
func (m Mode) SendsEffort() bool { return m == ModeSchemaEffort || m == ModeSchemaCompletionEffort }

// Probe finds the first mode the endpoint accepts, trying the five in order
// with r (its Mode is ignored), which should be a small real request: the cap
// on the reply is the one Chat sends, so a model whose output limit or context
// is too small for it is refused here rather than at the first ask. With
// EffortDefault the second rung is skipped: without an effort its body is the
// third rung's.
//
// A rung is accepted on a 2xx whose reply is one complete JSON object; on the
// three schema rungs the object must also hold the schema's required top-level
// keys, and a schema rung that fails this counts as refused: the next rung is
// tried, so an endpoint that drops the reply format is found at object. Empty
// text, a cut-off, prose and anything else that is not one object stop the
// probe with ReasonBadReply on the object and prompt rungs, a content-filter
// refusal and a body that is not a completion at all with ReasonUpstream. A
// rung is refused on a 400, 422 or 501 and the next is
// tried. Any other refusal (401, 403, 402, 404 and the rest), a transport
// failure and a refusal whose code is model_not_found stop the probe with that
// error: another request shape cannot help, and each rung may be billed. A
// refusal that names the context length stops it too, so the administrator
// is told to lower the effort rather than silently stepped down to a smaller
// cap. When the last rung is refused too, its own error comes back, with
// ReasonRequest for a 501. Each rung is one Chat call, so at most five
// requests reach the endpoint.
func (c *Client) Probe(ctx context.Context, key string, r ChatRequest) (Mode, error) {
	var last *Error
	required := requiredKeys(r.Schema)
	for _, m := range ladder {
		if m == ModeSchemaCompletionEffort && r.Effort == EffortDefault {
			continue
		}
		r.Mode = m
		body, err := buildChat(r)
		if err != nil {
			return "", err
		}
		res, err := c.chat(ctx, key, body)
		if err != nil {
			return "", err
		}
		if res.status/100 == 2 {
			reply, err := parseChat(res)
			if err != nil {
				return "", err
			}
			if err := judge(reply, m, required); err != nil {
				err.Status, err.RequestID = res.status, requestID(res)
				if err.Reason == ReasonBadReply && m.SendsSchema() {
					last = err
					continue
				}
				return "", err
			}
			return m, nil
		}
		last = classify(res)
		if !rungRefused(res.status) || last.Reason == ReasonTooLarge || last.Reason == ReasonModel {
			return "", last
		}
	}
	if last.Status == http.StatusNotImplemented {
		last.Reason = ReasonRequest
	}
	return "", last
}

// judge says whether the reply to the probe's question is one complete JSON
// object. On the three schema rungs the object must also hold every top-level
// key the schema requires: a server that honours the schema always writes
// them, and one that silently drops the reply format does not. A content
// filter's refusal is ReasonUpstream, the endpoint not answering as an
// endpoint should. Empty text, a cut-off, prose, anything that is not one
// object and a schema rung's missing key are ReasonBadReply.
func judge(r ChatReply, m Mode, required []string) *Error {
	if r.Refused {
		return &Error{Reason: ReasonUpstream, Cause: errors.New("the reply was refused by a content filter")}
	}
	var obj map[string]json.RawMessage
	if r.Truncated || json.Unmarshal([]byte(r.Text), &obj) != nil || obj == nil {
		return &Error{Reason: ReasonBadReply, Cause: errors.New("the reply is not a JSON object")}
	}
	if m.SendsSchema() {
		for _, k := range required {
			if _, ok := obj[k]; !ok {
				return &Error{Reason: ReasonBadReply, Cause: errors.New("the reply lacks a key the schema requires")}
			}
		}
	}
	return nil
}

// requiredKeys reads the top-level required array of a schema; none when it
// has none or is not a schema object.
func requiredKeys(schema json.RawMessage) []string {
	var s struct {
		Required []string `json:"required"`
	}
	if json.Unmarshal(schema, &s) != nil {
		return nil
	}
	return s.Required
}

func rungRefused(status int) bool {
	return status == http.StatusBadRequest || status == http.StatusUnprocessableEntity || status == http.StatusNotImplemented
}

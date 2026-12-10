// Package propose turns a model's reply into a proposal the server can
// check and show: the prompt and schema that go out, the strict decode that
// maps stand-ins back, the validation against a copy of the draft and the
// risk flags the server computes itself.
package propose

import (
	"fmt"
	"net/netip"

	"ostiole/internal/model"
)

// The kinds of item a proposal holds.
const (
	KindAlias        = "alias"
	KindRule         = "rule"
	KindPortForward  = "portForward"
	KindOutboundRule = "outboundRule"
)

// Limits applied after decode.
const (
	MaxItems      = 8
	maxAddresses  = 32
	maxAliasItems = 128
	maxText       = 500
)

// Reason says why a reply was refused.
type Reason string

// The reasons Decode gives.
const (
	// ReasonBadReply is a reply that is not the schema's shape or holds a value in the wrong slot.
	ReasonBadReply Reason = "bad_reply"
	// ReasonUnknownStandin is a stand-in that is not in the map or is the wrong kind for its slot.
	ReasonUnknownStandin Reason = "unknown_standin"
	// ReasonBadReference is a NEW_k that is undeclared or declared twice, or a placeAfter in another zone.
	ReasonBadReference Reason = "bad_reference"
	// ReasonTruncated is a reply that ends before its JSON does.
	ReasonTruncated Reason = "truncated_reply"
)

// Error is a refused reply. It names the reason and the schema path, never
// any text of the reply.
type Error struct {
	Reason Reason
	Path   string
}

func (e *Error) Error() string {
	if e.Path == "" {
		return "propose: " + string(e.Reason)
	}
	return fmt.Sprintf("propose: %s at %s", e.Reason, e.Path)
}

// Flag is a risk the server found in an item.
type Flag struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// The flag codes.
const (
	FlagOpensWAN        = "opens_wan"
	FlagAnyToAny        = "any_to_any"
	FlagRouterItself    = "router_itself"
	FlagMayLockOut      = "may_lock_out"
	FlagDynamicTarget   = "dynamic_target"
	FlagSelfNamedDevice = "self_named_device"
	FlagInventedLiteral = "invented_literal"
	FlagNoEffect        = "no_effect"
)

// Item is one proposed addition. Exactly one of Alias, Rule, Forward and
// Outbound is set, matching Kind. Ids are empty and Enabled is true.
type Item struct {
	Kind     string
	Alias    *model.Alias
	Rule     *model.Rule
	Forward  *model.PortForward
	Outbound *model.OutboundRule
	// PlaceAfter is where a rule goes in its zone: empty for the end, "top",
	// or the id of an existing rule in the same zone.
	PlaceAfter string
	// Invented lists the literals the model wrote where it was given none.
	Invented []string
	Flags    []Flag

	hosts []string
	owned []ownedAddr
}

// ownedAddr is a typed address that belongs to a known host.
type ownedAddr struct {
	host string
	addr netip.Addr
}

// Value is the model type the editor dialog is prefilled with.
func (it *Item) Value() any {
	switch it.Kind {
	case KindAlias:
		return it.Alias
	case KindRule:
		return it.Rule
	case KindPortForward:
		return it.Forward
	case KindOutboundRule:
		return it.Outbound
	}
	return nil
}

// Proposal is a decoded reply, every stand-in mapped back. No items means
// the model asked back or declined.
type Proposal struct {
	Explanation string
	Warnings    []string
	Items       []Item
}

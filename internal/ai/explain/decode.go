package explain

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"ostiole/internal/ai/propose"
	"ostiole/internal/model"
)

// The caps of the model's text, in characters and in count.
const (
	maxSummary        = 1200
	maxPoints         = 30
	maxPointText      = 600
	maxCaveats        = 5
	maxCaveatText     = 300
	maxSuggestions    = 10
	maxSuggestionText = 400
	// maxRefLength is the longest name the context shows.
	maxRefLength = 64
)

var (
	// ErrBadReply is a reply that is not the schema's shape.
	ErrBadReply = errors.New("explain: the reply is not in the schema's shape")
	// ErrTruncated is a reply that ends before its JSON does.
	ErrTruncated = errors.New("explain: the reply ends before its JSON does")
)

type wireReply struct {
	Summary     string      `json:"summary"`
	Points      []wirePoint `json:"points"`
	Caveats     []string    `json:"caveats"`
	Suggestions []wirePoint `json:"suggestions"`
}

type wirePoint struct {
	Kind string `json:"kind"`
	Ref  string `json:"ref"`
	Text string `json:"text"`
}

// Decode reads a reply strictly: the schema's keys and no others, nothing
// after the object, and a summary. Each text is cleaned as the assistant's are
// and then cut at this package's caps, and any cut sets Cut. A point's
// reference stays only when its kind and id name something in one of cfgs;
// otherwise the point keeps its text and loses the reference. Suggestions read
// as points do; a reply without them, or with null, has none, so a mode with
// no strict schema does not fail over an empty list.
func Decode(_ Kind, text []byte, cfgs ...*model.Config) (*Explanation, error) {
	var w wireReply
	dec := json.NewDecoder(bytes.NewReader(text))
	// Go matches a key without regard to case, so "Summary" reads as "summary".
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrTruncated
		}
		return nil, ErrBadReply
	}
	if _, err := dec.Token(); err != io.EOF || w.Points == nil || w.Caveats == nil {
		return nil, ErrBadReply
	}
	out := &Explanation{Caveats: []string{}}
	var cut bool
	out.Summary = shorten(propose.Clean(w.Summary, true), maxSummary, &cut)
	if out.Summary == "" {
		return nil, ErrBadReply
	}
	known := refs(cfgs)
	out.Points = decodePoints(w.Points, known, maxPoints, maxPointText, &cut)
	out.Suggestions = decodePoints(w.Suggestions, known, maxSuggestions, maxSuggestionText, &cut)
	for _, c := range w.Caveats {
		t := shorten(propose.Clean(c, false), maxCaveatText, &cut)
		if t == "" {
			continue
		}
		if len(out.Caveats) == maxCaveats {
			cut = true
			break
		}
		out.Caveats = append(out.Caveats, t)
	}
	out.Cut = cut
	return out, nil
}

func decodePoints(raw []wirePoint, known map[string]map[string]bool, maxItems, maxText int, cut *bool) []Point {
	out := []Point{}
	for _, p := range raw {
		t := shorten(propose.Clean(p.Text, false), maxText, cut)
		if t == "" {
			continue
		}
		if len(out) == maxItems {
			*cut = true
			break
		}
		pt := Point{Text: t}
		kind, ref := propose.Clean(p.Kind, false), propose.Clean(p.Ref, false)
		if known[kind][ref] {
			pt.Kind, pt.Ref = kind, ref
		}
		out = append(out, pt)
	}
	return out
}

func shorten(s string, n int, cut *bool) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	*cut = true
	return strings.TrimSpace(string([]rune(s)[:n]))
}

// refs is the ids and names a point may refer to, by kind, in the
// configurations given. A name the context shows cut, or not at all, is none:
// it is at most maxRefLength characters, clean, and holds no / or @.
func refs(cfgs []*model.Config) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	add := func(kind, id string) {
		if id == "" || utf8.RuneCountInString(id) > maxRefLength || strings.ContainsAny(id, "/@") || propose.Clean(id, false) != id {
			return
		}
		if out[kind] == nil {
			out[kind] = map[string]bool{}
		}
		out[kind][id] = true
	}
	for _, c := range cfgs {
		if c == nil {
			continue
		}
		for _, r := range c.Rules {
			add(refRule, r.ID)
		}
		for _, f := range c.NAT.PortForwards {
			add(refPortForward, f.ID)
		}
		for _, o := range c.NAT.Outbound.Rules {
			add(refOutboundRule, o.ID)
		}
		for _, o := range c.NAT.OneToOne {
			add(refOneToOne, o.ID)
		}
		for _, a := range c.Aliases {
			add(refAlias, a.Name)
		}
		for _, z := range c.Zones {
			add(refZone, z.Name)
		}
	}
	return out
}

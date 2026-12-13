package propose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"ostiole/internal/model"
)

type wireReply struct {
	Items       []wireItem `json:"items"`
	Warnings    []string   `json:"warnings"`
	Explanation string     `json:"explanation"`
}

type wireItem struct {
	Kind         string        `json:"kind"`
	Alias        *wireAlias    `json:"alias"`
	Rule         *wireRule     `json:"rule"`
	PortForward  *wireForward  `json:"portForward"`
	OutboundRule *wireOutbound `json:"outboundRule"`
}

type wireAlias struct {
	Ref         string   `json:"ref"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Entries     []string `json:"entries"`
	Description string   `json:"description"`
}

type wireEndpoint struct {
	Addresses    []string `json:"addresses"`
	Alias        string   `json:"alias"`
	Ports        []string `json:"ports"`
	PortAlias    string   `json:"portAlias"`
	Self         bool     `json:"self"`
	NotAddresses bool     `json:"notAddresses"`
	NotPorts     bool     `json:"notPorts"`
}

type wireRule struct {
	Zone        string       `json:"zone"`
	DestZone    string       `json:"destZone"`
	Action      string       `json:"action"`
	Protocol    string       `json:"protocol"`
	Source      wireEndpoint `json:"source"`
	Destination wireEndpoint `json:"destination"`
	Schedule    string       `json:"schedule"`
	Log         bool         `json:"log"`
	Description string       `json:"description"`
	PlaceAfter  string       `json:"placeAfter"`
}

type wireForward struct {
	Zone        string   `json:"zone"`
	Protocol    string   `json:"protocol"`
	Ports       []string `json:"ports"`
	Target      string   `json:"target"`
	TargetPort  string   `json:"targetPort"`
	Reflection  bool     `json:"reflection"`
	Description string   `json:"description"`
}

type wireOutbound struct {
	Zone        string   `json:"zone"`
	Source      []string `json:"source"`
	Destination []string `json:"destination"`
	Address     string   `json:"address"`
	NoNAT       bool     `json:"noNat"`
	Description string   `json:"description"`
}

var refRe = regexp.MustCompile(`^NEW_[1-9][0-9]{0,3}$`)

// newRe finds what free text may name an alias of the same reply by.
var newRe = regexp.MustCompile(`NEW_[0-9]+`)

// isNameByte is a byte of a name: a ref inside a longer word is no ref.
func isNameByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

func fail(r Reason, at string) error { return &Error{Reason: r, Path: at} }

var (
	itemKinds     = []string{KindAlias, KindRule, KindPortForward, KindOutboundRule}
	aliasTypes    = []model.AliasType{model.AliasHosts, model.AliasPorts, model.AliasGeoIP, model.AliasASN}
	actions       = []model.Action{model.ActionAccept, model.ActionDrop, model.ActionReject}
	ruleProtocols = []model.Protocol{model.ProtocolAny, model.ProtocolTCP, model.ProtocolUDP, model.ProtocolTCPUDP, model.ProtocolICMP}
	fwdProtocols  = []model.Protocol{model.ProtocolTCP, model.ProtocolUDP, model.ProtocolTCPUDP}
)

type decoder struct {
	draft *model.Config
	names map[string]string
}

// Decode reads a reply strictly against the draft. A name that is not in the
// draft, an undeclared NEW_k in an alias slot, a zoned address or a value in
// the wrong slot refuses the whole reply with an *Error: there is no partial
// proposal. An undeclared NEW_k in free text is plain text.
func Decode(reply []byte, draft *model.Config) (*Proposal, error) {
	var w wireReply
	dec := json.NewDecoder(bytes.NewReader(reply))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fail(ReasonTruncated, "")
		}
		return nil, fail(ReasonBadReply, "")
	}
	if _, err := dec.Token(); err != io.EOF || w.Items == nil || len(w.Items) > MaxItems {
		return nil, fail(ReasonBadReply, "")
	}
	if draft == nil {
		draft = &model.Config{}
	}
	d := &decoder{draft: draft, names: map[string]string{}}
	for i, it := range w.Items {
		at := fmt.Sprintf("items[%d]", i)
		if !it.valid() {
			return nil, fail(ReasonBadReply, at)
		}
		if it.Kind != KindAlias {
			continue
		}
		ref := it.Alias.Ref
		if !refRe.MatchString(ref) {
			return nil, fail(ReasonBadReply, at+".alias.ref")
		}
		if _, dup := d.names[ref]; dup {
			return nil, fail(ReasonBadReference, at+".alias.ref")
		}
		name := tidy(it.Alias.Name, false)
		if name == "" {
			return nil, fail(ReasonBadReply, at+".alias.name")
		}
		d.names[ref] = name
	}
	p := &Proposal{}
	for i, it := range w.Items {
		item, err := d.item(it)
		if err != nil {
			var e *Error
			if errors.As(err, &e) {
				e.Path = fmt.Sprintf("items[%d].%s", i, e.Path)
			}
			return nil, err
		}
		p.Items = append(p.Items, item)
	}
	p.Explanation = d.free(w.Explanation, true)
	for _, s := range w.Warnings {
		if s = d.free(s, false); s != "" && len(p.Warnings) < MaxItems {
			p.Warnings = append(p.Warnings, s)
		}
	}
	return p, nil
}

func (it *wireItem) valid() bool {
	idx := slices.Index(itemKinds, it.Kind)
	set := []bool{it.Alias != nil, it.Rule != nil, it.PortForward != nil, it.OutboundRule != nil}
	for i, s := range set {
		if s != (i == idx) {
			return false
		}
	}
	return idx >= 0
}

func (d *decoder) item(w wireItem) (Item, error) {
	item := Item{Kind: w.Kind}
	var err error
	switch w.Kind {
	case KindAlias:
		item.Alias, err = d.alias(w.Alias)
	case KindRule:
		item.Rule, item.PlaceAfter, err = d.rule(w.Rule)
	case KindPortForward:
		item.Forward, err = d.forward(w.PortForward)
	case KindOutboundRule:
		item.Outbound, err = d.outbound(w.OutboundRule)
	}
	return item, err
}

func (d *decoder) alias(w *wireAlias) (*model.Alias, error) {
	a := &model.Alias{Name: d.names[w.Ref], Type: model.AliasType(w.Type), Entries: []string{}}
	if !slices.Contains(aliasTypes, a.Type) {
		return nil, fail(ReasonBadReply, "alias.type")
	}
	var err error
	if a.Type == model.AliasHosts {
		a.Entries, err = d.addresses(w.Entries, maxAliasItems, true, "alias.entries")
	} else {
		a.Entries, err = d.clearList(w.Entries, maxAliasItems, "alias.entries")
	}
	if err != nil {
		return nil, err
	}
	if a.Entries == nil {
		a.Entries = []string{}
	}
	a.Description = d.free(w.Description, false)
	return a, nil
}

func (d *decoder) endpoint(w wireEndpoint, at string) (e model.Endpoint, err error) {
	if e.Addresses, err = d.addresses(w.Addresses, maxAddresses, false, at+".addresses"); err != nil {
		return
	}
	if e.Alias, err = d.aliasSlot(w.Alias, at+".alias"); err != nil {
		return
	}
	if e.Ports, err = d.clearList(w.Ports, maxAddresses, at+".ports"); err != nil {
		return
	}
	if e.PortAlias, err = d.aliasSlot(w.PortAlias, at+".portAlias"); err != nil {
		return
	}
	e.Self, e.NotAddresses, e.NotPorts = w.Self, w.NotAddresses, w.NotPorts
	return
}

func (d *decoder) rule(w *wireRule) (*model.Rule, string, error) {
	zone, err := d.name(w.Zone, d.hasZone, "rule.zone")
	if err != nil {
		return nil, "", err
	}
	r := &model.Rule{Enabled: true, Zone: zone, Log: w.Log}
	if r.DestZone, err = d.optName(w.DestZone, d.hasZone, "rule.destZone"); err != nil {
		return nil, "", err
	}
	if r.Schedule, err = d.optName(w.Schedule, d.hasSchedule, "rule.schedule"); err != nil {
		return nil, "", err
	}
	if !slices.Contains(actions, model.Action(w.Action)) {
		return nil, "", fail(ReasonBadReply, "rule.action")
	}
	if !slices.Contains(ruleProtocols, model.Protocol(w.Protocol)) {
		return nil, "", fail(ReasonBadReply, "rule.protocol")
	}
	r.Action, r.Protocol = model.Action(w.Action), model.Protocol(w.Protocol)
	if r.Source, err = d.endpoint(w.Source, "rule.source"); err != nil {
		return nil, "", err
	}
	if r.Destination, err = d.endpoint(w.Destination, "rule.destination"); err != nil {
		return nil, "", err
	}
	r.Description = d.free(w.Description, false)
	place, err := d.place(w.PlaceAfter, zone, "rule.placeAfter")
	return r, place, err
}

func (d *decoder) forward(w *wireForward) (*model.PortForward, error) {
	zone, err := d.name(w.Zone, d.hasZone, "portForward.zone")
	if err != nil {
		return nil, err
	}
	if !slices.Contains(fwdProtocols, model.Protocol(w.Protocol)) {
		return nil, fail(ReasonBadReply, "portForward.protocol")
	}
	f := &model.PortForward{Enabled: true, Zone: zone, Protocol: model.Protocol(w.Protocol), Reflection: w.Reflection}
	if f.Ports, err = d.clearList(w.Ports, maxAddresses, "portForward.ports"); err != nil {
		return nil, err
	}
	if f.Target, err = d.single(w.Target, "portForward.target"); err != nil {
		return nil, err
	}
	if f.TargetPort, err = d.clear(w.TargetPort, "portForward.targetPort"); err != nil {
		return nil, err
	}
	f.Description = d.free(w.Description, false)
	return f, nil
}

func (d *decoder) outbound(w *wireOutbound) (*model.OutboundRule, error) {
	zone, err := d.name(w.Zone, d.hasZone, "outboundRule.zone")
	if err != nil {
		return nil, err
	}
	o := &model.OutboundRule{Enabled: true, Zone: zone, NoNAT: w.NoNAT}
	if o.Source, err = d.addresses(w.Source, maxAddresses, false, "outboundRule.source"); err != nil {
		return nil, err
	}
	if o.Destination, err = d.addresses(w.Destination, maxAddresses, false, "outboundRule.destination"); err != nil {
		return nil, err
	}
	if strings.TrimSpace(w.Address) != "" {
		if o.Address, err = d.single(w.Address, "outboundRule.address"); err != nil {
			return nil, err
		}
	}
	o.Description = d.free(w.Description, false)
	return o, nil
}

func (d *decoder) hasZone(s string) bool {
	_, ok := d.draft.Zone(s)
	return ok
}

func (d *decoder) hasSchedule(s string) bool {
	_, ok := d.draft.Schedule(s)
	return ok
}

// name reads a slot that takes the name of something in the draft.
func (d *decoder) name(s string, has func(string) bool, at string) (string, error) {
	if s = strings.TrimSpace(s); !has(s) {
		return "", fail(ReasonBadReference, at)
	}
	return s, nil
}

func (d *decoder) optName(s string, has func(string) bool, at string) (string, error) {
	if strings.TrimSpace(s) == "" {
		return "", nil
	}
	return d.name(s, has, at)
}

// aliasSlot reads the ref of an alias of this reply, which wins over a draft
// alias of the same name, or else the name of one in the draft.
func (d *decoder) aliasSlot(s, at string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if name, ok := d.names[s]; ok && refRe.MatchString(s) {
		return name, nil
	}
	if _, ok := d.draft.Alias(s); ok {
		return s, nil
	}
	return "", fail(ReasonBadReference, at)
}

// place reads placeAfter: a rule in another zone has no place in this zone's
// order. The words top and bottom are the keywords, never a rule's id.
func (d *decoder) place(s, zone, at string) (string, error) {
	switch s = strings.TrimSpace(s); s {
	case "", "bottom":
		return "", nil
	case "top":
		return "top", nil
	}
	for _, r := range d.draft.Rules {
		if r.ID == s && r.Zone == zone {
			return s, nil
		}
	}
	return "", fail(ReasonBadReference, at)
}

func (d *decoder) addresses(list []string, limit int, urls bool, at string) ([]string, error) {
	if len(list) > limit {
		return nil, fail(ReasonBadReply, at)
	}
	var out []string
	for _, s := range list {
		s = strings.TrimSpace(s)
		if !parsesAsLiteral(s, urls) {
			return nil, fail(ReasonBadReply, at)
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// parsesAsLiteral lets an address or a prefix through, and a URL where the
// slot is an alias entry, so that Check can refuse it with its own words.
func parsesAsLiteral(s string, urls bool) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	return urls && model.IsURLEntry(s) && utf8.RuneCountInString(s) <= maxText
}

// single reads a slot that takes one address.
func (d *decoder) single(s, at string) (string, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err != nil || a.Zone() != "" {
		return "", fail(ReasonBadReply, at)
	}
	return s, nil
}

func (d *decoder) clear(s, at string) (string, error) {
	if s = strings.TrimSpace(s); utf8.RuneCountInString(s) > maxText {
		return "", fail(ReasonBadReply, at)
	}
	return s, nil
}

func (d *decoder) clearList(list []string, limit int, at string) ([]string, error) {
	if len(list) > limit {
		return nil, fail(ReasonBadReply, at)
	}
	var out []string
	for _, s := range list {
		s, err := d.clear(s, at)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// free replaces each NEW_k the reply declared with its alias's name, in one
// pass so a name put in is never read again, then tidies the text. Any other
// NEW_k is plain text.
func (d *decoder) free(s string, multiline bool) string {
	var b strings.Builder
	done := 0
	for _, loc := range newRe.FindAllStringIndex(s, -1) {
		if loc[0] > 0 && isNameByte(s[loc[0]-1]) || loc[1] < len(s) && isNameByte(s[loc[1]]) {
			continue
		}
		name, ok := d.names[s[loc[0]:loc[1]]]
		if !ok {
			continue
		}
		b.WriteString(s[done:loc[0]])
		b.WriteString(name)
		done = loc[1]
	}
	b.WriteString(s[done:])
	return tidy(b.String(), multiline)
}

// tidy cleans s and caps it at maxText.
func tidy(s string, multiline bool) string {
	s = Clean(s, multiline)
	if utf8.RuneCountInString(s) > maxText {
		s = string([]rune(s)[:maxText])
	}
	return s
}

// Clean removes control characters, format characters, the line and paragraph
// separators and invalid UTF-8, since a device's own name can come back in the
// model's text. A tab and a carriage return are spaces, and so is a line break
// unless multiline keeps it; a carriage return and line feed are one break.
// It never shortens a text.
func Clean(s string, multiline bool) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' && multiline:
			return r
		case r == '\n' || r == '\t' || r == '\r':
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == '\u2028', r == '\u2029':
			return -1
		}
		return r
	}, strings.ToValidUTF8(strings.ReplaceAll(s, "\r\n", "\n"), ""))
	return strings.TrimSpace(s)
}

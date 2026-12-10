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

	"ostiole/internal/ai/pseudo"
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

// looseRe finds token-shaped text with any digits, as pseudo's Text does, so
// a stand-in that is not in the map is refused rather than passed on.
var looseRe = regexp.MustCompile(`(?:ZONE|IFACE|NET|HOST|ADDR|MAC|DUID|ALIAS|DOMAIN|NAME|SCHED|GW|PEER|RULE|FWD|ONAT|NEW)_[0-9]+`)

var refRe = regexp.MustCompile(`^NEW_[1-9][0-9]{0,3}$`)

// tokenSpans are the token-shaped runs in s that no ASCII letter or digit
// precedes. An underscore may.
func tokenSpans(s string) [][]int {
	var out [][]int
	for _, loc := range looseRe.FindAllStringIndex(s, -1) {
		if loc[0] > 0 && isASCIIAlnum(s[loc[0]-1]) {
			continue
		}
		out = append(out, loc)
	}
	return out
}

func isASCIIAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func hasToken(s string) bool { return len(tokenSpans(s)) > 0 }

func fail(r Reason, at string) error { return &Error{Reason: r, Path: at} }

var (
	itemKinds     = []string{KindAlias, KindRule, KindPortForward, KindOutboundRule}
	aliasTypes    = []model.AliasType{model.AliasHosts, model.AliasPorts, model.AliasGeoIP, model.AliasASN}
	actions       = []model.Action{model.ActionAccept, model.ActionDrop, model.ActionReject}
	ruleProtocols = []model.Protocol{model.ProtocolAny, model.ProtocolTCP, model.ProtocolUDP, model.ProtocolTCPUDP, model.ProtocolICMP}
	fwdProtocols  = []model.Protocol{model.ProtocolTCP, model.ProtocolUDP, model.ProtocolTCPUDP}
)

type decoder struct {
	m     *pseudo.Map
	names map[string]string
	cur   *Item
}

// Decode reads a reply strictly and maps every stand-in back through m. Any
// unknown or wrong-kind stand-in, undeclared NEW_k or value in the wrong slot
// refuses the whole reply with an *Error: there is no partial proposal.
func Decode(reply []byte, m *pseudo.Map) (*Proposal, error) {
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
	d := &decoder{m: m, names: map[string]string{}}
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
		name, bad := d.aliasName(it.Alias.Name)
		if bad != nil {
			bad.Path = at + ".alias.name"
			return nil, bad
		}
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
	var err error
	if p.Explanation, err = d.free(w.Explanation, "explanation", true); err != nil {
		return nil, err
	}
	for i, s := range w.Warnings {
		s, err = d.free(s, fmt.Sprintf("warnings[%d]", i), false)
		if err != nil {
			return nil, err
		}
		if s != "" && len(p.Warnings) < MaxItems {
			p.Warnings = append(p.Warnings, s)
		}
	}
	return p, nil
}

// aliasName maps a new alias's name. A withheld word is accepted only as the
// whole name, lower-cased since alias names are; the validator judges it.
func (d *decoder) aliasName(s string) (string, *Error) {
	whole := strings.TrimSpace(s)
	if _, ok := pseudo.ParseToken(whole); ok && d.m.Withheld(whole) {
		word, err := d.m.Text(whole)
		if err != nil {
			return "", &Error{Reason: ReasonUnknownStandin}
		}
		return tidy(strings.ToLower(word), false), nil
	}
	for _, loc := range tokenSpans(s) {
		if d.m.Withheld(s[loc[0]:loc[1]]) {
			return "", &Error{Reason: ReasonBadReference}
		}
	}
	name, err := d.m.Text(s)
	if err != nil {
		return "", &Error{Reason: ReasonUnknownStandin}
	}
	return tidy(name, false), nil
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
	d.cur = &item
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
	a.Description, err = d.free(w.Description, "alias.description", false)
	return a, err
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
	zone, err := d.stand(w.Zone, pseudo.Zone, "rule.zone")
	if err != nil {
		return nil, "", err
	}
	r := &model.Rule{Enabled: true, Zone: zone.Name, Log: w.Log}
	if r.DestZone, err = d.optStand(w.DestZone, pseudo.Zone, "rule.destZone"); err != nil {
		return nil, "", err
	}
	if r.Schedule, err = d.optStand(w.Schedule, pseudo.Sched, "rule.schedule"); err != nil {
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
	if r.Description, err = d.free(w.Description, "rule.description", false); err != nil {
		return nil, "", err
	}
	place, err := d.place(w.PlaceAfter, zone.Name, "rule.placeAfter")
	return r, place, err
}

func (d *decoder) forward(w *wireForward) (*model.PortForward, error) {
	zone, err := d.stand(w.Zone, pseudo.Zone, "portForward.zone")
	if err != nil {
		return nil, err
	}
	if !slices.Contains(fwdProtocols, model.Protocol(w.Protocol)) {
		return nil, fail(ReasonBadReply, "portForward.protocol")
	}
	f := &model.PortForward{Enabled: true, Zone: zone.Name, Protocol: model.Protocol(w.Protocol), Reflection: w.Reflection}
	if f.Ports, err = d.clearList(w.Ports, maxAddresses, "portForward.ports"); err != nil {
		return nil, err
	}
	if f.Target, err = d.single(w.Target, "portForward.target"); err != nil {
		return nil, err
	}
	if f.TargetPort, err = d.clear(w.TargetPort, "portForward.targetPort"); err != nil {
		return nil, err
	}
	f.Description, err = d.free(w.Description, "portForward.description", false)
	return f, err
}

func (d *decoder) outbound(w *wireOutbound) (*model.OutboundRule, error) {
	zone, err := d.stand(w.Zone, pseudo.Zone, "outboundRule.zone")
	if err != nil {
		return nil, err
	}
	o := &model.OutboundRule{Enabled: true, Zone: zone.Name, NoNAT: w.NoNAT}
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
	o.Description, err = d.free(w.Description, "outboundRule.description", false)
	return o, err
}

func (d *decoder) stand(s string, want pseudo.Kind, at string) (pseudo.Value, error) {
	s = strings.TrimSpace(s)
	if _, ok := pseudo.ParseToken(s); !ok {
		if hasToken(s) {
			return pseudo.Value{}, fail(ReasonBadReply, at)
		}
		return pseudo.Value{}, fail(ReasonUnknownStandin, at)
	}
	if d.m.Withheld(s) {
		return pseudo.Value{}, fail(ReasonBadReference, at)
	}
	v, err := d.m.Resolve(s, want)
	if err != nil {
		return v, fail(ReasonUnknownStandin, at)
	}
	return v, nil
}

func (d *decoder) optStand(s string, want pseudo.Kind, at string) (string, error) {
	if strings.TrimSpace(s) == "" {
		return "", nil
	}
	v, err := d.stand(s, want, at)
	return v.Name, err
}

func (d *decoder) aliasSlot(s, at string) (string, error) {
	s = strings.TrimSpace(s)
	if refRe.MatchString(s) {
		name, ok := d.names[s]
		if !ok {
			return "", fail(ReasonBadReference, at)
		}
		return name, nil
	}
	return d.optStand(s, pseudo.Alias, at)
}

// place maps placeAfter: a rule in another zone has no place in this zone's
// order. A rule whose id is "top" would read as the keyword, so it is refused.
func (d *decoder) place(s, zone, at string) (string, error) {
	switch s = strings.TrimSpace(s); s {
	case "", "bottom":
		return "", nil
	case "top":
		return "top", nil
	}
	v, err := d.stand(s, pseudo.Rule, at)
	if err != nil {
		return "", err
	}
	if v.Zone != zone || v.Name == "top" || v.Name == "bottom" {
		return "", fail(ReasonBadReference, at)
	}
	return v.Name, nil
}

func (d *decoder) addresses(list []string, limit int, urls bool, at string) ([]string, error) {
	if len(list) > limit {
		return nil, fail(ReasonBadReply, at)
	}
	var out []string
	for _, s := range list {
		got, err := d.address(s, pseudo.Address, urls, at)
		if err != nil {
			return nil, err
		}
		for _, g := range got {
			if !slices.Contains(out, g) {
				out = append(out, g)
			}
		}
	}
	return out, nil
}

// address maps one address slot: exactly one stand-in, or a literal that
// parses. A token is never looked for inside a longer value.
func (d *decoder) address(s string, want pseudo.Kind, urls bool, at string) ([]string, error) {
	s = strings.TrimSpace(s)
	if hasToken(s) {
		if _, ok := pseudo.ParseToken(s); !ok {
			return nil, fail(ReasonBadReply, at)
		}
		if d.m.Withheld(s) {
			return nil, fail(ReasonBadReference, at)
		}
		v, err := d.m.Resolve(s, want)
		if err != nil {
			return nil, fail(ReasonUnknownStandin, at)
		}
		if v.Kind != pseudo.Host {
			if v.Literal == "" {
				return nil, fail(ReasonBadReply, at)
			}
			if v.Kind == pseudo.Addr && len(v.Addrs) == 1 {
				d.own(v)
			}
			return []string{v.Literal}, nil
		}
		if len(v.Addrs) == 0 {
			return nil, fail(ReasonBadReply, at)
		}
		d.note(s)
		out := make([]string, len(v.Addrs))
		for i, a := range v.Addrs {
			out[i] = a.Unmap().String()
		}
		return out, nil
	}
	if !parsesAsLiteral(s, urls) {
		return nil, fail(ReasonBadReply, at)
	}
	if !slices.Contains(d.cur.Invented, s) {
		d.cur.Invented = append(d.cur.Invented, s)
	}
	return []string{s}, nil
}

func (d *decoder) note(host string) {
	if host != "" && !slices.Contains(d.cur.hosts, host) {
		d.cur.hosts = append(d.cur.hosts, host)
	}
}

func (d *decoder) own(v pseudo.Value) {
	if host := d.m.Owner(v.Token); host != "" {
		d.cur.owned = append(d.cur.owned, ownedAddr{host, v.Addrs[0]})
	}
}

func parsesAsLiteral(s string, urls bool) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	return urls && model.IsURLEntry(s) && utf8.RuneCountInString(s) <= maxText
}

// single maps a slot that takes one address. A host with several gives its
// first IPv4 address, else its first.
func (d *decoder) single(s, at string) (string, error) {
	list, err := d.address(s, pseudo.Host|pseudo.Addr, false, at)
	if err != nil {
		return "", err
	}
	pick := list[0]
	for _, a := range list {
		if p, err := netip.ParseAddr(a); err == nil && p.Unmap().Is4() {
			pick = a
			break
		}
	}
	if _, err := netip.ParseAddr(pick); err != nil {
		return "", fail(ReasonBadReply, at)
	}
	return pick, nil
}

func (d *decoder) clear(s, at string) (string, error) {
	if s = strings.TrimSpace(s); hasToken(s) || utf8.RuneCountInString(s) > maxText {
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

// free maps the stand-ins and NEW_k refs in free text to real names in one
// pass, so a name put in is never scanned again, then strips control
// characters and caps the length.
func (d *decoder) free(s, at string, multiline bool) (string, error) {
	var b strings.Builder
	done := 0
	for _, loc := range tokenSpans(s) {
		tok := s[loc[0]:loc[1]]
		shown := ""
		if strings.HasPrefix(tok, "NEW_") {
			name, ok := d.names[tok]
			if !ok {
				return "", fail(ReasonBadReference, at)
			}
			shown = name
		} else {
			var err error
			if shown, err = d.m.Text(tok); err != nil {
				return "", fail(ReasonUnknownStandin, at)
			}
		}
		b.WriteString(s[done:loc[0]])
		b.WriteString(shown)
		done = loc[1]
	}
	b.WriteString(s[done:])
	return tidy(b.String(), multiline), nil
}

func tidy(s string, multiline bool) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' && multiline:
			return r
		case r == '\n' || r == '\t':
			return ' '
		case unicode.IsControl(r), r == '\u200e', r == '\u200f',
			r >= '\u202a' && r <= '\u202e', r >= '\u2066' && r <= '\u2069':
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > maxText {
		s = string([]rune(s)[:maxText])
	}
	return s
}

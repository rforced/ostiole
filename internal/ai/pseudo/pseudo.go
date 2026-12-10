// Package pseudo replaces every identifying value in a router draft and in a
// user's question with a stand-in token before anything leaves the box, and
// maps a model's reply back.
package pseudo

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Source says where a Device came from.
type Source int

// The sources of a device: an admin sets Static and Override names, a client
// chooses its own Lease name.
const (
	Static Source = iota + 1
	Override
	Lease
)

// Kind is a stand-in kind. Kinds combine as a bit set in Resolve's want.
type Kind uint32

// The stand-in kinds, in token order.
const (
	Zone Kind = 1 << iota
	Iface
	Net
	Host
	Addr
	MAC
	DUID
	Alias
	Domain
	Name
	Sched
	GW
	Peer
	Rule
	Fwd
	ONat

	// Address is what an address slot takes.
	Address = Host | Net | Addr
)

// Device is one named client, built by the server. Name is a hostname, never a
// description. A Source that is neither Static nor Override is read as Lease.
type Device struct {
	Name   string
	Addrs  []netip.Addr
	MAC    string
	DUID   string
	Source Source
	// Iface is the interface the lease was served on, when known. A DUID joins
	// a host that holds its MAC only on the same link.
	Iface string
	// Seen is when a lease was last renewed. When set, the newest leases are
	// listed first once the host cap is reached; otherwise addresses decide.
	Seen time.Time
}

// Value is what a stand-in stands for.
type Value struct {
	Token string
	Kind  Kind
	// Name is the real name of a zone, interface, alias, schedule, gateway,
	// peer, domain, host or invented name; the id of a rule, forward or
	// outbound rule; the text of a MAC or DUID. A host with no name has none.
	Name string
	// Zone is the zone a Rule, Fwd or ONat belongs to.
	Zone string
	// Addrs holds a Host's static addresses, or the leased IPv4 addresses of
	// a host that has none, or the one address of an Addr.
	Addrs []netip.Addr
	// Prefix is set for a Net.
	Prefix netip.Prefix
	// Literal is the text for an address slot: an address, a prefix or a range.
	Literal string
	// Lease is true for a Host whose only name a client chose.
	Lease bool
}

// ErrUnknownStandin is returned for a token that is not in the map or is the
// wrong kind for its slot.
var ErrUnknownStandin = errors.New("unknown stand-in")

// Refusal is a question the scanner will not send. Its text is for the user.
type Refusal struct{ Msg string }

func (r *Refusal) Error() string { return r.Msg }

func refuse(format string, a ...any) error { return &Refusal{Msg: fmt.Sprintf(format, a...)} }

var (
	tokenRe = regexp.MustCompile(`^(ZONE|IFACE|NET|HOST|ADDR|MAC|DUID|ALIAS|DOMAIN|NAME|SCHED|GW|PEER|RULE|FWD|ONAT)_[1-9][0-9]{0,3}$`)
	// looseTokenRe finds token-shaped text in a reply: any digits, and next to
	// underscores, so a stand-in that is not in the map is refused rather than passed on.
	looseTokenRe = regexp.MustCompile(`(ZONE|IFACE|NET|HOST|ADDR|MAC|DUID|ALIAS|DOMAIN|NAME|SCHED|GW|PEER|RULE|FWD|ONAT)_[0-9]+`)
)

// ParseToken reports the kind of s when s is exactly one token.
func ParseToken(s string) (Kind, bool) {
	if !tokenRe.MatchString(s) {
		return 0, false
	}
	return kindByName[s[:indexUnderscore(s)]], true
}

func indexUnderscore(s string) int {
	for i := range s {
		if s[i] == '_' {
			return i
		}
	}
	return len(s)
}

// Resolve maps a token to its value when it is one of the kinds in want (0 means any).
func (m *Map) Resolve(token string, want Kind) (Value, error) {
	e := m.byTok[token]
	if e == nil || (want != 0 && e.kind&want == 0) {
		return Value{}, ErrUnknownStandin
	}
	return e.value(), nil
}

// Text maps every token in free text to its real name; NEW_k is left alone. A
// token-shaped word that is not in the map is an error.
func (m *Map) Text(s string) (string, error) {
	var b strings.Builder
	at := 0
	for _, loc := range looseTokenRe.FindAllStringIndex(s, -1) {
		if loc[0] > 0 && isASCIIAlnum(s[loc[0]-1]) {
			continue
		}
		e := m.byTok[s[loc[0]:loc[1]]]
		if e == nil {
			return "", ErrUnknownStandin
		}
		b.WriteString(s[at:loc[0]])
		b.WriteString(e.display())
		at = loc[1]
	}
	b.WriteString(s[at:])
	return b.String(), nil
}

func isASCIIAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// LeaseNamed reports whether a Host token carries only a name a client chose.
func (m *Map) LeaseNamed(token string) bool {
	e := m.byTok[token]
	return e != nil && e.kind == Host && e.admin == "" && e.lease != ""
}

// Owner returns the HOST stand-in an ADDR stand-in is the address of, or an
// empty string when it is no ADDR or belongs to no host.
func (m *Map) Owner(token string) string {
	e := m.byTok[token]
	if e == nil || e.kind != Addr || e.of == nil || e.of.kind != Host {
		return ""
	}
	return e.of.tok
}

// DeviceOver returns the stretches of the questions asked so far that a
// device's own name took in place of one or more admin names, as typed, sorted.
// A client's name holding an admin name is that device only when it is written
// whole with the client's own separators, as kids-tablet for a zone kids.
func (m *Map) DeviceOver() []string {
	out := make([]string, 0, len(m.deviceOver))
	for s := range m.deviceOver {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

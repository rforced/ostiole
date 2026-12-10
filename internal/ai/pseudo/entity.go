package pseudo

import (
	"net/netip"
	"strconv"
	"time"

	"ostiole/internal/model"
)

var kindOrder = []Kind{Zone, Iface, Net, Host, Addr, MAC, DUID, Alias, Domain, Name, Sched, GW, Peer, Rule, Fwd, ONat}

var kindNames = map[Kind]string{
	Zone: "ZONE", Iface: "IFACE", Net: "NET", Host: "HOST", Addr: "ADDR", MAC: "MAC", DUID: "DUID",
	Alias: "ALIAS", Domain: "DOMAIN", Name: "NAME", Sched: "SCHED", GW: "GW", Peer: "PEER",
	Rule: "RULE", Fwd: "FWD", ONat: "ONAT",
}

var kindByName = func() map[string]Kind {
	m := map[string]Kind{}
	for k, n := range kindNames {
		m[n] = k
	}
	return m
}()

const maxToken = 9999

type entity struct {
	kind Kind
	n    int
	tok  string
	name string // real name, id, or literal text

	kinds      []string
	external   bool
	ifType     string
	zone       *entity
	prefix     netip.Prefix
	addr       netip.Addr
	literal    string
	subnet     bool    // an interface or route network: what "is in" refers to
	in         *entity // the subnet a fresh literal sits in
	of         *entity // an Addr that is a host's address, or an interface's
	ofIface    bool
	source     Source
	admin      string
	lease      string
	leases     []string     // every name a client of this host chose
	addrs      []netip.Addr // static
	leaseAddrs []netip.Addr
	ifaces     []string // interfaces the host's leases were served on
	macs       []string
	duids      []string
	order      int // cap order: lower is listed first
	aliasType  model.AliasType
	entries    int
	members    []*entity
	ports      []string
	days       []string
	start, end string
	router     bool
	under      *entity
	parent     *entity
	ruleZone   string

	// local says a host's name is registered under the local and DHCP domains;
	// domains are the ones it is registered under.
	local bool
	// seen is when the host's newest lease was last renewed, when known.
	seen    time.Time
	domains map[string]bool

	touched bool // the question matched or minted it
	held    bool // a word of the question the allowlist withheld
}

func (e *entity) display() string {
	switch e.kind {
	case Host:
		switch {
		case e.admin != "":
			return e.admin
		case e.lease != "":
			return e.lease
		case len(e.addrs) > 0:
			return e.addrs[0].String()
		case len(e.leaseAddrs) > 0:
			return e.leaseAddrs[0].String()
		}
		return e.tok
	case Net:
		return e.prefix.String()
	case Addr:
		return e.literalText()
	}
	return e.name
}

func (e *entity) literalText() string {
	if e.literal != "" {
		return e.literal
	}
	return e.addr.String()
}

func (e *entity) value() Value {
	v := Value{Token: e.tok, Kind: e.kind, Name: e.name, Zone: e.ruleZone}
	switch e.kind {
	case Host:
		v.Name = e.admin
		if v.Name == "" {
			v.Name = e.lease
		}
		v.Lease = e.admin == "" && e.lease != ""
		v.Addrs = append([]netip.Addr(nil), e.addrs...)
		if len(v.Addrs) == 0 {
			for _, a := range e.leaseAddrs {
				if a.Unmap().Is4() {
					v.Addrs = append(v.Addrs, a)
				}
			}
		}
	case Net:
		v.Prefix = e.prefix
		v.Literal = e.prefix.String()
	case Addr:
		if e.literal == "" {
			v.Addrs = []netip.Addr{e.addr}
		}
		v.Literal = e.literalText()
	}
	return v
}

func (m *Map) mint(k Kind) *entity {
	m.count[k]++
	n := m.count[k]
	if n > maxToken {
		if !m.overflow {
			m.overflowKind = k
		}
		m.overflow = true
		return &entity{kind: k, tok: kindNames[k] + "_0"}
	}
	e := &entity{kind: k, n: n, tok: kindNames[k] + "_" + strconv.Itoa(n)}
	m.byTok[e.tok] = e
	m.ents = append(m.ents, e)
	return e
}

var kindLabels = map[Kind]string{
	Zone: "zones", Iface: "interfaces", Net: "networks", Host: "hosts", Addr: "addresses", MAC: "MAC addresses",
	DUID: "DHCP identifiers", Alias: "aliases", Domain: "domain names", Name: "names", Sched: "schedules",
	GW: "gateways", Peer: "peers", Rule: "rules", Fwd: "port forwards", ONat: "outbound NAT rules",
}

func (m *Map) overflowError() error {
	return refuse("This router has more than %d distinct %s, too many to hide in a question. Nothing was sent.",
		maxToken, kindLabels[m.overflowKind])
}

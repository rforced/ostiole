package model

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"ostiole/internal/timezone"
)

// DefaultWebPort is where the web UI listens unless told otherwise. It
// leaves 443 to the reverse proxy.
const DefaultWebPort = 9443

// DefaultSSHPort is where SSH listens unless told otherwise.
const DefaultSSHPort = 22

// StarterOptions parameterise Starter.
type StarterOptions struct {
	Hostname   string
	LAN        string // interface name, required
	LANAddress string // CIDR, e.g. 192.168.1.1/24
	WAN        string // interface name, optional
	// WebPort is where the web UI listens, which the anti-lockout rule
	// opens; zero means DefaultWebPort.
	WebPort uint16
	// SSHPort is where SSH listens, which the anti-lockout rule opens;
	// zero means DefaultSSHPort.
	SSHPort uint16
	// ManagementFromWAN turns the wan zone's anti-lockout on, for a router
	// administered over its public side. It is the same switch the zone
	// carries, so it is taken back the same way: untick anti-lockout on
	// the zone.
	ManagementFromWAN bool
	// Services turns on DHCP and DNS for the LAN with a pool derived from
	// LANAddress. DNS forwards to DNSUpstreams, or to Quad9 when there are
	// none.
	Services     bool
	DNSUpstreams []string
	// SSHPasswords allows a password at the SSH prompt. It starts as the
	// router has it, so writing a first configuration never changes how
	// the person writing it gets back in.
	SSHPasswords bool
	// WANSeed is the WAN as it is addressed now. Nil starts it on DHCP and
	// SLAAC.
	WANSeed *WANSeed
	// LANSeed is the LAN's shape as it is now. Nil starts it as a plain
	// link.
	LANSeed *LANSeed
}

// WANSeed is a router's WAN link as it is addressed now, with the lower
// virtual links networkd needs to make it, the gateways its default routes
// make and the families it has a default route in.
type WANSeed struct {
	Interface  Interface
	Supporting []Interface
	Gateways   []Gateway
	Routed     RoutedFamilies
}

// LANSeed is a router's LAN link as it is made now: a VLAN, bridge or bond,
// with the lower virtual links networkd needs to make it. Its addresses are
// the starter's to choose.
type LANSeed struct {
	Interface  Interface
	Supporting []Interface
}

// Starter returns a sane first configuration: a lan zone with anti-lockout
// and an allow-all rule, an external wan zone with DHCP, automatic outbound
// NAT, and management on the web UI's and SSH's ports. A WAN seeded with a
// static address in a family it has a default route in keeps that address
// and its gateway. With management from the WAN it also holds new connections
// to those ports to the connection flood limit. It is what `ostiole init`
// writes.
func Starter(o StarterOptions) *Config {
	web := o.WebPort
	if web == 0 {
		web = DefaultWebPort
	}
	ssh := o.SSHPort
	if ssh == 0 {
		ssh = DefaultSSHPort
	}
	cfg := &Config{
		Version: SchemaVersion,
		System: System{
			Hostname:   o.Hostname,
			Timezone:   timezone.Default,
			Management: Management{WebPort: web, SSHPort: ssh, SSHPasswords: o.SSHPasswords},
		},
		Zones: []Zone{
			{Name: "wan", Description: "Internet", External: true, AntiLockout: AntiLockout{Enabled: o.ManagementFromWAN}},
			{Name: "lan", Description: "Local network", AntiLockout: AntiLockout{Enabled: true}},
		},
		Rules: []Rule{
			{
				ID:          "allow-lan",
				Description: "Allow LAN to any",
				Enabled:     true,
				Zone:        "lan",
				Action:      ActionAccept,
				Protocol:    ProtocolAny,
			},
		},
		NAT: NAT{Outbound: OutboundNAT{Mode: OutboundAutomatic}},
	}
	var supporting []Interface
	if o.LAN != "" {
		lan := Interface{
			Name:    o.LAN,
			Zone:    "lan",
			Enabled: true,
			IPv4:    IPv4{Mode: AddrStatic, Address: o.LANAddress},
			IPv6:    IPv6{Mode: AddrNone},
		}
		if s := o.LANSeed; s != nil && s.Interface.Name == o.LAN {
			in := s.Interface
			lan.VLAN, lan.Bridge, lan.Bond, lan.MACAddress, lan.MTU = in.VLAN, in.Bridge, in.Bond, in.MACAddress, in.MTU
			supporting = append(supporting, s.Supporting...)
		}
		cfg.Interfaces = append(cfg.Interfaces, lan)
	}
	v6Only := false
	if o.WAN != "" {
		// Private sources are blocked from the start. A reply from a private
		// upstream still passes, as the block sits after the state check;
		// only unsolicited traffic from it stops. Management from the WAN
		// keeps them, since the block sits before the anti-lockout rule and
		// would lock out an operator on a private upstream network.
		wan := Interface{
			Name:         o.WAN,
			Zone:         "wan",
			Enabled:      true,
			IPv4:         IPv4{Mode: AddrDHCP},
			IPv6:         IPv6{Mode: AddrSLAAC},
			BlockPrivate: !o.ManagementFromWAN,
		}
		gateways := []Gateway{{Name: GatewayNameFor(o.WAN), Enabled: true, Interface: o.WAN}}
		if s := o.WANSeed; s != nil && s.Interface.Name == o.WAN {
			wan, gateways = seededWAN(wan, gateways, s)
			v4, v6 := s.routed()
			v6Only = v6 && !v4
			supporting = append(supporting, s.Supporting...)
		}
		cfg.Interfaces = append(cfg.Interfaces, wan)
		cfg.Gateways = append(cfg.Gateways, gateways...)
		if o.ManagementFromWAN {
			limit := DefaultSynFlood
			cfg.Protection.SynFlood = &limit
		}
	}
	cfg.Interfaces = withSupporting(cfg.Interfaces, supporting)
	if o.Services && o.LAN != "" {
		if start, end, ok := DefaultPool(o.LANAddress); ok {
			cfg.Services.DHCP = DHCPService{Enabled: true, Servers: []DHCPServer{{
				Interface: o.LAN, Enabled: true, RangeStart: start, RangeEnd: end, LeaseTime: DefaultLeaseTime,
			}}}
		}
		// Forwarded in the clear: DNS over TLS and DNSSEC need the clock
		// right, and the clock finds its time servers through DNS.
		upstreams := o.DNSUpstreams
		switch {
		case len(upstreams) > 0:
		case v6Only:
			upstreams = Quad9v6()
		default:
			upstreams = Quad9()
		}
		cfg.Services.DNS = DNSServer{Enabled: true, Upstreams: upstreams, Domain: "lan"}
		// Answering the LAN's time requests sends nothing off the router,
		// and a device that takes its time from here asks nobody outside.
		cfg.Services.NTP = NTP{Serve: true}
	}
	return cfg
}

// withSupporting adds the lower virtual links a seeded interface is made
// from, each once and none that is already there.
func withSupporting(ifaces, supporting []Interface) []Interface {
	for _, in := range supporting {
		if !slices.ContainsFunc(ifaces, func(have Interface) bool { return have.Name == in.Name }) {
			ifaces = append(ifaces, in)
		}
	}
	return ifaces
}

// seededWAN keeps of the seed what a static WAN would lose on DHCP and SLAAC:
// its shape, a static address with its gateway in a family the link has a
// default route in, and the MTU of a virtual link or one with a route. A
// static address with no route is not the way out, as with a container
// bridge, and starts on DHCP or SLAAC. A SLAAC host part is not kept, so the
// address stays RFC 7217's rather than one carrying the hardware address.
func seededWAN(wan Interface, gateways []Gateway, s *WANSeed) (Interface, []Gateway) {
	in := s.Interface
	wan.VLAN, wan.Bridge, wan.Bond, wan.MACAddress = in.VLAN, in.Bridge, in.Bond, in.MACAddress
	routed4, routed6 := s.routed()
	if routed4 || routed6 || wan.Kind() != KindPhysical {
		wan.MTU = in.MTU
	}
	if in.IPv4.Mode == AddrStatic && routed4 {
		wan.IPv4 = in.IPv4
	}
	if in.IPv6.Mode == AddrStatic && routed6 {
		wan.IPv6 = in.IPv6
	}
	// A WAN that is itself on a private network would cut itself off from
	// its own upstream by blocking private sources.
	if (wan.IPv4.Mode == AddrStatic && isPrivatePrefix(wan.IPv4.Address)) ||
		(wan.IPv6.Mode == AddrStatic && isPrivatePrefix(wan.IPv6.Address)) {
		wan.BlockPrivate = false
	}
	var kept []Gateway
	for _, g := range s.Gateways {
		a, err := netip.ParseAddr(g.Address)
		if err != nil || g.Interface != wan.Name {
			continue
		}
		if (a.Is4() && wan.IPv4.Mode == AddrStatic) || (a.Is6() && wan.IPv6.Mode == AddrStatic) {
			kept = append(kept, g)
		}
	}
	if len(kept) > 0 {
		gateways = kept
	}
	return wan, gateways
}

// routed says in which families the seeded link has both an address and a
// default route. A router advertisement can give a link a default route in a
// family it has no address in, which is no way out.
func (s *WANSeed) routed() (v4, v6 bool) {
	has := func(m AddrMode) bool { return m != "" && m != AddrNone }
	return s.Routed.IPv4 && has(s.Interface.IPv4.Mode), s.Routed.IPv6 && has(s.Interface.IPv6.Mode)
}

// RoutedFamilies says in which families a link has a default route.
type RoutedFamilies struct {
	IPv4, IPv6 bool
}

// SingleOptions parameterise StarterSingle.
type SingleOptions struct {
	Hostname string
	// Interface is the one link as it is addressed now. Its zone,
	// description and private-source block are set by StarterSingle.
	Interface Interface
	// Gateways are the link's default routes. With none, the address-less
	// gateway of a link that learns its route is added; a link that does
	// not is refused.
	Gateways []Gateway
	// WebPort is where the web UI listens; zero means DefaultWebPort.
	WebPort uint16
	// SSHPort is where SSH listens; zero means DefaultSSHPort.
	SSHPort uint16
	// SSHPasswords allows a password at the SSH prompt, as Starter's does.
	SSHPasswords bool
	// Routed says in which families the link has a default route, as the
	// seed saw them. Nil leaves it to the addressing: a family the link
	// learns a route for, or has a gateway in. That is a guess for a lease
	// that came without a router, which only the seed's reading settles.
	Routed *RoutedFamilies
	// DNSServers are where the router's own lookups go. Empty means Quad9
	// in a family the interface has a default route in.
	DNSServers []string
	// ManagementSources limits the web UI and SSH to these addresses or
	// networks. Empty means any address.
	ManagementSources []string
	// Supporting are the lower virtual links networkd needs to make the
	// interface: a bond under its VLAN, say.
	Supporting []Interface
}

// StarterSingle returns the first configuration of a router with one
// interface: one external wan zone with anti-lockout on, the link as it is,
// and nothing else. There is no lan, no rule and no DHCP, DNS or NTP
// service. Private sources are let through, as the web UI may be reached
// over a provider's private network, and new connections to the management
// ports are held to the connection flood limit.
func StarterSingle(o SingleOptions) (*Config, error) {
	in := o.Interface
	if in.Name == "" {
		return nil, errors.New("the interface has no name")
	}
	hasV4 := in.IPv4.Mode != "" && in.IPv4.Mode != AddrNone
	if !hasV4 && (in.IPv6.Mode == "" || in.IPv6.Mode == AddrNone) {
		return nil, fmt.Errorf("interface %s has no addressing in either family", in.Name)
	}
	web := o.WebPort
	if web == 0 {
		web = DefaultWebPort
	}
	ssh := o.SSHPort
	if ssh == 0 {
		ssh = DefaultSSHPort
	}
	in.Zone, in.Description, in.Enabled, in.BlockPrivate = "wan", "", true, false
	gateways := slices.Clone(o.Gateways)
	if len(gateways) == 0 {
		if !learnsGateway(in) {
			return nil, fmt.Errorf("interface %s has a static address and no gateway; give the one it is reached through", in.Name)
		}
		gateways = []Gateway{{Name: GatewayNameFor(in.Name), Enabled: true, Interface: in.Name}}
	}
	routed4, routed6 := routedFamilies(in, gateways)
	if o.Routed != nil {
		routed4, routed6 = o.Routed.IPv4, o.Routed.IPv6
	}
	servers := slices.Clone(o.DNSServers)
	switch {
	case len(servers) > 0:
	case routed4, !routed6 && hasV4:
		servers = Quad9()
	default:
		servers = Quad9v6()
	}
	limit := DefaultSynFlood
	return &Config{
		Version: SchemaVersion,
		System: System{
			Hostname:   o.Hostname,
			Timezone:   timezone.Default,
			Management: Management{WebPort: web, SSHPort: ssh, SSHPasswords: o.SSHPasswords},
			DNSServers: servers,
		},
		Zones: []Zone{{
			Name: "wan", Description: "Internet", External: true,
			AntiLockout: AntiLockout{Enabled: true, Sources: slices.Clone(o.ManagementSources)},
		}},
		Interfaces: withSupporting([]Interface{in}, o.Supporting),
		Gateways:   gateways,
		Protection: Protection{SynFlood: &limit},
		NAT:        NAT{Outbound: OutboundNAT{Mode: OutboundAutomatic}},
	}, nil
}

// routedFamilies says which families the interface has a default route in:
// those it learns one for, and those a gateway of it names an address in.
// An address in a family with no route is one the router's own lookups
// cannot go out by.
func routedFamilies(in Interface, gateways []Gateway) (v4, v6 bool) {
	v4, v6 = LearnsRoute(in.IPv4.Mode), LearnsRoute(in.IPv6.Mode)
	for _, g := range gateways {
		if g.Interface != in.Name {
			continue
		}
		if a, err := netip.ParseAddr(g.Address); err == nil {
			v4, v6 = v4 || a.Is4(), v6 || a.Is6()
		}
	}
	return v4, v6
}

// Quad9 is where a new router forwards the names it does not know. IPv4
// only, which every router can reach.
func Quad9() []string {
	return []string{"9.9.9.9", "149.112.112.112"}
}

// Quad9v6 is Quad9 over IPv6, for a router that has no IPv4 address.
func Quad9v6() []string {
	return []string{"2620:fe::fe", "2620:fe::9"}
}

// DefaultPool picks a DHCP range inside the interface's subnet: hosts 100
// to 199 when the subnet is a /24 or larger, else the upper half minus the
// last address. It fails for subnets too small to be useful.
func DefaultPool(cidr string) (start, end string, ok bool) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.Addr().Is4() || p.Bits() > 29 {
		return "", "", false
	}
	base := p.Masked().Addr().As4()
	size := uint32(1) << (32 - p.Bits())
	first := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	var lo, hi uint32
	if size >= 256 {
		lo, hi = first+100, first+199
	} else {
		lo, hi = first+size/2, first+size-2
	}
	self := p.Addr().As4()
	selfN := uint32(self[0])<<24 | uint32(self[1])<<16 | uint32(self[2])<<8 | uint32(self[3])
	if selfN >= lo && selfN <= hi {
		return "", "", false
	}
	toIP := func(n uint32) string {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], n)
		return netip.AddrFrom4(b).String()
	}
	return toIP(lo), toIP(hi), true
}

// GatewayNameFor is the name a gateway on an interface is given: gw_ and
// the interface's name in the letters a gateway name takes.
func GatewayNameFor(iface string) string {
	out := make([]rune, 0, len(iface))
	for _, r := range iface {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			out = append(out, r)
		case r >= 'A' && r <= 'Z':
			out = append(out, r+('a'-'A'))
		default:
			out = append(out, '_')
		}
	}
	if len(out) == 0 || out[0] < 'a' || out[0] > 'z' {
		return "gw_gw"
	}
	return "gw_" + string(out)
}

package model

import (
	"encoding/binary"
	"net/netip"

	"ostiole/internal/timezone"
)

// DefaultWebPort is where the web UI listens unless told otherwise. It
// leaves 443 to the reverse proxy.
const DefaultWebPort = 9443

// StarterOptions parameterise Starter.
type StarterOptions struct {
	Hostname   string
	LAN        string // interface name, required
	LANAddress string // CIDR, e.g. 192.168.1.1/24
	WAN        string // interface name, optional
	// WebPort is where the web UI listens, which the anti-lockout rule
	// opens; zero means DefaultWebPort.
	WebPort uint16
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
}

// Starter returns a sane first configuration: a lan zone with anti-lockout
// and an allow-all rule, an external wan zone with DHCP, automatic outbound
// NAT, and management on the web UI's port and 22. It is what `ostiole
// init` writes.
func Starter(o StarterOptions) *Config {
	web := o.WebPort
	if web == 0 {
		web = DefaultWebPort
	}
	cfg := &Config{
		Version: SchemaVersion,
		System: System{
			Hostname:   o.Hostname,
			Timezone:   timezone.Default,
			Management: Management{WebPort: web, SSHPort: 22, SSHPasswords: o.SSHPasswords},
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
	if o.LAN != "" {
		cfg.Interfaces = append(cfg.Interfaces, Interface{
			Name:    o.LAN,
			Zone:    "lan",
			Enabled: true,
			IPv4:    IPv4{Mode: AddrStatic, Address: o.LANAddress},
			IPv6:    IPv6{Mode: AddrNone},
		})
	}
	if o.WAN != "" {
		// Private sources are blocked from the start. A reply from a private
		// upstream still passes, as the block sits after the state check;
		// only unsolicited traffic from it stops. Management from the WAN
		// keeps them, since the block sits before the anti-lockout rule and
		// would lock out an operator on a private upstream network.
		cfg.Interfaces = append(cfg.Interfaces, Interface{
			Name:         o.WAN,
			Zone:         "wan",
			Enabled:      true,
			IPv4:         IPv4{Mode: AddrDHCP},
			IPv6:         IPv6{Mode: AddrSLAAC},
			BlockPrivate: !o.ManagementFromWAN,
		})
		cfg.Gateways = append(cfg.Gateways, Gateway{Name: GatewayNameFor(o.WAN), Enabled: true, Interface: o.WAN})
	}
	if o.Services && o.LAN != "" {
		if start, end, ok := DefaultPool(o.LANAddress); ok {
			cfg.Services.DHCP = DHCPService{Enabled: true, Servers: []DHCPServer{{
				Interface: o.LAN, Enabled: true, RangeStart: start, RangeEnd: end, LeaseTime: DefaultLeaseTime,
			}}}
		}
		// Forwarded in the clear: DNS over TLS and DNSSEC need the clock
		// right, and the clock finds its time servers through DNS.
		upstreams := o.DNSUpstreams
		if len(upstreams) == 0 {
			upstreams = Quad9()
		}
		cfg.Services.DNS = DNSServer{Enabled: true, Upstreams: upstreams, Domain: "lan"}
		// Answering the LAN's time requests sends nothing off the router,
		// and a device that takes its time from here asks nobody outside.
		cfg.Services.NTP = NTP{Serve: true}
	}
	return cfg
}

// Quad9 is where a new router forwards the names it does not know. IPv4
// only, which every router can reach.
func Quad9() []string {
	return []string{"9.9.9.9", "149.112.112.112"}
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

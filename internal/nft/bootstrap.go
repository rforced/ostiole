package nft

import (
	"fmt"
	"slices"
	"strings"

	"ostiole/internal/model"
)

// Bootstrap renders the ruleset a router runs between being installed
// and its first confirmed apply. The installer retires the old firewall
// as part of installing, and a router should never be without one, so
// this goes into the kernel first: it keeps the session the install is
// driven from and the ports the wizard is reached on, and nothing else.
//
// Input accepts what an unconfigured router has to accept — its own
// loopback, the replies to what it started, ICMP errors and neighbour
// discovery, DHCPv6 replies from the link, and the management ports from
// anywhere, since the wizard has not yet said which side is inside — and
// drops the rest. Nothing is forwarded: a firewall that does not know its
// zones yet has no business passing traffic between them. It is the same
// table the real ruleset uses, so the first apply replaces it atomically.
func Bootstrap(ports []uint16) string {
	return minimal("# Bootstrap ruleset written by the installer; the first apply replaces it.",
		"bootstrap", ports, nil)
}

// Fallback renders what goes into the kernel when the saved ruleset will
// not, so a router never runs without a firewall. It accepts what
// Bootstrap accepts and forwards nothing. With a configuration, the
// management ports are the ones it names, open on the interfaces of each
// anti-lockout zone to the sources that zone limits them to, and only the
// zones that are not external also answer DHCP, so a client can get an
// address to reach the UI from. Without one, or with no anti-lockout zone
// that has an interface, the ports are open from any address on every
// interface, as on a router that was just installed. That is acceptable
// only because the setup code and sshd's own authentication stand in front
// of it.
func Fallback(cfg *model.Config, ports []uint16) string {
	var zones []lockZone
	if cfg != nil {
		m := cfg.System.Management
		if m.WebPort != 0 || m.SSHPort != 0 {
			ports = []uint16{m.WebPort, m.SSHPort}
		}
		for _, z := range cfg.Zones {
			if !z.AntiLockout.Enabled {
				continue
			}
			if ifs := cfg.ZoneInterfaces(z.Name); len(ifs) > 0 {
				zones = append(zones, lockZone{ifaces: ifs, sources: z.AntiLockout.Sources, external: z.External})
			}
		}
	}
	return minimal("# Fallback ruleset: the saved one did not load. The next apply replaces it.",
		"fallback", ports, zones)
}

// lockZone is one anti-lockout zone as minimal writes it: where its
// management comes in, from which sources, and whether it faces the
// internet.
type lockZone struct {
	ifaces   []string
	sources  []string
	external bool
}

// minimal renders the input-only table Bootstrap and Fallback share. With
// zones, management is accepted on each one's interfaces from its own
// sources, and DHCP on those that are not external.
func minimal(title, tag string, ports []uint16, zones []lockZone) string {
	seen := map[uint16]bool{}
	var list []string
	for _, p := range ports {
		if p != 0 && !seen[p] {
			seen[p] = true
			list = append(list, fmt.Sprint(p))
		}
	}
	var accepts []string
	var dhcp []string
	if len(zones) == 0 {
		zones = []lockZone{{}}
	}
	for _, z := range zones {
		from := ""
		if len(z.ifaces) > 0 {
			from = "iifname " + ifnameSet(z.ifaces) + " "
		}
		if !z.external && len(z.ifaces) > 0 {
			dhcp = append(dhcp, z.ifaces...)
		}
		if len(z.sources) == 0 {
			accepts = append(accepts, from)
			continue
		}
		v4, v6 := collapseFamilies(z.sources)
		if len(v4) > 0 {
			accepts = append(accepts, from+"ip saddr "+setOrSingle(v4)+" ")
		}
		if len(v6) > 0 {
			accepts = append(accepts, from+"ip6 saddr "+setOrSingle(v6)+" ")
		}
	}
	var b strings.Builder
	b.WriteString(Header + "\n")
	b.WriteString(title + "\n")
	b.WriteString("table " + Table + "\n")
	b.WriteString("delete table " + Table + "\n")
	b.WriteString("table " + Table + " {\n")
	// The management ports may be open to anyone here, so the raw drops
	// are too, whatever a configuration would say about them.
	b.WriteString("\tchain " + RawChain + " {\n")
	b.WriteString("\t\ttype filter hook prerouting priority raw; policy accept;\n")
	for _, d := range slices.Concat(rawFixed, rawOptions) {
		for _, match := range d.matches {
			b.WriteString("\t\t" + match + " drop comment \"" + tag + ":" + d.kind + "\"\n")
		}
	}
	b.WriteString("\t}\n")
	b.WriteString("\tchain input {\n")
	b.WriteString("\t\ttype filter hook input priority filter; policy drop;\n")
	b.WriteString("\t\tiif \"lo\" accept\n")
	b.WriteString("\t\tct state invalid drop\n")
	b.WriteString("\t\tct state established,related accept\n")
	b.WriteString("\t\ticmp type " + icmpErrors + " accept comment \"" + tag + ":icmp\"\n")
	b.WriteString("\t\ticmpv6 type " + icmpv6Needed + " accept comment \"" + tag + ":icmpv6\"\n")
	b.WriteString("\t\tip6 saddr fe80::/10 ip6 daddr fe80::/10 udp sport 547 udp dport 546 accept comment \"" + tag + ":dhcpv6-client\"\n")
	if len(list) > 0 {
		for _, from := range accepts {
			b.WriteString("\t\t" + from + "tcp dport " + setOrSingle(list) + " accept comment \"" + tag + ":management\"\n")
		}
	}
	if len(dhcp) > 0 {
		b.WriteString("\t\tiifname " + ifnameSet(dhcp) + " udp dport { 67, 547 } accept comment \"" + tag + ":dhcp\"\n")
	}
	b.WriteString("\t}\n")
	b.WriteString("\tchain forward {\n")
	b.WriteString("\t\ttype filter hook forward priority filter; policy drop;\n")
	b.WriteString("\t}\n")
	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority filter; policy accept;\n")
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

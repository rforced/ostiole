package explain

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"time"

	"ostiole/internal/ai/propose"
	"ostiole/internal/fwlog"
	"ostiole/internal/model"
)

// logFactNow is always attached to a log-entry explanation because the subject
// is built from the configuration running now, not a snapshot from when the
// packet arrived.
const logFactNow = "Explained against the rules as they are now. They may have changed since this packet."

var (
	cgnatPrefix      = netip.MustParsePrefix("100.64.0.0/10")
	limitedBroadcast = netip.MustParseAddr("255.255.255.255")
)

// logEntryView is one firewall log entry as the Log page shows it, without the
// raw nft log prefix, length or sequence number.
type logEntryView struct {
	Time     string `json:"time,omitempty"`
	Kind     string `json:"kind"`
	Action   string `json:"action"`
	RuleID   string `json:"ruleId,omitempty"`
	Zone     string `json:"zone,omitempty"`
	In       string `json:"in,omitempty"`
	Out      string `json:"out,omitempty"`
	Family   string `json:"family"`
	Proto    string `json:"proto,omitempty"`
	Src      string `json:"src,omitempty"`
	Dst      string `json:"dst,omitempty"`
	SrcPort  uint16 `json:"srcPort,omitempty"`
	DstPort  uint16 `json:"dstPort,omitempty"`
	ICMPType *uint8 `json:"icmpType,omitempty"`
	TCPFlags string `json:"tcpFlags,omitempty"`
}

// logAddrView holds the worked-out context for one address of the packet: its
// scope, any matching device row from the view, and address-alias membership
// ("in" or "unknown").
type logAddrView struct {
	Scope   string              `json:"scope"`
	Device  *propose.DeviceView `json:"device,omitempty"`
	Aliases map[string]string   `json:"aliases,omitempty"`
}

type logSubject struct {
	Entry       logEntryView      `json:"entry"`
	Zone        string            `json:"zone,omitempty"`
	OutNote     string            `json:"outNote,omitempty"`
	LocalTime   string            `json:"localTime,omitempty"`
	Source      *logAddrView      `json:"source,omitempty"`
	Destination *logAddrView      `json:"destination,omitempty"`
	MatchedRule *propose.RuleView `json:"matchedRule,omitempty"`
	RuleNote    string            `json:"ruleNote,omitempty"`
	Expected    *logExpected      `json:"expected,omitempty"`
	LeftOut     map[string]int    `json:"left out,omitempty"`
}

type logExpected struct {
	Reason string `json:"reason"`
}

// fact is the fixed sentence of a routine block, shown beside the
// explanation.
func (e *logExpected) fact() string {
	return "Ostiole counts this as a routine block: " + e.Reason + "."
}

// expectedLogBlock marks the blocks Ostiole counts as routine, so the model
// leaves its suggestions empty. Drops and refusals on an internal zone and
// reverse-path drops are left out: they often point at a missing route or a
// tight limit.
func expectedLogBlock(entry fwlog.Entry, cfg *model.Config, zone string) *logExpected {
	external := false
	if cfg != nil && zone != "" {
		if z, ok := cfg.Zone(zone); ok {
			external = z.External
		}
	}
	reason := ""
	switch entry.Kind {
	case "default-drop", "zone-drop":
		if external {
			reason = "unsolicited traffic on an external zone dropped by the default policy"
		}
	case "protect-scanner", "protect-synflood", "protect-icmpflood":
		if external {
			reason = "traffic on an external zone dropped by scan or flood protection"
		}
	case "block-impossible", "block-tcp-flags", "block-ip-options", "block-routing-header", "block-hop-by-hop":
		reason = "malformed packet dropped by packet hardening"
	case "block-private", "block-bogons":
		reason = "private, loopback or bogon source dropped by interface filtering"
	}
	if reason == "" {
		return nil
	}
	return &logExpected{Reason: reason}
}

func logZone(entry fwlog.Entry, cfg *model.Config) string {
	if entry.Zone != "" || entry.InIface == "" || cfg == nil {
		return entry.Zone
	}
	if in, ok := cfg.Interface(entry.InIface); ok && in.Enabled && in.Zone != "" {
		return in.Zone
	}
	return ""
}

// LogChecks returns Ostiole's plain-code check sentences for a blocked firewall log entry.
func LogChecks(e fwlog.Entry, cfg *model.Config) []string {
	if expected := expectedLogBlock(e, cfg, logZone(e, cfg)); expected != nil {
		return []string{expected.fact()}
	}
	return nil
}

// Log builds the subject of one blocked firewall log entry against the running
// configuration, its view and the router's live interface prefixes. When
// overCap is true (the context text is still over propose.MaxContext after
// every cut), it sends the entry alone.
func Log(entry fwlog.Entry, cfg *model.Config, v propose.ContextView, live []netip.Prefix, overCap bool) Subject {
	ruleID := ""
	if entry.Kind != "proxy" {
		ruleID = propose.Clean(entry.RuleID, false)
	}
	ev := logEntryView{
		Kind:     propose.Clean(entry.Kind, false),
		Action:   propose.Clean(entry.Action, false),
		RuleID:   ruleID,
		Zone:     propose.Clean(entry.Zone, false),
		In:       propose.Clean(entry.InIface, false),
		Out:      propose.Clean(entry.OutIface, false),
		Family:   propose.Clean(entry.Family, false),
		Proto:    propose.Clean(entry.Proto, false),
		Src:      propose.Clean(entry.Src, false),
		Dst:      propose.Clean(entry.Dst, false),
		SrcPort:  entry.SrcPort,
		DstPort:  entry.DstPort,
		ICMPType: entry.ICMPType,
		TCPFlags: propose.Clean(entry.TCPFlags, false),
	}
	if !entry.Time.IsZero() {
		ev.Time = entry.Time.UTC().Format(time.RFC3339)
	}
	zone := logZone(entry, cfg)
	expected := expectedLogBlock(entry, cfg, zone)
	if overCap {
		facts := []string{logFactNow}
		var checks []string
		if expected != nil {
			checks = []string{expected.fact()}
			facts = append(facts, checks...)
		}
		return Subject{
			Text:      compact(logSubject{Entry: ev, Expected: expected}),
			Truncated: true,
			Facts:     facts,
			Checks:    checks,
		}
	}

	sub := logSubject{Entry: ev, Expected: expected}
	sub.Zone = propose.Clean(zone, false)
	if entry.OutIface == "" {
		sub.OutNote = "to the router itself, or not yet routed"
	}
	if !entry.Time.IsZero() {
		loc := time.UTC
		if cfg != nil {
			loc = cfg.System.Location()
		}
		sub.LocalTime = entry.Time.In(loc).Format("Monday 15:04:05 MST (2006-01-02)")
	}

	routerIPs, broadcasts := routerAddrsAndBroadcasts(cfg, live)
	left := map[string]int{}
	cut := false
	unparsed := 0
	seenDev := map[int]bool{}

	sub.Source = buildLogAddr(entry.Src, "source", cfg, v.Devices, routerIPs, broadcasts, left, &cut, &unparsed, seenDev)
	sub.Destination = buildLogAddr(entry.Dst, "destination", cfg, v.Devices, routerIPs, broadcasts, left, &cut, &unparsed, seenDev)

	switch entry.Kind {
	case "rule":
		found := false
		for _, r := range v.Rules {
			if r.ID != "" && r.ID == entry.RuleID {
				capped, rl := capLists(r)
				sub.MatchedRule = &capped
				for k, n := range rl {
					left["matchedRule."+k] += n
					cut = true
				}
				unparsed += r.Unparsed
				found = true
				break
			}
		}
		if !found {
			sub.RuleNote = "the rule that matched is no longer in the configuration"
		}
	case "proxy":
		sub.RuleNote = "matched a reverse proxy access rule; its entries are not sent"
	}

	if len(left) > 0 {
		sub.LeftOut = left
	}
	facts := []string{logFactNow}
	if unparsed > 0 {
		facts = append(facts, unreadFact(unparsed))
	}
	var checks []string
	if expected != nil {
		checks = []string{expected.fact()}
		facts = append(facts, checks...)
	}
	return Subject{Text: compact(sub), Truncated: cut, Facts: facts, Checks: checks}
}

func routerAddrsAndBroadcasts(cfg *model.Config, live []netip.Prefix) (routerIPs, broadcasts map[netip.Addr]bool) {
	routerIPs = make(map[netip.Addr]bool, len(live))
	broadcasts = map[netip.Addr]bool{}
	add := func(p netip.Prefix) {
		if !p.IsValid() || p.Addr().Zone() != "" {
			return
		}
		routerIPs[p.Addr().Unmap()] = true
		if b, ok := directedBroadcast(p); ok {
			broadcasts[b] = true
		}
	}
	for _, p := range live {
		add(p)
	}
	if cfg == nil {
		return routerIPs, broadcasts
	}
	for _, in := range cfg.Interfaces {
		if !in.Enabled {
			continue
		}
		for _, raw := range []string{in.IPv4.Address, in.IPv6.Address} {
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				add(p)
			}
		}
	}
	return routerIPs, broadcasts
}

// directedBroadcast returns the subnet broadcast address for an IPv4 prefix
// with a broadcast host (lengths 1..30; /31 is point-to-point and /32 is a
// single host).
func directedBroadcast(p netip.Prefix) (netip.Addr, bool) {
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() <= 0 || p.Bits() > 30 {
		return netip.Addr{}, false
	}
	b := p.Masked().Addr().As4()
	host := ^uint32(0) >> p.Bits()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|host)
	return netip.AddrFrom4(b), true
}

func addrScope(ip netip.Addr, routerIPs, broadcasts map[netip.Addr]bool) string {
	switch {
	case ip.Is4In6():
		return "ipv4-mapped"
	case ip.IsUnspecified():
		return "unspecified"
	case ip == limitedBroadcast || broadcasts[ip]:
		return "broadcast"
	case ip.IsMulticast():
		return "multicast"
	case ip.IsLoopback():
		return "loopback"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	case routerIPs[ip]:
		return "this router"
	case cgnatPrefix.Contains(ip):
		return "shared"
	case ip.IsPrivate():
		return "private"
	default:
		return "public"
	}
}

func buildLogAddr(
	raw, side string,
	cfg *model.Config,
	devices []propose.DeviceView,
	routerIPs, broadcasts map[netip.Addr]bool,
	left map[string]int,
	cut *bool,
	unparsed *int,
	seenDev map[int]bool,
) *logAddrView {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || ip.Zone() != "" {
		return nil
	}
	if ip.Is4In6() {
		return &logAddrView{Scope: "ipv4-mapped"}
	}
	av := &logAddrView{Scope: addrScope(ip, routerIPs, broadcasts)}

	for i, d := range devices {
		if deviceHasIP(d, ip) {
			capped, dl := capLists(d)
			av.Device = &capped
			for k, n := range dl {
				left[side+".device."+k] += n
				*cut = true
			}
			if !seenDev[i] {
				seenDev[i] = true
				*unparsed += d.Unparsed
			}
			break
		}
	}

	if cfg != nil {
		var inAliases, unknownAliases []string
		for _, a := range cfg.Aliases {
			switch a.Type {
			case model.AliasGeoIP, model.AliasASN:
				unknownAliases = append(unknownAliases, a.Name)
			case model.AliasHosts:
				matched, hasURL := false, false
				for _, e := range a.Entries {
					if model.IsURLEntry(e) {
						hasURL = true
						continue
					}
					if p, err := model.ParseAddress(e); err == nil && p.Contains(ip) {
						matched = true
					}
				}
				if matched {
					inAliases = append(inAliases, a.Name)
				} else if hasURL {
					unknownAliases = append(unknownAliases, a.Name)
				}
			}
		}
		total := len(inAliases) + len(unknownAliases)
		if total > 0 {
			av.Aliases = make(map[string]string, min(total, maxListValues))
			added := 0
			for _, name := range inAliases {
				if added == maxListValues {
					break
				}
				av.Aliases[propose.Clean(name, false)] = "in"
				added++
			}
			for _, name := range unknownAliases {
				if added == maxListValues {
					break
				}
				av.Aliases[propose.Clean(name, false)] = "unknown"
				added++
			}
			if overflow := total - added; overflow > 0 {
				left[side+".aliases"] += overflow
				*cut = true
			}
		}
	}

	return av
}

func deviceHasIP(d propose.DeviceView, ip netip.Addr) bool {
	for _, raw := range d.Addresses {
		if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && a.Zone() == "" && a.Unmap() == ip {
			return true
		}
	}
	return false
}

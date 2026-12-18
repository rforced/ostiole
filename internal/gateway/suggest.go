package gateway

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
)

const (
	suggestMinTTL       = 2
	suggestMaxTTL       = 4
	suggestVerifyCount  = 2
	suggestVerifyGap    = 200 * time.Millisecond
	suggestProbeTimeout = time.Second

	defaultSuggestTargetV4 = "192.0.2.1"
	defaultSuggestTargetV6 = "2001:db8::1"
)

var (
	cgnatPrefix   = netip.MustParsePrefix("100.64.0.0/10")
	ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

// SuggestOptions parameterises on-demand nearby-hop discovery for a gateway.
type SuggestOptions struct {
	Interface      string
	GatewayAddress string
	Family         string
	Target         string
	Timeout        time.Duration
}

// SuggestedHop is the closest verified router hop offered as a monitor address.
type SuggestedHop struct {
	Address string  `json:"address"`
	TTL     int     `json:"ttl"`
	RTTMS   float64 `json:"rttMs"`
}

// TraceHop records one hop discovered during monitor-address suggestion.
type TraceHop struct {
	TTL        int     `json:"ttl"`
	Address    string  `json:"address"`
	TraceRTTMS float64 `json:"traceRttMs"`
	EchoOK     bool    `json:"echoOk"`
	RTTMS      float64 `json:"rttMs"`
	SkipReason string  `json:"skipReason,omitempty"`
}

// MonitorSuggestion holds the outcome of on-demand nearby-hop discovery.
type MonitorSuggestion struct {
	Interface string        `json:"interface"`
	Family    string        `json:"family"`
	Target    string        `json:"target"`
	Suggested *SuggestedHop `json:"suggested,omitempty"`
	Hops      []TraceHop    `json:"hops"`
	Note      string        `json:"note"`
}

// DefaultSuggestTarget chooses the default probe destination for family: the
// first eligible DNS upstream from cfg, or the RFC 5737/3849 fallback.
func DefaultSuggestTarget(cfg *model.Config, family string) string {
	return defaultSuggestTarget(cfg, family, liveHostPrefixes())
}

func defaultSuggestTarget(cfg *model.Config, family string, hostPrefixes []netip.Prefix) string {
	fallback := defaultSuggestTargetV4
	if family == FamilyIPv6 {
		fallback = defaultSuggestTargetV6
	}
	if cfg == nil {
		return fallback
	}
	var candidates []string
	switch cfg.Services.DNS.Resolver {
	case model.ResolverTLS:
		for _, u := range cfg.Services.DNS.TLSUpstreams {
			candidates = append(candidates, u.Address)
		}
	case model.ResolverRecursive:
		return fallback
	default:
		candidates = cfg.DNSForwarders()
	}
	prefixes := append(configPrefixes(cfg), hostPrefixes...)
	for _, raw := range candidates {
		a, err := parseCleanIP(raw)
		if err != nil {
			continue
		}
		if validateSuggestTargetAddr(a, family, prefixes) != nil {
			continue
		}
		if a.IsPrivate() || (a.Is4() && cgnatPrefix.Contains(a)) {
			continue
		}
		if inAnyPrefix(a, prefixes) {
			continue
		}
		return a.String()
	}
	return fallback
}

// ValidateSuggestTarget checks that target is a literal IP in family that is
// safe to probe and not owned by this router.
func ValidateSuggestTarget(target, family string) error {
	a, err := parseCleanIP(target)
	if err != nil {
		return fmt.Errorf("invalid target address %q: %w", target, err)
	}
	return validateSuggestTargetAddr(a, family, liveHostPrefixes())
}

func parseCleanIP(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, errors.New("address is required")
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, errors.New("not a literal IP address")
	}
	if a.Zone() != "" {
		return netip.Addr{}, errors.New("zone is not allowed")
	}
	if a.Is4In6() {
		return netip.Addr{}, errors.New("IPv4-mapped IPv6 address is not allowed")
	}
	return a, nil
}

func validateSuggestTargetAddr(a netip.Addr, family string, prefixes []netip.Prefix) error {
	switch family {
	case FamilyIPv4:
		if !a.Is4() {
			return fmt.Errorf("invalid target address %s: family does not match %s", a, family)
		}
	case FamilyIPv6:
		if !a.Is6() {
			return fmt.Errorf("invalid target address %s: family does not match %s", a, family)
		}
	default:
		return fmt.Errorf("invalid family %q", family)
	}
	if isUnusableAddr(a) || isConnectedBroadcast(a, prefixes) {
		return fmt.Errorf("invalid target address %s: address cannot be probed", a)
	}
	if slices.Contains(prefixesToAddrs(prefixes), a) {
		return fmt.Errorf("invalid target address %s: address belongs to this router", a)
	}
	return nil
}

func isConnectedBroadcast(a netip.Addr, prefixes []netip.Prefix) bool {
	if !a.Is4() {
		return false
	}
	for _, p := range prefixes {
		if !p.Addr().Is4() || p.Bits() <= 0 || p.Bits() >= 31 {
			continue
		}
		b := p.Masked().Addr().As4()
		mask := ^uint32(0) >> uint(p.Bits())
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], binary.BigEndian.Uint32(b[:])|mask)
		if a == netip.AddrFrom4(out) {
			return true
		}
	}
	return false
}

func isUnusableAddr(a netip.Addr) bool {
	return !a.IsValid() || a.Zone() != "" || a.Is4In6() ||
		a.IsLoopback() || a.IsUnspecified() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a == ipv4Broadcast
}

func usableHop(peer netip.Addr, family string, gwAddr, target netip.Addr, localIPs []netip.Addr) (bool, string) {
	if !peer.IsValid() || peer.Zone() != "" || peer.Is4In6() {
		return false, "unusable address"
	}
	if (family == FamilyIPv4 && !peer.Is4()) || (family == FamilyIPv6 && !peer.Is6()) {
		return false, "wrong family"
	}
	if isUnusableAddr(peer) {
		return false, "unusable address"
	}
	if gwAddr.IsValid() && peer == gwAddr {
		return false, "gateway address"
	}
	if target.IsValid() && peer == target {
		return false, "probe target"
	}
	if slices.Contains(localIPs, peer) {
		return false, "router address"
	}
	return true, ""
}

// SuggestMonitor sends bounded TTL 2..4 ICMP echo probes out of opts.Interface
// and verifies the closest responding router hop with two ICMP echoes.
func SuggestMonitor(ctx context.Context, opts SuggestOptions) (*MonitorSuggestion, error) {
	iface := strings.TrimSpace(opts.Interface)
	if iface == "" || iface == "lo" {
		return nil, fmt.Errorf("invalid interface %q", opts.Interface)
	}
	if opts.Family != FamilyIPv4 && opts.Family != FamilyIPv6 {
		return nil, fmt.Errorf("invalid family %q", opts.Family)
	}
	targetAddr, err := parseCleanIP(opts.Target)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", opts.Target, err)
	}
	hostPrefixes := liveHostPrefixes()
	localIPs := prefixesToAddrs(hostPrefixes)
	if err := validateSuggestTargetAddr(targetAddr, opts.Family, hostPrefixes); err != nil {
		return nil, err
	}
	var gwAddr netip.Addr
	if s := strings.TrimSpace(opts.GatewayAddress); s != "" {
		a, err := parseCleanIP(s)
		if err != nil {
			return nil, fmt.Errorf("invalid gateway address %q: %w", opts.GatewayAddress, err)
		}
		gwAddr = a
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = suggestProbeTimeout
	}
	res := &MonitorSuggestion{
		Interface: iface,
		Family:    opts.Family,
		Target:    targetAddr.String(),
		Hops:      []TraceHop{},
	}

	// Pre-check the kernel routing table so IPv4 with SO_BINDTODEVICE does not
	// treat an unrouted target as on-link and broadcast ARP on the WAN.
	hasRoute, err := hasGatewayRoute(iface, opts.Family, targetAddr)
	if err != nil {
		return nil, err
	}
	if !hasRoute {
		res.Note = fmt.Sprintf("No route out of %s for %s; apply the interface and gateway first.", iface, opts.Family)
		return res, nil
	}
	if ctx.Err() != nil {
		res.Note = "Timed out before a nearby hop answered."
		return res, nil
	}

	v4 := opts.Family == FamilyIPv4
	network := "ip4:icmp"
	var echoType icmp.Type = ipv4.ICMPTypeEcho
	if !v4 {
		network = "ip6:ipv6-icmp"
		echoType = ipv6.ICMPTypeEchoRequest
	}
	var lc net.ListenConfig
	conn, err := lc.ListenPacket(ctx, network, listenAddress(v4))
	if err != nil {
		return nil, fmt.Errorf("icmp socket: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := bindDevice(conn, iface); err != nil {
		return nil, err
	}

	traceID, err := randomICMPID(0)
	if err != nil {
		return nil, err
	}
	verifyID, err := randomICMPID(traceID)
	if err != nil {
		return nil, err
	}
	verifier := &ICMPProber{ID: verifyID}

	seen := map[netip.Addr]bool{}
	reachedTarget := false
	filtered := false

	for ttl := suggestMinTTL; ttl <= suggestMaxTTL; ttl++ {
		if ctx.Err() != nil {
			res.Note = "Timed out before a nearby hop answered."
			return res, nil
		}
		if err := setSuggestTTL(conn, ttl, v4); err != nil {
			return nil, err
		}
		kind, peer, traceRTT, err := sendSuggestProbe(ctx, conn, targetAddr, echoType, traceID, ttl, timeout, v4)
		if err != nil {
			if ctx.Err() != nil {
				res.Note = "Timed out before a nearby hop answered."
				return res, nil
			}
			if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
				res.Note = fmt.Sprintf("No route out of %s for %s; apply the interface and gateway first.", iface, opts.Family)
				return res, nil
			}
			return nil, err
		}
		if kind == hopReplyIgnore {
			continue
		}
		if kind == hopReplyReachedTarget {
			reachedTarget = true
			break
		}
		stopAfter := kind == hopReplyDstUnreach
		if stopAfter {
			filtered = true
		}

		hop := TraceHop{TTL: ttl, Address: peer.String(), TraceRTTMS: traceRTT}
		if ok, reason := usableHop(peer, opts.Family, gwAddr, targetAddr, localIPs); !ok {
			hop.SkipReason = reason
			res.Hops = append(res.Hops, hop)
			if stopAfter {
				break
			}
			continue
		}
		if seen[peer] {
			hop.SkipReason = "duplicate hop"
			res.Hops = append(res.Hops, hop)
			if stopAfter {
				break
			}
			continue
		}
		seen[peer] = true

		echoOK, avgRTT, timedOut := verifySuggestHop(ctx, verifier, peer.String(), iface, timeout)
		hop.EchoOK = echoOK
		hop.RTTMS = avgRTT
		res.Hops = append(res.Hops, hop)
		if echoOK {
			res.Suggested = &SuggestedHop{Address: peer.String(), TTL: ttl, RTTMS: avgRTT}
			res.Note = fmt.Sprintf("Provider router at hop %d; it may rate-limit ping or change over time.", ttl)
			return res, nil
		}
		if timedOut {
			res.Note = "Timed out before a nearby hop answered."
			return res, nil
		}
		if stopAfter {
			break
		}
	}

	res.Note = suggestMissingNote(res.Target, res.Hops, reachedTarget, filtered)
	return res, nil
}

type hopReplyKind int

const (
	hopReplyIgnore hopReplyKind = iota
	hopReplyTimeExceeded
	hopReplyDstUnreach
	hopReplyReachedTarget
)

func classifyReply(msg *icmp.Message, peer, target netip.Addr, id, ttl int, v4 bool) hopReplyKind {
	switch b := msg.Body.(type) {
	case *icmp.TimeExceeded:
		if matchesQuotedEcho(b.Data, id, ttl, v4) {
			return hopReplyTimeExceeded
		}
	case *icmp.DstUnreach:
		if matchesQuotedEcho(b.Data, id, ttl, v4) {
			return hopReplyDstUnreach
		}
	case *icmp.Echo:
		if (msg.Type == ipv4.ICMPTypeEchoReply || msg.Type == ipv6.ICMPTypeEchoReply) &&
			b.ID == id && b.Seq == ttl && peer.IsValid() && peer == target {
			return hopReplyReachedTarget
		}
	}
	return hopReplyIgnore
}

func sendSuggestProbe(ctx context.Context, conn net.PacketConn, target netip.Addr, echoType icmp.Type,
	id, ttl int, timeout time.Duration, v4 bool,
) (hopReplyKind, netip.Addr, float64, error) {
	body := &icmp.Echo{ID: id, Seq: ttl, Data: []byte("ostiole-hop")}
	raw, err := (&icmp.Message{Type: echoType, Body: body}).Marshal(nil)
	if err != nil {
		return hopReplyIgnore, netip.Addr{}, 0, err
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return hopReplyIgnore, netip.Addr{}, 0, err
	}
	start := time.Now()
	if _, err := conn.WriteTo(raw, &net.IPAddr{IP: net.IP(target.AsSlice())}); err != nil {
		if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
			return hopReplyIgnore, netip.Addr{}, 0, nil
		}
		return hopReplyIgnore, netip.Addr{}, 0, err
	}

	buf := make([]byte, 1500)
	for {
		n, peerAddr, err := conn.ReadFrom(buf)
		if err != nil {
			if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
				return hopReplyIgnore, netip.Addr{}, 0, nil
			}
			return hopReplyIgnore, netip.Addr{}, 0, err
		}
		payload := buf[:n]
		if v4 {
			payload = stripIPv4Header(payload)
		}
		msg, err := icmp.ParseMessage(protocolNumber(v4), payload)
		if err != nil {
			continue
		}
		peer, ok := peerIP(peerAddr)
		if !ok {
			continue
		}
		kind := classifyReply(msg, peer, target, id, ttl, v4)
		if kind == hopReplyIgnore {
			continue
		}
		rtt := float64(time.Since(start).Microseconds()) / 1000
		return kind, peer, rtt, nil
	}
}

func verifySuggestHop(ctx context.Context, verifier *ICMPProber, addr, iface string, timeout time.Duration) (ok bool, avgRTT float64, ctxEnded bool) {
	var total time.Duration
	for i := range suggestVerifyCount {
		if ctx.Err() != nil {
			return false, 0, true
		}
		if i > 0 {
			timer := time.NewTimer(suggestVerifyGap)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false, 0, true
			case <-timer.C:
			}
		}
		rtt, err := verifier.Probe(ctx, addr, iface, timeout)
		if err != nil {
			return false, 0, ctx.Err() != nil
		}
		total += rtt
	}
	mean := total / suggestVerifyCount
	return true, float64(mean.Microseconds()) / 1000, false
}

func suggestMissingNote(target string, hops []TraceHop, reachedTarget, filtered bool) string {
	switch {
	case reachedTarget:
		return fmt.Sprintf("Reached %s directly within %d hops without finding an earlier hop that answers ping.", target, suggestMaxTTL)
	case filtered:
		return fmt.Sprintf("The path filtered probes to %s and no earlier hop answered ping. Try setting a monitor address directly or probing another target.", target)
	case len(hops) == 0:
		return fmt.Sprintf("No hop replied within %d hops; the provider may filter probes to %s.", suggestMaxTTL, target)
	default:
		return "Nearby hops replied to the trace, but none answered ping."
	}
}

// matchesQuotedEcho checks the quoted packet inside an ICMP Time Exceeded or
// Destination Unreachable error against the echo request we sent.
func matchesQuotedEcho(quoted []byte, id, seq int, v4 bool) bool {
	if v4 {
		quoted = stripIPv4Header(quoted)
	} else {
		if len(quoted) < 40 {
			return false
		}
		quoted = quoted[40:]
	}
	if len(quoted) < 8 {
		return false
	}
	wantType := byte(8)
	if !v4 {
		wantType = 128
	}
	if quoted[0] != wantType {
		return false
	}
	gotID := int(binary.BigEndian.Uint16(quoted[4:6]))
	gotSeq := int(binary.BigEndian.Uint16(quoted[6:8]))
	return gotID == id && gotSeq == seq
}

func setSuggestTTL(conn net.PacketConn, ttl int, v4 bool) error {
	if v4 {
		return ipv4.NewPacketConn(conn).SetTTL(ttl)
	}
	return ipv6.NewPacketConn(conn).SetHopLimit(ttl)
}

func peerIP(addr net.Addr) (netip.Addr, bool) {
	ipAddr, ok := addr.(*net.IPAddr)
	if !ok {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(ipAddr.IP)
	if !ok {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func randomICMPID(exclude int) (int, error) {
	var b [2]byte
	for range 8 {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		id := int(binary.BigEndian.Uint16(b[:]))
		if id != 0 && id != exclude {
			return id, nil
		}
	}
	return (exclude + 1) & 0xffff, nil
}

func hasGatewayRoute(iface, family string, target netip.Addr) (bool, error) {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return false, fmt.Errorf("interface %s: %w", iface, err)
	}
	// The kernel reads a name up to its first NUL, so "wg0\x00" finds wg0
	// past the caller's tunnel check.
	if link.Name != iface {
		return false, fmt.Errorf("interface %q: no such link", iface)
	}
	fam := unix.AF_INET
	if family == FamilyIPv6 {
		fam = unix.AF_INET6
	}
	routes, err := netlink.Routes(fam, netlink.RouteFilter{LinkIndex: link.Index})
	if err != nil {
		return false, err
	}
	return matchesGatewayRoute(routes, link.Flags&net.FlagPointToPoint != 0, target), nil
}

func matchesGatewayRoute(routes []netlink.Route, p2p bool, target netip.Addr) bool {
	dstIP := net.IP(target.AsSlice())
	for _, r := range routes {
		if r.Type != unix.RTN_UNICAST && r.Type != 0 {
			continue
		}
		if r.Gw == nil {
			// Accept a device-only default route (such as pppd's on ppp0) or
			// a routed prefix on a point-to-point link, while still skipping
			// connected kernel subnet routes.
			if r.Dst == nil || isDefault(r.Dst) {
				return true
			}
			if p2p && r.Protocol != unix.RTPROT_KERNEL && r.Dst.Contains(dstIP) {
				return true
			}
			continue
		}
		if r.Dst == nil || isDefault(r.Dst) || r.Dst.Contains(dstIP) {
			return true
		}
	}
	return false
}

func liveHostPrefixes() []netip.Prefix {
	addrs, err := netlink.Addrs(unix.AF_UNSPEC)
	if err != nil {
		return nil
	}
	out := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		if a.IPNet == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IPNet.IP)
		if !ok {
			continue
		}
		ones, _ := a.IPNet.Mask.Size()
		out = append(out, netip.PrefixFrom(ip.Unmap(), ones))
	}
	return out
}

func configPrefixes(cfg *model.Config) []netip.Prefix {
	if cfg == nil {
		return nil
	}
	var out []netip.Prefix
	for _, in := range cfg.Interfaces {
		for _, raw := range []string{in.IPv4.Address, in.IPv6.Address} {
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				out = append(out, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
			}
		}
	}
	return out
}

func prefixesToAddrs(prefixes []netip.Prefix) []netip.Addr {
	out := make([]netip.Addr, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.Addr().Unmap())
	}
	return out
}

func inAnyPrefix(a netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Addr().Is4() == a.Is4() && p.Masked().Contains(a) {
			return true
		}
	}
	return false
}

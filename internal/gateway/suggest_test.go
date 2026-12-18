package gateway

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
)

func quotedIPv4Echo(ihl, id, seq int) []byte {
	b := make([]byte, ihl+8)
	b[0] = byte(0x40 | (ihl / 4))
	b[ihl] = 8
	binary.BigEndian.PutUint16(b[ihl+4:ihl+6], uint16(id))
	binary.BigEndian.PutUint16(b[ihl+6:ihl+8], uint16(seq))
	return b
}

func quotedIPv6Echo(id, seq int) []byte {
	b := make([]byte, 40+8)
	b[0] = 0x60
	b[40] = 128
	binary.BigEndian.PutUint16(b[44:46], uint16(id))
	binary.BigEndian.PutUint16(b[46:48], uint16(seq))
	return b
}

func TestMatchesQuotedEcho(t *testing.T) {
	t.Parallel()
	if !matchesQuotedEcho(quotedIPv4Echo(20, 0x1234, 2), 0x1234, 2, true) {
		t.Error("IPv4 IHL=20 did not match")
	}
	if !matchesQuotedEcho(quotedIPv4Echo(24, 0x1234, 3), 0x1234, 3, true) {
		t.Error("IPv4 IHL=24 (with options) did not match")
	}
	if !matchesQuotedEcho(quotedIPv6Echo(0xbeef, 4), 0xbeef, 4, false) {
		t.Error("IPv6 fixed header did not match")
	}
	if matchesQuotedEcho(quotedIPv4Echo(20, 0x1234, 2), 0x9999, 2, true) {
		t.Error("mismatched ID matched")
	}
	if matchesQuotedEcho(quotedIPv4Echo(20, 0x1234, 2), 0x1234, 3, true) {
		t.Error("mismatched seq matched")
	}
	if matchesQuotedEcho([]byte{0x45, 0, 0}, 0x1234, 2, true) {
		t.Error("short IPv4 buffer matched")
	}
	if matchesQuotedEcho(make([]byte, 42), 0x1234, 2, false) {
		t.Error("short IPv6 buffer matched")
	}
}

func TestClassifyReply(t *testing.T) {
	t.Parallel()
	target := netip.MustParseAddr("9.9.9.9")
	hop := netip.MustParseAddr("192.168.10.1")

	te := &icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: quotedIPv4Echo(20, 42, 2)}}
	if got := classifyReply(te, hop, target, 42, 2, true); got != hopReplyTimeExceeded {
		t.Errorf("TimeExceeded = %v, want hopReplyTimeExceeded", got)
	}

	du := &icmp.Message{Type: ipv4.ICMPTypeDestinationUnreachable, Body: &icmp.DstUnreach{Data: quotedIPv4Echo(20, 42, 2)}}
	if got := classifyReply(du, hop, target, 42, 2, true); got != hopReplyDstUnreach {
		t.Errorf("DstUnreach = %v, want hopReplyDstUnreach", got)
	}

	// EchoReply counts as reaching the target only when peer == target.
	er := &icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: 42, Seq: 2}}
	if got := classifyReply(er, target, target, 42, 2, true); got != hopReplyReachedTarget {
		t.Errorf("EchoReply from target = %v, want hopReplyReachedTarget", got)
	}
	if got := classifyReply(er, hop, target, 42, 2, true); got != hopReplyIgnore {
		t.Errorf("EchoReply from non-target = %v, want hopReplyIgnore", got)
	}
	te6 := &icmp.Message{Type: ipv6.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: quotedIPv6Echo(42, 2)}}
	if got := classifyReply(te6, netip.MustParseAddr("2001:db8:2::2"), netip.MustParseAddr("2620:fe::fe"), 42, 2, false); got != hopReplyTimeExceeded {
		t.Errorf("IPv6 TimeExceeded = %v, want hopReplyTimeExceeded", got)
	}

	// DstUnreach from a usable hop is verified; from the gateway or target is skipped.
	if ok, _ := usableHop(hop, FamilyIPv4, netip.MustParseAddr("192.0.2.1"), target, nil); !ok {
		t.Error("usable RFC 1918 DstUnreach hop was rejected")
	}
	if ok, reason := usableHop(target, FamilyIPv4, netip.MustParseAddr("192.0.2.1"), target, nil); ok || reason != "probe target" {
		t.Errorf("DstUnreach from target = %v (%q), want skipped as probe target", ok, reason)
	}
}

func TestUsableHop(t *testing.T) {
	t.Parallel()
	gw := netip.MustParseAddr("172.16.0.1")
	target := netip.MustParseAddr("9.9.9.9")
	local := []netip.Addr{netip.MustParseAddr("203.0.113.2")}

	accept := []string{"198.51.100.1", "10.0.0.1", "192.168.10.1", "100.64.0.1"}
	for _, s := range accept {
		if ok, why := usableHop(netip.MustParseAddr(s), FamilyIPv4, gw, target, local); !ok {
			t.Errorf("%s rejected (%s), want accepted", s, why)
		}
	}

	reject := []string{
		"127.0.0.1", "0.0.0.0", "169.254.1.1", "224.0.0.1", "255.255.255.255",
		"172.16.0.1", "9.9.9.9", "203.0.113.2", "2001:db8::1", "::ffff:198.51.100.1",
	}
	for _, s := range reject {
		if ok, _ := usableHop(netip.MustParseAddr(s), FamilyIPv4, gw, target, local); ok {
			t.Errorf("%s accepted for IPv4, want rejected", s)
		}
	}
	if ok, _ := usableHop(netip.MustParseAddr("fe80::1"), FamilyIPv6, netip.Addr{}, netip.MustParseAddr("2620:fe::fe"), nil); ok {
		t.Error("link-local IPv6 hop accepted, want rejected")
	}
	if ok, why := usableHop(netip.MustParseAddr("2001:db8:2::2"), FamilyIPv6, netip.Addr{}, netip.MustParseAddr("2620:fe::fe"), nil); !ok {
		t.Errorf("global IPv6 hop rejected (%s), want accepted", why)
	}
}

func TestDefaultSuggestTarget(t *testing.T) {
	t.Parallel()
	host := []netip.Prefix{netip.MustParsePrefix("198.51.100.2/24")}

	// Forward mode skips zoned, IPv4-mapped, private, ULA, CGNAT, and connected subnets.
	cfg := &model.Config{
		Interfaces: []model.Interface{{Name: "wan", IPv4: model.IPv4{Mode: model.AddrStatic, Address: "203.0.113.2/24"}}},
		Services: model.Services{DNS: model.DNSServer{
			Upstreams: []string{
				"fe80::1%wan", "::ffff:9.9.9.9", "192.168.1.53", "100.64.0.53",
				"198.51.100.53", "203.0.113.53", "9.9.9.9", "fd00::53", "2620:fe::fe",
			},
		}},
	}
	if got := defaultSuggestTarget(cfg, FamilyIPv4, host); got != "9.9.9.9" {
		t.Errorf("forward IPv4 target = %q, want 9.9.9.9", got)
	}
	if got := defaultSuggestTarget(cfg, FamilyIPv6, host); got != "2620:fe::fe" {
		t.Errorf("forward IPv6 target = %q, want 2620:fe::fe", got)
	}

	// TLS mode reads TLSUpstreams.
	tlsCfg := &model.Config{Services: model.Services{DNS: model.DNSServer{
		Resolver:     model.ResolverTLS,
		TLSUpstreams: []model.TLSUpstream{{Address: "1.1.1.1"}, {Address: "2606:4700:4700::1111"}},
	}}}
	if got := defaultSuggestTarget(tlsCfg, FamilyIPv4, nil); got != "1.1.1.1" {
		t.Errorf("TLS IPv4 target = %q, want 1.1.1.1", got)
	}
	if got := defaultSuggestTarget(tlsCfg, FamilyIPv6, nil); got != "2606:4700:4700::1111" {
		t.Errorf("TLS IPv6 target = %q, want 2606:4700:4700::1111", got)
	}

	// Recursive mode falls back to documentation addresses.
	recCfg := &model.Config{Services: model.Services{DNS: model.DNSServer{
		Resolver:  model.ResolverRecursive,
		Upstreams: []string{"9.9.9.9"},
	}}}
	if got := defaultSuggestTarget(recCfg, FamilyIPv4, nil); got != defaultSuggestTargetV4 {
		t.Errorf("recursive IPv4 target = %q, want %s", got, defaultSuggestTargetV4)
	}
	if got := defaultSuggestTarget(recCfg, FamilyIPv6, nil); got != defaultSuggestTargetV6 {
		t.Errorf("recursive IPv6 target = %q, want %s", got, defaultSuggestTargetV6)
	}
}

func TestSuggestMonitorValidation(t *testing.T) {
	t.Parallel()
	cases := []SuggestOptions{
		{Interface: "", Family: FamilyIPv4, Target: "9.9.9.9"},
		{Interface: "lo", Family: FamilyIPv4, Target: "9.9.9.9"},
		{Interface: "lo\x00", Family: FamilyIPv4, Target: "9.9.9.9"},
		{Interface: "eth0", Family: "IPv5", Target: "9.9.9.9"},
		{Interface: "eth0", Family: FamilyIPv4, Target: "example.com"},
		{Interface: "eth0", Family: FamilyIPv4, Target: "127.0.0.1"},
		{Interface: "eth0", Family: FamilyIPv6, Target: "fe80::1%eth0"},
		{Interface: "eth0", Family: FamilyIPv6, Target: "::ffff:9.9.9.9"},
		{Interface: "eth0", Family: FamilyIPv4, Target: "2620:fe::fe"},
	}
	for _, opts := range cases {
		if _, err := SuggestMonitor(context.Background(), opts); err == nil {
			t.Errorf("SuggestMonitor(%+v) succeeded, want validation error", opts)
		}
	}

	// Subnet-directed broadcast of a connected IPv4 prefix is refused; /31 peers
	// and non-broadcast hosts in the prefix stay allowed.
	connected := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.2/24"),
		netip.MustParsePrefix("198.51.100.1/25"),
		netip.MustParsePrefix("203.0.113.0/31"),
	}
	for _, bcast := range []string{"192.0.2.255", "198.51.100.127"} {
		if err := validateSuggestTargetAddr(netip.MustParseAddr(bcast), FamilyIPv4, connected); err == nil {
			t.Errorf("connected broadcast %s accepted, want error", bcast)
		}
	}
	for _, okIP := range []string{"192.0.2.1", "203.0.113.1"} {
		if err := validateSuggestTargetAddr(netip.MustParseAddr(okIP), FamilyIPv4, connected); err != nil {
			t.Errorf("valid target %s rejected: %v", okIP, err)
		}
	}
}

func TestSuggestMonitorCancelledContextReturnsPartial(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan := netnstest.Dummy(t, "wan0", "192.0.2.2/24")
	addDefault(t, wan, "192.0.2.1", 10, unix.RTPROT_STATIC)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := SuggestMonitor(ctx, SuggestOptions{Interface: "wan0", Family: FamilyIPv4, Target: "203.0.113.9"})
	if err != nil {
		t.Fatalf("cancelled SuggestMonitor returned err: %v", err)
	}
	if res.Suggested != nil || !strings.Contains(res.Note, "Timed out") {
		t.Errorf("cancelled result = %+v, want partial result with timeout note", res)
	}
}

func addRouteNet(t *testing.T, link netlink.Link, cidr, gw string) {
	t.Helper()
	_, dst, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddRoute(netlink.Route{LinkIndex: link.Index, Dst: dst, Gw: net.ParseIP(gw)}); err != nil {
		t.Fatalf("add route %s via %s: %v", cidr, gw, err)
	}
}

func TestSuggestMonitorInNamespace(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}

	// Build a 3-namespace chain: router -> silent hop 1 -> answering hop 2 -> dummy target net.
	ns1 := netnstest.NewNS(t)
	ns2 := netnstest.NewNS(t)
	noDAD(t)
	netnstest.Do(t, ns1, func() { noDAD(t) })
	netnstest.Do(t, ns2, func() { noDAD(t) })

	if err := netlink.AddVeth("wan0", "h1a"); err != nil {
		t.Fatalf("veth wan0-h1a: %v", err)
	}
	wan0 := netnstest.Link(t, "wan0")
	h1a := netnstest.Link(t, "h1a")
	if err := netlink.SetLinkNamespace(h1a.Index, int(ns1.Fd())); err != nil {
		t.Fatalf("move h1a: %v", err)
	}
	if err := netlink.SetLinkUp(wan0.Index); err != nil {
		t.Fatal(err)
	}
	netnstest.AddAddr(t, wan0.Index, netip.MustParsePrefix("192.0.2.2/24"))
	netnstest.AddAddr(t, wan0.Index, netip.MustParsePrefix("2001:db8:1::2/64"))
	addDefault(t, wan0, "192.0.2.1", 10, unix.RTPROT_STATIC)
	addDefault(t, wan0, "2001:db8:1::1", 10, unix.RTPROT_STATIC)

	// No-route interface in root namespace for route pre-check test.
	netnstest.Dummy(t, "noroute0", "198.51.100.10/24", "2001:db8:9::10/64")

	netnstest.Do(t, ns1, func() {
		writeProcSys(t, "/proc/sys/net/ipv4/ip_forward", "1")
		writeProcSys(t, "/proc/sys/net/ipv4/icmp_echo_ignore_all", "1")
		writeProcSys(t, "/proc/sys/net/ipv6/conf/all/forwarding", "1")
		if err := netlink.AddVeth("h1b", "h2a"); err != nil {
			t.Fatalf("veth h1b-h2a: %v", err)
		}
		l1a := netnstest.Link(t, "h1a")
		l1b := netnstest.Link(t, "h1b")
		l2a := netnstest.Link(t, "h2a")
		if err := netlink.SetLinkNamespace(l2a.Index, int(ns2.Fd())); err != nil {
			t.Fatalf("move h2a: %v", err)
		}
		for _, l := range []netlink.Link{l1a, l1b} {
			if err := netlink.SetLinkUp(l.Index); err != nil {
				t.Fatal(err)
			}
		}
		netnstest.AddAddr(t, l1a.Index, netip.MustParsePrefix("192.0.2.1/24"))
		netnstest.AddAddr(t, l1a.Index, netip.MustParsePrefix("2001:db8:1::1/64"))
		netnstest.AddAddr(t, l1b.Index, netip.MustParsePrefix("198.51.100.1/24"))
		netnstest.AddAddr(t, l1b.Index, netip.MustParsePrefix("2001:db8:2::1/64"))
		addRouteNet(t, l1b, "203.0.113.0/24", "198.51.100.2")
		addRouteNet(t, l1b, "2001:db8:3::/64", "2001:db8:2::2")
	})

	netnstest.Do(t, ns2, func() {
		writeProcSys(t, "/proc/sys/net/ipv4/ip_forward", "1")
		writeProcSys(t, "/proc/sys/net/ipv6/conf/all/forwarding", "1")
		l2a := netnstest.Link(t, "h2a")
		if err := netlink.SetLinkUp(l2a.Index); err != nil {
			t.Fatal(err)
		}
		netnstest.AddAddr(t, l2a.Index, netip.MustParsePrefix("198.51.100.2/24"))
		netnstest.AddAddr(t, l2a.Index, netip.MustParsePrefix("2001:db8:2::2/64"))
		addRouteNet(t, l2a, "192.0.2.0/24", "198.51.100.1")
		addRouteNet(t, l2a, "2001:db8:1::/64", "2001:db8:2::1")
		netnstest.Dummy(t, "far0", "203.0.113.1/24", "2001:db8:3::1/64")
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// IPv4 discovery finds hop 2 and verifies echo.
	v4Res, err := SuggestMonitor(ctx, SuggestOptions{
		Interface: "wan0", GatewayAddress: "192.0.2.1", Family: FamilyIPv4, Target: "203.0.113.9",
	})
	if err != nil {
		t.Fatalf("IPv4 SuggestMonitor: %v", err)
	}
	if v4Res.Suggested == nil || v4Res.Suggested.Address != "198.51.100.2" || v4Res.Suggested.TTL != 2 {
		t.Errorf("IPv4 suggestion = %+v, want 198.51.100.2 at TTL 2", v4Res)
	}

	// IPv6 discovery finds hop 2 and verifies echo.
	v6Res, err := SuggestMonitor(ctx, SuggestOptions{
		Interface: "wan0", GatewayAddress: "2001:db8:1::1", Family: FamilyIPv6, Target: "2001:db8:3::9",
	})
	if err != nil {
		t.Fatalf("IPv6 SuggestMonitor: %v", err)
	}
	if v6Res.Suggested == nil || v6Res.Suggested.Address != "2001:db8:2::2" || v6Res.Suggested.TTL != 2 {
		t.Errorf("IPv6 suggestion = %+v, want 2001:db8:2::2 at TTL 2", v6Res)
	}

	// No-route pre-check returns a clean note on both IPv4 and IPv6.
	for _, tc := range []struct{ family, target string }{
		{FamilyIPv4, "203.0.113.9"},
		{FamilyIPv6, "2001:db8:3::9"},
	} {
		nr, err := SuggestMonitor(ctx, SuggestOptions{Interface: "noroute0", Family: tc.family, Target: tc.target})
		if err != nil {
			t.Fatalf("no-route %s: %v", tc.family, err)
		}
		if nr.Suggested != nil || len(nr.Hops) != 0 || !strings.Contains(nr.Note, "No route out of noroute0") {
			t.Errorf("no-route %s = %+v, want clean no-route note", tc.family, nr)
		}
	}
}

// pppd installs a device-only default route (Gw == nil). hasGatewayRoute must
// accept it while still refusing links with only connected peer/subnet routes
// or non-unicast routes.
func TestHasGatewayRouteAcceptsPPPoEDeviceDefault(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	ppp := netnstest.Dummy(t, "ppp0")
	if err := netlink.AddPeerAddr(ppp.Index, netip.MustParseAddr("198.51.100.10"), netip.MustParsePrefix("198.51.100.1/32")); err != nil {
		t.Fatalf("peer addr: %v", err)
	}
	netnstest.Dummy(t, "eth0", "192.0.2.2/24")

	// Connected peer host route and connected /24 subnet route must not count.
	for _, tc := range []struct {
		iface  string
		target string
	}{
		{"ppp0", "203.0.113.9"},
		{"ppp0", "198.51.100.1"},
		{"eth0", "192.0.2.5"},
	} {
		if ok, err := hasGatewayRoute(tc.iface, FamilyIPv4, netip.MustParseAddr(tc.target)); err != nil || ok {
			t.Fatalf("before default route: hasGatewayRoute(%s, %s) = %v, %v, want false", tc.iface, tc.target, ok, err)
		}
	}

	// Non-unicast default route does not satisfy the check.
	bh := netlink.Route{Family: unix.AF_INET, Priority: 5, Type: unix.RTN_BLACKHOLE}
	if err := netlink.AddRoute(bh); err != nil {
		t.Fatalf("add blackhole: %v", err)
	}
	target := netip.MustParseAddr("203.0.113.9")
	if ok, err := hasGatewayRoute("ppp0", FamilyIPv4, target); err != nil || ok {
		t.Fatalf("with only blackhole default: hasGatewayRoute = %v, %v, want false", ok, err)
	}
	if err := netlink.DeleteRoute(bh); err != nil {
		t.Fatalf("delete blackhole: %v", err)
	}

	if err := netlink.AddRoute(netlink.Route{
		Family:    unix.AF_INET,
		LinkIndex: ppp.Index,
		Priority:  10,
		Protocol:  unix.RTPROT_BOOT,
		Scope:     unix.RT_SCOPE_LINK,
	}); err != nil {
		t.Fatalf("add ppp0 default: %v", err)
	}
	if ok, err := hasGatewayRoute("ppp0", FamilyIPv4, target); err != nil || !ok {
		t.Fatalf("with device-only default route: hasGatewayRoute = %v, %v, want true", ok, err)
	}
}

func TestMatchesGatewayRouteP2P(t *testing.T) {
	t.Parallel()
	_, net203, _ := net.ParseCIDR("203.0.113.0/24")
	target := netip.MustParseAddr("203.0.113.9")
	kernelRoute := []netlink.Route{{Type: unix.RTN_UNICAST, Protocol: unix.RTPROT_KERNEL, Dst: net203}}
	routedPrefix := []netlink.Route{{Type: unix.RTN_UNICAST, Protocol: unix.RTPROT_STATIC, Dst: net203}}
	blackhole := []netlink.Route{{Type: unix.RTN_BLACKHOLE}}

	if matchesGatewayRoute(kernelRoute, true, target) {
		t.Error("matched kernel connected prefix on P2P link, want false")
	}
	if !matchesGatewayRoute(routedPrefix, true, target) {
		t.Error("did not match routed prefix on P2P link, want true")
	}
	if matchesGatewayRoute(routedPrefix, false, target) {
		t.Error("matched device-only non-default prefix on non-P2P link, want false")
	}
	if matchesGatewayRoute(blackhole, true, target) {
		t.Error("matched blackhole default route, want false")
	}
}

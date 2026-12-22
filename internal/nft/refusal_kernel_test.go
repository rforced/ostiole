package nft

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
	"ostiole/internal/policy"
)

// noICMPRatelimit disables the kernel's per-destination ICMP rate limit in
// the current namespace so tests never miss a refusal due to throttling.
func noICMPRatelimit(t *testing.T) {
	t.Helper()
	for _, path := range []string{
		"/proc/sys/net/ipv4/icmp_ratelimit",
		"/proc/sys/net/ipv6/icmp/ratelimit",
	} {
		if err := os.WriteFile(path, []byte("0"), 0o644); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}

// addrsWait waits for addrconf_dad_work to install IPv6 local routes so
// immediate binds do not race and fail with EADDRNOTAVAIL.
func addrsWait(t *testing.T, name string, ps ...string) {
	t.Helper()
	idx := netnstest.Link(t, name).Index
	for _, p := range ps {
		netnstest.AddAddr(t, idx, netip.MustParsePrefix(p))
	}
}

// listenUDP opens a UDP socket on addr (in ns, or here when ns is nil) so a
// packet that got past the firewall would reach a listener instead of getting
// an ICMP port-unreachable from the stack.
func listenUDP(t *testing.T, ns *os.File, network, addr string) {
	t.Helper()
	var pc net.PacketConn
	open := func() {
		var err error
		if pc, err = net.ListenPacket(network, addr); err != nil {
			t.Fatal(err)
		}
	}
	if ns == nil {
		open()
	} else {
		netnstest.Do(t, ns, open)
	}
	t.Cleanup(func() { _ = pc.Close() })
}

func drainFrames(t *testing.T, fd int, wait time.Duration) [][]byte {
	t.Helper()
	var out [][]byte
	buf := make([]byte, 2048)
	for end := time.Now().Add(wait); ; {
		left := time.Until(end)
		if left <= 0 {
			return out
		}
		tv := syscall.NsecToTimeval(left.Nanoseconds())
		if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
			t.Fatal(err)
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return out
		}
		out = append(out, append([]byte{}, buf[:n]...))
	}
}

// isAnswerOrProbe reports whether frame was sent by routerMAC and is an IP
// packet addressed to one of targets, or an ARP or IPv6 neighbour solicitation
// asking for one of targets. Unrelated veth chatter (MLD, RS, DAD for other
// addresses) is ignored.
func isAnswerOrProbe(frame []byte, routerMAC net.HardwareAddr, targets ...net.IP) bool {
	if len(frame) < 14 || (routerMAC != nil && !bytes.Equal(frame[6:12], routerMAC)) {
		return false
	}
	matches := func(ip net.IP) bool {
		for _, want := range targets {
			if want.Equal(ip) {
				return true
			}
		}
		return false
	}
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case syscall.ETH_P_IP:
		if len(frame) < 14+20 {
			return false
		}
		return matches(net.IP(frame[14+16 : 14+20]))
	case syscall.ETH_P_IPV6:
		if len(frame) < 14+40 {
			return false
		}
		// The host has to ask for the router's address before it can send, and
		// seconds later the kernel checks that neighbour with a unicast request.
		if frame[14+6] == syscall.IPPROTO_ICMPV6 && len(frame) > 14+40 &&
			(frame[14+40] == 136 || frame[14+40] == 135 && frame[14+24] != 0xff) {
			return false
		}
		if matches(net.IP(frame[14+24 : 14+40])) {
			return true
		}
		if frame[14+6] == syscall.IPPROTO_ICMPV6 && len(frame) >= 14+40+24 && frame[14+40] == 135 {
			return matches(net.IP(frame[14+40+8 : 14+40+24]))
		}
	case syscall.ETH_P_ARP:
		if len(frame) >= 14+28 && binary.BigEndian.Uint16(frame[14+6:14+8]) == 1 {
			return matches(net.IP(frame[14+24 : 14+28]))
		}
	}
	return false
}

func parseICMPProhibited(frame []byte, routerMAC net.HardwareAddr) (proto byte, dst net.IP, ok bool) {
	if len(frame) < 14 || !bytes.Equal(frame[6:12], routerMAC) {
		return 0, nil, false
	}
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case syscall.ETH_P_IP:
		ip := frame[14:]
		if len(ip) < 20 {
			return 0, nil, false
		}
		ihl := int(ip[0]&0x0f) * 4
		if ip[9] != syscall.IPPROTO_ICMP || len(ip) < ihl+8+20 {
			return 0, nil, false
		}
		icmp := ip[ihl:]
		if icmp[0] != 3 || icmp[1] != 13 {
			return 0, nil, false
		}
		orig := icmp[8:]
		return orig[9], net.IP(append([]byte{}, orig[16:20]...)), true
	case syscall.ETH_P_IPV6:
		ip := frame[14:]
		if len(ip) < 40+8+40 || ip[6] != syscall.IPPROTO_ICMPV6 {
			return 0, nil, false
		}
		icmp := ip[40:]
		if icmp[0] != 1 || icmp[1] != 1 {
			return 0, nil, false
		}
		orig := icmp[8:]
		return orig[6], net.IP(append([]byte{}, orig[24:40]...)), true
	}
	return 0, nil, false
}

func readCounters(ctx context.Context, t *testing.T, x *Exec) Counters {
	t.Helper()
	raw, err := x.ListTableJSON(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseCounters(raw)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// Internal zones refuse unmatched TCP with a reset and UDP/ping with
// admin-prohibited in both hooks and both families, while zones with
// dropSilently, external zones, interfaces in no zone, and traffic past a
// shared rule rate limit still drop without answering. Nothing refused reaches
// the far link.
func TestInternalZoneRefusesTCPUDPAndPingInKernel(t *testing.T) {
	if !netnstest.Enter(t, "nft") {
		return
	}
	quietIPv6(t)
	routeAll(t)
	noICMPRatelimit(t)

	wanNS := netnstest.NewNS(t)
	lanNS := netnstest.NewNS(t)
	dmzNS := netnstest.NewNS(t)
	silentNS := netnstest.NewNS(t)
	unassignedNS := netnstest.NewNS(t)
	for _, ns := range []*os.File{wanNS, lanNS, dmzNS, silentNS, unassignedNS} {
		netnstest.Do(t, ns, func() { quietIPv6(t) })
	}

	setup := func(near, far string, ns *os.File, routerAddrs, hostAddrs []string, gw4, gw6 string) netlink.Link {
		cable(t, near, far, ns)
		addrsWait(t, near, routerAddrs...)
		netnstest.Do(t, ns, func() {
			addrsWait(t, far, hostAddrs...)
			if gw4 != "" {
				route(t, "default", gw4, far)
			}
			if gw6 != "" {
				route(t, "default6", gw6, far)
			}
		})
		return netnstest.Link(t, near)
	}

	eth0 := setup("eth0", "wan0", wanNS, []string{"198.51.100.2/24", "2001:db8:ff::2/64"}, []string{"198.51.100.1/24", "2001:db8:ff::1/64"}, "", "")
	route(t, "default", "198.51.100.1", "eth0")
	route(t, "default6", "2001:db8:ff::1", "eth0")
	netnstest.Do(t, wanNS, func() {
		route(t, "192.0.2.0/24", "198.51.100.2", "wan0")
		route(t, "2001:db8:2::/64", "2001:db8:ff::2", "wan0")
	})

	eth1 := setup("eth1", "lan0", lanNS, []string{"192.0.2.1/26", "2001:db8:1::1/64"}, []string{"192.0.2.10/26", "2001:db8:1::10/64"}, "192.0.2.1", "2001:db8:1::1")
	eth2 := setup("eth2", "dmz0", dmzNS, []string{"192.0.2.65/26", "2001:db8:2::1/64"}, []string{"192.0.2.70/26", "2001:db8:2::10/64"}, "192.0.2.65", "2001:db8:2::1")
	eth3 := setup("eth3", "sil0", silentNS, []string{"192.0.2.129/26", "2001:db8:3::1/64"}, []string{"192.0.2.130/26", "2001:db8:3::10/64"}, "192.0.2.129", "2001:db8:3::1")
	eth4 := setup("eth4", "una0", unassignedNS, []string{"192.0.2.193/26", "2001:db8:4::1/64"}, []string{"192.0.2.194/26", "2001:db8:4::10/64"}, "192.0.2.193", "2001:db8:4::1")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		System:  model.System{Hostname: "fw", Management: model.Management{WebPort: 443, SSHPort: 22}},
		Zones: []model.Zone{
			{Name: "wan", External: true},
			{Name: "lan"},
			{Name: "dmz"},
			{Name: "silent", DropSilently: true},
		},
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.2/24"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:ff::2/64"}},
			{Name: "eth1", Zone: "lan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/26"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}},
			{Name: "eth2", Zone: "dmz", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.65/26"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:2::1/64"}},
			{Name: "eth3", Zone: "silent", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.129/26"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:3::1/64"}},
			{Name: "eth4", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.193/26"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:4::1/64"}},
		},
		Rules: []model.Rule{
			{
				ID: "lan-limited", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
				Destination: model.Endpoint{Ports: []string{"7002"}},
				Limit:       &model.RateLimit{Rate: 1, Unit: model.PerMinute, Burst: 1},
			},
		},
		NAT: model.NAT{Outbound: model.OutboundNAT{Mode: model.OutboundAutomatic}},
	}
	ruleset, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	x := &Exec{}
	if err := x.Apply(ctx, ruleset); err != nil {
		t.Fatal(err)
	}

	// Real listeners on the router and the far host so a packet that slips
	// past the firewall connects instead of being reset by the stack.
	routerRefused := []*server{
		listenHere(t, "192.0.2.1:7000"),
		listenHere(t, "[2001:db8:1::1]:7000"),
		listenHere(t, "192.0.2.129:7000"),
		listenHere(t, "[2001:db8:3::1]:7000"),
		listenHere(t, "192.0.2.193:7000"),
		listenHere(t, "[2001:db8:4::1]:7000"),
		listenHere(t, "198.51.100.2:7000"),
		listenHere(t, "[2001:db8:ff::2]:7000"),
	}
	dmzRefused := []*server{
		listen(t, dmzNS, "192.0.2.70:7000"),
		listen(t, dmzNS, "[2001:db8:2::10]:7000"),
	}
	dmzLimited := listen(t, dmzNS, "192.0.2.70:7002")
	listenUDP(t, nil, "udp4", "192.0.2.1:7001")
	listenUDP(t, nil, "udp6", "[2001:db8:1::1]:7001")
	listenUDP(t, dmzNS, "udp4", "192.0.2.70:7001")
	listenUDP(t, dmzNS, "udp6", "[2001:db8:2::10]:7001")

	farCap := capture(t, eth2)

	for _, target := range []string{"192.0.2.1:7000", "[2001:db8:1::1]:7000", "192.0.2.70:7000", "[2001:db8:2::10]:7000"} {
		start := time.Now()
		err := dial(t, lanNS, target, 2*time.Second)
		elapsed := time.Since(start)
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("TCP from lan to %s: err = %v, want ECONNREFUSED", target, err)
		}
		if elapsed >= time.Second {
			t.Errorf("TCP from lan to %s took %v, want < 1s", target, elapsed)
		}
	}
	if n := waitForCounter(ctx, t, x, "zone_lan/zone-default", 4); n < 4 {
		t.Errorf("zone_lan/zone-default = %d after 4 TCP refusals, want >= 4", n)
	}

	lanCap := capture(t, eth1)
	beforeUDP := readCounters(ctx, t, x)["zone_lan/zone-default"].Packets
	netnstest.Do(t, lanNS, func() {
		for _, target := range []string{"192.0.2.1:7001", "192.0.2.70:7001"} {
			c, err := net.Dial("udp4", target)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = c.Write([]byte("u4"))
			_ = c.Close()
		}
		for _, target := range []string{"[2001:db8:1::1]:7001", "[2001:db8:2::10]:7001"} {
			c, err := net.Dial("udp6", target)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = c.Write([]byte("u6"))
			_ = c.Close()
		}
		pc4, err := net.ListenPacket("ip4:icmp", "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pc4.Close() }()
		echo4 := []byte{8, 0, 0, 0, 0x12, 0x34, 0, 1}
		binary.BigEndian.PutUint16(echo4[2:], checksum(echo4))
		for _, dst := range []string{"192.0.2.1", "192.0.2.70"} {
			if _, err := pc4.WriteTo(echo4, &net.IPAddr{IP: net.ParseIP(dst)}); err != nil {
				t.Fatal(err)
			}
		}
		pc6, err := net.ListenPacket("ip6:ipv6-icmp", "2001:db8:1::10")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pc6.Close() }()
		echo6 := []byte{128, 0, 0, 0, 0x12, 0x34, 0, 1}
		for _, dst := range []string{"2001:db8:1::1", "2001:db8:2::10"} {
			if _, err := pc6.WriteTo(echo6, &net.IPAddr{IP: net.ParseIP(dst)}); err != nil {
				t.Fatal(err)
			}
		}
	})
	if n := waitForCounter(ctx, t, x, "zone_lan/zone-default", beforeUDP+8); n < beforeUDP+8 {
		t.Errorf("zone_lan/zone-default = %d after UDP+ping, want >= %d", n, beforeUDP+8)
	}
	wantProhibited := map[string]bool{
		"udp:192.0.2.1":        false,
		"udp:192.0.2.70":       false,
		"udp:2001:db8:1::1":    false,
		"udp:2001:db8:2::10":   false,
		"icmp:192.0.2.1":       false,
		"icmp:192.0.2.70":      false,
		"icmp6:2001:db8:1::1":  false,
		"icmp6:2001:db8:2::10": false,
	}
	for _, f := range drainFrames(t, lanCap, 500*time.Millisecond) {
		proto, dst, ok := parseICMPProhibited(f, eth1.HardwareAddr)
		if !ok {
			continue
		}
		var tag string
		switch proto {
		case syscall.IPPROTO_UDP:
			tag = "udp:" + dst.String()
		case syscall.IPPROTO_ICMP:
			tag = "icmp:" + dst.String()
		case syscall.IPPROTO_ICMPV6:
			tag = "icmp6:" + dst.String()
		}
		if _, exists := wantProhibited[tag]; exists {
			wantProhibited[tag] = true
		}
	}
	for k, seen := range wantProhibited {
		if !seen {
			t.Errorf("no admin-prohibited reply seen for %s", k)
		}
	}

	silentCap := capture(t, eth3)
	for _, target := range []string{"192.0.2.129:7000", "[2001:db8:3::1]:7000", "192.0.2.70:7000", "[2001:db8:2::10]:7000"} {
		err := dial(t, silentNS, target, 300*time.Millisecond)
		if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("silent zone to %s: err = %v, want timeout", target, err)
		}
	}
	if n := waitForCounter(ctx, t, x, "zone_silent/zone-unmatched", 4); n < 4 {
		t.Errorf("zone_silent/zone-unmatched = %d, want >= 4", n)
	}
	for _, f := range drainFrames(t, silentCap, 200*time.Millisecond) {
		if isAnswerOrProbe(f, eth3.HardwareAddr, net.ParseIP("192.0.2.130"), net.ParseIP("2001:db8:3::10")) {
			t.Errorf("silent zone sent an answer or probe back (%d bytes)", len(f))
		}
	}

	wanCap := capture(t, eth0)
	for _, target := range []string{"198.51.100.2:7000", "[2001:db8:ff::2]:7000", "192.0.2.70:7000", "[2001:db8:2::10]:7000"} {
		err := dial(t, wanNS, target, 300*time.Millisecond)
		if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("external zone to %s: err = %v, want timeout", target, err)
		}
	}
	if n := waitForCounter(ctx, t, x, "zone_wan/zone-unmatched", 4); n < 4 {
		t.Errorf("zone_wan/zone-unmatched = %d, want >= 4", n)
	}
	for _, f := range drainFrames(t, wanCap, 200*time.Millisecond) {
		if isAnswerOrProbe(f, eth0.HardwareAddr, net.ParseIP("198.51.100.1"), net.ParseIP("2001:db8:ff::1")) {
			t.Errorf("external zone sent an answer or probe back (%d bytes)", len(f))
		}
	}

	unassignedCap := capture(t, eth4)
	beforeUnassigned := readCounters(ctx, t, x)
	for _, target := range []string{"192.0.2.193:7000", "[2001:db8:4::1]:7000", "192.0.2.70:7000", "[2001:db8:2::10]:7000"} {
		err := dial(t, unassignedNS, target, 300*time.Millisecond)
		if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("unassigned interface to %s: err = %v, want timeout", target, err)
		}
	}
	wantIn := beforeUnassigned["input/default-drop"].Packets + 2
	if n := waitForCounter(ctx, t, x, "input/default-drop", wantIn); n < wantIn {
		t.Errorf("input/default-drop = %d, want >= %d", n, wantIn)
	}
	wantFwd := beforeUnassigned["forward/default-drop"].Packets + 2
	if n := waitForCounter(ctx, t, x, "forward/default-drop", wantFwd); n < wantFwd {
		t.Errorf("forward/default-drop = %d, want >= %d", n, wantFwd)
	}
	for _, f := range drainFrames(t, unassignedCap, 200*time.Millisecond) {
		if isAnswerOrProbe(f, eth4.HardwareAddr, net.ParseIP("192.0.2.194"), net.ParseIP("2001:db8:4::10")) {
			t.Errorf("unassigned interface sent an answer or probe back (%d bytes)", len(f))
		}
	}

	for _, f := range drainFrames(t, farCap, 200*time.Millisecond) {
		if isAnswerOrProbe(f, eth2.HardwareAddr, net.ParseIP("192.0.2.70"), net.ParseIP("2001:db8:2::10")) {
			t.Errorf("a refused packet reached the far link eth2 (%d bytes)", len(f))
		}
	}
	for _, s := range append(routerRefused, dmzRefused...) {
		if got := s.seen(); len(got) != 0 {
			t.Errorf("a refused listener accepted connections from %v", got)
		}
	}

	if err := dial(t, lanNS, "192.0.2.70:7002", 2*time.Second); err != nil {
		t.Fatalf("first connection under shared limit: %v", err)
	}
	if got := waitSeen(t, dmzLimited); len(got) != 1 {
		t.Fatalf("limited listener saw %v, want 1 connection", got)
	}
	_ = drainFrames(t, lanCap, 50*time.Millisecond)
	_ = drainFrames(t, farCap, 50*time.Millisecond)
	beforeLimit := readCounters(ctx, t, x)["zone_lan/zone-default"].Packets
	err = dial(t, lanNS, "192.0.2.70:7002", 400*time.Millisecond)
	if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("second connection over shared limit: err = %v, want silent timeout", err)
	}
	if n := waitForCounter(ctx, t, x, "zone_lan/zone-default", beforeLimit+1); n <= beforeLimit {
		t.Errorf("zone_lan/zone-default = %d, want > %d for over-limit drop", n, beforeLimit)
	}
	for _, f := range drainFrames(t, lanCap, 200*time.Millisecond) {
		if s, ok := parseTCP(f); ok && bytes.Equal(f[6:12], eth1.HardwareAddr) && s.sport == 7002 && s.flags&tcpRST != 0 {
			t.Errorf("over-limit connection received a TCP reset: %+v", s)
		}
	}
	for _, f := range drainFrames(t, farCap, 200*time.Millisecond) {
		if s, ok := parseTCP(f); ok && bytes.Equal(f[6:12], eth2.HardwareAddr) && s.dport == 7002 && s.flags&tcpSYN != 0 {
			t.Errorf("over-limit SYN reached the far link: %+v", s)
		}
	}
	if got := dmzLimited.seen(); len(got) != 1 {
		t.Errorf("limited listener saw %v after over-limit attempt, want still 1", got)
	}
}

// A packet arriving in a refusing zone from a source the routes do not put on
// the arriving link (another zone's network, or an address routed out the WAN)
// is dropped silently in both IPv4 and IPv6, with no answer or neighbour probe
// on any link. allowUnroutedIPv6 is enabled so block-spoofed does not catch
// the IPv6 packets first.
func TestOffLinkSourceDropsSilentlyInKernel(t *testing.T) {
	if !netnstest.Enter(t, "nft") {
		return
	}
	quietIPv6(t)
	routeAll(t)
	noICMPRatelimit(t)

	wan := netnstest.Dummy(t, "eth0", "198.51.100.2/24", "2001:db8:ff::2/64")
	route(t, "default", "198.51.100.1", "eth0")
	route(t, "default6", "2001:db8:ff::1", "eth0")
	lan := netnstest.Dummy(t, "eth1", "192.0.2.1/26", "2001:db8:1::1/64")
	guest, peer := vethPair(t, "eth2", "peer2", "192.0.2.65/26")
	netnstest.AddAddr(t, guest.Index, netip.MustParsePrefix("2001:db8:2::1/64"))

	cfg := &model.Config{
		Version: model.SchemaVersion,
		System:  model.System{Hostname: "fw", Management: model.Management{WebPort: 443, SSHPort: 22}},
		Zones: []model.Zone{
			{Name: "wan", External: true},
			{Name: "lan"},
			{Name: "guest"},
		},
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.2/24"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:ff::2/64"}},
			{Name: "eth1", Zone: "lan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/26"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}},
			{Name: "eth2", Zone: "guest", Enabled: true, AllowUnroutedIPv6: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.65/26"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:2::1/64"}},
		},
		NAT: model.NAT{Outbound: model.OutboundNAT{Mode: model.OutboundAutomatic}},
	}
	ruleset, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	x := &Exec{}
	if err := x.Apply(ctx, ruleset); err != nil {
		t.Fatal(err)
	}

	listeners := []*server{
		listenHere(t, "192.0.2.65:7000"),
		listenHere(t, "[2001:db8:2::1]:7000"),
	}
	listenUDP(t, nil, "udp4", "192.0.2.65:7001")
	listenUDP(t, nil, "udp6", "[2001:db8:2::1]:7001")

	wanCap := capture(t, wan)
	lanCap := capture(t, lan)
	guestCap := capture(t, guest)

	lanHost4, wanHost4 := net.ParseIP("192.0.2.10"), net.ParseIP("203.0.113.9")
	lanHost6, wanHost6 := net.ParseIP("2001:db8:1::10"), net.ParseIP("2001:db8:ee::9")
	dst4, dst6 := net.ParseIP("192.0.2.65"), net.ParseIP("2001:db8:2::1")

	for _, frame := range [][]byte{
		synFrame(guest.HardwareAddr, peer.HardwareAddr, lanHost4, dst4, 41001, 7000),
		synFrame(guest.HardwareAddr, peer.HardwareAddr, wanHost4, dst4, 41002, 7000),
		udpFrame(guest.HardwareAddr, peer.HardwareAddr, wanHost4, dst4, 41003, 7001),
		tcp6Frame(guest.HardwareAddr, peer.HardwareAddr, lanHost6, dst6, 41004, 7000, tcpSYN, 100, 0),
		tcp6Frame(guest.HardwareAddr, peer.HardwareAddr, wanHost6, dst6, 41005, 7000, tcpSYN, 101, 0),
		udpFrame(guest.HardwareAddr, peer.HardwareAddr, wanHost6, dst6, 41006, 7001),
	} {
		sendFrame(t, peer, guest, frame)
	}

	if n := waitForCounter(ctx, t, x, "zone_guest/zone-default", 6); n != 6 {
		t.Errorf("zone_guest/zone-default = %d, want 6", n)
	}
	if n := readCounters(ctx, t, x)[RawChain+"/"+kindSpoofed].Packets; n != 0 {
		t.Errorf("%s counted %d packets, want 0 (allowUnroutedIPv6 is set)", kindSpoofed, n)
	}

	targets := []net.IP{
		lanHost4, wanHost4, net.ParseIP("198.51.100.1"),
		lanHost6, wanHost6, net.ParseIP("2001:db8:ff::1"),
	}
	for _, link := range []struct {
		name string
		fd   int
		mac  net.HardwareAddr
	}{
		{"wan", wanCap, wan.HardwareAddr},
		{"lan", lanCap, lan.HardwareAddr},
		{"guest", guestCap, guest.HardwareAddr},
	} {
		for _, f := range drainFrames(t, link.fd, 300*time.Millisecond) {
			if isAnswerOrProbe(f, link.mac, targets...) {
				t.Errorf("off-link source provoked a frame on %s (%d bytes)", link.name, len(f))
			}
		}
	}
	for _, s := range listeners {
		if got := s.seen(); len(got) != 0 {
			t.Errorf("listener accepted off-link connection from %v", got)
		}
	}
}

// Broadcast, IPv4 multicast, and IPv6 multicast bursts are dropped ahead of
// the reject without answering, sampled separately so a unicast reject beside
// the burst is still logged. In a zone with one loud and one quiet interface,
// only the loud interface logs.
func TestBroadcastMulticastAndLoggingScopeInKernel(t *testing.T) {
	if !netnstest.Enter(t, "nft") {
		return
	}
	quietIPv6(t)
	routeAll(t)
	noICMPRatelimit(t)

	netnstest.Dummy(t, "eth0", "198.51.100.2/24", "2001:db8:ff::2/64")
	route(t, "default", "198.51.100.1", "eth0")
	route(t, "default6", "2001:db8:ff::1", "eth0")

	loud, loudPeer := vethPair(t, "eth1", "peer1", "192.0.2.1/26")
	netnstest.AddAddr(t, loud.Index, netip.MustParsePrefix("2001:db8:1::1/64"))
	quiet, quietPeer := vethPair(t, "eth2", "peer2", "192.0.2.65/26")
	netnstest.AddAddr(t, quiet.Index, netip.MustParsePrefix("2001:db8:2::1/64"))

	// Permanent neighbours so the router can emit a TCP reset immediately
	// without waiting on ARP/NDP.
	for _, n := range []netlink.Neighbour{
		{LinkIndex: loud.Index, Family: syscall.AF_INET, State: 0x80, IP: net.ParseIP("192.0.2.10").To4(), HardwareAddr: loudPeer.HardwareAddr},
		{LinkIndex: loud.Index, Family: syscall.AF_INET6, State: 0x80, IP: net.ParseIP("2001:db8:1::10").To16(), HardwareAddr: loudPeer.HardwareAddr},
		{LinkIndex: quiet.Index, Family: syscall.AF_INET, State: 0x80, IP: net.ParseIP("192.0.2.70").To4(), HardwareAddr: quietPeer.HardwareAddr},
	} {
		if err := netlink.AddNeighbour(n); err != nil {
			t.Fatal(err)
		}
	}

	logOn, logOff := true, false
	cfg := &model.Config{
		Version: model.SchemaVersion,
		System:  model.System{Hostname: "fw", Management: model.Management{WebPort: 443, SSHPort: 22}},
		Zones: []model.Zone{
			{Name: "wan", External: true},
			{Name: "lan"},
		},
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.2/24"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:ff::2/64"}},
			{Name: "eth1", Zone: "lan", Enabled: true, LogDrops: &logOn, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/26"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}},
			{Name: "eth2", Zone: "lan", Enabled: true, LogDrops: &logOff, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.65/26"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:2::1/64"}},
		},
		NAT: model.NAT{Outbound: model.OutboundNAT{Mode: model.OutboundAutomatic}},
	}
	ruleset, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	x := &Exec{}
	if err := x.Apply(ctx, ruleset); err != nil {
		t.Fatal(err)
	}

	l1 := listenHere(t, "192.0.2.1:7000")
	l2 := listenHere(t, "192.0.2.65:7000")

	lg, err := netlink.OpenLog(LogGroup)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logged []netlink.LogPacket
	reading, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = lg.Read(reading, func(p netlink.LogPacket) {
			mu.Lock()
			logged = append(logged, p)
			mu.Unlock()
		}, func(error) {})
	}()
	defer func() { stop(); <-done; _ = lg.Close() }()

	loudCap := capture(t, loud)

	bcastMAC := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	mcast4MAC := net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}
	mcast6MAC := net.HardwareAddr{0x33, 0x33, 0x00, 0x00, 0x00, 0x01}
	src4, src6 := net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8:1::10")
	const perKind = 10
	const burst = perKind * 3
	for i := range perKind {
		sport := uint16(42000 + i)
		sendFrame(t, loudPeer, loud, udpFrame(bcastMAC, loudPeer.HardwareAddr, src4, net.ParseIP("192.0.2.63"), sport, 9999))
		sendFrame(t, loudPeer, loud, udpFrame(mcast4MAC, loudPeer.HardwareAddr, src4, net.ParseIP("224.0.0.1"), sport, 9999))
		sendFrame(t, loudPeer, loud, udpFrame(mcast6MAC, loudPeer.HardwareAddr, src6, net.ParseIP("ff02::1"), sport, 9999))
	}
	sendFrame(t, loudPeer, loud, synFrame(loud.HardwareAddr, loudPeer.HardwareAddr, src4, net.ParseIP("192.0.2.1"), 43000, 7000))

	sendFrame(t, quietPeer, quiet, synFrame(quiet.HardwareAddr, quietPeer.HardwareAddr, net.ParseIP("192.0.2.70"), net.ParseIP("192.0.2.65"), 43001, 7000))
	sendFrame(t, quietPeer, quiet, udpFrame(bcastMAC, quietPeer.HardwareAddr, net.ParseIP("192.0.2.70"), net.ParseIP("192.0.2.127"), 43002, 9999))

	const total = burst + 3
	if n := waitForCounter(ctx, t, x, "zone_lan/zone-default", total); n < total {
		t.Fatalf("zone_lan/zone-default = %d, want >= %d", n, total)
	}

	var sawRST bool
	for _, f := range drainFrames(t, loudCap, 400*time.Millisecond) {
		if len(f) < 14 || !bytes.Equal(f[6:12], loud.HardwareAddr) {
			continue
		}
		if s, ok := parseTCP(f); ok && s.sport == 7000 && s.dport == 43000 && s.flags&tcpRST != 0 {
			sawRST = true
			continue
		}
		if _, _, ok := parseICMPProhibited(f, loud.HardwareAddr); ok {
			t.Errorf("broadcast or multicast burst provoked an ICMP refusal")
		}
	}
	if !sawRST {
		t.Error("unicast SYN beside the burst did not receive a TCP reset")
	}

	// nflog hands packets over in batches, within about a second.
	time.Sleep(1500 * time.Millisecond)
	mu.Lock()
	snapshot := append([]netlink.LogPacket(nil), logged...)
	mu.Unlock()

	var dropLoud, rejectLoud, anyQuiet int
	for _, p := range snapshot {
		if p.InDev == quiet.Index {
			anyQuiet++
		}
		if p.InDev != loud.Index {
			continue
		}
		switch {
		case strings.HasPrefix(p.Prefix, "ostiole:z:lan:drop:"):
			dropLoud++
		case strings.HasPrefix(p.Prefix, "ostiole:z:lan:reject:"):
			rejectLoud++
		}
	}
	if dropLoud == 0 || dropLoud >= burst {
		t.Errorf("loud broadcast/multicast drops logged = %d of %d, want between 1 and %d", dropLoud, burst, burst-1)
	}
	if rejectLoud < 1 {
		t.Errorf("unicast reject beside the burst was not logged (rejectLoud=%d)", rejectLoud)
	}
	if anyQuiet != 0 {
		t.Errorf("quiet interface logged %d packets, want 0", anyQuiet)
	}
	for _, s := range []*server{l1, l2} {
		if got := s.seen(); len(got) != 0 {
			t.Errorf("listener accepted refused connection from %v", got)
		}
	}
}

// A WireGuard peer in an internal zone gets refusals back through the tunnel.
// A peer whose Theirs network overlaps the LAN is dropped silently by the
// off-link check, with no reset or neighbour probe leaking onto the LAN.
func TestRefusalWireGuardInKernel(t *testing.T) {
	if !wgKernel(t) {
		return
	}
	quietIPv6(t)
	routeAll(t)
	noICMPRatelimit(t)

	routerDevKey, phoneKey := wgKey(t), wgKey(t)
	routerSiteKey, cabinKey := wgKey(t), wgKey(t)

	lanNS := netnstest.NewNS(t)
	wanNS := netnstest.NewNS(t)
	phoneNS := netnstest.NewNS(t)
	cabinNS := netnstest.NewNS(t)
	cabinLAN := netnstest.NewNS(t)

	cable(t, "eth1", "lan0", lanNS)
	addrs(t, "eth1", "192.0.2.1/24")
	netnstest.Do(t, lanNS, func() {
		addrs(t, "lan0", "192.0.2.10/24", "192.0.2.20/24")
		route(t, "default", "192.0.2.1", "lan0")
	})

	cable(t, "eth0", "wan0", wanNS)
	addrs(t, "eth0", "198.51.100.2/24")
	route(t, "default", "198.51.100.1", "eth0")
	netnstest.Do(t, wanNS, func() {
		routeAll(t)
		addrs(t, "wan0", "198.51.100.1/24")
		cable(t, "toPhone", "p0", phoneNS)
		addrs(t, "toPhone", "203.0.113.1/26")
		cable(t, "toCabin", "c0", cabinNS)
		addrs(t, "toCabin", "203.0.113.65/26")
	})

	netnstest.Do(t, phoneNS, func() {
		addrs(t, "p0", "203.0.113.10/26")
		route(t, "default", "203.0.113.1", "p0")
		wgDevice(t, "wg0", phoneKey, 0, []netlink.WireGuardPeerConfig{{
			PublicKey:  routerDevKey.PublicKey().Bytes(),
			Endpoint:   netip.MustParseAddrPort("198.51.100.2:51820"),
			AllowedIPs: prefixes("198.18.0.1/32", "192.0.2.0/24"),
		}}, "198.18.0.2/24")
		route(t, "192.0.2.0/24", "", "wg0")
	})

	netnstest.Do(t, cabinNS, func() {
		routeAll(t)
		addrs(t, "c0", "203.0.113.70/26")
		route(t, "default", "203.0.113.65", "c0")
		cable(t, "clan1", "host0", cabinLAN)
		addrs(t, "clan1", "192.0.2.1/24")
		wgDevice(t, "wg0", cabinKey, 0, []netlink.WireGuardPeerConfig{{
			PublicKey:  routerSiteKey.PublicKey().Bytes(),
			Endpoint:   netip.MustParseAddrPort("198.51.100.2:51821"),
			AllowedIPs: prefixes("198.18.1.1/32", "198.18.200.0/24"),
		}}, "198.18.1.2/30")
		route(t, "198.18.200.0/24", "", "wg0")
	})
	netnstest.Do(t, cabinLAN, func() {
		addrs(t, "host0", "192.0.2.20/24")
		route(t, "default", "192.0.2.1", "host0")
	})

	wgDevice(t, "wg0", routerDevKey, 51820, []netlink.WireGuardPeerConfig{{
		PublicKey:  phoneKey.PublicKey().Bytes(),
		AllowedIPs: prefixes("198.18.0.2/32"),
	}}, "198.18.0.1/24")
	wgDevice(t, "wg2", routerSiteKey, 51821, []netlink.WireGuardPeerConfig{{
		PublicKey:  cabinKey.PublicKey().Bytes(),
		AllowedIPs: prefixes("198.18.1.2/32", "192.0.2.0/24"),
	}}, "198.18.1.1/30")
	// What networkd adds for the shown prefix; the real network has no route
	// in the main table for wg2 because it overlaps eth1.
	route(t, "198.18.201.0/24", "", "wg2")

	cfg := &model.Config{
		Version: model.SchemaVersion,
		System:  model.System{Hostname: "fw", Management: model.Management{WebPort: 443, SSHPort: 22}},
		Zones: []model.Zone{
			{Name: "wan", External: true},
			{Name: "lan"},
			{Name: "devices"},
			{Name: "sites"},
		},
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.2/24"}, IPv6: model.IPv6{Mode: model.AddrNone}},
			{Name: "eth1", Zone: "lan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/24"}, IPv6: model.IPv6{Mode: model.AddrNone}},
			{
				Name: "wg0", Zone: "devices", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.18.0.1/24"}, IPv6: model.IPv6{Mode: model.AddrNone},
				WireGuard: &model.WireGuard{
					PrivateKey: b64(routerDevKey.Bytes()), ListenPort: 51820,
					Peers: []model.WireGuardPeer{{
						Name: "phone", Enabled: true, PublicKey: b64(phoneKey.PublicKey().Bytes()),
						AllowedIPs: []string{"198.18.0.2/32"},
					}},
				},
			},
			{
				Name: "wg2", Zone: "sites", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.18.1.1/30"}, IPv6: model.IPv6{Mode: model.AddrNone},
				WireGuard: &model.WireGuard{
					PrivateKey: b64(routerSiteKey.Bytes()), ListenPort: 51821,
					Peers: []model.WireGuardPeer{{
						Name: "cabin", Enabled: true, PublicKey: b64(cabinKey.PublicKey().Bytes()),
						AllowedIPs: []string{"198.18.1.2/32", "192.0.2.0/24"},
						Theirs:     []model.NetMap{{Network: "192.0.2.0/24", As: "198.18.201.0/24"}},
						Ours:       []model.NetMap{{Network: "192.0.2.0/24", As: "198.18.200.0/24"}},
					}},
				},
			},
		},
		NAT: model.NAT{Outbound: model.OutboundNAT{Mode: model.OutboundAutomatic}},
	}
	ruleset, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	x := &Exec{}
	if err := x.Apply(ctx, ruleset); err != nil {
		t.Fatal(err)
	}
	if err := policy.NewInstaller(slog.New(slog.DiscardHandler)).Sync(policy.Translations(cfg)); err != nil {
		t.Fatal(err)
	}

	routerListen := listenHere(t, "198.18.0.1:7000")
	lanListen := listen(t, lanNS, "192.0.2.10:7000")
	eth1 := netnstest.Link(t, "eth1")
	lanCap := capture(t, eth1)

	for _, target := range []string{"198.18.0.1:7000", "192.0.2.10:7000"} {
		start := time.Now()
		err := dial(t, phoneNS, target, 2*time.Second)
		elapsed := time.Since(start)
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("phone to %s: err = %v, want ECONNREFUSED", target, err)
		}
		if elapsed >= time.Second {
			t.Errorf("phone to %s took %v, want < 1s", target, elapsed)
		}
	}
	if n := waitForCounter(ctx, t, x, "zone_devices/zone-default", 2); n < 2 {
		t.Errorf("zone_devices/zone-default = %d, want >= 2", n)
	}

	err = dial(t, cabinLAN, "198.18.200.10:7000", 500*time.Millisecond)
	if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("cabin to translated LAN: err = %v, want silent timeout", err)
	}
	if n := waitForCounter(ctx, t, x, "zone_sites/zone-default", 1); n < 1 {
		t.Errorf("zone_sites/zone-default = %d, want >= 1", n)
	}
	for _, f := range drainFrames(t, lanCap, 300*time.Millisecond) {
		if isAnswerOrProbe(f, eth1.HardwareAddr, net.ParseIP("192.0.2.20"), net.ParseIP("192.0.2.10")) {
			t.Errorf("WireGuard refusal leaked a frame onto the LAN (%d bytes)", len(f))
		}
	}
	for _, s := range []*server{routerListen, lanListen} {
		if got := s.seen(); len(got) != 0 {
			t.Errorf("listener accepted refused WireGuard connection from %v", got)
		}
	}
}

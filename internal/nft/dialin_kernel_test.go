package nft

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
)

// A tunnel's listen port in the kernel, in both families: a drop the
// operator writes on the WAN stops a dial-in from the sources it names,
// anyone else gets in, and a packet passing through to the same port on a
// LAN host is not this router's to accept.
func TestAWANRuleNarrowsWhoDialsInKernel(t *testing.T) {
	if !netnstest.Enter(t, "nft") {
		return
	}
	cfg := loadConfig(t, "testdata/wireguard-peers.json")
	cfg.Rules = append(cfg.Rules, model.Rule{
		ID: "abusers", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolUDP,
		Source:      model.Endpoint{Addresses: []string{"203.0.113.0/24", "2001:db8:bad::/48"}},
		Destination: model.Endpoint{Self: true, Ports: []string{"51820"}},
	})
	ctx, x, send := dialInRouter(t, cfg)

	for _, p := range []struct{ src, dst string }{
		{"203.0.113.9", "198.51.100.2"}, // a source the rule drops
		{"198.18.0.9", "198.51.100.2"},  // anyone else
		{"198.18.0.10", "192.168.1.50"}, // passing through to a LAN host
		{"2001:db8:bad::9", "2001:db8:100::2"},
		{"2001:db8:200::9", "2001:db8:100::2"},
		{"2001:db8:200::10", "2001:db8:1::50"},
	} {
		send(udp, p.src, p.dst, 51820)
	}

	// The passing packets reach the zone's end from forward, which is
	// where their drop is counted.
	expectCounters(ctx, t, x, map[string]uint64{
		"abusers":                    2,
		"zone_wan/service:wireguard": 2,
		"zone_wan/zone-unmatched":    2,
		"forward/default-drop":       2,
	})
}

// A source held for scanning still reaches WireGuard on this router, and
// nothing else: not another port, not TCP to the same one, not a host
// behind it. A scan with a forged source must not take the tunnel from
// the address it forged. Two tunnels listen, and the zone logs its drops.
func TestAHeldScannerStillReachesWireGuardInKernel(t *testing.T) {
	if !netnstest.Enter(t, "nft") {
		return
	}
	cfg := loadConfig(t, "testdata/wireguard-peers.json")
	cfg.Protection = protectedConfig(t).Protection
	for i := range cfg.Interfaces {
		if cfg.Interfaces[i].Name == "wg1" {
			cfg.Interfaces[i].WireGuard.ListenPort = 51821
		}
	}
	for i := range cfg.Zones {
		if cfg.Zones[i].Name == "wan" {
			cfg.Zones[i].LogDrops = true
		}
	}
	ctx, x, send := dialInRouter(t, cfg)
	for set, source := range map[string]string{"scanners_wan_v4": "192.0.2.10", "scanners_wan_v6": "2001:db8:77::"} {
		if out, err := exec.CommandContext(ctx, "nft", "add", "element", "inet", "ostiole", set, "{ "+source+" }").CombinedOutput(); err != nil {
			t.Fatalf("hold %s: %v\n%s", source, err, out)
		}
	}

	for _, src := range []string{"192.0.2.10", "2001:db8:77::10"} {
		router, inside := "198.51.100.2", "192.168.1.50"
		if net.ParseIP(src).To4() == nil {
			router, inside = "2001:db8:100::2", "2001:db8:1::50"
		}
		send(udp, src, router, 51820)
		send(udp, src, router, 51821)
		send(udp, src, router, 51822)
		send(tcp, src, router, 51820)
		send(udp, src, inside, 51820)
	}

	expectCounters(ctx, t, x, map[string]uint64{
		"zone_wan/service:wireguard":   4,
		"zone_wan/protect:scanner":     6,
		"zone_wan/log:protect-scanner": 6,
		"zone_wan/zone-unmatched":      0,
		"forward/default-drop":         0,
	})
}

const (
	udp = syscall.IPPROTO_UDP
	tcp = syscall.IPPROTO_TCP
)

// dialInRouter applies cfg's ruleset to a router whose WAN eth0 is
// 198.51.100.2/24 and 2001:db8:100::2/64, cabled to peer0, and whose LAN
// eth1 is 192.168.1.1/24 and 2001:db8:1::1/64, forwarding both families.
// send puts a UDP datagram or a TCP SYN from peer0 on the WAN.
func dialInRouter(t *testing.T, cfg *model.Config) (context.Context, *Exec, func(proto int, src, dst string, dport uint16)) {
	t.Helper()
	ruleset, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	quietIPv6(t)
	if err := netlink.AddVeth("eth0", "peer0"); err != nil {
		t.Fatalf("add veth: %v", err)
	}
	wan := netnstest.Link(t, "eth0")
	peer := netnstest.Link(t, "peer0")
	for _, l := range []netlink.Link{wan, peer} {
		if err := netlink.SetLinkUp(l.Index); err != nil {
			t.Fatal(err)
		}
	}
	netnstest.AddAddr(t, wan.Index, netip.MustParsePrefix("198.51.100.2/24"))
	netnstest.AddAddr(t, wan.Index, netip.MustParsePrefix("2001:db8:100::2/64"))
	netnstest.Dummy(t, "eth1", "192.168.1.1/24", "2001:db8:1::1/64")
	for path, value := range map[string]string{
		"/proc/sys/net/ipv4/ip_forward":          "1",
		"/proc/sys/net/ipv6/conf/all/forwarding": "1",
		"/proc/sys/net/ipv4/conf/all/rp_filter":  "0",
		"/proc/sys/net/ipv4/conf/eth0/rp_filter": "0",
	} {
		if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	x := &Exec{}
	if err := x.Apply(ctx, ruleset); err != nil {
		t.Fatal(err)
	}
	var sport uint16 = 40000
	send := func(proto int, src, dst string, dport uint16) {
		sport++
		from, to := net.ParseIP(src), net.ParseIP(dst)
		frame := udpFrame(wan.HardwareAddr, peer.HardwareAddr, from, to, sport, dport)
		switch {
		case proto == tcp && from.To4() == nil:
			frame = syn6Frame(wan.HardwareAddr, peer.HardwareAddr, from, to, sport, dport)
		case proto == tcp:
			frame = synFrame(wan.HardwareAddr, peer.HardwareAddr, from, to, sport, dport)
		}
		sendFrame(t, peer, wan, frame)
	}
	return ctx, x, send
}

// expectCounters waits until every packet want names has been counted,
// or three seconds pass, and checks each count from one reading.
func expectCounters(ctx context.Context, t *testing.T, x *Exec, want map[string]uint64) {
	t.Helper()
	var total uint64
	for _, n := range want {
		total += n
	}
	var got Counters
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		raw, err := x.ListTableJSON(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got, err = ParseCounters(raw); err != nil {
			t.Fatal(err)
		}
		sum := uint64(0)
		for key := range want {
			sum += got[key].Packets
		}
		if sum >= total {
			break
		}
	}
	for key, n := range want {
		if got[key].Packets != n {
			t.Errorf("%s counted %d packets, want %d", key, got[key].Packets, n)
		}
	}
}

// udpFrame builds an Ethernet frame carrying one UDP datagram with an
// empty payload, in the family of its addresses, at a hop limit that
// survives forwarding. IPv4 goes without a checksum, which it allows.
func udpFrame(dstMAC, srcMAC net.HardwareAddr, src, dst net.IP, sport, dport uint16) []byte {
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], dport)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	if src.To4() == nil {
		pseudo := append(append(append([]byte{}, src.To16()...), dst.To16()...), 0, 0, 0, byte(len(udp)), 0, 0, 0, syscall.IPPROTO_UDP)
		binary.BigEndian.PutUint16(udp[6:], checksum(append(pseudo, udp...)))
		return ipv6Frame(dstMAC, srcMAC, src, dst, syscall.IPPROTO_UDP, 64, udp)
	}
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(udp)))
	ip[8], ip[9] = 64, syscall.IPPROTO_UDP
	copy(ip[12:], src.To4())
	copy(ip[16:], dst.To4())
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	frame := append(append(append([]byte{}, dstMAC...), srcMAC...), 0x08, 0x00)
	return append(append(frame, ip...), udp...)
}

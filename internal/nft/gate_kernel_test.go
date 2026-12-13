package nft

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
)

// A rule that drops what is not in a list drops nothing while the gate is
// empty, and once the gate is filled drops a source outside the list alone.
func TestAnEmptyGateHoldsAnInvertedRuleInKernel(t *testing.T) {
	if !netnstest.Enter(t, "nft") {
		return
	}
	cfg := loadConfig(t, "testdata/proxy.json")
	cfg.Aliases = append(cfg.Aliases, geoAlias(),
		model.Alias{Name: "svc", Type: model.AliasPorts, Entries: []string{"https://example.invalid/ports.txt"}})
	cfg.Rules = append([]model.Rule{
		{ID: "drop-foreign", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Source: model.Endpoint{Alias: "geo", NotAddresses: true}, Destination: model.Endpoint{Self: true, Ports: []string{"8443"}}},
		{ID: "not-svc", Enabled: true, Zone: "wan", Action: model.ActionReject, Protocol: model.ProtocolTCPUDP,
			Destination: model.Endpoint{PortAlias: "svc", NotPorts: true}},
		{ID: "seen", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Self: true, Ports: []string{"8443"}}},
	}, cfg.Rules...)
	ruleset, err := RenderWithFeeds(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	wan, peer := vethPair(t, "eth0", "peer0", "203.0.113.2/24")
	// The listed source is off the link: a route makes it a neighbour,
	// and with reverse path filtering off the SYN reaches the input chain.
	if err := netlink.AddRoute(netlink.Route{LinkIndex: wan.Index, Dst: &net.IPNet{IP: net.ParseIP("198.51.100.0"), Mask: net.CIDRMask(24, 32)}}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/proc/sys/net/ipv4/conf/all/rp_filter", "/proc/sys/net/ipv4/conf/eth0/rp_filter"} {
		if err := os.WriteFile(path, []byte("0"), 0o644); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	x := &Exec{}
	if err := x.Apply(ctx, ruleset); err != nil {
		t.Fatalf("%v\n%s", err, ruleset)
	}
	router := net.ParseIP("203.0.113.2")
	send := func(src string, sport uint16) {
		sendFrame(t, peer, wan, synFrame(wan.HardwareAddr, peer.HardwareAddr, net.ParseIP(src), router, sport, 8443))
	}
	// Once a SYN counts on "seen", it has passed "drop-foreign": one read
	// of that counter (want 0) says what it did.
	send("203.0.113.50", 40000)
	if n := waitForCounter(ctx, t, x, "seen", 1); n != 1 {
		t.Fatalf("the first SYN reached the rule after: %d, want 1", n)
	}
	if n := waitForCounter(ctx, t, x, "drop-foreign", 0); n != 0 {
		t.Errorf("with the gate empty the rule dropped %d packets", n)
	}
	fill := "flush set inet ostiole alias_geo_v4\nadd element inet ostiole alias_geo_v4 { 198.51.100.0/24 }\n" +
		"add element inet ostiole alias_geo_ready { " + gateElement + " }\n"
	if err := x.Apply(ctx, fill); err != nil {
		t.Fatal(err)
	}
	send("198.51.100.7", 40001)
	if n := waitForCounter(ctx, t, x, "seen", 2); n != 2 {
		t.Errorf("a source in the list did not pass: %d, want 2", n)
	}
	if n := waitForCounter(ctx, t, x, "drop-foreign", 0); n != 0 {
		t.Errorf("a source in the list was dropped (%d)", n)
	}
	send("203.0.113.51", 40002)
	if n := waitForCounter(ctx, t, x, "drop-foreign", 1); n != 1 {
		t.Errorf("a source outside the list: %d drops, want 1", n)
	}
}

// A rule that sends traffic by a gateway marks it while an inverted list
// it names is unknown: unmarked, it would leave by the default route, where
// the kill switch cannot see it.
func TestAnEmptyGateLeavesTheGatewayMarkInKernel(t *testing.T) {
	if !netnstest.Enter(t, "nft") {
		return
	}
	cfg := loadConfig(t, "testdata/policy.json")
	cfg.Aliases = append(cfg.Aliases, geoAlias())
	for i := range cfg.Rules {
		if cfg.Rules[i].ID == "guest-kiosk" {
			cfg.Rules[i].Destination = model.Endpoint{Alias: "geo", NotAddresses: true}
		}
	}
	ruleset, err := RenderWithFeeds(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	guest, peer := vethPair(t, "eth3", "peer3", "192.168.9.1/24")
	wan := netnstest.Dummy(t, "eth0", "203.0.113.2/24")
	netnstest.Dummy(t, "eth1", "198.51.100.2/24")
	if err := netlink.AddRoute(netlink.Route{LinkIndex: wan.Index, Gw: net.ParseIP("203.0.113.1")}); err != nil {
		t.Fatal(err)
	}
	forwardIPv4(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	x := &Exec{}
	if err := x.Apply(ctx, ruleset); err != nil {
		t.Fatalf("%v\n%s", err, ruleset)
	}
	outWAN := capture(t, wan)
	sendFrame(t, peer, guest, tcpFrame(guest.HardwareAddr, peer.HardwareAddr,
		net.ParseIP("192.168.9.50"), net.ParseIP("198.18.0.7"), 40000, 443, tcpSYN, 1, 0))
	if n := waitForCounter(ctx, t, x, "forward/kill-switch:wan2_only", 1); n != 1 {
		t.Errorf("the kill switch counted %d packets, want 1: the SYN went unmarked", n)
	}
	if s, ok := nextSegment(t, outWAN, func(s tcpSegment) bool { return s.dport == 443 }, 300*time.Millisecond); ok {
		t.Errorf("%+v left by the WAN", s)
	}
}

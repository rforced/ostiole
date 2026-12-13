package nft

import (
	"context"
	"net"
	"testing"
	"time"

	"ostiole/internal/model"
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
	}, cfg.Rules...)
	ruleset, err := RenderWithFeeds(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	wan, peer := vethPair(t, "eth0", "peer0", "203.0.113.2/24")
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
	send("203.0.113.50", 40000)
	time.Sleep(300 * time.Millisecond)
	if n := waitForCounter(ctx, t, x, "drop-foreign", 1); n != 0 {
		t.Errorf("with the gate empty the rule dropped %d packets", n)
	}
	fill := "flush set inet ostiole alias_geo_v4\nadd element inet ostiole alias_geo_v4 { 198.51.100.0/24 }\n" +
		"add element inet ostiole alias_geo_ready { " + gateElement + " }\n"
	if err := x.Apply(ctx, fill); err != nil {
		t.Fatal(err)
	}
	send("198.51.100.7", 40001)
	time.Sleep(300 * time.Millisecond)
	if n := waitForCounter(ctx, t, x, "drop-foreign", 1); n != 0 {
		t.Errorf("a source in the list was dropped (%d)", n)
	}
	send("203.0.113.51", 40002)
	if n := waitForCounter(ctx, t, x, "drop-foreign", 1); n != 1 {
		t.Errorf("a source outside the list: %d drops, want 1", n)
	}
}

package explain

import (
	"flag"
	"net/netip"
	"os"
	"testing"

	"ostiole/internal/ai/propose"
	"ostiole/internal/model"
)

var update = flag.Bool("update", false, "rewrite golden files")

// golden compares got with a file of testdata, or writes it with -update.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := "testdata/" + name
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to write it)", err)
	}
	if got != string(want) {
		t.Errorf("%s differs from what is sent; run with -update to rewrite it and read the diff", path)
	}
}

// fixture is a small router with invented names and documentation ranges.
func fixture(t *testing.T) (*model.Config, []propose.Device) {
	t.Helper()
	cfg := model.Starter(model.StarterOptions{Hostname: "gate", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0", Services: true})
	cfg.Zones = append(cfg.Zones, model.Zone{Name: "guest"})
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "eth2", Zone: "guest", Enabled: true,
		IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"}, IPv6: model.IPv6{Mode: model.AddrNone}})
	cfg.Services.DHCP.StaticLeases = []model.StaticLease{
		{MAC: "00:00:5e:00:53:01", IP: "192.0.2.10", Hostname: "nas"},
	}
	cfg.Aliases = []model.Alias{
		{Name: "printers", Type: model.AliasHosts, Description: "The inkjet and the laser", Entries: []string{"192.0.2.12", "192.0.2.0/28", "https://lists.example.net/printers.txt?apikey=secretvalue"}},
		{Name: "webports", Type: model.AliasPorts, Entries: []string{"80", "443"}},
	}
	cfg.Rules = append(cfg.Rules,
		model.Rule{ID: "lan-print", Description: "Print from the lan", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Alias: "printers", Ports: []string{"631", "9100"}}},
		model.Rule{ID: "guest-drop", Enabled: true, Zone: "guest", Action: model.ActionDrop, Protocol: model.ProtocolAny})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the fixture is not valid: %v", err)
	}
	devs := []propose.Device{
		{Name: "tablet", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.50")}, MAC: "00:00:5e:00:53:06", Iface: "eth1"},
	}
	return cfg, devs
}

func hosts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}).String()
	}
	return out
}

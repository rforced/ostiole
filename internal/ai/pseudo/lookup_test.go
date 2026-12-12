package pseudo

import (
	"net/netip"
	"testing"

	"ostiole/internal/model"
)

// lookupFixture is a small router in documentation ranges.
func lookupFixture() (*model.Config, []Device) {
	cfg := &model.Config{
		Zones: []model.Zone{{Name: "lan"}, {Name: "guest"}, {Name: "wan", External: true}},
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.2/28"}},
			{Name: "eth1", Zone: "lan", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/24"},
				IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}},
			{Name: "wg0", Zone: "lan", Enabled: true, WireGuard: &model.WireGuard{}},
		},
		Gateways: []model.Gateway{{Name: "primary-uplink", Enabled: true, Interface: "eth0", Address: "198.51.100.1"}},
		Services: model.Services{
			DHCP: model.DHCPService{
				Enabled: true,
				Servers: []model.DHCPServer{{Interface: "eth1", Enabled: true, RangeStart: "192.0.2.100", RangeEnd: "192.0.2.199", Domain: "lan.example.org"}},
				StaticLeases: []model.StaticLease{
					{MAC: "00:00:5e:00:53:01", IP: "192.0.2.10", Hostname: "nas"},
				},
			},
			DNS: model.DNSServer{Enabled: true, Domain: "lan"},
		},
	}
	devs := []Device{
		{Name: "desktop", Addrs: addrs("192.0.2.51", "2001:db8:1::51"), MAC: "00:00:5e:00:53:07", Source: Lease},
		{Name: "duid-ll-box", Addrs: addrs("192.0.2.60"), DUID: "00:03:00:01:00:00:5e:00:53:04", Source: Lease},
		{Name: "duid-llt-box", Addrs: addrs("192.0.2.61"), DUID: "00:01:00:01:2b:6c:7d:8e:00:00:5e:00:53:05", Source: Lease},
	}
	return cfg, devs
}

func TestStandinOfConfigNames(t *testing.T) {
	cfg, devs := lookupFixture()
	m := Build(cfg, devs)
	for _, c := range []struct {
		kind Kind
		name string
	}{
		{Zone, "lan"}, {Zone, "wan"}, {Iface, "eth1"}, {Iface, "wg0"}, {GW, "primary-uplink"},
		{Domain, "lan.example.org"}, {Domain, "LAN.example.org."}, {Domain, "*.lan.example.org"},
	} {
		tok, ok := m.Standin(c.kind, c.name)
		if !ok {
			t.Errorf("Standin(%v, %q) missed", c.kind, c.name)
			continue
		}
		if k, ok := ParseToken(tok); !ok || k != c.kind {
			t.Errorf("Standin(%v, %q) = %q, not a token of that kind", c.kind, c.name, tok)
		}
		if v, err := m.Resolve(tok, c.kind); err != nil || v.Name == "" {
			t.Errorf("Standin(%v, %q) = %q does not resolve back: %v", c.kind, c.name, tok, err)
		}
	}
	again, _ := m.Standin(Zone, "lan")
	if first, _ := m.Standin(Zone, "lan"); first != again {
		t.Error("the stand-in of one name changed between lookups")
	}
	zl, _ := m.Standin(Zone, "lan")
	zw, _ := m.Standin(Zone, "wan")
	if zl == zw {
		t.Error("two zones share a stand-in")
	}
}

func TestStandinMisses(t *testing.T) {
	cfg, devs := lookupFixture()
	m := Build(cfg, devs)
	for _, c := range []struct {
		kind Kind
		name string
	}{
		{Zone, "nosuch"}, {Zone, "eth1"}, {Iface, "lan"}, {GW, "eth0"}, {Domain, "unknown.example.net"},
		{Zone, ""}, {Host, "nas"}, {Addr, "192.0.2.10"}, {Kind(0), "lan"},
	} {
		if tok, ok := m.Standin(c.kind, c.name); ok {
			t.Errorf("Standin(%v, %q) = %q, want a miss", c.kind, c.name, tok)
		}
	}
	var nilMap *Map
	if _, ok := nilMap.Standin(Zone, "lan"); ok {
		t.Error("a nil map found a zone")
	}
	if _, ok := nilMap.HostStandin("00:00:5e:00:53:01", ""); ok {
		t.Error("a nil map found a host")
	}
}

func TestHostStandinByMACDUIDAndAddress(t *testing.T) {
	cfg, devs := lookupFixture()
	m := Build(cfg, devs)

	byMAC, ok := m.HostStandin("00:00:5e:00:53:07", "")
	if !ok {
		t.Fatal("a leased device was not found by its MAC")
	}
	if k, _ := ParseToken(byMAC); k != Host {
		t.Fatalf("got %q, want a HOST stand-in", byMAC)
	}
	for name, got := range map[string]func() (string, bool){
		"MAC without separators, upper case": func() (string, bool) { return m.HostStandin("00005E005307", "") },
		"IPv4":                               func() (string, bool) { return m.HostStandin("", "", netip.MustParseAddr("192.0.2.51")) },
		"IPv6":                               func() (string, bool) { return m.HostStandin("", "", netip.MustParseAddr("2001:db8:1::51")) },
		"a miss then the address": func() (string, bool) {
			return m.HostStandin("00:00:5e:ff:ff:ff", "", netip.MustParseAddr("192.0.2.51"))
		},
	} {
		if tok, ok := got(); !ok || tok != byMAC {
			t.Errorf("%s: got %q, %v; want %q", name, tok, ok, byMAC)
		}
	}

	ll, ok := m.HostStandin("", "00:03:00:01:00:00:5e:00:53:04")
	if !ok {
		t.Fatal("a DUID-LL device was not found by its DUID")
	}
	if tok, ok := m.HostStandin("00:00:5e:00:53:04", ""); !ok || tok != ll {
		t.Errorf("the MAC inside a DUID-LL gave %q, %v; want %q", tok, ok, ll)
	}
	llt, ok := m.HostStandin("", "00010001-2b6c7d8e-00005e005305")
	if !ok || llt == ll {
		t.Errorf("a DUID-LLT gave %q, %v", llt, ok)
	}
	if tok, ok := m.HostStandin("00:00:5e:00:53:05", ""); !ok || tok != llt {
		t.Errorf("the MAC inside a DUID-LLT gave %q, %v; want %q", tok, ok, llt)
	}
}

func TestHostStandinStaticMappingAndMisses(t *testing.T) {
	cfg, devs := lookupFixture()
	m := Build(cfg, devs)
	nas, ok := m.HostStandin("00:00:5e:00:53:01", "")
	if !ok {
		t.Fatal("a static mapping was not found by its MAC")
	}
	if tok, ok := m.HostStandin("", "", netip.MustParseAddr("192.0.2.10")); !ok || tok != nas {
		t.Errorf("its address gave %q, %v; want %q", tok, ok, nas)
	}
	for name, mac := range map[string]string{"empty": "", "not hex": "not a mac", "short": "00:00:5e", "unknown": "00:00:5e:aa:bb:cc"} {
		if tok, ok := m.HostStandin(mac, mac); ok {
			t.Errorf("%s: got %q, want a miss", name, tok)
		}
	}
	if tok, ok := m.HostStandin("", "", netip.MustParseAddr("192.0.2.200")); ok {
		t.Errorf("an unknown address gave %q", tok)
	}
	if tok, ok := m.HostStandin("", ""); ok {
		t.Errorf("no identity gave %q", tok)
	}
	// An address that belongs to an interface, not a host, is no device.
	if tok, ok := m.HostStandin("", "", netip.MustParseAddr("192.0.2.1")); ok {
		t.Errorf("the router's own address gave %q", tok)
	}
}

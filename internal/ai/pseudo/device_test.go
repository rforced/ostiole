package pseudo

import (
	"fmt"
	"strings"
	"testing"

	"ostiole/internal/model"
)

func apartFixture() (*model.Config, []Device) {
	cfg := &model.Config{
		Zones: []model.Zone{{Name: "kids"}, {Name: "guest"}},
		Aliases: []model.Alias{
			{Name: "front_office", Type: model.AliasHosts}, {Name: "office_printer", Type: model.AliasHosts},
		},
		Services: model.Services{DHCP: model.DHCPService{StaticLeases: []model.StaticLease{
			staticLease("00:00:5e:00:53:10", "laptop", "192.168.1.10"), staticLease("00:00:5e:00:53:11", "tablet", "192.168.1.11"),
		}}},
	}
	var devs []Device
	for i, n := range []string{"jane-laptop", "office-jane", "jane-tablet-x2", "front-office-printer-jane", "kids-anna", "kids-anna's-ipad", "office-smith"} {
		devs = append(devs, Device{Name: n, MAC: fmt.Sprintf("00:00:5e:00:53:%02x", 0x20+i), Source: Lease})
	}
	return cfg, devs
}

func TestDeviceNameTypedApartIsRefused(t *testing.T) {
	cfg, devs := apartFixture()
	hint := func(typed, name, free string) string {
		return typed + " looks like the device " + name + ". Write " + name + " for the device, or leave out " + free + "."
	}
	for q, msg := range map[string]string{
		"block jane laptop":               hint("jane laptop", "jane-laptop", "jane"),
		"block jane_laptop":               hint("jane_laptop", "jane-laptop", "jane"),
		"block jane.laptop":               hint("jane.laptop", "jane-laptop", "jane"),
		"block jane - laptop":             hint("jane - laptop", "jane-laptop", "jane"),
		"block Jane Laptop after 22:00":   hint("Jane Laptop", "jane-laptop", "Jane"),
		"block jane tablet x2":            hint("jane tablet x2", "jane-tablet-x2", "jane and x2"),
		"allow front office printer jane": hint("front office printer jane", "front-office-printer-jane", "jane"),
		"block kids anna from gaming":     hint("kids anna", "kids-anna", "anna"),
		"allow kids-anna\u2019s ipad":     hint("kids-anna's ipad", "kids-anna's-ipad", "anna and ipad"),
	} {
		m := Build(cfg, devs)
		out, _, err := m.Question(q)
		if err == nil || err.Error() != msg {
			t.Errorf("%q -> %q, %v; want %q", q, out, err, msg)
		}
	}
	for q, want := range map[string]struct{ host, over string }{
		"block jane-laptop":               {"jane-laptop", "jane-laptop"},
		"block Jane-Laptop":               {"jane-laptop", "Jane-Laptop"},
		"block jane-tablet-x2":            {"jane-tablet-x2", "jane-tablet-x2"},
		"allow front-office-printer-jane": {"front-office-printer-jane", "front-office-printer-jane"},
		"allow kids-anna\u2019s-ipad":     {"kids-anna's-ipad", "kids-anna's-ipad"},
		"block office-jane":               {"office-jane", ""},
	} {
		m := Build(cfg, devs)
		out, amb, err := m.Question(q)
		host := tokenFor(t, m, Host, want.host)
		over := strings.Join(m.DeviceOver(), "|")
		if err != nil || !strings.HasSuffix(out, " "+host) || len(amb) != 0 || over != want.over {
			t.Errorf("%q -> %q %v %v over %q; want %s, no ambiguity, over %q", q, out, amb, err, over, host, want.over)
		}
	}
	m := Build(cfg, devs)
	for q, want := range map[string]string{
		"block the laptop":                       "block the " + tokenFor(t, m, Host, "laptop"),
		"allow front office":                     "allow " + tokenFor(t, m, Alias, "front_office"),
		"block tablet in kids":                   "block " + tokenFor(t, m, Host, "tablet") + " in " + tokenFor(t, m, Zone, "kids"),
		"allow kids to reach the office printer": "allow " + tokenFor(t, m, Zone, "kids") + " to reach the " + tokenFor(t, m, Alias, "office_printer"),
	} {
		if got := ask(t, m, q); got != want {
			t.Errorf("%q -> %q, want %q", q, got, want)
		}
	}
}

func TestDeviceNamesHoldingPartsOfAdminNamesAreIndexed(t *testing.T) {
	cfg := &model.Config{
		Aliases: []model.Alias{{Name: "smith_vault", Type: model.AliasHosts}},
		Interfaces: []model.Interface{{Name: "wg0", Enabled: true, WireGuard: &model.WireGuard{Peers: []model.WireGuardPeer{{Name: "anna-phone"}}}},
			{Name: "wlan0", Enabled: true, Wireless: &model.WirelessNetwork{SSID: "Casa Quill"}}},
		Services: model.Services{
			DHCP: model.DHCPService{StaticLeases: []model.StaticLease{staticLease("00:00:5e:00:53:10", "ben-laptop", "192.168.1.10"),
				staticLease("00:00:5e:00:53:11", "nas", "192.168.1.11")}},
			DNS: model.DNSServer{Domain: "smith.example"},
		},
	}
	var devs []Device
	for i, n := range []string{"anna-laptop", "anna", "vault-smith", "quill-nas", "smith-wifi"} {
		devs = append(devs, Device{Name: n, MAC: fmt.Sprintf("00:00:5e:00:53:%02x", 0x20+i), Source: Lease})
	}
	m := Build(cfg, devs)
	for q, host := range map[string]string{
		"block anna-laptop":               "anna-laptop",
		"block anna laptop after 22:00":   "anna-laptop",
		"block anna":                      "anna",
		"block vault-smith":               "vault-smith",
		"block vault smith":               "vault-smith",
		"allow quill-nas to reach the pc": "quill-nas",
		"block smith-wifi":                "smith-wifi",
	} {
		out, _, err := m.Question(q)
		if tok := tokenFor(t, m, Host, host); err != nil || !strings.Contains(out, tok) {
			t.Errorf("%q -> %q, %v; want %s", q, out, err, tok)
		}
		for _, w := range []string{"anna", "smith", "quill", "vault"} {
			if strings.Contains(out, w) {
				t.Errorf("%q sends %q: %q", q, w, out)
			}
		}
	}
}

func TestEveryNameOfAHostIsMasked(t *testing.T) {
	cfg := &model.Config{
		Interfaces: []model.Interface{{Name: "eth1", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.1.1/24"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}}},
		Services: model.Services{DHCP: model.DHCPService{
			Servers: []model.DHCPServer{{Interface: "eth1", Enabled: true, Domain: "home.example", DNSRegistration: true}},
			V6:      []model.DHCPv6Server{{Interface: "eth1", Enabled: true, Domain: "home.example", DNSRegistration: true}},
		}},
	}
	devs := []Device{
		{Name: "phone-x1", Addrs: addrs("192.168.1.50"), MAC: "00:00:5e:00:53:50", Iface: "eth1", Source: Lease},
		{Name: "jane-phone", Addrs: addrs("2001:db8:1::50"), DUID: "00:03:00:01:00:00:5e:00:53:50", Iface: "eth1", Source: Lease},
		{Name: "jane-pc.home.example", Addrs: addrs("2001:db8:1::51"), DUID: "00:01:00:01:2b:6c:7d:8e:00:00:5e:00:53:50", Iface: "eth1", Source: Lease},
	}
	m := Build(cfg, devs)
	if m.count[Host] != 1 {
		t.Fatalf("%d hosts, want one", m.count[Host])
	}
	h := tokenFor(t, m, Host, "phone-x1")
	for _, q := range []string{"allow phone-x1", "allow jane-phone", "allow jane phone", "allow jane-pc", "allow jane-pc.home.example"} {
		if got := ask(t, m, q); got != "allow "+h {
			t.Errorf("%q -> %q, want allow %s", q, got, h)
		}
	}
	if !m.LeaseNamed(h) {
		t.Error("the host is named by its clients only")
	}
}

func TestACopiedMACOnAnotherLinkIsAnotherHost(t *testing.T) {
	cfg := &model.Config{
		Interfaces: []model.Interface{
			{Name: "eth1", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.1.1/24"}},
			{Name: "eth1.20", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.20.1/24"},
				IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:20::1/64"}},
		},
		Services: model.Services{DHCP: model.DHCPService{StaticLeases: []model.StaticLease{
			staticLease("00:00:5e:00:53:01", "nas", "192.168.1.10"), staticLease("00:00:5e:00:53:02", "", "192.168.1.11"),
		}}},
	}
	devs := []Device{
		{Name: "nas-clone", Addrs: addrs("192.168.20.99"), MAC: "00:00:5e:00:53:01", Iface: "eth1.20", Source: Lease},
		{Addrs: addrs("2001:db8:20::99"), DUID: "00:03:00:01:00:00:5e:00:53:01", Iface: "eth1.20", Source: Lease},
		{Name: "spoof", Addrs: addrs("192.168.20.98"), MAC: "00:00:5e:00:53:02", Iface: "eth1.20", Source: Lease},
		{Name: "work-laptop", Addrs: addrs("192.168.1.50"), MAC: "00:00:5e:00:53:40", Iface: "eth1", Source: Lease},
		{Name: "other", Addrs: addrs("192.168.20.50"), MAC: "00:00:5e:00:53:40", Iface: "eth1.20", Source: Lease},
		{Name: "nas-lease", Addrs: addrs("192.168.1.10"), MAC: "00:00:5e:00:53:01", Iface: "eth1", Source: Lease},
	}
	m := Build(cfg, devs)
	for name, want := range map[string]string{"nas": "192.168.1.10", "work-laptop": "192.168.1.50"} {
		v, err := m.Resolve(tokenFor(t, m, Host, name), Host)
		if err != nil || len(v.Addrs) != 1 || v.Addrs[0].String() != want {
			t.Errorf("%s: %+v %v, want only %s", name, v, err, want)
		}
	}
	nas := m.byTok[tokenFor(t, m, Host, "nas")]
	if nas.lease != "nas-lease" || len(nas.leases) != 1 || len(nas.leaseAddrs) != 1 {
		t.Errorf("nas took a lease from another link: %q %v %v", nas.lease, nas.leases, nas.leaseAddrs)
	}
	for _, e := range m.ents {
		if e.kind == Host && len(e.addrs) == 1 && e.addrs[0].String() == "192.168.1.11" && (e.lease != "" || len(e.leaseAddrs) != 0) {
			t.Errorf("the guest's name or address went to the unnamed static host: %q %v", e.lease, e.leaseAddrs)
		}
	}
	if !m.LeaseNamed(tokenFor(t, m, Host, "nas-clone")) || !m.LeaseNamed(tokenFor(t, m, Host, "spoof")) {
		t.Error("the copies are hosts of their own, named by their clients")
	}
	got := ask(t, m, "allow 2001:db8:20::99")
	if o := m.Owner(strings.TrimPrefix(got, "allow ")); o == nas.tok {
		t.Errorf("a DUID on the guest link joined nas through the copied MAC: %q", got)
	}
}

func TestOwnDomainInUnicode(t *testing.T) {
	label, err := idnaProfile.ToASCII("brücke")
	if err != nil || !strings.HasPrefix(label, "xn--") {
		t.Fatal(label, err)
	}
	m := Build(&model.Config{System: model.System{Hostname: label}}, nil)
	for _, q := range []string{"allow ssh to brücke", "allow ssh to BRÜCKE", "allow ssh to bru\u0308cke", "allow ssh to " + label} {
		if got := ask(t, m, q); !strings.HasPrefix(got, "allow ssh to DOMAIN_") {
			t.Errorf("%q -> %q", q, got)
		}
	}
	m = Build(&model.Config{Services: model.Services{DNS: model.DNSServer{Domain: label + ".example"}}}, nil)
	if got := ask(t, m, "allow brücke example"); !strings.HasPrefix(got, "allow DOMAIN_") || strings.Contains(got, "example") {
		t.Errorf("spaced: %q", got)
	}
	if got := ask(t, m, "allow brücke"); strings.Contains(got, "brücke") || strings.Contains(got, "brucke") {
		t.Errorf("a part of a name is sent: %q", got)
	}
}

func TestOwnLeaseNameIsNoTakeover(t *testing.T) {
	cfg := &model.Config{Services: model.Services{DHCP: model.DHCPService{StaticLeases: []model.StaticLease{
		staticLease("00:00:5e:00:53:10", "nas", "192.168.1.10")}}}}
	devs := []Device{{Name: "quill-nas", Addrs: addrs("192.168.1.10"), MAC: "00:00:5e:00:53:10", Source: Lease}}
	m := Build(cfg, devs)
	if got := ask(t, m, "block quill-nas"); got != "block "+tokenFor(t, m, Host, "nas") || len(m.DeviceOver()) != 0 {
		t.Errorf("%q, deviceOver %v: the name is the same host's", got, m.DeviceOver())
	}
}

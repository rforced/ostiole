package pseudo

import (
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"testing"

	"ostiole/internal/model"
)

func staticLease(mac, hostname, ip string) model.StaticLease {
	return model.StaticLease{MAC: mac, Hostname: hostname, IP: ip}
}

func TestLeaseNameNeverSwallowsAdminName(t *testing.T) {
	cfg := &model.Config{
		Zones:    []model.Zone{{Name: "lan"}},
		Services: model.Services{DHCP: model.DHCPService{StaticLeases: []model.StaticLease{staticLease("00:00:5e:00:53:10", "printer", "192.168.1.9")}}},
	}
	devs := []Device{
		{Name: "the-lan", MAC: "00:00:5e:00:53:21", Source: Lease},
		{Name: "red-lan", MAC: "00:00:5e:00:53:22", Source: Lease},
		{Name: "the-printer", MAC: "00:00:5e:00:53:23", Source: Lease},
		{Name: "allow-all", MAC: "00:00:5e:00:53:24", Source: Lease},
		{Name: "red-box", MAC: "00:00:5e:00:53:25", Source: Lease},
		{Name: "box-to", MAC: "00:00:5e:00:53:26", Source: Lease},
	}
	m := Build(cfg, devs)
	zone, printer := tokenFor(t, m, Zone, "lan"), tokenFor(t, m, Host, "printer")
	for q, want := range map[string]string{
		"block guest from reaching the lan": "block guest from reaching the " + zone,
		"forward 443 to the printer":        "forward 443 to the " + printer,
		"allow all":                         "allow all",
	} {
		if got := ask(t, m, q); got != want {
			t.Errorf("%q -> %q, want %q", q, got, want)
		}
	}
	if got := ask(t, m, "reach red box"); got != "reach "+tokenFor(t, m, Host, "red-box") {
		t.Errorf("a lease name with no admin name inside it is still masked: %q", got)
	}
	out, amb, err := m.Question("reach red-lan")
	if err != nil || out != "reach "+tokenFor(t, m, Host, "red-lan") || len(amb) != 0 || len(m.DeviceOver()) != 1 || m.DeviceOver()[0] != "red-lan" {
		t.Errorf("a client's whole name typed with its own separators is that device: %q %v %v %v", out, amb, err, m.DeviceOver())
	}
	if _, _, err := m.Question("reach red lan"); err == nil || !strings.Contains(err.Error(), "Write red-lan for the device, or leave out red.") {
		t.Errorf("typed with spaces, a client's name that holds an admin name is refused: %v", err)
	}
	if len(m.idx["box to"]) != 0 || len(m.idx["allow all"]) != 0 {
		t.Error("a client's name that ends in a function word is not indexed")
	}
	if got := ask(t, m, "the box to"); got != "the NAME_1 to" {
		t.Errorf("a word of a name no one may type is withheld: %q", got)
	}
}

func TestHostNamesAreScopedToTheirDomains(t *testing.T) {
	cfg := &model.Config{
		Interfaces: []model.Interface{
			{Name: "eth1", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.1.1/24"}},
			{Name: "eth2", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.2.1/24"}},
		},
		Services: model.Services{
			DHCP: model.DHCPService{
				Servers: []model.DHCPServer{
					{Interface: "eth1", Enabled: true, Domain: "lan.example.org", DNSRegistration: true},
					{Interface: "eth2", Enabled: true, Domain: "guest.example.org"},
				},
				StaticLeases: []model.StaticLease{staticLease("00:00:5e:00:53:10", "nas", "192.168.1.10")},
			},
			DNS: model.DNSServer{Domain: "lan", DomainOverrides: []model.DomainOverride{{Domain: "corp.example.net"}},
				HostOverrides: []model.HostOverride{{Hostname: "files", Domain: "svc.example.org", IP: "192.168.1.20"}}},
		},
		Certificates: []model.Certificate{{ID: "c1", Names: []string{"cloud.example.org"}}},
	}
	devs := []Device{
		{Name: "mail", Addrs: addrs("198.51.100.77"), MAC: "00:00:5e:00:53:30", Source: Lease},
		{Name: "pad", Addrs: addrs("192.168.1.50"), MAC: "00:00:5e:00:53:31", Source: Lease},
		{Name: "tv", Addrs: addrs("192.168.2.5"), MAC: "00:00:5e:00:53:32", Source: Lease},
		{Name: "mail.example.org", Addrs: addrs("192.168.1.51"), MAC: "00:00:5e:00:53:33", Source: Lease},
	}
	m := Build(cfg, devs)
	nas, mail, pad, files := tokenFor(t, m, Host, "nas"), tokenFor(t, m, Host, "mail"), tokenFor(t, m, Host, "pad"), tokenFor(t, m, Host, "files")
	for q, want := range map[string]string{
		"nas.lan":               nas,
		"nas.lan.example.org":   nas,
		"pad.lan":               pad,
		"pad.lan.example.org":   pad,
		"files.svc.example.org": files,
	} {
		if got := ask(t, m, q); got != want {
			t.Errorf("%q -> %q, want %q", q, got, want)
		}
	}
	tv, dotted := tokenFor(t, m, Host, "tv"), tokenFor(t, m, Host, "mail.example.org")
	for _, q := range []string{"mail.example.org", "mail.lan.example.org", "nas.example.org", "nas.corp.example.net", "files.lan.example.org",
		"pad.cloud.example.org", "tv.lan", "tv.guest.example.org", "tv.example.org"} {
		got := ask(t, m, q)
		if got == mail || got == nas || got == pad || got == files || got == tv || got == dotted || !strings.HasPrefix(got, "NAME_") {
			t.Errorf("%q -> %q, want a NAME under the domain", q, got)
		}
	}
}

func TestMACFormsOfTheReview(t *testing.T) {
	m := fixtureMap()
	host := tokenFor(t, m, Host, "nas")
	for q, want := range map[string]string{
		"00 00 5e 00 53 01":             host,
		"x 00 00 5E 00 53 01.":          "x " + host + ".",
		"00_00_5e_00_53_01":             host,
		"00:00:5e-00-53-01":             host,
		"00-00:5e_00 53-01":             host,
		"0x00005e005301":                "{NAME} " + host,
		"0-0-5e-0-53-1":                 host,
		"0_0_5e_0_53_1":                 host,
		"eth7-00-00-5e-00-53-01":        "{NAME} " + host,
		"00-00-5e-00-53-01-foo":         host + "-{NAME}",
		"mac-00-00-5e-00-53-01":         "mac-" + host,
		"block a.0000.5e00.5301":        "block {NAME} " + host,
		"00:00:5e:00:53:01xyz":          host + " {NAME}",
		"mac00005e005301":               "{NAME} " + host,
		"00 03 00 01 00 00 5e 00 53 04": tokenFor(t, m, Host, "duid-ll-box"),
	} {
		if got := ask(t, m, q); !like(got, want) {
			t.Errorf("%q -> %q, want %q", q, got, want)
		}
	}
	for q, prefix := range map[string]string{
		"mac-00-00-5e-00-53-99": "mac-MAC_",
		"00 00 5e 00 53 99":     "MAC_",
		"0-0-5e-0-53-9":         "MAC_",
	} {
		if got := ask(t, fixtureMap(), q); !strings.HasPrefix(got, prefix) || strings.Contains(got, "53") {
			t.Errorf("%q -> %q, want a stand-in", q, got)
		}
	}
	for _, q := range []string{"be ad be ef ca fe", "at 12 30 45", "ports 80 443", "a b c d e f", "the 1 2 3 4 5 range", "1 2 3 4 5 6"} {
		if got := ask(t, fixtureMap(), q); hexToken(got) {
			t.Errorf("%q is read as a MAC: %q", q, got)
		}
	}
}

func TestWildcardsEmailsAndTypedFields(t *testing.T) {
	cfg := &model.Config{
		Certificates: []model.Certificate{{ID: "c1", Names: []string{"*.myfamily.org"}}},
		Services: model.Services{
			DDNS:  model.DDNS{Records: []model.DDNSRecord{{ID: "d1", Name: "*.wild.example.info"}}},
			DHCP:  model.DHCPService{Servers: []model.DHCPServer{{Interface: "eth1", BootFile: "pxeboot"}}},
			Proxy: model.Proxy{Pools: []model.ProxyPool{{ID: "pool-one", Upstreams: []model.ProxyUpstream{{Address: "192.0.2.5:80"}}, TLSServerName: "backend-internal"}}},
		},
		Notifications: model.Notifications{Email: model.NotifyEmail{
			From: "Jane Doe <jane.doe@mailhome.example>", To: []string{`"Bob Q." <bob@otherhome.example>`, "plain@thirdhome.example"}}},
		Gateways:     []model.Gateway{{Name: "gw", ExitNode: "exitbox"}},
		Backup:       model.Backup{Remote: model.RemoteBackup{Bucket: "familybucket", Prefix: "pfx-home/"}},
		Interfaces:   []model.Interface{{Name: "eth9", IPv4: model.IPv4{VendorClass: "acmecorp"}}},
		DNSProviders: []model.DNSProvider{{ID: "p1", Kind: "x", Settings: map[string]string{"zone_name": "homezone", "proxied": "true", "ttl": "60"}}},
	}
	m := Build(cfg, nil)
	for _, q := range []string{
		"myfamily.org", "app.myfamily.org", "*.myfamily.org", "example.info", "wild.example.info", "a.wild.example.info",
		"mailhome.example", "jane.doe", "Jane Doe", "bob", "Bob Q.", "otherhome.example", "plain", "thirdhome.example",
		"exitbox", "familybucket", "pfx-home", "pxeboot", "acmecorp", "backend-internal", "homezone",
	} {
		got := ask(t, m, "allow "+q+" now")
		if got == "allow "+q+" now" {
			t.Errorf("%q is sent as typed", q)
		}
		if strings.Contains(strings.ToLower(got), strings.ToLower(strings.TrimPrefix(q, "*."))) {
			t.Errorf("%q leaks: %q", q, got)
		}
	}
	for _, q := range []string{"true", "60", "proxied"} {
		if m.private[q] {
			t.Errorf("%q is not a name of the owner's", q)
		}
	}
}

func TestApostropheVariantKeepsTheStopLists(t *testing.T) {
	m := Build(&model.Config{}, []Device{
		{Name: "a'l'l'o'w", MAC: "00:00:5e:00:53:41", Source: Lease},
		{Name: "t'o", MAC: "00:00:5e:00:53:42", Source: Static},
		{Name: "p'o'r't", MAC: "00:00:5e:00:53:43", Source: Lease},
		{Name: "'", MAC: "00:00:5e:00:53:44", Source: Lease},
	})
	for _, q := range []string{"allow tcp to port 80", "go to it"} {
		if got := ask(t, m, q); got != q {
			t.Errorf("%q -> %q", q, got)
		}
	}
}

func TestIPv4WildcardsAndRanges(t *testing.T) {
	for _, q := range []string{
		"192.168.*.*", "203.0.x.x", "10.*.*.*", "10.*", "10.0.X.1", "192.168.1.10-20",
		"192.168.1.10-192.168.1.20/24", "192.168.1.10-192.168.1.20.5", "192.168.1.10-192.168.1.20.*", "192.168.1.10-192.168.1.20-30",
	} {
		refused(t, fixtureMap(), "allow "+q+" now")
	}
	for q, want := range map[string]string{
		"192.168.1.10-192.168.1.20.": "ADDR_%d.",
		"2.x release":                "{NAME} release",
		"e.g. x.y.z":                 "e.g. {NAME}",
	} {
		m := fixtureMap()
		got := ask(t, m, q)
		if want = strings.Replace(want, "%d", strconv.Itoa(m.count[Addr]), 1); !like(got, want) {
			t.Errorf("%q -> %q, want %q", q, got, want)
		}
	}
}

func TestTextFindsTokensNextToUnderscores(t *testing.T) {
	m := fixtureMap()
	got, err := m.Text("Allow ZONE_1_only and x_HOST_1")
	if err != nil || got != "Allow lan_only and x_nas" {
		t.Errorf("Text = %q, %v", got, err)
	}
	for _, s := range []string{"use ZONE_99_net", "ZONE_12345", "ZONE_01", "HOST_1_ZONE_99"} {
		if _, err := m.Text(s); err == nil {
			t.Errorf("Text(%q) accepted a token that is not in the map", s)
		}
	}
	if got, err := m.Text("HOSTNAME_1 and MYZONE_1"); err != nil || got != "HOSTNAME_1 and MYZONE_1" {
		t.Errorf("a longer word is not a token: %q, %v", got, err)
	}
}

func TestCapDoesNotDependOnDeviceOrder(t *testing.T) {
	cfg, devs := fixture()
	want, _ := Build(cfg, devs).Context()
	rng := rand.New(rand.NewSource(1))
	for range 3 {
		shuffled := append([]Device(nil), devs...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if got, _ := Build(cfg, shuffled).Context(); got != want {
			t.Error("the capped context changes with the order of the devices")
		}
	}
}

func TestItemCapIsCombined(t *testing.T) {
	cfg := &model.Config{Zones: []model.Zone{{Name: "lan"}}}
	for i := range 200 {
		cfg.Rules = append(cfg.Rules, model.Rule{ID: fmt.Sprintf("r%d", i), Zone: "lan", Enabled: true})
		cfg.NAT.PortForwards = append(cfg.NAT.PortForwards, model.PortForward{ID: fmt.Sprintf("f%d", i), Zone: "lan", Target: "192.0.2.1"})
		cfg.NAT.Outbound.Rules = append(cfg.NAT.Outbound.Rules, model.OutboundRule{ID: fmt.Sprintf("o%d", i), Zone: "lan"})
	}
	ctx, truncated := Build(cfg, nil).Context()
	n := strings.Count(ctx, "\nRULE_") + strings.Count(ctx, "\nFWD_") + strings.Count(ctx, "\nONAT_")
	if !truncated || n != MaxItems {
		t.Errorf("truncated %v, %d item lines", truncated, n)
	}
}

func TestBudgetHoldsWithNoHostsOrItems(t *testing.T) {
	cfg := &model.Config{Zones: []model.Zone{{Name: "lan"}}}
	for i := range 3000 {
		a := model.Alias{Name: fmt.Sprintf("alias_%d", i), Type: model.AliasHosts}
		for j := range 20 {
			a.Entries = append(a.Entries, fmt.Sprintf("10.%d.%d.%d", i/250, i%250, j+1))
		}
		cfg.Aliases = append(cfg.Aliases, a)
	}
	ctx, truncated := Build(cfg, nil).Context()
	if len(ctx) > ContextBudget || !truncated {
		t.Errorf("%d bytes, truncated %v", len(ctx), truncated)
	}
}

func TestTypedPrefixIsItsNetwork(t *testing.T) {
	m := fixtureMap()
	net := tokenFor(t, m, Net, "192.168.1.0/24")
	if got := ask(t, m, "block 192.168.1.5/24 now"); got != "block "+net+" now" {
		t.Errorf("a prefix with host bits is its network: %q", got)
	}
	if got := ask(t, m, "block 2001:db8:1::5/64"); got != "block "+tokenFor(t, m, Net, "2001:db8:1::/64") {
		t.Errorf("v6: %q", got)
	}
}

func TestOverflowNamesTheList(t *testing.T) {
	a := model.Alias{Name: "big", Type: model.AliasHosts}
	for i := range 10_001 {
		a.Entries = append(a.Entries, fmt.Sprintf("10.%d.%d.%d", i/65025, i/255%255, i%255+1))
	}
	m := Build(&model.Config{Aliases: []model.Alias{a}}, nil)
	_, _, err := m.Question("anything")
	if err == nil || !strings.Contains(err.Error(), "addresses") {
		t.Errorf("error: %v", err)
	}
}

func TestFullwidthAndDecomposedText(t *testing.T) {
	cfg := &model.Config{
		Zones:      []model.Zone{{Name: "lan"}},
		Interfaces: []model.Interface{{Name: "w0", Wireless: &model.WirelessNetwork{SSID: "Cafe\u0301-WiFi"}}},
		Services: model.Services{
			DNS:  model.DNSServer{Domain: "m\u00fcnchen.example"},
			DHCP: model.DHCPService{StaticLeases: []model.StaticLease{staticLease("00:00:5e:00:53:10", "nas", "192.168.1.9"), staticLease("00:00:5e:00:53:11", "Jose\u0301", "192.168.1.8")}},
		},
	}
	m := Build(cfg, nil)
	nas := tokenFor(t, m, Host, "nas")
	for q, want := range map[string]string{
		"\uff2e\uff21\uff33":             nas,
		"192\uff0e168\uff0e1\uff0e10":    "",
		"Cafe\u0301-WiFi":                "",
		"mu\u0308nchen.example":          "",
		"M\u00dcNCHEN\u3002example":      "",
		"example\uff0eorg":               "",
		"x\u3000" + "\uff2e\uff21\uff33": "x " + nas,
		"Jose\u0301":                     tokenFor(t, m, Host, "Jose\u0301"),
		"Jos\u00e9":                      tokenFor(t, m, Host, "Jose\u0301"),
		"Caf\u00e9-WiFi":                 "",
		"\uff10\uff10:\uff10\uff10:\uff15\uff45:\uff10\uff10:\uff15\uff13:\uff10\uff11": "",
	} {
		got := ask(t, m, q)
		if want != "" && got != want {
			t.Errorf("%q -> %q, want %q", q, got, want)
		}
		if strings.ContainsAny(got, "\uff0e\uff2e\u0301\u3002") || strings.Contains(strings.ToLower(got), "caf") || strings.Contains(got, "168") || strings.Contains(got, "nchen") {
			t.Errorf("%q leaks: %q", q, got)
		}
	}
	refused(t, m, "\uff3a\uff2f\uff2e\uff25_1")
}

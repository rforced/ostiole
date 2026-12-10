package pseudo

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
)

// A MAC the router does not know, and the one it does (the fixture's nas).
func TestHexFormsTable(t *testing.T) {
	type c struct{ in, want string }
	known := func(m *Map) string { return tokenFor(t, m, Host, "nas") }
	leaks := []c{
		{"give 00-00-5E-00-53-99 a fixed address", "give {MAC} a fixed address"},
		{"block a 00-00-5e-00-53-99", "block a {MAC}"},
		{"block e 00-00-5e-00-53-99 now", "block e {MAC} now"},
		{"block 00_00_5e_00_53_99 b", "block {MAC} b"},
		{"block 00-00-5e-00-53-99 1 day", "block {MAC} 1 day"},
		{"block a 00:00:5e:00:53:99", "block a {MAC}"},
		{"allow port 80 00:00:5e:00:53:99", "allow port 80 {MAC}"},
		{"block 00:00:5e:00:53:99 22", "block {MAC} 22"},
		{"let be 00-00-5e-00-53-99", "let be {MAC}"},
		{"block 00:00:5e-00-53-99", "block {MAC}"},
		{"mac00-00-5e-00-53-99", "{NAME} {MAC}"},
		{"mac0000.5e00.5399", "{NAME} {MAC}"},
		{"mac-00-00-5e-00-53-99", "mac-{MAC}"},
		{"00 00 5e 00 53 99", "{MAC}"},
		{"block a 00 00 5e 00 53 99 now", "block a {MAC} now"},
		{"x 80 00 00 5e 00 53 99", "x {DUID}"},
		{"allow 00-00-5e-00-53-01:443", "allow {HOST}:443"},
		{"add:00-00-5e-00-53-01", "{NAME} {HOST}"},
		{"mac00-00-5e-00-53-01", "{NAME} {HOST}"},
		{"mac0000.5e00.5301", "{NAME} {HOST}"},
		{"00 00 5e 00 53 01 8", "{HOST} 8"},
		{"a 00_00_5e_00_53_01 b", "a {HOST} b"},
		{"00-00-5e-00-53-01-foo", "{HOST}-{NAME}"},
		{"eth7-00-00-5e-00-53-01", "{NAME} {HOST}"},
		{"00:00:5e:00:53:01xyz", "{HOST} {NAME}"},
		{"xx00-00-5e-00-53-99", "{NAME} {MAC}"},
		{"mac00-00-12-00-53-99", "{NAME} {MAC}"},
	}
	for _, l := range leaks {
		m := fixtureMap()
		got := ask(t, m, l.in)
		want := strings.NewReplacer("{HOST}", known(m), "{MAC}", "MAC_"+strconv.Itoa(m.count[MAC]), "{DUID}", "DUID_"+strconv.Itoa(m.count[DUID])).Replace(l.want)
		if !like(got, want) {
			t.Errorf("%q -> %q, want %q", l.in, got, want)
		}
	}
	text := []string{
		"allow kids 08:00-12:00 13:00-17:00", "allow kids 08:00-12:00-13:00-17:00", "block ports 20 21 22 23 25 53", "ports 80 443 8080 22 25 53 110",
		"between 08 00 12 00 13 00 17 00", "at 12 30 45", "on 2026-12-09 and 10-20-30", "ports 80:443", "the 1 2 3 4 5 range",
		"be ad be ef ca fe", "days 1-2-3-4-5-6-7", "Mon-Fri 08:00-17:00 and Sat 09:00-12:00", "ratio 10 20 30 40 50 60 70", "a b c d e f", "stamp 2026-12-09-08-30-15",
	}
	for _, in := range text {
		if got := ask(t, fixtureMap(), in); hexToken(got) {
			t.Errorf("%q is read as a MAC or DUID: %q", in, got)
		}
	}
}

func TestStraddlingClientNames(t *testing.T) {
	cfg := &model.Config{
		Zones:   []model.Zone{{Name: "kids"}, {Name: "guest"}},
		Aliases: []model.Alias{{Name: "smith_vault", Type: model.AliasHosts}},
		Services: model.Services{DHCP: model.DHCPService{StaticLeases: []model.StaticLease{
			staticLease("00:00:5e:00:53:10", "inkjet-printer", "192.168.1.9"),
			staticLease("00:00:5e:00:53:11", "laptop", "192.168.1.10"),
			staticLease("00:00:5e:00:53:12", "office-printer", "192.168.1.11"),
		}}},
	}
	devs := []Device{
		{Name: "open-inkjet", MAC: "00:00:5e:00:53:21", Source: Lease},
		{Name: "printer-x", MAC: "00:00:5e:00:53:22", Source: Lease},
		{Name: "reach-smith", MAC: "00:00:5e:00:53:23", Source: Lease},
		{Name: "allow-office", MAC: "00:00:5e:00:53:24", Source: Lease},
		{Name: "kids-tablet", MAC: "00:00:5e:00:53:25", Source: Lease},
		{Name: "jane-laptop", MAC: "00:00:5e:00:53:26", Source: Lease},
	}
	m := Build(cfg, devs)
	ink, laptop, office := tokenFor(t, m, Host, "inkjet-printer"), tokenFor(t, m, Host, "laptop"), tokenFor(t, m, Host, "office-printer")
	vault, kids, guest := tokenFor(t, m, Alias, "smith_vault"), tokenFor(t, m, Zone, "kids"), tokenFor(t, m, Zone, "guest")
	tablet, jane := tokenFor(t, m, Host, "kids-tablet"), tokenFor(t, m, Host, "jane-laptop")
	for q, want := range map[string]string{
		"open inkjet printer to guest":        "open " + ink + " to " + guest,
		"inkjet printer x":                    ink + " x",
		"let guest reach smith_vault on 443":  "let " + guest + " reach " + vault + " on 443",
		"allow office printer to reach guest": "allow " + office + " to reach " + guest,
		"block the laptop":                    "block the " + laptop,
		"block kids from guest":               "block " + kids + " from " + guest,
		"kids-tablet to guest":                tablet + " to " + guest,
		"block jane-laptop":                   "block " + jane,
		"block jane-laptop and kids-tablet":   "block " + jane + " and " + tablet,
	} {
		if got := ask(t, m, q); got != want {
			t.Errorf("%q -> %q, want %q", q, got, want)
		}
	}
	for q, msg := range map[string]string{
		"kids tablet to guest": "kids tablet looks like the device kids-tablet. Write kids-tablet for the device, or leave out tablet.",
		"block jane laptop":    "jane laptop looks like the device jane-laptop. Write jane-laptop for the device, or leave out jane.",
	} {
		if _, _, err := Build(cfg, devs).Question(q); err == nil || err.Error() != msg {
			t.Errorf("%q: %v, want %q", q, err, msg)
		}
	}
	for q, span := range map[string]string{"block kids-tablet now": "kids-tablet", "block jane-laptop": "jane-laptop"} {
		m := Build(cfg, devs)
		if _, amb, _ := m.Question(q); len(amb) != 0 || len(m.DeviceOver()) != 1 || m.DeviceOver()[0] != span {
			t.Errorf("%q: ambiguous %v, deviceOver %v, want [%s]", q, amb, m.DeviceOver(), span)
		}
	}
	if !m.LeaseNamed(tablet) || !m.LeaseNamed(jane) || m.LeaseNamed(ink) {
		t.Error("a client's name keeps the self-named mark")
	}
	for _, q := range []string{"open inkjet printer", "let guest reach smith_vault"} {
		if _, amb, _ := m.Question(q); len(amb) != 0 {
			t.Errorf("%q is not ambiguous: %v", q, amb)
		}
	}
}

func TestInterfaceAddressKeepsItsHostBits(t *testing.T) {
	m := fixtureMap()
	got := ask(t, m, "allow ssh to 192.168.1.1 but not 192.168.1.0")
	ctx, _ := m.Context()
	var router, network string
	for _, w := range strings.Fields(got) {
		if strings.HasPrefix(w, "ADDR_") {
			if router == "" {
				router = w
			} else {
				network = w
			}
		}
	}
	if !strings.Contains(ctx, router+" is "+tokenFor(t, m, Iface, "eth1")+"'s address") || strings.Contains(ctx, network+" is ") && strings.Contains(ctx, network+" is "+tokenFor(t, m, Iface, "eth1")+"'s address") {
		t.Errorf("the router's address, not its network address, is the interface's:\n%s\n%s", got, ctx)
	}
}

func TestDualStackClientIsOneHost(t *testing.T) {
	devs := []Device{
		{Name: "tv", Addrs: addrs("192.168.1.60"), MAC: "00:00:5e:00:53:50", Iface: "eth1", Source: Lease},
		{Name: "tv", Addrs: addrs("2001:db8:1::60"), DUID: "00:03:00:01:00:00:5e:00:53:50", Iface: "eth1", Source: Lease},
		{Name: "tv", Addrs: addrs("2001:db8:1::61"), DUID: "00:01:00:01:2b:6c:7d:8e:00:00:5e:00:53:50", Iface: "eth1", Source: Lease},
		{Name: "tv", Addrs: addrs("2001:db8:1::62"), DUID: "00:02:00:00:ab:11:00:00:5e:00:53:50", Iface: "eth1", Source: Lease},
	}
	m := Build(&model.Config{}, devs)
	if m.count[Host] != 2 {
		t.Fatalf("%d hosts, want the tv and the DUID-EN one", m.count[Host])
	}
	v, err := m.Resolve(tokenFor(t, m, Host, "tv"), Host)
	if err != nil || len(v.Addrs) != 1 || v.Addrs[0].String() != "192.168.1.60" {
		t.Errorf("tv: %+v %v", v, err)
	}
	got := ask(t, m, "block 00:00:5e:00:53:50 and 00:03:00:01:00:00:5e:00:53:50 and 2001:db8:1::61")
	h := tokenFor(t, m, Host, "tv")
	if !strings.HasPrefix(got, "block "+h+" and "+h+" and ADDR_") {
		t.Errorf("%q", got)
	}
}

func TestCapKeepsTheNewestLeases(t *testing.T) {
	var devs []Device
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := range 450 {
		devs = append(devs, Device{Name: fmt.Sprintf("dev-%03d", i), Addrs: addrs(fmt.Sprintf("192.168.40.%d", i%250+1+(i/250)*0)),
			MAC: fmt.Sprintf("00:00:5e:01:%02x:%02x", i/256, i%256), Source: Lease, Seen: base.Add(time.Duration(i) * time.Minute)})
	}
	for i := 250; i < 450; i++ {
		devs[i].Addrs = addrs(fmt.Sprintf("192.168.41.%d", i-249))
	}
	m := Build(&model.Config{}, devs)
	ctx, truncated := m.Context()
	newest, oldest := tokenFor(t, m, Host, "dev-449"), tokenFor(t, m, Host, "dev-000")
	if !truncated || !strings.Contains(ctx, "\n"+newest+" (lease)") || strings.Contains(ctx, "\n"+oldest+" (lease)") {
		t.Errorf("truncated %v; the newest lease must be listed and the oldest not", truncated)
	}
}

func TestClientNameDoesNotShadowAnAdminName(t *testing.T) {
	cfg := &model.Config{
		Zones:    []model.Zone{{Name: "lan"}},
		Gateways: []model.Gateway{{Name: "gw", ExitNode: "berlin-exit"}},
	}
	m := Build(cfg, []Device{{Name: "berlin-exit", MAC: "00:00:5e:00:53:60", Source: Lease}})
	got := ask(t, m, "allow lan to berlin-exit")
	if !strings.HasSuffix(got, " NAME_1") {
		t.Errorf("the admin's name is a NAME, not the guest's device: %q", got)
	}
}

func TestIPv4TrailingAfterPrefixAndSpacedRanges(t *testing.T) {
	for _, q := range []string{"192.168.1.0/24/32", "192.168.1.0/24.1", "192.168.1.0/24-5", "192.168.1.10 - 20", "192.168.1.10 -20", "192.168.1.10- 20"} {
		refused(t, fixtureMap(), "block "+q+" now")
	}
	for q, want := range map[string]string{"192.168.1.0/24.": "NET", "192.168.1.10 - ten": "ADDR"} {
		m := fixtureMap()
		got := ask(t, m, q)
		if !strings.HasPrefix(got, want) {
			t.Errorf("%q -> %q", q, got)
		}
	}
}

func TestFoldMapsDecimalDigitsAndRatioColon(t *testing.T) {
	m := fixtureMap()
	host := tokenFor(t, m, Host, "nas")
	for q, want := range map[string]string{
		"\u0661\u0669\u0662.\u0661\u0666\u0668.\u0661.\u0665\u0660":           "ADDR_",
		"00\u223600\u22365e\u223600\u223653\u223601":                          host,
		"\u0660\u0660:\u0660\u0660:5e:\u0660\u0660:\u0665\u0663:\u0660\u0661": host,
		"\u0967\u0968\u0969.\u0967\u0968.\u0967.\u0967":                       "ADDR_",
	} {
		got := ask(t, m, q)
		if !strings.HasPrefix(got, want) {
			t.Errorf("%q -> %q, want %q", q, got, want)
		}
	}
}

func TestBudgetHoldsWhenOnlyEntitiesRemain(t *testing.T) {
	cfg := &model.Config{}
	for i := range 3000 {
		cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: fmt.Sprintf("if%d", i), IPv4: model.IPv4{Mode: model.AddrStatic,
			Address: fmt.Sprintf("10.%d.%d.1/24", i/250, i%250)}})
	}
	ctx, truncated := Build(cfg, nil).Context()
	if len(ctx) > ContextBudget || !truncated {
		t.Errorf("%d bytes, truncated %v", len(ctx), truncated)
	}
}

func TestUserInfoOfAURLIsAName(t *testing.T) {
	cfg := &model.Config{Backup: model.Backup{Remote: model.RemoteBackup{Endpoint: "https://backup-user:pw1234@s3.example.com/x"}}}
	m := Build(cfg, nil)
	if got := ask(t, m, "allow backup-user now"); strings.Contains(got, "backup-user") {
		t.Errorf("%q", got)
	}
}

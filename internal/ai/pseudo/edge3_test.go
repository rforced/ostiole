package pseudo

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"ostiole/internal/model"
)

func TestUnicodeDashesAndArabicSeparator(t *testing.T) {
	for _, dash := range []string{"‐", "‑", "‒", "–", "—", "−", "﹘", "﹣", "－"} {
		m := fixtureMap()
		host := tokenFor(t, m, Host, "nas")
		known := strings.Join(strings.Split("00:00:5e:00:53:01", ":"), dash)
		if got := ask(t, m, "block "+known); got != "block "+host {
			t.Errorf("known MAC with %U: %q", []rune(dash)[0], got)
		}
		unknown := strings.Join(strings.Split("00:00:5e:00:53:99", ":"), dash)
		if got := ask(t, fixtureMap(), "block "+unknown); !strings.HasPrefix(got, "block MAC_") || strings.Contains(got, "53") {
			t.Errorf("unknown MAC with %U: %q", []rune(dash)[0], got)
		}
		refused(t, fixtureMap(), "allow 192.168.1.10"+dash+"20 now")
		ink := tokenFor(t, m, Host, "inkjet-printer")
		if got := ask(t, m, "allow guest to reach inkjet"+dash+"printer"); !strings.HasSuffix(got, " "+ink) {
			t.Errorf("a name written with %U: %q", []rune(dash)[0], got)
		}
	}
	got := ask(t, fixtureMap(), "allow ١٩٢٫١٦٨٫١٫٥٠")
	if !strings.HasPrefix(got, "allow ADDR_") || strings.Contains(got, "192") {
		t.Errorf("Arabic digits and decimal separator: %q", got)
	}
}

func TestKnownValuesInAnyGrouping(t *testing.T) {
	m := fixtureMap()
	host, duid := tokenFor(t, m, Host, "nas"), tokenFor(t, m, Host, "duid-ll-box")
	for _, in := range []string{
		"0000-5e00-5301", "0000_5e00_5301", "0000 5e00 5301", "0000.5e00.5301", "0000:5e00:5301", "00005e-005301", "00005E:005301",
		"00005e_005301", "00005e 005301", "000-05e-005-301", "00:00:5e-005301", "mac0000-5e00-5301", "0000-5e00-5301:443",
	} {
		got := ask(t, fixtureMap(), "block "+in)
		if !strings.Contains(got, host) || strings.Contains(got, "5301") || strings.Contains(got, "5e00") || strings.Contains(strings.ToLower(got), "00005e") {
			t.Errorf("%q -> %q", in, got)
		}
	}
	for _, in := range []string{
		"0-3-0-1-0-0-5e-0-53-4", "00-03-00-01-00-00-5e-0-53-04", "0003-0001-0000-5e00-5304", "00 03 00 01 00 00 5e 0 53 4", "0_3_0_1_0_0_5e_0_53_4",
		"000300010000-5e005304", "0-3-0-1-0-0-5e-0-53-4-x",
	} {
		if got := ask(t, fixtureMap(), "block "+in); !strings.Contains(got, duid) || strings.Contains(got, "5304") {
			t.Errorf("%q -> %q", in, got)
		}
	}
	for _, in := range []string{"dates 2026-1209-1530", "ports 8080 4430 2200", "range 1000-2000-3000", "ref 5301 and 5e00"} {
		if got := ask(t, fixtureMap(), in); hexToken(got) {
			t.Errorf("%q is read as a MAC: %q", in, got)
		}
	}
}

func TestSpacedRunDoesNotCountAnEdgeWord(t *testing.T) {
	for _, in := range []string{"puertos de 20 21 22 23 25 53", "ports ad 20 21 22 23 25 53", "20 21 22 23 25 53 de", "be ad 20 21 22 23 25 53 fe"} {
		if got := ask(t, fixtureMap(), in); hexToken(got) {
			t.Errorf("%q is read as a MAC: %q", in, got)
		}
	}
	for in, want := range map[string]string{
		"puertos de 00 00 5e 00 53 99":    "{NAME} {NAME} {MAC}",
		"de 00 00 5e 00 53 99 ad":         "{NAME} {MAC} ad",
		"x 80 00 00 5e 00 53 99":          "x {DUID}",
		"be ad 00 00 5e 00 53 99 now":     "be ad {MAC} now",
		"ports 20 21 22 23 25 53 and abc": "ports 20 21 22 23 25 53 and {NAME}",
	} {
		if got := ask(t, fixtureMap(), in); !like(got, want) {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestWildcardPlaceholdersAndShortV6Ranges(t *testing.T) {
	for _, q := range []string{"10.x.x.x", "192.168.x.x", "10.*.*.*", "2001:db8:1::10-20", "2001:db8:1::10 - 20", "2001:db8:1::a-f"} {
		refused(t, fixtureMap(), "block "+q+" now")
	}
	for in, want := range map[string]string{
		"2001:db8:1::10-2001:db8:1::20": "ADDR_",
		"2001:db8:1::10-foo":            "ADDR_",
		"2001:db8:1::10 - ten":          "ADDR_",
	} {
		if got := ask(t, fixtureMap(), "block "+in); !strings.HasPrefix(got, "block "+want) {
			t.Errorf("%q -> %q", in, got)
		}
	}
}

func TestOwnerOfAnAddress(t *testing.T) {
	m := fixtureMap()
	nas := tokenFor(t, m, Host, "nas")
	got := ask(t, m, "allow ssh to 192.168.1.10 from 192.168.1.1")
	var toks []string
	for _, w := range strings.Fields(got) {
		if strings.HasPrefix(w, "ADDR_") {
			toks = append(toks, w)
		}
	}
	if len(toks) != 2 {
		t.Fatalf("%q", got)
	}
	if o := m.Owner(toks[0]); o != nas {
		t.Errorf("Owner(%s) = %q, want %q", toks[0], o, nas)
	}
	for _, tok := range []string{toks[1], nas, "ZONE_1", "ADDR_9999", "junk", ""} {
		if o := m.Owner(tok); o != "" {
			t.Errorf("Owner(%q) = %q, want none", tok, o)
		}
	}
}

var tokenRe3 = regexp.MustCompile(`\b[A-Z]+_[0-9]+\b`)

func danglingTokens(ctx string) []string {
	head, rest, _ := strings.Cut(ctx, "Relations:\n")
	defined := map[string]bool{}
	for _, l := range strings.Split(head, "\n") {
		if tok := tokenRe3.FindString(l); tok != "" && strings.HasPrefix(l, tok) {
			defined[tok] = true
		}
	}
	var out []string
	for _, tok := range tokenRe3.FindAllString(rest, -1) {
		if !defined[tok] {
			out = append(out, tok)
		}
	}
	return out
}

func TestTruncatedContextHasNoDanglingTokens(t *testing.T) {
	cfg := &model.Config{}
	var devs []Device
	for i := range 1500 {
		cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: fmt.Sprintf("if%d", i), IPv4: model.IPv4{Mode: model.AddrStatic,
			Address: fmt.Sprintf("10.%d.%d.1/24", i/250, i%250)}})
		if i%100 == 0 {
			devs = append(devs, Device{Name: fmt.Sprintf("dev-%d", i), MAC: fmt.Sprintf("00:00:5e:02:%02x:%02x", i/256, i%256),
				Addrs: addrs(fmt.Sprintf("10.%d.%d.77", i/250, i%250)), Source: Lease})
		}
	}
	m := Build(cfg, devs)
	if _, _, err := m.Question("allow dev-100 to reach dev-1000"); err != nil {
		t.Fatal(err)
	}
	ctx, truncated := m.Context()
	if !truncated {
		t.Fatal("not truncated")
	}
	if d := danglingTokens(ctx); len(d) > 0 {
		t.Errorf("tokens used but not listed: %v", d[:min(len(d), 5)])
	}
}

func TestDualStackJoinNeedsTheSameLink(t *testing.T) {
	cfg := &model.Config{
		Interfaces: []model.Interface{
			{Name: "eth1", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.1.1/24"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}},
			{Name: "eth2", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.2.1/24"}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:2::1/64"}},
		},
		Services: model.Services{DHCP: model.DHCPService{StaticLeases: []model.StaticLease{
			staticLease("00:00:5e:00:53:01", "nas", "192.168.1.10"), staticLease("00:00:5e:00:53:02", "", "192.168.1.11")}}},
	}
	devs := []Device{
		{DUID: "00:03:00:01:00:00:5e:00:53:01", Addrs: addrs("2001:db8:1::50"), Source: Lease},
		{DUID: "00:03:00:01:00:00:5e:00:53:01", Addrs: addrs("2001:db8:2::99"), Source: Lease},
		{Name: "gst", DUID: "00:03:00:01:00:00:5e:00:53:02", Addrs: addrs("2001:db8:2::98"), Source: Lease},
	}
	m := Build(cfg, devs)
	if m.count[Host] != 4 {
		t.Errorf("%d hosts, want 4: two static, and one guest per DUID (the first DUID joins nas)", m.count[Host])
	}
	nas := tokenFor(t, m, Host, "nas")
	ctx, _ := m.Context()
	if strings.Contains(ctx, "2001:db8:2") {
		t.Errorf("context:\n%s", ctx)
	}
	got := ask(t, m, "allow 2001:db8:1::50 and 2001:db8:2::99")
	var toks []string
	for _, w := range strings.Fields(got) {
		if strings.HasPrefix(w, "ADDR_") {
			toks = append(toks, w)
		}
	}
	if len(toks) != 2 || m.Owner(toks[0]) != nas || m.Owner(toks[1]) == nas {
		t.Errorf("owners: %q %q (nas %s) in %q", m.Owner(toks[0]), m.Owner(toks[1]), nas, got)
	}
}

func deviceFixture() (*model.Config, []Device) {
	cfg := &model.Config{
		Zones:     []model.Zone{{Name: "kids"}, {Name: "lan"}, {Name: "wan"}, {Name: "guest"}},
		Aliases:   []model.Alias{{Name: "printers", Type: model.AliasHosts}},
		Schedules: []model.Schedule{{Name: "evenings"}},
		Services:  model.Services{DHCP: model.DHCPService{StaticLeases: []model.StaticLease{staticLease("00:00:5e:00:53:10", "nas", "192.168.1.10")}}},
	}
	var devs []Device
	for i, n := range []string{"kids-tablet", "lan-to-wan", "guest-lan", "wan-lan", "evenings-lan", "lan-ssh", "reach-nas", "allow-lan", "block-nas",
		"guest-reach-printers", "open-web", "kids-lan"} {
		devs = append(devs, Device{Name: n, MAC: fmt.Sprintf("00:00:5e:00:53:%02x", 0x20+i), Source: Lease})
	}
	return cfg, devs
}

func TestDeviceNamesNeedAWordOfTheirOwn(t *testing.T) {
	cfg, devs := deviceFixture()
	m := Build(cfg, devs)
	nas, kids, lan, wan, guest := tokenFor(t, m, Host, "nas"), tokenFor(t, m, Zone, "kids"), tokenFor(t, m, Zone, "lan"), tokenFor(t, m, Zone, "wan"), tokenFor(t, m, Zone, "guest")
	printers, ev := tokenFor(t, m, Alias, "printers"), tokenFor(t, m, Sched, "evenings")
	for q, want := range map[string]string{
		"allow ssh from lan to wan":       "allow ssh from " + lan + " to " + wan,
		"block guest lan access":          "block " + guest + " " + lan + " access",
		"allow wan lan traffic":           "allow " + wan + " " + lan + " traffic",
		"allow evenings lan":              "allow " + ev + " " + lan,
		"allow lan ssh":                   "allow " + lan + " ssh",
		"let guest reach nas on 443":      "let " + guest + " reach " + nas + " on 443",
		"allow lan to reach nas on 443":   "allow " + lan + " to reach " + nas + " on 443",
		"block nas from wan":              "block " + nas + " from " + wan,
		"let guest reach printers on 631": "let " + guest + " reach " + printers + " on 631",
		"open web access for kids to lan": "open web access for " + kids + " to " + lan,
		"block kids lan":                  "block " + kids + " " + lan,
		"block kids-lan":                  "block " + kids + "-" + lan,
		"guest-reach-printers":            guest + "-reach-" + printers,
		"allow lan-to-wan":                "allow " + lan + "-to-" + wan,
		"allow evenings-lan":              "allow " + ev + "-" + lan,
	} {
		if got := ask(t, m, q); got != want {
			t.Errorf("%q -> %q, want %q", q, got, want)
		}
		if len(m.DeviceOver()) != 0 {
			t.Errorf("%q: deviceOver %v", q, m.DeviceOver())
		}
	}
}

func TestDeviceNameWinsOnlyWhenTypedWithItsOwnSeparators(t *testing.T) {
	cfg, devs := deviceFixture()
	m := Build(cfg, devs)
	tablet := tokenFor(t, m, Host, "kids-tablet")
	type want struct{ out, over string }
	for q, w := range map[string]want{
		"block kids-tablet now":  {"block " + tablet + " now", "kids-tablet"},
		"block Kids-Tablet now":  {"block " + tablet + " now", "Kids-Tablet"},
		"block kids\u2013tablet": {"block " + tablet, "kids-tablet"},
		"block tablet":           {"block tablet", ""},
	} {
		mm := Build(cfg, devs)
		out, amb, err := mm.Question(q)
		over := strings.Join(mm.DeviceOver(), "|")
		if err != nil || out != w.out || len(amb) != 0 || over != w.over {
			t.Errorf("%q -> %q %v %v over %q, want %q over %q", q, out, amb, err, over, w.out, w.over)
		}
	}
	for q, msg := range map[string]string{
		"block kids tablet now": "kids tablet looks like the device kids-tablet. Write kids-tablet for the device, or leave out tablet.",
		"block kids_tablet now": "kids_tablet looks like the device kids-tablet. Write kids-tablet for the device, or leave out tablet.",
		"block kids - tablet":   "kids - tablet looks like the device kids-tablet. Write kids-tablet for the device, or leave out tablet.",
		"block kids.tablet":     "kids.tablet looks like the device kids-tablet. Write kids-tablet for the device, or leave out tablet.",
		"block KIDS TABLET":     "KIDS TABLET looks like the device kids-tablet. Write kids-tablet for the device, or leave out TABLET.",
	} {
		if _, _, err := Build(cfg, devs).Question(q); err == nil || err.Error() != msg {
			t.Errorf("%q: %v, want %q", q, err, msg)
		}
	}
	if !m.LeaseNamed(tablet) {
		t.Error("the HOST stays lease-named")
	}
}

func TestOverlappingAdminNamesAreAmbiguous(t *testing.T) {
	cfg := &model.Config{
		Zones: []model.Zone{{Name: "wan"}},
		Aliases: []model.Alias{{Name: "front office", Type: model.AliasHosts}, {Name: "office_printer", Type: model.AliasHosts},
			{Name: "anna_phone", Type: model.AliasHosts}, {Name: "phone_vault", Type: model.AliasHosts}},
	}
	devs := []Device{{Name: "printer", MAC: "00:00:5e:00:53:40", Source: Lease}}
	m := Build(cfg, devs)
	front, off := tokenFor(t, m, Alias, "front office"), tokenFor(t, m, Alias, "office_printer")
	anna, vault := tokenFor(t, m, Alias, "anna_phone"), tokenFor(t, m, Alias, "phone_vault")
	wan := tokenFor(t, m, Zone, "wan")
	for q, want := range map[string]string{
		"allow front office printer to reach wan": "allow " + front + " " + off + " to reach " + wan,
		"allow anna phone vault":                  "allow " + anna + " " + vault,
	} {
		out, amb, err := m.Question(q)
		if err != nil || out != want || len(amb) != 1 || !strings.HasPrefix(q, "allow "+amb[0]) {
			t.Errorf("%q -> %q %v %v, want %q and one ambiguity", q, out, amb, err, want)
		}
	}
	if got := ask(t, m, "allow front office and office printer"); got != "allow "+front+" and "+off {
		t.Errorf("not overlapping: %q", got)
	}
	if _, amb, _ := m.Question("allow front office"); len(amb) != 0 {
		t.Errorf("one name alone: %v", amb)
	}
}

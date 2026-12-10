package pseudo

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
)

func nasMap(names ...string) *Map {
	leases := []model.StaticLease{staticLease("00:00:5e:00:53:10", "nas", "192.168.1.10")}
	for i, n := range names {
		leases = append(leases, staticLease("00:00:5e:00:53:2"+string(rune('0'+i)), n, "192.168.1.2"+string(rune('0'+i))))
	}
	return Build(&model.Config{Zones: []model.Zone{{Name: "lan"}, {Name: "guest"}},
		Services: model.Services{DHCP: model.DHCPService{StaticLeases: leases}}}, nil)
}

var groupDigits = regexp.MustCompile(`[0-9]+`)

func TestJoinedDigitsLeaveWhole(t *testing.T) {
	for _, w := range []string{
		"192..168..1..50", "203__0__113__7", "192--168--1--50", "192.168--1.50", "192.-168.-1.-50", "192'168'1'50",
		"192|168|1|50", "00;11;22;33;44;55", "00--00--50--00--53--99", "00'00'50'00'53'99", "555--123--4567",
		"ip192-168-1-50pm", "phone555-123-4567", "at2026-12-09", "192and168and1and50",
		"192+168+1+50", "192#168", "80;443", "a1-2-3", "1-2-3x",
		"192.168\u0301.1.50", "203\u0301_0\u0301_113\u0301_7\u0301", "00\u0301_00\u0301_50\u0301_00\u0301_53\u0301_99\u0301", "5bad0\u0301",
		"1\u20dd2", "203.0ok.113.7", "192.168pm.1.50pm", "00:00ok:50:00ok:53:99", "192.168ghz.1.50", "192ip.168ip.1ip.50ip",
		"ip192.ip168.ip1.ip50", "192am-168pm.1am-50pm", "00ip:00ip:50ip:00ip:53ip:99ip", "00:11ms:22:33ms:44:55",
		"555.123ms.4567", "2026.12ms.09", "99:88pm-77:66pm", "1+2+3", "1=2=3", "192|x|168|x|1|x|50", "x|2",
		"192;x;168;x;1;x;50", "x.2", "2.4ghz/5ghz", "80/443/8080", "tcp/80/udp/53", "12:ab", "13pm",
		"9:60pm", "a|n|n|a", "j.a.m.e.s", "j;a;m;e;s", "b=o=b", "a.b", "de.ad", "bob@192",
	} {
		q := "block " + w + " now"
		out, words := withheld(t, nasMap(), q)
		if out != "block NAME_1 now" || !slices.Equal(words, []string{w}) {
			t.Errorf("%q -> %q %v, want %s as one NAME_k", q, out, words, w)
		}
		if why := oracle(out); why != "" {
			t.Errorf("%q -> %q: %s", q, out, why)
		}
	}
	if out, words := withheld(t, nasMap(), "block lan->wan2 now"); out != "block ZONE_1 NAME_1 now" || !slices.Equal(words, []string{"->wan2"}) {
		t.Errorf("lan->wan2 -> %q %v", out, words)
	}
	if out, words := withheld(t, nasMap(), "block (192)(168)(1)(50) now"); out != "block (NAME_1) now" || len(words) != 1 {
		t.Errorf("(192)(168)(1)(50) -> %q %v", out, words)
	}
	for _, q := range []string{"block 192--168--1--50.com now", "block 00--00--50--00--53--99.com now", "block 192..168..1..50.com now"} {
		out := ask(t, nasMap(), q)
		if d := groupDigits.FindAllString(standIn.ReplaceAllString(out, " "), -1); len(d) > 0 {
			t.Errorf("%q -> %q sends %v", q, out, d)
		}
	}
	for _, q := range []string{
		"the 2.4ghz band", "from 8-10pm", "from 9am-5pm", "a 1.5gbps link", "allow ipv4/ipv6", "from 18:00-22:00.", "(80/443)",
		"ports 80, 443", "use 10.5 now", "allow 443/tcp", "allow tcp/443", "at 9:30pm", "the 1st floor", "the 3rd rule",
		"from 8:00am-5:00pm", "the 5GHz band", "from 22:00-24:00", "allow tcp+udp 53", "ports 80,443,8080", "after 9 p.m.",
		"e.g. the printer", "allow wpa2/wpa3", "a 10-100mbps link", "block *.tiktok.com", "allow \"443\"", "open 24/7",
		"in the 1990s",
	} {
		if out, words := withheld(t, nasMap(), q); out != q || len(words) > 0 {
			t.Errorf("%q -> %q %v, want it clear", q, out, words)
		}
	}
}

func TestClockBounds(t *testing.T) {
	for _, q := range []string{
		"from 8:00-17:00", "from 21:30-7:00", "at 8:00:00", "at 23:59:59", "from 0:00-23:59", "at 12:30:45", "from 22:00-24:00",
	} {
		if out, words := withheld(t, nasMap(), q); out != q || len(words) > 0 {
			t.Errorf("%q -> %q %v, want it clear", q, out, words)
		}
	}
	for _, w := range []string{
		"00:00:50-00:53:99", "99:88:77-66:55:44", "24:00-25:00", "12:60-13:00", "25:00:00", "12:30:60", "8:0-9:00", "123:00-1:00",
		"00:00:60-00:53:00", "00:00:50-00:53:44", "08:00:00-9:30:15", "8:00-17:00:00", "08:00:00-17:00", "24:00-22:00",
		"22:00-24:30", "22:00-25:00",
	} {
		q := "block " + w + " now"
		if out, words := withheld(t, nasMap(), q); out != "block NAME_1 now" || !slices.Equal(words, []string{w}) {
			t.Errorf("%q -> %q %v, want %s as one NAME_k", q, out, words, w)
		}
	}
}

func TestSuffixOfAStandIn(t *testing.T) {
	for q, want := range map[string]string{
		"allow guest to nas:8000-8100":   "allow ZONE_2 to HOST_1:8000-8100",
		"allow guest to nas:443/tcp":     "allow ZONE_2 to HOST_1:443/tcp",
		"allow nas:8000-8100/udp now":    "allow HOST_1:8000-8100/udp now",
		"allow nas/udp now":              "allow HOST_1/udp now",
		"allow nas:8080, then":           "allow HOST_1:8080, then",
		"allow 192.0.2.7:53/udp":         "allow ADDR_1:53/udp",
		"allow 192.0.2.7/tcp":            "allow ADDR_1/tcp",
		"allow nas.5 now":                "allow HOST_1 NAME_1 now",
		"allow nas_5 now":                "allow HOST_1 NAME_1 now",
		"allow nas:80:90 now":            "allow HOST_1 NAME_1 now",
		"allow nas-5-6 now":              "allow HOST_1 NAME_1 now",
		"allow nas:99999 now":            "allow HOST_1 NAME_1 now",
		"allow nas:443-tcp now":          "allow HOST_1 NAME_1 now",
		"allow nas:443/sctp now":         "allow HOST_1 NAME_1 now",
		"allow [2001:db8::5]/999 now":    "allow [ADDR_1 NAME_1 now",
		"allow [2001:db8::5]:443 now":    "allow [ADDR_1]:443 now",
		"allow guest:443 now":            "allow ZONE_2 NAME_1 now",
		"allow nas|a now":                "allow HOST_1 NAME_1 now",
		"allow a|nas now":                "allow NAME_1 HOST_1 now",
		"allow 192.0.2.7..5 now":         "allow ADDR_1 NAME_1 now",
		"block 192_168_1_50/24 now":      "block NET_1 now",
		"allow nas:8000-8100:9000 later": "allow HOST_1 NAME_1 later",
	} {
		m := nasMap()
		out := ask(t, m, q)
		if out != want {
			t.Errorf("%q -> %q, want %q", q, out, want)
		}
		if why := oracle(out); why != "" {
			t.Errorf("%q -> %q: %s", q, out, why)
		}
	}
	m := nasMap()
	out := ask(t, m, "block 192_168_1_50/24 now")
	if v, err := m.Resolve(strings.Fields(out)[1], Net); err != nil || v.Prefix.String() != "192.168.1.0/24" {
		t.Errorf("192_168_1_50/24 is %v, %v", v.Prefix, err)
	}
	refused(t, nasMap(), "block 192_168_1_50/40 now")
	refused(t, nasMap(), "block 192_168_1_0/24/32 now")
	m = nasMap()
	out = ask(t, m, "allow 192.0.2.7 and 2001:db8::7")
	v4, v6 := strings.Fields(out)[1], strings.Fields(out)[3]
	for _, c := range []struct {
		prefix, tok string
		keep        bool
	}{{"/24", v4, true}, {"/32", v4, true}, {"/33", v4, false}, {"/64", v6, true}, {"/128", v6, true}, {"/129", v6, false}} {
		if got := m.portAfter(c.prefix, c.tok, "") > 0; got != c.keep {
			t.Errorf("%s after %s kept %v", c.prefix, c.tok, got)
		}
	}
}

func TestStandInsNeverTouch(t *testing.T) {
	glued := func(out string) bool {
		for _, at := range standIn.FindAllStringIndex(out, -1) {
			if at[0] > 0 && isWordRune(lastRune(out[:at[0]])) || at[1] < len(out) && isWordRune(firstRune(out[at[1]:])) {
				return true
			}
		}
		return false
	}
	for _, q := range []string{
		"from nas-5-printer", "from nas:443printer", "from nas-printer", "nas_printer", "nas.5.printer",
		"nas:5:printer", "nas..5..printer", "printer-192.0.2.7-nas", "nas-00:00:5e:00:53:99-printer",
	} {
		out := ask(t, nasMap("printer"), q)
		if glued(out) {
			t.Errorf("%q -> %q glues a stand-in to a word or another", q, out)
		}
		if strings.Contains(out, "5") && !strings.Contains(q, "443") {
			t.Errorf("%q -> %q sends a digit", q, out)
		}
	}
	if out := ask(t, nasMap("printer"), "from nas-5-printer"); out != "from HOST_1 NAME_1 HOST_2" {
		t.Errorf("nas-5-printer -> %q", out)
	}
}

func TestAddressAfterAGluedWord(t *testing.T) {
	for _, q := range []string{"allow box1:2001:db8::5", "allow anna1:2001:db8::5", "allow 2001:db8::5:1box", "allow x2001:db8::5", "allow xdb8::5"} {
		refused(t, nasMap(), q)
	}
	for q, want := range map[string]string{
		"allow anna:2001:db8:1::5": "2001:db8:1::5",
		"allow 2001:db8:1::5:anna": "2001:db8:1::5",
	} {
		m := nasMap()
		out := ask(t, m, q)
		tok := regexp.MustCompile(`ADDR_\d+`).FindString(out)
		v, err := m.Resolve(tok, Addr)
		if err != nil || len(v.Addrs) != 1 || v.Addrs[0].String() != want {
			t.Errorf("%q -> %q: the address is %v, %v; want %s", q, out, v.Addrs, err, want)
		}
		if why := oracle(out); why != "" {
			t.Errorf("%q -> %q: %s", q, out, why)
		}
	}
}

func TestShortOctetDUIDs(t *testing.T) {
	for q, want := range map[string]string{
		"block 00:03:00:01:00:00:50:0:53:99": "00:03:00:01:00:00:50:00:53:99",
		"block 00:03:00:01:0:00:50:00:53:99": "00:03:00:01:00:00:50:00:53:99",
		"block 00-03-00-01-00-00-50-0-53-99": "00:03:00:01:00:00:50:00:53:99",
	} {
		m := nasMap()
		out := ask(t, m, q)
		if !regexp.MustCompile(`^block DUID_\d+$`).MatchString(out) {
			t.Errorf("%q -> %q", q, out)
			continue
		}
		if v, err := m.Resolve(strings.Fields(out)[1], DUID); err != nil || v.Name != want {
			t.Errorf("%q is %q, %v; want %s", q, v.Name, err, want)
		}
	}
	for _, q := range []string{"block 1-2-3-4-5-6-7 now", "at 2026-12-09-08-30-15"} {
		if out := ask(t, nasMap(), q); strings.Contains(out, "DUID") || strings.Contains(out, "MAC") {
			t.Errorf("%q -> %q", q, out)
		}
	}
}

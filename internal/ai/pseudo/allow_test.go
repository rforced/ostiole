package pseudo

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"ostiole/internal/model"
)

// leaseMap builds a router with zone lan and the given client names.
func leaseMap(names ...string) *Map {
	cfg := &model.Config{Zones: []model.Zone{{Name: "lan"}}}
	var devs []Device
	for i, n := range names {
		devs = append(devs, Device{Name: n, MAC: fmt.Sprintf("00:00:5e:00:55:%02x", i), Source: Lease})
	}
	return Build(cfg, devs)
}

// withheld returns what a question sends and the words it withheld.
func withheld(t *testing.T, m *Map, q string) (string, []string) {
	t.Helper()
	out := ask(t, m, q)
	var words []string
	for _, w := range m.Masked() {
		words = append(words, w.Word)
	}
	return out, words
}

func TestWordList(t *testing.T) {
	raw, err := wordFiles.ReadFile("wordlist/english.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 6201 || len(englishWords) != 6201 {
		t.Fatalf("english.txt has %d lines, %d words; want 6201", len(lines), len(englishWords))
	}
	word := regexp.MustCompile(`^[a-z]{2,}$`)
	for i, l := range lines {
		if !word.MatchString(l) {
			t.Errorf("line %d %q is not two or more lower-case ASCII letters", i+1, l)
		}
		if i > 0 && lines[i-1] >= l {
			t.Errorf("line %d %q is not after %q in the C locale", i+1, l, lines[i-1])
		}
		if deniedWords[l] {
			t.Errorf("%q is on deny.txt", l)
		}
	}
	for _, w := range []string{"james", "jared", "rose", "jack", "mark", "doe", "anna", "jane", "bob", "atlas", "dana", "quill", "casa", "philip", "tomas", "summers"} {
		if englishWords[w] {
			t.Errorf("%q is on the English list", w)
		}
	}
	for _, w := range []string{"does", "doing", "granted", "using", "marked", "will", "may", "blocked", "routed"} {
		if !englishWords[w] && !netWords[w] {
			t.Errorf("%q is on no list", w)
		}
	}
	for _, w := range []string{"does", "doing", "granted", "using", "marked", "will", "may"} {
		if !englishWords[w] {
			t.Errorf("%q is not on the English list", w)
		}
	}
	deny, err := wordFiles.ReadFile("wordlist/deny.txt")
	if err != nil {
		t.Fatal(err)
	}
	d := strings.Fields(string(deny))
	if len(d) != 67 || !slices.IsSorted(d) || len(deniedWords) != 67 {
		t.Errorf("deny.txt: %d entries, sorted %v; want 67, sorted", len(d), slices.IsSorted(d))
	}
}

func TestSafeLists(t *testing.T) {
	lists := map[string]map[string]bool{
		"function": functionWords, "firewall": firewallWords, "kind": kindWords, "product": productWords,
		"vendor": vendorWords, "net": netWords, "country": countryWords, "english": englishWords,
	}
	for name, want := range map[string]int{"function": 21, "firewall": 27, "product": 50, "vendor": 13} {
		if len(lists[name]) != want {
			t.Errorf("%s words: %d, want %d", name, len(lists[name]), want)
		}
	}
	if len(contractions) != 45 || len(topLevel) != 49 {
		t.Errorf("%d contractions, %d top-level domains; want 45 and 49", len(contractions), len(topLevel))
	}
	ascii := regexp.MustCompile(`^[a-z0-9]+$`)
	for name, l := range lists {
		for w := range l {
			if !ascii.MatchString(w) {
				t.Errorf("%s word %q is not lower-case ASCII", name, w)
			}
			if deniedWords[w] {
				t.Errorf("%s word %q is on deny.txt", name, w)
			}
			if contractions[w] {
				t.Errorf("%s word %q is a contraction", name, w)
			}
		}
	}
	for w := range productWords {
		if vendorWords[w] {
			t.Errorf("%q is a product word and a name-like vendor word", w)
		}
	}
	for _, w := range []string{"jordan", "chad", "georgia", "april", "june", "august", "jan", "kenya", "rico", "israel"} {
		if safeWord(w) {
			t.Errorf("%q is a safe word", w)
		}
	}
}

func TestNeverListedSuffixes(t *testing.T) {
	for _, s := range []string{
		"local", "lan", "home", "internal", "intranet", "corp", "private", "localdomain", "localhost", "arpa", "test",
		"example", "invalid", "onion", "home.arpa", "in", "it", "is", "to", "at", "no", "so", "do", "me", "my", "by",
		"be", "am", "as", "us", "id", "name", "online",
	} {
		if topLevel[s] {
			t.Errorf("%q is on the top-level domain list", s)
		}
	}
}

func TestCut(t *testing.T) {
	for in, want := range map[string]string{
		"Annas-iPhone":      "annas iphone",
		"AnnaLaptop":        "anna laptop",
		"HPLaserJet":        "hp laserjet",
		"HP-LaserJet-Pro":   "hp laserjet pro",
		"bob2":              "bob 2",
		"jane2":             "jane 2",
		"VLANs":             "vlans",
		"VPNs":              "vpns",
		"MACs":              "macs",
		"SSIDs":             "ssids",
		"LANs":              "lans",
		"IPs":               "ips",
		"MacBook":           "macbook",
		"iPhone":            "iphone",
		"HomePod":           "homepod",
		"AirPods":           "airpods",
		"PlayStation":       "playstation",
		"iMac":              "imac",
		"JanesMacBook":      "janes macbook",
		"Johns-MacBook-Pro": "johns macbook pro",
		"Mac-mini":          "mac mini",
		"wi-fi":             "wi fi",
		"anna's":            "anna s",
		"DESKTOP-9QX4":      "desktop 9 qx 4",
		"Casa.Quill":        "casa quill",
		"JÓSE_phone":        "jose phone",
		"Sam-Sung":          "sam sung",
		"Play-Station":      "play station",
		"Sam'sung":          "sam sung",
	} {
		if got := strings.Join(cut(in), " "); got != want {
			t.Errorf("cut(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStripUndoesTheGenerator(t *testing.T) {
	for b := range englishWords {
		if len(b) < 3 {
			continue
		}
		n, last := len(b), b[len(b)-1:]
		forms := []string{b + "s", b + "es", b + "ed", b + "d", b + "ing", b + last + "ed", b + last + "ing"}
		if last == "e" {
			forms = append(forms, b[:n-1]+"ed", b[:n-1]+"ing")
		}
		if last == "y" {
			forms = append(forms, b[:n-1]+"ies", b[:n-1]+"ied")
		}
		for _, f := range forms {
			if !slices.Contains(strip(f), b) {
				t.Fatalf("strip(%q) = %v, misses %q", f, strip(f), b)
			}
		}
	}
	for in, want := range map[string]string{"chipping": "chip", "policies": "policy", "routed": "route", "dropped": "drop", "anna's": "anna"} {
		if !slices.Contains(strip(in), want) {
			t.Errorf("strip(%q) = %v, misses %q", in, strip(in), want)
		}
	}
}

func TestCutterInQuestions(t *testing.T) {
	m := leaseMap("Annas-iPhone", "AnnaLaptop", "HPLaserJet", "bob2", "jane2")
	refused(t, m, "block ZONE_1x")
	for q, want := range map[string]string{
		"block anna's phone":   "block NAME_1's phone",
		"block jane2":          "block HOST_5",
		"block jane":           "block NAME_1",
		"allow ipv6 and wi-fi": "allow ipv6 and wi-fi",
		"block VLANs VPNs MACs SSIDs LANs and IPs": "block VLANs VPNs MACs SSIDs LANs and IPs",
	} {
		if got := ask(t, leaseMap("Annas-iPhone", "AnnaLaptop", "HPLaserJet", "bob2", "jane2"), q); got != want {
			t.Errorf("%q -> %q, want %q", q, got, want)
		}
	}
}

func TestNumbersAndLetters(t *testing.T) {
	cfg := &model.Config{Services: model.Services{DHCP: model.DHCPService{StaticLeases: []model.StaticLease{
		staticLease("00:00:5e:00:53:10", "nas", "192.168.1.10")}}}}
	for _, q := range []string{
		"open 443", "open 8000-8100", "after 12:30", "at 12:30:45", "map 80:443", "the 2.4 band", "802.11 radio",
		"1/2 of it", "ports 80,443,8080", "zone a", "plan b.", "allow nas:8080 now", "allow nas:8080",
		"from 18:00-22:00", "from 8:00-22:00",
	} {
		want := strings.ReplaceAll(q, "nas", "HOST_1")
		if out, words := withheld(t, Build(cfg, nil), q); out != want || len(words) > 0 {
			t.Errorf("%q -> %q %v, want it clear", q, out, words)
		}
	}
	for _, w := range []string{
		"123456", "5e00", "00-5bad-53", "x2", "a1", "2026-12-09", "1-2-3", "80_443", "555-123-4567", "de:ad:be", "0053aa",
		"18:00-22", "18:00:22:00", "08:00:00-12:30:00", "18:00-22:00:00", "18:00_22:00", "18:00-22:00-23:00", "180:00-22:00",
	} {
		q := "block " + w + " now"
		if out, words := withheld(t, Build(cfg, nil), q); out != "block NAME_1 now" || !slices.Equal(words, []string{w}) {
			t.Errorf("%q -> %q %v, want %s as one NAME_k", q, out, words, w)
		}
	}
	for q, want := range map[string]string{
		"allow nas.5 now":     "allow HOST_1 NAME_1 now",
		"allow nas_5 now":     "allow HOST_1 NAME_1 now",
		"allow nas:80:90 now": "allow HOST_1 NAME_1 now",
		"allow nas-5-6 now":   "allow HOST_1 NAME_1 now",
		"block x 2":           "block x 2",
		"block x.2":           "block NAME_1",
		"allow nas5x":         "allow NAME_1",
	} {
		if out := ask(t, Build(cfg, nil), q); out != want {
			t.Errorf("%q -> %q, want %q", q, out, want)
		}
	}
	for _, q := range []string{"block 1.2.3", "the 192.168.1 network"} {
		refused(t, Build(cfg, nil), q)
	}
}

func TestExactMatch(t *testing.T) {
	for _, w := range []string{"blocked", "blocking", "dropped", "policies", "using", "devices", "does", "doing", "granted", "marked"} {
		if out, words := withheld(t, Build(starterConfig(), nil), "it "+w); len(words) > 0 {
			t.Errorf("%q withheld: %q", w, out)
		}
	}
	for _, w := range []string{"rerouted", "james", "mark"} {
		if _, words := withheld(t, Build(starterConfig(), nil), "it "+w); !slices.Equal(words, []string{w}) {
			t.Errorf("%q is not withheld: %v", w, words)
		}
	}
}

func TestContractions(t *testing.T) {
	hc, hd := homeConfig()
	fc, fd := fixture()
	for _, m := range []func() *Map{
		func() *Map { return Build(starterConfig(), nil) }, func() *Map { return Build(hc, hd) },
		func() *Map { return Build(fc, fd[:40]) }, func() *Map { return leaseMap("Don") },
	} {
		for _, q := range []string{"don't allow it", "dont allow it", "they can't", "it isn't", "let's go", "Don't allow it"} {
			if out, words := withheld(t, m(), q); out != q || len(words) > 0 {
				t.Errorf("%q -> %q", q, out)
			}
		}
	}
	if out := ask(t, leaseMap("Don"), "block don"); strings.Contains(out, "don") {
		t.Errorf("don is sent with a lease Don: %q", out)
	}
}

func TestProductCompounds(t *testing.T) {
	for _, q := range []string{"block the mac", "block all MACs", "the home network", "the pod", "a book", "the MacBook", "an iphone"} {
		m := leaseMap("Johns-MacBook-Pro", "HomePod", "Annas-iPhone")
		if out, words := withheld(t, m, q); len(words) > 0 {
			t.Errorf("%q -> %q", q, out)
		}
	}
	if _, words := withheld(t, leaseMap("Johns-MacBook-Pro"), "block john now"); !slices.Equal(words, []string{"john"}) {
		t.Errorf("john: %v", words)
	}
	for q, want := range map[string][]string{"block the mac": {"mac"}, "the mini": {"mini"}, "the MacBook": nil} {
		if _, words := withheld(t, leaseMap("Mac-mini"), q); !slices.Equal(words, want) {
			t.Errorf("with Mac-mini, %q withholds %v, want %v", q, words, want)
		}
	}
}

func TestPrivateBeatsSafe(t *testing.T) {
	rows := []struct {
		leases       []string
		masked, kept []string
	}{
		{[]string{"garden"}, []string{"garden", "gardens", "gardening"}, nil},
		{nil, nil, []string{"garden", "gardens", "gardening"}},
		{[]string{"atlas"}, []string{"atlases"}, nil},
		{[]string{"chip"}, []string{"chipping"}, nil},
		{[]string{"allow"}, nil, []string{"allow"}},
		{[]string{"Echo-Show", "Annas-iPhone"}, nil, []string{"show", "echo", "iphone"}},
		{[]string{"Maxs-iPhone"}, []string{"max", "max's"}, nil},
		{[]string{"Philips-iPhone"}, []string{"philips", "philip"}, nil},
		{[]string{"Echo-Show"}, []string{"mark", "bill", "marks"}, []string{"will", "may"}},
	}
	for _, r := range rows {
		for _, w := range r.masked {
			if out := ask(t, leaseMap(r.leases...), "block "+w+" now"); strings.Contains(strings.ToLower(out), strings.TrimSuffix(w, "'s")) {
				t.Errorf("leases %v: %q -> %q", r.leases, w, out)
			}
		}
		for _, w := range r.kept {
			if out := ask(t, leaseMap(r.leases...), "block "+w+" now"); out != "block "+w+" now" {
				t.Errorf("leases %v: %q -> %q", r.leases, w, out)
			}
		}
	}
}

func TestKeptDomains(t *testing.T) {
	m := func() *Map { return leaseMap("Annas-iPhone", "cloud", "bob") }
	for _, d := range []string{"example.net", "netflix.com", "bbc.co.uk", "example.co.in", "www.example.com.hk"} {
		if out := ask(t, m(), "block "+d+" now"); out != "block "+d+" now" {
			t.Errorf("%q is not kept: %q", d, out)
		}
	}
	for _, d := range []string{
		"rose.smith", "anna.laptop", "file.txt", "annas-iphone.local", "tomas-macbook.local", "nas.lan", "x.home.arpa",
		"x.internal", "annas-iphone.com", "annasmith.com", "münchen.de", "xn--mnchen-3ya.de", "mark.com",
		"anna.It", "a1.example.com", "co.uk", "BobSmith.com", "bobsmith.com", "a.b.example.com.x.org", "cafe-10-20-30.com", "123456.example.com",
	} {
		q := "block " + d + " now"
		out := ask(t, m(), q)
		if out == q || !standIn.MatchString(out) {
			t.Errorf("%q is kept whole: %q", d, out)
		}
		for _, w := range []string{"anna", "smith", "rose", "tomas", "münchen", "mnchen", "mark", "bob"} {
			if strings.Contains(strings.ToLower(out), w) {
				t.Errorf("%q sends %q: %q", d, w, out)
			}
		}
	}
	for _, d := range []string{"00.5e.00.53.01.com", "de.ad.be.example.com", "5e00.example.com", "ab-cd-ef.com"} {
		if m().keepDomain(d) {
			t.Errorf("%q is kept", d)
		}
	}
	for _, w := range []string{"de", "ro", "ca"} {
		if _, words := withheld(t, Build(starterConfig(), nil), "it is "+w); !slices.Equal(words, []string{w}) {
			t.Errorf("%q in prose is a safe word", w)
		}
	}
}

func TestWithheldStandIns(t *testing.T) {
	cfg, devs := fixture()
	m := Build(cfg, devs)
	var config []string
	for _, e := range m.ents {
		if e.kind == Name {
			config = append(config, e.tok)
		}
	}
	if len(config) == 0 {
		t.Fatal("the fixture has no NAME_n of its own")
	}
	out := ask(t, m, "block Rosebud, then rosebud and zorblat")
	want := fmt.Sprintf("block NAME_%d, then NAME_%d and NAME_%d", len(config)+1, len(config)+1, len(config)+2)
	if out != want {
		t.Fatalf("got %q, want %q", out, want)
	}
	first := fmt.Sprintf("NAME_%d", len(config)+1)
	if got := m.Masked(); !slices.Equal(got, []MaskedWord{{"Rosebud", first}, {"zorblat", fmt.Sprintf("NAME_%d", len(config)+2)}}) {
		t.Errorf("Masked() = %v", got)
	}
	if txt, err := m.Text(out); err != nil || txt != "block Rosebud, then Rosebud and zorblat" {
		t.Errorf("Text = %q, %v", txt, err)
	}
	if !m.Withheld(first) || m.Withheld(config[0]) || m.Withheld("NAME_9999") {
		t.Error("Withheld is wrong")
	}
	if slices.Contains(config, first) {
		t.Errorf("%s is a config stand-in", first)
	}
	v, err := m.Resolve(first, Name)
	if err != nil || v.Name != "Rosebud" {
		t.Errorf("Resolve = %v, %v", v, err)
	}
	ctx, truncated := m.Context()
	if !truncated || !strings.Contains(ctx, first+" (a word the user typed, withheld)\n") {
		t.Errorf("the entity line is missing past the caps (truncated %v)", truncated)
	}
	if strings.Contains(ctx, "Rosebud") || strings.Contains(ctx, "zorblat") {
		t.Error("the context holds a withheld word")
	}
	again := Build(cfg, devs)
	if out2 := ask(t, again, "block Rosebud, then rosebud and zorblat"); out2 != out {
		t.Errorf("not deterministic: %q, %q", out, out2)
	}
	if got := Build(cfg, devs).Masked(); got == nil || len(got) != 0 {
		t.Errorf("Masked() before a question = %#v, want empty", got)
	}
}

func TestNamesOutsideTheConfig(t *testing.T) {
	hc, hd := homeConfig()
	fc, fd := fixture()
	for _, m := range []func() *Map{
		func() *Map { return Build(starterConfig(), nil) }, func() *Map { return Build(hc, hd) },
		func() *Map { return Build(fc, fd[:40]) },
	} {
		for _, w := range []string{"james", "james's laptop", "jared", "hamed", "sayed", "rose", "jack"} {
			out := ask(t, m(), "block "+w)
			if strings.Contains(out, strings.Fields(strings.TrimSuffix(w, "'s laptop"))[0]) {
				t.Errorf("%q -> %q", w, out)
			}
		}
	}
}

// allowConfig is the fixture with the client names and fields the allowlist
// rows need.
func allowConfig() (*model.Config, []Device) {
	cfg, devs := fixture()
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "wlan1", Zone: "wifi", Enabled: true,
		Wireless: &model.WirelessNetwork{SSID: "Casa.Quill", Passphrase: "OrchardLantern77"},
		IPv4:     model.IPv4{Mode: model.AddrStatic, Address: "192.168.31.1/24"}})
	cfg.Notifications.Webhook = model.NotifyWebhook{URL: "https://hooks.example.com/services/T000/velvetparrot"}
	cfg.Crons = append(cfg.Crons, model.Cron{ID: "sync", Kind: model.CronCommand, Schedule: "0 3 * * *",
		Command: "/usr/local/bin/sync", Args: []string{"--to", "marigoldvault"}})
	var extra []Device
	for i, n := range []string{"Annas-iPhone", "JanesMacBook", "Johns-MacBook-Pro", "HomePod", "Mac-mini", "bob2", "Echo-Show",
		"HP-LaserJet-Pro", "Maxs-iPhone", "Philips-iPhone", "garden", "chip", "Don", "xn--brcke-lva", "S\u00f8ren-laptop", "\u0141ukasz-phone",
		"Well", "Sam", "xn--rle-kna"} {
		extra = append(extra, Device{Name: n, MAC: fmt.Sprintf("00:00:5e:00:56:%02x", i), Source: Lease})
	}
	extra = append(extra, Device{Name: "AnnaLaptop", MAC: "00:00:5e:00:56:f0", Source: Static},
		Device{Name: "laptop", MAC: "00:00:5e:00:56:f1", Source: Static})
	return cfg, append(append(append([]Device{}, devs[:7]...), extra...), devs[7:30]...)
}

// allowFixture builds allowConfig with a web account dana.
func allowFixture() *Map { return allowFixtureFrom(allowConfig()) }

var leakRows = []struct {
	q      string
	absent []string
	shape  string
}{
	{"block anna", []string{"anna"}, `^block NAME_\d+$`},
	{"block anna laptop", []string{"anna"}, ``},
	{"block janes macbook", []string{"jane"}, `^block NAME_\d+ macbook$`},
	{"block jane", []string{"jane"}, ``},
	{"block bob 2", []string{"bob"}, ``},
	{"block bob", []string{"bob"}, ``},
	{"block john", []string{"john"}, ``},
	{"allow anna:2001:db8:1::12", []string{"anna", "ann"}, `^allow NAME_\d+:ADDR_\d+$`},
	{"allow 2001:db8:1::12:anna", []string{"anna", "nna"}, `^allow ADDR_\d+:NAME_\d+$`},
	{"allow veronica:2001:db8::5", []string{"veroni"}, ``},
	{"allow alice::1", []string{"ali"}, ``},
	{"allow 2001:db8::5:cassandra", []string{"ssandra"}, `^allow ADDR_\d+:NAME_\d+$`},
	{"anna192.168.1.50", []string{"anna", "168", "50"}, `^NAME_\d+ ADDR_\d+$`},
	{"smith00-00-5e-00-53-01", []string{"smith", "00"}, `^NAME_\d+ HOST_\d+$`},
	{"mac0000-5e00-5399", []string{"0000", "5e00", "5399"}, `^NAME_\d+ MAC_\d+$`},
	{"block 00:03:00:01:00:00:50:0:53:99", []string{"53", "99"}, `^block DUID_\d+$`},
	{"block 00-03-00-01-00-00-50-0-53-99", []string{"53", "99"}, `^block DUID_\d+$`},
	{"block 0-3-0-1-0-0-50-0-53-99", []string{"53", "99"}, `^block (NAME|DUID)_\d+$`},
	{"block 00005e 0053aa", []string{"0053aa", "00005e"}, `^block MAC_\d+$`},
	{"block 00005e_005399", []string{"005399"}, `^block MAC_\d+$`},
	{"block 0000-5e00-5399ab", []string{"5399", "ab"}, ``},
	{"block mac00005e-005399", []string{"005399", "00005e"}, ``},
	{"block mac00-00-5e-00-53-99-aa", []string{"00", "aa"}, ``},
	{"block 00-03-00-01-00-00-5e-00-53-99ab", []string{"99ab", "ab"}, ``},
	{"block 203_0_113_7", []string{"203", "113"}, `^block ADDR_\d+$`},
	{"block 00_00_5e_00_53_01", []string{"5e", "53"}, `^block HOST_1$`},
	{"block 00_00_50_00_53_99", []string{"50", "53", "99"}, `^block MAC_\d+$`},
	{"block 10_20_30", []string{"10", "20", "30"}, `^block NAME_\d+$`},
	{"block annasmith.com", []string{"anna"}, ``},
	{"block annas-iphone.com", []string{"anna"}, ``},
	{"block atlases", []string{"atlas"}, ``},
	{"block brücke", []string{"brücke", "brucke"}, ``},
	{"block BRÜCKE", []string{"brücke", "brucke"}, ``},
	{"block gaming 18:00-22:00", nil, `^block gaming 18:00-22:00$`},
	{"block it 08:00:00-12:30:00", []string{"12:30"}, `^block it NAME_\d+$`},
	{"block 00:00:50-00:53:44", []string{"53", "44"}, `^block NAME_\d+$`},
	{"block 00:00-5e:00", []string{"5e"}, `^block NAME_\d+$`},
	{"block 12:34-56:78:9a", []string{"9a", "78"}, `^block NAME_\d+$`},
	{"block 18:00-22:00-23:00", []string{"23"}, `^block NAME_\d+$`},
	{"block marigoldvault", []string{"marigold"}, ``},
	{"block dana's laptop", []string{"dana"}, `^block NAME_\d+'s HOST_\d+$`},
	{"block quill", []string{"quill"}, ``},
	{"block casa", []string{"casa"}, ``},
	{"block soren", []string{"soren"}, ``},
	{"block søren", []string{"søren"}, ``},
	{"block lukasz", []string{"lukasz"}, ``},
	{"block łukasz", []string{"łukasz"}, ``},
	{"block an\u200bna", []string{"an", "na"}, ``},
	{"block ａｎｎａ", []string{"anna"}, ``},
	{"block janeslaptop", []string{"jane"}, ``},
	{"block janephone", []string{"jane"}, ``},
	{"block jane2", []string{"jane"}, ``},
	{"block quillnet", []string{"quill"}, ``},
	{"block annasphone", []string{"anna"}, ``},
	{"block AnnaIPhone", []string{"anna"}, ``},
	{"block max's phone", []string{"max"}, ``},
	{"block philips iphone", []string{"philip"}, ``},
	{"block garden", []string{"garden"}, ``},
	{"block gardening", []string{"garden"}, ``},
	{"block chipping", []string{"chip"}, ``},
	{"allow front office-smith", []string{"smith"}, ``},
	{"block james", []string{"james"}, ``},
	{"block james's laptop", []string{"james"}, ``},
	{"block 192..168..1..50", []string{"168", "50"}, `^block NAME_\d+$`},
	{"block 192'168'1'50", []string{"168", "50"}, `^block NAME_\d+$`},
	{"block 00;11;22;33;44;55", []string{"22", "55"}, `^block NAME_\d+$`},
	{"block ip192-168-1-50pm", []string{"168", "50"}, `^block NAME_\d+$`},
	{"block phone555-123-4567", []string{"123", "4567"}, `^block NAME_\d+$`},
	{"block at2026-12-09", []string{"2026", "09"}, `^block NAME_\d+$`},
	{"block 192--168--1--50.com", []string{"168", "50"}, ``},
	{"block 00:00:50-00:53:99", []string{"53", "99"}, `^block NAME_\d+$`},
	{"block 99:88:77-66:55:44", []string{"88", "44"}, `^block NAME_\d+$`},
	{"block bobsmith.com", []string{"bob"}, ``},
	{"block well", []string{"well"}, ``},
	{"block Sam-Sung", []string{"sam"}, ``},
	{"block role", []string{"role"}, ``},
	{"block 192.168\u0301.1.50", []string{"168", "50"}, `^block NAME_\d+$`},
	{"block 203.0ok.113.7", []string{"203", "113"}, `^block NAME_\d+$`},
	{"block 192.168ghz.1.50", []string{"168", "50"}, `^block NAME_\d+$`},
	{"block a|n|n|a", []string{"n|n"}, `^block NAME_\d+$`},
	{"block j.a.m.e.s", []string{"m.e"}, `^block NAME_\d+$`},
	{"block 192|x|168|x|1|x|50", []string{"168", "50"}, `^block NAME_\d+$`},
	{"block 00:00ok:50:00ok:53:99", []string{"50", "53"}, `^block NAME_\d+$`},
}

func TestLeakRows(t *testing.T) {
	for _, r := range leakRows {
		out := ask(t, allowFixture(), r.q)
		low := strings.ToLower(standIn.ReplaceAllString(out, " "))
		for _, w := range r.absent {
			if strings.Contains(low, strings.ToLower(w)) {
				t.Errorf("%q sends %q: %q", r.q, w, out)
			}
		}
		if r.shape != "" && !regexp.MustCompile(r.shape).MatchString(out) {
			t.Errorf("%q -> %q, want %s", r.q, out, r.shape)
		}
		if why := oracle(out); why != "" {
			t.Errorf("%q -> %q: %s", r.q, out, why)
		}
	}
	m := allowFixture()
	out := ask(t, m, "allow anna:2001:db8:1::12")
	v, err := m.Resolve(regexp.MustCompile(`ADDR_\d+`).FindString(out), Addr)
	if err != nil || len(v.Addrs) != 1 || v.Addrs[0].String() != "2001:db8:1::12" {
		t.Errorf("the address is %v, %v", v.Addrs, err)
	}
}

func TestNameFieldsWithDots(t *testing.T) {
	cfg := &model.Config{
		Interfaces: []model.Interface{
			{Name: "wlan0", Enabled: true, Wireless: &model.WirelessNetwork{SSID: "Smith.2026"}},
			{Name: "wlan1", Enabled: true, Wireless: &model.WirelessNetwork{SSID: "Casa.Quill"}},
		},
		Services: model.Services{DNS: model.DNSServer{Domain: "lan.thornfield"}},
		System:   model.System{Hostname: "Anna's Router"},
	}
	for _, w := range []string{"smith", "quill", "casa", "thornfield", "anna"} {
		m := Build(cfg, nil)
		if _, words := withheld(t, m, "block "+w); !slices.Equal(words, []string{w}) {
			t.Errorf("%q is not withheld: %v", w, words)
		}
		if !m.private[w] {
			t.Errorf("%q is not private", w)
		}
	}
}

func TestModelVocabularyOfTheContext(t *testing.T) {
	cfg, devs := fixture()
	m := Build(cfg, devs)
	ask(t, m, "allow rosebud to reach the printer")
	ctx, _ := m.Context()
	if w := unsafeWords(ctx); len(w) > 0 {
		t.Errorf("the context uses words on no safe list: %v", w)
	}
}

// unsafeWords cuts text, less its stand-ins, and returns the parts that are on
// no safe list.
func unsafeWords(text string) []string {
	seen := map[string]bool{}
	for _, w := range regexp.MustCompile(`[\p{L}\p{N}'-]+`).FindAllString(standIn.ReplaceAllString(text, " "), -1) {
		if contraction(strings.Trim(w, "'-")) {
			continue
		}
		w = strings.Trim(w, "'-")
		if stem, ok := strings.CutSuffix(w, "'s"); ok {
			w = stem
		}
		if w != "" && w != "s" && !allowed(w, cut(w)) {
			seen[w] = true
		}
	}
	var out []string
	for w := range seen {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

var standIn = regexp.MustCompile(`(ZONE|IFACE|NET|HOST|ADDR|MAC|DUID|ALIAS|DOMAIN|NAME|SCHED|GW|PEER|RULE|FWD|ONAT|NEW)_(?:[0-9]+|[nk]\b)`)

func TestOverMasking(t *testing.T) {
	hc, hd := homeConfig()
	var b bytes.Buffer
	for _, c := range []struct {
		name  string
		build func() *Map
	}{
		{"default", func() *Map { return Build(starterConfig(), nil) }},
		{"home", func() *Map { return Build(hc, hd) }},
		{"allow", allowFixture},
	} {
		for _, q := range overQuestions {
			m := c.build()
			ask(t, m, q)
			var words []string
			for _, w := range m.Masked() {
				why := "on no safe list"
				if m.privateIn(w.Word, cut(w.Word)) {
					why = "a word of a name here"
				}
				words = append(words, w.Word+" ("+why+")")
			}
			if len(words) > 0 {
				fmt.Fprintf(&b, "%s\t%s\t%s\n", c.name, q, strings.Join(words, ", "))
			}
		}
	}
	const golden = "testdata/overmask.golden"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.Bytes(), want) {
		t.Errorf("withheld words differ from %s:\n%s", golden, b.String())
	}
	if len(overQuestions) != 62 {
		t.Errorf("%d questions, want 62", len(overQuestions))
	}
}

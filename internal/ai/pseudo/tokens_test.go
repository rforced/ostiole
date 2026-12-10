package pseudo

import (
	"regexp"
	"strings"
	"testing"

	"ostiole/internal/model"
)

var clearDigits = regexp.MustCompile(`[0-9]`)

// sendsNone fails when the question sends a digit or one of words outside its
// stand-ins, or when the oracle stops it.
func sendsNone(t *testing.T, m *Map, q string, words ...string) {
	t.Helper()
	out, _, err := m.Question(q)
	if err != nil {
		return
	}
	rest := standIn.ReplaceAllString(out, " ")
	if d := clearDigits.FindString(rest); d != "" {
		t.Errorf("%q -> %q sends a digit", q, out)
	}
	for _, w := range words {
		if strings.Contains(strings.ToLower(rest), w) {
			t.Errorf("%q -> %q sends %q", q, out, w)
		}
	}
	if why := oracle(out); why != "" {
		t.Errorf("%q -> %q: %s", q, out, why)
	}
}

func TestKeptDomainInsideAToken(t *testing.T) {
	for _, q := range []string{
		"block 192.168:youtube.com:1.50", "block 192.168(youtube.com)1.50", "block \"192.168\"youtube.com\"1.50\"",
		"block ;192.168;youtube.com;1.50;", "block 192.168?youtube.com!1.50", "block 00:11:youtube.com:22:33:youtube.com:44:55",
		"block 1.50:youtube.com:192.168", "block youtube.com:5:youtube.com:7", "block 192.168:ab.co:1.50",
		"block 00:00;ab.co;50:00;ab.co;53:99", "block 555-123(ab.co)4567", "block 12345:ab.co:67890",
	} {
		sendsNone(t, nasMap(), q)
	}
	if out, words := withheld(t, nasMap(), "block a;youtube.com;n;youtube.com;n;youtube.com;a now"); out != "block NAME_1 now" || len(words) != 1 {
		t.Errorf("letters around a kept domain -> %q %v", out, words)
	}
	for _, q := range []string{"allow youtube.com:443", "block (youtube.com)", "block youtube.com, then reddit.com", "block youtube.com's ads",
		"block https://youtube.com/kids", "block *.tiktok.com"} {
		if out, words := withheld(t, nasMap(), q); out != q || len(words) > 0 {
			t.Errorf("%q -> %q %v, want it clear", q, out, words)
		}
	}
}

func TestApostropheJoins(t *testing.T) {
	for _, q := range []string{"block be'ad'be now", "block 00:be'ad:be'ad:be'ad now", "block 00:dead'face:feed'bed now"} {
		if out := ask(t, nasMap(), q); out != "block NAME_1 now" {
			t.Errorf("%q -> %q", q, out)
		}
	}
	m := Build(&model.Config{Zones: []model.Zone{{Name: "lan"}}, Services: model.Services{DHCP: model.DHCPService{
		StaticLeases: []model.StaticLease{staticLease("00:00:5e:00:53:10", "nas", "192.168.1.10")}}}}, nil)
	for _, q := range []string{"block nas'x now", "block x'nas now", "block lan'a'lan'n'lan'n'lan'a now"} {
		out := ask(t, m, q)
		if rest := strings.Fields(standIn.ReplaceAllString(out, " ")); len(rest) != 2 && strings.Trim(strings.Join(rest[1:len(rest)-1], ""), "'") != "" {
			t.Errorf("%q -> %q sends a letter", q, out)
		}
		if why := oracle(out); why != "" {
			t.Errorf("%q -> %q: %s", q, out, why)
		}
	}
	if out := ask(t, m, "block nas's disk"); out != "block HOST_1's disk" {
		t.Errorf("a possessive after a stand-in: %q", out)
	}
}

func TestUnitRangesHoldTwoNumbers(t *testing.T) {
	for _, w := range []string{"192.168-1.50ms", "10.250-0.100s", "203.0-113.7d", "555.123-4567s", "2026.12-09s", "12345.678-90123.456k", "2.4-5.8ghz"} {
		if out := ask(t, nasMap(), "block "+w+" now"); out != "block NAME_1 now" {
			t.Errorf("%q -> %q", w, out)
		}
	}
	for _, q := range []string{"the 2.4ghz band", "a 10-100mbps link", "a 1.5gbps link", "wait 500ms", "from 9am-5pm"} {
		if out, words := withheld(t, nasMap(), q); out != q || len(words) > 0 {
			t.Errorf("%q -> %q %v, want it clear", q, out, words)
		}
	}
	for _, w := range []string{"0am", "00:30am", "0:00am-0:59pm"} {
		if out := ask(t, nasMap(), "block "+w+" now"); out != "block NAME_1 now" {
			t.Errorf("%q -> %q", w, out)
		}
	}
}

func TestOtherNumbersAndEnclosedLetters(t *testing.T) {
	for _, w := range []string{"❶❾❷.❶❻❽.❶.❺⓿", "\U0001f150\U0001f15d\U0001f15d\U0001f150",
		"➀➁", "\U0001f170\U0001f17d", "x❶"} {
		out := ask(t, nasMap(), "block "+w+" now")
		if out != "block NAME_1 now" {
			t.Errorf("%q -> %q", w, out)
		}
	}
}

func TestDigitSafeWordsArePrivateToo(t *testing.T) {
	m := leaseMap("quad9-proxy", "wpa2-office")
	for _, q := range []string{"block quad9 now", "block quad-9 now", "block quad9's dns", "block wpa2 now"} {
		if out := ask(t, m, q); strings.Contains(strings.ToLower(out), "quad") || strings.Contains(strings.ToLower(out), "wpa") {
			t.Errorf("%q -> %q", q, out)
		}
	}
	for _, w := range []string{"wpá2", "ípv6", "quád9"} {
		if out := ask(t, nasMap(), "block "+w+" now"); out != "block NAME_1 now" {
			t.Errorf("%q -> %q", w, out)
		}
	}
	if out, words := withheld(t, nasMap(), "allow ipv6 and wpa3"); len(words) > 0 {
		t.Errorf("%q", out)
	}
}

func TestPortBeforeAnotherStandIn(t *testing.T) {
	for _, q := range []string{"block nas:192.nas:168.nas:1.nas:50", "block nas:192)nas:168)nas:1)nas:50"} {
		out := ask(t, nasMap(), q)
		if strings.Contains(out, "192") || strings.Contains(out, "168") {
			t.Errorf("%q -> %q", q, out)
		}
		if why := oracle(out); why != "" {
			t.Errorf("%q -> %q: %s", q, out, why)
		}
	}
	for _, q := range []string{"allow nas:443.", "allow nas:443. then lan", "allow (nas:443)"} {
		if out := ask(t, nasMap(), q); !strings.Contains(out, "HOST_1:443") {
			t.Errorf("%q -> %q", q, out)
		}
	}
}

func TestEveryContractionIsClear(t *testing.T) {
	for c := range contractions {
		for _, q := range []string{c + " trying to allow ssh", strings.ToUpper(c[:1]) + c[1:] + " like to block youtube"} {
			if out, words := withheld(t, Build(starterConfig(), nil), q); out != q || len(words) > 0 {
				t.Errorf("%q -> %q %v", q, out, words)
			}
		}
	}
}

func TestCommonShapesStayClear(t *testing.T) {
	for _, q := range []string{"block the whole /24", "give each vlan a /64", "allow the ps5 on udp 3074", "the ps4", "wifi6 and wifi7",
		"limit it to 50%", "use 100% of the link"} {
		if out, words := withheld(t, Build(starterConfig(), nil), q); out != q || len(words) > 0 {
			t.Errorf("%q -> %q %v, want it clear", q, out, words)
		}
	}
	for q, want := range map[string]string{
		"block the “kids” group": "block the \"kids\" group",
		"block the «kids» group": "block the \"kids\" group",
		"block the „kids“ group": "block the \"kids\" group",
		"block the ‹kids› group": "block the 'kids' group",
	} {
		if out, words := withheld(t, Build(starterConfig(), nil), q); out != want || len(words) > 0 {
			t.Errorf("%q -> %q %v, want %q", q, out, words, want)
		}
	}
	for _, w := range []string{"/129", "/24/24", "1000%", "5%%", "%5"} {
		if out := ask(t, nasMap(), "block "+w+" now"); out != "block NAME_1 now" {
			t.Errorf("%q -> %q", w, out)
		}
	}
}

func TestMarksDoNotHideShapes(t *testing.T) {
	if out := ask(t, nasMap(), "block a͏.ok now"); out != "block NAME_1.ok now" {
		t.Errorf("a letter with a mark: %q", out)
	}
	for _, w := range []string{"dé:ad:bé:ef", "a͏.a͏", "443:/tcp", "tcp/:443"} {
		if out := ask(t, nasMap(), "block "+w+" now"); out != "block NAME_1 now" {
			t.Errorf("%q -> %q", w, out)
		}
	}
	m := leaseMap("bed")
	if out := ask(t, m, "block bed͏Room now"); strings.Contains(strings.ToLower(out), "bed") {
		t.Errorf("a mark hides a word boundary: %q", out)
	}
}

func TestLetterHextetGluedToAWord(t *testing.T) {
	refused(t, nasMap(), "allow 2001:db8::beefx")
	if out := ask(t, nasMap(), "allow 2001:db8::5:cassandra"); !strings.HasPrefix(out, "allow ADDR_") {
		t.Errorf("%q", out)
	}
}

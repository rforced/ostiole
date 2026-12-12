package report

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// proseMasker is the masker of a report that names two uplinks, a client and a
// device, one name with a digit in it.
func proseMasker() masker {
	return newMasker([]labelKind{{"main_line", nGateway}, {"wan0", nGateway}, {"198.51.100.7", nClient}, {"annas-phone", nDevice}})
}

func TestProseRules(t *testing.T) {
	good := []string{
		"", "The uplink main_line went down and came back.", "main_line and 198.51.100.7 need a look soon", "annas-phone, a new device, joined; check it (it is private).",
		"Don't worry - it is fine: nothing else.", "The ID of the VM matters; the CLI shows it, and XML too.", "main_line.", "(main_line)",
		"An end. And another.", "Hyphenated words like semi-annual are fine, except the banned words.", "Uplinks tend to drop at night, in tens of ones and seconds.",
		"wan0 is down", "Wan0 is down", "WAN0 is down, and so is main_line.", "Look at 198.51.100.7.", "wan0, wan0; (wan0)",
	}
	bad := map[string]string{
		"digit":                   "It went down 3 times.",
		"digit alone":             "7",
		"fullwidth digit":         "It went down ３ times",
		"roman unicode":           "Gateway Ⅳ is down",
		"circled":                 "Gateway ① is down",
		"cjk numeral":             "Gateway 一 is down",
		"non-ascii letter":        "Gateway café is down",
		"number word":             "It went down three times",
		"number word upper":       "ONE gateway is down",
		"number word mixed":       "Zero requests were blocked",
		"hundreds":                "Hundreds of requests",
		"doubled":                 "Traffic doubled",
		"tenfold":                 "A tenfold rise",
		"halved":                  "The rate halved",
		"dozens":                  "Dozens of clients",
		"ordinal":                 "The third try failed",
		"twice":                   "It failed twice",
		"once":                    "It failed once",
		"couple":                  "A couple of times",
		"single":                  "A single client",
		"roman IV":                "Gateway IV is down",
		"roman XII":               "Gateway XII is down",
		"WWW":                     "See WWW today",
		"www lower":               "Visit www now",
		"wwwfoo":                  "Visit wwwfoo now",
		"bare domain":             "Go to evil.example now",
		"domain with end":         "Go to evil.example.",
		"dot at start":            "Text .hidden",
		"link":                    "See https://evil.example/x",
		"markup":                  "Gateway <b>main_line</b> is down",
		"mention":                 "Ask @admin about it",
		"line break":              "Gateway down.\nNext line",
		"tab":                     "Gateway\tdown",
		"percent":                 "Gateway is 100% down",
		"brackets":                "Gateway [main_line] is down",
		"braces":                  "Gateway {main_line} is down",
		"star":                    "Gateway *main_line* is down",
		"underscore":              "Gateway some_name is down",
		"backtick":                "Gateway `main_line` is down",
		"pipe":                    "Gateway | down",
		"slash":                   "Gateway/down",
		"backslash":               "Gateway\\down",
		"quote":                   "Gateway \"main_line\" is down",
		"ampersand":               "Gateway & down",
		"dot inside":              "a.b",
		"dot then letter":         "end.Next sentence",
		"emoji":                   "Gateway down \U0001F4A5",
		"ellipsis":                "Gateway down…",
		"null byte":               "Gateway\x00down",
		"too long":                strings.Repeat("a ", 200),
		"ten word split by dash":  "twenty-one",
		"underscore name":         "GW_9 is down",
		"name and a digit":        "wan0 went down 3 times",
		"name joined to a digit":  "wan01 is down",
		"name joined to a letter": "wan0x is down",
		"name after a letter":     "xwan0 is down",
		"name beside underscore":  "wan0_2 is down",
		"name and a dot":          "wan0.lan is down",
		"name and a slash":        "wan0/lan is down",
		"name and a port":         "198.51.100.7:443 is noisy",
		"address and a digit":     "198.51.100.77 is noisy",
		"address joined":          "x198.51.100.7 is noisy",
		"a longer address":        "198.51.100.7.5 is noisy",
		"an address of its own":   "198.51.100.8 is noisy",
		"a number word beside":    "wan0 was down twice",
	}
	m := proseMasker()
	for _, s := range good {
		if !checkProse(s, 400, m) {
			t.Errorf("refused %q", s)
		}
	}
	for name, s := range bad {
		if checkProse(s, 100, m) {
			t.Errorf("%s: accepted %q", name, s)
		}
	}
}

func TestRomanNumeralsAndNumberWords(t *testing.T) {
	for w, want := range map[string]bool{
		"IV": true, "XII": true, "MM": true, "CD": true, "LI": true, "XL": true,
		"ID": false, "CLI": false, "VM": false, "XML": false, "WAN": false, "LAN": false, "DNS": false, "I": false, "iv": false, "Iv": false,
	} {
		if got := romanNumeral(w); got != want {
			t.Errorf("romanNumeral(%q) = %v, want %v", w, got, want)
		}
	}
	for w, want := range map[string]bool{
		// Number words.
		"zero": true, "three": true, "twenty": true, "ninety": true, "hundred": true, "hundreds": true, "dozens": true, "doubled": true,
		"halved": true, "halves": true, "tenfold": true, "sixth": true, "twentieth": true, "thirds": true, "twice": true, "once": true, "thrice": true,
		"pairs": true, "couples": true, "singles": true, "second": true, "ten": true, "one": true, "twofold": true, "hundredth": true, "thousandths": true,
		"thirtieth": true, "ninetieth": true, "quarter": true, "quarters": true, "trillion": true, "zeroes": true, "zeroed": true, "halving": true,
		"doubling": true, "tripling": true, "firstly": true, "secondly": true, "thirdly": true, "zeros": true, "couple": true, "paired": true, "half": true,
		// Ordinary words that only look like them.
		"tend": false, "tends": false, "tended": false, "tens": false, "ones": false, "seconds": false, "tenant": false, "often": false,
		"coupled": false, "gateway": false, "none": false, "someone": false, "stone": false, "alone": false, "attend": false, "coupling": false,
		"onset": false, "pairing": false,
	} {
		if got := numberWord(w); got != want {
			t.Errorf("numberWord(%q) = %v, want %v", w, got, want)
		}
	}
}

// reportWithDigest is the fixture report with its digest frozen, so the names
// and the pick-able ids exist.
func reportWithDigest(t *testing.T) Report {
	t.Helper()
	r := buildFull()
	r.Digest()
	return r
}

func reply(headline string, summary string, picks ...Pick) []byte {
	b, _ := json.Marshal(map[string]any{"headline": headline, "picks": picks, "summary": summary})
	return b
}

func TestDecodeKeepsWhatIsValid(t *testing.T) {
	r := reportWithDigest(t)
	s, err := Decode(reply("backup_line needs a look", "backup_line is down; 198.51.100.7 is noisy.",
		Pick{"uplinks.1", "It carries the default route"}, Pick{"waf.5", "It made most of the blocked requests, 3 times"},
		Pick{"uplinks.1", "again"}, Pick{"nowhere.9", "unknown item"}, Pick{"drives.1", "Check the drive."}), &r)
	if err != nil {
		t.Fatal(err)
	}
	if s.State != SummaryOK || s.Headline != "backup_line needs a look" || s.Text != "backup_line is down; 198.51.100.7 is noisy." {
		t.Errorf("summary = %+v", s)
	}
	want := []Pick{{"uplinks.1", "It carries the default route"}, {"waf.5", ""}, {"drives.1", "Check the drive."}}
	if len(s.Picks) != len(want) {
		t.Fatalf("picks = %+v", s.Picks)
	}
	for i, p := range want {
		if s.Picks[i] != p {
			t.Errorf("pick %d = %+v, want %+v", i, s.Picks[i], p)
		}
	}
}

func TestDecodeDropsFailedFieldsAndRefusesEmpty(t *testing.T) {
	r := reportWithDigest(t)
	s, err := Decode(reply("Three gateways", "backup_line is down.", Pick{"uplinks.1", "x"}), &r)
	if err != nil || s.Headline != "" || s.Text == "" {
		t.Errorf("a bad headline: %+v, %v", s, err)
	}
	s, err = Decode(reply("Short headline", "It happened 4 times."), &r)
	if err != nil || s.Text != "" || s.Headline == "" {
		t.Errorf("a bad summary: %+v, %v", s, err)
	}
	for name, body := range map[string][]byte{
		"nothing valid":   reply("Three", "4 times", Pick{"nowhere.1", "x"}),
		"empty":           reply("", ""),
		"not json":        []byte("here is your summary"),
		"unknown field":   []byte(`{"headline":"a","picks":[],"summary":"b","extra":1}`),
		"trailing":        append(reply("A headline", ""), []byte(` {"x":1}`)...),
		"wrong type":      []byte(`{"headline":3,"picks":[],"summary":"b"}`),
		"picks not array": []byte(`{"headline":"a","picks":"x","summary":"b"}`),
	} {
		_, err := Decode(body, &r)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if got := reasonOf(err); got != ReasonBadReply {
			t.Errorf("%s: error %v", name, err)
		}
	}
	good := reply("A headline", "A summary.")
	_, err = Decode(good[:len(good)-6], &r)
	if reasonOf(err) != ReasonTruncated {
		t.Errorf("a cut reply: %v", err)
	}
	var cold Report
	cold.st = &state{}
	if _, err := Decode(good, &cold); reasonOf(err) != ReasonBadReply {
		t.Errorf("decoded against a report with no digest: %v", err)
	}
}

func TestDecodeCapsPicks(t *testing.T) {
	r := reportWithDigest(t)
	var picks []Pick
	for _, id := range []string{"warnings.1", "warnings.2", "warnings.3", "uplinks.1", "uplinks.2", "waf.1", "waf.2"} {
		picks = append(picks, Pick{id, "Look."})
	}
	s, err := Decode(reply("Head", "", picks...), &r)
	if err != nil || len(s.Picks) != maxPicks {
		t.Fatalf("picks = %+v, %v", s, err)
	}
	long := strings.Repeat("a", maxHeadline+1)
	if _, err := Decode(reply(long, ""), &r); err == nil {
		t.Error("an over-long headline was accepted")
	}
	s, _ = Decode(reply("Head", strings.Repeat("a", maxSummary)), &r)
	if s.Text == "" {
		t.Error("a summary at the limit was refused")
	}
	s, _ = Decode(reply("Head", strings.Repeat("a", maxSummary+1)), &r)
	if s.Text != "" {
		t.Error("a summary over the limit was accepted")
	}
	s, _ = Decode(reply("Head", "", Pick{"uplinks.1", strings.Repeat("a", maxWhy+1)}), &r)
	if len(s.Picks) != 1 || s.Picks[0].Why != "" {
		t.Errorf("an over-long why: %+v", s.Picks)
	}
}

func TestMergeAndAttentionOrder(t *testing.T) {
	r := reportWithDigest(t)
	s, err := Decode(reply("backup_line is down", "backup_line is down and 198.51.100.7 is noisy at lan.",
		Pick{"drives.1", "A failing drive."}, Pick{"waf.5", "A noisy client."}, Pick{"uplinks.1", ""}), &r)
	if err != nil {
		t.Fatal(err)
	}
	s.Model, s.At = "some-model", at(9, 1)
	r.Merge(s)
	if r.Summary == nil || r.Summary.Headline != "backup_line is down" || r.Summary.Text != "backup_line is down and 198.51.100.7 is noisy at lan." {
		t.Fatalf("summary = %+v", r.Summary)
	}
	if r.Summary.Model != "some-model" || r.Summary.Picks[1].Why != "A noisy client." {
		t.Errorf("summary = %+v", r.Summary)
	}
	picks := "drives.1 waf.5 uplinks.1"
	got := strings.Join(r.Attention, " ")
	if !strings.HasPrefix(got, picks) {
		t.Errorf("attention = %s", got)
	}
	// Every warn item the model left out stays, in code's order, and none twice.
	rest := strings.Fields(strings.TrimPrefix(got, picks))
	want := []string{"warnings.1", "warnings.2", "updates.1", "updates.2", "updates.3", "backups.1", "backups.2", "certificates.1", "certificates.2"}
	if strings.Join(rest, " ") != strings.Join(want, " ") {
		t.Errorf("rest = %v", rest)
	}

	// The notice holds the model's words as written, a client's address too.
	v := r.Notice()
	text := aiHeading + "\n" + strings.Join(v.AI, "\n")
	if !strings.Contains(v.Text(), aiHeading) || !strings.Contains(text, "backup_line is down and 198.51.100.7 is noisy at lan.") {
		t.Errorf("AI block:\n%s", text)
	}
	if !strings.Contains(text, "- drive sdb failing, checked 06:00 today: A failing drive.") {
		t.Errorf("a pick with its line:\n%s", text)
	}
	if strings.Contains(text, "uplinks.1") || strings.Contains(text, "some-model") {
		t.Errorf("an id or the model leaked into the notice:\n%s", text)
	}

	// A failed summary changes nothing in the attention list.
	other := buildFull()
	other.Merge(Failed("timeout", "m", at(9, 1)))
	if other.Summary.State != SummaryFailed || other.Summary.Reason != "timeout" || strings.Join(other.Attention, " ") != strings.Join(buildFull().Attention, " ") {
		t.Errorf("failed merge: %+v %v", other.Summary, other.Attention)
	}
	if tx := other.Notice().Text(); len(other.Notice().AI) != 0 || strings.Contains(tx, aiHeading) {
		t.Error("a failed summary has an AI block")
	}
}

func TestMergeLeavesStoredReportAlone(t *testing.T) {
	r := reportWithDigest(t)
	orig := append([]string(nil), r.Attention...)
	cp := r
	s, _ := Decode(reply("Head", "backup_line is down.", Pick{"uplinks.1", "Look."}), &cp)
	cp.Merge(s)
	s.Picks[0].Why = "changed"
	if r.Summary != nil || strings.Join(r.Attention, " ") != strings.Join(orig, " ") {
		t.Error("merging into a copy changed the original")
	}
	if cp.Summary.Picks[0].Why != "Look." {
		t.Error("the merged summary shares its picks with the one decoded")
	}
}

// decodes says whether a headline passes, for a report built from in.
func decodes(t *testing.T, in Input, headline string) bool {
	t.Helper()
	r := Build(in, ago(24*time.Hour), at(9, 0))
	r.Digest()
	s, err := Decode(reply(headline, ""), &r)
	if err != nil {
		return false
	}
	return s.Headline == headline
}

func devicesOf(names ...string) Input {
	in := Input{Devices: Devices{Present: true}}
	for i, n := range names {
		in.Devices.List = append(in.Devices.List, Device{Name: n, First: at(1+i, 0)})
	}
	return in
}

// A name the report holds may be written in prose, with a digit in it or not.
func TestProseMayNameWhatTheReportNames(t *testing.T) {
	in := devicesOf("pixel-7", "annas-phone")
	in.Devices.List = append(in.Devices.List,
		Device{Addrs: addrsOf("192.0.2.50"), First: at(5, 0)},
		Device{Addrs: addrsOf("2001:db8::7"), First: at(6, 0)},
		Device{MAC: "00:00:5e:00:53:02", First: at(7, 0)},
		Device{MAC: "00-00-5e-00-53-03", First: at(8, 0)})
	in.Uplinks = Uplinks{List: []Uplink{{Name: "wan0", Online: false}}}
	in.WAF = WAF{Present: true, Blocked: 5, ClientsTotal: 1, Clients: []WAFClient{{Addr: "198.51.100.7", Count: 5}}}
	for _, h := range []string{
		"pixel-7 joined", "Pixel-7 joined", "PIXEL-7, annas-phone and wan0", "Wan0 is down", "(wan0)", "wan0.",
		"192.0.2.50 joined", "2001:db8::7 joined", "2001:DB8::7 joined", "00:00:5e:00:53:02 joined", "00:00:5E:00:53:02 joined", "00-00-5e-00-53-03 joined",
		"198.51.100.7 is noisy",
	} {
		if !decodes(t, in, h) {
			t.Errorf("refused %q", h)
		}
	}
	// A name only helps where it stands alone, and any other figure still fails.
	for _, h := range []string{
		"pixel-7 joined 3 times", "pixel-70 joined", "xpixel-7 joined", "pixel-7x joined", "pixel-7_2 joined", "wan0.lan is down",
		"pixel-8 joined", "192.0.2.51 joined", "198.51.100.7:443 is noisy", "wan0 went down twice",
	} {
		if decodes(t, in, h) {
			t.Errorf("accepted %q", h)
		}
	}
}

// A label that is a figure, a numeral or a number word is never masked, so a
// field that names it fails and the plain report stands.
func TestProseNeverMasksAFigureShapedLabel(t *testing.T) {
	refused := func(name string, written ...string) {
		t.Helper()
		in := devicesOf(name, "annas-phone")
		for _, h := range written {
			if decodes(t, in, h) {
				t.Errorf("a device named %q: accepted %q", name, h)
			}
		}
		if !decodes(t, in, "annas-phone joined") {
			t.Errorf("a device named %q: another name was refused", name)
		}
	}
	for _, name := range []string{"42", "-5", "10-20", "1_000", "2026-12", "second", "Second", "twenty-one", "XII", "ten", "three-four"} {
		refused(name, "Device "+name+" joined", name)
	}
	// The prose rules read a numeral in upper case only, so the label is
	// never masked and a model that writes the numeral fails.
	for _, name := range []string{"xl", "iv", "iv-v"} {
		refused(name, "Device "+strings.ToUpper(name)+" joined", strings.ToUpper(name))
	}
	// A gateway or a cron the admin named with a figure is no exception.
	in := Input{Uplinks: Uplinks{List: []Uplink{{Name: "2"}, {Name: "one"}}}, Backups: Backups{Local: []LocalBackup{{ID: "7", LastRun: at(1, 0)}}}}
	for _, h := range []string{"gateway 2 is down", "gateway one is down", "backup 7 failed"} {
		if decodes(t, in, h) {
			t.Errorf("accepted %q", h)
		}
	}
}

// A device names itself, so a name that could carry a link, markup or a domain
// is not masked and the field that repeats it fails.
func TestProseNeverMasksADeviceNamedLikeALink(t *testing.T) {
	for _, name := range []string{
		"https://h.example/x", "[x](https://h.example)", "<b>x</b>", "evil.example", "www.evil.example", "a/b", "a%b", "@admin",
		"fe80::1%[x](https://h.example)", "fe80::1%https://h.example/x", "fe80::1%eth0", "0000.5e00.5301", "00:03:00:01:00:00:5e:00:53:98", "00:00:5e:00:53:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f",
	} {
		in := devicesOf(name, "annas-phone")
		for _, h := range []string{"Look at " + name, name + " joined"} {
			if decodes(t, in, h) {
				t.Errorf("a device named %q: accepted %q", name, h)
			}
		}
		if !decodes(t, in, "annas-phone joined") {
			t.Errorf("a device named %q: another name was refused", name)
		}
	}
}

// A device first seen by its DUID alone is in the digest by that DUID, and the
// field that repeats it fails: a DUID is no name the prose rules mask.
func TestProseNeverMasksADUIDOnlyDevice(t *testing.T) {
	const duid = "00:03:00:01:00:00:5e:00:53:98"
	in := Input{Devices: Devices{Present: true, List: []Device{
		{DUID: duid, Zone: "lan", First: at(1, 0)},
		{Name: "annas-phone", First: at(2, 0)},
	}}}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	if d := r.Digest().Text; !strings.Contains(d, "new device "+duid+" in lan") {
		t.Fatalf("the digest lacks the DUID:\n%s", d)
	}
	for _, h := range []string{"Look at " + duid, duid + " joined", "a new device joined"} {
		want := h == "a new device joined"
		if decodes(t, in, h) != want {
			t.Errorf("%q: accepted = %v, want %v", h, !want, want)
		}
	}
}

// A WAF client is only ever a zone-less IP address.
func TestProseMasksAClientOnlyAsAnIPAddress(t *testing.T) {
	for _, addr := range []string{
		"fe80::1%[x](https://h.example)", "fe80::1%https://h.example/x", "evil.example", "[x](https://h.example)", "00:00:5e:00:53:01", "http://h.example", "a7",
	} {
		in := Input{WAF: WAF{Present: true, Blocked: 2, ClientsTotal: 1, Clients: []WAFClient{{Addr: addr, Count: 2}}}}
		for _, h := range []string{"Look at " + addr, addr + " is noisy"} {
			if decodes(t, in, h) {
				t.Errorf("a client %q: accepted %q", addr, h)
			}
		}
	}
	in := Input{WAF: WAF{Present: true, Blocked: 2, ClientsTotal: 2, Clients: []WAFClient{{Addr: "198.51.100.7", Count: 1}, {Addr: "2001:db8::1", Count: 1}}}}
	for _, h := range []string{"198.51.100.7 is noisy", "2001:db8::1 is noisy"} {
		if !decodes(t, in, h) {
			t.Errorf("refused %q", h)
		}
	}
}

func TestMaskerRules(t *testing.T) {
	for _, c := range []struct {
		kind  nameKind
		label string
		want  bool
	}{
		{nDevice, "pixel-7", true}, {nDevice, "wan0", true}, {nDevice, "Wan0", true}, {nDevice, "vm", true}, {nDevice, "cli", true}, {nDevice, "a_b-c9", true},
		{nGateway, "wan0", true}, {nIface, "eth0", true}, {nZone, "lan", true}, {nSite, "shop.example.com", true}, {nDrive, "sda", true},
		{nCert, "site-cert", true}, {nCron, "nightly", true}, {nList, "bad_hosts", true},
		{nClient, "198.51.100.7", true}, {nClient, "2001:db8::1", true}, {nDevice, "198.51.100.7", true}, {nDevice, "::1", true},
		{nDevice, "00:00:5e:00:53:01", true}, {nDevice, "00-00-5e-00-53-01", true}, {nDevice, "00:11:22:33:44:55", true},
		{nClient, "00:00:5e:00:53:01", false}, {nClient, "not-an-ip", false}, {nClient, "evil.example", false},
		{nClient, "fe80::1%[x](https://h.example)", false}, {nClient, "fe80::1%eth0", false},
		{nDevice, "fe80::1%[x](https://h.example)", false}, {nDevice, "fe80::1%https://h.example/x", false}, {nDevice, "fe80::1%eth0", false},
		{nDevice, "0000.5e00.5301", false}, {nDevice, "00:00:5e:00:53:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f", false}, {nDevice, "00:03:00:01:00:00:5e:00:53:98", false},
		{nDevice, "https://h.example/x", false}, {nDevice, "[x](https://h.example)", false}, {nDevice, "<b>x</b>", false}, {nDevice, "evil.example", false},
		{nDevice, "a b", false}, {nDevice, "a%b", false}, {nDevice, "a/b", false}, {nDevice, "-ab", false}, {nDevice, "ab-", false}, {nDevice, "ab_", false},
		{nDevice, "42", false}, {nDevice, "-5", false}, {nDevice, "10-20", false}, {nDevice, "1_000", false}, {nDevice, "2026-12", false},
		{nDevice, "a", false}, {nGateway, "x", false}, {nGateway, "7", false}, {nDevice, "é", false},
		{nDevice, "second", false}, {nDevice, "Second", false}, {nDevice, "twenty-one", false}, {nDevice, "XII", false}, {nDevice, "xl", false},
		{nDevice, "iv", false}, {nDevice, "IV", false}, {nDevice, "iv-v", false}, {nGateway, "one", false}, {nCron, "three", false}, {nSite, "ten", false},
		{nDevice, "_ab", false}, {nDevice, "a_b", true}, {nDevice, strings.Repeat("a", 64), true}, {nDevice, strings.Repeat("a", 65), false},
		{nDevice, "2001:DB8::7", true}, {nDevice, "00:00:5E:00:53:02", true}, {nDevice, "00:00:5e:00:53:", false},
		// Each other kind only in the shape its source gives it.
		{nSite, "shop_1.example.com", true}, {nSite, "[click](https://evil.example)", false}, {nSite, "<b>x</b>", false}, {nSite, "site 42", false},
		{nSite, "https://shop.example.com", false}, {nSite, "a/b", false}, {nSite, "shop.example.com:443", false}, {nSite, "-shop", false},
		{nDrive, "nvme0n1", true}, {nDrive, "sda", true}, {nDrive, "bus/0", false}, {nDrive, "[x](https://h.example)", false}, {nDrive, "disk 1", false},
		{nGateway, "main_line", true}, {nGateway, "main-line", false}, {nGateway, "Main", false}, {nGateway, "1wan", false}, {nZone, "lan 1", false},
		{nZone, "guest_2", true}, {nZone, "a" + strings.Repeat("b", 31), false},
		{nList, "bogon list", true}, {nList, "bad hosts", false}, {nList, "bad_hosts", true}, {nGateway, "bogon list", false},
		{nIface, "eth0.100", true}, {nIface, "eth0:1", true}, {nIface, "wg-home", true}, {nIface, "a[b]", false}, {nIface, "averyverylongname", false},
		{nCert, "site-cert", true}, {nCert, "Site_Cert", false}, {nCron, "e2e-backup", true}, {nCron, "backup.example.net", true}, {nCron, "a b", false},
		{nCron, "-backup", false}, {nameKind(99), "something", false},
	} {
		got := len(newMasker([]labelKind{{c.label, c.kind}})) == 1
		if got != c.want {
			t.Errorf("kind %d label %q: masked = %v, want %v", c.kind, c.label, got, c.want)
		}
	}
}

// One pass over the original text, the longest label first, never over the
// masked output.
func TestMaskIsOnePassLongestFirst(t *testing.T) {
	m := newMasker([]labelKind{{"lan1", nDevice}, {"lan1-guest", nDevice}, {"guest", nDevice}, {"x-y2", nDevice}, {"ab", nDevice}})
	for in, want := range map[string]string{
		"lan1-guest":             "x",
		"lan1-guest and lan1":    "x and x",
		"Lan1, GUEST; (lan1)":    "x, x; (x)",
		"lan1-y2":                "x-y2",
		"lan1 x-y2":              "x x",
		"xlan1 and lan1x":        "xlan1 and lan1x",
		"lan1_guest, lan1.guest": "lan1_guest, x.x",
		"guest-lan1":             "x-x",
		"ab":                     "x",
		"ab-ab":                  "x-x",
	} {
		if got := m.mask(in); got != want {
			t.Errorf("mask(%q) = %q, want %q", in, got, want)
		}
	}
	if got := m.mask("lan1-guest"); !checkProse("lan1-guest", 100, m) || got != "x" {
		t.Errorf("mask = %q", got)
	}
	if checkProse("lan1-y2", 100, m) {
		t.Error("masked output was scanned again: lan1-y2 passed as x-y2 made one name")
	}
}

// A colon is no boundary that lets a label stand in a link scheme, and labels
// that run together are not two labels.
func TestProseRefusesColonsJoinedToLabels(t *testing.T) {
	m := newMasker([]labelKind{
		{"198.51.100.7", nClient}, {"annas-phone", nDevice}, {"shop.example.com", nSite}, {"wan0", nGateway},
		{"2001:db8::", nDevice}, {"::1", nDevice}, {"00:00:5e:00:53:02", nDevice},
	})
	for _, bad := range []string{
		"Call tel:198.51.100.7", "tel:annas-phone", "mailto:annas-phone", "https:shop.example.com", "https:198.51.100.7", "Look at tel:00:00:5e:00:53:02",
		"x:x", ":x", "wan0:annas-phone", "wan0:wan0", "see:wan0",
		"::1:::1", ":::1", "2001:db8::::1", "::1::1", "2001:db8:::1", "2001:db8::::", "2001:db8::2001:db8::",
	} {
		if checkProse(bad, 200, m) {
			t.Errorf("accepted %q (masked as %q)", bad, m.mask(bad))
		}
	}
	for _, good := range []string{
		"wan0: down", "annas-phone: new", "Look at 198.51.100.7: it is noisy", "::1 is noisy", "2001:db8:: is noisy", "(::1)", "::1, 2001:db8::",
		"00:00:5e:00:53:02 joined", "wan0, annas-phone",
	} {
		if !checkProse(good, 200, m) {
			t.Errorf("refused %q (masked as %q)", good, m.mask(good))
		}
	}
	for in, want := range map[string]string{
		"::1:::1":          "x:::1",
		":::1":             ":::1",
		"2001:db8::::1":    "2001:db8::::1",
		"::1::1":           "x::1",
		"wan0:annas-phone": "x:x",
	} {
		if got := m.mask(in); got != want {
			t.Errorf("mask(%q) = %q, want %q", in, got, want)
		}
	}
}

// Two labels never touch, whatever their ends are.
func TestMaskLabelsDoNotTouch(t *testing.T) {
	m := masker{"ab.", "-cd"}
	for in, want := range map[string]string{"ab.-cd": "x-cd", "ab. -cd": "x x", "-cd ab.": "x x"} {
		if got := m.mask(in); got != want {
			t.Errorf("mask(%q) = %q, want %q", in, got, want)
		}
	}
}

// A label beside a multibyte character is found at the right place or not at
// all, and the case of an address or a MAC is ignored.
func TestMaskWithNonASCIIAndUpperCaseAddresses(t *testing.T) {
	m := newMasker([]labelKind{{"wan0", nGateway}, {"2001:db8::7", nDevice}, {"00:00:5e:00:53:02", nDevice}})
	for in, want := range map[string]string{
		"café wan0":                "café x",
		"wan0 café":                "x café",
		"wan0é":                    "wan0é",
		"éwan0":                    "éwan0",
		"é wan0 é":                 "é x é",
		"日本 wan0":                  "日本 x",
		"2001:DB8::7 and WAN0":     "x and x",
		"00:00:5E:00:53:02 joined": "x joined",
		"00:00:5E:00:53:02é":       "00:00:5E:00:53:02é",
	} {
		if got := m.mask(in); got != want {
			t.Errorf("mask(%q) = %q, want %q", in, got, want)
		}
	}
	if checkProse("café wan0", 100, m) || checkProse("wan0é", 100, m) {
		t.Error("a non-ASCII letter passed the prose rules")
	}
	if !checkProse("2001:DB8::7 and 00:00:5E:00:53:02", 100, m) {
		t.Error("an address in upper case was refused")
	}
}

func FuzzProseAndMask(f *testing.F) {
	for _, s := range []string{
		"", "main_line is down.", "198.51.100.7.main_line", "three times", "IV", "evil.example", "café", "wan0-main_line", "A_B_1", "\x00\xff", "(wan0)", "wan0's link",
		strings.Repeat("wan0 ", 30), "Zero www", "end. Next", "wan", "_1", "WAN0, Wan0; wan0", "annas-phone:", "198.51.100.7:443",
	} {
		f.Add(s)
	}
	m := proseMasker()
	f.Fuzz(func(t *testing.T, s string) {
		if !checkProse(s, 800, m) {
			return
		}
		at := 0
		check := func(rest string) {
			for i := 0; i < len(rest); i++ {
				c := rest[i]
				switch {
				case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == ' ', strings.IndexByte(",;:()'-.", c) >= 0:
				default:
					t.Fatalf("accepted %q, which holds %q outside a name", s, c)
				}
			}
		}
		for _, sp := range m.spans(s) {
			check(s[at:sp[0]])
			if !slices.Contains(m, foldASCII(s[sp[0]:sp[1]])) {
				t.Fatalf("accepted %q, which masks %q", s, s[sp[0]:sp[1]])
			}
			at = sp[1]
		}
		check(s[at:])
	})
}

func reasonOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason()
	}
	return ""
}

func FuzzDecode(f *testing.F) {
	r := buildFull()
	r.Digest()
	for _, s := range []string{
		`{"headline":"backup_line is down","picks":[{"item":"uplinks.1","why":"It is."}],"summary":"198.51.100.7 is noisy."}`,
		`{"headline":"","picks":[],"summary":""}`, `{"picks":[{"item":"uplinks.1"}]}`, `[]`, `{`, ``, `null`, `{"headline":"main_line.backup_line","picks":null,"summary":"x"}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Decode(b, &r)
		if err != nil {
			return
		}
		cp := r
		cp.Merge(s)
		if cp.Summary == nil || cp.Summary.State != SummaryOK {
			t.Fatalf("merge of %q gave %+v", b, cp.Summary)
		}
		for _, p := range cp.Summary.Picks {
			if _, ok := find(cp, p.Item); !ok {
				t.Fatalf("pick of an item that is not in the report: %q", p.Item)
			}
		}
		_ = cp.Notice().Text()
	})
}

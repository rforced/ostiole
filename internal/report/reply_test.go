package report

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func proseTable() map[string]entry {
	return map[string]entry{
		"GW_1":     {full: "main-line", notice: "main-line"},
		"CLIENT_1": {class: classPersonal, full: "198.51.100.7", notice: "a client"},
		"HOST_22":  {class: classPersonal, full: "annas-phone", notice: "a device"},
	}
}

func TestProseRules(t *testing.T) {
	good := []string{
		"", "The uplink GW_1 went down and came back.", "GW_1 and CLIENT_1 need a look soon", "HOST_22, a new device, joined; check it (it is private).",
		"Don't worry - it is fine: nothing else.", "The ID of the VM matters; the CLI shows it, and XML too.", "GW_1.", "(GW_1)",
		"An end. And another.", "Hyphenated words like semi-annual are fine, except the banned words.", "Uplinks tend to drop at night, in tens of ones and seconds.",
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
		"markup":                  "Gateway <b>GW_1</b> is down",
		"mention":                 "Ask @admin about it",
		"line break":              "Gateway down.\nNext line",
		"tab":                     "Gateway\tdown",
		"percent":                 "Gateway is 100% down",
		"brackets":                "Gateway [GW_1] is down",
		"braces":                  "Gateway {GW_1} is down",
		"star":                    "Gateway *GW_1* is down",
		"underscore":              "Gateway some_name is down",
		"backtick":                "Gateway `GW_1` is down",
		"pipe":                    "Gateway | down",
		"slash":                   "Gateway/down",
		"backslash":               "Gateway\\down",
		"quote":                   "Gateway \"GW_1\" is down",
		"ampersand":               "Gateway & down",
		"unknown stand-in":        "GW_9 is down",
		"unknown prefix":          "ZONE_1 is down",
		"zero stand-in":           "GW_0 is down",
		"joined dot":              "GW_1.GW_2 is down",
		"joined letters":          "GW_1xyz is down",
		"joined prefix":           "xGW_1 is down",
		"joined digit":            "GW_12 is down",
		"joined underscore":       "GW_1_GW_1 is down",
		"lower stand-in":          "gw_1 is down",
		"stand-in no number":      "GW_ is down",
		"dot inside":              "a.b",
		"dot then letter":         "end.Next sentence",
		"emoji":                   "Gateway down \U0001F4A5",
		"ellipsis":                "Gateway down…",
		"null byte":               "Gateway\x00down",
		"too long":                strings.Repeat("a ", 200),
		"ten word split by dash":  "twenty-one",
		"number word in stand-in": "ONE_1 is down",
	}
	for _, s := range good {
		if !checkProse(s, 400, proseTable()) {
			t.Errorf("refused %q", s)
		}
	}
	for name, s := range bad {
		if checkProse(s, 100, proseTable()) {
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

// reportWithDigest is the fixture report with its digest frozen, so the table
// and the pick-able ids exist.
func reportWithDigest(t *testing.T) Report {
	t.Helper()
	r := buildFull()
	if _, err := r.Digest(nil); err != nil {
		t.Fatal(err)
	}
	return r
}

func reply(headline string, summary string, picks ...Pick) []byte {
	b, _ := json.Marshal(map[string]any{"headline": headline, "picks": picks, "summary": summary})
	return b
}

func TestDecodeKeepsWhatIsValid(t *testing.T) {
	r := reportWithDigest(t)
	s, err := Decode(reply("UPLINK_1 needs a look", "UPLINK_1 is down; CLIENT_1 is noisy.",
		Pick{"uplinks.1", "It carries the default route"}, Pick{"waf.5", "It made most of the blocked requests, 3 times"},
		Pick{"uplinks.1", "again"}, Pick{"nowhere.9", "unknown item"}, Pick{"drives.1", "Check the drive."}), &r)
	if err != nil {
		t.Fatal(err)
	}
	if s.State != SummaryOK || s.raw.headline != "UPLINK_1 needs a look" || s.raw.text == "" {
		t.Errorf("summary = %+v", s)
	}
	want := []Pick{{"uplinks.1", "It carries the default route"}, {"waf.5", ""}, {"drives.1", "Check the drive."}}
	if len(s.raw.picks) != len(want) {
		t.Fatalf("picks = %+v", s.raw.picks)
	}
	for i, p := range want {
		if s.raw.picks[i] != p {
			t.Errorf("pick %d = %+v, want %+v", i, s.raw.picks[i], p)
		}
	}
}

func TestDecodeDropsFailedFieldsAndRefusesEmpty(t *testing.T) {
	r := reportWithDigest(t)
	s, err := Decode(reply("Three gateways", "UPLINK_1 is down.", Pick{"uplinks.1", "x"}), &r)
	if err != nil || s.raw.headline != "" || s.raw.text == "" {
		t.Errorf("a bad headline: %+v, %v", s, err)
	}
	s, err = Decode(reply("Short headline", "It happened 4 times."), &r)
	if err != nil || s.raw.text != "" || s.raw.headline == "" {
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
	if _, err := Decode(good, &cold); err == nil {
		t.Error("decoded against a report with no digest")
	}
}

func TestDecodeCapsPicks(t *testing.T) {
	r := reportWithDigest(t)
	var picks []Pick
	for _, id := range []string{"warnings.1", "warnings.2", "warnings.3", "uplinks.1", "uplinks.2", "waf.1", "waf.2"} {
		picks = append(picks, Pick{id, "Look."})
	}
	s, err := Decode(reply("Head", "", picks...), &r)
	if err != nil || len(s.raw.picks) != maxPicks {
		t.Fatalf("picks = %+v, %v", s, err)
	}
	long := strings.Repeat("a", maxHeadline+1)
	if _, err := Decode(reply(long, ""), &r); err == nil {
		t.Error("an over-long headline was accepted")
	}
	s, _ = Decode(reply("Head", strings.Repeat("a", maxSummary)), &r)
	if s.raw.text == "" {
		t.Error("a summary at the limit was refused")
	}
	s, _ = Decode(reply("Head", strings.Repeat("a", maxSummary+1)), &r)
	if s.raw.text != "" {
		t.Error("a summary over the limit was accepted")
	}
	s, _ = Decode(reply("Head", "", Pick{"uplinks.1", strings.Repeat("a", maxWhy+1)}), &r)
	if len(s.raw.picks) != 1 || s.raw.picks[0].Why != "" {
		t.Errorf("an over-long why: %+v", s.raw.picks)
	}
}

func TestMergeAndAttentionOrder(t *testing.T) {
	r := reportWithDigest(t)
	s, err := Decode(reply("UPLINK_1 is down", "UPLINK_1 is down and CLIENT_1 is noisy at AREA_1.",
		Pick{"drives.1", "A failing drive."}, Pick{"waf.5", "A noisy client."}, Pick{"uplinks.1", ""}), &r)
	if err != nil {
		t.Fatal(err)
	}
	s.Model, s.At = "some-model", at(9, 1)
	r.Merge(s)
	if r.Summary == nil || r.Summary.Headline != "backup-line is down" || !strings.Contains(r.Summary.Text, "198.51.100.7 is noisy at lan") {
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

	// The notice holds the model's words with its own names and no personal value.
	v := r.Notice()
	text := aiHeading + "\n" + strings.Join(v.AI, "\n")
	if !strings.Contains(v.Text(), aiHeading) || !strings.Contains(text, "a client is noisy") || strings.Contains(text, "198.51.100.7") {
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
	s, _ := Decode(reply("Head", "UPLINK_1 is down."), &cp)
	cp.Merge(s)
	if r.Summary != nil || strings.Join(r.Attention, " ") != strings.Join(orig, " ") {
		t.Error("merging into a copy changed the original")
	}
}

func TestADeviceNamedLikeAStandInIsNotExpanded(t *testing.T) {
	in := Input{Devices: Devices{Present: true, List: []Device{
		{Name: "CLIENT_1", Addrs: addrsOf("192.0.2.5"), First: at(1, 0)},
		{Name: "<b>evil</b>\nname", Addrs: addrsOf("192.0.2.6"), First: at(2, 0)},
		{Addrs: addrsOf("2001:db8::7"), First: at(3, 0)},
	}}, WAF: WAF{Present: true, Blocked: 5, Clients: []WAFClient{{Addr: "198.51.100.7", Count: 5}}, ClientsTotal: 1}}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	if _, err := r.Digest(nil); err != nil {
		t.Fatal(err)
	}
	s, err := Decode(reply("DEVICE_1 and CLIENT_1", "DEVICE_2 and DEVICE_3 joined; CLIENT_1 is noisy."), &r)
	if err != nil {
		t.Fatal(err)
	}
	r.Merge(s)
	if r.Summary.Headline != "CLIENT_1 and 198.51.100.7" {
		t.Errorf("headline = %q", r.Summary.Headline)
	}
	if want := "<b>evil</b>name and 2001:db8::7 joined; 198.51.100.7 is noisy."; r.Summary.Text != want {
		t.Errorf("text = %q, want %q", r.Summary.Text, want)
	}
	if strings.ContainsAny(r.Summary.Text, "\n\r") {
		t.Error("a line break came through a name")
	}
	if r.Summary.Text == "" || utf8.RuneCountInString(r.Summary.Text) == 0 {
		t.Error("empty")
	}
}

func FuzzProseAndSubstitution(f *testing.F) {
	for _, s := range []string{
		"", "GW_1 is down.", "CLIENT_1.GW_1", "three times", "IV", "evil.example", "café", "HOST_22-GW_1", "A_B_1", "\x00\xff", "(GW_1)", "GW_1's link",
		strings.Repeat("GW_1 ", 30), "Zero www", "end. Next", "GW_", "_1", "X_9999999999999999999",
	} {
		f.Add(s)
	}
	table := map[string]entry{
		"GW_1":     {full: "wan", notice: "wan"},
		"CLIENT_1": {class: classPersonal, full: "ClientName", notice: "a client"},
		"HOST_22":  {class: classPersonal, full: "host", notice: "a device"},
	}
	f.Fuzz(func(t *testing.T, s string) {
		ok := checkProse(s, 800, table)
		if !ok {
			_ = substitute(s, vFull, table)
			return
		}
		for _, v := range []view{vFull, vNotice} {
			out := substitute(s, v, table)
			for i := 0; i < len(out); i++ {
				c := out[i]
				switch {
				case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == ' ', strings.IndexByte(",;:()'-.", c) >= 0:
				default:
					t.Fatalf("accepted %q, and its substitution %q holds %q", s, out, c)
				}
			}
		}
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
	if _, err := r.Digest(nil); err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{
		`{"headline":"UPLINK_1 is down","picks":[{"item":"uplinks.1","why":"It is."}],"summary":"CLIENT_1 is noisy."}`,
		`{"headline":"","picks":[],"summary":""}`, `{"picks":[{"item":"uplinks.1"}]}`, `[]`, `{`, ``, `null`, `{"headline":"GW_1.GW_2","picks":null,"summary":"x"}`,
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

func TestNoticeAIBlockWithTheModelsPicks(t *testing.T) {
	r := reportWithDigest(t)
	s, err := Decode(reply("UPLINK_1 is down", "Look at UPLINK_1 and CLIENT_1.", Pick{"uplinks.1", "It is down."}), &r)
	if err != nil {
		t.Fatal(err)
	}
	r.Merge(s)
	fit := Fit(r.Notice())
	for k, v := range fit {
		for _, want := range []string{"AI summary (written by the model)", "backup-line is down", "Look at backup-line and a client."} {
			if !strings.Contains(v, want) {
				t.Errorf("%s lacks %q:\n%s", k, want, v)
			}
		}
		if strings.Contains(v, "198.51.100.7") {
			t.Errorf("%s holds the client's address", k)
		}
		if strings.Index(v, "Needs attention") > strings.Index(v, "AI summary") {
			t.Errorf("%s: the attention list comes after the AI block", k)
		}
	}
}

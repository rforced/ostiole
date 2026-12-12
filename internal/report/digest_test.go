package report

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const fullDigest = `window: 24 hours
[warnings.1 warn] warning of kind other
[warnings.2 warn] list bad_hosts is not refreshing
[warnings.6 info] warning of kind clock-unsigned
[uplinks.1 warn] gateway backup_line went down 1 time, down 2 h in the window, down now
[uplinks.2 info] gateway main_line went down 1 time, down 14 min in the window, up now
[uplinks.3 info] default route of main_line set aside 1 time and put back 1 time
[uplinks.4 info] gateway main_line was slow 1 time
[uplinks.5 ok] 1 uplink up with no changes
[waf.1 info] blocked 1240 requests, 3.1 times the window before
[waf.2 info] 7 requests would have been blocked, detection only
[waf.3 info] site shop.example.com blocked 900 requests
[waf.4 info] 340 requests blocked at no site
[waf.5 info] client 198.51.100.7 made 810 of the 1240 blocked requests
[waf.6 info] client 203.0.113.5 made 200 of the 1240 blocked requests
[waf.7 info] client 198.51.100.8 made 100 of the 1240 blocked requests
[waf.8 info] blocked requests from 6 other clients
[waf.9 info] rule 942100 matched 600 requests
[waf.10 info] rule 941100 matched 300 requests
[devices.1 info] new device annas-phone in lan, seen since 03:12 today, private address
[devices.2 info] new device 00:00:5e:00:53:02 in guest, seen since 06:00 today
[updates.1 warn] 12 packages waiting, 3 of them security fixes
[updates.2 warn] a reboot is wanted
[updates.3 warn] the last package install failed
[updates.4 info] release waiting
[drives.1 warn] drive sdb failing, checked 06:00 today
[drives.2 ok] drive sda passed, checked 06:00 today
[backups.1 warn] remote backup failed, last success 03:00 yesterday
[backups.2 warn] remote backup copies can expire between runs
[backups.3 ok] backup nightly last ran 01:00 today
[certificates.1 warn] certificate old-cert has expired
[certificates.2 warn] certificate site-cert expires in 22 days, renewal is failing
[certificates.3 ok] 1 other certificate valid for more than 30 days
[traffic.1 info] link eth0 carried 3.0 GB down and 512.0 MB up
`

// The digest carries the names the full view shows and no stand-in.
func TestDigestGoldenHoldsRealNames(t *testing.T) {
	r := buildFull()
	if got := r.Digest().Text; got != fullDigest {
		t.Errorf("digest:\n%s\nwant:\n%s", got, fullDigest)
	}
	for _, name := range []string{"backup_line", "main_line", "shop.example.com", "198.51.100.7", "annas-phone", "00:00:5e:00:53:02", "sdb", "site-cert", "eth0", "lan", "guest"} {
		if !strings.Contains(fullDigest, name) {
			t.Errorf("the golden lacks %q", name)
		}
	}
}

func TestDigestFrozenAndCapped(t *testing.T) {
	r := buildFull()
	a := r.Digest()
	if b := r.Digest(); a.Text != b.Text {
		t.Error("a second call built a new digest")
	}
	if !strings.HasPrefix(a.Text, "window: 24 hours\n") {
		t.Errorf("digest = %q", a.Text[:40])
	}

	in := Input{Drives: Drives{Present: true}, Uplinks: Uplinks{}}
	for i := range 400 {
		in.Uplinks.List = append(in.Uplinks.List, Uplink{Name: strings.Repeat("g", 20) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)), Online: false})
	}
	for i := range 8 {
		in.Warnings = append(in.Warnings, Warning{Kind: "service-down", Level: "warn", Title: "x" + string(rune('a'+i))})
	}
	for i := range 400 {
		in.Drives.List = append(in.Drives.List, Drive{Name: "d" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Passed: true, Checked: at(1, 0)})
	}
	big := Build(in, ago(24*time.Hour), at(9, 0))
	d := big.Digest()
	if len(d.Text) > maxDigest {
		t.Errorf("digest is %d characters", len(d.Text))
	}
	if !strings.Contains(d.Text, "drives: ") || !strings.Contains(d.Text, "more items left out") {
		t.Errorf("the digest does not say what it dropped:\n%s", d.Text[len(d.Text)-300:])
	}
	if n := strings.Count(d.Text, "[warnings."); n != 8 {
		t.Errorf("warn lines were dropped: %d of 8", n)
	}
	if n := strings.Count(d.Text, "[uplinks."); n == 0 || n > maxItems {
		t.Errorf("uplink lines: %d", n)
	}
}

func TestDigestCapDropsInfoLinesFromEachSectionInTurn(t *testing.T) {
	whole := buildFull()
	full := whole.Digest()
	for _, limit := range []int{1800, 1400, 1100, 900} {
		old := maxDigest
		maxDigest = limit
		r := buildFull()
		d := r.Digest()
		maxDigest = old
		for _, id := range r.Attention {
			if !strings.Contains(d.Text, "["+id+" warn]") {
				t.Errorf("limit %d: warn item %s was dropped", limit, id)
			}
		}
		if len(d.Text) >= len(full.Text) {
			t.Errorf("limit %d: nothing was dropped", limit)
		}
		if len(d.Text) > limit && strings.Contains(d.Text, " info]") {
			t.Errorf("limit %d: over the cap with %d characters while info lines remain:\n%s", limit, len(d.Text), d.Text)
		}
		for _, sec := range r.Sections {
			kept, more := strings.Count(d.Text, "["+sec.ID+"."), 0
			for _, l := range strings.Split(d.Text, "\n") {
				if strings.HasPrefix(l, sec.ID+": ") {
					more++
				}
			}
			if kept+len(sec.Items) == 0 {
				continue
			}
			if kept < len(sec.Items) && more != 1 {
				t.Errorf("limit %d: section %s lost lines and says so %d times", limit, sec.ID, more)
			}
			// What was dropped is not pick-able; what stayed is.
			for i := range sec.Items {
				id := sec.ID + "." + itoa(i+1)
				if has := strings.Contains(d.Text, "["+id+" "); has != r.st.ids[id] {
					t.Errorf("limit %d: item %s is in the digest %v and pick-able %v", limit, id, has, r.st.ids[id])
				}
			}
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// A name on a line the cap dropped is not in the table, so prose cannot use it.
func TestDigestKeepsTheNamesOfTheLinesItKept(t *testing.T) {
	old := maxDigest
	maxDigest = 900
	r := buildFull()
	d := r.Digest()
	maxDigest = old
	for _, l := range r.st.labels {
		if !strings.Contains(d.Text, l.text) {
			t.Errorf("the table holds %q, which the digest does not", l.text)
		}
	}
	if len(r.st.labels) == 0 {
		t.Fatal("no names kept")
	}
	if slices.ContainsFunc(r.st.labels, func(l labelKind) bool { return l.text == "eth0" }) {
		t.Error("the traffic line was dropped and its name stayed in the table")
	}
}

// renderedKinds is the argument kinds a text shows, conditionals' bodies
// included.
func renderedKinds(segs []seg, args []argKind, add func(argKind)) {
	for _, sg := range segs {
		if sg.op == opVal || sg.op == opNoun {
			add(args[sg.slot])
		}
		renderedKinds(sg.body, args, add)
	}
}

func TestDigestNeverRendersAFreeString(t *testing.T) {
	for id, tm := range templates {
		renderedKinds(tm.digest, tm.args, func(k argKind) {
			if k == aTitle {
				t.Errorf("template %s shows its title in the digest", id)
			}
		})
	}
}

// digestWords are the words a digest text of the template can emit, whatever
// the arguments: its literals, nouns and conditional texts.
func digestWords(segs []seg, add func(string)) {
	for _, sg := range segs {
		switch sg.op {
		case opLit:
			for _, w := range strings.Fields(strings.ReplaceAll(sg.lit, ",", " ")) {
				add(strings.Trim(w, ",: "))
			}
		case opNoun:
			for _, w := range strings.Fields(sg.one + " " + sg.many) {
				add(w)
			}
		case opIf, opNot:
			digestWords(sg.body, add)
		}
	}
}

// The model repeats the digest's own words, and the reply rules refuse a
// number word or a roman numeral, so no template word of the digest may be one.
func TestDigestWordsAreNoNumberWordOrNumeral(t *testing.T) {
	words := map[string]bool{}
	for _, tm := range templates {
		if tm.inDigest {
			digestWords(tm.digest, func(w string) { words[w] = true })
		}
	}
	for _, w := range []string{"under", "min", "h", "d", "B", "KB", "MB", "GB", "TB", "yesterday", "today", "other", "hours", "days"} {
		words[w] = true
	}
	for _, l := range []wordList{warnKinds, verdicts} {
		for w := range l.words {
			words[w] = true
		}
	}
	for _, w := range []string{string(LevelWarn), string(LevelInfo), string(LevelOK)} {
		words[w] = true
	}
	if len(words) < 50 {
		t.Fatalf("only %d words", len(words))
	}
	for w := range words {
		if w == "" {
			continue
		}
		if numberWord(strings.ToLower(w)) {
			t.Errorf("digest word %q is a number word the reply rules refuse", w)
		}
		if romanNumeral(w) {
			t.Errorf("digest word %q reads as a roman numeral", w)
		}
	}
}

// A warning's title and detail and the router's name are in no digest.
func TestDigestHoldsNoWarningTextOrRouterName(t *testing.T) {
	r := buildFull()
	d := r.Digest().Text
	for _, w := range []string{
		"Gateway backup_line is down", "Certificate site-cert expires 3 January", "A new kind of warning", "The time source is not signed",
		"no answer from 192.0.2.9", "192.0.2.9", "renewal failed", "details", "Gateway", r.address, "https://",
	} {
		if strings.Contains(d, w) {
			t.Errorf("the digest holds %q:\n%s", w, d)
		}
	}
	if regexp.MustCompile(`\bgate\b`).MatchString(d) {
		t.Errorf("the digest holds the router's name:\n%s", d)
	}
	c := Build(canaryInput(), ago(24*time.Hour), at(9, 0))
	cd := c.Digest().Text
	for _, w := range []string{"cnryhost1", "cnrytitle1", "cnryerr1", "cnryerr2", "cnrykind1", "cnrydom1.example.net"} {
		if strings.Contains(cd, w) {
			t.Errorf("the digest holds %q:\n%s", w, cd)
		}
	}
}

// The digest holds the names the full view shows, and still no log text, error
// string, version note or source reason.
func TestDigestHoldsNamesButNoErrorString(t *testing.T) {
	r := Build(canaryInput(), ago(24*time.Hour), at(9, 0))
	d := r.Digest().Text
	for _, c := range append(append([]string{}, canaryConfig...), canaryPersonal...) {
		if c == "cnryhost1" || c == "cnrydom1.example.net" || c == "198.51.100.66" || c == "00:00:5e:00:53:99" || c == "00:03:00:01:00:00:5e:00:53:98" {
			continue
		}
		if !strings.Contains(d, c) {
			t.Errorf("the digest lacks %q:\n%s", c, d)
		}
	}
	for _, c := range append(append([]string{}, canaryErrors...), "cnrykind1", "cnryhost1", "cnrydom1.example.net") {
		if strings.Contains(d, c) {
			t.Errorf("the digest holds %q:\n%s", c, d)
		}
	}
}

// canaryConfig are the config names of the canary input.
var canaryConfig = []string{
	"cnrygw1", "cnrygw2", "cnrysite1", "cnrysite2", "cnrycert1", "cnrydrv1", "cnrycron1", "cnrylink1", "cnryzone1",
	"cnrylist1", "cnryhost1", "cnrydom1.example.net",
}

func TestDigestHoldsNoReference(t *testing.T) {
	r := reportWithDigest(t)
	// A reference to another section's warning is not in the digest; the
	// section's own line is.
	refs := 0
	for _, it := range section(t, r, SecWarnings).Items {
		if has := strings.Contains(r.st.text, "["+it.ID+" "); has == it.ref {
			t.Errorf("item %s (%s) is a reference %v and in the digest %v", it.ID, it.Text, it.ref, has)
		}
		if it.ref {
			refs++
		}
	}
	if refs < 3 {
		t.Fatalf("the fixture has %d references", refs)
	}
	for _, kind := range []string{"warning of kind gateway-down", "warning of kind certificate"} {
		if strings.Contains(r.st.text, kind) {
			t.Errorf("the digest holds %q", kind)
		}
	}
	if strings.Count(r.st.text, "release waiting") != 1 {
		t.Errorf("the release is in the digest %d times", strings.Count(r.st.text, "release waiting"))
	}
	for id := range r.st.ids {
		if it, _ := find(r, id); it.ref {
			t.Errorf("the reference %s can be picked", id)
		}
	}
	var refID string
	for _, it := range section(t, r, SecWarnings).Items {
		if it.ref {
			refID = it.ID
		}
	}
	s, err := Decode(reply("Head", "", Pick{refID, "Look."}, Pick{"uplinks.1", "Look."}), &r)
	if err != nil || len(s.Picks) != 1 || s.Picks[0].Item != "uplinks.1" {
		t.Errorf("a pick of the reference %s: %+v, %v", refID, s, err)
	}
}

func TestReportJSONHoldsNoNoticeOnlyItem(t *testing.T) {
	r := Build(canaryInput(), ago(24*time.Hour), at(9, 0))
	r.Digest()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "new device") && strings.Contains(string(b), "devices.count") {
		t.Error("a notice-only item is in the JSON")
	}
}

func TestAFailedSourcesReasonStaysOnTheRouter(t *testing.T) {
	in := canaryInput()
	in.Failed = map[string]string{SecTraffic: "cnryfail1", SecDrives: "cnryfail1"}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	d := r.Digest()
	if strings.Contains(d.Text, "cnryfail1") || strings.Contains(r.Notice().Text(), "cnryfail1") {
		t.Error("a source's error text left the full view")
	}
	if it, _ := find(r, "traffic.1"); it.Detail != "cnryfail1" {
		t.Errorf("the full view lacks the reason: %+v", it)
	}
}

package report

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

func guardOf(text string, standins ...string) error {
	table := map[string]entry{}
	for _, s := range standins {
		table[s] = entry{}
	}
	return checkDigest(text, table)
}

func TestGuardStopsPlantedShapes(t *testing.T) {
	line := "[waf.1 info] blocked 12 requests\n"
	for name, plant := range map[string]string{
		"ipv4":        "[waf.2 info] client 192.0.2.44 made 3 of the 12 blocked requests",
		"ipv4 end":    "[waf.2 info] blocked 12 requests from 192.0.2.44",
		"ipv6":        "[waf.2 info] blocked 2001:db8::1",
		"ipv6 short":  "[waf.2 info] blocked ::1",
		"mac":         "[waf.2 info] blocked 00:00:5e:00:53:01",
		"mac dashes":  "[waf.2 info] blocked 00-00-5e-00-53-01",
		"mac dotted":  "[waf.2 info] blocked 0000.5e00.5301",
		"mac bare":    "[waf.2 info] blocked 00005e005301",
		"duid":        "[waf.2 info] blocked 00:03:00:01:00:00:5e:00:53:04",
		"stray word":  "[waf.2 info] blocked secret requests",
		"stray token": "[waf.2 info] blocked HOST_9",
		"markup":      "[waf.2 info] blocked <b>12</b> requests",
		"url":         "[waf.2 info] blocked https-example requests",
		"a name":      "[waf.2 info] gateway wan went down 1 time",
	} {
		if err := guardOf(line + plant + "\n"); err == nil {
			t.Errorf("%s was not stopped", name)
		} else if e := new(*Error); !errors.As(err, e) || (*e).Reason() != "guard" {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

func TestGuardPassesTemplateWordsAndStandIns(t *testing.T) {
	text := "window: 24 hours\n" +
		"[uplinks.1 warn] gateway main went down 3 times, down 14 min in the window, up now\n" +
		"[waf.1 info] blocked 1240 requests, 3.1 times the window before\n" +
		"[traffic.1 info] link LINK_1 carried 3.0 GB down and 512.0 MB up\n" +
		"[devices.1 info] new device HOST_4 in ZONE_2, seen since 03:12 today\n" +
		"[devices.2 info] new device DEVICE_1, seen since 2026-12-05 03:12\n" +
		"[warnings.2 warn] warning of kind remote-backup-expiry\n" +
		"[warnings.3 warn] warning of kind notify-failed\n" +
		"waf: 3 more items left out\n"
	// "main" is not a word of the table, so it is refused unless a stand-in.
	if err := guardOf(text, "LINK_1", "HOST_4", "ZONE_2", "DEVICE_1"); err == nil {
		t.Error("a gateway name in the text passed")
	}
	text = strings.Replace(text, "main", "GW_1", 1)
	if err := guardOf(text, "GW_1", "LINK_1", "HOST_4", "ZONE_2", "DEVICE_1"); err != nil {
		t.Errorf("a clean digest was stopped: %v", err)
	}
	// A stand-in the report's table does not hold is stopped.
	if err := guardOf(text, "GW_1", "LINK_1", "HOST_4", "ZONE_2"); err == nil {
		t.Error("a stand-in outside the table passed")
	}
}

// Real values are never compared, so a gateway called main, a cron called
// backup and a lease hostname window do not trip it: they are not in the digest.
func TestGuardIgnoresNamesThatAreNotThere(t *testing.T) {
	in := Input{
		Uplinks:  Uplinks{List: []Uplink{{Name: "main"}}, Events: []UplinkEvent{{Gateway: "main", Kind: EvDown, At: at(1, 0)}}},
		Backups:  Backups{Local: []LocalBackup{{ID: "backup", LastRun: at(2, 0)}}},
		Devices:  Devices{Present: true, List: []Device{{Name: "window", First: at(3, 0)}, {Name: "down", First: at(4, 0)}}},
		Warnings: []Warning{{Kind: "gateway-down", Level: "warn", Title: "main is down"}},
	}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	d, err := r.Digest(nil)
	if err != nil {
		t.Fatalf("digest refused: %v", err)
	}
	for _, w := range []string{"gateway UPLINK_1", "backup CRON_1", "new device DEVICE_1", "new device DEVICE_2"} {
		if !strings.Contains(d.Text, w) {
			t.Errorf("digest lacks %q:\n%s", w, d.Text)
		}
	}
	for _, name := range []string{"main", "backup CRON_1 last"} {
		if name == "main" && strings.Contains(d.Text, name) {
			t.Errorf("digest holds the gateway's name:\n%s", d.Text)
		}
	}
}

func TestDigestFrozenAndCapped(t *testing.T) {
	r := buildFull()
	a, err := r.Digest(nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := r.Digest(canaryMap())
	if a.Text != b.Text {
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
	d, err := big.Digest(nil)
	if err != nil {
		t.Fatal(err)
	}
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

func TestDigestFailsTheGuardOnce(t *testing.T) {
	r := buildFull()
	r.st.mu.Lock()
	r.st.built = true
	r.st.err = &Error{Code: ReasonGuard}
	r.st.mu.Unlock()
	for range 2 {
		if _, err := r.Digest(nil); err == nil {
			t.Fatal("no error")
		}
	}
	if _, err := Decode([]byte(`{}`), &r); err == nil {
		t.Error("decoded against a digest the guard stopped")
	}
}

func TestDigestCapDropsInfoLinesFromEachSectionInTurn(t *testing.T) {
	whole := buildFull()
	full, err := whole.Digest(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{1800, 1400, 1100, 900} {
		old := maxDigest
		maxDigest = limit
		r := buildFull()
		d, err := r.Digest(nil)
		maxDigest = old
		if err != nil {
			t.Fatal(err)
		}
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

func TestDigestNeverRendersAFreeString(t *testing.T) {
	for id, tm := range templates {
		tm.rendered(tm.digest, func(k argKind) {
			if k == aTitle {
				t.Errorf("template %s shows its title in the digest", id)
			}
		})
	}
}

func TestDigestVocabularyIsPlainAndHasNoNumberWord(t *testing.T) {
	vocab := digestVocab()
	if len(vocab) < 50 {
		t.Fatalf("the vocabulary has only %d words", len(vocab))
	}
	for w := range vocab {
		if unit := len(w) == 1 || w == "B" || w == "KB" || w == "MB" || w == "GB" || w == "TB"; !vocabWord.MatchString(w) && !unit {
			t.Errorf("vocabulary word %q is not a plain word", w)
		}
		if numberWord(strings.ToLower(w)) {
			t.Errorf("digest word %q is a number word the reply rules refuse", w)
		}
		if romanNumeral(w) {
			t.Errorf("digest word %q reads as a roman numeral", w)
		}
		if sp, _ := standinSpans(w); len(sp) > 0 {
			t.Errorf("digest word %q looks like a stand-in", w)
		}
	}
	for _, l := range enumLists {
		for w := range l.words {
			if numberWord(strings.ToLower(w)) {
				t.Errorf("enum word %q is a number word", w)
			}
		}
	}
}

func TestDigestHoldsNoReferenceAndASecondDeviceDoesNotShareAStandIn(t *testing.T) {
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
	if err != nil || len(s.raw.picks) != 1 || s.raw.picks[0].Item != "uplinks.1" {
		t.Errorf("a pick of the reference %s: %+v, %v", refID, s, err)
	}
}

func TestTwoDevicesNeverShareAHostStandIn(t *testing.T) {
	in := Input{Devices: Devices{Present: true, List: []Device{
		{Name: "cnrylease1", MAC: "00:00:5e:00:53:99", Zone: "cnryzone1", First: at(1, 0)},
		{Name: "second-box", MAC: "00:00:5e:00:53:99", Zone: "guest", First: at(2, 0)},
		{Name: "cnrylease1", MAC: "00:00:5e:00:53:99", Zone: "cnryzone1", First: at(3, 0)},
	}}}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	d, err := r.Digest(canaryMap())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(d.Text, "\n")
	host := strings.Fields(strings.SplitN(lines[1], "new device ", 2)[1])[0]
	if !strings.HasPrefix(host, "HOST_") {
		t.Fatalf("the first device took %q:\n%s", host, d.Text)
	}
	if !strings.Contains(lines[2], "new device DEVICE_1") {
		t.Errorf("the second device shares a stand-in:\n%s", d.Text)
	}
	// The same device again keeps its stand-in.
	if !strings.Contains(lines[3], "new device "+host) {
		t.Errorf("the first device changed stand-in:\n%s", d.Text)
	}
	s, err := Decode(reply(host+" and DEVICE_1", ""), &r)
	if err != nil {
		t.Fatal(err)
	}
	r.Merge(s)
	if r.Summary.Headline != "cnrylease1 and second-box" {
		t.Errorf("headline = %q", r.Summary.Headline)
	}
}

package report

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func lastLine(s string) string {
	i := strings.LastIndexByte(s, '\n')
	return s[i+1:]
}

func busyInput() Input {
	in := full()
	for i := range 20 {
		in.Warnings = append(in.Warnings, Warning{Kind: "service-down", Level: "warn", Title: fmt.Sprintf("Service number-%02d is not running and the router wants it to be running ", i) + strings.Repeat("because of a long reason ", 14), Detail: "d"})
	}
	for i := range 12 {
		in.Feeds = append(in.Feeds, Feed{Name: fmt.Sprintf("list-%02d", i), Error: "e"})
	}
	for i := range 30 {
		in.Devices.List = append(in.Devices.List, Device{Name: fmt.Sprintf("dev-%d", i), Zone: "lan", First: at(1, i)})
	}
	for i := range 6 {
		in.Certs.List = append(in.Certs.List, Cert{ID: fmt.Sprintf("expired-%d", i), Expired: true})
	}
	return in
}

func TestFitKeepsBudgetsAndTheClosingLine(t *testing.T) {
	r := Build(busyInput(), ago(24*time.Hour), at(9, 0))
	v := r.Notice()
	whole := v.Text()
	if len(whole) <= budgetLong {
		t.Fatalf("the fixture is too small to test the cuts: %d bytes", len(whole))
	}
	fit := Fit(v)
	for key, budget := range map[string]int{"short": budgetShort, "medium": budgetMedium, "long": budgetLong} {
		text, ok := fit[key]
		if !ok {
			t.Fatalf("no %s text", key)
		}
		if len(text) > budget {
			t.Errorf("%s is %d bytes, over %d", key, len(text), budget)
		}
		if lastLine(text) != "Full report: Dashboard › Status report https://gate.example.com:8443" {
			t.Errorf("%s ends with %q", key, lastLine(text))
		}
		if !strings.Contains(text, "Needs attention") {
			t.Errorf("%s lacks the attention list", key)
		}
		if len(text) < len(whole) && !strings.Contains(text, "Cut to fit:") {
			t.Errorf("%s was cut without a note", key)
		}
	}
	if len(fit) != 3 {
		t.Errorf("keys = %v", fit)
	}
	if len(fit["short"]) >= len(fit["medium"]) || len(fit["medium"]) > len(fit["long"]) {
		t.Errorf("the texts do not grow with the class: %d %d %d", len(fit["short"]), len(fit["medium"]), len(fit["long"]))
	}
	// Sections go last first: what the short text keeps is a prefix of the order.
	order := []string{"Warnings", "Uplinks", "Web application firewall", "New devices", "Updates", "Drives", "Backups", "Certificates", "Traffic"}
	seenGap := false
	for _, title := range order {
		has := strings.Contains(fit["short"], "\n"+title+"\n")
		if has && seenGap {
			t.Errorf("short keeps %q after dropping an earlier section", title)
		}
		if !has {
			seenGap = true
		}
	}
	if !strings.Contains(fit["short"], "Needs attention\n- ") || strings.Index(fit["short"], "Needs attention") > strings.Index(fit["short"], "\nWarnings\n") && strings.Contains(fit["short"], "\nWarnings\n") {
		t.Errorf("the attention list is not first:\n%s", fit["short"])
	}
	// A short text and its subject stay under Discord's 1990 characters.
	if len(fit["short"])+150 > 1990 {
		t.Errorf("short is %d bytes", len(fit["short"]))
	}
}

func TestFitSmallReportIsNotCut(t *testing.T) {
	r := Build(Input{Trigger: Daily}, ago(24*time.Hour), at(9, 0))
	fit := Fit(r.Notice())
	for k, v := range fit {
		if strings.Contains(v, "Cut to fit") || !strings.HasPrefix(v, "2026-12-11 09:00 to 2026-12-12 09:00 (24 hours)\n") {
			t.Errorf("%s = %q", k, v)
		}
		if !strings.Contains(v, "Nothing to report: Warnings, Uplinks, Updates, Backups, Certificates\nFull report: Dashboard › Status report\n") && !strings.HasSuffix(v, "Full report: Dashboard › Status report") {
			t.Errorf("%s = %q", k, v)
		}
	}
	if fit["short"] != fit["long"] {
		t.Error("an uncut report differs between classes")
	}
	if strings.Contains(r.Title, "Resolved") || strings.HasPrefix(r.Title, "Resolved") {
		t.Errorf("a quiet report's title = %q", r.Title)
	}
}

func TestFitClosingWithoutAnAddress(t *testing.T) {
	in := full()
	in.Domain = ""
	r := Build(in, ago(24*time.Hour), at(9, 0))
	for k, v := range Fit(r.Notice()) {
		if lastLine(v) != "Full report: Dashboard › Status report" {
			t.Errorf("%s ends with %q", k, lastLine(v))
		}
	}
}

func TestFitBelowTheFooterKeepsTheFooter(t *testing.T) {
	r := buildFull()
	v := r.Notice()
	got := v.fit(10)
	if !strings.HasSuffix(got, v.Closing) || !strings.Contains(got, v.Quiet) && v.Quiet != "" {
		t.Errorf("got %q", got)
	}
	if strings.Count(got, "\n") > 4 {
		t.Errorf("got %q", got)
	}
}

func TestNoticeLineIsClipped(t *testing.T) {
	long := "Gateway " + strings.Repeat("x", 1000) + " is down"
	r := Build(Input{Warnings: []Warning{{Kind: "table-missing", Level: "warn", Title: long}}}, ago(24*time.Hour), at(9, 0))
	for _, l := range strings.Split(r.Notice().Text(), "\n") {
		if len(l) > maxLine+2 {
			t.Errorf("line of %d bytes", len(l))
		}
	}
}

func TestStandinSpans(t *testing.T) {
	spans, ok := standinSpans("GW_1 and CLIENT_1, then HOST_22.")
	if !ok || len(spans) != 3 {
		t.Fatalf("spans = %v, %v", spans, ok)
	}
	for _, s := range []string{"GW_1x", "xGW_1", "GW_1_", "_GW_1", "GW_1GW_2", "GW_1/", "<GW_1>", "GW_1é"} {
		if _, ok := standinSpans(s); ok {
			t.Errorf("%q was bounded", s)
		}
	}
	if sp, ok := standinSpans("no names here, GW and _1"); !ok || len(sp) != 0 {
		t.Errorf("spans = %v, %v", sp, ok)
	}
}

func TestSubstitutionIsOnePass(t *testing.T) {
	table := map[string]entry{
		"HOST_1":   {class: classPersonal, full: "CLIENT_2", notice: "a device"},
		"CLIENT_2": {class: classPersonal, full: "198.51.100.7", notice: "a client"},
		"GW_1":     {full: "wan", notice: "wan"},
	}
	got := substitute("HOST_1 and CLIENT_2 spoke to GW_1.", vFull, table)
	if got != "CLIENT_2 and 198.51.100.7 spoke to wan." {
		t.Errorf("full: %q", got)
	}
	if got := substitute("HOST_1 and CLIENT_2 spoke to GW_1.", vNotice, table); got != "a device and a client spoke to wan." {
		t.Errorf("notice: %q", got)
	}
	if got := substitute("nothing here", vFull, table); got != "nothing here" {
		t.Errorf("plain text changed: %q", got)
	}
	if got := substitute("HOST_9 stays", vFull, table); got != "HOST_9 stays" {
		t.Errorf("an unknown stand-in was replaced: %q", got)
	}
}

func TestNoticeHasNoEmptyAIBlock(t *testing.T) {
	r := buildFull()
	r.st.table = map[string]entry{}
	// Only the notice-hidden client line has a sentence, and nothing else is left.
	r.Summary = &Summary{State: SummaryOK, raw: rawSummary{picks: []Pick{{Item: "waf.6", Why: "A noisy client."}, {Item: "uplinks.1"}}}}
	v := r.Notice()
	if len(v.AI) != 0 || strings.Contains(v.Text(), "AI summary") || strings.Contains(Fit(v)["long"], "AI summary") {
		t.Errorf("an AI block with nothing in it:\n%s", v.Text())
	}
	r.Summary.raw.headline = "A headline"
	if v := r.Notice(); len(v.AI) != 1 || !strings.Contains(v.Text(), aiHeading+"\nA headline") {
		t.Errorf("the block lost its body:\n%s", v.Text())
	}
}

func TestCutNeverLeavesAHeadingAlone(t *testing.T) {
	v := View{
		Header: "window", Attention: []string{"- a", "- b"}, AI: []string{"headline", "paragraph", "- pick: why"},
		Sections: []ViewSection{{Title: "One", Lines: []string{"- x", "- y"}}, {Title: "Two", Lines: []string{"- z"}}},
		Quiet:    "Nothing to report: Three", Closing: "closing",
	}
	headings := []string{"Needs attention", aiHeading, "One", "Two"}
	for n := 0; n < 20; n++ {
		lines := strings.Split(v.cut(n), "\n")
		for i, l := range lines {
			for _, h := range headings {
				if l != h {
					continue
				}
				if i+1 >= len(lines) || lines[i+1] == "" || lines[i+1] == "Nothing to report: Three" || strings.HasPrefix(lines[i+1], "Cut to fit") || lines[i+1] == "closing" {
					t.Errorf("cut(%d) leaves %q with nothing under it:\n%s", n, h, v.cut(n))
				}
			}
		}
		if lines[len(lines)-1] != "closing" {
			t.Errorf("cut(%d) lost the closing line", n)
		}
	}
	if got := v.cut(3); !strings.Contains(got, "Cut to fit: 3 lines") || strings.Contains(got, "- z") || strings.Contains(got, "- y") {
		t.Errorf("cut(3):\n%s", got)
	}
}

func TestNoticeSkipsAnAttentionIdThatIsNotThere(t *testing.T) {
	r := buildFull()
	r.Attention = append([]string{"nowhere.9"}, r.Attention...)
	if tx := r.Notice().Text(); !strings.Contains(tx, "Needs attention\n- ") {
		t.Errorf("notice:\n%s", tx)
	}
}

package report

import (
	"fmt"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"
)

func find(r Report, id string) (Item, bool) {
	for _, s := range r.Sections {
		for _, it := range s.Items {
			if it.ID == id {
				return it, true
			}
		}
	}
	return Item{}, false
}

func section(t *testing.T, r Report, id string) Section {
	t.Helper()
	for _, s := range r.Sections {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no section %s in %v", id, sectionIDs(r))
	return Section{}
}

func sectionIDs(r Report) []string {
	var ids []string
	for _, s := range r.Sections {
		ids = append(ids, s.ID)
	}
	return ids
}

func texts(s Section) string {
	var b strings.Builder
	for _, it := range s.Items {
		b.WriteString(it.ID + " " + string(it.Level) + " " + it.Text + "\n")
	}
	return b.String()
}

func wantLine(t *testing.T, s Section, want string) {
	t.Helper()
	for _, it := range s.Items {
		if it.Text == want {
			return
		}
	}
	t.Errorf("section %s has no line %q:\n%s", s.ID, want, texts(s))
}

func TestBuildFullReport(t *testing.T) {
	r := buildFull()
	if r.Title != "Daily report: 11 things need attention" {
		t.Errorf("title = %q", r.Title)
	}
	if r.Level != LevelWarn || r.Window != "24 hours" || r.Router != "gate" || r.Trigger != Daily || len(r.ID) != 16 {
		t.Errorf("header = %+v", r)
	}
	if got := strings.Join(sectionIDs(r), " "); got != "warnings uplinks waf devices updates drives backups certificates traffic" {
		t.Errorf("sections = %s", got)
	}
	up := section(t, r, SecUplinks)
	wantLine(t, up, "gateway backup_line went down 1 time, down 2 h in the window, down now")
	wantLine(t, up, "gateway main_line went down 1 time, down 14 min in the window, up now")
	wantLine(t, up, "default route of main_line set aside 1 time and put back 1 time")
	wantLine(t, up, "gateway main_line was slow 1 time")
	wantLine(t, up, "1 uplink up with no changes")
	if up.Items[0].Level != LevelWarn || up.Items[len(up.Items)-1].Level != LevelOK {
		t.Errorf("uplinks are not ordered by level:\n%s", texts(up))
	}
	waf := section(t, r, SecWAF)
	wantLine(t, waf, "blocked 1240 requests, 3.1 times the window before")
	wantLine(t, waf, "340 requests blocked at no site")
	wantLine(t, waf, "client 198.51.100.7 made 810 of the 1240 blocked requests")
	wantLine(t, waf, "blocked requests from 6 other clients")
	wantLine(t, waf, "rule 942100 matched 600 requests")
	dev := section(t, r, SecDevices)
	wantLine(t, dev, "new device annas-phone in lan, first seen 03:12 today, private address")
	wantLine(t, dev, "new device 00:00:5e:00:53:02 in guest, first seen 06:00 today")
	if len(dev.Items) != 2 {
		t.Errorf("a device first seen before the window is listed:\n%s", texts(dev))
	}
	wantLine(t, section(t, r, SecDrives), "drive sdb failing, checked 06:00 today")
	wantLine(t, section(t, r, SecTraffic), "link eth0 carried 3.0 GB down and 512.0 MB up")
	wantLine(t, section(t, r, SecCertificates), "certificate site-cert expires in 22 days, renewal is failing")
	wantLine(t, section(t, r, SecCertificates), "1 other certificate valid for more than 30 days")
	wantLine(t, section(t, r, SecBackups), "remote backup failed, last success 03:00 yesterday")
	wantLine(t, section(t, r, SecUpdates), "12 packages waiting, 3 of them security fixes")
}

func TestWarningsAppearOnce(t *testing.T) {
	r := buildFull()
	w := section(t, r, SecWarnings)
	byText := map[string]Item{}
	for _, it := range w.Items {
		byText[it.Text] = it
	}
	for _, title := range []string{"Gateway backup_line is down", "Certificate site-cert expires 3 January"} {
		it, ok := byText[title]
		if !ok || !it.ref || it.Detail != "" {
			t.Errorf("%q should be a title-only reference, got %+v", title, it)
		}
	}
	if it := byText["A new kind of warning"]; it.ref || it.Detail != "unknown" {
		t.Errorf("a warning no section derives keeps its detail: %+v", it)
	}
	if it := byText["package updates did not install"]; !it.ref || it.Level != LevelWarn {
		t.Errorf("the failed install is a warn reference: %+v", it)
	}
	// The release is listed once in warnings (the dashboard holds none) and once in updates.
	if it := byText["an Ostiole release is waiting to be installed"]; !it.ref {
		t.Errorf("release condition = %+v", it)
	}
	for _, id := range r.Attention {
		if it, _ := find(r, id); it.ref {
			t.Errorf("attention holds the reference %s", id)
		}
	}
}

func TestReleaseWarningHeldIsNotRepeated(t *testing.T) {
	in := Input{Warnings: []Warning{{Kind: "update-available", Level: "warn", Title: "A security release is waiting"}}, Release: Release{Waiting: true, Security: true}}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	w := section(t, r, SecWarnings)
	if len(w.Items) != 1 {
		t.Errorf("release listed twice in warnings:\n%s", texts(w))
	}
	u := section(t, r, SecUpdates)
	if len(u.Items) != 1 || u.Items[0].Level != LevelWarn || u.Items[0].Text != "a security release of Ostiole is waiting" {
		t.Errorf("updates:\n%s", texts(u))
	}
}

func TestEmptyAndAllQuiet(t *testing.T) {
	r := Build(Input{Trigger: Manual}, ago(24*time.Hour), at(9, 0))
	if r.Title != "Status report: all quiet" || r.Level != LevelOK || len(r.Attention) != 0 {
		t.Errorf("empty report: %q %v %v", r.Title, r.Level, r.Attention)
	}
	for _, s := range r.Sections {
		if len(s.Items) != 0 || s.Level != LevelOK {
			t.Errorf("section %s is not empty: %+v", s.ID, s)
		}
	}
	if got := strings.Join(sectionIDs(r), " "); got != "warnings uplinks updates backups certificates" {
		t.Errorf("optional sections without a source appear: %s", got)
	}
	r = Build(Input{Trigger: Daily}, ago(24*time.Hour), at(9, 0))
	if r.Title != "Daily report: all quiet" {
		t.Errorf("title = %q", r.Title)
	}
	one := Build(Input{Warnings: []Warning{{Kind: "table-missing", Level: "warn", Title: "x"}}}, ago(24*time.Hour), at(9, 0))
	if one.Title != "Status report: 1 thing needs attention" {
		t.Errorf("title = %q", one.Title)
	}
}

func TestFailedSourceSaysSo(t *testing.T) {
	in := full()
	in.Failed = map[string]string{SecUplinks: "timed out", SecWAF: "no log"}
	in.Warnings = append(in.Warnings, Warning{Kind: "gateway-slow", Level: "warn", Title: "Gateway lte is slow"})
	r := Build(in, ago(24*time.Hour), at(9, 0))
	for _, id := range []string{SecUplinks, SecWAF} {
		s := section(t, r, id)
		if len(s.Items) != 1 || s.Items[0].Text != "this section could not be read" || s.Items[0].Detail == "" || s.Level != LevelInfo {
			t.Errorf("section %s = %+v", id, s)
		}
	}
	// Nothing lists the slow gateway in full, so its warning keeps its detail path.
	for _, it := range section(t, r, SecWarnings).Items {
		if it.Text == "Gateway lte is slow" && it.ref {
			t.Error("a warning whose own section failed is still a reference")
		}
	}
}

func TestUplinkDownTimeClamped(t *testing.T) {
	from, to := at(0, 0), at(0, 0).Add(24*time.Hour)
	b := &builder{from: from, to: to}
	ev := func(kind string, at time.Time, d time.Duration) UplinkEvent {
		return UplinkEvent{Kind: kind, At: at, For: d}
	}
	for _, c := range []struct {
		name  string
		evs   []UplinkEvent
		still bool
		since time.Time
		want  time.Duration
	}{
		{"inside", []UplinkEvent{ev(EvUp, from.Add(5*time.Hour), time.Hour)}, false, time.Time{}, time.Hour},
		{"began before the window", []UplinkEvent{ev(EvUp, from.Add(time.Hour), 3*time.Hour)}, false, time.Time{}, time.Hour},
		{"still going, began before", nil, true, from.Add(-9 * time.Hour), 24 * time.Hour},
		{"still going, began inside", nil, true, to.Add(-90 * time.Minute), 90 * time.Minute},
		{"still going, since unknown", nil, true, time.Time{}, 24 * time.Hour},
		{"two outages", []UplinkEvent{ev(EvUp, from.Add(2*time.Hour), time.Hour), ev(EvUp, from.Add(6*time.Hour), 30*time.Minute)}, false, time.Time{}, 90 * time.Minute},
		{"first answer adds nothing", []UplinkEvent{ev(EvAnswered, from.Add(6*time.Hour), 30*time.Minute)}, false, time.Time{}, 0},
		{"overlap counts once", []UplinkEvent{ev(EvUp, from.Add(3*time.Hour), 2*time.Hour), ev(EvUp, from.Add(4*time.Hour), 2*time.Hour)}, false, time.Time{}, 3 * time.Hour},
		{"an up without a length", []UplinkEvent{ev(EvUp, from.Add(3*time.Hour), 0)}, false, time.Time{}, 0},
		{"down events add nothing", []UplinkEvent{ev(EvDown, from.Add(3*time.Hour), 0)}, false, time.Time{}, 0},
	} {
		if got := b.downTime(c.evs, c.still, c.since); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestUplinkItems(t *testing.T) {
	in := Input{Uplinks: Uplinks{
		List: []Uplink{{Name: "a", Online: true}, {Name: "b", Unknown: true}, {Name: "c", Online: true}},
		Events: []UplinkEvent{
			{Gateway: "a", Kind: EvUp, At: at(1, 0), For: 20 * time.Second},
			{Gateway: "a", Kind: EvLossy, At: at(2, 0)},
			{Gateway: "a", Kind: EvMonitor, At: at(2, 0)},
			{Gateway: "a", Kind: EvMonitor, At: at(3, 0)},
			{Gateway: "gone", Kind: EvDown, At: at(3, 0)},
			{Gateway: "gone", Kind: EvDown, At: ago(40 * time.Hour)},
		},
		Since: ago(10 * time.Hour),
	}}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	u := section(t, r, SecUplinks)
	wantLine(t, u, "gateway a was down under 1 min in the window, up now")
	wantLine(t, u, "gateway a lost packets 1 time")
	wantLine(t, u, "monitor of gateway a changed 2 times")
	wantLine(t, u, "gateway b has not been probed yet")
	wantLine(t, u, "gateway gone went down 1 time, down under 1 min in the window")
	wantLine(t, u, "1 uplink up with no changes")
	wantLine(t, u, "this section counts only since 23:00 yesterday")
}

func TestUplinkQuietNeverAndNonQuietWarn(t *testing.T) {
	// A sole unmonitored quiet gateway with EvNever stays LevelInfo and all quiet.
	r := Build(Input{Uplinks: Uplinks{
		List:   []Uplink{{Name: "wan", Quiet: true, Since: ago(3 * time.Hour)}},
		Events: []UplinkEvent{{Gateway: "wan", Kind: EvNever, At: ago(3 * time.Hour)}},
	}}, ago(24*time.Hour), at(9, 0))
	u := section(t, r, SecUplinks)
	wantLine(t, u, "gateway wan has never answered its probes")
	if r.Level != LevelInfo || len(r.Attention) != 0 || r.Title != "Status report: all quiet" {
		t.Errorf("quiet never report: level=%s attention=%v title=%q", r.Level, r.Attention, r.Title)
	}

	// A non-quiet never-answered gateway (tunnel, failover, dead at boot) stays Warn.
	r = Build(Input{Uplinks: Uplinks{
		List:   []Uplink{{Name: "vpn", Quiet: false, Since: ago(2 * time.Hour)}},
		Events: []UplinkEvent{{Gateway: "vpn", Kind: EvNever, At: ago(2 * time.Hour)}},
	}}, ago(24*time.Hour), at(9, 0))
	if r.Level != LevelWarn || len(r.Attention) == 0 {
		t.Errorf("non-quiet never report: level=%s attention=%v, want warn with attention", r.Level, r.Attention)
	}

	// Earlier outage + now quiet-never emits both lines and does not say "up now".
	r = Build(Input{Uplinks: Uplinks{
		List: []Uplink{{Name: "wan", Quiet: true, Since: ago(time.Hour)}},
		Events: []UplinkEvent{
			{Gateway: "wan", Kind: EvDown, At: ago(5 * time.Hour)},
			{Gateway: "wan", Kind: EvUp, At: ago(4 * time.Hour), For: 5 * time.Minute},
			{Gateway: "wan", Kind: EvNever, At: ago(time.Hour)},
		},
	}}, ago(24*time.Hour), at(9, 0))
	u = section(t, r, SecUplinks)
	wantLine(t, u, "gateway wan went down 1 time, down 5 min in the window")
	wantLine(t, u, "gateway wan has never answered its probes")
	if r.Level != LevelInfo {
		t.Errorf("earlier outage + quiet never: level=%s, want info", r.Level)
	}
}

func TestWAFSection(t *testing.T) {
	base := func() Input { return Input{WAF: WAF{Present: true}} }
	build := func(in Input, d time.Duration) Section {
		return section(t, Build(in, at(9, 0).Add(-d), at(9, 0)), SecWAF)
	}
	if s := build(base(), 24*time.Hour); len(s.Items) != 1 || s.Items[0].Text != "no requests blocked" || s.Level != LevelOK {
		t.Errorf("quiet waf: %+v", s)
	}
	in := base()
	in.WAF.Blocked, in.WAF.HasBefore, in.WAF.BlockedBefore, in.WAF.Capped = 50, true, 25, true
	in.WAF.TallySince = ago(5 * time.Hour)
	wantLine(t, build(in, 24*time.Hour), "blocked at least 50 requests, 2.0 times the window before, since 04:00 today")
	// The 7-day report never shows the window before.
	s := build(in, 7*24*time.Hour)
	wantLine(t, s, "blocked at least 50 requests, since 04:00 today")
	// Nothing in the window before: no ratio.
	in.WAF.BlockedBefore = 0
	in.WAF.Capped = false
	in.WAF.TallySince = time.Time{}
	wantLine(t, build(in, 24*time.Hour), "blocked 50 requests")
	// Only the top 5 sites, 3 clients and 5 rules.
	in = base()
	in.WAF.Blocked = 100
	for i := range 8 {
		in.WAF.Sites = append(in.WAF.Sites, WAFSite{Site: fmt.Sprintf("s%d.example.com", i), Blocked: 10 + i})
		in.WAF.Clients = append(in.WAF.Clients, WAFClient{Addr: fmt.Sprintf("198.51.100.%d", i+1), Count: 10 + i})
		in.WAF.Rules = append(in.WAF.Rules, WAFRule{ID: 900000 + i, Count: 10 + i})
	}
	in.WAF.ClientsTotal = 8
	in.WAF.LogSince = ago(3 * time.Hour)
	s = build(in, 24*time.Hour)
	var sites, clients, rules int
	for _, it := range s.Items {
		switch {
		case strings.HasPrefix(it.Text, "site "):
			sites++
		case strings.HasPrefix(it.Text, "client "):
			clients++
		case strings.HasPrefix(it.Text, "rule "):
			rules++
		}
	}
	if sites != 5 || clients != 3 || rules != 5 || s.More != 0 {
		t.Errorf("sites %d, clients %d, rules %d, more %d:\n%s", sites, clients, rules, s.More, texts(s))
	}
	wantLine(t, s, "site s7.example.com blocked 17 requests")
	wantLine(t, s, "blocked requests from 5 other clients")
	wantLine(t, s, "this section counts only since 06:00 today")
	// A log that starts with the tally has nothing more to say than the tally's own line.
	in.WAF.TallySince, in.WAF.LogSince = ago(5*time.Hour), ago(5*time.Hour)
	s = build(in, 24*time.Hour)
	wantLine(t, s, "blocked 100 requests, since 04:00 today")
	for _, it := range s.Items {
		if strings.HasPrefix(it.Text, "this section counts only") {
			t.Errorf("a second since line: %s", it.Text)
		}
	}
	in.WAF.LogSince = ago(5*time.Hour + 30*time.Minute)
	if s = build(in, 24*time.Hour); strings.Contains(texts(s), "this section counts only") {
		t.Errorf("a log that starts before the tally adds a since line:\n%s", texts(s))
	}
	in.WAF.LogSince = ago(2 * time.Hour)
	wantLine(t, build(in, 24*time.Hour), "this section counts only since 07:00 today")
	// A start in the minute the window starts, as the clock shows it, adds no line.
	in.WAF.TallySince = time.Time{}
	in.WAF.LogSince = ago(24 * time.Hour).Add(20 * time.Second)
	if s = build(in, 24*time.Hour); strings.Contains(texts(s), "this section counts only") {
		t.Errorf("a log that starts in the window's first minute adds a since line:\n%s", texts(s))
	}
	in.WAF.LogSince = ago(24 * time.Hour).Add(time.Minute)
	wantLine(t, build(in, 24*time.Hour), "this section counts only since 09:01 yesterday")
	// A would-block count is its own line and never counts as a block.
	in = base()
	in.WAF.WouldBlock = 4
	s = build(in, 24*time.Hour)
	wantLine(t, s, "no requests blocked")
	wantLine(t, s, "4 requests would have been blocked, detection only")
}

func TestWAFZeroThatDoesNotCoverTheWindow(t *testing.T) {
	build := func(w WAF) Report {
		w.Present = true
		return Build(Input{WAF: w}, ago(24*time.Hour), at(9, 0))
	}
	r := build(WAF{TallySince: ago(5 * time.Hour)})
	s := section(t, r, SecWAF)
	wantLine(t, s, "no requests blocked since 04:00 today")
	if s.Level != LevelInfo || !strings.Contains(r.Notice().Text(), "no requests blocked since 04:00 today") {
		t.Errorf("a short zero reads as quiet: level %s\n%s", s.Level, r.Notice().Text())
	}
	r = build(WAF{Capped: true})
	s = section(t, r, SecWAF)
	wantLine(t, s, "no requests blocked, and the log had let go of some of the window")
	if s.Level != LevelInfo || strings.Contains(r.Notice().Quiet, "Web application firewall") {
		t.Errorf("a capped zero reads as quiet: level %s", s.Level)
	}
	r = build(WAF{Capped: true, TallySince: ago(5 * time.Hour)})
	wantLine(t, section(t, r, SecWAF), "no requests blocked since 04:00 today, and the log had let go of some of the window")
	// A tally that starts in the window's first minute is the whole window.
	r = build(WAF{TallySince: ago(24 * time.Hour).Add(30 * time.Second)})
	if s := section(t, r, SecWAF); s.Level != LevelOK || s.Items[0].Text != "no requests blocked" {
		t.Errorf("a start in the first minute: %+v", s)
	}
	// The counted hours can start before the window: that start is named too,
	// and the zero is exact.
	r = build(WAF{TallySince: ago(24*time.Hour + 30*time.Minute)})
	s = section(t, r, SecWAF)
	wantLine(t, s, "no requests blocked since 08:30 yesterday")
	if s.Level != LevelOK {
		t.Errorf("a zero over hours that cover the window is %s", s.Level)
	}
	r = build(WAF{Blocked: 50, HasBefore: true, BlockedBefore: 25, TallySince: ago(24*time.Hour + 30*time.Minute)})
	wantLine(t, section(t, r, SecWAF), "blocked 50 requests, 2.0 times the window before, since 08:30 yesterday")
	r = build(WAF{Blocked: 50, TallySince: ago(24 * time.Hour)})
	wantLine(t, section(t, r, SecWAF), "blocked 50 requests")
	// A tally that starts with the window is an exact zero.
	r = build(WAF{TallySince: ago(24 * time.Hour)})
	if s := section(t, r, SecWAF); s.Level != LevelOK || len(s.Items) != 1 || s.Items[0].Text != "no requests blocked" {
		t.Errorf("an exact zero: %+v", s)
	}
}

func TestSectionCap(t *testing.T) {
	in := Input{Drives: Drives{Present: true}}
	for i := range 15 {
		in.Drives.List = append(in.Drives.List, Drive{Name: fmt.Sprintf("sd%c", 'a'+i), Passed: i != 14, Checked: at(1, 0)})
	}
	s := section(t, Build(in, ago(24*time.Hour), at(9, 0)), SecDrives)
	if len(s.Items) != maxItems || s.More != 5 {
		t.Fatalf("items %d, more %d", len(s.Items), s.More)
	}
	if s.Items[0].Level != LevelWarn || s.Items[0].Text != "drive sdo failing, checked 01:00 today" {
		t.Errorf("a warn item was cut: %s", texts(s))
	}
	if s.Items[9].ID != "drives.10" {
		t.Errorf("last id = %s", s.Items[9].ID)
	}
}

func TestDeviceItems(t *testing.T) {
	in := Input{Devices: Devices{Present: true, Since: ago(5 * time.Hour), List: []Device{
		{DUID: "00:03:00:01:02:00:5e:00:53:04", Zone: "lan", First: at(2, 0)},
		{Name: "line\nbreak\u202e", Zone: "lan", First: at(1, 0)},
		{Name: "x", First: at(9, 0)},
		{Name: "zeroed"},
	}}}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	s := section(t, r, SecDevices)
	wantLine(t, s, "new device linebreak in lan, first seen 01:00 today")
	wantLine(t, s, "new device 00:03:00:01:02:00:5e:00:53:04 in lan, first seen 02:00 today, private address")
	if len(s.extra) != 1 || s.extra[0].ID != "devices.4" {
		t.Errorf("extra = %+v", s.extra)
	}
	wantLine(t, s, "this section counts only since 04:00 today")
	for _, c := range []struct {
		mac, duid string
		want      bool
	}{
		{"02:00:5e:00:53:01", "", true}, {"00:00:5e:00:53:01", "", false}, {"0A-00-5E-00-53-01", "", true},
		{"", "00:01:00:01:2b:6c:7d:8e:06:00:5e:00:53:05", true}, {"", "00:02:00:00:00:09", false}, {"zz", "", false}, {"", "", false},
	} {
		if got := private(Device{MAC: c.mac, DUID: c.duid}); got != c.want {
			t.Errorf("private(%q, %q) = %v", c.mac, c.duid, got)
		}
	}
}

func TestDeviceNameNeverEmpty(t *testing.T) {
	for _, d := range []Device{
		{Name: "n"}, {Addrs: addrsOf("2001:db8::1")}, {Addrs: addrsOf("2001:db8::1", "192.0.2.4")}, {MAC: "00:00:5e:00:53:01"},
		{DUID: "00:03:00:01:00:00:5e:00:53:04"}, {Name: "\n\x00"}, {},
	} {
		if l := deviceArg(d).name.label; l == "" {
			t.Errorf("device %+v has no label", d)
		}
	}
	if l := deviceArg(Device{Addrs: addrsOf("2001:db8::1", "192.0.2.4")}).name.label; l != "192.0.2.4" {
		t.Errorf("label = %q", l)
	}
	if l := deviceArg(Device{Addrs: addrsOf("2001:db8::1")}).name.label; l != "2001:db8::1" {
		t.Errorf("an IPv6-only device has label %q", l)
	}
}

func TestTrafficOnlyInTheShortReport(t *testing.T) {
	in := Input{Traffic: Traffic{Present: true, Links: []TrafficLink{{Name: "eth0", Down: 100, Up: 2048}}, Since: ago(6 * time.Hour)}}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	s := section(t, r, SecTraffic)
	wantLine(t, s, "link eth0 carried 100 B down and 2.0 KB up")
	wantLine(t, s, "this section counts only since 03:00 today")
	if got := Build(in, ago(7*24*time.Hour), at(9, 0)); len(got.Sections) > 0 && strings.Contains(strings.Join(sectionIDs(got), " "), SecTraffic) {
		t.Error("the 7-day report has a traffic section")
	}
	in.Traffic.Present = false
	if r := Build(in, ago(24*time.Hour), at(9, 0)); strings.Contains(strings.Join(sectionIDs(r), " "), SecTraffic) {
		t.Error("traffic without a counter has a section")
	}
}

func TestWindowLabelsAndClockTimes(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		to   time.Time
		want string
	}{
		{time.Date(2026, 3, 29, 7, 0, 0, 0, zone), "24 hours"}, // a 23-hour day
		{time.Date(2026, 10, 25, 7, 0, 0, 0, zone), "24 hours"},
		{time.Date(2026, 12, 12, 7, 0, 0, 0, zone), "24 hours"},
	} {
		from := c.to.AddDate(0, 0, -1)
		if got := windowLabel(from, c.to); got != c.want {
			t.Errorf("%v: label %q", c.to, got)
		}
	}
	to := time.Date(2026, 3, 29, 7, 0, 0, 0, zone)
	from := to.AddDate(0, 0, -1)
	if d := to.Sub(from); d != 23*time.Hour {
		t.Fatalf("the fixture day is %v long", d)
	}
	r := Build(Input{Devices: Devices{Present: true, List: []Device{{Name: "late", First: from}, {Name: "edge", First: to}}}}, from, to)
	if s := section(t, r, SecDevices); len(s.Items) != 1 || !strings.Contains(s.Items[0].Text, "late") || !strings.Contains(s.Items[0].Text, "07:00 yesterday") {
		t.Errorf("window edges: from is in, to is out:\n%s", texts(s))
	}
	if got := windowLabel(at(0, 0).Add(-7*24*time.Hour), at(0, 0)); got != "7 days" {
		t.Errorf("label = %q", got)
	}
	if got := windowLabel(at(0, 0).Add(-5*time.Hour), at(0, 0)); got != "5 hours" {
		t.Errorf("label = %q", got)
	}
	for _, c := range []struct {
		t    time.Time
		want string
	}{
		{at(3, 12), "03:12 today"}, {at(3, 12).AddDate(0, 0, -1), "03:12 yesterday"}, {at(3, 12).AddDate(0, 0, -3), "2026-12-09 03:12"},
	} {
		if got := fmtClock(c.t.UTC(), at(9, 0)); got != c.want {
			t.Errorf("fmtClock(%v) = %q, want %q", c.t, got, c.want)
		}
	}
}

func TestFormatting(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "under 1 min", 59 * time.Second: "under 1 min", time.Minute: "1 min", 14 * time.Minute: "14 min",
		2 * time.Hour: "2 h", 2*time.Hour + 5*time.Minute: "2 h 5 min", 26*time.Hour + 30*time.Minute: "1 d 2 h", 3 * 24 * time.Hour: "3 d",
	} {
		if got := fmtDur(d); got != want {
			t.Errorf("fmtDur(%v) = %q, want %q", d, got, want)
		}
	}
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KB", 1536: "1.5 KB", 5 << 20: "5.0 MB", 3 << 30: "3.0 GB", 7 << 40: "7.0 TB", 2048 << 40: "2048.0 TB"} {
		if got := fmtBytes(n); got != want {
			t.Errorf("fmtBytes(%d) = %q, want %q", n, got, want)
		}
	}
	for _, c := range []struct {
		host, domain string
		port         int
		want         string
	}{
		{"gate", "example.com", 443, "https://gate.example.com"}, {"gate", "example.com", 0, "https://gate.example.com"},
		{"gate", "example.com", 8443, "https://gate.example.com:8443"}, {"gate", ".example.com.", 443, "https://gate.example.com"},
		{"gate", "", 443, ""}, {"", "example.com", 443, ""},
		// A hostname that is already a full name takes no domain.
		{"gate.example.com", "example.com", 443, "https://gate.example.com"}, {"gate.example.com", "example.com", 8443, "https://gate.example.com:8443"},
		{"gate.lan", "example.com", 443, "https://gate.lan"},
		// An address that would crowd the closing line is left out.
		{strings.Repeat("a", 110), "example.com", 443, ""}, {strings.Repeat("a", 60), "example.com", 443, "https://" + strings.Repeat("a", 60) + ".example.com"},
	} {
		if got := Address(c.host, c.domain, c.port); got != c.want {
			t.Errorf("Address(%q, %q, %d) = %q", c.host, c.domain, c.port, got)
		}
	}
}

func TestNamesAreCleanedAndCut(t *testing.T) {
	long := strings.Repeat("é", 100)
	a := gateway("wan\n\r\t\x00\u2028name" + long)
	if l := a.name.label; strings.ContainsAny(l, "\n\r\t\x00\u2028") || len([]rune(l)) != maxName {
		t.Errorf("label = %q (%d runes)", l, len([]rune(l)))
	}
	if got := cleanName("  \u202eevil\u200b  "); got != "evil" {
		t.Errorf("bidi and zero-width characters stay: %q", got)
	}
	if got := cleanName("bad\xffutf"); got != "badutf" {
		t.Errorf("invalid UTF-8 stays: %q", got)
	}
	if d := cleanDetail("line\r\none\ttab\x07bell"); d != "line\none\ttabbell" {
		t.Errorf("detail = %q", d)
	}
	if d := cleanDetail(strings.Repeat("é", 2000)); len(d) > maxDetail || !strings.HasSuffix(d, "é") {
		t.Errorf("detail is %d bytes", len(d))
	}
}

func TestAttentionDefaultOrder(t *testing.T) {
	r := buildFull()
	want := "warnings.1 warnings.2 uplinks.1 updates.1 updates.2 updates.3 drives.1 backups.1 backups.2 certificates.1 certificates.2"
	if got := strings.Join(r.Attention, " "); got != want {
		t.Errorf("attention = %s", got)
	}
}

func TestDailyWindowsOnA23And25HourDay(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		to    time.Time
		hours time.Duration
	}{
		{time.Date(2026, 3, 29, 7, 0, 0, 0, zone), 23 * time.Hour},
		{time.Date(2026, 10, 25, 7, 0, 0, 0, zone), 25 * time.Hour},
		{time.Date(2026, 12, 12, 7, 0, 0, 0, zone), 24 * time.Hour},
	} {
		to := c.to
		from := to.AddDate(0, 0, -1)
		if got := to.Sub(from); got != c.hours {
			t.Fatalf("%v: the day is %v long, want %v", to, got, c.hours)
		}
		before := from.AddDate(0, 0, -1)
		in := Input{Devices: Devices{Present: true, List: []Device{
			{Name: "at-start", First: from}, {Name: "just-before-start", First: from.Add(-time.Nanosecond)},
			{Name: "just-before-end", First: to.Add(-time.Nanosecond)}, {Name: "at-end", First: to},
		}}}
		seen := map[string]int{}
		for _, w := range [][2]time.Time{{before, from}, {from, to}, {to, to.AddDate(0, 0, 1)}} {
			r := Build(in, w[0], w[1])
			if got := r.Window; got != "24 hours" {
				t.Errorf("%v: label %q", to, got)
			}
			for _, it := range section(t, r, SecDevices).Items {
				for _, n := range []string{"at-start", "just-before-start", "just-before-end", "at-end"} {
					if strings.Contains(it.Text, n+" ") || strings.Contains(it.Text, n+",") {
						seen[n]++
					}
				}
			}
		}
		for _, n := range []string{"at-start", "just-before-start", "just-before-end", "at-end"} {
			if seen[n] != 1 {
				t.Errorf("%v: %s is in %d of three consecutive windows, want exactly one", to, n, seen[n])
			}
		}
	}
}

func TestReferencesNeverPushOutAWarningOfItsOwn(t *testing.T) {
	var in Input
	for i := range 12 {
		in.Warnings = append(in.Warnings, Warning{Kind: "certificate", Level: "warn", Title: fmt.Sprintf("Certificate c%d expires soon", i)})
	}
	in.Warnings = append(in.Warnings, Warning{Kind: "notify-failed", Level: "warn", Title: "A notice did not go out", Detail: "smtp down"})
	in.Feeds = []Feed{{Name: "bad_hosts", Error: "fetch failed"}}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	s := section(t, r, SecWarnings)
	if len(s.Items) != maxItems || s.More != 4 || s.moreDigest != 0 {
		t.Fatalf("items %d, more %d, more in the digest %d", len(s.Items), s.More, s.moreDigest)
	}
	if s.Items[0].Text != "A notice did not go out" || s.Items[1].Text != "list bad_hosts is not refreshing" {
		t.Errorf("the lines that stand for themselves are not first:\n%s", texts(s))
	}
	for i, it := range s.Items[2:] {
		if !it.ref {
			t.Errorf("item %d is not a reference", i+2)
		}
	}
	if got := strings.Join(r.Attention, " "); got != "warnings.1 warnings.2" {
		t.Errorf("attention = %s", got)
	}
}

func TestUplinkStillSlowOrLossyIsAWarning(t *testing.T) {
	in := Input{Uplinks: Uplinks{
		List: []Uplink{{Name: "a", Online: true, Slow: true}, {Name: "b", Online: true, Lossy: true}, {Name: "c", Online: true, Slow: true, Lossy: true}, {Name: "d", Online: true}},
		Events: []UplinkEvent{
			{Gateway: "b", Kind: EvLossy, At: at(1, 0)}, {Gateway: "b", Kind: EvLossy, At: at(2, 0)}, {Gateway: "d", Kind: EvSlow, At: at(3, 0)},
		},
	}}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	u := section(t, r, SecUplinks)
	wantLine(t, u, "gateway a is slow now")
	wantLine(t, u, "gateway b is losing packets now, and lost packets 2 times in the window")
	wantLine(t, u, "gateway c is slow now")
	wantLine(t, u, "gateway c is losing packets now")
	wantLine(t, u, "gateway d was slow 1 time")
	for _, it := range u.Items {
		want := LevelWarn
		if strings.HasPrefix(it.Text, "gateway d") || it.Level == LevelOK {
			want = it.Level
		}
		if strings.Contains(it.Text, " now") && it.Level != want {
			t.Errorf("%q is %s", it.Text, it.Level)
		}
	}
	if len(r.Attention) != 4 {
		t.Errorf("attention = %v", r.Attention)
	}
	if it, ok := find(r, "uplinks.5"); !ok || it.Level != LevelInfo || it.Text != "gateway d was slow 1 time" {
		t.Errorf("an ended episode: %+v", it)
	}
	// A slow gateway is not "up with no changes".
	for _, it := range u.Items {
		if strings.Contains(it.Text, "up with no changes") {
			t.Errorf("a quiet line counts a slow gateway: %s", it.Text)
		}
	}
}

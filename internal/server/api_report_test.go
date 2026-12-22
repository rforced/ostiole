package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/backup"
	"ostiole/internal/cron"
	"ostiole/internal/gateway"
	"ostiole/internal/logring"
	"ostiole/internal/model"
	"ostiole/internal/notify"
	"ostiole/internal/policy"
	"ostiole/internal/report"
	"ostiole/internal/services"
	"ostiole/internal/wafevent"
	"ostiole/internal/waflog"
)

// reportHarness is a server with a configuration applied that sends notices
// by mail into a box, the assistant set up against the fake endpoint with the
// report switch off, and the daemon's log in a buffer.
type reportHarness struct {
	*aiHarness
	box      *outbox
	notifier *notify.Notifier
	holder   *Reports
	log      *safeBuffer
	runner   *cron.Runner
	// ran has what each run of the daily report's cron answered.
	ran chan runResult
}

// runResult is what one run of the cron's action answered.
type runResult struct {
	line string
	err  error
}

// runsTheReport is the cron's executor: the holder's action, with its answer
// copied where a test can read it.
type runsTheReport struct {
	holder *Reports
	ran    chan runResult
}

func (e runsTheReport) Run(ctx context.Context, _ model.Cron) (string, error) {
	line, err := e.holder.Run(ctx)
	e.ran <- runResult{line, err}
	return line, err
}

// reportTime is the daily report's time in the harness's configuration.
const reportTime = "07:30"

func newReportHarness(t *testing.T, edit ...func(*Deps)) *reportHarness {
	t.Helper()
	var buf safeBuffer
	box := &outbox{}
	holder := NewReports()
	n := &notify.Notifier{Sender: box, Gather: time.Millisecond, Retries: []time.Duration{}}
	ran := make(chan runResult, 16)
	var runner *cron.Runner
	h := newAIHarness(t, append([]func(*Deps){func(d *Deps) {
		d.Notify = n
		d.Reports = holder
		runner = cron.NewRunner(d.Engine.Effective, runsTheReport{holder, ran}, slog.New(slog.DiscardHandler), "")
		d.Crons = runner
		d.AI.Log = slog.New(slog.NewTextHandler(&buf, nil))
		d.AI.reportTimeout = 5 * time.Second
		n.Config = d.Engine.Effective
	}}, edit...)...)
	go n.Run(t.Context())
	cfg := notifying()
	cfg.Notifications.Report = model.NotifyReport{Enabled: true, Time: reportTime}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, h.srv), Config: (*draftConfig)(cfg)}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	if err := h.settings.Set(h.ready()); err != nil {
		t.Fatal(err)
	}
	return &reportHarness{aiHarness: h, box: box, notifier: n, holder: holder, log: &buf, runner: runner, ran: ran}
}

// summarising turns the report switch on.
func (h *reportHarness) summarising(t *testing.T) {
	t.Helper()
	s := h.ready()
	s.Report = true
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
}

func (h *reportHarness) build(t *testing.T, window string) report.Report {
	t.Helper()
	var body any
	if window != "" {
		body = reportRequest{Window: window}
	}
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/reports", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("build: %d %s", resp.StatusCode, raw)
	}
	var rep report.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

func (h *reportHarness) list(t *testing.T) []reportEntry {
	t.Helper()
	resp, raw := do(t, h.srv, http.MethodGet, "/api/v1/reports", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %d %s", resp.StatusCode, raw)
	}
	var out []reportEntry
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Every role reads and builds; an operator's and an administrator's report is
// kept and a viewer's is only returned; only an administrator is told who
// asked.
func TestReportRoutesByRole(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	viewer := mintToken(t, h.srv, "look", string(auth.RoleViewer))
	operator := mintToken(t, h.srv, "hand", string(auth.RoleOperator))

	asViewer := func(method, path string) (*http.Response, []byte) { return withToken(t, h.srv, method, path, viewer) }
	asOperator := func(method, path string) (*http.Response, []byte) { return withToken(t, h.srv, method, path, operator) }
	decode := func(raw []byte) report.Report {
		var rep report.Report
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		return rep
	}

	resp, raw := asViewer(http.MethodPost, "/api/v1/reports")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a viewer's build: %d %s", resp.StatusCode, raw)
	}
	seen := decode(raw)
	if seen.By != "" || seen.Trigger != report.Manual || seen.Title == "" || len(seen.Sections) == 0 {
		t.Errorf("a viewer's report = %+v", seen)
	}
	if resp, _ := asViewer(http.MethodGet, "/api/v1/reports/"+seen.ID); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a viewer's report was kept: %d", resp.StatusCode)
	}
	if n := len(h.list(t)); n != 0 {
		t.Errorf("%d reports kept after a viewer's", n)
	}

	resp, raw = asOperator(http.MethodPost, "/api/v1/reports")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("an operator's build: %d %s", resp.StatusCode, raw)
	}
	mine := decode(raw)
	if mine.By != "" {
		t.Errorf("an operator is told who asked: %q", mine.By)
	}
	adminOwn := h.build(t, "7d")
	if adminOwn.By != "admin" || adminOwn.Window != "7 days" {
		t.Errorf("an administrator's report = by %q window %q", adminOwn.By, adminOwn.Window)
	}
	for who, get := range map[string]func(string, string) (*http.Response, []byte){"viewer": asViewer, "operator": asOperator} {
		resp, raw := get(http.MethodGet, "/api/v1/reports/"+mine.ID)
		if resp.StatusCode != http.StatusOK || decode(raw).By != "" || strings.Contains(string(raw), `"by"`) {
			t.Errorf("a %s reads a kept report: %d %s", who, resp.StatusCode, raw)
		}
	}
	resp, raw = do(t, h.srv, http.MethodGet, "/api/v1/reports/"+mine.ID, nil)
	if resp.StatusCode != http.StatusOK || decode(raw).By != "hand" {
		t.Errorf("an administrator reads the author: %d %s", resp.StatusCode, raw)
	}
	listed := h.list(t)
	if len(listed) != 2 || listed[0].ID != adminOwn.ID || listed[1].ID != mine.ID || listed[0].Summarised || listed[0].Trigger != report.Manual {
		t.Errorf("list = %+v", listed)
	}
	if resp, raw := asViewer(http.MethodGet, "/api/v1/reports"); resp.StatusCode != http.StatusOK || strings.Contains(string(raw), `"by"`) {
		t.Errorf("a viewer's list: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := do(t, h.srv, http.MethodGet, "/api/v1/reports/0000000000000000", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown report: %d", resp.StatusCode)
	}
	if resp, _ := do(t, h.srv, http.MethodPost, "/api/v1/reports", reportRequest{Window: "30d"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a window of 30d: %d", resp.StatusCode)
	}
}

// Building is limited in a bucket of its own, and the rule assistant's is
// untouched.
func TestReportBuildIsLimited(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	for i := range 10 {
		if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/reports", nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("build %d: %d %s", i+1, resp.StatusCode, raw)
		}
	}
	resp, _ := do(t, h.srv, http.MethodPost, "/api/v1/reports", nil)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Errorf("the 11th build in a minute: %d", resp.StatusCode)
	}
	if err := h.api.limits.take("ask", "user:admin"); err != nil {
		t.Errorf("the ask bucket after the builds: %v", err)
	}
}

// A kept report holds addresses and names from the logs, so both Clears of a
// log it reads take it.
func TestClearingLogsTakesTheKeptReports(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/api/v1/proxy/events", "/api/v1/system/logs"} {
		h := newReportHarness(t, func(d *Deps) { d.WAFLog = waflog.New() })
		h.build(t, "")
		if len(h.list(t)) != 1 {
			t.Fatalf("%s: no report kept", path)
		}
		if resp, raw := do(t, h.srv, http.MethodDelete, path, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("clear %s: %d %s", path, resp.StatusCode, raw)
		}
		if n := len(h.list(t)); n != 0 {
			t.Errorf("%s: %d reports kept after the Clear", path, n)
		}
	}
	h := newReportHarness(t, func(d *Deps) { d.DevicesSeen = NewDevicesSeen(nil, nil) })
	h.build(t, "")
	if resp, raw := do(t, h.srv, http.MethodDelete, "/api/v1/system/logs", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("clear every log: %d %s", resp.StatusCode, raw)
	}
	if n := len(h.list(t)); n != 0 {
		t.Errorf("%d reports kept after the devices-seen Clear", n)
	}
}

// panicRuns is a cron runner that fails the way a broken source would.
type panicRuns struct{}

func (panicRuns) Statuses() []cron.Status { panic("a source broke") }
func (panicRuns) RunNow(context.Context, string, func(model.Cron) error) error {
	return nil
}

// A source that panics leaves its section saying so, and the rest stands.
func TestReportSourceFailureLeavesTheRest(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t, func(d *Deps) { d.Crons = panicRuns{} })
	rep := h.build(t, "")
	var backups, warnings *report.Section
	for i := range rep.Sections {
		switch rep.Sections[i].ID {
		case report.SecBackups:
			backups = &rep.Sections[i]
		case report.SecWarnings:
			warnings = &rep.Sections[i]
		}
	}
	if backups == nil || len(backups.Items) != 1 || backups.Items[0].Text == "" || strings.Contains(backups.Items[0].Text, "broke") {
		t.Errorf("backups = %+v, want one line that says it could not be read", backups)
	}
	if warnings == nil || len(warnings.Items) == 0 {
		t.Errorf("warnings = %+v, want the rest of the report", warnings)
	}
}

// The backups section is the time of the last copy and what the crons did,
// never the bucket's key or the configuration's digest.
func TestReportBackupsHoldNoKeyOrDigest(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	last, err := json.Marshal(backup.Last{Sum: "digest-of-the-configuration", Key: "bucket/key-of-the-copy.age", At: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.api.engine.Store().WriteState(backup.LastFile, last); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	cfg.Backup.Remote.Enabled = true
	var in report.Input
	h.api.reportBackups(cfg, &in)
	if in.Backups.Remote.LastSuccess.IsZero() || !in.Backups.Remote.Enabled {
		t.Fatalf("backups = %+v, want the time", in.Backups)
	}
	to := time.Now()
	rep := report.Build(in, to.Add(-24*time.Hour), to)
	raw, _ := json.Marshal(rep)
	for _, secret := range []string{"digest-of-the-configuration", "key-of-the-copy"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the report holds %q", secret)
		}
	}
}

// The devices are the ones first seen in the window, named by the lease they
// hold, with the zone of its interface. The same MAC on another interface is
// another device, and a lease is grouped with the sighting of its own interface.
func TestReportDevices(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	leases := filepath.Join(dir, "leases")
	file := "1893456000 00:00:5e:00:53:01 192.0.2.20 laptop-of-sam *\n" +
		"1893456000 00:00:5e:00:53:02 198.51.100.30 guest-phone *\n" +
		"1893456000 00:00:5e:00:53:01 198.51.100.31 other-laptop *\n"
	if err := os.WriteFile(leases, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name: "eth2", Zone: "guest", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"},
	})
	cfg.Services.DHCP = model.DHCPService{Enabled: true, Servers: []model.DHCPServer{{Interface: "eth1", Enabled: true}, {Interface: "eth2", Enabled: true}}}

	start := seenDay
	now := start
	seen := newSeen(&now)
	at := func(ip, mac string) services.Lease { return services.Lease{MAC: mac, IP: ip, Family: 4} }
	home := []services.Lease{at("192.0.2.9", "00:00:5e:00:53:09")}
	seen.observe(leaseDeviceKeys(cfg, home, nil), now, keepWeek)
	now = now.Add(time.Hour)
	later := append(slices.Clone(home), at("192.0.2.20", "00:00:5e:00:53:01"), at("198.51.100.30", "00:00:5e:00:53:02"), at("198.51.100.31", "00:00:5e:00:53:01"))
	seen.observe(leaseDeviceKeys(cfg, later, nil), now, keepWeek)

	a := &api{seen: seen, services: &services.Dnsmasq{Leases: leases}}
	var in report.Input
	if err := a.reportDevices(cfg, &in, now.Add(-2*time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	d := in.Devices
	if !d.Present || len(d.List) != 3 || !d.Since.Equal(start) {
		t.Fatalf("devices = %+v", d)
	}
	byName := map[string]report.Device{}
	for _, dv := range d.List {
		byName[dv.Name] = dv
	}
	sam, other, phone := byName["laptop-of-sam"], byName["other-laptop"], byName["guest-phone"]
	if sam.MAC != "00:00:5e:00:53:01" || sam.Zone != "lan" || !sam.First.Equal(now) ||
		len(sam.Addrs) != 1 || sam.Addrs[0] != netip.MustParseAddr("192.0.2.20") {
		t.Errorf("a device on the LAN = %+v", sam)
	}
	if other.MAC != "00:00:5e:00:53:01" || other.Zone != "guest" || len(other.Addrs) != 1 || other.Addrs[0] != netip.MustParseAddr("198.51.100.31") {
		t.Errorf("the same MAC on another interface = %+v", other)
	}
	if phone.MAC != "00:00:5e:00:53:02" || phone.Zone != "guest" {
		t.Errorf("a guest = %+v", phone)
	}
	// A device whose lease is gone is listed by its key and its interface's zone.
	if err := os.WriteFile(leases, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	in = report.Input{}
	if err := a.reportDevices(cfg, &in, now.Add(-2*time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := in.Devices.List; len(got) != 3 || got[0].Name != "" || got[0].MAC == "" || got[0].Zone == "" {
		t.Errorf("devices whose leases are gone = %+v", got)
	}
	cfg.Services.DHCP.Enabled = false
	in = report.Input{}
	if err := a.reportDevices(cfg, &in, now.Add(-time.Hour), now); err != nil || in.Devices.Present {
		t.Errorf("without DHCP: %+v (%v)", in.Devices, err)
	}
}

// The WAF totals come from the tally and the clients and rules from the log
// over the same stretch: a rule counts once a request, clients are the top
// three, and a scheduled day counts whole hours.
func TestReportWAF(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	add := func(h, m int, verdict, site, client string, rules ...int) {
		ev := wafEvent(verdict, site, client)
		ev.Rules = nil
		for _, id := range rules {
			ev.Rules = append(ev.Rules, wafevent.Hit{ID: id})
		}
		log.Add(wafTime(h, m), ev)
	}
	// The two hours before the day.
	add(5, 10, wafevent.VerdictBlocked, "shop", "198.51.100.1")
	add(6, 30, wafevent.VerdictBlocked, "shop", "198.51.100.1")
	// This day: 07:00 to 09:00.
	add(7, 10, wafevent.VerdictBlocked, "shop", "198.51.100.1", 941100, 941100, 949110)
	add(7, 20, wafevent.VerdictBlocked, "shop", "198.51.100.1", 941100)
	add(7, 30, wafevent.VerdictBlocked, "", "198.51.100.2", 949110)
	add(7, 40, wafevent.VerdictBlocked, "wiki", "198.51.100.3")
	add(7, 50, wafevent.VerdictBlocked, "wiki", "198.51.100.4")
	add(7, 55, wafevent.VerdictWouldBlock, "wiki", "198.51.100.5", 941100)
	add(8, 40, wafevent.VerdictBlocked, "shop", "198.51.100.1")
	now := wafTime(9, 30)
	cfg := wafNoticeConfig()
	a := &api{waf: tallyAt(log, &now), waflog: log}

	var in report.Input
	a.reportWAF(cfg, &in, wafTime(7, 0), wafTime(9, 0), true)
	w := in.WAF
	if !w.Present || w.Blocked != 6 || w.WouldBlock != 1 || w.Capped {
		t.Fatalf("WAF = %+v", w)
	}
	if len(w.Sites) != 3 || w.Sites[0].Site != "shop" || w.Sites[0].Blocked != 3 || w.Sites[1].Site != "wiki" || w.Sites[2].Site != "" {
		t.Errorf("sites = %+v", w.Sites)
	}
	if len(w.Clients) != 3 || w.Clients[0].Addr != "198.51.100.1" || w.Clients[0].Count != 3 || w.ClientsTotal != 4 {
		t.Errorf("clients = %+v of %d", w.Clients, w.ClientsTotal)
	}
	if len(w.Rules) != 2 || w.Rules[0].ID != 941100 || w.Rules[0].Count != 2 || w.Rules[1].ID != 949110 || w.Rules[1].Count != 2 {
		t.Errorf("rules = %+v, want each counted once a request", w.Rules)
	}
	if !w.HasBefore || w.BlockedBefore != 2 {
		t.Errorf("before = %v %d, want the two hours before the day", w.HasBefore, w.BlockedBefore)
	}
	// The same day asked for by hand keeps the open hour and a window that ends
	// at 09:40 counts hour 9 too.
	add(9, 35, wafevent.VerdictBlocked, "shop", "198.51.100.1")
	now = wafTime(9, 40)
	in = report.Input{}
	a.reportWAF(cfg, &in, wafTime(7, 30), now, false)
	if w := in.WAF; w.Blocked != 7 || !w.TallySince.Equal(wafTime(7, 0)) {
		t.Errorf("a window from 07:30 = %d since %v, want the hours from 07:00", w.Blocked, w.TallySince)
	}
	// No site inspected, no section.
	cfg.Services.Proxy.Sites[0].WAF = ""
	in = report.Input{}
	a.reportWAF(cfg, &in, wafTime(7, 0), wafTime(9, 0), true)
	if in.WAF.Present {
		t.Error("a WAF section with no site inspected")
	}
}

type fixedGateways []gateway.Status

func (f fixedGateways) Statuses() []gateway.Status { return f }

func (fixedGateways) PolicyHops(*model.Config) map[string]policy.Hop { return nil }

// The uplinks are the gateways as they are and the events the monitor noted,
// only the kinds a report reads; the events begin where the memory of them does.
func TestReportUplinks(t *testing.T) {
	t.Parallel()
	hist := gateway.NewHistory()
	began := time.Now().Add(-time.Hour)
	at := began.Add(10 * time.Minute)
	hist.Note(gateway.Event{Gateway: "wan", Kind: gateway.EventDown})
	hist.Note(gateway.Event{Gateway: "wan", Kind: gateway.EventUp, For: 90})
	hist.Note(gateway.Event{Gateway: "wan", Kind: gateway.EventDemoted})
	hist.Note(gateway.Event{Gateway: "wan", Kind: gateway.EventSlowEnd})
	hist.Note(gateway.Event{Gateway: "wan", Kind: gateway.EventFamilyDown, Family: "ipv6"})
	// Slow and lossy are noted per family, each with its own stamp, and two
	// families in one pass are one crossing, even across a minute's edge.
	hist.Note(gateway.Event{Gateway: "wan", Kind: gateway.EventSlow, Family: "IPv4"})
	hist.Note(gateway.Event{Gateway: "wan", Kind: gateway.EventSlow, Family: "IPv6"})
	hist.Note(gateway.Event{Gateway: "wan", Kind: gateway.EventLossy, Family: "IPv4"})
	edge := began.Add(20 * time.Minute).Truncate(time.Minute)
	hist.Note(gateway.Event{Stamp: logring.Stamp{Time: edge.Add(-2 * time.Millisecond)}, Gateway: "lte", Kind: gateway.EventLossy, Family: "IPv4"})
	hist.Note(gateway.Event{Stamp: logring.Stamp{Time: edge.Add(3 * time.Millisecond)}, Gateway: "lte", Kind: gateway.EventLossy, Family: "IPv6"})
	// A later crossing is its own, and one family twice is two crossings.
	later := edge.Add(time.Hour)
	hist.Note(gateway.Event{Stamp: logring.Stamp{Time: later}, Gateway: "wan", Kind: gateway.EventSlow, Family: "IPv4"})
	hist.Note(gateway.Event{Stamp: logring.Stamp{Time: later.Add(time.Millisecond)}, Gateway: "wan", Kind: gateway.EventSlow, Family: "IPv4"})
	a := &api{gatewayHistory: hist, began: began, gateways: fixedGateways{
		{Name: "wan", Online: true, Since: at, Slow: []gateway.Over{{Family: "IPv4"}}}, {Name: "lte", Unknown: true},
	}}
	var in report.Input
	a.reportUplinks(&in)
	if len(in.Uplinks.List) != 2 || !in.Uplinks.List[0].Online || !in.Uplinks.List[1].Unknown {
		t.Errorf("gateways = %+v", in.Uplinks.List)
	}
	got := map[string]time.Duration{}
	for _, e := range in.Uplinks.Events {
		got[e.Kind] += e.For
	}
	kinds := map[string]int{}
	for _, e := range in.Uplinks.Events {
		kinds[e.Kind]++
	}
	if len(in.Uplinks.Events) != 8 || got[report.EvDown] != 0 || got[report.EvUp] != 90*time.Second || got[report.EvDemoted] != 0 ||
		kinds[report.EvSlow] != 3 || kinds[report.EvLossy] != 2 {
		t.Errorf("events = %+v", in.Uplinks.Events)
	}
	if !in.Uplinks.List[0].Slow || in.Uplinks.List[0].Lossy || in.Uplinks.List[1].Slow {
		t.Errorf("slow and lossy now = %+v", in.Uplinks.List)
	}
	if !in.Uplinks.Since.Equal(began) && !in.Uplinks.Since.After(began) {
		t.Errorf("since %v, want the start of the daemon's memory %v", in.Uplinks.Since, began)
	}
}

// A default route moved in both families in one pass is one move, and an
// event stored before routes moved per family still counts.
func TestReportUplinksCountsADualStackMoveOnce(t *testing.T) {
	t.Parallel()
	hist := gateway.NewHistory()
	at := time.Now().Add(-time.Minute)
	hist.Note(gateway.Event{Gateway: "old", Kind: gateway.EventDemoted})
	hist.Note(gateway.Event{Stamp: logring.Stamp{Time: at}, Gateway: "wan", Kind: gateway.EventDemoted, Family: gateway.FamilyIPv4})
	hist.Note(gateway.Event{Stamp: logring.Stamp{Time: at.Add(time.Millisecond)}, Gateway: "wan", Kind: gateway.EventDemoted, Family: gateway.FamilyIPv6})
	hist.Note(gateway.Event{Stamp: logring.Stamp{Time: at.Add(time.Second)}, Gateway: "wan", Kind: gateway.EventRestored, Family: gateway.FamilyIPv6})
	a := &api{gatewayHistory: hist, began: at.Add(-time.Hour), gateways: fixedGateways{{Name: "wan", Online: true}}}
	var in report.Input
	a.reportUplinks(&in)
	kinds := map[string]int{}
	for _, e := range in.Uplinks.Events {
		kinds[e.Gateway+" "+e.Kind]++
	}
	want := map[string]int{"old " + report.EvDemoted: 1, "wan " + report.EvDemoted: 1, "wan " + report.EvRestored: 1}
	if !maps.Equal(kinds, want) {
		t.Errorf("events = %v, want %v", kinds, want)
	}
}

func TestReportUplinksCarriesQuietNever(t *testing.T) {
	t.Parallel()
	a := &api{gateways: fixedGateways{
		{Name: "wan", NeverAnswered: true, QuietNever: true},
		{Name: "vpn", Tunnel: true, NeverAnswered: true, QuietNever: false},
	}}
	var in report.Input
	a.reportUplinks(&in)
	if len(in.Uplinks.List) != 2 || !in.Uplinks.List[0].Quiet || in.Uplinks.List[1].Quiet {
		t.Errorf("uplinks = %+v, want wan Quiet=true and vpn Quiet=false", in.Uplinks.List)
	}
}

// A report asked for off the hour counts whole hours, from the one that holds
// its start to the open one, says where it starts, and compares with as many
// whole hours just before.
func TestReportWAFOnDemandReadsWholeHours(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	add := func(day, h, m int, site string) {
		log.Add(wafTime(24*day+h, m), wafEvent(wafevent.VerdictBlocked, site, "198.51.100.1"))
	}
	add(0, 12, 50, "shop") // before the 25 hours before
	add(0, 14, 20, "shop")
	add(0, 14, 50, "shop")
	add(0, 20, 0, "shop")
	add(1, 14, 30, "shop") // in the hour that holds the start
	add(1, 14, 40, "shop")
	add(1, 20, 0, "wiki")
	add(2, 14, 30, "shop")
	now := wafTime(48+14, 37)
	cfg := wafNoticeConfig()
	a := &api{waf: tallyAt(log, &now), waflog: log}
	var in report.Input
	a.reportWAF(cfg, &in, now.Add(-24*time.Hour), now, false)
	w := in.WAF
	if want := wafTime(24+14, 0); w.Blocked != 4 || !w.TallySince.Equal(want) || w.Capped {
		t.Errorf("window = %d since %v capped %v, want 4 from %v", w.Blocked, w.TallySince, w.Capped, want)
	}
	if !w.HasBefore || w.BlockedBefore != 3 {
		t.Errorf("before = %v %d, want the three in the 25 hours before it", w.HasBefore, w.BlockedBefore)
	}
	if len(w.Clients) != 1 || w.Clients[0].Count != 4 {
		t.Errorf("clients = %+v, want the same four", w.Clients)
	}
}

// After a Clear the counts are named from its moment, the log reads as whole
// from there and says nothing of its own, and the clients and rules come from
// what the tally holds.
func TestReportWAFAfterAClear(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	log.Add(wafTime(8, 10), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.9"))
	now := wafTime(8, 20)
	a := &api{waf: tallyAt(log, &now), waflog: log}
	a.waf.feed()
	a.clearWAF()
	now = wafTime(11, 45)
	log.Add(wafTime(11, 40), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.1"))
	var in report.Input
	a.reportWAF(wafNoticeConfig(), &in, now.Add(-24*time.Hour), now, false)
	w := in.WAF
	if w.Blocked != 1 || !w.TallySince.Equal(wafTime(8, 20)) || w.Capped || !w.LogSince.IsZero() {
		t.Errorf("WAF = %+v, want one from 08:20 and the log's own line unset", w)
	}
	if len(w.Clients) != 1 || w.Clients[0].Addr != "198.51.100.1" {
		t.Errorf("clients = %+v", w.Clients)
	}
}

// Clients and rules are counted from what the tally had read, so an event that
// lands between the two reads is in neither, and a window with nothing blocked
// lists none.
func TestReportWAFLogHoldsToWhatTheTallyRead(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(8, 30)
	a := &api{waf: tallyAt(log, &now), waflog: log}
	log.Add(wafTime(8, 10), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.1"))
	w := a.waf.window(wafTime(8, 0), wafTime(9, 0))
	log.Add(wafTime(8, 20), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.2"))
	var out report.WAF
	a.reportWAFLog(&out, w.Since, wafTime(9, 0), w)
	if len(out.Clients) != 1 || out.Clients[0].Addr != "198.51.100.1" || out.ClientsTotal != 1 {
		t.Errorf("clients = %+v of %d, want only the one the tally read", out.Clients, out.ClientsTotal)
	}

	// A tally that has not read the log yet counts nothing, and the log's
	// clients are not listed under a count of none.
	unread := eventsLog()
	unread.Add(wafTime(8, 20), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.3"))
	now = wafTime(8, 30)
	b := &api{waf: tallyAt(unread, &now), waflog: unread}
	b.waf.ready = make(chan struct{})
	var in report.Input
	b.reportWAF(wafNoticeConfig(), &in, wafTime(8, 0), now, false)
	if in.WAF.Blocked != 0 || len(in.WAF.Clients) != 0 || len(in.WAF.Rules) != 0 {
		t.Errorf("before the read-back = %+v", in.WAF)
	}
}

// The window before is as long as this one to the nearest hour: a quarter of
// an open hour does not add an hour to it, and three quarters does.
func TestReportWAFBeforeIsOfALength(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		minute, before int
	}{{20, 24}, {45, 25}} {
		log := eventsLog()
		for h := range 24 * 4 {
			log.Add(wafTime(h, 30), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.1"))
		}
		now := wafTime(72+8, tc.minute)
		a := &api{waf: tallyAt(log, &now), waflog: log}
		var in report.Input
		a.reportWAF(wafNoticeConfig(), &in, now.Add(-24*time.Hour), now, false)
		if !in.WAF.HasBefore || in.WAF.BlockedBefore != tc.before {
			t.Errorf("at 08:%02d: before = %v %d, want %d hours of it", tc.minute, in.WAF.HasBefore, in.WAF.BlockedBefore, tc.before)
		}
	}
}

// Two families of a gateway are one crossing only when they are within a few
// seconds of each other in time, not when the clock stepped back between them.
func TestReportUplinksKeepsCrossingsApartAfterAClockStep(t *testing.T) {
	t.Parallel()
	hist := gateway.NewHistory()
	at := time.Now().Add(-3 * time.Hour)
	hist.Note(gateway.Event{Stamp: logring.Stamp{Time: at}, Gateway: "wan", Kind: gateway.EventSlow, Family: "IPv4"})
	hist.Note(gateway.Event{Stamp: logring.Stamp{Time: at.Add(-30 * time.Minute)}, Gateway: "wan", Kind: gateway.EventSlow, Family: "IPv6"})
	a := &api{gatewayHistory: hist, began: at.Add(-time.Hour), gateways: fixedGateways{{Name: "wan", Online: true}}}
	var in report.Input
	a.reportUplinks(&in)
	if len(in.Uplinks.Events) != 2 {
		t.Errorf("events = %+v, want two crossings", in.Uplinks.Events)
	}
}

// A scheduled day that ends in an hour the tally began in counts no hour: the
// line is named from the end of the report, and nothing is claimed of the
// stretch between.
func TestReportWAFDailyRunBeforeTheTallyHasAnHour(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(7, 30)
	tally := tallyAt(log, &now)
	clearTally(tally, log, wafTime(7, 10))
	log.Add(wafTime(7, 20), wafEvent(wafevent.VerdictBlocked, "shop", "198.51.100.1"))
	a := &api{waf: tally, waflog: log}
	var in report.Input
	a.reportWAF(wafNoticeConfig(), &in, now.Add(-24*time.Hour), now, true)
	w := in.WAF
	if !w.Present || w.Blocked != 0 || !w.TallySince.Equal(now) || len(w.Clients) != 0 {
		t.Errorf("WAF = %+v, want no hours counted and the count named from %v", w, now)
	}
}

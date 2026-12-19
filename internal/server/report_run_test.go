package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/auth"
	"ostiole/internal/cron"
	"ostiole/internal/model"
	"ostiole/internal/notify"
	"ostiole/internal/report"
	"ostiole/internal/timezone"
	"ostiole/internal/waflog"
)

// A run's bound leaves room for the sources and then the summary's own
// deadline at every effort and mode.
func TestReportRunBoundFitsTheSummary(t *testing.T) {
	t.Parallel()
	var d AIDeps
	for _, effort := range []endpoint.Effort{"", endpoint.EffortDefault, endpoint.EffortLow, endpoint.EffortMedium, endpoint.EffortHigh} {
		for _, mode := range []endpoint.Mode{"", endpoint.ModeSchemaEffort, endpoint.ModeSchemaCompletionEffort, endpoint.ModeSchema, endpoint.ModeObject, endpoint.ModePrompt} {
			deadline, ok := d.deadlineFor("report", effort, mode)
			if !ok || reportSourcesTimeout+deadline >= reportRunTimeout {
				t.Errorf("effort %q mode %q: sources %v + summary %v do not fit in %v", effort, mode, reportSourcesTimeout, deadline, reportRunTimeout)
			}
		}
	}
}

// The holder answers before a server is attached, and a server may attach
// while a run is going, which the race detector watches.
func TestReportsHolderBeforeTheServer(t *testing.T) {
	t.Parallel()
	holder := NewReports()
	if _, err := holder.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "still starting") {
		t.Fatalf("before the server: %v", err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _, _ = holder.Run(t.Context()) })
	}
	h := newAIHarness(t, func(d *Deps) { d.Reports = holder })
	wg.Wait()
	if holder.api.Load() != h.api {
		t.Error("the server did not attach itself")
	}
}

// waitRun reads the next answer of the cron's action.
func (h *reportHarness) waitRun(t *testing.T) runResult {
	t.Helper()
	select {
	case r := <-h.ran:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the cron's action did not run")
		return runResult{}
	}
}

// waitMail waits until n messages have been delivered.
func (h *reportHarness) waitMail(t *testing.T, n int) []notify.Message {
	t.Helper()
	var got []notify.Message
	waitUntil(t, func() bool {
		h.box.mu.Lock()
		defer h.box.mu.Unlock()
		got = append([]notify.Message(nil), h.box.sent...)
		return len(got) >= n
	})
	return got
}

func (h *reportHarness) sentCount() int {
	h.box.mu.Lock()
	defer h.box.mu.Unlock()
	return len(h.box.sent)
}

// scheduledAt is the minute the harness's cron is due, on day, in the router's zone.
func scheduledAt(t *testing.T, day time.Time) time.Time {
	t.Helper()
	at, err := time.Parse("15:04", reportTime)
	if err != nil {
		t.Fatal(err)
	}
	return time.Date(day.Year(), day.Month(), day.Day(), at.Hour(), at.Minute(), 0, 0, time.UTC)
}

// recentDay is midnight UTC the given number of days ago. The report list
// prunes by the real clock, so a fixed date would age out of it.
func recentDay(days int) time.Time {
	return time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -days)
}

// The scheduled run builds the report, keeps it and queues it as a notice; a
// second run on the same local date within 20 hours is skipped and leaves the
// first one's line on the Crons page, a clock set back does not make it send
// again, and the next date does.
func TestScheduledReportOncePerDate(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	clock := recentDay(2).Add(7*time.Hour + 30*time.Minute + 5*time.Second)
	h.holder.clock = func() time.Time { return clock }
	tick := func() runResult {
		h.runner.Tick(t.Context(), scheduledAt(t, clock))
		return h.waitRun(t)
	}

	first := tick()
	if first.err != nil || first.line != "queued, plain" {
		t.Fatalf("the first run: %+v", first)
	}
	mail := h.waitMail(t, 1)
	if len(mail[0].Events) != 1 || mail[0].Events[0].Kind != notify.KindReport || !strings.HasPrefix(mail[0].Events[0].Title, "Daily report: ") {
		t.Fatalf("mail = %+v", mail[0].Events)
	}
	kept := h.list(t)
	if len(kept) != 1 || kept[0].Trigger != report.Daily {
		t.Fatalf("kept = %+v", kept)
	}
	text := mail[0].TextFor(notify.ClassLong)
	if !strings.HasSuffix(strings.TrimSpace(text), "Full report: Dashboard › Status report") {
		t.Errorf("the notice does not end with its closing line: %q", text)
	}
	status := func() string {
		for _, st := range h.runner.Statuses() {
			if st.ID == model.CronIDStatusReport {
				return st.LastOutput + "|" + st.LastError
			}
		}
		return ""
	}
	if got := status(); got != "queued, plain|" {
		t.Errorf("the Crons page says %q", got)
	}

	clock = clock.Add(time.Hour)
	if r := tick(); !errors.Is(r.err, cron.ErrSkipped) {
		t.Errorf("a second run the same date: %+v, want skipped", r)
	}
	clock = clock.Add(-3 * time.Hour)
	if r := tick(); !errors.Is(r.err, cron.ErrSkipped) {
		t.Errorf("a run after the clock was set back: %+v, want skipped", r)
	}
	if got := status(); got != "queued, plain|" {
		t.Errorf("a skipped run changed the Crons page to %q", got)
	}
	if n := h.sentCount(); n != 1 {
		t.Errorf("%d messages after the skips", n)
	}

	clock = clock.Add(30 * time.Hour)
	if r := tick(); r.err != nil || !strings.HasPrefix(r.line, "queued") {
		t.Errorf("the next date: %+v", r)
	}
	h.waitMail(t, 2)
}

// A clock that booted in the future leaves a mark with another date than the
// right time has, which does not block the next run.
func TestScheduledReportAfterAClockInTheFuture(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	clock := time.Date(2026, 12, 14, 7, 30, 0, 0, time.UTC)
	h.holder.clock = func() time.Time { return clock }
	h.runner.Tick(t.Context(), scheduledAt(t, clock))
	if r := h.waitRun(t); r.err != nil {
		t.Fatal(r.err)
	}
	clock = time.Date(2026, 12, 11, 7, 30, 0, 0, time.UTC)
	h.runner.Tick(t.Context(), scheduledAt(t, clock))
	if r := h.waitRun(t); r.err != nil || !strings.HasPrefix(r.line, "queued") {
		t.Errorf("after the clock was set right: %+v", r)
	}
}

// Run now is for an administrator, neither skipped nor counted, and the
// report it makes names who pressed it.
func TestReportRunNow(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	day := recentDay(1)
	h.holder.clock = func() time.Time { return day.Add(8 * time.Hour) }
	operator := mintToken(t, h.srv, "hand", string(auth.RoleOperator))
	path := "/api/v1/crons/" + model.CronIDStatusReport + "/run"
	if resp, raw := withToken(t, h.srv, http.MethodPost, path, operator); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("an operator's Run now: %d %s", resp.StatusCode, raw)
	}
	if n := h.sentCount(); n != 0 || len(h.ran) != 0 {
		t.Fatalf("a refused Run now sent %d and ran %d", n, len(h.ran))
	}
	for i := range 2 {
		resp, raw := do(t, h.srv, http.MethodPost, path, nil)
		if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), `"error"`) {
			t.Fatalf("Run now %d: %d %s", i+1, resp.StatusCode, raw)
		}
		if r := h.waitRun(t); r.err != nil || r.line != "queued, plain" {
			t.Fatalf("run %d: %+v", i+1, r)
		}
	}
	h.waitMail(t, 2)
	kept := h.list(t)
	if len(kept) != 2 || kept[0].Trigger != report.RunNow {
		t.Errorf("kept = %+v", kept)
	}
	if rep, ok := h.api.reports.Get(kept[0].ID, time.Now(), h.api.memoryKeep()); !ok || rep.By != "admin" {
		t.Errorf("who pressed it = %q", rep.By)
	}
	// It did not count: the scheduled run the same date still goes.
	h.runner.Tick(t.Context(), scheduledAt(t, day))
	if r := h.waitRun(t); r.err != nil || !strings.HasPrefix(r.line, "queued") {
		t.Errorf("the scheduled run after Run now: %+v", r)
	}
}

// A run is not cut short by the request that asked for it, and does nothing
// while the report or every target is off.
func TestReportRunSurvivesItsCallerAndSaysOff(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	line, err := h.holder.Run(ctx)
	if err != nil || line != "queued, plain" {
		t.Fatalf("a run whose caller went away: %q %v", line, err)
	}
	h.waitMail(t, 1)

	cfg := notifying()
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, h.srv), Config: (*draftConfig)(cfg)}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	if line, err := h.holder.Run(t.Context()); err != nil || line != "off" {
		t.Errorf("with the report off: %q %v", line, err)
	}
	if n := h.sentCount(); n != 1 {
		t.Errorf("%d messages", n)
	}
}

// Only an administrator may run the report's cron now, whatever else a
// operator may.
func TestMayRunTheReportCron(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	operator := mintToken(t, h.srv, "hand", string(auth.RoleOperator))
	req, err := http.NewRequest(http.MethodPost, h.srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+operator)
	if err := h.api.mayRunCron(req, model.Cron{ID: model.CronIDStatusReport, Kind: model.CronStatusReport}); !errors.Is(err, errForbidden) {
		t.Errorf("an operator: %v", err)
	}
	if err := h.api.mayRunCron(req, model.Cron{ID: "refresh", Kind: model.CronRefreshAliases}); err != nil {
		t.Errorf("an operator and another cron: %v", err)
	}
}

// The scheduled report carries the day's WAF count, so the 09:00 notice
// yields while it is on, and switching it off later that day sends no late
// count; the count that follows starts where the report's ended.
func TestScheduledReportMarksTheWAFNoticeSent(t *testing.T) {
	t.Parallel()
	log := eventsLog()
	now := wafTime(7, 0)
	n := &wafNoticer{tally: tallyAt(log, &now)}
	cfg := wafNoticeConfig()
	cfg.Notifications.Report.Enabled = true
	n.step(cfg, wafTime(6, 0))
	log.Add(wafTime(6, 30), wafEvent("blocked", "shop", ""))
	now = wafTime(9, 30)
	if e, ok := n.step(cfg, wafTime(9, 10)); ok {
		t.Fatalf("the WAF count went out beside the report: %+v", e)
	}
	// Day two: the report ran at 07:30 and marked the day.
	n.markSent(wafTime(24+7, 30), time.UTC)
	log.Add(wafTime(24+8, 10), wafEvent("blocked", "shop", ""))
	now = wafTime(24+9, 30)
	cfg.Notifications.Report.Enabled = false
	if e, ok := n.step(cfg, wafTime(24+9, 10)); ok {
		t.Fatalf("a late count after the report was switched off: %+v", e)
	}
	// Day three: the count starts where the report's ended, 07:00 of day two.
	now = wafTime(48+9, 30)
	e, ok := n.step(cfg, wafTime(48+9, 10))
	if !ok || !strings.Contains(e.Detail, "Since 2026-12-12 07:00: 1 to shop") {
		t.Errorf("day three: %+v %v", e, ok)
	}
}

// The server builds the WAF notice from its log, so the 09:00 count runs and a
// scheduled report marks its day.
func TestServerWiresTheWAFNotice(t *testing.T) {
	t.Parallel()
	plain := newReportHarness(t)
	if plain.api.waf != nil || plain.api.wafNotice != nil {
		t.Fatal("a WAF tally with no WAF log")
	}
	h := newReportHarness(t, func(d *Deps) { d.WAFLog = waflog.New() })
	if h.api.waf == nil || h.api.wafNotice == nil || h.api.wafNotice.tally != h.api.waf {
		t.Fatalf("waf %v notice %v", h.api.waf, h.api.wafNotice)
	}
	clock := time.Date(2026, 12, 11, 7, 30, 5, 0, time.UTC)
	h.holder.clock = func() time.Time { return clock }
	h.runner.Tick(t.Context(), scheduledAt(t, clock))
	if r := h.waitRun(t); r.err != nil {
		t.Fatal(r.err)
	}
	h.api.wafNotice.mu.Lock()
	defer h.api.wafNotice.mu.Unlock()
	if h.api.wafNotice.sentOn != "2026-12-11" {
		t.Errorf("the scheduled report marked %q", h.api.wafNotice.sentOn)
	}
}

// The note under the time field: a time the zone's clock skips, or has twice,
// on a day in the next year, to the half hour.
func TestTimeCheck(t *testing.T) {
	t.Parallel()
	berlin := timezone.Load("Europe/Berlin")
	lordHowe := timezone.Load("Australia/Lord_Howe")
	for name, tc := range map[string]struct {
		loc               *time.Location
		minute            int
		skipped, repeated string
	}{
		"skipped hour":     {berlin, 2*60 + 30, "2027-03-28", "2027-10-31"},
		"plain time":       {berlin, 12 * 60, "", ""},
		"just before":      {berlin, 1*60 + 59, "", ""},
		"the hour after":   {berlin, 3 * 60, "", ""},
		"UTC":              {time.UTC, 2*60 + 30, "", ""},
		"half hour skip":   {lordHowe, 2*60 + 15, "2027-10-03", ""},
		"half hour repeat": {lordHowe, 1*60 + 45, "", "2027-04-04"},
		"half hour plain":  {lordHowe, 2*60 + 30, "", ""},
	} {
		got := timeCheck(time.Date(2026, 12, 12, 12, 0, 0, 0, tc.loc), tc.loc, tc.minute)
		if got.Skipped != tc.skipped || got.Repeated != tc.repeated {
			t.Errorf("%s: %+v, want skipped %q repeated %q", name, got, tc.skipped, tc.repeated)
		}
	}
}

// A zone that changes its clock at midnight skips or repeats the first or the
// last minutes of a day, which a scan by day must not miss.
func TestTimeCheckAtMidnight(t *testing.T) {
	t.Parallel()
	now := func(loc *time.Location) time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, loc) }
	beirut := timezone.Load("Asia/Beirut")
	if got := timeCheck(now(beirut), beirut, 30); got.Skipped != "2027-03-28" || got.Repeated != "" {
		t.Errorf("Beirut at 00:30 = %+v, want skipped on 2027-03-28", got)
	}
	if got := timeCheck(now(beirut), beirut, 23*60+30); got.Repeated != "2027-10-30" || got.Skipped != "" {
		t.Errorf("Beirut at 23:30 = %+v, want repeated on 2027-10-30", got)
	}
	santiago := timezone.Load("America/Santiago")
	if got := timeCheck(now(santiago), santiago, 30); got.Skipped != "2027-09-05" {
		t.Errorf("Santiago at 00:30 = %+v, want skipped on 2027-09-05", got)
	}
	if got := timeCheck(now(santiago), santiago, 23*60+30); got.Repeated != "2027-04-03" {
		t.Errorf("Santiago at 23:30 = %+v, want repeated on 2027-04-03", got)
	}
	if got := timeCheck(now(santiago), santiago, 12*60); got.Skipped != "" || got.Repeated != "" {
		t.Errorf("Santiago at noon = %+v", got)
	}
}

// The scan covers 366 days from today's date: a change on the last of them is
// found, and one a day later is not.
func TestTimeCheckScansAYear(t *testing.T) {
	t.Parallel()
	berlin := timezone.Load("Europe/Berlin")
	at := func(month time.Month, day int) time.Time { return time.Date(2026, month, day, 12, 0, 0, 0, berlin) }
	if got := timeCheck(at(10, 31), berlin, 2*60+30); got.Repeated != "2027-10-31" {
		t.Errorf("a change on the last day = %+v", got)
	}
	if got := timeCheck(at(10, 30), berlin, 2*60+30); got.Repeated != "" {
		t.Errorf("a change a day past the scan = %+v", got)
	}
}

func TestTimeCheckRoute(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	cfg := notifying()
	cfg.System.Timezone = "Europe/Berlin"
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, h.srv), Config: (*draftConfig)(cfg)}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	viewer := mintToken(t, h.srv, "look", string(auth.RoleViewer))
	resp, raw := withToken(t, h.srv, http.MethodGet, "/api/v1/reports/time-check?time=02:30", viewer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("time-check: %d %s", resp.StatusCode, raw)
	}
	year := time.Now().Year()
	if !strings.Contains(string(raw), `"skipped":"`) || !strings.Contains(string(raw), `"repeated":"`) || !strings.Contains(string(raw), "-03-") || year == 0 {
		t.Errorf("answer = %s", raw)
	}
	for _, bad := range []string{"", "2:30", "24:00", "07:60", "noon", "07-30"} {
		if resp, _ := withToken(t, h.srv, http.MethodGet, "/api/v1/reports/time-check?time="+bad, viewer); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("time %q: %d", bad, resp.StatusCode)
		}
	}
	if resp, _ := withToken(t, h.srv, http.MethodGet, "/api/v1/reports/time-check?time=12:00", viewer); resp.StatusCode != http.StatusOK {
		t.Errorf("a plain time: %d", resp.StatusCode)
	}
}

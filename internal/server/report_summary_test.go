package server

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint/endpointtest"
	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/model"
	"ostiole/internal/notify"
	"ostiole/internal/report"
)

const (
	summaryHeadline = "The router needs a look"
	summaryText     = "Some warnings are open, so read the list below."
)

var warnItem = regexp.MustCompile(`\[([a-z]+\.[0-9]+) warn\]`)

func reportPath(id, tail string) string { return "/api/v1/reports/" + id + tail }

// goodSummary is a reply that names pick, when there is one.
func goodSummary(pick string) string {
	picks := []map[string]string{}
	if pick != "" {
		picks = append(picks, map[string]string{"item": pick, "why": "This one is a warning on the router."})
	}
	raw, _ := json.Marshal(map[string]any{"headline": summaryHeadline, "picks": picks, "summary": summaryText})
	return string(raw)
}

// newSummaryHarness is a report harness with the report switch on and the
// endpoint answering with a good summary.
func newSummaryHarness(t *testing.T) *reportHarness {
	t.Helper()
	h := newReportHarness(t)
	h.summarising(t)
	h.say(goodSummary(""))
	return h
}

// rawSummaryEndpoint answers every chat request with one completion, as
// rawEndpoint does, with the report switch kept on.
func (h *reportHarness) rawSummaryEndpoint(t *testing.T, content, finish string) {
	t.Helper()
	h.rawEndpoint(t, content, finish)
	s := h.settings.Get()
	s.Report = true
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
}

func (h *reportHarness) outgoing(t *testing.T, id string) (int, reportOutgoing, []byte) {
	t.Helper()
	status, raw := h.reply(t, http.MethodGet, reportPath(id, "/outgoing"), nil)
	var out reportOutgoing
	if status == http.StatusOK {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
	}
	return status, out, raw
}

func (h *reportHarness) summarise(t *testing.T, id string, body any) (int, []byte) {
	t.Helper()
	return h.reply(t, http.MethodPost, reportPath(id, "/summary"), body)
}

func (h *reportHarness) summaryOf(t *testing.T, raw []byte) report.Report {
	t.Helper()
	var rep report.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return rep
}

// summaryAudit is the audit entries of summaries, by whom.
func (h *reportHarness) summaryAudit(t *testing.T) []string {
	t.Helper()
	_, raw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	var page struct {
		Entries []audit.Event `json:"entries"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	var by []string
	for _, e := range page.Entries {
		if e.Action == audit.ReportSummary {
			if e.Detail != "" || e.Target != "" {
				t.Errorf("the summary's audit line holds %q %q", e.Target, e.Detail)
			}
			by = append(by, e.By.Name)
		}
	}
	return by
}

func chatCalls(h *reportHarness) int { return calls(h.fake, aiChatPath) }

// An outgoing preview says what it would send and sends nothing, and each
// state that stops a summary says which.
func TestReportOutgoing(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	rep := h.build(t, "")

	status, _, raw := h.outgoing(t, rep.ID)
	if status != http.StatusConflict || fields(t, raw)["code"] != "report_ai_off" {
		t.Errorf("the switch off: %d %s", status, raw)
	}
	h.saveOff(t)
	if status, _, raw = h.outgoing(t, rep.ID); status != http.StatusConflict || fields(t, raw)["code"] != "ai_off" {
		t.Errorf("the assistant off: %d %s", status, raw)
	}
	h.summarising(t)
	if status, _, raw = h.outgoing(t, "0000000000000000"); status != http.StatusNotFound {
		t.Errorf("an unknown report: %d %s", status, raw)
	}

	status, first, raw := h.outgoing(t, rep.ID)
	wantStatus(t, "outgoing", status, http.StatusOK, raw)
	if first.Hash != report.Hash(first.System, first.User) || first.System == "" || !strings.HasPrefix(first.User, "window: 24 hours\n") {
		t.Errorf("outgoing = %+v", first)
	}
	if _, again, _ := h.outgoing(t, rep.ID); again != first {
		t.Error("the preview of one report changed between two reads")
	}
	if n := chatCalls(h); n != 0 {
		t.Errorf("a preview made %d calls", n)
	}
	if by := h.summaryAudit(t); len(by) != 0 {
		t.Errorf("a preview left audit lines %q", by)
	}
}

// keptReport puts a report with real names in the store, as the digest and the
// prose rules meet them.
func (h *reportHarness) keptReport(t *testing.T, devices ...string) report.Report {
	t.Helper()
	to := time.Now()
	in := report.Input{
		Uplinks: report.Uplinks{List: []report.Uplink{{Name: "wan0", Online: false, Since: to.Add(-time.Hour)}}},
		WAF: report.WAF{Present: true, Blocked: 5, ClientsTotal: 1, Clients: []report.WAFClient{{Addr: "198.51.100.7", Count: 5}},
			Sites: []report.WAFSite{{Site: "shop.example.com", Blocked: 5}}},
		Devices: report.Devices{Present: true},
	}
	for i, n := range devices {
		in.Devices.List = append(in.Devices.List, report.Device{Name: n, Zone: "lan", First: to.Add(-time.Duration(i+1) * time.Minute)})
	}
	rep := report.Build(in, to.Add(-24*time.Hour), to)
	if !h.api.reports.Add(rep, h.api.reports.Gen(), to, h.api.memoryKeep()) {
		t.Fatal("the report was not kept")
	}
	return rep
}

// The preview holds the names the Dashboard shows, with nothing put in their
// place, and a summary that names them is kept as the model wrote it.
func TestReportSummaryNamesThingsAsTheReportDoes(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	rep := h.keptReport(t, "annas-phone", "42")
	_, out, _ := h.outgoing(t, rep.ID)
	for _, want := range []string{"gateway wan0 ", "client 198.51.100.7 ", "site shop.example.com ", "new device annas-phone in lan", "new device 42 in lan"} {
		if !strings.Contains(out.User, want) {
			t.Errorf("the preview lacks %q:\n%s", want, out.User)
		}
	}
	if regexp.MustCompile(`[A-Z]+_[0-9]+`).MatchString(out.User + out.System) {
		t.Errorf("a stand-in is in the preview:\n%s", out.User)
	}
	if !strings.Contains(out.System, "Name things exactly as the report does") || strings.Contains(out.System, "Stand-ins") {
		t.Errorf("the system text: %s", out.System)
	}

	raw, _ := json.Marshal(map[string]any{
		"headline": "wan0 is down", "summary": "annas-phone joined, and 198.51.100.7 is noisy; device 42 joined too.",
		"picks": []map[string]string{{"item": "waf.3", "why": "198.51.100.7 made most of them."}},
	})
	h.say(string(raw))
	status, body := h.summarise(t, rep.ID, reportSummaryRequest{PreviewHash: out.Hash})
	wantStatus(t, "summary", status, http.StatusOK, body)
	s := h.summaryOf(t, body).Summary
	if s == nil || s.State != report.SummaryOK || s.Headline != "wan0 is down" || s.Text != "" || len(s.Picks) != 1 || s.Picks[0].Why != "198.51.100.7 made most of them." {
		t.Errorf("summary = %+v: a name with a digit passes, a device named 42 does not", s)
	}
}

// An operator may preview and summarise, a viewer may not, and what an
// operator reads of the result does not say who built it.
func TestReportSummaryByRole(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	viewer := mintToken(t, h.srv, "look", string(auth.RoleViewer))
	operator := mintToken(t, h.srv, "hand", string(auth.RoleOperator))
	rep := h.build(t, "")

	for _, tc := range []struct{ method, tail string }{{http.MethodGet, "/outgoing"}, {http.MethodPost, "/summary"}} {
		if resp, raw := withToken(t, h.srv, tc.method, reportPath(rep.ID, tc.tail), viewer); resp.StatusCode != http.StatusForbidden {
			t.Errorf("a viewer on %s: %d %s", tc.tail, resp.StatusCode, raw)
		}
	}
	if n := chatCalls(h); n != 0 {
		t.Fatalf("a viewer's request made %d calls", n)
	}
	if resp, raw := withToken(t, h.srv, http.MethodGet, reportPath(rep.ID, "/outgoing"), operator); resp.StatusCode != http.StatusOK {
		t.Errorf("an operator's preview: %d %s", resp.StatusCode, raw)
	}
	resp, raw := withToken(t, h.srv, http.MethodPost, reportPath(rep.ID, "/summary"), operator)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), `"by"`) {
		t.Fatalf("an operator's summary: %d %s", resp.StatusCode, raw)
	}
	if got := h.summaryOf(t, raw); got.Summary == nil || got.Summary.State != report.SummaryOK {
		t.Errorf("summary = %+v", got.Summary)
	}
	if by := h.summaryAudit(t); len(by) != 1 || by[0] != "hand" {
		t.Errorf("audit = %q, want the operator once", by)
	}
}

// A summary calls the endpoint once with the text the preview showed, keeps
// the result in the report, writes one audit line and one log line with no
// text of the digest or the reply, and is not made twice.
func TestReportSummaryWorks(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	rep := h.build(t, "")
	_, out, _ := h.outgoing(t, rep.ID)
	pick := warnItem.FindStringSubmatch(out.User)
	if pick == nil {
		t.Fatalf("the digest has no warning to pick:\n%s", out.User)
	}
	h.say(goodSummary(pick[1]))

	status, raw := h.summarise(t, rep.ID, reportSummaryRequest{PreviewHash: out.Hash})
	wantStatus(t, "summary", status, http.StatusOK, raw)
	got := h.summaryOf(t, raw)
	s := got.Summary
	if s == nil || s.State != report.SummaryOK || s.Headline != summaryHeadline || s.Text != summaryText || s.Model != aiModelA || s.At.IsZero() {
		t.Fatalf("summary = %+v", s)
	}
	if len(s.Picks) != 1 || s.Picks[0].Item != pick[1] || len(got.Attention) == 0 || got.Attention[0] != pick[1] {
		t.Errorf("picks = %+v, attention = %v", s.Picks, got.Attention)
	}
	if got.By != "admin" {
		t.Errorf("an administrator is not told who asked: %q", got.By)
	}
	if listed := h.list(t); len(listed) != 1 || !listed[0].Summarised {
		t.Errorf("list = %+v", listed)
	}

	bodies := chatBodies(h.fake)
	if len(bodies) != 1 || !strings.Contains(string(bodies[0]), out.System[:40]) {
		t.Fatalf("%d calls", len(bodies))
	}
	var sent struct {
		Messages []struct{ Role, Content string } `json:"messages"`
	}
	if err := json.Unmarshal(bodies[0], &sent); err != nil {
		t.Fatal(err)
	}
	if len(sent.Messages) != 2 || sent.Messages[0].Content != out.System || sent.Messages[1].Content != out.User {
		t.Errorf("what was sent is not what the preview showed: %+v", sent.Messages)
	}

	line := h.log.String()
	for _, want := range []string{"kind=report", "outcome=ok"} {
		if !strings.Contains(line, want) {
			t.Errorf("the log lacks %q: %s", want, line)
		}
	}
	for _, leak := range []string{summaryHeadline, summaryText, "window: 24 hours", pick[1], "interface-missing"} {
		if strings.Contains(line, leak) {
			t.Errorf("the log holds %q: %s", leak, line)
		}
	}
	if by := h.summaryAudit(t); len(by) != 1 || by[0] != "admin" {
		t.Errorf("audit = %q", by)
	}

	status, raw = h.summarise(t, rep.ID, nil)
	wantStatus(t, "a second summary", status, http.StatusOK, raw)
	if h.summaryOf(t, raw).Summary.Headline != summaryHeadline || len(chatBodies(h.fake)) != 1 {
		t.Errorf("a finished report was summarised again: %s", raw)
	}
	if by := h.summaryAudit(t); len(by) != 1 {
		t.Errorf("audit = %q after the second request", by)
	}
}

// A call that did not give a usable summary is a 200 that says why, the plain
// report stays, and the summary can be asked for again.
func TestReportSummaryFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, content, finish, reason string
	}{
		{"the content filter", "", "content_filter", "refused"},
		{"a reply cut off", `{"headline":"The router`, "length", "truncated_reply"},
		{"a reply that ends inside its JSON", `{"headline":"The router`, "stop", "truncated_reply"},
		{"not JSON", "All is well.", "stop", "bad_reply"},
		{"nothing valid in it", `{"headline":"","picks":[{"item":"nothing.9","why":"x"}],"summary":""}`, "stop", "bad_reply"},
		{"an extra field", `{"headline":"` + summaryHeadline + `","picks":[],"summary":"` + summaryText + `","note":"x"}`, "stop", "bad_reply"},
	} {
		h := newSummaryHarness(t)
		rep := h.build(t, "")
		h.rawSummaryEndpoint(t, tc.content, tc.finish)
		status, raw := h.summarise(t, rep.ID, nil)
		if status != http.StatusOK {
			t.Errorf("%s: %d %s", tc.name, status, raw)
			continue
		}
		got := h.summaryOf(t, raw)
		if got.Summary == nil || got.Summary.State != report.SummaryFailed || got.Summary.Reason != tc.reason || got.Summary.Headline != "" || len(got.Sections) == 0 {
			t.Errorf("%s: summary = %+v", tc.name, got.Summary)
		}
		if want := "outcome=failed reason=" + tc.reason; !strings.Contains(h.log.String(), want) {
			t.Errorf("%s: the log lacks %q: %s", tc.name, want, h.log.String())
		}
		if listed := h.list(t); len(listed) != 1 || listed[0].Summarised {
			t.Errorf("%s: list = %+v", tc.name, listed)
		}

		h.rawSummaryEndpoint(t, goodSummary(""), "stop")
		status, raw = h.summarise(t, rep.ID, nil)
		wantStatus(t, tc.name+", retried", status, http.StatusOK, raw)
		if got := h.summaryOf(t, raw); got.Summary == nil || got.Summary.State != report.SummaryOK {
			t.Errorf("%s: the retry = %+v", tc.name, got.Summary)
		}
		if by := h.summaryAudit(t); len(by) != 2 {
			t.Errorf("%s: audit = %q, want a line for each call", tc.name, by)
		}
	}
}

// A call the endpoint failed is the same: a failed summary with the reason of
// the call.
func TestReportSummaryEndpointFailures(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		cfg    endpointtest.Config
		reason string
	}{
		"a refused key":    {endpointtest.Config{Key: aiKeyWrong}, "auth"},
		"no credit":        {endpointtest.Config{ChatStatus: 402}, "quota"},
		"a failing server": {endpointtest.Config{ChatStatus: 500}, "upstream"},
	} {
		h := newSummaryHarness(t)
		rep := h.build(t, "")
		h.fake.Set(func(c *endpointtest.Config) { *c = tc.cfg })
		status, raw := h.summarise(t, rep.ID, nil)
		if status != http.StatusOK {
			t.Errorf("%s: %d %s", name, status, raw)
			continue
		}
		if got := h.summaryOf(t, raw); got.Summary == nil || got.Summary.State != report.SummaryFailed || got.Summary.Reason != tc.reason {
			t.Errorf("%s: summary = %+v", name, got.Summary)
		}
	}
}

// A stalled endpoint ends at the report's deadline, with a failed summary, the
// log line, and the places free for another try.
func TestReportSummaryTimesOut(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	h.api.assistant.reportTimeout = 200 * time.Millisecond
	rep := h.build(t, "")
	release := holdAt(t, h.fake)

	// The settings change while the call is stalled: the summary names the
	// model the call used.
	var wg sync.WaitGroup
	wg.Go(func() {
		endpointtest.Await(t, h.fake.Held(), 1)
		s := h.settings.Get()
		s.Model = aiModelB
		if err := h.settings.Set(s); err != nil {
			t.Error(err)
		}
	})
	status, raw := h.summarise(t, rep.ID, nil)
	wg.Wait()
	wantStatus(t, "stalled", status, http.StatusOK, raw)
	if got := h.summaryOf(t, raw); got.Summary == nil || got.Summary.State != report.SummaryFailed || got.Summary.Reason != "timeout" ||
		got.Summary.Model != aiModelA {
		t.Errorf("summary = %+v", got.Summary)
	}
	h.summarising(t)
	for _, want := range []string{"kind=report", "outcome=failed reason=timeout"} {
		if !strings.Contains(h.log.String(), want) {
			t.Errorf("the log lacks %q: %s", want, h.log.String())
		}
	}
	release()
	h.fake.Set(func(c *endpointtest.Config) { c.Gate = nil })
	status, raw = h.summarise(t, rep.ID, nil)
	wantStatus(t, "retried", status, http.StatusOK, raw)
	if got := h.summaryOf(t, raw); got.Summary == nil || got.Summary.State != report.SummaryOK {
		t.Errorf("the retry = %+v", got.Summary)
	}
}

// A preview hash that no longer matches is 409 with the text as it is now,
// before any call, and the right hash goes through.
func TestReportSummaryStalePreview(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	rep := h.build(t, "")
	_, out, _ := h.outgoing(t, rep.ID)

	status, raw := h.summarise(t, rep.ID, reportSummaryRequest{PreviewHash: strings.Repeat("0", 64)})
	if status != http.StatusConflict {
		t.Fatalf("a stale hash: %d %s", status, raw)
	}
	var stale reportStale
	if err := json.Unmarshal(raw, &stale); err != nil {
		t.Fatal(err)
	}
	if stale.Code != "stale_preview" || stale.Preview != out {
		t.Errorf("stale = %+v, want the preview %+v", stale, out)
	}
	if n := chatCalls(h); n != 0 {
		t.Errorf("a stale preview made %d calls", n)
	}
	if by := h.summaryAudit(t); len(by) != 0 {
		t.Errorf("audit = %q for a refused request", by)
	}
	status, raw = h.summarise(t, rep.ID, reportSummaryRequest{PreviewHash: stale.Preview.Hash})
	wantStatus(t, "the new hash", status, http.StatusOK, raw)
}

// Each state that stops a summary is a 409 that makes no call and leaves the
// report free to try again.
func TestReportSummaryRefusals(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	rep := h.build(t, "")
	want := func(what, code string) {
		t.Helper()
		status, raw := h.summarise(t, rep.ID, nil)
		if status != http.StatusConflict || fields(t, raw)["code"] != code {
			t.Errorf("%s: %d %s, want 409 %s", what, status, raw, code)
		}
	}
	want("the switch off", "report_ai_off")
	h.saveOff(t)
	want("the assistant off", "ai_off")
	if err := h.settings.Set(ai.Settings{}); err != nil {
		t.Fatal(err)
	}
	want("nothing saved", "ai_off")
	if status, raw := h.summarise(t, "0000000000000000", nil); status != http.StatusNotFound {
		t.Errorf("an unknown report: %d %s", status, raw)
	}
	if n := chatCalls(h); n != 0 {
		t.Errorf("%d calls", n)
	}
	h.summarising(t)
	h.say(goodSummary(""))
	status, raw := h.summarise(t, rep.ID, nil)
	wantStatus(t, "after the refusals", status, http.StatusOK, raw)
}

// A second request for the summary of a report that is being summarised is
// 429 summary_busy and makes no call; the first one finishes.
func TestReportSummaryBusy(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	rep := h.build(t, "")
	release := holdAt(t, h.fake)

	var (
		wg    sync.WaitGroup
		first struct {
			status int
			raw    []byte
		}
	)
	wg.Go(func() { first.status, first.raw = h.summarise(t, rep.ID, nil) })
	endpointtest.Await(t, h.fake.Held(), 1)

	resp, raw := do(t, h.srv, http.MethodPost, reportPath(rep.ID, "/summary"), nil)
	if resp.StatusCode != http.StatusTooManyRequests || fields(t, raw)["code"] != "summary_busy" || resp.Header.Get("Retry-After") == "" {
		t.Errorf("the second request: %d %s", resp.StatusCode, raw)
	}
	if n := chatCalls(h); n != 1 {
		t.Errorf("%d calls while one was held", n)
	}
	release()
	wg.Wait()
	wantStatus(t, "the first request", first.status, http.StatusOK, first.raw)
	if got := h.summaryOf(t, first.raw); got.Summary == nil || got.Summary.State != report.SummaryOK {
		t.Errorf("summary = %+v", got.Summary)
	}
}

// The report bucket is its own: the seventh call in a minute is 429 with a
// wait, the claim is given back, and the assistant's own bucket is untouched.
func TestReportSummaryIsLimited(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	h.fake.Set(func(c *endpointtest.Config) { c.ChatStatus, c.ChatCode = http.StatusUnauthorized, "invalid_api_key" })
	rep := h.build(t, "")
	for i := range 6 {
		status, raw := h.summarise(t, rep.ID, nil)
		if status != http.StatusOK {
			t.Fatalf("call %d: %d %s", i+1, status, raw)
		}
	}
	resp, raw := do(t, h.srv, http.MethodPost, reportPath(rep.ID, "/summary"), nil)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("the seventh call: %d %s", resp.StatusCode, raw)
	}
	if n := chatCalls(h); n != 6 {
		t.Errorf("%d calls", n)
	}
	if err := h.api.limits.take("ask", "user:admin"); err != nil {
		t.Errorf("the ask bucket after the summaries: %v", err)
	}
	h.api.limits.mu.Lock()
	defer h.api.limits.mu.Unlock()
	if len(h.api.limits.busy) != 0 || h.api.limits.asking != 0 {
		t.Errorf("places still held: %v %d", h.api.limits.busy, h.api.limits.asking)
	}
}

// A kept report whose digest was taken is cleared with the rest, and a summary
// of it then is a 404.
func TestReportSummaryAfterAClear(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	rep := h.build(t, "")
	h.outgoing(t, rep.ID)
	h.api.clearReports()
	if status, raw := h.summarise(t, rep.ID, nil); status != http.StatusNotFound {
		t.Errorf("after a clear: %d %s", status, raw)
	}
	if n := chatCalls(h); n != 0 {
		t.Errorf("%d calls", n)
	}
}

func (h *reportHarness) charged(t *testing.T) map[string]int {
	t.Helper()
	h.api.limits.mu.Lock()
	defer h.api.limits.mu.Unlock()
	out := map[string]int{}
	for key, hits := range h.api.limits.hits {
		if who, ok := strings.CutPrefix(key, "report|"); ok {
			out[who] = len(hits)
		}
	}
	return out
}

// The scheduled run adds the summary when both switches are on, queues the
// result as a notice, writes no audit line and charges the daemon.
func TestDailyReportWithASummary(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	clock := recentDay(1).Add(7*time.Hour + 30*time.Minute + 5*time.Second)
	h.holder.clock = func() time.Time { return clock }
	h.runner.Tick(t.Context(), scheduledAt(t, clock))
	r := h.waitRun(t)
	if r.err != nil || r.line != "queued, AI summary" {
		t.Fatalf("run = %+v", r)
	}
	mail := h.waitMail(t, 1)
	if text := mail[0].TextFor(notify.ClassLong); !strings.Contains(text, summaryHeadline) {
		t.Errorf("the notice lacks the summary: %q", text)
	}
	kept := h.list(t)
	if len(kept) != 1 || kept[0].Trigger != report.Daily || !kept[0].Summarised {
		t.Errorf("kept = %+v", kept)
	}
	// The page's record of the notice holds its title and time, not its text,
	// which can name devices and clients.
	waitUntil(t, func() bool { return len(h.notifier.Status().Recent) == 1 })
	recent, _ := json.Marshal(h.notifier.Status().Recent)
	if strings.Contains(string(recent), summaryHeadline) || strings.Contains(string(recent), summaryText) || !strings.Contains(string(recent), `"kind":"report"`) {
		t.Errorf("the notifier's record = %s", recent)
	}
	if by := h.summaryAudit(t); len(by) != 0 {
		t.Errorf("a scheduled run left audit lines %q", by)
	}
	if got := h.charged(t); got["system:report"] != 1 || len(got) != 1 {
		t.Errorf("charged = %v", got)
	}
	if line := h.log.String(); !strings.Contains(line, "kind=report") || !strings.Contains(line, "user=system") || strings.Contains(line, summaryHeadline) {
		t.Errorf("log = %s", line)
	}
}

// A Run now is charged to the administrator who pressed it, with an audit
// line in their name.
func TestRunNowSummaryIsChargedToTheAdmin(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/crons/"+model.CronIDStatusReport+"/run", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Run now: %d %s", resp.StatusCode, raw)
	}
	if r := h.waitRun(t); r.err != nil || r.line != "queued, AI summary" {
		t.Fatalf("run = %+v", r)
	}
	if got := h.charged(t); got["user:admin"] != 1 || len(got) != 1 {
		t.Errorf("charged = %v", got)
	}
	if by := h.summaryAudit(t); len(by) != 1 || by[0] != "admin" {
		t.Errorf("audit = %q", by)
	}
	if !strings.Contains(h.log.String(), "user=admin") {
		t.Errorf("log = %s", h.log.String())
	}
}

// With the assistant off, the switch off, or a failing endpoint, the report
// goes out plain and says why in a word.
func TestDailyReportFallsBack(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		setup func(*reportHarness)
		line  string
		calls int
	}{
		{"the switch off", func(h *reportHarness) {
			s := h.ready()
			if err := h.settings.Set(s); err != nil {
				panic(err)
			}
		}, "queued, plain", 0},
		{"the assistant off", func(h *reportHarness) {
			s := h.ready()
			s.Enabled, s.Report, s.Mode = false, true, ""
			if err := h.settings.Set(s); err != nil {
				panic(err)
			}
		}, "queued, plain", 0},
		{"a refused key", func(h *reportHarness) {
			h.fake.Set(func(c *endpointtest.Config) { c.Key = aiKeyWrong })
		}, "queued, plain (auth)", 1},
		{"a reply that does not do", func(h *reportHarness) { h.say("All is well.") }, "queued, plain (bad_reply)", 1},
	} {
		h := newSummaryHarness(t)
		tc.setup(h)
		line, err := h.holder.Run(t.Context())
		if err != nil || line != tc.line {
			t.Errorf("%s: %q %v, want %q", tc.name, line, err, tc.line)
		}
		if n := chatCalls(h); n != tc.calls {
			t.Errorf("%s: %d calls, want %d", tc.name, n, tc.calls)
		}
		mail := h.waitMail(t, 1)
		if strings.Contains(mail[0].TextFor(notify.ClassLong), summaryHeadline) {
			t.Errorf("%s: the notice holds a summary", tc.name)
		}
		if listed := h.list(t); len(listed) != 1 || listed[0].Summarised {
			t.Errorf("%s: kept = %+v", tc.name, listed)
		}
	}
}

// A stalled endpoint holds the run no longer than the summary's deadline, and
// the report goes out plain.
func TestDailyReportStalledEndpoint(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	h.api.assistant.reportTimeout = 200 * time.Millisecond
	holdAt(t, h.fake)
	start := time.Now()
	line, err := h.holder.Run(t.Context())
	if err != nil || line != "queued, plain (timeout)" {
		t.Fatalf("run = %q %v", line, err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("the run took %v", took)
	}
	h.waitMail(t, 1)
	if listed := h.list(t); len(listed) != 1 || listed[0].Summarised {
		t.Errorf("kept = %+v", listed)
	}
}

// The daemon stopping ends a run that waits on the endpoint.
func TestDailyReportEndsAtShutdown(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	holdAt(t, h.fake)
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := h.holder.Run(context.Background())
		done <- result{line, err}
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	h.api.endStreams()
	select {
	case r := <-done:
		if r.err != nil || !strings.HasPrefix(r.line, "queued, plain (") {
			t.Errorf("run = %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run went on after the daemon stopped")
	}
}

// The preview is limited like the assistant's, a refusal does not count against
// it, and a Clear takes the report it would have shown.
func TestReportOutgoingIsLimitedAndCleared(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t)
	rep := h.build(t, "")
	for range 40 {
		if status, _, raw := h.outgoing(t, rep.ID); status != http.StatusConflict {
			t.Fatalf("a refused preview: %d %s", status, raw)
		}
	}
	h.summarising(t)
	for i := range 30 {
		if status, _, raw := h.outgoing(t, rep.ID); status != http.StatusOK {
			t.Fatalf("preview %d: %d %s", i+1, status, raw)
		}
	}
	resp, _ := do(t, h.srv, http.MethodGet, reportPath(rep.ID, "/outgoing"), nil)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Errorf("the 31st preview in a minute: %d", resp.StatusCode)
	}
	h.api.clearReports()
	if status, _, _ := h.outgoing(t, rep.ID); status != http.StatusNotFound {
		t.Errorf("a preview after a Clear = %d, want 404", status)
	}
}

// A report built across a Clear is not kept, not queued as a notice and not
// marked as sent, so the next scheduled run is not skipped.
func TestClearDuringAReportKeepsNothing(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	clock := time.Date(2026, 12, 11, 7, 30, 5, 0, time.UTC)
	h.holder.clock = func() time.Time { return clock }

	// The daily run: a Clear while it waits on the endpoint takes the report.
	release := holdAt(t, h.fake)
	h.runner.Tick(t.Context(), scheduledAt(t, clock))
	endpointtest.Await(t, h.fake.Held(), 1)
	h.api.clearReports()
	release()
	if r := h.waitRun(t); r.err != nil || r.line != reportCleared {
		t.Fatalf("run = %+v", r)
	}
	h.holder.mu.Lock()
	marked := h.holder.marked
	h.holder.mu.Unlock()
	if marked {
		t.Error("a cleared report marked the day as sent")
	}
	time.Sleep(200 * time.Millisecond)
	h.box.mu.Lock()
	sent := len(h.box.sent)
	h.box.mu.Unlock()
	if sent != 0 || h.notifier.Status().Waiting != 0 {
		t.Errorf("a notice of a cleared report: %d sent, %d waiting", sent, h.notifier.Status().Waiting)
	}
	if kept := h.list(t); len(kept) != 0 {
		t.Errorf("a report built across a Clear was kept: %+v", kept)
	}

	// The next run of the day is not skipped, and sends its notice.
	h.fake.Set(func(c *endpointtest.Config) { c.Gate = nil })
	h.runner.Tick(t.Context(), scheduledAt(t, clock))
	if r := h.waitRun(t); r.err != nil || !strings.HasPrefix(r.line, "queued") {
		t.Fatalf("the run after = %+v", r)
	}
	h.waitMail(t, 1)
}

// A Clear and the commit of a report are ordered: whichever comes first, no
// notice of a cleared report is queued or marked as sent, and the commit
// waits for a Clear that is under way.
func TestClearAndTheCommitOfAReportInBothOrders(t *testing.T) {
	t.Parallel()
	h := newReportHarness(t, func(d *Deps) { d.Notify.Gather = time.Hour })
	now := time.Now()
	build := func() report.Report { return report.Build(report.Input{}, now.Add(-24*time.Hour), now) }
	marked := func() bool {
		h.holder.mu.Lock()
		defer h.holder.mu.Unlock()
		return h.holder.marked
	}
	waiting := func() int { return h.notifier.Status().Waiting }

	// The Clear first.
	gen := h.api.reports.Gen()
	h.api.clearReports()
	cleared, err := h.api.commitReport(h.holder, build(), gen, now, time.UTC, true)
	if err != nil || !cleared || waiting() != 0 || marked() || len(h.list(t)) != 0 {
		t.Errorf("commit after a Clear: cleared %v, %v, %d waiting, marked %v, kept %d", cleared, err, waiting(), marked(), len(h.list(t)))
	}

	// The commit first: the Clear takes the report and its notice.
	gen = h.api.reports.Gen()
	cleared, err = h.api.commitReport(h.holder, build(), gen, now, time.UTC, true)
	if err != nil || cleared || waiting() != 1 || !marked() || len(h.list(t)) != 1 {
		t.Fatalf("commit: cleared %v, %v, %d waiting, marked %v, kept %d", cleared, err, waiting(), marked(), len(h.list(t)))
	}
	h.api.clearReports()
	if waiting() != 0 || len(h.list(t)) != 0 {
		t.Errorf("a Clear after the commit left %d waiting and %d kept", waiting(), len(h.list(t)))
	}

	// A commit that meets a Clear under way waits for it, then finds the count moved.
	gen = h.api.reports.Gen()
	h.api.clearMu.Lock()
	type result struct {
		cleared bool
		err     error
	}
	done := make(chan result, 1)
	go func() {
		c, e := h.api.commitReport(h.holder, build(), gen, now, time.UTC, true)
		done <- result{c, e}
	}()
	select {
	case r := <-done:
		t.Fatalf("the commit did not wait for the Clear: %+v", r)
	case <-time.After(100 * time.Millisecond):
	}
	h.api.reports.Clear()
	h.api.notifier.DropReports()
	h.api.clearMu.Unlock()
	if r := <-done; r.err != nil || !r.cleared || waiting() != 0 || len(h.list(t)) != 0 {
		t.Errorf("commit across a Clear: %+v, %d waiting, %d kept", r, waiting(), len(h.list(t)))
	}
}

// A Clear that comes during a preview leaves nothing of the report it took.
func TestReportOutgoingAcrossAClear(t *testing.T) {
	t.Parallel()
	h := newSummaryHarness(t)
	rep := h.build(t, "")
	// The preview takes its rate limit after it has read the report: the
	// limiter's clock is where a Clear can be made to land in between.
	var once sync.Once
	h.api.limits.now = func() time.Time {
		once.Do(h.api.clearReports)
		return time.Now()
	}
	if status, _, raw := h.outgoing(t, rep.ID); status != http.StatusOK {
		t.Fatalf("the preview: %d %s", status, raw)
	}
	if status, _, _ := h.outgoing(t, rep.ID); status != http.StatusNotFound {
		t.Errorf("a preview of the cleared report = %d, want 404", status)
	}
}

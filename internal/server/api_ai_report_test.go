package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
)

func (h *aiHarness) settingsAudit(t *testing.T) []string {
	t.Helper()
	_, raw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	var page struct {
		Entries []audit.Event `json:"entries"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, e := range page.Entries {
		if e.Action == audit.AISettings {
			details = append(details, e.Detail)
		}
	}
	return details
}

// keepReport stores settings that are off or on, with the report switch on.
func (h *aiHarness) keepReport(t *testing.T, enabled bool) {
	t.Helper()
	s := h.ready()
	s.Enabled, s.Report = enabled, true
	if !enabled {
		s.Mode = ""
	}
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
}

// The report switch is shown to an administrator as it is stored, and to an
// operator only as reportReady: the assistant is on and the switch is on.
func TestAIReportSettingsShapeByRole(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)

	_, raw := h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	got := fields(t, raw)
	if got["report"] != false {
		t.Errorf("admin, fresh: report = %v in %s, want false", got["report"], raw)
	}
	if _, ok := got["reportReady"]; ok {
		t.Errorf("reportReady on a fresh router: %s", raw)
	}

	h.keepReport(t, false)
	_, raw = h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	got = fields(t, raw)
	if got["report"] != true {
		t.Errorf("admin, switch on while the assistant is off: %s", raw)
	}
	if _, ok := got["reportReady"]; ok {
		t.Errorf("reportReady while the assistant is off: %s", raw)
	}
	resp, raw := doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil)
	wantStatus(t, "operator, assistant off", resp.StatusCode, http.StatusOK, raw)
	got = fields(t, raw)
	if _, ok := got["reportReady"]; ok {
		t.Errorf("operator, assistant off: %s", raw)
	}
	if _, ok := got["report"]; ok {
		t.Errorf("operator sees the switch: %s", raw)
	}

	h.keepReport(t, true)
	_, raw = h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	got = fields(t, raw)
	if got["report"] != true || got["reportReady"] != true {
		t.Errorf("admin, both on: %s", raw)
	}
	resp, raw = doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil)
	wantStatus(t, "operator, both on", resp.StatusCode, http.StatusOK, raw)
	got = fields(t, raw)
	if got["reportReady"] != true || len(got) != 5 {
		t.Errorf("operator, both on = %s, want enabled, ready, reportReady, model, host", raw)
	}
	if _, ok := got["report"]; ok {
		t.Errorf("operator sees the switch: %s", raw)
	}

	h.setUp(t)
	resp, raw = doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil)
	wantStatus(t, "operator, assistant on, switch off", resp.StatusCode, http.StatusOK, raw)
	if _, ok := fields(t, raw)["reportReady"]; ok {
		t.Errorf("reportReady with the switch off: %s", raw)
	}
}

// The switch is saved with the settings, while the assistant is off too, and
// needs an endpoint.
func TestAIReportSwitchSave(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)

	status, raw := h.put(t, map[string]any{"endpoint": "", "report": true})
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "report switch needs an endpoint") {
		t.Errorf("report with no endpoint = %d %s, want 400", status, raw)
	}
	if h.settings.Get().Report {
		t.Error("a refused save stored the switch")
	}

	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "key": aiKeyGood, "report": true})
	wantStatus(t, "first save of an endpoint", status, http.StatusOK, raw)
	if h.settings.Get().Report {
		t.Error("a save that moved the endpoint kept the switch: a new endpoint is a new recipient")
	}

	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "report": true})
	wantStatus(t, "report on while off", status, http.StatusOK, raw)
	got := fields(t, raw)
	if got["report"] != true || got["enabled"] != false {
		t.Errorf("reply = %s", raw)
	}
	if _, ok := got["reportReady"]; ok {
		t.Errorf("reportReady while off: %s", raw)
	}
	if s := h.settings.Get(); !s.Report || s.Enabled {
		t.Errorf("stored = %+v", s)
	}

	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "report": false})
	wantStatus(t, "report off", status, http.StatusOK, raw)
	if h.settings.Get().Report || fields(t, raw)["report"] != false {
		t.Errorf("switch not cleared: %s", raw)
	}

	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "report": true})
	wantStatus(t, "report on again", status, http.StatusOK, raw)
	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA})
	wantStatus(t, "a save that leaves the switch out", status, http.StatusOK, raw)
	if !h.settings.Get().Report {
		t.Error("a save with no report field turned the switch off")
	}
}

// The switch stays when the model changes and goes with the key, the endpoint
// and the settings themselves: it is consent to send to one recipient.
func TestAIReportSwitchGoesWithItsRecipient(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)

	h.keepReport(t, false)
	status, raw := h.put(t, map[string]any{"enabled": false, "model": aiModelB})
	wantStatus(t, "model change", status, http.StatusOK, raw)
	if s := h.settings.Get(); !s.Report || s.Model != aiModelB {
		t.Errorf("after a model change = %+v", s)
	}

	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelB, "clearKey": true})
	wantStatus(t, "clear key", status, http.StatusOK, raw)
	if s := h.settings.Get(); s.Report || s.Key != "" {
		t.Errorf("after the key was removed = %+v", s)
	}

	h.keepReport(t, false)
	status, raw = h.put(t, map[string]any{"enabled": false, "endpoint": "https://example.com/v1", "model": aiModelA})
	wantStatus(t, "endpoint change", status, http.StatusOK, raw)
	if s := h.settings.Get(); s.Report || s.Endpoint != "https://example.com/v1" {
		t.Errorf("after the endpoint moved = %+v", s)
	}

	h.keepReport(t, false)
	status, raw = h.put(t, map[string]any{"endpoint": ""})
	wantStatus(t, "remove", status, http.StatusOK, raw)
	if s := h.settings.Get(); s.Report || s.Endpoint != "" || s.Key != "" {
		t.Errorf("after remove = %+v", s)
	}
}

// The audit line says the switch is on, in words, and says nothing of it when
// it is off.
func TestAIReportSwitchAuditDetail(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	host := strings.TrimSuffix(strings.TrimPrefix(h.fake.URL(), "http://"), "/v1")

	status, raw := h.put(t, map[string]any{"enabled": false, "model": aiModelA, "key": aiKeyGood})
	wantStatus(t, "first save", status, http.StatusOK, raw)
	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "report": true})
	wantStatus(t, "switch on", status, http.StatusOK, raw)
	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "report": false})
	wantStatus(t, "save off", status, http.StatusOK, raw)

	details := h.settingsAudit(t)
	on := "off, report summaries on, endpoint " + host + ", model " + aiModelA + ", key set"
	off := "off, endpoint " + host + ", model " + aiModelA + ", key set"
	if !slices.Contains(details, on) {
		t.Errorf("no line %q in %q", on, details)
	}
	if n := strings.Count(strings.Join(details, "\n"), off); n != 2 {
		t.Errorf("%d lines without the switch in %q, want 2", n, details)
	}
}

// keepLogs stores settings that are off or on, with the log lines switch on.
func (h *aiHarness) keepLogs(t *testing.T, enabled bool) {
	t.Helper()
	s := h.ready()
	s.Enabled, s.SendLogs = enabled, true
	if !enabled {
		s.Mode = ""
	}
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
}

// The log lines switch is shown to an administrator as it is stored, and to an
// operator only as logsReady: the assistant is on and the switch is on. Each
// switch stays independent of the other.
func TestAISendLogsSettingsShapeByRole(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)

	_, raw := h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	got := fields(t, raw)
	if got["sendLogs"] != false {
		t.Errorf("admin, fresh: sendLogs = %v in %s, want false", got["sendLogs"], raw)
	}
	if _, ok := got["logsReady"]; ok {
		t.Errorf("logsReady on a fresh router: %s", raw)
	}

	h.keepLogs(t, false)
	_, raw = h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	got = fields(t, raw)
	if got["sendLogs"] != true || got["report"] != false {
		t.Errorf("admin, switch on while the assistant is off: %s", raw)
	}
	if _, ok := got["logsReady"]; ok {
		t.Errorf("logsReady while the assistant is off: %s", raw)
	}
	resp, raw := doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil)
	wantStatus(t, "operator, assistant off", resp.StatusCode, http.StatusOK, raw)
	got = fields(t, raw)
	if _, ok := got["logsReady"]; ok {
		t.Errorf("operator, assistant off: %s", raw)
	}
	if _, ok := got["sendLogs"]; ok {
		t.Errorf("operator sees the switch: %s", raw)
	}

	h.keepLogs(t, true)
	_, raw = h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	got = fields(t, raw)
	if got["sendLogs"] != true || got["logsReady"] != true || got["report"] != false {
		t.Errorf("admin, logs on alone: %s", raw)
	}
	if _, ok := got["reportReady"]; ok {
		t.Errorf("reportReady with only sendLogs on: %s", raw)
	}
	resp, raw = doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil)
	wantStatus(t, "operator, logs on alone", resp.StatusCode, http.StatusOK, raw)
	got = fields(t, raw)
	if got["logsReady"] != true || len(got) != 5 {
		t.Errorf("operator, logs on alone = %s, want enabled, ready, logsReady, model, host", raw)
	}
	if _, ok := got["sendLogs"]; ok {
		t.Errorf("operator sees the switch: %s", raw)
	}

	h.setUp(t)
	resp, raw = doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil)
	wantStatus(t, "operator, assistant on, switch off", resp.StatusCode, http.StatusOK, raw)
	if _, ok := fields(t, raw)["logsReady"]; ok {
		t.Errorf("logsReady with the switch off: %s", raw)
	}
}

func TestAISendLogsSwitchSave(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)

	status, raw := h.put(t, map[string]any{"endpoint": "", "sendLogs": true})
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "log lines switch needs an endpoint") {
		t.Errorf("sendLogs with no endpoint = %d %s, want 400", status, raw)
	}
	if h.settings.Get().SendLogs {
		t.Error("a refused save stored the switch")
	}

	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "key": aiKeyGood, "sendLogs": true})
	wantStatus(t, "first save of an endpoint", status, http.StatusOK, raw)
	if h.settings.Get().SendLogs {
		t.Error("a save that moved the endpoint kept the switch")
	}

	h.expectCalls(t, "toggling sendLogs makes no call", 0, 0, func() {
		status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "sendLogs": true})
		wantStatus(t, "sendLogs on while off", status, http.StatusOK, raw)
		got := fields(t, raw)
		if got["sendLogs"] != true || got["report"] != false || got["enabled"] != false {
			t.Errorf("reply = %s", raw)
		}
		if _, ok := got["logsReady"]; ok {
			t.Errorf("logsReady while off: %s", raw)
		}
		if s := h.settings.Get(); !s.SendLogs || s.Report || s.Enabled {
			t.Errorf("stored = %+v", s)
		}

		status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "sendLogs": false})
		wantStatus(t, "sendLogs off", status, http.StatusOK, raw)
		if h.settings.Get().SendLogs || fields(t, raw)["sendLogs"] != false {
			t.Errorf("switch not cleared: %s", raw)
		}

		status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "sendLogs": true})
		wantStatus(t, "sendLogs on again", status, http.StatusOK, raw)
		status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA})
		wantStatus(t, "a save that leaves the switch out", status, http.StatusOK, raw)
		if !h.settings.Get().SendLogs {
			t.Error("a save with no sendLogs field turned the switch off")
		}
	})
}

func TestAISendLogsSwitchGoesWithItsRecipient(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)

	h.keepLogs(t, false)
	status, raw := h.put(t, map[string]any{"enabled": false, "model": aiModelB})
	wantStatus(t, "model change", status, http.StatusOK, raw)
	if s := h.settings.Get(); !s.SendLogs || s.Model != aiModelB {
		t.Errorf("after a model change = %+v", s)
	}

	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelB, "clearKey": true})
	wantStatus(t, "clear key", status, http.StatusOK, raw)
	if s := h.settings.Get(); s.SendLogs || s.Key != "" {
		t.Errorf("after the key was removed = %+v", s)
	}

	h.keepLogs(t, false)
	status, raw = h.put(t, map[string]any{"enabled": false, "endpoint": "https://example.com/v1", "model": aiModelA})
	wantStatus(t, "endpoint change", status, http.StatusOK, raw)
	if s := h.settings.Get(); s.SendLogs || s.Endpoint != "https://example.com/v1" {
		t.Errorf("after the endpoint moved = %+v", s)
	}

	h.keepLogs(t, false)
	status, raw = h.put(t, map[string]any{"endpoint": ""})
	wantStatus(t, "remove", status, http.StatusOK, raw)
	if s := h.settings.Get(); s.SendLogs || s.Endpoint != "" || s.Key != "" {
		t.Errorf("after remove = %+v", s)
	}
}

func TestAISendLogsSwitchAuditDetail(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	host := strings.TrimSuffix(strings.TrimPrefix(h.fake.URL(), "http://"), "/v1")

	status, raw := h.put(t, map[string]any{"enabled": false, "model": aiModelA, "key": aiKeyGood})
	wantStatus(t, "first save", status, http.StatusOK, raw)
	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "sendLogs": true})
	wantStatus(t, "logs on alone", status, http.StatusOK, raw)
	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "report": true})
	wantStatus(t, "both on", status, http.StatusOK, raw)
	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "report": false, "sendLogs": false})
	wantStatus(t, "both off", status, http.StatusOK, raw)

	details := h.settingsAudit(t)
	logsOnly := "off, log lines on, endpoint " + host + ", model " + aiModelA + ", key set"
	bothOn := "off, report summaries on, log lines on, endpoint " + host + ", model " + aiModelA + ", key set"
	if !slices.Contains(details, logsOnly) {
		t.Errorf("no line %q in %q", logsOnly, details)
	}
	if !slices.Contains(details, bothOn) {
		t.Errorf("no line %q in %q", bothOn, details)
	}
}

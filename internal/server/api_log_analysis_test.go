package server

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint/endpointtest"
	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/fwlog"
	"ostiole/internal/loganalysis"
	"ostiole/internal/logfile"
	"ostiole/internal/logring"
	"ostiole/internal/model"
	"ostiole/internal/requestlog"
	"ostiole/internal/wafevent"
	"ostiole/internal/waflog"
)

type logAnalysisHarness struct {
	*aiHarness
	fw    *fwlog.Ring
	waf   *waflog.Log
	reqs  *requestlog.Log
	files *logfile.Writer
}

func newLogAnalysisHarness(t *testing.T, withProxy, withInfo, withFiles bool) *logAnalysisHarness {
	t.Helper()
	fw := fwlog.NewRing(1000)
	waf := waflog.New()
	reqs := requestlog.New()
	var files *logfile.Writer
	if withFiles {
		files = &logfile.Writer{
			Dir:    t.TempDir(),
			Log:    slog.New(slog.DiscardHandler),
			Statfs: func(string) (uint64, uint64, error) { return 1, 2, nil },
		}
	}
	h := newAIHarness(t, func(d *Deps) {
		d.Log = fw
		d.WAFLog = waf
		d.Requests = reqs
		if files != nil {
			files.Source = d.Engine.Effective
			files.Add(fwlog.Files(fw), logfile.ReadStats{})
			files.Add(waf.Files(), logfile.ReadStats{})
			files.Add(requestlog.Files(reqs), logfile.ReadStats{})
		}
		d.LogFiles = files
		d.AI.askTimeout = 5 * time.Second
	})

	cfg := notifying()
	if withInfo {
		cfg.System.Logging.Level = model.LogInfo
	} else {
		cfg.System.Logging.Level = model.LogWarning
	}
	cfg.System.Logging.Files.Enabled = withFiles
	if withProxy {
		cfg.Services.Proxy = model.Proxy{
			Enabled: true,
			Access: []model.ProxyAccess{
				{ID: "wan-https", Enabled: true, Zone: "wan", Ports: []string{model.ProxyPortHTTPS}, Action: model.ActionAccept},
			},
			Pools: []model.ProxyPool{
				{ID: "pool-app", Upstreams: []model.ProxyUpstream{{Address: "192.168.10.20:8080"}}},
			},
			Profiles: []model.WAFProfile{
				{ID: "strict", Mode: "block"},
			},
			Sites: []model.ProxySite{
				{ID: "app", Enabled: true, Hosts: []string{"app.example.com"}, Pool: "pool-app", WAF: "strict"},
			},
		}
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/apply", applyRequest{
		BaseRevision: revision(t, h.srv),
		Config:       (*draftConfig)(cfg),
	}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	if err := h.settings.Set(h.ready()); err != nil {
		t.Fatal(err)
	}
	return &logAnalysisHarness{aiHarness: h, fw: fw, waf: waf, reqs: reqs, files: files}
}

func (h *logAnalysisHarness) enableLogAnalysisAI(t *testing.T) {
	t.Helper()
	s := h.ready()
	s.LogAnalysis = true
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
}

func (h *logAnalysisHarness) seedLogs(now time.Time) {
	attacker := "203.0.113.42"
	for i := range 22 {
		h.fw.Add(fwlog.Entry{
			Stamp:   logring.Stamp{Time: now.Add(-time.Duration(i+1) * time.Minute)},
			Kind:    "protect-scanner",
			Action:  "drop",
			Zone:    "wan",
			Proto:   "tcp",
			Src:     attacker,
			Dst:     "198.51.100.1",
			DstPort: uint16(1000 + i),
		})
	}
	for i := range 8 {
		h.waf.Add(now.Add(-time.Duration(i+1)*time.Minute), wafevent.Event{
			Time:    now.Add(-48 * time.Hour), // older open time; Logged is inside window
			Site:    "app",
			Client:  attacker,
			Method:  "POST",
			URI:     "/login",
			Status:  403,
			Verdict: wafevent.VerdictBlocked,
			Rules:   []wafevent.Hit{{ID: 942100, Message: "SQLi", Severity: "CRITICAL"}},
		})
	}
	for i := range 12 {
		h.reqs.Add(requestlog.Request{
			Stamp:    logring.Stamp{Time: now.Add(-time.Duration(i+1) * time.Minute)},
			Site:     "app",
			Client:   attacker,
			Method:   "GET",
			Host:     "app.example.com",
			Path:     "/api/crash",
			Status:   502,
			By:       requestlog.ByProxy,
			Duration: 2.5,
		})
	}
}

func validLogAnalysisReply() string {
	raw, _ := json.Marshal(map[string]any{
		"summary": "One external scanner targeted WAN ports and the app site.",
		"anomalies": []map[string]any{
			{
				"source":   "cross-log",
				"title":    "Multi-layer probing from 203.0.113.42",
				"detail":   "Hit scanner protection on WAN, SQLi rules on app, and triggered 502 responses.",
				"evidence": "22 scanner drops, 8 WAF blocks, 12 proxy 502s",
			},
		},
		"trafficSummary": []string{"All observed 502 errors came from app."},
		"recommendations": []map[string]any{
			{"kind": "site", "ref": "app", "text": "Check the upstream backend behind app."},
			{"kind": "waf", "ref": "strict", "text": "Keep strict WAF profile enabled."},
		},
		"caveats": []string{"Firewall system drops are rate-limited at 10 pps."},
	})
	return string(raw)
}

func TestLogAnalysisSourcesAndValidation(t *testing.T) {
	t.Parallel()
	// Proxy off + warning level -> only firewall enabled.
	hOff := newLogAnalysisHarness(t, false, false, false)
	resp, raw := do(t, hOff.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis/sources", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sources: %d %s", resp.StatusCode, raw)
	}
	var srcs logAnalysisSourcesReply
	if err := json.Unmarshal(raw, &srcs); err != nil {
		t.Fatal(err)
	}
	if srcs.InFiles || len(srcs.Sources) != 3 {
		t.Fatalf("sources = %+v", srcs)
	}
	if !srcs.Sources[0].Enabled || srcs.Sources[1].Enabled || srcs.Sources[2].Enabled {
		t.Errorf("expected only firewall enabled when proxy off: %+v", srcs.Sources)
	}
	// Requesting disabled source is 400.
	if resp, _ := do(t, hOff.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis", logAnalysisRequest{Sources: []string{"waf"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("disabled waf source status = %d, want 400", resp.StatusCode)
	}
	// Unknown source or bad window is 400.
	if resp, _ := do(t, hOff.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis", logAnalysisRequest{Window: "30d"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad window status = %d, want 400", resp.StatusCode)
	}
	if resp, _ := do(t, hOff.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis", logAnalysisRequest{Sources: []string{"bogus"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown source status = %d, want 400", resp.StatusCode)
	}

	// Proxy on + warning level -> firewall + waf enabled, requests disabled (requires Info/Debug).
	hWarn := newLogAnalysisHarness(t, true, false, false)
	resp, raw = do(t, hWarn.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis/sources", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sources: %d %s", resp.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, &srcs); err != nil {
		t.Fatal(err)
	}
	if !srcs.Sources[0].Enabled || !srcs.Sources[1].Enabled || srcs.Sources[2].Enabled {
		t.Errorf("proxy on + warning level: %+v", srcs.Sources)
	}

	// Proxy on + Info level + files on -> all 3 enabled, inFiles true.
	hAll := newLogAnalysisHarness(t, true, true, true)
	resp, raw = do(t, hAll.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis/sources", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sources: %d %s", resp.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, &srcs); err != nil {
		t.Fatal(err)
	}
	if !srcs.InFiles || !srcs.Sources[0].Enabled || !srcs.Sources[1].Enabled || !srcs.Sources[2].Enabled {
		t.Errorf("all enabled + files: %+v", srcs)
	}
}

func TestLogAnalysisRolesAndByMasking(t *testing.T) {
	t.Parallel()
	h := newLogAnalysisHarness(t, true, true, false)
	h.seedLogs(time.Now().UTC())
	h.enableLogAnalysisAI(t)
	h.say(validLogAnalysisReply())

	viewer := mintToken(t, h.srv, "viewer-one", string(auth.RoleViewer))
	operator := mintToken(t, h.srv, "op-one", string(auth.RoleOperator))

	hasTopBy := func(raw []byte) bool {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal map: %v", err)
		}
		_, ok := m["by"]
		return ok
	}

	// Viewer POST returns plain analysis (not stored) and omits By.
	resp, raw := withToken(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis", viewer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer POST: %d %s", resp.StatusCode, raw)
	}
	if hasTopBy(raw) {
		t.Errorf("viewer POST exposed by: %s", raw)
	}
	var viewerAn loganalysis.Analysis
	if err := json.Unmarshal(raw, &viewerAn); err != nil {
		t.Fatal(err)
	}
	if viewerAn.Firewall == nil || viewerAn.WAF == nil || viewerAn.Requests == nil || len(viewerAn.Findings) == 0 {
		t.Fatalf("viewer plain digest incomplete: %+v", viewerAn)
	}
	if resp, _ := withToken(t, h.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis/"+viewerAn.ID, viewer); resp.StatusCode != http.StatusNotFound {
		t.Errorf("viewer run should not be kept; GET status = %d", resp.StatusCode)
	}

	// Operator POST is kept, omits By in POST/GET/list/AI replies; admin sees By on all 4.
	resp, raw = withToken(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis", operator)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("operator POST: %d %s", resp.StatusCode, raw)
	}
	if hasTopBy(raw) {
		t.Errorf("operator POST exposed by: %s", raw)
	}
	var opAn loganalysis.Analysis
	if err := json.Unmarshal(raw, &opAn); err != nil {
		t.Fatal(err)
	}

	// Operator GET /{id} and GET / omit By.
	resp, raw = withToken(t, h.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis/"+opAn.ID, operator)
	if resp.StatusCode != http.StatusOK || hasTopBy(raw) {
		t.Errorf("operator GET /{id}: %d %s", resp.StatusCode, raw)
	}
	resp, raw = withToken(t, h.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis", operator)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), `"by"`) {
		t.Errorf("operator GET /: %d %s", resp.StatusCode, raw)
	}

	// Viewer cannot access outgoing, AI, or DELETE (403).
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/diagnostics/log-analysis/" + opAn.ID + "/outgoing"},
		{http.MethodPost, "/api/v1/diagnostics/log-analysis/" + opAn.ID + "/ai"},
		{http.MethodDelete, "/api/v1/diagnostics/log-analysis"},
	} {
		if resp, _ := withToken(t, h.srv, tc.method, tc.path, viewer); resp.StatusCode != http.StatusForbidden {
			t.Errorf("viewer %s %s = %d, want 403", tc.method, tc.path, resp.StatusCode)
		}
	}
	// Operator cannot DELETE (403), CAN run AI and omits By in reply.
	if resp, _ := withToken(t, h.srv, http.MethodDelete, "/api/v1/diagnostics/log-analysis", operator); resp.StatusCode != http.StatusForbidden {
		t.Errorf("operator DELETE = %d, want 403", resp.StatusCode)
	}
	resp, raw = withToken(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis/"+opAn.ID+"/ai", operator)
	if resp.StatusCode != http.StatusOK || hasTopBy(raw) {
		t.Fatalf("operator AI: %d %s", resp.StatusCode, raw)
	}

	// Admin sees By on GET /{id} and GET /.
	resp, raw = do(t, h.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis/"+opAn.ID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"by":"op-one"`) {
		t.Errorf("admin GET /{id} missing by: %d %s", resp.StatusCode, raw)
	}
	resp, raw = do(t, h.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"by":"op-one"`) {
		t.Errorf("admin GET / missing by: %d %s", resp.StatusCode, raw)
	}

	// Admin DELETE clears kept runs and records audit.LogClear with target "log analysis".
	resp, raw = do(t, h.srv, http.MethodDelete, "/api/v1/diagnostics/log-analysis", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin DELETE: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := do(t, h.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis/"+opAn.ID, nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("after DELETE GET /{id} = %d, want 404", resp.StatusCode)
	}
	_, auditRaw := do(t, h.srv, http.MethodGet, "/api/v1/audit", nil)
	var page struct {
		Entries []audit.Event `json:"entries"`
	}
	if err := json.Unmarshal(auditRaw, &page); err != nil {
		t.Fatal(err)
	}
	foundClear, foundAI := false, false
	for _, ev := range page.Entries {
		if ev.Action == audit.LogClear && ev.Target == "log analysis" {
			foundClear = true
		}
		if ev.Action == audit.AILogAnalysis {
			foundAI = true
		}
	}
	if !foundClear || !foundAI {
		t.Errorf("audit missing expected entries (clear=%v ai=%v): %+v", foundClear, foundAI, page.Entries)
	}
}

func TestLogAnalysisAIFlowStaleFailureAndRetry(t *testing.T) {
	t.Parallel()
	h := newLogAnalysisHarness(t, true, true, false)
	h.seedLogs(time.Now().UTC())

	// Build plain analysis.
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis", logAnalysisRequest{Window: "1h"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("build: %d %s", resp.StatusCode, raw)
	}
	var an loganalysis.Analysis
	if err := json.Unmarshal(raw, &an); err != nil {
		t.Fatal(err)
	}

	// Switch off -> 409 log_analysis_ai_off on outgoing and AI.
	resp, raw = do(t, h.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis/"+an.ID+"/outgoing", nil)
	if resp.StatusCode != http.StatusConflict || fields(t, raw)["code"] != "log_analysis_ai_off" {
		t.Fatalf("switch off outgoing: %d %s", resp.StatusCode, raw)
	}
	resp, raw = do(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis/"+an.ID+"/ai", nil)
	if resp.StatusCode != http.StatusConflict || fields(t, raw)["code"] != "log_analysis_ai_off" {
		t.Fatalf("switch off AI: %d %s", resp.StatusCode, raw)
	}

	// Enable switch -> outgoing returns preview with hash and calls nothing.
	h.enableLogAnalysisAI(t)
	resp, raw = do(t, h.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis/"+an.ID+"/outgoing", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("outgoing: %d %s", resp.StatusCode, raw)
	}
	var out logAnalysisOutgoing
	if err := json.Unmarshal(raw, &out); err != nil || out.Hash == "" || out.System == "" || out.User == "" {
		t.Fatalf("bad outgoing: %+v (%v)", out, err)
	}
	if calls(h.fake, aiChatPath) != 0 {
		t.Fatalf("outgoing called endpoint %d times", calls(h.fake, aiChatPath))
	}

	// Stale previewHash returns 409 stale_preview with fresh preview and calls nothing.
	resp, raw = do(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis/"+an.ID+"/ai", logAnalysisAIRequest{PreviewHash: "deadbeef"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("stale preview status = %d, want 409: %s", resp.StatusCode, raw)
	}
	var stale logAnalysisStale
	if err := json.Unmarshal(raw, &stale); err != nil || stale.Code != "stale_preview" || stale.Preview.Hash != out.Hash {
		t.Fatalf("stale body = %+v, want hash %s", stale, out.Hash)
	}

	// Failed upstream (502) returns 200 with AI failed state while keeping plain digest.
	h.fake.Set(func(c *endpointtest.Config) { c.ChatStatus = http.StatusInternalServerError })
	resp, raw = do(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis/"+an.ID+"/ai", logAnalysisAIRequest{PreviewHash: out.Hash})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upstream fail status = %d, want 200: %s", resp.StatusCode, raw)
	}
	var failedAn loganalysis.Analysis
	if err := json.Unmarshal(raw, &failedAn); err != nil {
		t.Fatal(err)
	}
	if failedAn.AI == nil || failedAn.AI.State != loganalysis.AIStateFailed || failedAn.Firewall == nil {
		t.Fatalf("failed AI state = %+v", failedAn.AI)
	}

	// Retry after failure succeeds, attaches AIResult ok, and subsequent POST is idempotent.
	h.fake.Set(func(c *endpointtest.Config) { c.ChatStatus = 0 })
	h.say(validLogAnalysisReply())
	resp, raw = do(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis/"+an.ID+"/ai", logAnalysisAIRequest{PreviewHash: out.Hash})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retry AI: %d %s", resp.StatusCode, raw)
	}
	var okAn loganalysis.Analysis
	if err := json.Unmarshal(raw, &okAn); err != nil {
		t.Fatal(err)
	}
	if okAn.AI == nil || okAn.AI.State != loganalysis.AIStateOK || len(okAn.AI.Recommendations) != 2 {
		t.Fatalf("ok AI = %+v", okAn.AI)
	}
	callsBefore := calls(h.fake, aiChatPath)
	resp, _ = do(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis/"+an.ID+"/ai", nil)
	if resp.StatusCode != http.StatusOK || calls(h.fake, aiChatPath) != callsBefore {
		t.Errorf("second AI call was not idempotent: status=%d calls=%d->%d", resp.StatusCode, callsBefore, calls(h.fake, aiChatPath))
	}
}

func TestLogAnalysisClearedByAnySourceClearAndFileWalk(t *testing.T) {
	t.Parallel()
	h := newLogAnalysisHarness(t, true, true, true)
	now := time.Now().UTC()
	h.seedLogs(now)

	// Flush logs to disk files, empty memory rings (simulating eviction past ring size),
	// and verify log analysis carries on into disk files via logfile.Walk.
	flush(t, h.files)
	h.fw.Clear()
	h.waf.Clear()
	h.reqs.Clear()
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis", logAnalysisRequest{Window: "1h"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("file-walk build: %d %s", resp.StatusCode, raw)
	}
	var walkedAn loganalysis.Analysis
	if err := json.Unmarshal(raw, &walkedAn); err != nil {
		t.Fatal(err)
	}
	if walkedAn.Firewall == nil || walkedAn.Firewall.Blocked != 22 ||
		walkedAn.WAF == nil || walkedAn.WAF.Blocked != 8 ||
		walkedAn.Requests == nil || walkedAn.Requests.Total != 12 {
		t.Fatalf("file-walk counts wrong: fw=%+v waf=%+v req=%+v", walkedAn.Firewall, walkedAn.WAF, walkedAn.Requests)
	}

	// Clearing any of the 3 source logs or every log drops kept log analyses.
	for _, tc := range []struct {
		label string
		path  string
	}{
		{"firewall", "/api/v1/log"},
		{"waf", "/api/v1/proxy/events"},
		{"requests", "/api/v1/proxy/requests"},
		{"all", "/api/v1/system/logs"},
	} {
		h.seedLogs(time.Now().UTC())
		resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis", logAnalysisRequest{Window: "1h"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s build: %d %s", tc.label, resp.StatusCode, raw)
		}
		var an loganalysis.Analysis
		if err := json.Unmarshal(raw, &an); err != nil {
			t.Fatal(err)
		}
		if resp, raw := do(t, h.srv, http.MethodDelete, tc.path, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("DELETE %s: %d %s", tc.path, resp.StatusCode, raw)
		}
		if resp, _ := do(t, h.srv, http.MethodGet, "/api/v1/diagnostics/log-analysis/"+an.ID, nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("after clearing %s, analysis still present (%d)", tc.label, resp.StatusCode)
		}
	}
}

func TestLogAnalysisConcurrencyAndRateLimits(t *testing.T) {
	t.Parallel()
	var lim limiter
	rel1, err := lim.holdLogAnalysis("user:a")
	if err != nil {
		t.Fatalf("first hold: %v", err)
	}
	// Same caller blocked with log_analysis_busy.
	if _, err := lim.holdLogAnalysis("user:a"); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("same caller hold err = %v", err)
	}
	rel2, err := lim.holdLogAnalysis("user:b")
	if err != nil {
		t.Fatalf("second caller hold: %v", err)
	}
	// Third distinct caller hits daemon-wide cap of 2 (log_analysis_busy_router).
	_, err = lim.holdLogAnalysis("user:c")
	rl, ok := errors.AsType[*rateLimited](err)
	if !ok || rl.code != "log_analysis_busy_router" {
		t.Fatalf("third caller err = %v, want log_analysis_busy_router", err)
	}
	rel1()
	rel2()
	// After release, caller c succeeds.
	rel3, err := lim.holdLogAnalysis("user:c")
	if err != nil {
		t.Fatalf("hold after release: %v", err)
	}
	rel3()
}

func TestLogAnalysisPostWindowEntriesNotCountedAsBaseline(t *testing.T) {
	t.Parallel()
	h := newLogAnalysisHarness(t, true, true, false)
	future := time.Now().UTC().Add(10 * time.Minute)
	h.fw.Add(fwlog.Entry{Stamp: logring.Stamp{Time: future}, Kind: "default-drop", Action: "drop", Src: "203.0.113.1"})
	h.waf.Add(future, wafevent.Event{Site: "app", Client: "203.0.113.1", Verdict: wafevent.VerdictBlocked})
	h.reqs.Add(requestlog.Request{Stamp: logring.Stamp{Time: future}, Site: "app", Client: "203.0.113.1", Status: 500, By: requestlog.BySite})

	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/diagnostics/log-analysis", logAnalysisRequest{Window: "7d"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("7d build: %d %s", resp.StatusCode, raw)
	}
	var an loganalysis.Analysis
	if err := json.Unmarshal(raw, &an); err != nil {
		t.Fatal(err)
	}
	for _, s := range an.Sources {
		if s.Scanned != 0 || s.BaselineScanned != 0 {
			t.Errorf("source %s counted post-window entries: scanned=%d baseline=%d", s.Source, s.Scanned, s.BaselineScanned)
		}
	}
}

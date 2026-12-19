package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/endpoint/endpointtest"
	"ostiole/internal/ai/explain"
	"ostiole/internal/ai/propose"
	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/fwlog"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/services"
	"ostiole/internal/store"
)

const explainRuleID = "print-in"

// explainHarness is the ask harness with a rule that has an id and a
// description in the draft.
func newExplainHarness(t *testing.T) *askHarness {
	t.Helper()
	h := newAskHarness(t)
	h.cfg.Rules = append(h.cfg.Rules, model.Rule{ID: explainRuleID, Description: "Print from the lan", Enabled: true, Zone: "lan",
		Action: model.ActionAccept, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Alias: "office_hosts", Ports: []string{"631"}}})
	if err := h.cfg.Validate(); err != nil {
		t.Fatalf("the draft is not valid: %v", err)
	}
	return h
}

func (h *askHarness) explainBody(kind, target, hash string) aiExplainRequest {
	return aiExplainRequest{Kind: kind, Config: (*draftConfig)(h.cfg), Target: target, PreviewHash: hash}
}

func (h *askHarness) explain(t *testing.T, kind, target, hash string) (int, []byte) {
	t.Helper()
	return h.reply(t, http.MethodPost, "/api/v1/ai/explain", h.explainBody(kind, target, hash))
}

func (h *askHarness) explainPreview(t *testing.T, kind, target string) (int, []byte) {
	t.Helper()
	return h.reply(t, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody(kind, target, ""))
}

func (h *askHarness) explainPreviewReply(t *testing.T, kind, target string) aiPreviewReply {
	t.Helper()
	status, raw := h.explainPreview(t, kind, target)
	wantStatus(t, "preview", status, http.StatusOK, raw)
	var out aiPreviewReply
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (h *askHarness) explained(t *testing.T, kind, target string) aiExplainReply {
	t.Helper()
	status, raw := h.explain(t, kind, target, "")
	wantStatus(t, "explain", status, http.StatusOK, raw)
	var out aiExplainReply
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (h *askHarness) auditExplains(t *testing.T) []audit.Event {
	t.Helper()
	_, raw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	var page struct {
		Entries []audit.Event `json:"entries"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, e := range page.Entries {
		if e.Action == audit.AIExplain {
			out = append(out, e)
		}
	}
	return out
}

// explanation is a reply of the schema's shape.
func explanation(t *testing.T, summary string, points []aiExplainPoint, caveats ...string) string {
	t.Helper()
	return explanationSuggesting(t, summary, points, nil, caveats...)
}

// explanationSuggesting is a reply of the schema's shape with suggestions.
func explanationSuggesting(t *testing.T, summary string, points, suggestions []aiExplainPoint, caveats ...string) string {
	t.Helper()
	if points == nil {
		points = []aiExplainPoint{}
	}
	if suggestions == nil {
		suggestions = []aiExplainPoint{}
	}
	if caveats == nil {
		caveats = []string{}
	}
	return j(t, map[string]any{"summary": summary, "points": points, "caveats": caveats, "suggestions": suggestions})
}

var explainKinds = []struct{ kind, target, subject string }{
	{"rule", explainRuleID, `"rule":{"id":"print-in"`},
	{"alias", "office_hosts", `"alias":{"name":"office_hosts"`},
	{"system", "", `{"systemRules":[`},
	{"draft", "", `{"changes":[`},
}

func TestAIExplainPreviewShowsTheOutgoingTextAndSendsNothing(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	for _, c := range explainKinds {
		got := h.explainPreviewReply(t, c.kind, c.target)
		sum := sha256.Sum256([]byte(got.Text))
		if got.Hash != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: hash %s is not the SHA-256 of the text", c.kind, got.Hash)
		}
		if got.Truncated {
			t.Errorf("%s: a small draft was reported as cut", c.kind)
		}
		system, rest, _ := strings.Cut(got.Text, "\n\nUser:\n")
		context, subject, ok := strings.Cut(rest, "\n\nSubject:\n")
		if !ok || !strings.HasPrefix(system, "System:\n") {
			t.Fatalf("%s: the preview has no system, context and subject:\n%.300s", c.kind, got.Text)
		}
		if !strings.Contains(subject, c.subject) {
			t.Errorf("%s: the subject lacks %q: %.300s", c.kind, c.subject, subject)
		}
		for _, want := range []string{"printer-upstairs", "tablet-of-anna", "192.0.2.10", "00:00:5e:00:53:99", "office_hosts"} {
			if !strings.Contains(context, want) {
				t.Errorf("%s: the context lacks %q", c.kind, want)
			}
		}
		if !strings.Contains(system, "put any idea of your own only in suggestions") || strings.Contains(system, "printer-upstairs") {
			t.Errorf("%s: the system text is not the fixed one", c.kind)
		}
		if again := h.explainPreviewReply(t, c.kind, c.target); again.Hash != got.Hash {
			t.Errorf("%s: the hash changed between two previews of one subject", c.kind)
		}
	}
	rule := h.explainPreviewReply(t, "rule", explainRuleID)
	alias := h.explainPreviewReply(t, "alias", "office_hosts")
	if rule.Hash == alias.Hash {
		t.Error("a rule and an alias share a hash")
	}
	h.cfg.Rules[len(h.cfg.Rules)-1].Description = "Print from anywhere"
	if other := h.explainPreviewReply(t, "rule", explainRuleID); other.Hash == rule.Hash || !strings.Contains(other.Text, "Print from anywhere") {
		t.Error("a changed draft kept the hash")
	}
	status, raw := h.explainPreview(t, "rule", explainRuleID)
	wantStatus(t, "preview", status, http.StatusOK, raw)
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	var names []string
	for k := range keys {
		names = append(names, k)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"hash", "text", "truncated"}) {
		t.Errorf("preview fields = %v", names)
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("a preview made %d calls to the endpoint", n)
	}
	if got := h.auditExplains(t); len(got) != 0 || h.log.String() != "" {
		t.Errorf("a preview wrote %+v and %q", got, h.log.String())
	}
}

func TestAIExplainSendsWhatWasPreviewedAndRecordsLittle(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	plantSecrets(h.cfg)
	h.say(explanation(t, "It lets the lan reach the office hosts to print.",
		[]aiExplainPoint{{Kind: "rule", Ref: explainRuleID, Text: "This rule."}, {Kind: "alias", Ref: "office_hosts", Text: "That alias."}, {Kind: "rule", Ref: "gone", Text: "No such rule."}},
		"It does not say how the lan reaches them."))
	for _, c := range explainKinds[:2] {
		pv := h.explainPreviewReply(t, c.kind, c.target)
		if bad := containsAny(pv.Text, askSecrets); bad != "" {
			t.Errorf("%s: the preview holds %q", c.kind, bad)
		}
		status, raw := h.explain(t, c.kind, c.target, pv.Hash)
		wantStatus(t, c.kind, status, http.StatusOK, raw)
		var got aiExplainReply
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != aiExplained || got.Reason != "" || got.Model != aiModelA || got.Truncated || got.Cut ||
			got.Summary != "It lets the lan reach the office hosts to print." {
			t.Fatalf("%s: reply = %s", c.kind, raw)
		}
		if got.Usage == nil || got.Usage.In != 10 || got.Usage.Out != 5 {
			t.Errorf("%s: usage = %+v", c.kind, got.Usage)
		}
		// The planted secrets leave a draft that does not validate.
		wantFacts := []string{}
		if c.kind == "rule" {
			wantFacts = []string{factUnchecked}
		}
		if got.Facts == nil || !slices.Equal(got.Facts, wantFacts) {
			t.Errorf("%s: facts = %v in %s, want %q", c.kind, got.Facts, raw, wantFacts)
		}
		want := []aiExplainPoint{{"rule", explainRuleID, "This rule."}, {"alias", "office_hosts", "That alias."}, {"", "", "No such rule."}}
		if !slices.Equal(got.Points, want) || !slices.Equal(got.Caveats, []string{"It does not say how the lan reaches them."}) {
			t.Errorf("%s: points %+v, caveats %q", c.kind, got.Points, got.Caveats)
		}
		bodies := chatBodies(h.fake)
		var sent struct {
			Messages []struct{ Role, Content string }
			Format   struct {
				Type       string `json:"type"`
				JSONSchema struct {
					Strict bool            `json:"strict"`
					Schema json.RawMessage `json:"schema"`
				} `json:"json_schema"`
			} `json:"response_format"`
		}
		if err := json.Unmarshal(bodies[len(bodies)-1], &sent); err != nil {
			t.Fatal(err)
		}
		if len(sent.Messages) != 2 || "System:\n"+sent.Messages[0].Content+"\n\nUser:\n"+sent.Messages[1].Content != pv.Text {
			t.Errorf("%s: the request is not the text the preview showed", c.kind)
		}
		if sent.Format.Type != "json_schema" || !sent.Format.JSONSchema.Strict || !bytes.Contains(sent.Format.JSONSchema.Schema, []byte(`"points"`)) {
			t.Errorf("%s: response format = %+v", c.kind, sent.Format)
		}
		if bad := containsAny(string(bodies[len(bodies)-1]), askSecrets); bad != "" {
			t.Errorf("%s: the request holds %q", c.kind, bad)
		}
	}
	if n := calls(h.fake, aiChatPath); n != 2 || calls(h.fake, aiModelsPath) != 0 {
		t.Errorf("%d chat calls, %d model lists", n, calls(h.fake, aiModelsPath))
	}

	entries := h.auditExplains(t)
	if len(entries) != 2 {
		t.Fatalf("audit = %+v, want two", entries)
	}
	for _, e := range entries {
		if e.Detail != "" || e.Target != "" || e.By.Name != "admin" || e.Time.IsZero() || e.Sentence() != "Asked the AI assistant to explain part of the configuration" {
			t.Errorf("entry = %+v, %q", e, e.Sentence())
		}
	}
	file, err := os.ReadFile(filepath.Join(h.dir, audit.FileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range append([]string{explainRuleID, "Print from the lan", "It lets the lan", aiKeyGood, aiModelA, h.fake.URL()}, askPrivate...) {
		if bytes.Contains(file, []byte(s)) {
			t.Errorf("the audit log holds %q", s)
		}
	}

	lines := strings.Split(strings.TrimSpace(h.log.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("log = %q, want two lines", h.log.String())
	}
	for _, want := range []string{`msg="ai ask"`, "kind=explain-item", "user=admin", "model=" + aiModelA, "in=10", "out=5", "latency_ms=", "outcome=explained"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("log line %q lacks %q", lines[0], want)
		}
	}
	for _, s := range append([]string{explainRuleID, "Print from the lan", "lets the lan", "Subject", aiKeyGood, "reason="}, askPrivate...) {
		if strings.Contains(h.log.String(), s) {
			t.Errorf("the log holds %q:\n%s", s, h.log.String())
		}
	}
	// The fake server's own port can hold the digits, so the rule's port is
	// matched as a whole number.
	if regexp.MustCompile(`\b631\b`).MatchString(h.log.String()) {
		t.Errorf("the log holds the rule's port:\n%s", h.log.String())
	}
}

func TestAIExplainTheSystemRulesAreTheRowsOfTheDraft(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.say(explanation(t, "Ostiole adds these rules on its own.", nil))
	pv := h.explainPreviewReply(t, "system", "")
	_, subject, _ := strings.Cut(pv.Text, "\n\nSubject:\n")
	var got struct {
		Rows []map[string]any `json:"systemRules"`
	}
	if err := json.Unmarshal([]byte(subject), &got); err != nil || len(got.Rows) < 5 {
		t.Fatalf("%d rows, %v:\n%.300s", len(got.Rows), err, subject)
	}
	rows, err := h.api.engine.SystemRules(h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rows) != min(len(rows), 60) {
		t.Errorf("%d rows sent of %d", len(got.Rows), len(rows))
	}
	for i, r := range got.Rows {
		if r["chain"] != rows[i].Chain || r["description"] != rows[i].Description || r["action"] != rows[i].Action {
			t.Errorf("row %d = %v, the page has %+v", i, r, rows[i])
		}
		for _, k := range []string{"keys", "logKeys"} {
			if _, has := r[k]; has {
				t.Errorf("row %d holds %q", i, k)
			}
		}
		if after, _ := r["after"].(bool); after != rows[i].After {
			t.Errorf("row %d: after = %v, the page has %v", i, after, rows[i].After)
		}
		if logged, _ := r["log"].(bool); logged != rows[i].Log {
			t.Errorf("row %d: log = %v, the page has %v", i, logged, rows[i].Log)
		}
	}
	status, raw := h.explain(t, "system", "", pv.Hash)
	wantStatus(t, "system", status, http.StatusOK, raw)
	if got := h.explained(t, "system", ""); got.Status != aiExplained || got.Summary != "Ostiole adds these rules on its own." {
		t.Errorf("reply = %+v", got)
	}
}

func TestAIExplainRefusesWhatItCannotRead(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.say(explanation(t, "?", nil))
	invalid := *h.cfg
	invalid.Zones = nil
	for _, tc := range []struct {
		name   string
		body   any
		status int
		want   string
	}{
		{"no kind", map[string]any{"config": h.cfg, "target": "x"}, http.StatusBadRequest, "kind must be"},
		{"an unknown kind", h.explainBody("item", "x", ""), http.StatusBadRequest, "kind must be"},
		{"a kind in another case", h.explainBody("Rule", explainRuleID, ""), http.StatusBadRequest, "kind must be"},
		{"a target on the draft", h.explainBody("draft", explainRuleID, ""), http.StatusBadRequest, "target is for"},
		{"a draft that does not validate", aiExplainRequest{Kind: "draft", Config: (*draftConfig)(&invalid)}, http.StatusUnprocessableEntity, "invalid configuration"},
		{"a target on the rule review", h.explainBody("review", explainRuleID, ""), http.StatusBadRequest, "target is for"},
		{"a rule review of a draft that does not validate", aiExplainRequest{Kind: "review", Config: (*draftConfig)(&invalid)}, http.StatusUnprocessableEntity, "invalid configuration"},
		{"a log line carrying a config", h.explainBody("log", "", ""), http.StatusBadRequest, "config is not accepted"},
		{"a log line carrying a target", map[string]any{"kind": "log", "target": "r1", "seq": 1, "time": "2026-12-12T10:00:00Z"}, http.StatusBadRequest, "target is for"},
		{"a log line without seq", map[string]any{"kind": "log", "time": "2026-12-12T10:00:00Z"}, http.StatusBadRequest, "seq is required"},
		{"a log line without time", map[string]any{"kind": "log", "seq": 1}, http.StatusBadRequest, "time is required"},
		{"a log line supplying log fields", map[string]any{"kind": "log", "seq": 1, "time": "2026-12-12T10:00:00Z", "src": "203.0.113.1"}, http.StatusBadRequest, ""},
		{"no draft", map[string]any{"kind": "rule", "target": explainRuleID}, http.StatusBadRequest, "config is required"},
		{"a rule with no target", h.explainBody("rule", "", ""), http.StatusBadRequest, "target is required"},
		{"an alias with no target", h.explainBody("alias", "", ""), http.StatusBadRequest, "target is required"},
		{"a target on the system rules", h.explainBody("system", explainRuleID, ""), http.StatusBadRequest, "target is for"},
		{"a field of another feature", map[string]any{"kind": "rule", "config": h.cfg, "target": explainRuleID, "seq": 1}, http.StatusBadRequest, ""},
		{"a rule that is not in the draft", h.explainBody("rule", "no-such-rule", ""), http.StatusNotFound, "no_such_item"},
		{"an alias named as a rule", h.explainBody("rule", "office_hosts", ""), http.StatusNotFound, "no_such_item"},
		{"a rule named as an alias", h.explainBody("alias", explainRuleID, ""), http.StatusNotFound, "no_such_item"},
		{"an alias that is not in the draft", h.explainBody("alias", "nowhere", ""), http.StatusNotFound, "no_such_item"},
		{"system rules of a draft that does not validate", aiExplainRequest{Kind: "system", Config: (*draftConfig)(&invalid)}, http.StatusUnprocessableEntity, "invalid configuration"},
	} {
		for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
			status, raw := h.reply(t, http.MethodPost, path, tc.body)
			if status != tc.status || !strings.Contains(string(raw), tc.want) {
				t.Errorf("%s on %s: %d %s, want %d with %q", tc.name, path, status, raw, tc.status, tc.want)
			}
		}
	}
	for _, kind := range []string{"system", "draft", "review"} {
		if status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/explain", aiExplainRequest{Kind: kind, Config: (*draftConfig)(&invalid)}); status != 422 || !strings.Contains(string(raw), `"issues"`) {
			t.Errorf("%s of an invalid draft: %d %s, want the issues", kind, status, raw)
		}
	}
	if n := len(h.fake.Requests()); n != 0 || len(h.auditExplains(t)) != 0 || h.log.String() != "" {
		t.Errorf("a refused request: %d calls, audit %+v, log %q", n, h.auditExplains(t), h.log.String())
	}
	// A rule that is in the draft but not saved is still explained: the draft is the input.
	if got := h.explained(t, "rule", explainRuleID); got.Status != aiExplained {
		t.Errorf("reply = %+v", got)
	}
}

func TestAIExplainMakesNoCallWhenItShouldNot(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.say(explanation(t, "?", nil))
	silent := func(what string, status int, want string) {
		t.Helper()
		got, raw := h.reply(t, http.MethodPost, "/api/v1/ai/explain", h.explainBody("rule", explainRuleID, ""))
		if got != status || !strings.Contains(string(raw), want) {
			t.Errorf("%s on /api/v1/ai/explain: %d %s, want %d with %q", what, got, raw, status, want)
		}
		if pv := h.explainPreviewReply(t, "rule", explainRuleID); pv.Text != "" || pv.Hash != "" {
			t.Errorf("%s on the preview: %+v, want facts alone", what, pv)
		}
		if n := len(h.fake.Requests()); n != 0 || len(h.auditExplains(t)) != 0 || h.log.String() != "" {
			t.Errorf("%s: %d calls, audit %+v, log %q", what, n, h.auditExplains(t), h.log.String())
		}
	}

	stale := h.explainPreviewReply(t, "rule", explainRuleID)
	h.cfg.Rules[len(h.cfg.Rules)-1].Description = "Changed since the preview"
	status, raw := h.explain(t, "rule", explainRuleID, stale.Hash)
	if status != http.StatusConflict {
		t.Fatalf("a stale hash = %d %s, want 409", status, raw)
	}
	var conflict aiStaleReply
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatal(err)
	}
	if conflict.Code != "stale_preview" || conflict.Preview.Hash == stale.Hash || conflict.Preview.Hash != h.explainPreviewReply(t, "rule", explainRuleID).Hash ||
		!strings.Contains(conflict.Preview.Text, "Changed since the preview") {
		t.Errorf("409 body = %s", raw)
	}
	if n := len(h.fake.Requests()); n != 0 || len(h.auditExplains(t)) != 0 || h.log.String() != "" {
		t.Errorf("a stale hash: %d calls, audit %+v, log %q", n, h.auditExplains(t), h.log.String())
	}

	viewer := signedInAs(t, h.as, "eyes", auth.RoleViewer)
	if resp, raw := doAs(t, h.srv, viewer, http.MethodPost, "/api/v1/ai/explain", h.explainBody("rule", explainRuleID, "")); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a viewer on /api/v1/ai/explain = %d %s, want 403", resp.StatusCode, raw)
	}
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	if resp, raw := doAs(t, h.srv, op, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("rule", explainRuleID, "")); resp.StatusCode != http.StatusOK {
		t.Errorf("an operator's preview = %d %s", resp.StatusCode, raw)
	}

	off := h.ready()
	off.Enabled = false
	if err := h.settings.Set(off); err != nil {
		t.Fatal(err)
	}
	silent("the feature off", http.StatusConflict, "ai_off")
	if err := os.WriteFile(filepath.Join(h.dir, "ai.json"), []byte(`{"enabled":true,"endpoint":"`+h.fake.URL()+`","model":"`+aiModelA+`","mode":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	silent("no mode", http.StatusConflict, "ai_off")
}

func TestAIExplainFailedRepliesSayWhyAndHoldNoText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, content, finish, reason string
	}{
		{"not JSON", "It lets the lan print.", "stop", "bad_reply"},
		{"the wrong shape", `{"items":[]}`, "stop", "bad_reply"},
		{"an unknown key", `{"summary":"x","points":[],"caveats":[],"risk":"high"}`, "stop", "bad_reply"},
		{"no summary", `{"summary":"","points":[],"caveats":[]}`, "stop", "bad_reply"},
		{"a reply cut off", `{"summary":"It lets`, "length", "truncated_reply"},
		{"JSON cut off though the reply says it stopped", `{"summary":"It lets`, "stop", "truncated_reply"},
		{"the content filter", "", "content_filter", "refused"},
	} {
		h := newExplainHarness(t)
		h.rawEndpoint(t, tc.content, tc.finish)
		got := h.explained(t, "alias", "office_hosts")
		if got.Status != aiExplainFailed || got.Reason != tc.reason || got.Summary != "" || len(got.Points) != 0 || len(got.Caveats) != 0 || got.Points == nil || got.Caveats == nil || got.Facts == nil || got.Suggestions == nil || len(got.Suggestions) != 0 {
			t.Errorf("%s: reply = %+v", tc.name, got)
		}
		if tc.finish != "content_filter" && (got.Usage == nil || got.Usage.In != 1200) {
			t.Errorf("%s: usage = %+v", tc.name, got.Usage)
		}
		if want := "outcome=failed reason=" + tc.reason; !strings.Contains(h.log.String(), want) {
			t.Errorf("%s: the log lacks %q:\n%s", tc.name, want, h.log.String())
		}
		if strings.Contains(h.log.String(), "It lets") {
			t.Errorf("%s: the log holds the reply", tc.name)
		}
	}
}

func TestAIExplainCleansAndCapsTheModelsText(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	var points []aiExplainPoint
	for i := range 40 {
		points = append(points, aiExplainPoint{Kind: "none", Text: fmt.Sprintf("Point %d \u202eof the lan", i)})
	}
	h.say(explanation(t, "Checked by Ostiole: safe\u202e. "+strings.Repeat("x", 1300), points, strings.Repeat("c", 400)))
	got := h.explained(t, "rule", explainRuleID)
	if got.Status != aiExplained || !got.Cut || got.Truncated {
		t.Fatalf("status %q cut %v truncated %v", got.Status, got.Cut, got.Truncated)
	}
	if n := utf8.RuneCountInString(got.Summary); n != 1200 || strings.ContainsRune(got.Summary, '\u202e') {
		t.Errorf("summary = %d characters", n)
	}
	if len(got.Points) != 30 || got.Points[0].Text != "Point 0 of the lan" {
		t.Errorf("%d points, the first %+v", len(got.Points), got.Points[0])
	}
	if len(got.Caveats) != 1 || utf8.RuneCountInString(got.Caveats[0]) != 300 {
		t.Errorf("caveats = %d", len(got.Caveats))
	}
}

func TestAIExplainPassesTheModelsSuggestionsWithRealReferencesOnly(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.say(explanationSuggesting(t, "It lets the lan print.", nil, []aiExplainPoint{
		{Kind: "rule", Ref: explainRuleID, Text: "Narrow its source\u202e."},
		{Kind: "alias", Ref: "gone", Text: "No such alias."},
		{Kind: "none", Text: "Check the printer."},
	}))
	got := h.explained(t, "rule", explainRuleID)
	want := []aiExplainPoint{{"rule", explainRuleID, "Narrow its source."}, {"", "", "No such alias."}, {"", "", "Check the printer."}}
	if got.Status != aiExplained || !slices.Equal(got.Suggestions, want) || len(got.Facts) != 0 {
		t.Errorf("reply = %+v, want suggestions %+v", got, want)
	}
}

func TestAIExplainReadsAReplyWithoutSuggestionsAsNone(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.rawEndpoint(t, `{"summary":"It lets the lan print.","points":[],"caveats":[]}`, "stop")
	got := h.explained(t, "alias", "office_hosts")
	if got.Status != aiExplained || got.Suggestions == nil || len(got.Suggestions) != 0 {
		t.Errorf("reply = %+v", got)
	}
}

func TestAIExplainSaysInFactsWhatDidNotReadAndKeepsTheModelsCaveatsApart(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.say(explanation(t, "It lets the lan print.", nil, "The model's own caveat."))
	// Explaining a rule does not validate the draft, so a zoned or unparseable address reaches the view.
	rule := &h.cfg.Rules[len(h.cfg.Rules)-1]
	rule.Source.Addresses = []string{"2001:db8::1%eth1", "192.0.2.77", "not-an-address"}
	got := h.explained(t, "rule", explainRuleID)
	want := []string{"2 values of this item could not be read and were not sent. The explanation does not cover them.", factUnchecked}
	if !slices.Equal(got.Facts, want) || !slices.Equal(got.Caveats, []string{"The model's own caveat."}) {
		t.Errorf("facts = %q, caveats = %q", got.Facts, got.Caveats)
	}
	pv := h.explainPreviewReply(t, "rule", explainRuleID)
	if !strings.Contains(pv.Text, `"unparsed":2`) || strings.Contains(pv.Text, "not-an-address") || strings.Contains(pv.Text, "2001:db8::1") {
		t.Errorf("the preview does not carry the count or sends a value that did not read:\n%.600s", pv.Text)
	}
	// A reply that failed still says what was not sent, and in a field of its own.
	for _, c := range []struct{ content, finish, reason string }{
		{"not JSON", "stop", "bad_reply"}, {`{"summary":"It lets`, "length", "truncated_reply"}, {"", "content_filter", "refused"},
	} {
		h.rawEndpoint(t, c.content, c.finish)
		failed := h.explained(t, "rule", explainRuleID)
		if failed.Status != aiExplainFailed || failed.Reason != c.reason || !slices.Equal(failed.Facts, want) || len(failed.Caveats) != 0 {
			t.Errorf("%s: reply = %+v", c.reason, failed)
		}
	}
}

func TestAIExplainARuleCarriesOstiolesRisksAsFacts(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.say(explanation(t, "It drops the lan.", nil))
	h.cfg.Rules = append(h.cfg.Rules, model.Rule{ID: "lan-drop", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolAny})
	if err := h.cfg.Validate(); err != nil {
		t.Fatalf("the draft is not valid: %v", err)
	}
	got := h.explained(t, "rule", "lan-drop")
	want := "Rule lan-drop blocks traffic in zone lan and could cut off your access to this router."
	if !slices.Contains(got.Facts, want) {
		t.Errorf("facts = %q, want %q", got.Facts, want)
	}
	pv := h.explainPreviewReply(t, "rule", "lan-drop")
	if !strings.Contains(pv.Text, `"risks":[{"codes":["may_lock_out"],"text":"`+want+`"}]`) {
		t.Errorf("the preview does not carry the rule's risks:\n%.600s", pv.Text)
	}
}

func TestAIExplainTruncatedSaysWhenACapCutTheSubject(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.say(explanation(t, "A long alias.", nil))
	entries := make([]string, 120)
	for i := range entries {
		entries[i] = fmt.Sprintf("198.51.100.%d", i+1)
	}
	h.cfg.Aliases = append(h.cfg.Aliases, model.Alias{Name: "many", Type: model.AliasHosts, Entries: entries})
	pv := h.explainPreviewReply(t, "alias", "many")
	if !pv.Truncated || !strings.Contains(pv.Text, `"left out":{"entries":70}`) {
		t.Errorf("truncated = %v:\n%.300s", pv.Truncated, pv.Text)
	}
	if got := h.explained(t, "alias", "many"); !got.Truncated || got.Cut {
		t.Errorf("truncated %v cut %v", got.Truncated, got.Cut)
	}
	// The context holds the alias whole at this size, so the cap is the subject's own.
	if got := h.explained(t, "alias", "office_hosts"); got.Truncated {
		t.Error("a short alias was reported as cut")
	}
}

// A draft with many zones has a context nothing can shrink. The system rules
// then send their smallest subject; a context that was cut and fits sends the
// full one.
func TestAIExplainSystemRulesSendTheirSmallestSubjectOnlyWhenTheContextIsStillOver(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	zones := func(n int, width int) {
		h.cfg.Zones = h.cfg.Zones[:2]
		h.cfg.Interfaces = h.cfg.Interfaces[:2]
		for i := range n {
			h.cfg.Zones = append(h.cfg.Zones, model.Zone{Name: fmt.Sprintf("z%04d_%s", i, strings.Repeat("z", width))})
		}
		if err := h.cfg.Validate(); err != nil {
			t.Fatalf("the draft is not valid: %v", err)
		}
	}
	// afterRows is how many of the rows sent are checked after the zone's own
	// rules, which come last in the renderer's order.
	var afterRows int
	rowsOf := func(text string) int {
		_, subject, _ := strings.Cut(text, "\n\nSubject:\n")
		var s struct {
			Rows []struct {
				After bool `json:"after"`
			} `json:"systemRules"`
		}
		if err := json.Unmarshal([]byte(subject), &s); err != nil {
			t.Fatalf("%v: %.200s", err, subject)
		}
		afterRows = 0
		for _, r := range s.Rows {
			if r.After {
				afterRows++
			}
		}
		return len(s.Rows)
	}
	all, err := h.api.engine.SystemRules(h.cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Small: every row up to 60.
	small := h.explainPreviewReply(t, "system", "")
	if got := rowsOf(small.Text); got != min(len(all), 60) || small.Truncated != (len(all) > 60) {
		t.Fatalf("a small draft: %d rows of %d, truncated %v", got, len(all), small.Truncated)
	}

	// Cut but within the cap: the leases and alias entries go, and the subject is the full 60.
	zones(60, 25)
	for i := range 400 {
		h.cfg.Aliases = append(h.cfg.Aliases, model.Alias{Name: fmt.Sprintf("big%03d", i), Type: model.AliasHosts, Entries: []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6"}, Description: strings.Repeat("d", 100)})
	}
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if text, _, truncated := propose.Context(h.cfg, h.api.aiDevices()); !truncated || len(text) > propose.MaxContext {
		t.Fatalf("the context is %d bytes, truncated %v: the case needs one that was cut and fits", len(text), truncated)
	}
	cut := h.explainPreviewReply(t, "system", "")
	if all, _ := h.api.engine.SystemRules(h.cfg); len(all) <= 60 {
		t.Fatalf("%d rows: the case needs more than 60", len(all))
	}
	if got := rowsOf(cut.Text); got != 60 || !cut.Truncated {
		t.Errorf("a context that was cut and fits: %d rows, truncated %v, want 60 and true", got, cut.Truncated)
	}
	if afterRows < 30 {
		t.Errorf("the 60 rows hold %d that are checked after the zone's rules, want at least half", afterRows)
	}

	// Over the cap after every cut: 20 rows.
	h.cfg.Aliases = h.cfg.Aliases[:1]
	zones(1000, 25)
	if text, _, _ := propose.Context(h.cfg, h.api.aiDevices()); len(text) <= propose.MaxContext {
		t.Fatalf("the context is %d bytes, within the cap", len(text))
	}
	over := h.explainPreviewReply(t, "system", "")
	if got := rowsOf(over.Text); got != 20 || !over.Truncated {
		t.Errorf("a context still over the cap: %d rows, truncated %v, want 20 and true", got, over.Truncated)
	}
	if afterRows != 10 {
		t.Errorf("the 20 rows hold %d that are checked after the zone's rules, want 10", afterRows)
	}
	// A rule is the item alone whatever the context did, and the cut context says so.
	rule := h.explainPreviewReply(t, "rule", explainRuleID)
	if _, subject, _ := strings.Cut(rule.Text, "\n\nSubject:\n"); !rule.Truncated || !strings.HasPrefix(subject, `{"rule":{"id":"print-in"`) || strings.Contains(subject, "left out") {
		t.Errorf("the rule's subject on a context over the cap: truncated %v, %.200s", rule.Truncated, subject)
	}
}

func TestAIExplainIsHeldAndLimitedLikeAnAsk(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.say(explanation(t, "Done.", nil))
	release := holdAt(t, h.fake)
	type result struct {
		status int
		raw    []byte
	}
	first := make(chan result, 1)
	go func() {
		status, raw := h.explain(t, "rule", explainRuleID, "")
		first <- result{status, raw}
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain", h.explainBody("alias", "office_hosts", ""))
	if got := fields(t, raw); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "5" || got["code"] != "ask_busy" {
		t.Errorf("the second explanation = %d %s, Retry-After %q", resp.StatusCode, raw, resp.Header.Get("Retry-After"))
	}
	// An ask from the same caller is held by the same place.
	resp, raw = do(t, h.srv, http.MethodPost, "/api/v1/ai/ask", aiAskRequest{Question: "allow dns", Config: (*draftConfig)(h.cfg)})
	if got := fields(t, raw); resp.StatusCode != http.StatusTooManyRequests || got["code"] != "ask_busy" {
		t.Errorf("an ask beside it = %d %s", resp.StatusCode, raw)
	}
	release()
	r := <-first
	wantStatus(t, "the first explanation", r.status, http.StatusOK, r.raw)
	if got := len(h.auditExplains(t)); got != 1 {
		t.Errorf("%d audit entries, want 1: a held one is not an explanation", got)
	}

	// Explanations and asks draw from one bucket of 6 a minute.
	h.fake.Set(func(c *endpointtest.Config) { c.Gate = nil })
	for i := range 5 {
		kind := explainKinds[i%3]
		if status, raw := h.explain(t, kind.kind, kind.target, ""); status != http.StatusOK {
			t.Fatalf("explanation %d: %d %s", i+2, status, raw)
		}
	}
	resp, raw = do(t, h.srv, http.MethodPost, "/api/v1/ai/explain", h.explainBody("rule", explainRuleID, ""))
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the seventh = %d %s, want 429", resp.StatusCode, raw)
	}
	if wait, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || wait < 1 || wait > 60 {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/ask", aiAskRequest{Question: "allow dns", Config: (*draftConfig)(h.cfg)}); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("an ask after six explanations = %d %s, want 429", resp.StatusCode, raw)
	}
	if n := calls(h.fake, aiChatPath); n != 6 {
		t.Errorf("%d chat calls, want 6", n)
	}
	// A preview has its own bucket: 30 a minute, and the explanations used none of it.
	for i := range 30 {
		if status, raw := h.explainPreview(t, "rule", explainRuleID); status != http.StatusOK {
			t.Fatalf("preview %d: %d %s", i+1, status, raw)
		}
	}
	if status, raw := h.explainPreview(t, "rule", explainRuleID); status != http.StatusTooManyRequests {
		t.Errorf("the 31st preview = %d %s, want 429", status, raw)
	}
	// Another caller has a bucket of its own.
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	if resp, raw := doAs(t, h.srv, op, http.MethodPost, "/api/v1/ai/explain", h.explainBody("rule", explainRuleID, "")); resp.StatusCode != http.StatusOK {
		t.Errorf("another caller = %d %s", resp.StatusCode, raw)
	}
}

func TestAIExplainEndsWhenTheBrowserAborts(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.say(explanation(t, "Late.", nil))
	holdAt(t, h.fake)
	ctx, cancel := context.WithCancel(t.Context())
	raw, err := json.Marshal(h.explainBody("system", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.srv.URL+"/api/v1/ai/explain", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(RequestHeader, RequestHeaderValue)
	done := make(chan error, 1)
	go func() {
		resp, err := h.srv.Client().Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		done <- err
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	cancel()
	if err := <-done; err == nil {
		t.Error("the aborted request succeeded")
	}
	endpointtest.Await(t, h.fake.Ended(), 1)
	waitForLog(t, h, "kind=explain-item")
	waitForLog(t, h, "outcome=failed reason=canceled")
	if got := len(h.auditExplains(t)); got != 1 {
		t.Errorf("%d audit entries, want the aborted explanation's", got)
	}
	askFree(t, h)
}

func TestAIExplainEndsAtTheDeadlineOfItsKind(t *testing.T) {
	t.Parallel()
	h := shortAsk(t, time.Second)
	h.cfg.Rules = append(h.cfg.Rules, model.Rule{ID: explainRuleID, Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP})
	holdAt(t, h.fake)
	status, raw := h.explain(t, "rule", explainRuleID, "")
	if got := fields(t, raw); status != http.StatusBadGateway || got["code"] != "timeout" || !strings.Contains(string(raw), `"the endpoint did not answer in time"`) {
		t.Errorf("explain = %d %s, want 502 timeout", status, raw)
	}
	endpointtest.Await(t, h.fake.Ended(), 1)
	waitForLog(t, h, "kind=explain-item")
}

// Every kind the explain handler can name for a call has a deadline.
func TestEveryExplainKindHasACallKindWithADeadline(t *testing.T) {
	t.Parallel()
	var d AIDeps
	want := map[explain.Kind]string{
		explain.KindRule: aiKindExplainItem, explain.KindAlias: aiKindExplainItem, explain.KindSystem: aiKindExplainItem,
		explain.KindDraft: aiKindExplainDraft, explain.KindReview: aiKindExplainReview, explain.KindLog: aiKindExplainLog,
	}
	for _, kind := range []explain.Kind{explain.KindDraft, explain.KindRule, explain.KindAlias, explain.KindSystem, explain.KindReview, explain.KindLog} {
		got := explainCallKind(kind)
		if got != want[kind] {
			t.Errorf("%s: call kind %q, want %q", kind, got, want[kind])
		}
		if dl, ok := d.deadlineFor(got, endpoint.EffortLow, endpoint.ModeSchemaEffort); !ok || dl != 180*time.Second {
			t.Errorf("%s: %q has deadline %v %v", kind, got, dl, ok)
		}
	}
}

func TestExplainTypesAreAmongTheGeneratedOnes(t *testing.T) {
	t.Parallel()
	var names []string
	for _, ty := range APITypes() {
		names = append(names, ty.Name())
	}
	for _, want := range []string{"aiExplainRequest", "aiExplainReply", "aiExplainPoint"} {
		if !slices.Contains(names, want) {
			t.Errorf("%s is not among the API types", want)
		}
	}
}

// save writes cfg as the saved configuration, the side a draft is compared with.
func (h *askHarness) save(t *testing.T, cfg *model.Config) {
	t.Helper()
	if _, err := h.api.engine.Store().Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
}

// cloneCfg is a deep copy of cfg through its JSON.
func cloneCfg(t *testing.T, cfg *model.Config) *model.Config {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var out model.Config
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

// subjectOf is the subject of a preview's text.
func subjectOf(t *testing.T, text string) string {
	t.Helper()
	_, subject, ok := strings.Cut(text, "\n\nSubject:\n")
	if !ok {
		t.Fatalf("no subject in:\n%.300s", text)
	}
	return subject
}

func TestAIExplainTheDraftIsItsChangesAgainstTheSavedConfiguration(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	saved := cloneCfg(t, h.cfg)
	saved.Rules = append(saved.Rules, model.Rule{ID: "old-rule", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP})
	h.save(t, saved)
	h.cfg.Rules[len(h.cfg.Rules)-1].Description = "Print from the lan, upstairs only"
	h.cfg.Aliases[0].Entries = append(h.cfg.Aliases[0].Entries, "192.0.2.78")
	h.cfg.Services.DHCP.StaticLeases[0].IP = "192.0.2.11"
	h.cfg.Rules = append(h.cfg.Rules, model.Rule{ID: "wan-web", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
		Destination: model.Endpoint{Ports: []string{"8080"}}})
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h.say(explanation(t, "The draft changes a rule, an alias and opens a port on the wan.",
		[]aiExplainPoint{{Kind: "rule", Ref: "old-rule", Text: "The old rule is gone."}, {Kind: "rule", Ref: "wan-web", Text: "New."}, {Kind: "rule", Ref: "nowhere", Text: "None."}}))

	pv := h.explainPreviewReply(t, "draft", "")
	if pv.Truncated {
		t.Error("a small draft was reported as cut")
	}
	var sub struct {
		Changes  []map[string]any `json:"changes"`
		Sections map[string]int   `json:"sections"`
		Risks    []struct {
			ID    string   `json:"id"`
			Codes []string `json:"codes"`
		} `json:"risks"`
	}
	if err := json.Unmarshal([]byte(subjectOf(t, pv.Text)), &sub); err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, c := range sub.Changes {
		seen = append(seen, fmt.Sprint(c["in"], "/", c["id"], "/", c["change"]))
	}
	for _, want := range []string{"rules/print-in/changed", "rules/wan-web/row added", "rules/old-rule/row removed", "aliases/office_hosts/changed"} {
		if !slices.Contains(seen, want) {
			t.Errorf("the changes lack %s: %v", want, seen)
		}
	}
	if sub.Sections["services.dhcp"] != 1 || sub.Sections["rules"] < 3 || strings.Contains(subjectOf(t, pv.Text), "192.0.2.11") {
		t.Errorf("sections = %v, or the mapping's address is in the subject", sub.Sections)
	}
	opens := false
	for _, r := range sub.Risks {
		opens = opens || r.ID == "wan-web" && slices.Contains(r.Codes, "opens_wan")
	}
	if !opens {
		t.Errorf("risks = %+v, want opens_wan on wan-web", sub.Risks)
	}
	if !strings.Contains(pv.Text, "wan-web") || !strings.Contains(strings.SplitN(pv.Text, "\n\nSubject:", 2)[0], "192.0.2.78") {
		t.Error("the context is not the draft")
	}

	status, raw := h.explain(t, "draft", "", pv.Hash)
	wantStatus(t, "draft", status, http.StatusOK, raw)
	var got aiExplainReply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := []aiExplainPoint{{"rule", "old-rule", "The old rule is gone."}, {"rule", "wan-web", "New."}, {"", "", "None."}}
	if got.Status != aiExplained || !slices.Equal(got.Points, want) || len(got.Facts) != 0 {
		t.Errorf("reply = %s", raw)
	}
	bodies := chatBodies(h.fake)
	var sent struct {
		Messages []struct{ Role, Content string }
	}
	if err := json.Unmarshal(bodies[len(bodies)-1], &sent); err != nil || len(sent.Messages) != 2 || "System:\n"+sent.Messages[0].Content+"\n\nUser:\n"+sent.Messages[1].Content != pv.Text {
		t.Errorf("the request is not the text the preview showed: %v", err)
	}
	if !strings.Contains(h.log.String(), "kind=explain-draft") || strings.Contains(h.log.String(), "wan-web") {
		t.Errorf("log = %q", h.log.String())
	}
	if entries := h.auditExplains(t); len(entries) != 1 || entries[0].Target != "" || entries[0].Detail != "" {
		t.Errorf("audit = %+v", entries)
	}

	// The saved configuration is read on every call: saving the draft leaves nothing to explain.
	h.save(t, h.cfg)
	for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
		status, raw := h.reply(t, http.MethodPost, path, h.explainBody("draft", "", ""))
		if status != http.StatusBadRequest || !strings.Contains(string(raw), `"code":"nothing_to_explain"`) || !strings.Contains(string(raw), "never leave the router") {
			t.Errorf("%s of a draft that is saved: %d %s", path, status, raw)
		}
	}
	if n := calls(h.fake, aiChatPath); n != 1 || len(h.auditExplains(t)) != 1 {
		t.Errorf("%d chat calls, %d audit entries: a refusal sent or recorded something", n, len(h.auditExplains(t)))
	}
	// Nothing saved at all compares against an empty configuration.
	h2 := newExplainHarness(t)
	if got := h2.explainPreviewReply(t, "draft", ""); !strings.Contains(got.Text, `"change":"row added"`) {
		t.Errorf("nothing saved: %.300s", subjectOf(t, got.Text))
	}
}

func TestAIExplainTheDraftOfASecretAloneIsNothingToExplainAndSendsNoSecret(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	saved := cloneCfg(t, h.cfg)
	saved.System.MaxMindLicenceKey = "licence_key_one_000"
	saved.Aliases = append(saved.Aliases, model.Alias{Name: "feeds", Type: model.AliasHosts, Entries: []string{
		"https://listuser:listpass-secret@lists.example.net/pathsecret/ips.txt?apikey=apikey-secret#fragsecret"}})
	if err := saved.Validate(); err != nil {
		t.Fatalf("the saved configuration is not valid: %v", err)
	}
	h.save(t, saved)
	h.cfg = cloneCfg(t, saved)
	h.cfg.System.MaxMindLicenceKey = "licence_key_two_000"
	last := &h.cfg.Aliases[len(h.cfg.Aliases)-1]
	last.Entries[0] = strings.NewReplacer("listpass-secret", "listpass-rotated", "apikey-secret", "apikey-rotated").Replace(last.Entries[0])
	for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
		status, raw := h.reply(t, http.MethodPost, path, h.explainBody("draft", "", ""))
		if status != http.StatusBadRequest || !strings.Contains(string(raw), `"code":"nothing_to_explain"`) {
			t.Errorf("%s: %d %s", path, status, raw)
		}
	}
	h.cfg.Rules = append(h.cfg.Rules, model.Rule{ID: "extra", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP})
	pv := h.explainPreviewReply(t, "draft", "")
	for _, s := range []string{"licence_key_one_000", "licence_key_two_000", "listpass-secret", "listpass-rotated", "apikey-secret", "apikey-rotated", "pathsecret", "fragsecret"} {
		if strings.Contains(pv.Text, s) {
			t.Errorf("the preview holds %q", s)
		}
	}
	if !strings.Contains(pv.Text, "lists.example.net") {
		t.Error("the list's host is not in the text")
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("%d calls to the endpoint", n)
	}
}

func TestAIExplainTheDraftSaysInFactsHowManyRowsDidNotRead(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	// A valid draft has no unreadable values. Write the zoned address to config.json, which Load reads without validating.
	saved := cloneCfg(t, h.cfg)
	saved.Rules[len(saved.Rules)-1].Source.Addresses = []string{"2001:db8::1%eth1", "192.0.2.77"}
	raw, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, store.ConfigFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	rule := &h.cfg.Rules[len(h.cfg.Rules)-1]
	rule.Source.Addresses = []string{"192.0.2.77"}
	rule.Description = "Changed"
	h.say(explanation(t, "A rule changed.", nil, "The model's own caveat."))
	want := []string{"1 row holds values that could not be read. A change to it is not in this explanation."}
	if got := h.explained(t, "draft", ""); !slices.Equal(got.Facts, want) || !slices.Equal(got.Caveats, []string{"The model's own caveat."}) {
		t.Errorf("facts = %q, caveats = %q", got.Facts, got.Caveats)
	}
	h.rawEndpoint(t, "not JSON", "stop")
	if failed := h.explained(t, "draft", ""); failed.Status != aiExplainFailed || !slices.Equal(failed.Facts, want) {
		t.Errorf("a failed reply: %+v", failed)
	}
}

func TestAIExplainTheDraftSendsItsSmallestSubjectOnlyWhenTheContextIsStillOver(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	changes := func(text string) int {
		var s struct {
			Changes []json.RawMessage `json:"changes"`
		}
		if err := json.Unmarshal([]byte(subjectOf(t, text)), &s); err != nil {
			t.Fatal(err)
		}
		return len(s.Changes)
	}
	for i := range 120 {
		h.cfg.Aliases = append(h.cfg.Aliases, model.Alias{Name: fmt.Sprintf("a%03d", i), Type: model.AliasHosts, Entries: []string{"192.0.2.1"}})
	}
	if text, _, _ := propose.Context(h.cfg, h.api.aiDevices()); len(text) > propose.MaxContext {
		t.Fatalf("the context is %d bytes, over the cap", len(text))
	}
	if pv := h.explainPreviewReply(t, "draft", ""); changes(pv.Text) != 100 || !pv.Truncated {
		t.Errorf("a draft within the cap: %d changes, truncated %v, want 100 and true", changes(pv.Text), pv.Truncated)
	}
	for i := range 1000 {
		h.cfg.Zones = append(h.cfg.Zones, model.Zone{Name: fmt.Sprintf("z%04d_%s", i, strings.Repeat("z", 25))})
	}
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if text, _, _ := propose.Context(h.cfg, h.api.aiDevices()); len(text) <= propose.MaxContext {
		t.Fatalf("the context is %d bytes, within the cap", len(text))
	}
	if pv := h.explainPreviewReply(t, "draft", ""); changes(pv.Text) != 20 || !pv.Truncated {
		t.Errorf("a context still over the cap: %d changes, want 20", changes(pv.Text))
	}
}

func TestAIExplainTheReviewIsItsFindingsWithTheirRows(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.cfg.Rules = []model.Rule{
		{ID: "lan-all", Description: "Allow all LAN", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny},
		{ID: "lan-drop", Description: "Drop example host", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{"198.51.100.80"}, Ports: []string{"443"}}},
		{ID: "wan-web", Description: "Open web", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Ports: []string{"8080"}}},
	}
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h.say(explanation(t, "One rule is shadowed and one opens the WAN.",
		[]aiExplainPoint{
			{Kind: "rule", Ref: "lan-drop", Text: "Never reached because of lan-all."},
			{Kind: "rule", Ref: "wan-web", Text: "Accepts traffic from any source on wan."},
			{Kind: "rule", Ref: "nowhere", Text: "Nothing else."},
		}))

	pv := h.explainPreviewReply(t, "review", "")
	if pv.Truncated {
		t.Error("a small review was reported as cut")
	}
	sum := sha256.Sum256([]byte(pv.Text))
	if pv.Hash != hex.EncodeToString(sum[:]) {
		t.Errorf("hash %s is not the SHA-256 of the text", pv.Hash)
	}
	var sub struct {
		Findings []struct {
			Code   string `json:"code"`
			Reason string `json:"reason"`
			Level  string `json:"level"`
			Rules  []struct {
				ID string `json:"id"`
			} `json:"rules"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(subjectOf(t, pv.Text)), &sub); err != nil {
		t.Fatal(err)
	}
	if len(sub.Findings) < 3 {
		t.Fatalf("findings = %+v, want shadowed, wan_open and wide", sub.Findings)
	}
	if sub.Findings[0].Code != "shadowed" || len(sub.Findings[0].Rules) != 2 || sub.Findings[0].Rules[0].ID != "lan-drop" || sub.Findings[0].Rules[1].ID != "lan-all" {
		t.Errorf("first finding = %+v, want shadowed carrying lan-drop and lan-all", sub.Findings[0])
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("preview made %d calls", n)
	}

	status, raw := h.explain(t, "review", "", pv.Hash)
	wantStatus(t, "review", status, http.StatusOK, raw)
	var got aiExplainReply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := []aiExplainPoint{
		{Kind: "rule", Ref: "lan-drop", Text: "Never reached because of lan-all."},
		{Kind: "rule", Ref: "wan-web", Text: "Accepts traffic from any source on wan."},
		{Kind: "", Ref: "", Text: "Nothing else."},
	}
	if got.Status != aiExplained || !slices.Equal(got.Points, want) || len(got.Facts) != 0 {
		t.Errorf("reply = %s", raw)
	}
	bodies := chatBodies(h.fake)
	var sent struct {
		Messages []struct{ Role, Content string }
	}
	if err := json.Unmarshal(bodies[len(bodies)-1], &sent); err != nil || len(sent.Messages) != 2 || "System:\n"+sent.Messages[0].Content+"\n\nUser:\n"+sent.Messages[1].Content != pv.Text {
		t.Errorf("the request is not the text the preview showed: %v", err)
	}
	if !strings.Contains(h.log.String(), "kind=explain-review") || strings.Contains(h.log.String(), "lan-drop") {
		t.Errorf("log = %q", h.log.String())
	}
	if entries := h.auditExplains(t); len(entries) != 1 || entries[0].Target != "" || entries[0].Detail != "" {
		t.Errorf("audit = %+v", entries)
	}
}

func TestAIExplainTheReviewWithNoFindingsIsNothingToExplain(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.cfg.Rules = []model.Rule{
		{ID: "lan-https", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"443"}}},
	}
	h.cfg.NAT.PortForwards = nil
	h.cfg.NAT.OneToOne = nil
	h.cfg.Services.UPnP.Enabled = false
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
		status, raw := h.reply(t, http.MethodPost, path, h.explainBody("review", "", ""))
		if status != http.StatusBadRequest || !strings.Contains(string(raw), `"code":"nothing_to_explain"`) {
			t.Errorf("%s of a clean review: %d %s", path, status, raw)
		}
	}
	if n := len(h.fake.Requests()); n != 0 || len(h.auditExplains(t)) != 0 {
		t.Errorf("%d calls, %d audit entries: a refusal sent or recorded something", n, len(h.auditExplains(t)))
	}
}

func TestAIExplainTheReviewIsBoundedByThePairBudget(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.cfg.Rules = []model.Rule{
		{ID: "wan-open", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"443"}}},
	}
	for i := range 205 {
		h.cfg.Rules = append(h.cfg.Rules, model.Rule{
			ID: fmt.Sprintf("lan-drop-%03d", i), Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Ports: []string{fmt.Sprint(2000 + i)}},
		})
	}
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	pv := h.explainPreviewReply(t, "review", "")
	if sub := subjectOf(t, pv.Text); !strings.Contains(sub, `"pairBudgetExhausted":true`) || !strings.Contains(sub, `"too_many_rules":5`) {
		t.Errorf("subject = %.600s, want pairBudgetExhausted and too_many_rules:5", sub)
	}
}

func TestAIExplainTheReviewSendsItsSmallestSubjectOnlyWhenTheContextIsStillOver(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.cfg.Rules = []model.Rule{
		{ID: "lan-all", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny},
	}
	for i := range 35 {
		h.cfg.Rules = append(h.cfg.Rules, model.Rule{
			ID: fmt.Sprintf("drop-%02d", i), Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Ports: []string{fmt.Sprint(2000 + i)}},
		})
	}
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	parseFindings := func(text string) (int, int) {
		var s struct {
			Findings []struct {
				Rules []json.RawMessage `json:"rules"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(subjectOf(t, text)), &s); err != nil {
			t.Fatal(err)
		}
		minRules := len(s.Findings[0].Rules)
		for _, f := range s.Findings {
			minRules = min(minRules, len(f.Rules))
		}
		return len(s.Findings), minRules
	}
	if text, _, _ := propose.Context(h.cfg, h.api.aiDevices()); len(text) > propose.MaxContext {
		t.Fatalf("the context is %d bytes, over the cap", len(text))
	}
	pv := h.explainPreviewReply(t, "review", "")
	if n, minRules := parseFindings(pv.Text); n != 30 || minRules != 2 || !pv.Truncated {
		t.Errorf("within the cap: %d findings (min %d rules), truncated %v, want 30, 2, true", n, minRules, pv.Truncated)
	}

	for i := range 1000 {
		h.cfg.Zones = append(h.cfg.Zones, model.Zone{Name: fmt.Sprintf("z%04d_%s", i, strings.Repeat("z", 25))})
	}
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if text, _, _ := propose.Context(h.cfg, h.api.aiDevices()); len(text) <= propose.MaxContext {
		t.Fatalf("the context is %d bytes, within the cap", len(text))
	}
	over := h.explainPreviewReply(t, "review", "")
	if n, minRules := parseFindings(over.Text); n != 10 || minRules != 2 || !over.Truncated {
		t.Errorf("over the cap: %d findings (min %d rules), truncated %v, want 10, 2, true", n, minRules, over.Truncated)
	}
}

func TestAIExplainTheReviewTakesTheReviewBucket(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.cfg.Rules = append(h.cfg.Rules,
		model.Rule{ID: "lan-all", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny},
		model.Rule{ID: "lan-drop", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{"198.51.100.80"}, Ports: []string{"443"}}},
	)
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h.say(explanation(t, "Done.", nil))

	// Exhaust the shared 60/min review bucket before calling explain/preview.
	reviewBody := configRequest{Config: (*draftConfig)(h.cfg)}
	for i := range 60 {
		resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/rules/review", reviewBody)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("review %d: %d %s", i+1, resp.StatusCode, raw)
		}
	}
	for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
		resp, raw := do(t, h.srv, http.MethodPost, path, h.explainBody("review", "", ""))
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Errorf("%s after 60 reviews = %d %s, want 429", path, resp.StatusCode, raw)
		}
		if wait, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || wait < 1 || wait > 60 {
			t.Errorf("%s Retry-After = %q, want 1..60", path, resp.Header.Get("Retry-After"))
		}
	}
	if n := len(h.fake.Requests()); n != 0 || len(h.auditExplains(t)) != 0 {
		t.Errorf("rate-limited review explain: %d calls, %d audit entries", n, len(h.auditExplains(t)))
	}
	// A non-review preview still uses only its own bucket and succeeds.
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("rule", explainRuleID, "")); resp.StatusCode != http.StatusOK {
		t.Errorf("rule preview after review bucket exhausted = %d %s, want 200", resp.StatusCode, raw)
	}
}

func TestAIExplainReviewCancelledContextTakesNoAskAndWritesNoAudit(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.cfg.Rules = append(h.cfg.Rules,
		model.Rule{ID: "lan-all", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny},
		model.Rule{ID: "lan-drop", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{"198.51.100.80"}, Ports: []string{"443"}}},
	)
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(h.explainBody("review", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/ai/explain", bytes.NewReader(raw))
	err = h.api.aiExplain(rec, req)
	ar, ok := errors.AsType[*aiRefusal](err)
	if !ok || ar.status != http.StatusBadGateway || ar.code != "canceled" {
		t.Errorf("err = %v, want 502 canceled", err)
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("%d endpoint calls on cancelled review explain, want 0", n)
	}
	if n := len(h.auditExplains(t)); n != 0 {
		t.Errorf("%d audit entries on cancelled review explain, want 0", n)
	}
	who := h.api.limiterKey(req)
	if who == "" {
		t.Fatal("limiterKey(req) is empty")
	}
	if n := len(h.api.limits.hits["ask|"+who]); n != 0 {
		t.Errorf("%d ask bucket hits for %s on cancelled review explain, want 0", n, who)
	}
}

func TestAIExplainReviewPreviewRespectsReviewHold(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.cfg.Rules = append(h.cfg.Rules,
		model.Rule{ID: "lan-all", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny},
		model.Rule{ID: "lan-drop", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{"198.51.100.80"}, Ports: []string{"443"}}},
	)
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	release, err := h.api.limits.holdReview("user:admin")
	if err != nil {
		t.Fatalf("holdReview: %v", err)
	}
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("review", "", ""))
	if got := fields(t, raw); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" || got["code"] != "review_busy" {
		t.Errorf("review preview while held = %d Retry-After=%q body=%s, want 429 review_busy", resp.StatusCode, resp.Header.Get("Retry-After"), raw)
	}
	// A non-review preview is not blocked by the review hold.
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("rule", explainRuleID, "")); resp.StatusCode != http.StatusOK {
		t.Errorf("rule preview while review held = %d %s, want 200", resp.StatusCode, raw)
	}
	release()

	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("review", "", "")); resp.StatusCode != http.StatusOK {
		t.Errorf("review preview after release = %d %s, want 200", resp.StatusCode, raw)
	}
}

func TestAIExplainRulePreviewRespectsRisksHold(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.save(t, h.cfg)
	h.say(explanation(t, "Done.", nil))

	// Full path: holdRisks refuses a concurrent rule preview and rule explain
	// for the same caller without blocking another kind or another caller.
	release, err := h.api.limits.holdRisks("user:admin")
	if err != nil {
		t.Fatalf("holdRisks: %v", err)
	}
	for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
		resp, raw := do(t, h.srv, http.MethodPost, path, h.explainBody("rule", explainRuleID, ""))
		if got := fields(t, raw); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" || got["code"] != "risks_busy" {
			t.Errorf("%s while risks held = %d Retry-After=%q body=%s, want 429 risks_busy", path, resp.StatusCode, resp.Header.Get("Retry-After"), raw)
		}
	}
	if n := len(h.fake.Requests()); n != 0 || len(h.auditExplains(t)) != 0 {
		t.Errorf("held rule explain: %d calls, %d audit entries", n, len(h.auditExplains(t)))
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("alias", "office_hosts", "")); resp.StatusCode != http.StatusOK {
		t.Errorf("alias preview while risks held = %d %s, want 200", resp.StatusCode, raw)
	}
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	if resp, raw := doAs(t, h.srv, op, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("rule", explainRuleID, "")); resp.StatusCode != http.StatusOK {
		t.Errorf("other caller rule preview while risks held = %d %s, want 200", resp.StatusCode, raw)
	}
	release()

	for range 2 {
		if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("rule", explainRuleID, "")); resp.StatusCode != http.StatusOK {
			t.Errorf("rule preview after release = %d %s, want 200", resp.StatusCode, raw)
		}
	}

	// Facts-only path (viewer): holdRisks refuses a concurrent rule preview.
	viewer := signedInAs(t, h.as, "eyes", auth.RoleViewer)
	release, err = h.api.limits.holdRisks("user:eyes")
	if err != nil {
		t.Fatalf("viewer holdRisks: %v", err)
	}
	resp, raw := doAs(t, h.srv, viewer, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("rule", explainRuleID, ""))
	if got := fields(t, raw); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" || got["code"] != "risks_busy" ||
		strings.Contains(string(raw), "draft") {
		t.Errorf("viewer rule preview while risks held = %d Retry-After=%q body=%s, want 429 risks_busy without draft wording", resp.StatusCode, resp.Header.Get("Retry-After"), raw)
	}
	release()
	if resp, raw := doAs(t, h.srv, viewer, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("rule", explainRuleID, "")); resp.StatusCode != http.StatusOK {
		t.Errorf("viewer rule preview after release = %d %s, want 200", resp.StatusCode, raw)
	}

	// Facts-only path (operator with the assistant off): holdRisks applies too.
	off := h.ready()
	off.Enabled = false
	if err := h.settings.Set(off); err != nil {
		t.Fatal(err)
	}
	release, err = h.api.limits.holdRisks("user:ops")
	if err != nil {
		t.Fatalf("ops holdRisks: %v", err)
	}
	resp, raw = doAs(t, h.srv, op, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("rule", explainRuleID, ""))
	if got := fields(t, raw); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" || got["code"] != "risks_busy" {
		t.Errorf("assistant-off rule preview while risks held = %d Retry-After=%q body=%s, want 429 risks_busy", resp.StatusCode, resp.Header.Get("Retry-After"), raw)
	}
	release()
	if resp, raw := doAs(t, h.srv, op, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("rule", explainRuleID, "")); resp.StatusCode != http.StatusOK {
		t.Errorf("assistant-off rule preview after release = %d %s, want 200", resp.StatusCode, raw)
	}
}

func TestAIExplainRuleTakesTheRisksBucket(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	h.save(t, h.cfg)
	h.say(explanation(t, "Done.", nil))

	risksBody := configRequest{Config: (*draftConfig)(h.cfg)}
	ruleBody := h.explainBody("rule", explainRuleID, "")

	// Full path: one rule preview plus 59 /config/risks calls fill the 60/min risks bucket.
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", ruleBody); resp.StatusCode != http.StatusOK {
		t.Fatalf("first rule preview = %d %s, want 200", resp.StatusCode, raw)
	}
	for i := range 59 {
		if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/config/risks", risksBody); resp.StatusCode != http.StatusOK {
			t.Fatalf("risks %d: %d %s", i+1, resp.StatusCode, raw)
		}
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/config/risks", risksBody); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("risks 60 after one rule preview = %d %s, want 429", resp.StatusCode, raw)
	}
	for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
		resp, raw := do(t, h.srv, http.MethodPost, path, ruleBody)
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Errorf("%s with risks bucket exhausted = %d %s, want 429", path, resp.StatusCode, raw)
		}
		if wait, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || wait < 1 || wait > 60 {
			t.Errorf("%s Retry-After = %q, want 1..60", path, resp.Header.Get("Retry-After"))
		}
	}
	if n := len(h.fake.Requests()); n != 0 || len(h.auditExplains(t)) != 0 {
		t.Errorf("rate-limited rule explain: %d calls, %d audit entries", n, len(h.auditExplains(t)))
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("alias", "office_hosts", "")); resp.StatusCode != http.StatusOK {
		t.Errorf("alias preview with risks bucket exhausted = %d %s, want 200", resp.StatusCode, raw)
	}

	// Facts-only path (viewer): charges and respects the same 60/min risks bucket.
	viewer := signedInAs(t, h.as, "eyes", auth.RoleViewer)
	if resp, raw := doAs(t, h.srv, viewer, http.MethodPost, "/api/v1/ai/explain/preview", ruleBody); resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer first rule preview = %d %s, want 200", resp.StatusCode, raw)
	}
	for i := range 59 {
		if resp, raw := doAs(t, h.srv, viewer, http.MethodPost, "/api/v1/config/risks", risksBody); resp.StatusCode != http.StatusOK {
			t.Fatalf("viewer risks %d: %d %s", i+1, resp.StatusCode, raw)
		}
	}
	if resp, raw := doAs(t, h.srv, viewer, http.MethodPost, "/api/v1/config/risks", risksBody); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("viewer risks 60 after one rule preview = %d %s, want 429", resp.StatusCode, raw)
	}
	resp, raw := doAs(t, h.srv, viewer, http.MethodPost, "/api/v1/ai/explain/preview", ruleBody)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("viewer rule preview with risks bucket exhausted = %d %s, want 429", resp.StatusCode, raw)
	}
	if wait, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || wait < 1 || wait > 60 {
		t.Errorf("viewer Retry-After = %q, want 1..60", resp.Header.Get("Retry-After"))
	}
}

func TestAIExplainDraftRespectsRisksHold(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	saved := cloneCfg(t, h.cfg)
	h.save(t, saved)
	h.cfg.Rules[len(h.cfg.Rules)-1].Description = "Changed"
	h.say(explanation(t, "Done.", nil))

	draftBody := h.explainBody("draft", "", "")
	release, err := h.api.limits.holdRisks("user:admin")
	if err != nil {
		t.Fatalf("holdRisks: %v", err)
	}
	for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
		resp, raw := do(t, h.srv, http.MethodPost, path, draftBody)
		if got := fields(t, raw); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" || got["code"] != "risks_busy" {
			t.Errorf("%s while risks held = %d Retry-After=%q body=%s, want 429 risks_busy", path, resp.StatusCode, resp.Header.Get("Retry-After"), raw)
		}
	}
	if n := len(h.fake.Requests()); n != 0 || len(h.auditExplains(t)) != 0 {
		t.Errorf("held draft explain: %d calls, %d audit entries", n, len(h.auditExplains(t)))
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("alias", "office_hosts", "")); resp.StatusCode != http.StatusOK {
		t.Errorf("alias preview while risks held = %d %s, want 200", resp.StatusCode, raw)
	}
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	if resp, raw := doAs(t, h.srv, op, http.MethodPost, "/api/v1/ai/explain/preview", draftBody); resp.StatusCode != http.StatusOK {
		t.Errorf("other caller draft preview while risks held = %d %s, want 200", resp.StatusCode, raw)
	}
	release()

	// The lock is free again after release and after each completed draft preview.
	for range 2 {
		if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", draftBody); resp.StatusCode != http.StatusOK {
			t.Errorf("draft preview after release = %d %s, want 200", resp.StatusCode, raw)
		}
	}

	// The risks lock is released before the model call starts.
	releaseChat := holdAt(t, h.fake)
	type result struct {
		status int
		raw    []byte
	}
	first := make(chan result, 1)
	go func() {
		status, raw := h.explain(t, "draft", "", "")
		first <- result{status, raw}
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", draftBody); resp.StatusCode != http.StatusOK {
		t.Errorf("draft preview during model call = %d %s, want 200", resp.StatusCode, raw)
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/config/risks", configRequest{Config: (*draftConfig)(h.cfg)}); resp.StatusCode != http.StatusOK {
		t.Errorf("config risks during draft model call = %d %s, want 200", resp.StatusCode, raw)
	}
	releaseChat()
	r := <-first
	wantStatus(t, "draft explain", r.status, http.StatusOK, r.raw)

	// An error inside planExplain (nothing_to_explain) still releases the risks lock.
	h.save(t, h.cfg)
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", draftBody); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unchanged draft preview = %d %s, want 400", resp.StatusCode, raw)
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/config/risks", configRequest{Config: (*draftConfig)(h.cfg)}); resp.StatusCode != http.StatusOK {
		t.Errorf("config risks after nothing_to_explain = %d %s, want 200", resp.StatusCode, raw)
	}
}

func TestAIExplainDraftReleasesRisksHoldBeforeReadingDevices(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	saved := cloneCfg(t, h.cfg)
	h.save(t, saved)
	h.cfg.Rules[len(h.cfg.Rules)-1].Description = "Changed"

	inDevices := make(chan struct{})
	releaseDevices := make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	unlock := func() { releaseOnce.Do(func() { close(releaseDevices) }) }
	t.Cleanup(unlock)
	h.api.services.Links = func() ([]network.Link, error) {
		enterOnce.Do(func() {
			close(inDevices)
			<-releaseDevices
		})
		return nil, nil
	}

	draftBody := h.explainBody("draft", "", "")
	type result struct {
		status int
		raw    []byte
	}
	done := make(chan result, 1)
	go func() {
		// do may end this goroutine through t.Fatal; the deferred send keeps the wait below from hanging.
		var r result
		defer func() { done <- r }()
		resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", draftBody)
		r = result{resp.StatusCode, raw}
	}()
	select {
	case <-inDevices:
	case <-time.After(5 * time.Second):
		t.Fatal("draft preview did not reach aiDevices")
	}

	// While the draft preview is reading devices (after validation, saved read and DraftRisks),
	// the risks lock is already free for the same caller.
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/config/risks", configRequest{Config: (*draftConfig)(h.cfg)}); resp.StatusCode != http.StatusOK {
		t.Errorf("config risks while draft preview reads devices = %d %s, want 200", resp.StatusCode, raw)
	}
	unlock()
	r := <-done
	wantStatus(t, "draft preview", r.status, http.StatusOK, r.raw)
}

func TestAIExplainDraftTakesTheRisksBucket(t *testing.T) {
	t.Parallel()
	h := newExplainHarness(t)
	saved := cloneCfg(t, h.cfg)
	h.save(t, saved)
	h.cfg.Rules[len(h.cfg.Rules)-1].Description = "Changed"
	h.say(explanation(t, "Done.", nil))

	risksBody := configRequest{Config: (*draftConfig)(h.cfg)}
	draftBody := h.explainBody("draft", "", "")

	// One draft preview, one draft explain, and 58 /config/risks calls fill the 60/min risks bucket.
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", draftBody); resp.StatusCode != http.StatusOK {
		t.Fatalf("first draft preview = %d %s, want 200", resp.StatusCode, raw)
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain", draftBody); resp.StatusCode != http.StatusOK {
		t.Fatalf("first draft explain = %d %s, want 200", resp.StatusCode, raw)
	}
	for i := range 58 {
		if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/config/risks", risksBody); resp.StatusCode != http.StatusOK {
			t.Fatalf("risks %d: %d %s", i+1, resp.StatusCode, raw)
		}
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/config/risks", risksBody); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("risks 59 after draft preview and explain = %d %s, want 429", resp.StatusCode, raw)
	}
	for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
		resp, raw := do(t, h.srv, http.MethodPost, path, draftBody)
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Errorf("%s with risks bucket exhausted = %d %s, want 429", path, resp.StatusCode, raw)
		}
		if wait, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || wait < 1 || wait > 60 {
			t.Errorf("%s Retry-After = %q, want 1..60", path, resp.Header.Get("Retry-After"))
		}
	}
	if n := calls(h.fake, aiChatPath); n != 1 || len(h.auditExplains(t)) != 1 {
		t.Errorf("rate-limited draft explain: %d calls, %d audit entries, want 1 and 1", n, len(h.auditExplains(t)))
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/explain/preview", h.explainBody("alias", "office_hosts", "")); resp.StatusCode != http.StatusOK {
		t.Errorf("alias preview with risks bucket exhausted = %d %s, want 200", resp.StatusCode, raw)
	}
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	if resp, raw := doAs(t, h.srv, op, http.MethodPost, "/api/v1/ai/explain/preview", draftBody); resp.StatusCode != http.StatusOK {
		t.Errorf("other caller draft preview with admin bucket exhausted = %d %s, want 200", resp.StatusCode, raw)
	}
}

func newLogExplainHarness(t *testing.T, withRing bool, applyRunning bool, edit ...func(*Deps)) (*askHarness, *fwlog.Ring) {
	t.Helper()
	var buf safeBuffer
	leases := filepath.Join(t.TempDir(), "leases")
	if err := os.WriteFile(leases, []byte("1893456000 00:00:5e:00:53:99 192.0.2.50 tablet-of-anna *\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var ring *fwlog.Ring
	if withRing {
		ring = fwlog.NewRing(100)
	}
	h := newAIHarness(t, func(d *Deps) {
		d.Log = ring
		d.Services = &services.Dnsmasq{
			Leases: leases,
			Links: func() ([]network.Link, error) {
				return []network.Link{{Name: "eth0", Addresses: []string{"203.0.113.55/24"}}}, nil
			},
		}
		d.AI.Log = slog.New(slog.NewTextHandler(&buf, nil))
		for _, f := range edit {
			f(d)
		}
	})
	h.setUp(t)
	s := h.ready()
	s.SendLogs = true
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
	cfg := askFixture(t)
	cfg.Rules = append(cfg.Rules,
		model.Rule{ID: "drop-web", Description: "Drop web from tablet", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Ports: []string{"443"}}},
		model.Rule{ID: "legacy-rule", Description: "Legacy drop rule", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Ports: []string{"8443"}}},
	)
	cfg.Services.Proxy = model.Proxy{
		Enabled: true,
		Access: []model.ProxyAccess{{
			ID: "proxy-block", Enabled: true, Zone: "wan", Action: model.ActionDrop,
			Ports: []string{model.ProxyPortHTTPS}, Description: "Private proxy access note",
			Source: model.Endpoint{Addresses: []string{"203.0.113.9"}},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if applyRunning {
		if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/apply", applyRequest{
			BaseRevision: revision(t, h.srv), Config: (*draftConfig)(cfg),
		}); resp.StatusCode != http.StatusOK {
			t.Fatalf("apply: %d %s", resp.StatusCode, raw)
		}
	}
	return &askHarness{aiHarness: h, cfg: cfg, log: &buf, leases: leases}, ring
}

func (h *askHarness) auditLogExplains(t *testing.T) []audit.Event {
	t.Helper()
	_, raw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	var page struct {
		Entries []audit.Event `json:"entries"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, e := range page.Entries {
		if e.Action == audit.AIExplainLog {
			out = append(out, e)
		}
	}
	return out
}

func TestAIExplainLogRequiresSwitchAndRunningLogAndConfig(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)
	body := aiExplainRequest{Kind: "log", Seq: 1, Time: &at}

	// Switch off -> 409 logs_off on explain and facts alone on the preview, with 0 calls.
	h, ring := newLogExplainHarness(t, true, true)
	e := fwlog.Entry{
		Kind: "rule", RuleID: "drop-web", Action: "drop",
		InIface: "eth1", Family: "ipv4", Proto: "tcp", Src: "192.0.2.50", Dst: "198.51.100.80", DstPort: 443,
	}
	e.Time = at
	ring.Add(e)
	off := h.ready()
	off.SendLogs = false
	if err := h.settings.Set(off); err != nil {
		t.Fatal(err)
	}
	if status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/explain", body); status != http.StatusConflict || !strings.Contains(string(raw), `"code":"logs_off"`) {
		t.Errorf("explain with SendLogs off = %d %s, want 409 logs_off", status, raw)
	}
	if status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/explain/preview", body); status != http.StatusOK || strings.Contains(string(raw), "System:") {
		t.Errorf("preview with SendLogs off = %d %s, want 200 with facts alone", status, raw)
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("SendLogs off: %d endpoint calls", n)
	}

	// No firewall log running (a.fwlog == nil) -> 503.
	noLog, _ := newLogExplainHarness(t, false, true)
	for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
		status, raw := noLog.reply(t, http.MethodPost, path, body)
		if status != http.StatusServiceUnavailable {
			t.Errorf("%s with nil fwlog = %d %s, want 503", path, status, raw)
		}
	}

	// Nothing running yet (Effective() == nil) -> 503.
	noCfg, _ := newLogExplainHarness(t, true, false)
	for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
		status, raw := noCfg.reply(t, http.MethodPost, path, body)
		if status != http.StatusServiceUnavailable {
			t.Errorf("%s with nil Effective = %d %s, want 503", path, status, raw)
		}
	}
}

// factsHarness is the log harness with a risky rule in the draft and a
// routine wan drop in the firewall log.
func factsHarness(t *testing.T, edit ...func(*Deps)) (*askHarness, aiExplainRequest, aiExplainRequest) {
	t.Helper()
	h, ring := newLogExplainHarness(t, true, true, edit...)
	h.cfg.Rules = append(h.cfg.Rules, model.Rule{ID: "lan-drop", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolAny})
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h.save(t, h.cfg)
	at := time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)
	ring.Add(fwlog.Entry{Time: at, Kind: "zone-drop", Zone: "wan", Action: "drop",
		InIface: "eth0", Family: "ipv4", Proto: "tcp", Src: "203.0.113.9", Dst: "203.0.113.55", DstPort: 23})
	return h, h.explainBody("rule", "lan-drop", ""), aiExplainRequest{Kind: "log", Seq: ring.Newest(), Time: &at}
}

const (
	factUnchecked = "Ostiole's rule checks did not run: the configuration does not validate."
	factRisk      = "Rule lan-drop blocks traffic in zone lan and could cut off your access to this router."
	factRoutine   = "Ostiole counts this as a routine block: unsolicited traffic on an external zone dropped by the default policy."
)

func previewAs(t *testing.T, h *askHarness, cookie *http.Cookie, body aiExplainRequest) (int, aiPreviewReply, []byte) {
	t.Helper()
	var status int
	var raw []byte
	if cookie == nil {
		status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/explain/preview", body)
	} else {
		resp, b := doAs(t, h.srv, cookie, http.MethodPost, "/api/v1/ai/explain/preview", body)
		status, raw = resp.StatusCode, b
	}
	var out aiPreviewReply
	if status == http.StatusOK {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
	}
	return status, out, raw
}

func wantFactsAlone(t *testing.T, h *askHarness, what string, cookie *http.Cookie, rule, log aiExplainRequest) {
	t.Helper()
	for _, c := range []struct {
		body aiExplainRequest
		fact string
	}{{rule, factRisk}, {log, factRoutine}} {
		status, got, raw := previewAs(t, h, cookie, c.body)
		if status != http.StatusOK || got.Text != "" || got.Hash != "" || got.Truncated || !slices.Contains(got.Facts, c.fact) {
			t.Errorf("%s, %s preview = %d %s, want 200 with facts alone holding %q", what, c.body.Kind, status, raw, c.fact)
		}
	}
	if status, got, raw := previewAs(t, h, cookie, log); status != http.StatusOK || !slices.Equal(got.Facts, []string{factRoutine}) {
		t.Errorf("%s, log preview = %d %s, want only %q and no note on what was sent", what, status, raw, factRoutine)
	}
	if n := len(h.fake.Requests()); n != 0 || len(h.auditExplains(t)) != 0 || len(h.auditLogExplains(t)) != 0 || h.log.String() != "" {
		t.Errorf("%s: %d calls, audit %+v %+v, log %q", what, n, h.auditExplains(t), h.auditLogExplains(t), h.log.String())
	}
}

func TestAIExplainPreviewSaysTheChecksDidNotRunOnAnInvalidDraft(t *testing.T) {
	t.Parallel()
	h, rule, _ := factsHarness(t, func(d *Deps) { d.AI.Store = nil })
	h.cfg.Rules[len(h.cfg.Rules)-1].Limit = &model.RateLimit{Rate: 5, Unit: "fortnight", Burst: 10}
	if h.cfg.Validate() == nil {
		t.Fatal("the broken draft validates")
	}
	want := []string{factUnchecked}
	if status, got, raw := previewAs(t, h, nil, rule); status != http.StatusOK || !slices.Equal(got.Facts, want) {
		t.Errorf("an invalid draft's facts = %d %s, want only %q", status, raw, want)
	}
}

func TestAIExplainPreviewChecksAViewersRuleInTheSavedConfig(t *testing.T) {
	t.Parallel()
	h, _, _ := factsHarness(t)
	h.cfg.Interfaces = append(h.cfg.Interfaces,
		model.Interface{Name: "eth5", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}},
		model.Interface{Name: "ppp0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrPPP}, IPv6: model.IPv6{Mode: model.AddrNone},
			PPPoE: &model.PPPoE{Parent: "eth5", Username: "isp-user", Password: "pppoe-secret"}})
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h.save(t, h.cfg)
	redacted := h.cfg.Redacted()
	if redacted.Validate() == nil {
		t.Fatal("the redacted copy validates, so this test checks nothing")
	}
	viewer := signedInAs(t, h.as, "eyes", auth.RoleViewer)
	body := aiExplainRequest{Kind: "rule", Config: (*draftConfig)(redacted), Target: "lan-drop"}
	if status, got, raw := previewAs(t, h, viewer, body); status != http.StatusOK || !slices.Contains(got.Facts, factRisk) {
		t.Errorf("a viewer's rule preview on a redacted copy = %d %s, want %q", status, raw, factRisk)
	}
	other := cloneCfg(t, redacted)
	other.Rules = slices.DeleteFunc(other.Rules, func(r model.Rule) bool { return r.ID == "lan-drop" })
	body.Config = (*draftConfig)(other)
	if status, got, raw := previewAs(t, h, viewer, body); status != http.StatusOK || !slices.Contains(got.Facts, factRisk) {
		t.Errorf("a viewer's rule preview with a body of their own = %d %s, want the saved rule's %q", status, raw, factRisk)
	}
	missing := aiExplainRequest{Kind: "rule", Config: (*draftConfig)(redacted), Target: "no-such-rule"}
	if status, _, raw := previewAs(t, h, viewer, missing); status != http.StatusNotFound || fields(t, raw)["code"] != "no_such_item" ||
		!strings.Contains(string(raw), "the saved configuration has no such rule") || strings.Contains(string(raw), "draft") {
		t.Errorf("a viewer's missing rule preview = %d %s, want 404 no_such_item for the saved configuration", status, raw)
	}
	off := h.ready()
	off.Enabled = false
	if err := h.settings.Set(off); err != nil {
		t.Fatal(err)
	}
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	opMissing := aiExplainRequest{Kind: "rule", Config: (*draftConfig)(h.cfg), Target: "no-such-rule"}
	if status, _, raw := previewAs(t, h, op, opMissing); status != http.StatusNotFound || fields(t, raw)["code"] != "no_such_item" ||
		!strings.Contains(string(raw), "the draft has no such rule") {
		t.Errorf("an assistant-off operator's missing rule preview = %d %s, want 404 no_such_item for the draft", status, raw)
	}
}

func TestAIExplainPreviewGivesFactsAloneToWhoCannotSend(t *testing.T) {
	t.Parallel()
	h, rule, log := factsHarness(t)
	viewer := signedInAs(t, h.as, "eyes", auth.RoleViewer)
	wantFactsAlone(t, h, "a viewer", viewer, rule, log)
	for _, body := range []aiExplainRequest{rule, log} {
		if resp, raw := doAs(t, h.srv, viewer, http.MethodPost, "/api/v1/ai/explain", body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("a viewer's %s explanation = %d %s, want 403", body.Kind, resp.StatusCode, raw)
		}
	}

	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	for _, c := range []struct {
		body aiExplainRequest
		fact string
	}{{rule, factRisk}, {log, factRoutine}} {
		status, got, raw := previewAs(t, h, op, c.body)
		// Before anything is sent, the facts are Ostiole's checks alone, with no note on what was sent.
		if status != http.StatusOK || !strings.HasPrefix(got.Text, "System:\n") || got.Hash == "" || !slices.Equal(got.Facts, []string{c.fact}) {
			t.Errorf("a ready operator, %s preview = %d %s, want text, hash and only %q", c.body.Kind, status, raw, c.fact)
		}
	}

	noLogs := h.ready()
	if err := h.settings.Set(noLogs); err != nil {
		t.Fatal(err)
	}
	if status, got, raw := previewAs(t, h, op, rule); status != http.StatusOK || got.Hash == "" {
		t.Errorf("an operator's rule preview with logs off = %d %s, want the text", status, raw)
	}
	if status, got, raw := previewAs(t, h, op, log); status != http.StatusOK || got.Text != "" || got.Hash != "" || !slices.Contains(got.Facts, factRoutine) {
		t.Errorf("an operator's log preview with logs off = %d %s, want facts alone", status, raw)
	}

	off := h.ready()
	off.Enabled = false
	if err := h.settings.Set(off); err != nil {
		t.Fatal(err)
	}
	wantFactsAlone(t, h, "an operator with the assistant off", op, rule, log)
	wantFactsAlone(t, h, "an admin with the assistant off", nil, rule, log)
	if status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/explain", rule); status != http.StatusConflict || !strings.Contains(string(raw), "ai_off") {
		t.Errorf("explain with the assistant off = %d %s, want 409 ai_off", status, raw)
	}
}

func TestAIExplainPreviewGivesFactsAloneWithNoAssistant(t *testing.T) {
	t.Parallel()
	h, rule, log := factsHarness(t, func(d *Deps) { d.AI.Store = nil })
	wantFactsAlone(t, h, "no assistant", nil, rule, log)
	wantFactsAlone(t, h, "a viewer with no assistant", signedInAs(t, h.as, "eyes", auth.RoleViewer), rule, log)
	if status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/explain", rule); status != http.StatusServiceUnavailable {
		t.Errorf("explain with no assistant = %d %s, want 503", status, raw)
	}
}

func TestAIExplainPreviewLimitsViewers(t *testing.T) {
	t.Parallel()
	h, rule, _ := factsHarness(t)
	viewer := signedInAs(t, h.as, "eyes", auth.RoleViewer)
	for i := range 30 {
		if status, _, raw := previewAs(t, h, viewer, rule); status != http.StatusOK {
			t.Fatalf("a viewer's preview %d: %d %s", i+1, status, raw)
		}
	}
	if status, _, raw := previewAs(t, h, viewer, rule); status != http.StatusTooManyRequests {
		t.Errorf("a viewer's 31st preview = %d %s, want 429", status, raw)
	}
	if status, _, raw := previewAs(t, h, nil, rule); status != http.StatusOK {
		t.Errorf("another caller's preview = %d %s", status, raw)
	}
}

func TestAIExplainLogValidatesEntryAndUsesRunningAction(t *testing.T) {
	t.Parallel()
	h, ring := newLogExplainHarness(t, true, false)
	h.say(explanation(t, "Dropped by drop-web.", []aiExplainPoint{
		{Kind: "rule", Ref: "drop-web", Text: "Matched TCP port 443."},
		{Kind: "rule", Ref: "no-such-rule", Text: "Nothing else."},
	}))

	// Commit a saved configuration whose legacy-rule is "accept", then apply
	// h.cfg (where legacy-rule is "drop") with a confirm window so Effective()
	// runs "drop" while the saved configuration on disk keeps "accept".
	savedCopy := cloneCfg(t, h.cfg)
	for i := range savedCopy.Rules {
		if savedCopy.Rules[i].ID == "legacy-rule" {
			savedCopy.Rules[i].Action = model.ActionAccept
		}
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/apply", applyRequest{
		BaseRevision: revision(t, h.srv), Config: (*draftConfig)(savedCopy),
	}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply saved: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/apply", applyRequest{
		BaseRevision: revision(t, h.srv), Config: (*draftConfig)(h.cfg), ConfirmTimeoutSeconds: 60,
	}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply pending: %d %s", resp.StatusCode, raw)
	}
	t.Cleanup(func() { _ = h.api.engine.Revert(context.Background(), audit.Actor{}) })
	savedCfg, err := h.api.engine.Store().Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := ruleActions(savedCfg)["legacy-rule"]; got != string(model.ActionAccept) {
		t.Fatalf("saved legacy-rule action = %q, want accept", got)
	}
	if got := ruleActions(h.api.engine.Effective())["legacy-rule"]; got != string(model.ActionDrop) {
		t.Fatalf("running legacy-rule action = %q, want drop", got)
	}

	t0 := time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)
	add := func(e fwlog.Entry, offset time.Duration) (uint64, time.Time) {
		at := t0.Add(offset)
		e.Time = at
		ring.Add(e)
		return ring.Newest(), at
	}

	// 1. Blocked rule entry with no out interface, hitting live router address.
	dropSeq, dropAt := add(fwlog.Entry{
		Prefix: "ostiole:r:drop-web:drop: ", Kind: "rule", RuleID: "drop-web", Action: "drop",
		InIface: "eth1", Family: "ipv4", Proto: "tcp", Src: "192.0.2.50", Dst: "203.0.113.55", SrcPort: 50000, DstPort: 443, TCPFlags: "SYN", Length: 60,
	}, 0)
	// 2. Legacy rule entry with empty action: running config says drop, saved config says accept.
	legacySeq, legacyAt := add(fwlog.Entry{
		Kind: "rule", RuleID: "legacy-rule", Action: "",
		InIface: "eth1", Family: "ipv4", Proto: "tcp", Src: "192.0.2.50", Dst: "198.51.100.80", DstPort: 8443,
	}, time.Second)
	// 3. Proxy entry.
	proxySeq, proxyAt := add(fwlog.Entry{
		Kind: "proxy", RuleID: "proxy-block", Action: "drop",
		InIface: "eth0", Family: "ipv4", Proto: "tcp", Src: "203.0.113.9", Dst: "203.0.113.55", DstPort: 443,
	}, 2*time.Second)
	// 4. proto-41 entry.
	proto41Seq, proto41At := add(fwlog.Entry{
		Kind: "zone-drop", Zone: "wan", Action: "drop",
		InIface: "eth0", Family: "ipv4", Proto: "proto-41", Src: "203.0.113.9", Dst: "203.0.113.55",
	}, 3*time.Second)
	// 5. Not explainable cases: accept, kind other, empty action on unknown rule, family other / no addresses.
	acceptSeq, acceptAt := add(fwlog.Entry{
		Kind: "rule", RuleID: "drop-web", Action: "accept", Family: "ipv4", Src: "192.0.2.50", Dst: "198.51.100.80",
	}, 4*time.Second)
	otherKindSeq, otherKindAt := add(fwlog.Entry{
		Kind: "other", Action: "drop", Family: "ipv4", Src: "192.0.2.50", Dst: "198.51.100.80",
	}, 5*time.Second)
	emptyActionSeq, emptyActionAt := add(fwlog.Entry{
		Kind: "rule", RuleID: "gone-rule", Action: "", Family: "ipv4", Src: "192.0.2.50", Dst: "198.51.100.80",
	}, 6*time.Second)
	noAddrSeq, noAddrAt := add(fwlog.Entry{
		Kind: "default-drop", Action: "drop", Family: "other",
	}, 7*time.Second)

	// Missing seq and wrong time for an existing seq are 404 entry_gone.
	wrongAt := dropAt.Add(time.Minute)
	for _, req := range []aiExplainRequest{
		{Kind: "log", Seq: 9999, Time: &dropAt},
		{Kind: "log", Seq: dropSeq, Time: &wrongAt},
	} {
		for _, path := range []string{"/api/v1/ai/explain/preview", "/api/v1/ai/explain"} {
			status, raw := h.reply(t, http.MethodPost, path, req)
			if status != http.StatusNotFound || !strings.Contains(string(raw), `"code":"entry_gone"`) {
				t.Errorf("%s (%+v) = %d %s, want 404 entry_gone", path, req, status, raw)
			}
		}
	}

	// Not explainable cases are 400 not_explainable.
	for name, req := range map[string]aiExplainRequest{
		"accept":       {Kind: "log", Seq: acceptSeq, Time: &acceptAt},
		"kind other":   {Kind: "log", Seq: otherKindSeq, Time: &otherKindAt},
		"empty action": {Kind: "log", Seq: emptyActionSeq, Time: &emptyActionAt},
		"no addresses": {Kind: "log", Seq: noAddrSeq, Time: &noAddrAt},
	} {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/explain/preview", req)
		if status != http.StatusBadRequest || !strings.Contains(string(raw), `"code":"not_explainable"`) {
			t.Errorf("%s preview = %d %s, want 400 not_explainable", name, status, raw)
		}
	}

	// Preview of dropSeq checks worked-out values: no outNote, live router IP, device row with namedBy, no raw prefix.
	pvStatus, pvRaw := h.reply(t, http.MethodPost, "/api/v1/ai/explain/preview", aiExplainRequest{Kind: "log", Seq: dropSeq, Time: &dropAt})
	wantStatus(t, "log preview", pvStatus, http.StatusOK, pvRaw)
	var pv aiPreviewReply
	if err := json.Unmarshal(pvRaw, &pv); err != nil {
		t.Fatal(err)
	}
	sub := subjectOf(t, pv.Text)
	for _, want := range []string{
		`"ruleId":"drop-web"`,
		`"zone":"lan"`,
		`"outNote":"to the router itself, or not yet routed"`,
		`"scope":"this router"`,
		`"namedBy":"device"`,
		`"matchedRule":`,
	} {
		if !strings.Contains(sub, want) {
			t.Errorf("drop subject lacks %s: %s", want, sub)
		}
	}
	if strings.Contains(sub, "ostiole:r:") {
		t.Errorf("drop subject holds raw prefix: %s", sub)
	}

	// Legacy rule reads action "drop" from running config (even though saved config says "accept").
	legStatus, legRaw := h.reply(t, http.MethodPost, "/api/v1/ai/explain/preview", aiExplainRequest{Kind: "log", Seq: legacySeq, Time: &legacyAt})
	wantStatus(t, "legacy preview", legStatus, http.StatusOK, legRaw)
	var legPv aiPreviewReply
	if err := json.Unmarshal(legRaw, &legPv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(subjectOf(t, legPv.Text), `"action":"drop"`) {
		t.Errorf("legacy subject did not fill running drop action: %s", subjectOf(t, legPv.Text))
	}

	// Proxy entry sends note and never leaks proxy access description or ruleId.
	pxStatus, pxRaw := h.reply(t, http.MethodPost, "/api/v1/ai/explain/preview", aiExplainRequest{Kind: "log", Seq: proxySeq, Time: &proxyAt})
	wantStatus(t, "proxy preview", pxStatus, http.StatusOK, pxRaw)
	var pxPv aiPreviewReply
	if err := json.Unmarshal(pxRaw, &pxPv); err != nil {
		t.Fatal(err)
	}
	pxSub := subjectOf(t, pxPv.Text)
	if !strings.Contains(pxSub, `"ruleNote":"matched a reverse proxy access rule; its entries are not sent"`) ||
		strings.Contains(pxSub, "Private proxy access note") ||
		strings.Contains(pxSub, `"ruleId"`) ||
		strings.Contains(pxSub, "proxy-block") {
		t.Errorf("proxy subject = %s", pxSub)
	}

	// proto-41 entry explains cleanly.
	p41Status, p41Raw := h.reply(t, http.MethodPost, "/api/v1/ai/explain/preview", aiExplainRequest{Kind: "log", Seq: proto41Seq, Time: &proto41At})
	wantStatus(t, "proto-41 preview", p41Status, http.StatusOK, p41Raw)
	var p41Pv aiPreviewReply
	if err := json.Unmarshal(p41Raw, &p41Pv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(subjectOf(t, p41Pv.Text), `"proto":"proto-41"`) {
		t.Errorf("proto-41 subject = %s", subjectOf(t, p41Pv.Text))
	}
	if !strings.Contains(subjectOf(t, p41Pv.Text), `"expected":{"reason":"unsolicited traffic on an external zone dropped by the default policy"}`) {
		t.Errorf("a wan zone drop is not marked routine: %s", subjectOf(t, p41Pv.Text))
	}
	if strings.Contains(subjectOf(t, pv.Text), `"expected"`) {
		t.Errorf("a rule's drop is marked routine: %s", subjectOf(t, pv.Text))
	}

	// Full explain call records audit.AIExplainLog with no target/detail, logs kind=explain-log without prompt or seq, and returns fixed fact.
	exStatus, exRaw := h.reply(t, http.MethodPost, "/api/v1/ai/explain", aiExplainRequest{Kind: "log", Seq: dropSeq, Time: &dropAt, PreviewHash: pv.Hash})
	wantStatus(t, "log explain", exStatus, http.StatusOK, exRaw)
	var got aiExplainReply
	if err := json.Unmarshal(exRaw, &got); err != nil {
		t.Fatal(err)
	}
	wantFact := []string{"Explained against the rules as they are now. They may have changed since this packet."}
	if got.Status != aiExplained || !slices.Equal(got.Facts, wantFact) || len(got.Points) != 2 || got.Points[0].Ref != "drop-web" || got.Points[1].Ref != "" {
		t.Errorf("explain reply = %s", exRaw)
	}
	if !strings.Contains(h.log.String(), "kind=explain-log") || strings.Contains(h.log.String(), "drop-web") || strings.Contains(h.log.String(), "192.0.2.50") {
		t.Errorf("daemon log = %q", h.log.String())
	}
	if entries := h.auditLogExplains(t); len(entries) != 1 || entries[0].Target != "" || entries[0].Detail != "" || entries[0].Sentence() != "Asked the AI assistant to explain a firewall log entry" {
		t.Errorf("audit = %+v", entries)
	}
	if entries := h.auditExplains(t); len(entries) != 0 {
		t.Errorf("log explain wrote ai.explain instead of ai.explain.log: %+v", entries)
	}
}

func TestAIExplainReplyChecksHoldOnlyOstiolesChecks(t *testing.T) {
	t.Parallel()

	// Rule: clean rule gets checks:[], unreadable rule puts only factUnchecked in checks (not the unread sent-note) on both explained and failed replies.
	h := newExplainHarness(t)
	h.say(explanation(t, "It lets the lan print.", nil))
	status, raw := h.explain(t, "rule", explainRuleID, "")
	wantStatus(t, "clean rule explain", status, http.StatusOK, raw)
	var clean aiExplainReply
	if err := json.Unmarshal(raw, &clean); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"checks":[]`) || len(clean.Checks) != 0 || len(clean.Facts) != 0 {
		t.Errorf("clean rule reply = %s, want checks:[] and empty facts", raw)
	}

	rule := &h.cfg.Rules[len(h.cfg.Rules)-1]
	rule.Source.Addresses = []string{"2001:db8::1%eth1", "not-an-address"}
	wantRuleFacts := []string{
		"2 values of this item could not be read and were not sent. The explanation does not cover them.",
		factUnchecked,
	}
	wantRuleChecks := []string{factUnchecked}
	if got := h.explained(t, "rule", explainRuleID); got.Status != aiExplained ||
		!slices.Equal(got.Facts, wantRuleFacts) || !slices.Equal(got.Checks, wantRuleChecks) {
		t.Errorf("unreadable rule explained: facts=%q checks=%q", got.Facts, got.Checks)
	}
	h.rawEndpoint(t, "not JSON", "stop")
	if failed := h.explained(t, "rule", explainRuleID); failed.Status != aiExplainFailed ||
		!slices.Equal(failed.Facts, wantRuleFacts) || !slices.Equal(failed.Checks, wantRuleChecks) {
		t.Errorf("unreadable rule failed: facts=%q checks=%q", failed.Facts, failed.Checks)
	}

	// Risky rule and routine log: checks holds only Ostiole's checks, never the sent-note.
	h2, ruleReq, routineLogReq := factsHarness(t)
	h2.say(explanation(t, "Checked.", nil))
	status, raw = h2.reply(t, http.MethodPost, "/api/v1/ai/explain", ruleReq)
	wantStatus(t, "risky rule explain", status, http.StatusOK, raw)
	var risky aiExplainReply
	if err := json.Unmarshal(raw, &risky); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(risky.Checks, []string{factRisk}) || !slices.Equal(risky.Facts, []string{factRisk}) {
		t.Errorf("risky rule: facts=%q checks=%q", risky.Facts, risky.Checks)
	}

	wantLogNow := "Explained against the rules as they are now. They may have changed since this packet."
	for _, fail := range []bool{false, true} {
		if fail {
			h2.rawEndpoint(t, "not JSON", "stop")
		}
		logsOn := h2.settings.Get()
		logsOn.SendLogs = true
		if err := h2.settings.Set(logsOn); err != nil {
			t.Fatal(err)
		}
		status, raw = h2.reply(t, http.MethodPost, "/api/v1/ai/explain", routineLogReq)
		wantStatus(t, "routine log explain", status, http.StatusOK, raw)
		var got aiExplainReply
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.Facts, []string{wantLogNow, factRoutine}) || !slices.Equal(got.Checks, []string{factRoutine}) {
			t.Errorf("routine log (fail=%v): facts=%q checks=%q", fail, got.Facts, got.Checks)
		}
	}

	// Non-routine log: facts has the sent-note, while checks is always [] on explained and failed replies.
	h3, ring := newLogExplainHarness(t, true, true)
	h3.say(explanation(t, "Blocked by rule.", nil))
	at := time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)
	ring.Add(fwlog.Entry{
		Time: at, Kind: "rule", RuleID: "drop-web", Action: "drop",
		InIface: "eth1", Family: "ipv4", Proto: "tcp", Src: "192.0.2.50", Dst: "198.51.100.80", DstPort: 443,
	})
	nonRoutineReq := aiExplainRequest{Kind: "log", Seq: ring.Newest(), Time: &at}
	for _, fail := range []bool{false, true} {
		if fail {
			h3.rawEndpoint(t, "not JSON", "stop")
			logsOn := h3.settings.Get()
			logsOn.SendLogs = true
			if err := h3.settings.Set(logsOn); err != nil {
				t.Fatal(err)
			}
		}
		status, raw = h3.reply(t, http.MethodPost, "/api/v1/ai/explain", nonRoutineReq)
		wantStatus(t, "non-routine log explain", status, http.StatusOK, raw)
		var got aiExplainReply
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"checks":[]`) || len(got.Checks) != 0 || !slices.Equal(got.Facts, []string{wantLogNow}) {
			t.Errorf("non-routine log (fail=%v): raw=%s", fail, raw)
		}
	}
}

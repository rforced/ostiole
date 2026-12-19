package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/endpoint/endpointtest"
	"ostiole/internal/ai/propose"
)

// callJob is a job that sends two fixed lines as kind, with nothing to say
// for a preview.
func callJob(kind string) aiJob {
	return aiJob{
		kind: kind, who: "system:test", user: "system",
		plan:   func(endpoint.Mode) (string, string, string, error) { return "system line", "user line", "hash-1", nil },
		schema: propose.Schema(),
	}
}

func callStatus(t *testing.T, err error) (int, string) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	code := ""
	if ar, ok := errors.AsType[*aiRefusal](err); ok {
		code = ar.code
	}
	if rl, ok := errors.AsType[*rateLimited](err); ok {
		code = rl.code
	}
	return statusFor(err), code
}

// Every kind aiCall serves has a deadline of its own, scaled by the effort
// on a mode that sends it, and a kind nobody named has none, so it fails here
// and never runs under another kind's limit.
func TestAICallKindsHaveDeadlines(t *testing.T) {
	t.Parallel()
	const s = time.Second
	explains := []string{aiKindExplainDraft, aiKindExplainItem, aiKindExplainReview, aiKindExplainLog}
	for _, tc := range []struct {
		effort             endpoint.Effort
		mode               endpoint.Mode
		ask, report, probe time.Duration
	}{
		{"", endpoint.ModeSchemaEffort, 180 * s, 90 * s, 120 * s},
		{endpoint.EffortLow, endpoint.ModeSchemaCompletionEffort, 180 * s, 90 * s, 120 * s},
		{endpoint.EffortDefault, endpoint.ModeSchemaEffort, 300 * s, 180 * s, 180 * s},
		{endpoint.EffortMedium, endpoint.ModeSchemaEffort, 300 * s, 180 * s, 180 * s},
		{endpoint.EffortHigh, endpoint.ModeSchemaCompletionEffort, 480 * s, 240 * s, 240 * s},
		// A mode that sends no effort runs at the endpoint's default, but the
		// probe tries the effort modes first and keeps the effort's limit.
		{endpoint.EffortLow, endpoint.ModeSchema, 300 * s, 180 * s, 120 * s},
		{endpoint.EffortHigh, endpoint.ModeObject, 300 * s, 180 * s, 240 * s},
		{"", endpoint.ModePrompt, 300 * s, 180 * s, 120 * s},
	} {
		var d AIDeps
		want := map[string]time.Duration{"ask": tc.ask, "report": tc.report, "probe": tc.probe, "list": 30 * s}
		for _, kind := range explains {
			want[kind] = tc.ask
		}
		for kind, w := range want {
			if got, ok := d.deadlineFor(kind, tc.effort, tc.mode); !ok || got != w {
				t.Errorf("%s at %q in %s: %v %v, want %v", kind, tc.effort, tc.mode, got, ok, w)
			}
		}
	}
	short := AIDeps{askTimeout: s, reportTimeout: 2 * s, probeTimeout: 3 * s, listTimeout: 4 * s}
	for kind, want := range map[string]time.Duration{"ask": s, "report": 2 * s, "probe": 3 * s, "list": 4 * s, aiKindExplainItem: s} {
		if got, _ := short.deadlineFor(kind, endpoint.EffortHigh, endpoint.ModeSchemaEffort); got != want {
			t.Errorf("%s ignores the deadline a test sets: %v, want %v", kind, got, want)
		}
	}
	var d AIDeps
	if got, ok := d.deadlineFor("explain-typo", endpoint.EffortHigh, endpoint.ModeSchemaEffort); ok || got != 0 {
		t.Errorf("an unnamed kind has a deadline: %v %v", got, ok)
	}

	h := newAskHarness(t)
	_, _, err := h.api.aiCall(t.Context(), callJob("explain-typo"))
	if status, _ := callStatus(t, err); status != http.StatusInternalServerError {
		t.Errorf("an unnamed kind = %d %v, want 500", status, err)
	}
	if n := len(h.fake.Requests()); n != 0 || h.log.String() != "" {
		t.Errorf("an unnamed kind made %d calls and logged %q", n, h.log.String())
	}
}

// The refusals before the call come in the order of the contract, and none of
// them writes a line or runs the audit hook.
func TestAICallRefusesBeforeItCalls(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	audited := 0
	job := callJob("report")
	job.audit = func() { audited++ }
	switchOff := true
	job.needs = func(ai.Settings) *aiRefusal {
		if switchOff {
			return &aiRefusal{status: http.StatusConflict, code: "report_ai_off", msg: "off"}
		}
		return nil
	}
	expect := func(what string, err error, status int, code string) {
		t.Helper()
		if got, gotCode := callStatus(t, err); got != status || gotCode != code {
			t.Errorf("%s: %d %q (%v), want %d %q", what, got, gotCode, err, status, code)
		}
	}

	off := h.ready()
	off.Enabled = false
	if err := h.settings.Set(off); err != nil {
		t.Fatal(err)
	}
	_, _, err := h.api.aiCall(t.Context(), job)
	expect("assistant off, switch off", err, http.StatusConflict, "ai_off")

	if err := h.settings.Set(h.ready()); err != nil {
		t.Fatal(err)
	}
	_, _, err = h.api.aiCall(t.Context(), job)
	expect("the feature's switch off", err, http.StatusConflict, "report_ai_off")

	switchOff = false
	release, err := h.api.limits.hold(job.who)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = h.api.aiCall(t.Context(), job)
	expect("a call of this caller waiting", err, http.StatusTooManyRequests, "ask_busy")
	release()

	plain := errors.New("plan broke")
	broken := job
	broken.plan = func(endpoint.Mode) (string, string, string, error) { return "", "", "", plain }
	_, _, err = h.api.aiCall(t.Context(), broken)
	if !errors.Is(err, plain) {
		t.Errorf("a plan error = %v, want it as it is", err)
	}

	stale := job
	stale.previewHash = "hash-0"
	stale.stale = func() any { return map[string]string{"code": "stale_preview"} }
	_, _, err = h.api.aiCall(t.Context(), stale)
	if s, ok := errors.AsType[*aiStale](err); !ok || s.Body.(map[string]string)["code"] != "stale_preview" {
		t.Errorf("a stale hash = %v, want *aiStale with the body", err)
	}

	if audited != 0 || h.log.String() != "" || len(h.fake.Requests()) != 0 {
		t.Errorf("refusals audited %d times, logged %q, made %d calls", audited, h.log.String(), len(h.fake.Requests()))
	}
	h.api.limits.mu.Lock()
	held := h.api.limits.asking
	h.api.limits.mu.Unlock()
	if held != 0 {
		t.Errorf("%d places still held", held)
	}
}

// The audit hook runs once, after the local checks and before the call. An
// empty bucket is "ask"; a bucket that does not exist is a 500 that makes no
// call and runs no hook.
func TestAICallBuckets(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	h.say(`{"items":[],"warnings":[],"explanation":"ok"}`)
	job := callJob("report")
	job.bucket = "report"
	atAudit := -1
	job.audit = func() { atAudit = len(h.fake.Requests()) }
	reply, log, err := h.api.aiCall(t.Context(), job)
	if err != nil {
		t.Fatal(err)
	}
	if atAudit != 0 || len(h.fake.Requests()) != 1 {
		t.Errorf("audit saw %d calls, the endpoint got %d", atAudit, len(h.fake.Requests()))
	}
	if reply.Text == "" || log == nil || log.kind != "report" || log.user != "system" || log.in == 0 {
		t.Errorf("reply %+v log %+v", reply, log)
	}
	if h.log.String() != "" {
		t.Errorf("a success is the caller's to log: %q", h.log.String())
	}
	log.outcome = "ok"
	log.write(t.Context(), h.api.assistant.Log)
	if !strings.Contains(h.log.String(), "kind=report") {
		t.Errorf("the line has no kind: %s", h.log.String())
	}

	// The report bucket is its own: six a minute, and the ask bucket is untouched.
	for range 5 {
		if _, _, err := h.api.aiCall(t.Context(), job); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err = h.api.aiCall(t.Context(), job)
	if _, ok := errors.AsType[*rateLimited](err); !ok {
		t.Errorf("a seventh report call in a minute = %v, want a rate limit", err)
	}
	job.bucket = ""
	if _, _, err := h.api.aiCall(t.Context(), job); err != nil {
		t.Errorf("the ask bucket after six report calls: %v", err)
	}

	calls := len(h.fake.Requests())
	job.bucket = "no-such-bucket"
	called := false
	job.audit = func() { called = true }
	_, _, err = h.api.aiCall(t.Context(), job)
	if status, _ := callStatus(t, err); status != http.StatusInternalServerError {
		t.Errorf("an unknown bucket = %d %v, want 500", status, err)
	}
	if _, ok := errors.AsType[*rateLimited](err); ok || called || len(h.fake.Requests()) != calls {
		t.Errorf("an unknown bucket read as a limit (%v), ran the hook (%v) or called the endpoint", ok, called)
	}
}

// A failed call has its line written by aiCall, the refusal names no
// deadline, and both places come back.
func TestAICallEndsAtItsDeadline(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	h.api.assistant.reportTimeout = time.Second
	holdAt(t, h.fake)
	_, log, err := h.api.aiCall(t.Context(), callJob("report"))
	if status, code := callStatus(t, err); status != http.StatusBadGateway || code != "timeout" || log != nil ||
		err.Error() != "the endpoint did not answer in time" {
		t.Errorf("a stalled endpoint = %v", err)
	}
	endpointtest.Await(t, h.fake.Ended(), 1)
	line := h.log.String()
	for _, want := range []string{"kind=report", "outcome=failed reason=timeout"} {
		if !strings.Contains(line, want) {
			t.Errorf("the log lacks %q: %s", want, line)
		}
	}
	h.api.limits.mu.Lock()
	defer h.api.limits.mu.Unlock()
	if h.api.limits.asking != 0 || len(h.api.limits.busy) != 0 {
		t.Errorf("places still held: %d, %v", h.api.limits.asking, h.api.limits.busy)
	}
}

// A call with no request ends when the daemon stops.
func TestAICallContextEndsAtShutdown(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	ctx, cancel := h.api.aiCallContext(context.Background(), 90*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		t.Fatal(err)
	}
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > 90*time.Second {
		t.Errorf("deadline %v %v, want within 90 seconds", dl, ok)
	}
	h.api.endStreams()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the call went on after the daemon stopped")
	}
}

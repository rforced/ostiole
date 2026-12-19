package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/endpoint/endpointtest"
)

type probeBody struct {
	Effort         *string `json:"reasoning_effort"`
	MaxTokens      int     `json:"max_tokens"`
	MaxCompletion  int     `json:"max_completion_tokens"`
	ResponseFormat *struct {
		Type string `json:"type"`
	} `json:"response_format"`
}

func probeBodies(t *testing.T, h *aiHarness, from int) []probeBody {
	t.Helper()
	var out []probeBody
	for _, r := range h.fake.Requests()[from:] {
		var b probeBody
		if err := json.Unmarshal(r.Body, &b); err != nil {
			t.Fatalf("probe body %s: %v", r.Body, err)
		}
		out = append(out, b)
	}
	return out
}

// Endpoint default sends no effort, so the probe skips the rung that carries
// one with max_completion_tokens and stores the plain schema mode, even on an
// endpoint that would take that rung.
func TestAIProbeAtEndpointDefaultSkipsTheCompletionEffortRung(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.saveOff(t)
	h.fake.Set(func(c *endpointtest.Config) {
		c.Modes = []string{"schema-completion-effort", "schema", "object", "prompt"}
	})
	from := len(h.fake.Requests())
	h.expectCalls(t, "endpoint default", 2, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelA, "effort": "default"})
		wantStatus(t, "save", status, http.StatusOK, raw)
		if got := fields(t, raw); got["mode"] != "schema" || got["effort"] != "default" || got["enabled"] != true {
			t.Errorf("reply = %s", raw)
		}
	})
	bodies := probeBodies(t, h, from)
	for i, b := range bodies {
		if b.Effort != nil || b.MaxTokens > 16000 || b.MaxCompletion > 16000 {
			t.Errorf("probe %d sent an effort or a raised limit: %+v", i+1, b)
		}
	}
	if len(bodies) == 2 && (bodies[1].MaxCompletion != 16000 || bodies[1].MaxTokens != 0) {
		t.Errorf("second probe is not the schema rung: %+v", bodies[1])
	}
	if s := h.settings.Get(); s.Effort != endpoint.EffortDefault || s.Mode != endpoint.ModeSchema || !s.Enabled {
		t.Errorf("stored = %v", s)
	}
}

// At low the probe tries the completion-effort rung after schema-effort is
// refused, and stores it with the effort on the wire.
func TestAIProbeAtLowLandsOnTheCompletionEffortRung(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.saveOff(t)
	h.fake.Set(func(c *endpointtest.Config) {
		c.Modes = []string{"schema-completion-effort", "schema", "object", "prompt"}
	})
	from := len(h.fake.Requests())
	h.expectCalls(t, "low", 2, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelA, "effort": "low"})
		wantStatus(t, "save", status, http.StatusOK, raw)
		if got := fields(t, raw); got["mode"] != "schema-completion-effort" || got["effort"] != "low" {
			t.Errorf("reply = %s", raw)
		}
	})
	bodies := probeBodies(t, h, from)
	if len(bodies) == 2 {
		b := bodies[1]
		if b.Effort == nil || *b.Effort != "low" || b.MaxTokens != 0 || b.MaxCompletion != 16000 ||
			b.ResponseFormat == nil || b.ResponseFormat.Type != "json_schema" {
			t.Errorf("second probe = %+v", b)
		}
	}
	if s := h.settings.Get(); s.Effort != endpoint.EffortLow || s.Mode != endpoint.ModeSchemaCompletionEffort || !s.Enabled {
		t.Errorf("stored = %v", s)
	}
}

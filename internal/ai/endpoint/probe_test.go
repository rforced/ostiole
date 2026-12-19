package endpoint

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint/endpointtest"
)

func modeNames(reqs []endpointtest.Request) []string {
	var out []string
	for _, r := range reqs {
		out = append(out, endpointtest.ModeOf(r.Body))
	}
	return out
}

func strs(modes ...Mode) []string {
	out := make([]string, len(modes))
	for i, m := range modes {
		out[i] = string(m)
	}
	return out
}

func TestProbeStopsAtTheFirstRungTheEndpointAccepts(t *testing.T) {
	t.Parallel()
	for i, want := range Modes() {
		c, fake := newFake(t, endpointtest.Config{Modes: strs(Modes()[i:]...), Key: testKey})
		got, err := c.Probe(t.Context(), testKey, testReq(ModePrompt))
		if err != nil || got != want {
			t.Errorf("accepts from %s: %q, %v", want, got, err)
		}
		if seen := modeNames(fake.Requests()); !slices.Equal(seen, strs(Modes()[:i+1]...)) {
			t.Errorf("accepts from %s: tried %v", want, seen)
		}
	}
}

func TestProbeOrder(t *testing.T) {
	t.Parallel()
	if got := Modes(); !slices.Equal(got, []Mode{"schema-effort", "schema-completion-effort", "schema", "object", "prompt"}) {
		t.Errorf("Modes() = %v", got)
	}
	for _, m := range Modes() {
		if !m.Valid() || m.SchemaInText() != (m == ModeObject || m == ModePrompt) {
			t.Errorf("mode %q: valid %v, schema in text %v", m, m.Valid(), m.SchemaInText())
		}
		if m.SendsEffort() != (m == ModeSchemaEffort || m == ModeSchemaCompletionEffort) {
			t.Errorf("mode %q: sends effort %v", m, m.SendsEffort())
		}
	}
	for _, m := range []Mode{"", "json", "Schema", "schema-effort "} {
		if m.Valid() {
			t.Errorf("mode %q is valid", m)
		}
	}
	// The slice a caller gets is not the one the probe walks.
	Modes()[0] = "x"
	if Modes()[0] != ModeSchemaEffort {
		t.Error("a caller changed the ladder")
	}
}

func TestProbeSendsTheRealRequestWithTheAsksCap(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{Modes: []string{}})
	r := testReq("")
	r.Mode = ModeObject
	_, err := c.Probe(t.Context(), testKey, r)
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonRequest {
		t.Fatalf("err = %v", err)
	}
	reqs := fake.Requests()
	if len(reqs) != 5 {
		t.Fatalf("%d requests, want 5", len(reqs))
	}
	for i, req := range reqs {
		m := decodeBody(t, req)
		capField := "max_tokens"
		if Modes()[i] == ModeSchemaCompletionEffort || Modes()[i] == ModeSchema {
			capField = "max_completion_tokens"
		}
		if string(m[capField]) != "16000" {
			t.Errorf("rung %d: %s = %s", i, capField, m[capField])
		}
		if hasSchema := strings.Contains(string(req.Body), testSchema); hasSchema != (i < 3) {
			t.Errorf("rung %d: schema sent = %v", i, hasSchema)
		}
		if !strings.Contains(string(req.Body), "be brief") || !strings.Contains(string(req.Body), "example-model") {
			t.Errorf("rung %d: body = %s", i, req.Body)
		}
		if req.Header.Get("Authorization") != "Bearer "+testKey {
			t.Errorf("rung %d: Authorization = %q", i, req.Header.Get("Authorization"))
		}
	}
}

func TestProbeStopsOnThese(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status int
		code   string
		reason Reason
	}{
		{401, "", ReasonAuth},
		{403, "", ReasonAuth},
		{404, "", ReasonModel},
		{402, "", ReasonQuota},
		{429, "", ReasonUpstream},
		{500, "", ReasonUpstream},
		{502, "", ReasonUpstream},
		{503, "", ReasonUpstream},
		{413, "", ReasonTooLarge},
		{405, "", ReasonUpstream},
		{307, "", ReasonUpstream},
	} {
		c, fake := newFake(t, endpointtest.Config{ChatStatus: tc.status, ChatCode: tc.code})
		got, err := c.Probe(t.Context(), "", testReq(""))
		e, ok := errors.AsType[*Error](err)
		if !ok || got != "" || e.Reason != tc.reason || e.Status != tc.status {
			t.Errorf("%d: %q, %v", tc.status, got, err)
		}
		if n := len(fake.Requests()); n != 1 {
			t.Errorf("%d: %d requests, want 1", tc.status, n)
		}
	}
}

func TestProbeStepsOnARefusal(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status int
		code   string
		reason Reason
	}{
		{400, "bad_request", ReasonRequest},
		{422, "", ReasonRequest},
		{501, "", ReasonRequest},
	} {
		c, fake := newFake(t, endpointtest.Config{ChatStatus: tc.status, ChatCode: tc.code})
		_, err := c.Probe(t.Context(), "", testReq(""))
		e, ok := errors.AsType[*Error](err)
		if !ok || e.Reason != tc.reason || e.Status != tc.status {
			t.Errorf("%d %s: err = %v", tc.status, tc.code, err)
		}
		if seen := modeNames(fake.Requests()); len(seen) != 5 {
			t.Errorf("%d %s: %d requests, want 5", tc.status, tc.code, len(seen))
		}
	}
}

// A different request shape cannot find a missing model, and each rung may
// be billed: the rung that drew the answer ends the probe.
func TestProbeUnknownModelStopsOnTheRungThatDrewIt(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status int
		code   string
	}{
		{404, ""},
		{404, "model_not_found"},
		{400, "model_not_found"},
		{422, "model_not_found"},
	} {
		c, fake := newFake(t, endpointtest.Config{ChatStatus: tc.status, ChatCode: tc.code})
		got, err := c.Probe(t.Context(), "", testReq(""))
		if e, ok := errors.AsType[*Error](err); !ok || got != "" || e.Reason != ReasonModel || e.Status != tc.status || e.Code != tc.code {
			t.Errorf("%d %s: %q, %v", tc.status, tc.code, got, err)
		}
		if n := len(fake.Requests()); n != 1 {
			t.Errorf("%d %s: %d requests, want 1", tc.status, tc.code, n)
		}
	}
	for stopAt := 2; stopAt <= 5; stopAt++ {
		var calls atomic.Int32
		c, _ := newHandler(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			if int(calls.Add(1)) == stopAt {
				_, _ = io.WriteString(w, `{"error":{"code":"model_not_found"}}`)
			}
		})
		_, err := c.Probe(t.Context(), "", testReq(""))
		if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonModel || int(calls.Load()) != stopAt {
			t.Errorf("rung %d: err = %v after %d calls", stopAt, err, calls.Load())
		}
	}
}

func TestProbeContextLengthStopsTheLadderOnAnyRung(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{ContextRefusal: true})
	_, err := c.Probe(t.Context(), "", testReq(""))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonTooLarge || e.Code != "context_length_exceeded" {
		t.Errorf("err = %v", err)
	}
	if n := len(fake.Requests()); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
	for stopAt := 2; stopAt <= 5; stopAt++ {
		var calls atomic.Int32
		c, _ := newHandler(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			if int(calls.Add(1)) == stopAt {
				_, _ = io.WriteString(w, `{"error":{"message":"input is over the context window"}}`)
			}
		})
		_, err := c.Probe(t.Context(), "", testReq(""))
		if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonTooLarge || int(calls.Load()) != stopAt {
			t.Errorf("rung %d: err = %v after %d calls", stopAt, err, calls.Load())
		}
	}
}

// A refusal that names only max_tokens is what rungs 2 and 3 answer, so it steps.
// A model whose output limit is under the cap is refused on every rung.
func TestProbeOutputLimitIsRefusedOnEveryRung(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{MaxOutput: 4096})
	_, err := c.Probe(t.Context(), "", testReq(""))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonRequest || e.Status != 400 {
		t.Errorf("err = %v", err)
	}
	if n := len(fake.Requests()); n != 5 {
		t.Errorf("%d requests, want 5", n)
	}
}

func TestProbeTheLastRungKeepsItsOwnClass(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	c, _ := newHandler(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 5 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	_, err := c.Probe(t.Context(), "", testReq(""))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonModel || e.Status != 404 || calls.Load() != 5 {
		t.Errorf("err = %v after %d calls", err, calls.Load())
	}
}

func TestProbeAtMostFiveCalls(t *testing.T) {
	t.Parallel()
	for _, status := range []int{400, 422, 501} {
		c, fake := newFake(t, endpointtest.Config{ChatStatus: status})
		_, _ = c.Probe(t.Context(), "", testReq(""))
		if n := len(fake.Requests()); n != 5 {
			t.Errorf("%d: %d requests", status, n)
		}
	}
}

// Without an effort the second rung's body is the third's, so EffortDefault
// skips it rather than send the same request twice.
func TestProbeEndpointDefaultSkipsTheCompletionEffortRung(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{ChatStatus: 400})
	r := testReq("")
	r.Effort = EffortDefault
	_, _ = c.Probe(t.Context(), "", r)
	if seen := modeNames(fake.Requests()); !slices.Equal(seen, strs(ModeSchemaEffort, ModeSchema, ModeObject, ModePrompt)) {
		t.Errorf("tried %v", seen)
	}
	for i, req := range fake.Requests() {
		if m := decodeBody(t, req); m["reasoning_effort"] != nil || max(string(m["max_tokens"]), string(m["max_completion_tokens"])) != "16000" {
			t.Errorf("rung %d: body = %s", i, req.Body)
		}
	}
	c, fake = newFake(t, endpointtest.Config{Modes: strs(ModeSchema)})
	if got, err := c.Probe(t.Context(), "", r); err != nil || got != ModeSchema || len(fake.Requests()) != 2 {
		t.Errorf("%q, %v after %d requests", got, err, len(fake.Requests()))
	}
}

func TestProbeCapsFollowTheEffort(t *testing.T) {
	t.Parallel()
	for _, e := range []Effort{"", EffortLow, EffortMedium, EffortHigh} {
		c, fake := newFake(t, endpointtest.Config{ChatStatus: 400})
		r := testReq("")
		r.Effort = e
		_, _ = c.Probe(t.Context(), "", r)
		reqs := fake.Requests()
		if seen := modeNames(reqs); !slices.Equal(seen, strs(Modes()...)) {
			t.Fatalf("%q: tried %v", e, seen)
		}
		want := []struct{ field, tokens, effort string }{
			{"max_tokens", strconv.Itoa(e.MaxTokens()), `"` + e.Wire() + `"`},
			{"max_completion_tokens", strconv.Itoa(e.MaxTokens()), `"` + e.Wire() + `"`},
			{"max_completion_tokens", "16000", ""},
			{"max_tokens", "16000", ""},
			{"max_tokens", "16000", ""},
		}
		for i, w := range want {
			m := decodeBody(t, reqs[i])
			if string(m[w.field]) != w.tokens || string(m["reasoning_effort"]) != w.effort {
				t.Errorf("%q rung %d: body = %s", e, i, reqs[i].Body)
			}
		}
	}
}

// A 2xx that is not one complete JSON object means the endpoint does not do
// what the mode needs. On a schema rung the probe steps down to the object
// rung, where it stops with bad_reply, for a model that answered otherwise;
// a content filter's refusal is upstream and stops at once. The schema here
// has no required keys, so the keys do not come into it.
func TestProbeJudgesTheReply(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body string
		want Reason
	}{
		{"an object", okReply(`{"items":[],"explanation":"ok"}`), ""},
		{"an empty object", okReply(`{}`), ""},
		{"a fenced object", okReply("```json\n{\"a\":1}\n```"), ""},
		{"an object in parts", `{"choices":[{"message":{"content":[{"type":"text","text":"{}"}]},"finish_reason":"stop"}]}`, ""},
		{"an object in the reasoning field", `{"choices":[{"message":{"content":"","reasoning_content":"{\"a\":1}"},"finish_reason":"stop"}]}`, ""},
		{"empty text", okReply(""), ReasonBadReply},
		{"blank text", okReply(" \n\t "), ReasonBadReply},
		{"no message", `{"choices":[{}]}`, ReasonBadReply},
		{"prose in the reasoning field", `{"choices":[{"message":{"content":"","reasoning_content":"thinking"},"finish_reason":"stop"}]}`, ReasonBadReply},
		{"a content filter", `{"choices":[{"message":{"content":""},"finish_reason":"content_filter"}]}`, ReasonUpstream},
		{"a content filter with text", `{"choices":[{"message":{"content":"{}"},"finish_reason":"content_filter"}]}`, ReasonUpstream},
		{"cut off", `{"choices":[{"message":{"content":"{\"items\":"},"finish_reason":"length"}]}`, ReasonBadReply},
		{"cut off but whole", `{"choices":[{"message":{"content":"{}"},"finish_reason":"length"}]}`, ReasonBadReply},
		{"prose", okReply("I will not answer in JSON"), ReasonBadReply},
		{"an array", okReply(`[{"a":1}]`), ReasonBadReply},
		{"null", okReply(`null`), ReasonBadReply},
		{"a string", okReply(`"x"`), ReasonBadReply},
		{"a number", okReply(`7`), ReasonBadReply},
		{"two objects", okReply(`{} {}`), ReasonBadReply},
		{"an object and prose", okReply(`{"a":1} thanks`), ReasonBadReply},
	} {
		for _, rung := range []int{1, 2, 4} {
			var calls atomic.Int32
			c, _ := newHandler(t, func(w http.ResponseWriter, _ *http.Request) {
				if int(calls.Add(1)) < rung {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("X-Request-Id", "req-1")
				_, _ = io.WriteString(w, tc.body)
			})
			r := testReq("")
			r.Schema = json.RawMessage(`{"type":"object","properties":{"a":{}}}`)
			got, err := c.Probe(t.Context(), "", r)
			stopsAt := max(rung, 4)
			if tc.want == ReasonUpstream {
				stopsAt = rung
			}
			if tc.want == "" {
				if err != nil || got != Modes()[rung-1] {
					t.Errorf("%s at rung %d: %q, %v", tc.name, rung, got, err)
				}
				continue
			}
			e, isErr := errors.AsType[*Error](err)
			if !isErr || got != "" || e.Reason != tc.want || e.Status != 200 || e.RequestID != "req-1" || int(calls.Load()) != stopsAt {
				t.Errorf("%s at rung %d: %q, %v after %d calls", tc.name, rung, got, err, calls.Load())
			}
		}
	}
}

// A server that honours the schema writes the keys it requires. One that
// silently drops response_format answers some other object, so the schema
// rungs count it as refused and the probe steps down, one request per rung.
func TestProbeSchemaRungsNeedTheRequiredKeys(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		cfg    endpointtest.Config
		want   Mode
		rungs  []Mode
		reason Reason
	}{
		{"a server that honours the schema", endpointtest.Config{}, ModeSchemaEffort, []Mode{ModeSchemaEffort}, ""},
		{"extra keys are fine", endpointtest.Config{Reply: `{"zeta":"z","alpha":"a","extra":[1]}`}, ModeSchemaEffort, []Mode{ModeSchemaEffort}, ""},
		{"a server that drops response_format", endpointtest.Config{IgnoreFormat: true}, ModeObject, []Mode{ModeSchemaEffort, ModeSchemaCompletionEffort, ModeSchema, ModeObject}, ""},
		{"an empty object", endpointtest.Config{Reply: `{}`}, ModeObject, []Mode{ModeSchemaEffort, ModeSchemaCompletionEffort, ModeSchema, ModeObject}, ""},
		{"one key of two", endpointtest.Config{Reply: `{"zeta":"z"}`}, ModeObject, []Mode{ModeSchemaEffort, ModeSchemaCompletionEffort, ModeSchema, ModeObject}, ""},
		{"keys with another case", endpointtest.Config{Reply: `{"Zeta":"z","Alpha":"a"}`}, ModeObject, []Mode{ModeSchemaEffort, ModeSchemaCompletionEffort, ModeSchema, ModeObject}, ""},
		{"prose on every rung", endpointtest.Config{Reply: `Sure, here you go`}, "", []Mode{ModeSchemaEffort, ModeSchemaCompletionEffort, ModeSchema, ModeObject}, ReasonBadReply},
		{"the schema rungs refused, the loose reply passes at prompt",
			endpointtest.Config{Modes: []string{"prompt"}, Reply: `{"explanation":"ok"}`}, ModePrompt, Modes(), ""},
		{"a schema rung refused with a 400 and the other loose", endpointtest.Config{Modes: []string{"schema", "object", "prompt"}, IgnoreFormat: true}, ModeObject, []Mode{ModeSchemaEffort, ModeSchemaCompletionEffort, ModeSchema, ModeObject}, ""},
	} {
		c, fake := newFake(t, endpointtest.Config{
			Modes: tc.cfg.Modes, Reply: tc.cfg.Reply, IgnoreFormat: tc.cfg.IgnoreFormat, Key: testKey,
		})
		got, err := c.Probe(t.Context(), testKey, testReq(""))
		if tc.reason == "" {
			if err != nil || got != tc.want {
				t.Errorf("%s: %q, %v", tc.name, got, err)
			}
		} else if e, ok := errors.AsType[*Error](err); !ok || e.Reason != tc.reason || got != "" {
			t.Errorf("%s: %q, %v", tc.name, got, err)
		}
		if seen := modeNames(fake.Requests()); !slices.Equal(seen, strs(tc.rungs...)) {
			t.Errorf("%s: tried %v, want %v", tc.name, seen, tc.rungs)
		}
	}
}

// With no required keys in the schema the schema rungs judge as before: any
// one object passes.
func TestProbeSchemaWithoutRequiredKeysAcceptsAnyObject(t *testing.T) {
	t.Parallel()
	for _, schema := range []string{`{"type":"object"}`, `{"type":"object","required":[]}`, `{"required":"x"}`, `{"required":[1]}`} {
		c, fake := newFake(t, endpointtest.Config{Reply: `{"anything":1}`})
		r := testReq("")
		r.Schema = json.RawMessage(schema)
		got, err := c.Probe(t.Context(), "", r)
		if err != nil || got != ModeSchemaEffort || len(fake.Requests()) != 1 {
			t.Errorf("%s: %q, %v after %d requests", schema, got, err, len(fake.Requests()))
		}
	}
}

// Only the schema rungs judge keys: the object and prompt rungs send no
// schema, so any one object passes there.
func TestProbeObjectAndPromptRungsTakeAnyObject(t *testing.T) {
	t.Parallel()
	for _, mode := range []Mode{ModeObject, ModePrompt} {
		c, _ := newFake(t, endpointtest.Config{Modes: strs(mode), Reply: `{}`})
		if got, err := c.Probe(t.Context(), "", testReq("")); err != nil || got != mode {
			t.Errorf("%s: %q, %v", mode, got, err)
		}
	}
	if ModeObject.SendsSchema() || ModePrompt.SendsSchema() || !ModeSchema.SendsSchema() || !ModeSchemaEffort.SendsSchema() || !ModeSchemaCompletionEffort.SendsSchema() {
		t.Error("SendsSchema is wrong")
	}
}

func TestProbeUndecodableSuccessStops(t *testing.T) {
	t.Parallel()
	for _, body := range []string{"<html>", `{"choices":[]}`, ""} {
		c, hits := newHandler(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })
		_, err := c.Probe(t.Context(), "", testReq(""))
		if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream || hits.Load() != 1 {
			t.Errorf("%q: err = %v after %d requests", body, err, hits.Load())
		}
	}
}

func TestProbeBadSchemaSendsNothing(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{})
	r := testReq("")
	r.Schema = json.RawMessage(`[1]`)
	_, err := c.Probe(t.Context(), "", r)
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonConfig || len(fake.Requests()) != 0 {
		t.Errorf("err = %v after %d requests", err, len(fake.Requests()))
	}
}

func TestProbeTransportFailureStops(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{Delay: time.Minute})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := c.Probe(ctx, "", testReq(""))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonTimeout {
		t.Errorf("err = %v", err)
	}
	if n := len(fake.Requests()); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}

// A failed dial is tried once on a rung, as in Chat.
func TestProbeRetriesADialFailureOnce(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return nil, &net.OpError{Op: "dial", Err: errors.New("refused")}
		}
		return statusReply(200, okReply(`{"zeta":"","alpha":""}`)), nil
	})}
	c := New(hc, "https://api.example.com/v1", Options{RetryWait: time.Millisecond})
	got, err := c.Probe(t.Context(), "", testReq(""))
	if err != nil || got != ModeSchemaEffort || calls.Load() != 2 {
		t.Errorf("%q, %v after %d calls", got, err, calls.Load())
	}
}

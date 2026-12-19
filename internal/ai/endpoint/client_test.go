package endpoint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint/endpointtest"
)

func TestChatRequestShape(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode   Mode
		keys   []string
		cap    string
		effort bool
		format string
	}{
		{ModeSchemaEffort, []string{"model", "messages", "max_tokens", "stream", "response_format", "reasoning_effort"}, "max_tokens", true, "json_schema"},
		{ModeSchemaCompletionEffort, []string{"model", "messages", "max_completion_tokens", "stream", "response_format", "reasoning_effort"}, "max_completion_tokens", true, "json_schema"},
		{ModeSchema, []string{"model", "messages", "max_completion_tokens", "stream", "response_format"}, "max_completion_tokens", false, "json_schema"},
		{ModeObject, []string{"model", "messages", "max_tokens", "stream", "response_format"}, "max_tokens", false, "json_object"},
		{ModePrompt, []string{"model", "messages", "max_tokens", "stream"}, "max_tokens", false, ""},
	} {
		c, fake := newFake(t, endpointtest.Config{})
		if _, err := c.Chat(t.Context(), testKey, testReq(tc.mode)); err != nil {
			t.Fatalf("%s: %v", tc.mode, err)
		}
		reqs := fake.Requests()
		if len(reqs) != 1 {
			t.Fatalf("%s: %d requests", tc.mode, len(reqs))
		}
		r := reqs[0]
		if r.Method != http.MethodPost || r.Path != "/v1/chat/completions" {
			t.Errorf("%s: request is %s %s", tc.mode, r.Method, r.Path)
		}
		if got := endpointtest.ModeOf(r.Body); got != string(tc.mode) {
			t.Errorf("%s: the body reads as mode %q: %s", tc.mode, got, r.Body)
		}
		m := decodeBody(t, r)
		got := keysOf(m)
		slices.Sort(got)
		want := slices.Clone(tc.keys)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: body keys = %v, want %v", tc.mode, got, want)
		}
		if string(m["stream"]) != "false" || string(m[tc.cap]) != "16000" || string(m["model"]) != `"example-model"` {
			t.Errorf("%s: body = %s", tc.mode, r.Body)
		}
		if tc.effort != (string(m["reasoning_effort"]) == `"low"`) {
			t.Errorf("%s: reasoning_effort = %s", tc.mode, m["reasoning_effort"])
		}
		var rf struct {
			Type       string `json:"type"`
			JSONSchema *struct {
				Name   string          `json:"name"`
				Strict bool            `json:"strict"`
				Schema json.RawMessage `json:"schema"`
			} `json:"json_schema"`
		}
		if tc.format == "" {
			if _, ok := m["response_format"]; ok {
				t.Errorf("%s: a response_format went out", tc.mode)
			}
		} else if err := json.Unmarshal(m["response_format"], &rf); err != nil || rf.Type != tc.format {
			t.Errorf("%s: response_format = %s", tc.mode, m["response_format"])
		}
		if tc.format == "json_schema" {
			if rf.JSONSchema == nil || !rf.JSONSchema.Strict || rf.JSONSchema.Name != "output" || string(rf.JSONSchema.Schema) != testSchema {
				t.Errorf("%s: json_schema = %+v", tc.mode, rf.JSONSchema)
			}
		} else if bytes.Contains(r.Body, []byte("zeta")) {
			t.Errorf("%s: the schema went out: %s", tc.mode, r.Body)
		}
		if !bytes.Contains(r.Body, []byte(`open <port> 80 & 443`)) {
			t.Errorf("%s: the question was HTML-escaped: %s", tc.mode, r.Body)
		}
		var msgs []struct{ Role, Content string }
		if err := json.Unmarshal(m["messages"], &msgs); err != nil || len(msgs) != 2 || msgs[0].Role != "system" || msgs[0].Content != "be brief" || msgs[1].Role != "user" {
			t.Errorf("%s: messages = %s", tc.mode, m["messages"])
		}
		for _, banned := range []string{"user", "store", "metadata"} {
			if _, ok := m[banned]; ok {
				t.Errorf("%s: the body has a %s field", tc.mode, banned)
			}
		}
	}
}

func TestChatEffortSetsTheCap(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode   Mode
		effort Effort
		cap    string
		tokens string
		wire   string
	}{
		{ModeSchemaEffort, "", "max_tokens", "16000", `"low"`},
		{ModeSchemaEffort, EffortLow, "max_tokens", "16000", `"low"`},
		{ModeSchemaEffort, EffortDefault, "max_tokens", "16000", ""},
		{ModeSchemaEffort, EffortMedium, "max_tokens", "32000", `"medium"`},
		{ModeSchemaEffort, EffortHigh, "max_tokens", "48000", `"high"`},
		{ModeSchemaCompletionEffort, "", "max_completion_tokens", "16000", `"low"`},
		{ModeSchemaCompletionEffort, EffortMedium, "max_completion_tokens", "32000", `"medium"`},
		{ModeSchemaCompletionEffort, EffortHigh, "max_completion_tokens", "48000", `"high"`},
		{ModeSchema, EffortHigh, "max_completion_tokens", "16000", ""},
		{ModeObject, EffortHigh, "max_tokens", "16000", ""},
		{ModePrompt, EffortMedium, "max_tokens", "16000", ""},
		{ModePrompt, EffortDefault, "max_tokens", "16000", ""},
	} {
		c, fake := newFake(t, endpointtest.Config{})
		r := testReq(tc.mode)
		r.Effort = tc.effort
		if _, err := c.Chat(t.Context(), testKey, r); err != nil {
			t.Fatalf("%s/%q: %v", tc.mode, tc.effort, err)
		}
		body := fake.Requests()[0].Body
		if got := endpointtest.ModeOf(body); got != string(tc.mode) {
			t.Errorf("%s/%q: the body reads as mode %q: %s", tc.mode, tc.effort, got, body)
		}
		m := decodeBody(t, fake.Requests()[0])
		if string(m[tc.cap]) != tc.tokens || string(m["reasoning_effort"]) != tc.wire {
			t.Errorf("%s/%q: body = %s", tc.mode, tc.effort, body)
		}
	}
}

func TestChatKeepsThePropertyOrderOfTheSchema(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{})
	spaced := "{\n  \"type\": \"object\",\n  \"properties\": {\"zeta\": {}, \"alpha\": {}}\n}"
	r := testReq(ModeSchema)
	r.Schema = json.RawMessage(spaced)
	if _, err := c.Chat(t.Context(), "", r); err != nil {
		t.Fatal(err)
	}
	body := string(fake.Requests()[0].Body)
	if z, a := strings.Index(body, "zeta"), strings.Index(body, "alpha"); z < 0 || a < 0 || z > a {
		t.Errorf("the property order changed: %s", body)
	}
}

func TestChatNoSystemMessage(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{})
	r := testReq(ModePrompt)
	r.System = ""
	if _, err := c.Chat(t.Context(), "", r); err != nil {
		t.Fatal(err)
	}
	if body := fake.Requests()[0].Body; bytes.Contains(body, []byte(`"system"`)) {
		t.Errorf("a system message went out: %s", body)
	}
}

// Only three headers are set by the client, and none without a key.
func TestHeaders(t *testing.T) {
	t.Parallel()
	allowed := map[string]bool{"Authorization": true, "Content-Type": true, "User-Agent": true, "Content-Length": true, "Accept-Encoding": true}
	for _, tc := range []struct {
		name string
		key  string
		ua   string
		want string
	}{
		{"a key", testKey, "example-agent", "example-agent"},
		{"no key", "", "example-agent", "example-agent"},
		{"default agent", "", "", defaultUserAgent},
	} {
		fake := endpointtest.New(t, endpointtest.Config{})
		c := New(fake.Client(), fake.URL(), Options{UserAgent: tc.ua, RetryWait: time.Millisecond})
		if _, err := c.Chat(t.Context(), tc.key, testReq(ModePrompt)); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if _, err := c.Models(t.Context(), tc.key); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for _, r := range fake.Requests() {
			for name := range r.Header {
				if !allowed[name] {
					t.Errorf("%s: %s %s sent header %s", tc.name, r.Method, r.Path, name)
				}
			}
			auth := r.Header.Values("Authorization")
			switch {
			case tc.key == "" && len(auth) != 0:
				t.Errorf("%s: %s sent Authorization %v without a key", tc.name, r.Path, auth)
			case tc.key != "" && (len(auth) != 1 || auth[0] != "Bearer "+tc.key):
				t.Errorf("%s: %s sent Authorization %v", tc.name, r.Path, auth)
			}
			if got := r.Header.Get("User-Agent"); got != tc.want {
				t.Errorf("%s: User-Agent = %q", tc.name, got)
			}
			if hasBody := r.Method == http.MethodPost; hasBody != (r.Header.Get("Content-Type") == "application/json") {
				t.Errorf("%s: %s %s sent Content-Type %q", tc.name, r.Method, r.Path, r.Header.Get("Content-Type"))
			}
			if tc.key != "" && bytes.Contains(r.Body, []byte(tc.key)) {
				t.Errorf("%s: the key is in the body", tc.name)
			}
		}
	}
}

func TestChatRefusesBeforeSending(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{})
	for name, tc := range map[string]struct {
		mode   Mode
		schema string
		effort Effort
	}{
		"array schema":                     {ModeSchema, `[1]`, ""},
		"null schema":                      {ModeSchemaEffort, `null`, ""},
		"object array":                     {ModeSchemaCompletionEffort, `[1]`, ""},
		"missing":                          {ModeSchema, ``, ""},
		"invalid json":                     {ModeSchema, `{"a":`, ""},
		"string schema":                    {ModeSchemaEffort, `"x"`, ""},
		"no mode":                          {"", testSchema, ""},
		"unknown mode":                     {"json", testSchema, ""},
		"unknown effort":                   {ModeSchemaEffort, testSchema, "none"},
		"effort on a mode that sends none": {ModePrompt, testSchema, "max"},
		"completion mode with no effort":   {ModeSchemaCompletionEffort, testSchema, EffortDefault},
	} {
		r := testReq(tc.mode)
		r.Schema = json.RawMessage(tc.schema)
		r.Effort = tc.effort
		_, err := c.Chat(t.Context(), testKey, r)
		if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonConfig {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if n := len(fake.Requests()); n != 0 {
		t.Errorf("%d requests went out", n)
	}
	// The two modes that do not send the schema do not judge it.
	for _, mode := range []Mode{ModeObject, ModePrompt} {
		r := testReq(mode)
		r.Schema = nil
		if _, err := c.Chat(t.Context(), testKey, r); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
	}
}

func TestChatReply(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		body      string
		text      string
		truncated bool
		refused   bool
		in, out   int64
	}{
		{"plain", okReply(`{"a":1}`), `{"a":1}`, false, false, 10, 5},
		{"fenced", okReply("```json\n{\"a\":1}\n```"), `{"a":1}`, false, false, 10, 5},
		{"no usage", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}]}`, "{}", false, false, 0, 0},
		{"length", `{"choices":[{"message":{"content":"{\"a\":"},"finish_reason":"length"}],"usage":{"completion_tokens":16000}}`, `{"a":`, true, false, 0, 16000},
		{"content filter", `{"choices":[{"message":{"content":""},"finish_reason":"content_filter"}]}`, "", false, true, 0, 0},
		{"reasoning holds the answer", `{"choices":[{"message":{"content":"","reasoning_content":" {\"a\":1}"},"finish_reason":"stop"}]}`, `{"a":1}`, false, false, 0, 0},
		{"reasoning is prose", `{"choices":[{"message":{"content":"","reasoning_content":"I think"},"finish_reason":"stop"}]}`, "", false, false, 0, 0},
		{"negative usage", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":-5,"completion_tokens":-1}}`, "{}", false, false, 0, 0},
		{"usage floats", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12.0,"completion_tokens":5.9}}`, "{}", false, false, 12, 5},
		{"usage strings", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":"12","completion_tokens":" 7 "}}`, "{}", false, false, 12, 7},
		{"usage exponent", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1.2e1,"completion_tokens":"2e1"}}`, "{}", false, false, 12, 20},
		{"usage absurd", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1e30,"completion_tokens":1e400}}`, "{}", false, false, 1e15, 0},
		{"usage junk", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":"many","completion_tokens":[1],"x":{}}}`, "{}", false, false, 0, 0},
		{"usage not an object", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":"none"}`, "{}", false, false, 0, 0},
		{"usage null", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":null}`, "{}", false, false, 0, 0},
		{"usage infinity strings", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":"Inf","completion_tokens":"+Infinity"}}`, "{}", false, false, 0, 0},
		{"usage negative infinity", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":"-inf","completion_tokens":"1e999"}}`, "{}", false, false, 0, 0},
		{"usage too long to be a count", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":"` + strings.Repeat("1", 70) + `","completion_tokens":` + strings.Repeat("1", 70) + `}}`, "{}", false, false, 0, 0},
		{"usage hex", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":"0x10","completion_tokens":true}}`, "{}", false, false, 0, 0},
		{"usage nan", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":"NaN","completion_tokens":"-3"}}`, "{}", false, false, 0, 0},
		{"content in parts", `{"choices":[{"message":{"content":[{"type":"text","text":"{\"a\""},{"type":"text","text":":1}"}]},"finish_reason":"stop"}]}`, `{"a":1}`, false, false, 0, 0},
		{"parts of other kinds are left out", `{"choices":[{"message":{"content":[{"type":"thinking","thinking":"hm"},{"type":"text","text":"{}"},{"type":"image_url","image_url":{"url":"x"}}]},"finish_reason":"stop"}]}`, "{}", false, false, 0, 0},
		{"parts with no type", `{"choices":[{"message":{"content":[{"text":"{}"}]},"finish_reason":"stop"}]}`, "{}", false, false, 0, 0},
		{"parts that are strings", `{"choices":[{"message":{"content":["x",{"text":"{}"}]},"finish_reason":"stop"}]}`, "", false, false, 0, 0},
		{"no parts", `{"choices":[{"message":{"content":[]},"finish_reason":"stop"}]}`, "", false, false, 0, 0},
		{"content null", `{"choices":[{"message":{"content":null},"finish_reason":"stop"}]}`, "", false, false, 0, 0},
		{"content of another type", `{"choices":[{"message":{"content":7},"finish_reason":"stop"}]}`, "", false, false, 0, 0},
		{"fenced parts", `{"choices":[{"message":{"content":[{"type":"text","text":"` + "```json\\n{\\\"a\\\":1}\\n```" + `"}]},"finish_reason":"stop"}]}`, `{"a":1}`, false, false, 0, 0},
		{"reasoning in parts", `{"choices":[{"message":{"content":[],"reasoning_content":[{"type":"text","text":"{\"a\":1}"}]},"finish_reason":"stop"}]}`, `{"a":1}`, false, false, 0, 0},
		{"finish reason of another type", `{"choices":[{"message":{"content":"{}"},"finish_reason":7}]}`, "{}", false, false, 0, 0},
		{"unknown fields", `{"id":"x","extra":[1],"choices":[{"index":0,"message":{"content":"{}","tool_calls":[]},"finish_reason":"stop"}],"usage":{"estimated_cost":0.5}}`, "{}", false, false, 0, 0},
	} {
		c, _ := newHandler(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Request-Id", "req-AbC123")
			_, _ = io.WriteString(w, tc.body)
		})
		got, err := c.Chat(t.Context(), testKey, testReq(ModeSchema))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got.Text != tc.text || got.Truncated != tc.truncated || got.Refused != tc.refused ||
			got.Usage.In != tc.in || got.Usage.Out != tc.out || got.RequestID != "req-AbC123" {
			t.Errorf("%s: got %+v", tc.name, got)
		}
	}
}

func TestContentPartsAreCapped(t *testing.T) {
	t.Parallel()
	parts := func(n int) string {
		return `{"choices":[{"message":{"content":[` + strings.TrimSuffix(strings.Repeat(`{"type":"text","text":"a"},`, n), ",") + `]},"finish_reason":"stop"}]}`
	}
	for n, want := range map[int]string{maxParts: strings.Repeat("a", maxParts), maxParts + 1: ""} {
		got, err := parseChat(wireResponse{status: 200, body: []byte(parts(n))})
		if err != nil || got.Text != want {
			t.Errorf("%d parts: %q, %v", n, got.Text, err)
		}
	}
}

func TestChatUnexpectedReply(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"not json":   "<html>oops</html>",
		"no choices": `{"choices":[]}`,
		"empty":      ``,
	} {
		c, hits := newHandler(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })
		_, err := c.Chat(t.Context(), testKey, testReq(ModeSchema))
		if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream {
			t.Errorf("%s: err = %v", name, err)
		}
		if strings.Contains(fmt.Sprint(err), "oops") {
			t.Errorf("%s: the body is in the error: %v", name, err)
		}
		if hits.Load() != 1 {
			t.Errorf("%s: %d requests, want 1", name, hits.Load())
		}
	}
}

// An error carries the status, a safe code and the request id, never the
// reply's text, which can echo the question or the key.
func TestChatStatusErrors(t *testing.T) {
	t.Parallel()
	echo := func(code, msg string) string {
		return `{"error":{"code":` + quote(code) + `,"message":` + quote(msg+" LEAKME "+testKey) + `}}`
	}
	for _, tc := range []struct {
		name   string
		status int
		body   string
		reason Reason
		code   string
		after  time.Duration
	}{
		{"unauthorized", 401, echo("invalid_api_key", "bad key"), ReasonAuth, "invalid_api_key", 0},
		{"forbidden", 403, echo("", "nope"), ReasonAuth, "", 0},
		{"payment", 402, echo("insufficient_funds", "pay"), ReasonQuota, "insufficient_funds", 0},
		{"unknown model", 404, echo("model_not_found", "gone"), ReasonModel, "model_not_found", 0},
		{"wrong address", 404, `<html>LEAKME</html>`, ReasonModel, "", 0},
		{"model refused with a 400", 400, echo("model_not_found", "gone"), ReasonModel, "model_not_found", 0},
		{"bad request", 400, echo("bad", "bad"), ReasonRequest, "bad", 0},
		{"unprocessable", 422, `{"detail":"LEAKME"}`, ReasonRequest, "", 0},
		{"too large", 413, echo("", "big"), ReasonTooLarge, "", 0},
		{"context length message", 400, echo("", "This model's maximum context length is 8 tokens"), ReasonTooLarge, "", 0},
		{"context length code", 422, echo("context_length_exceeded", "x"), ReasonTooLarge, "context_length_exceeded", 0},
		{"max tokens only", 400, echo("", "max_tokens is too large: 16000"), ReasonRequest, "", 0},
		{"rate limited", 429, echo("rate_limited", "slow"), ReasonUpstream, "rate_limited", 7 * time.Second},
		{"out of credit", 429, echo("insufficient_quota", "pay"), ReasonQuota, "insufficient_quota", 7 * time.Second},
		{"server error", 500, echo("oops", "x"), ReasonUpstream, "oops", 0},
		{"unavailable", 503, `LEAKME not json`, ReasonUpstream, "", 0},
		{"not implemented", 501, echo("", "x"), ReasonUpstream, "", 0},
		{"method not allowed", 405, echo("", "x"), ReasonUpstream, "", 0},
		{"redirect", 307, echo("", "x"), ReasonUpstream, "", 0},
		{"unsafe code is dropped", 400, echo("has spaces and LEAKME", "x"), ReasonRequest, "", 0},
		{"upper case code is dropped", 400, echo("Bad_Code", "x"), ReasonRequest, "", 0},
	} {
		c, hits := newHandler(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Request-Id", "rid-42")
			if tc.status == 429 {
				w.Header().Set("Retry-After", "7")
			}
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		})
		_, err := c.Chat(t.Context(), testKey, testReq(ModeSchema))
		e, ok := errors.AsType[*Error](err)
		if !ok {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		if e.Reason != tc.reason || e.Status != tc.status || e.Code != tc.code || e.RequestID != "rid-42" || e.RetryAfter != tc.after {
			t.Errorf("%s: got %+v", tc.name, *e)
		}
		if !strings.HasPrefix(err.Error(), "ai endpoint: "+string(tc.reason)) {
			t.Errorf("%s: err reads %q", tc.name, err)
		}
		for _, s := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
			if strings.Contains(s, "LEAKME") || strings.Contains(s, testKey) {
				t.Errorf("%s: the error leaks: %s", tc.name, s)
			}
		}
		if hits.Load() != 1 {
			t.Errorf("%s: %d requests, want 1: a chat is never asked again after an answer", tc.name, hits.Load())
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

var errRefusedByRule = errors.New("refused by the dial rule")

// Only a request that cannot have been sent is tried again: a billed
// generation must not run twice.
func TestChatRetriesOnlyWhatWasNotSent(t *testing.T) {
	t.Parallel()
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	for _, tc := range []struct {
		name   string
		err    error
		calls  int32
		reason Reason
	}{
		{"failed dial", dial, 2, ReasonUpstream},
		{"temporary DNS failure", &net.DNSError{Err: "try again", Name: "api.example.com", IsTemporary: true}, 2, ReasonUpstream},
		{"DNS timeout", &net.DNSError{Err: "i/o timeout", Name: "api.example.com", IsTimeout: true}, 2, ReasonUpstream},
		{"DNS timeout through the dial", &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "i/o timeout", Name: "api.example.com", IsTimeout: true, IsTemporary: true}}, 2, ReasonUpstream},
		{"DNS name not found", &net.DNSError{Err: "no such host", Name: "api.example.com", IsNotFound: true}, 1, ReasonUpstream},
		{"reset after the connection was up", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}, 1, ReasonUpstream},
		{"timeout", &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}, 1, ReasonTimeout},
		{"read timeout", &net.OpError{Op: "read", Net: "tcp", Err: timeoutErr{}}, 1, ReasonTimeout},
		{"the caller's rule refuses the address", &net.OpError{Op: "dial", Net: "tcp", Err: errRefusedByRule}, 1, ReasonEndpoint},
		{"unknown failure", errors.New("tls: LEAKME " + testKey), 1, ReasonUpstream},
	} {
		var calls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return nil, tc.err
		})}
		c := New(hc, "https://api.example.com/v1", Options{
			RetryWait: time.Millisecond,
			Permanent: func(err error) bool { return errors.Is(err, errRefusedByRule) },
		})
		_, err := c.Chat(t.Context(), testKey, testReq(ModeSchema))
		e, ok := errors.AsType[*Error](err)
		if !ok || e.Reason != tc.reason || e.Status != 0 {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		if calls.Load() != tc.calls {
			t.Errorf("%s: %d calls, want %d", tc.name, calls.Load(), tc.calls)
		}
		if s := fmt.Sprintf("%+v %v", err, e.Cause); strings.Contains(s, "LEAKME") || strings.Contains(s, testKey) {
			t.Errorf("%s: the error leaks: %s", tc.name, s)
		}
		if tc.reason == ReasonEndpoint && !errors.Is(err, errRefusedByRule) {
			t.Errorf("%s: the cause is lost: %v", tc.name, err)
		}
	}
}

// A resolver that is slow is not the endpoint that is slow: nothing reached
// the endpoint, so it is tried again and reads as upstream. A deadline that
// the caller's context set is still a timeout.
func TestDNSTimeoutIsNotTheEndpointsTimeout(t *testing.T) {
	t.Parallel()
	dns := &net.DNSError{Err: "i/o timeout", Name: "api.example.com", IsTimeout: true, UnwrapErr: context.DeadlineExceeded}
	hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, dns })}
	c := New(hc, "https://api.example.com/v1", Options{RetryWait: time.Millisecond})
	_, err := c.Chat(t.Context(), "", testReq(ModePrompt))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream {
		t.Errorf("live context: err = %v", err)
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	_, err = c.Chat(ctx, "", testReq(ModePrompt))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonTimeout {
		t.Errorf("expired context: err = %v", err)
	}
}

// A name that does not resolve is told apart, and is not asked again.
func TestUnknownHost(t *testing.T) {
	t.Parallel()
	dns := func(d *net.DNSError) error { return &net.OpError{Op: "dial", Net: "tcp", Err: d} }
	for _, tc := range []struct {
		name  string
		err   error
		calls int32
		want  bool
	}{
		{"no such host", dns(&net.DNSError{Err: "no such host", Name: "api.example.com", IsNotFound: true}), 1, true},
		{"no such host, bare", &net.DNSError{Err: "no such host", Name: "api.example.com", IsNotFound: true}, 1, true},
		{"a resolver that failed", dns(&net.DNSError{Err: "server misbehaving", Name: "api.example.com", IsTemporary: true}), 2, false},
		{"a resolver that timed out", dns(&net.DNSError{Err: "i/o timeout", Name: "api.example.com", IsTimeout: true}), 2, false},
		{"a refused dial", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, 2, false},
	} {
		for _, call := range []string{"chat", "models", "probe"} {
			var calls atomic.Int32
			hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return nil, tc.err
			})}
			c := New(hc, "https://api.example.com/v1", Options{RetryWait: time.Millisecond})
			var err error
			switch call {
			case "chat":
				_, err = c.Chat(t.Context(), "", testReq(ModePrompt))
			case "models":
				_, err = c.Models(t.Context(), "")
			default:
				_, err = c.Probe(t.Context(), "", testReq(""))
			}
			e, ok := errors.AsType[*Error](err)
			if !ok || e.Reason != ReasonUpstream || e.UnknownHost != tc.want || calls.Load() != tc.calls {
				t.Errorf("%s %s: err = %v (unknown host %v) after %d calls", tc.name, call, err, ok && e.UnknownHost, calls.Load())
			}
		}
	}
}

func TestChatWithoutPermanentRetriesADialFailure(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errRefusedByRule}
	})}
	c := New(hc, "https://api.example.com/v1", Options{RetryWait: time.Millisecond})
	_, err := c.Chat(t.Context(), "", testReq(ModePrompt))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream || calls.Load() != 2 {
		t.Errorf("err = %v after %d calls", err, calls.Load())
	}
}

// The one retry is spent by the first failure, and a 5xx is not retried.
func TestChatRetryIsSpentOnce(t *testing.T) {
	t.Parallel()
	script := func(steps ...func() (*http.Response, error)) (*Client, *atomic.Int32) {
		var calls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return steps[min(int(calls.Add(1))-1, len(steps)-1)]()
		})}
		return New(hc, "https://api.example.com/v1", Options{RetryWait: time.Millisecond}), &calls
	}
	refused := func() (*http.Response, error) { return nil, &net.OpError{Op: "dial", Err: errors.New("refused")} }
	status := func(code int, body string) func() (*http.Response, error) {
		return func() (*http.Response, error) { return statusReply(code, body), nil }
	}
	req := testReq(ModeSchema)

	c, calls := script(refused, refused, status(200, okReply("{}")))
	_, err := c.Chat(t.Context(), testKey, req)
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream || e.Status != 0 || calls.Load() != 2 {
		t.Errorf("two dial failures: err = %v after %d calls", err, calls.Load())
	}
	c, calls = script(status(502, ""), status(200, okReply("{}")))
	_, err = c.Chat(t.Context(), testKey, req)
	if e, ok := errors.AsType[*Error](err); !ok || e.Status != 502 || calls.Load() != 1 {
		t.Errorf("a 502: err = %v after %d calls", err, calls.Load())
	}
	c, calls = script(refused, status(502, ""), status(200, okReply("{}")))
	_, err = c.Chat(t.Context(), testKey, req)
	if e, ok := errors.AsType[*Error](err); !ok || e.Status != 502 || calls.Load() != 2 {
		t.Errorf("a dial failure then a 502: err = %v after %d calls", err, calls.Load())
	}
	c, calls = script(refused, status(200, okReply("{}")))
	got, err := c.Chat(t.Context(), testKey, req)
	if err != nil || got.Text != "{}" || calls.Load() != 2 {
		t.Errorf("a dial failure then success: %+v, %v after %d calls", got, err, calls.Load())
	}
}

func TestRetryIsSkippedWhenTheDeadlineIsNear(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, &net.OpError{Op: "dial", Err: errors.New("refused")}
	})}
	c := New(hc, "https://api.example.com/v1", Options{RetryWait: time.Hour})
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	_, err := c.Chat(ctx, "", testReq(ModePrompt))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream || calls.Load() != 1 {
		t.Errorf("err = %v after %d calls", err, calls.Load())
	}
}

func TestRetryWaitEndsWithTheContext(t *testing.T) {
	t.Parallel()
	hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Err: errors.New("refused")}
	})}
	c := New(hc, "https://api.example.com/v1", Options{RetryWait: time.Hour})
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	_, err := c.Chat(ctx, "", testReq(ModePrompt))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonCanceled || time.Since(start) > 10*time.Second {
		t.Errorf("err = %v after %s", err, time.Since(start))
	}
}

func TestChatTimeoutIsNeverRetried(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{Delay: time.Minute})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := c.Chat(ctx, testKey, testReq(ModeSchema))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonTimeout || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if n := len(fake.Requests()); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}

func TestChatCanceled(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{Gate: make(chan struct{})})
	ctx, cancel := context.WithCancel(t.Context())
	errc := make(chan error, 1)
	go func() {
		_, err := c.Chat(ctx, testKey, testReq(ModeSchema))
		errc <- err
	}()
	endpointtest.Await(t, fake.Held(), 1)
	cancel()
	err := <-errc
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonCanceled || !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	endpointtest.Await(t, fake.Ended(), 1)
	if fake.Aborted() != 1 || len(fake.Requests()) != 1 {
		t.Errorf("the endpoint saw %d aborted of %d requests", fake.Aborted(), len(fake.Requests()))
	}
}

// The gate holds a request without a timing window: it cannot answer before
// it is closed, and the test knows when it is held.
func TestGateHoldsUntilItIsClosed(t *testing.T) {
	t.Parallel()
	gate := make(chan struct{})
	c, fake := newFake(t, endpointtest.Config{Gate: gate, Key: testKey})
	type result struct {
		reply ChatReply
		err   error
	}
	done := make(chan result, 3)
	for range 3 {
		go func() {
			reply, err := c.Chat(t.Context(), testKey, testReq(ModePrompt))
			done <- result{reply, err}
		}()
	}
	endpointtest.Await(t, fake.Held(), 3)
	select {
	case r := <-done:
		t.Fatalf("a request was answered through the gate: %+v", r)
	default:
	}
	close(gate)
	for range 3 {
		if r := <-done; r.err != nil || r.reply.Text == "" {
			t.Errorf("%+v", r)
		}
	}
	if fake.Aborted() != 0 {
		t.Errorf("%d aborted", fake.Aborted())
	}
}

// A body that is still arriving when the context ends is a timeout and is
// not asked again.
func TestBodyReadIsBoundByTheContext(t *testing.T) {
	t.Parallel()
	c, hits := newHandler(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"choices":[`)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := c.Chat(ctx, "", testReq(ModePrompt))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonTimeout || hits.Load() != 1 {
		t.Errorf("err = %v after %d requests", err, hits.Load())
	}
}

func TestResponseSizeCaps(t *testing.T) {
	t.Parallel()
	c, _ := newHandler(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/big-ok":
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxChatReply+1))
		case "/v1/exact-ok":
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxChatReply))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(bytes.Repeat([]byte("e"), 1<<20))
		}
	})
	_, err := c.once(t.Context(), wireRequest{method: http.MethodGet, path: "/big-ok", maxBody: maxChatReply})
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream {
		t.Errorf("a reply over the cap: err = %v", err)
	}
	res, err := c.once(t.Context(), wireRequest{method: http.MethodGet, path: "/exact-ok", maxBody: maxChatReply})
	if err != nil || len(res.body) != maxChatReply {
		t.Errorf("a reply at the cap: %d bytes, %v", len(res.body), err)
	}
	res, err = c.once(t.Context(), wireRequest{method: http.MethodGet, path: "/err", maxBody: maxChatReply})
	if err != nil || res.status != 400 || len(res.body) != maxErrorBody {
		t.Errorf("an error body: status %d, %d bytes, %v", res.status, len(res.body), err)
	}
}

// A chat reply is read up to 1 MiB and a model list up to 4 MiB.
func TestReplyCaps(t *testing.T) {
	t.Parallel()
	sized := func(prefix, suffix string, total int) string {
		return prefix + strings.Repeat("a", total-len(prefix)-len(suffix)) + suffix
	}
	for _, tc := range []struct {
		name string
		path string
		cap  int
		mk   func(n int) string
	}{
		{"chat", "chat", maxChatReply, func(n int) string {
			return sized(`{"choices":[{"message":{"content":"`, `"},"finish_reason":"stop"}]}`, n)
		}},
		{"models", "models", maxModelsReply, func(n int) string { return sized(`{"data":[{"id":"`, `"}]}`, n) }},
	} {
		for _, over := range []bool{false, true} {
			n := tc.cap
			if over {
				n++
			}
			body := tc.mk(n)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
			cl := New(srv.Client(), srv.URL+"/v1", Options{})
			var err error
			if tc.path == "chat" {
				_, err = cl.Chat(t.Context(), "", testReq(ModePrompt))
			} else {
				_, err = cl.Models(t.Context(), "")
			}
			srv.Close()
			e, isErr := errors.AsType[*Error](err)
			switch {
			case over && (!isErr || e.Reason != ReasonUpstream):
				t.Errorf("%s at cap+1: err = %v", tc.name, err)
			case !over && err != nil:
				t.Errorf("%s at the cap: err = %v", tc.name, err)
			}
		}
	}
}

func TestOversizeChatReply(t *testing.T) {
	t.Parallel()
	c, _ := newFake(t, endpointtest.Config{Oversize: true})
	_, err := c.Chat(t.Context(), "", testReq(ModePrompt))
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream {
		t.Errorf("err = %v", err)
	}
}

// A redirect is never followed, even by a client that would: the key would go
// with it.
func TestRedirectIsNotFollowed(t *testing.T) {
	t.Parallel()
	other := endpointtest.New(t, endpointtest.Config{})
	for _, hc := range []*http.Client{
		{},
		{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }},
	} {
		fake := endpointtest.New(t, endpointtest.Config{RedirectTo: other.URL() + "/chat/completions"})
		c := New(hc, fake.URL(), Options{RetryWait: time.Millisecond})
		_, err := c.Chat(t.Context(), testKey, testReq(ModePrompt))
		if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream || e.Status != http.StatusFound {
			t.Errorf("chat: err = %v", err)
		}
		if _, err := c.Models(t.Context(), testKey); err == nil {
			t.Error("models: a redirect was taken for an answer")
		}
	}
	if n := len(other.Requests()); n != 0 {
		t.Errorf("the redirect target received %d requests", n)
	}
}

func TestNewDoesNotChangeTheCallersClient(t *testing.T) {
	t.Parallel()
	hc := &http.Client{Timeout: time.Second}
	New(hc, "https://api.example.com/v1", Options{})
	if hc.CheckRedirect != nil {
		t.Error("New changed the caller's client")
	}
}

// A proxy that echoes Authorization into a code or a request id must not put
// the key into an error, in any call.
func TestEchoedKeyIsNeverKept(t *testing.T) {
	t.Parallel()
	fake := endpointtest.New(t, endpointtest.Config{Key: "another-key", EchoKey: true})
	c := New(fake.Client(), fake.URL(), Options{RetryWait: time.Millisecond})
	check := func(what string, err error) {
		t.Helper()
		e, ok := errors.AsType[*Error](err)
		if !ok || e.Reason != ReasonAuth || e.Status != 401 {
			t.Errorf("%s: err = %v", what, err)
			return
		}
		if e.Code != "" || e.RequestID != "" {
			t.Errorf("%s: code %q and request id %q survived", what, e.Code, e.RequestID)
		}
		for _, s := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err), fmt.Sprint(e.Cause)} {
			if strings.Contains(s, testKey) {
				t.Errorf("%s: the key is in %q", what, s)
			}
		}
	}
	_, err := c.Chat(t.Context(), testKey, testReq(ModeSchema))
	check("chat", err)
	_, err = c.Models(t.Context(), testKey)
	check("models", err)
	_, err = c.Probe(t.Context(), testKey, testReq(""))
	check("probe", err)

	// A success keeps no id that holds the key either.
	ok := endpointtest.New(t, endpointtest.Config{EchoKey: true})
	good := New(ok.Client(), ok.URL(), Options{})
	reply, err := good.Chat(t.Context(), testKey, testReq(ModePrompt))
	if err != nil || reply.RequestID != "" {
		t.Errorf("a reply with an id that is the key: %+v, %v", reply, err)
	}
}

func TestEndpointUnreachable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	c := New(&http.Client{}, url, Options{RetryWait: time.Millisecond})
	_, err := c.Chat(t.Context(), testKey, testReq(ModePrompt))
	e, ok := errors.AsType[*Error](err)
	if !ok || e.Reason != ReasonUpstream {
		t.Fatalf("err = %v", err)
	}
	for _, s := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%v", e.Cause)} {
		if strings.Contains(s, testKey) {
			t.Errorf("the key is in %q", s)
		}
	}
}

func TestElements(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in    string
		limit int
		want  []string
		more  bool
		ok    bool
	}{
		{`[]`, 3, nil, false, true},
		{` [ ] `, 3, nil, false, true},
		{`[1,2,3]`, 3, []string{"1", "2", "3"}, false, true},
		{`[1,2,3]`, 2, []string{"1", "2"}, true, true},
		{`[1,2,3]`, 0, nil, true, true},
		{` [ {"a":[1,{"b":"]"}]} , "x\"]" , true,null, -1.5e3 ] `, 9, []string{`{"a":[1,{"b":"]"}]}`, `"x\"]"`, `true`, `null`, `-1.5e3`}, false, true},
		{`["\\",1]`, 2, []string{`"\\"`, `1`}, false, true},
		{`[[[],[]],{}]`, 1, []string{`[[],[]]`}, true, true},
		{`{"a":1}`, 1, nil, false, false},
		{`"x"`, 1, nil, false, false},
		{`null`, 1, nil, false, false},
		{``, 1, nil, false, false},
		{`[1,`, 3, nil, false, false},
		{`["a`, 3, nil, false, false},
		{`[{"a":`, 3, nil, false, false},
	} {
		got, more, ok := elements([]byte(tc.in), tc.limit)
		var gs []string
		for _, g := range got {
			gs = append(gs, string(g))
		}
		if ok != tc.ok || more != tc.more || !slices.Equal(gs, tc.want) {
			t.Errorf("elements(%q, %d) = %q, %v, %v; want %q, %v, %v", tc.in, tc.limit, gs, more, ok, tc.want, tc.more, tc.ok)
		}
	}
}

// Bytes that json has not checked cannot make elements loop or run on.
func TestElementsOnUncheckedInput(t *testing.T) {
	t.Parallel()
	for _, in := range []string{`[}]`, `[]]`, `[1}`, `[,}`, `[}`, `[{]`, `[\`, `["\`, `[}}}}]`, `[1 2 3]`} {
		got, more, ok := elements([]byte(in), maxParts)
		if len(got) > len(in) || ok && more && len(got) < maxParts {
			t.Errorf("elements(%q) = %q, %v, %v", in, got, more, ok)
		}
		if in == `[}]` && (ok || len(got) != 0) {
			t.Errorf("elements(%q) = %q, %v, %v: a value that does not advance was taken", in, got, more, ok)
		}
	}
}

// elements reads what encoding/json reads, on every array it has checked.
func FuzzElements(f *testing.F) {
	for _, s := range []string{`[]`, `[1,2,3]`, `[{"a":[1,"]"]},"\\",null]`, ` [ true , false ] `, `["\"",{"\\":"}"}]`, `{}`, `null`, `[[],[[]]]`, `[-1.5e3,0]`,
		"[" + strings.TrimSuffix(strings.Repeat("1,", maxParts+1), ",") + "]"} {
		f.Add([]byte(s), uint8(2))
		f.Add([]byte(s), uint8(maxParts))
	}
	f.Fuzz(func(t *testing.T, b []byte, limit uint8) {
		var all []json.RawMessage
		if !json.Valid(b) || json.Unmarshal(b, &all) != nil || all == nil {
			return
		}
		n := int(limit % 70)
		got, more, ok := elements(b, n)
		if !ok || more != (len(all) > n) || len(got) != min(n, len(all)) {
			t.Fatalf("elements(%q, %d) = %q, %v, %v; json reads %d elements", b, n, got, more, ok, len(all))
		}
		for i := range got {
			if !bytes.Equal(got[i], all[i]) {
				t.Fatalf("elements(%q, %d)[%d] = %q, json reads %q", b, n, i, got[i], all[i])
			}
		}
	})
}

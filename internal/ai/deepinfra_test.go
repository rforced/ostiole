package ai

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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/fetch"
)

const testKey = "sk-example-key-123"

func newTestClient(t *testing.T, h http.HandlerFunc) (*Client, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	c := NewClient(srv.Client(), srv.URL+"/")
	c.wait = time.Millisecond
	return c, &hits
}

func okReply(content string) string {
	return `{"choices":[{"message":{"content":` + quote(content) + `},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

const testSchema = `{"type":"object","properties":{"zeta":{"type":"string"},"alpha":{"type":"string"}},"required":["zeta","alpha"]}`

func TestChatRequestShape(t *testing.T) {
	t.Parallel()
	var req *http.Request
	var body []byte
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		req = r
		body, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, okReply(`{"zeta":"a","alpha":"b"}`))
	})
	_, err := c.Chat(t.Context(), testKey, ChatRequest{
		Model: "example-org/model-1", System: "be brief", User: "open <port> 80 & 443", Schema: json.RawMessage(testSchema),
	})
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodPost || req.URL.Path != "/v1/openai/chat/completions" {
		t.Errorf("request is %s %s", req.Method, req.URL.Path)
	}
	for name := range req.Header {
		switch name {
		case "Authorization", "Content-Type", "User-Agent", "Content-Length", "Accept-Encoding":
		default:
			t.Errorf("unexpected header %s", name)
		}
	}
	if got := req.Header.Get("Authorization"); got != "Bearer "+testKey {
		t.Errorf("Authorization = %q", got)
	}
	if got := req.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := req.Header.Get("User-Agent"); got != "ostiole" {
		t.Errorf("User-Agent = %q", got)
	}
	if bytes.Contains(body, []byte(testKey)) {
		t.Error("the key is in the body")
	}
	if !bytes.Contains(body, []byte(testSchema)) {
		t.Errorf("the schema was not sent verbatim: %s", body)
	}
	if !bytes.Contains(body, []byte(`open <port> 80 & 443`)) {
		t.Errorf("the question was HTML-escaped: %s", body)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for k := range got {
		keys[k] = true
	}
	want := []string{"model", "messages", "max_tokens", "stream", "response_format", "reasoning_effort"}
	if len(keys) != len(want) {
		t.Errorf("body keys = %v, want %v", keys, want)
	}
	for _, k := range want {
		if !keys[k] {
			t.Errorf("body has no %q", k)
		}
	}
	if got["stream"] != false || got["max_tokens"] != float64(16000) || got["reasoning_effort"] != "low" || got["model"] != "example-org/model-1" {
		t.Errorf("body = %v", got)
	}
	rf := got["response_format"].(map[string]any)
	js := rf["json_schema"].(map[string]any)
	if rf["type"] != "json_schema" || js["strict"] != true || js["name"] != "output" {
		t.Errorf("response_format = %v", rf)
	}
	msgs := got["messages"].([]any)
	if len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "system" || msgs[1].(map[string]any)["role"] != "user" {
		t.Errorf("messages = %v", msgs)
	}
}

func TestChatNoSystemMessage(t *testing.T) {
	t.Parallel()
	var body []byte
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, okReply("{}"))
	})
	if _, err := c.Chat(t.Context(), testKey, ChatRequest{Model: "m/x", User: "q", Schema: json.RawMessage(testSchema)}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(`"system"`)) {
		t.Errorf("a system message went out: %s", body)
	}
}

func TestChatRefusesBeforeSending(t *testing.T) {
	t.Parallel()
	c, hits := newTestClient(t, func(http.ResponseWriter, *http.Request) {})
	for name, tc := range map[string]struct {
		key    string
		schema string
		want   Reason
	}{
		"no key":        {"", testSchema, ReasonAuth},
		"array schema":  {testKey, `[1]`, ReasonConfig},
		"null schema":   {testKey, `null`, ReasonConfig},
		"missing":       {testKey, ``, ReasonConfig},
		"invalid json":  {testKey, `{"a":`, ReasonConfig},
		"string schema": {testKey, `"x"`, ReasonConfig},
	} {
		_, err := c.Chat(t.Context(), tc.key, ChatRequest{Model: "m/x", User: "q", Schema: json.RawMessage(tc.schema)})
		var e *Error
		if !errors.As(err, &e) || e.Reason != tc.want {
			t.Errorf("%s: err = %v, want reason %s", name, err, tc.want)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests went out", hits.Load())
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
		cost      *float64
	}{
		{"plain", okReply(`{"a":1}`), `{"a":1}`, false, false, 10, 5, nil},
		{"fenced", okReply("```json\n{\"a\":1}\n```"), `{"a":1}`, false, false, 10, 5, nil},
		{"cost number", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":4,"estimated_cost":0.0025}}`, "{}", false, false, 3, 4, f64(0.0025)},
		{"cost string", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":4,"estimated_cost":"0.5"}}`, "{}", false, false, 3, 4, f64(0.5)},
		{"cost null", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":4,"estimated_cost":null}}`, "{}", false, false, 3, 4, nil},
		{"cost negative", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"estimated_cost":-1}}`, "{}", false, false, 0, 0, nil},
		{"cost junk", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"estimated_cost":"abc"}}`, "{}", false, false, 0, 0, nil},
		{"length", `{"choices":[{"message":{"content":"{\"a\":"},"finish_reason":"length"}],"usage":{"completion_tokens":16000}}`, `{"a":`, true, false, 0, 16000, nil},
		{"content filter", `{"choices":[{"message":{"content":""},"finish_reason":"content_filter"}]}`, "", false, true, 0, 0, nil},
		{"reasoning holds the answer", `{"choices":[{"message":{"content":"","reasoning_content":" {\"a\":1}"},"finish_reason":"stop"}]}`, `{"a":1}`, false, false, 0, 0, nil},
		{"reasoning is prose", `{"choices":[{"message":{"content":"","reasoning_content":"I think"},"finish_reason":"stop"}]}`, "", false, false, 0, 0, nil},
		{"negative usage", `{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":-5,"completion_tokens":-1}}`, "{}", false, false, 0, 0, nil},
	} {
		c, _ := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Request-Id", "req-AbC123")
			_, _ = io.WriteString(w, tc.body)
		})
		got, err := c.Chat(t.Context(), testKey, ChatRequest{Model: "m/x", User: "q", Schema: json.RawMessage(testSchema)})
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got.Text != tc.text || got.Truncated != tc.truncated || got.Refused != tc.refused ||
			got.Usage.In != tc.in || got.Usage.Out != tc.out || got.RequestID != "req-AbC123" {
			t.Errorf("%s: got %+v", tc.name, got)
		}
		if (got.Usage.CostUSD == nil) != (tc.cost == nil) || tc.cost != nil && *got.Usage.CostUSD != *tc.cost {
			t.Errorf("%s: cost = %v, want %v", tc.name, got.Usage.CostUSD, tc.cost)
		}
	}
}

func f64(v float64) *float64 { return &v }

func TestChatUnexpectedReply(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"not json":   "<html>oops</html>",
		"no choices": `{"choices":[]}`,
		"empty":      ``,
	} {
		c, hits := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })
		_, err := c.Chat(t.Context(), testKey, ChatRequest{Model: "m/x", User: "q", Schema: json.RawMessage(testSchema)})
		var e *Error
		if !errors.As(err, &e) || e.Reason != ReasonUpstream {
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
		hits   int32
		after  time.Duration
	}{
		{"unauthorized", 401, echo("invalid_api_key", "bad key"), ReasonAuth, "invalid_api_key", 1, 0},
		{"forbidden", 403, echo("", "nope"), ReasonAuth, "", 1, 0},
		{"payment", 402, echo("insufficient_funds", "pay"), ReasonQuota, "insufficient_funds", 1, 0},
		{"unknown model", 404, echo("model_not_found", "gone"), ReasonConfig, "model_not_found", 1, 0},
		{"bad request", 400, echo("bad", "bad"), ReasonConfig, "bad", 1, 0},
		{"unprocessable", 422, `{"detail":"LEAKME"}`, ReasonConfig, "", 1, 0},
		{"too large", 413, echo("", "big"), ReasonTooLarge, "", 1, 0},
		{"context length message", 400, echo("", "This model's maximum context length is 8 tokens"), ReasonTooLarge, "", 1, 0},
		{"context length code", 400, echo("context_length_exceeded", "x"), ReasonTooLarge, "context_length_exceeded", 1, 0},
		{"rate limited is never retried", 429, echo("rate_limited", "slow"), ReasonUpstream, "rate_limited", 1, 7 * time.Second},
		{"server error is retried once", 500, echo("oops", "x"), ReasonUpstream, "oops", 2, 0},
		{"unavailable is retried once", 503, `LEAKME not json`, ReasonUpstream, "", 2, 0},
		{"unsafe code is dropped", 400, echo("has spaces and LEAKME", "x"), ReasonConfig, "", 1, 0},
		{"upper case code is dropped", 400, echo("Bad_Code", "x"), ReasonConfig, "", 1, 0},
	} {
		c, hits := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Request-Id", "rid-42")
			if tc.status == 429 {
				w.Header().Set("Retry-After", "7")
			}
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		})
		_, err := c.Chat(t.Context(), testKey, ChatRequest{Model: "m/x", User: "q", Schema: json.RawMessage(testSchema)})
		var e *Error
		if !errors.As(err, &e) {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		if e.Reason != tc.reason || e.Status != tc.status || e.Code != tc.code || e.RequestID != "rid-42" || e.RetryAfter != tc.after {
			t.Errorf("%s: got %+v", tc.name, *e)
		}
		for _, s := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
			if strings.Contains(s, "LEAKME") || strings.Contains(s, testKey) {
				t.Errorf("%s: the error leaks: %s", tc.name, s)
			}
		}
		if hits.Load() != tc.hits {
			t.Errorf("%s: %d requests, want %d", tc.name, hits.Load(), tc.hits)
		}
	}
}

func TestChatRetriesA5xxOnce(t *testing.T) {
	t.Parallel()
	var n atomic.Int32
	c, hits := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, okReply(`{"a":1}`))
	})
	got, err := c.Chat(t.Context(), testKey, ChatRequest{Model: "m/x", User: "q", Schema: json.RawMessage(testSchema)})
	if err != nil || got.Text != `{"a":1}` || hits.Load() != 2 {
		t.Errorf("got %+v, %v after %d requests", got, err, hits.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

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
		{"DNS name not found", &net.DNSError{Err: "no such host", Name: "api.example.com", IsNotFound: true}, 1, ReasonUpstream},
		{"reset after the connection was up", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}, 1, ReasonUpstream},
		{"timeout", &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}, 1, ReasonTimeout},
		{"read timeout", &net.OpError{Op: "read", Net: "tcp", Err: timeoutErr{}}, 1, ReasonTimeout},
		{"public rule refuses the address", &net.OpError{Op: "dial", Net: "tcp", Err: fetch.ErrNotAllowed}, 1, ReasonUpstream},
		{"not a public address", &net.OpError{Op: "dial", Net: "tcp", Err: fetch.ErrNotPublic}, 1, ReasonUpstream},
		{"unknown failure", errors.New("tls: LEAKME " + testKey), 1, ReasonUpstream},
	} {
		var calls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return nil, tc.err
		})}
		c := NewClient(hc, "https://api.example.com")
		c.wait = time.Millisecond
		_, err := c.Chat(t.Context(), testKey, ChatRequest{Model: "m/x", User: "q", Schema: json.RawMessage(testSchema)})
		var e *Error
		if !errors.As(err, &e) || e.Reason != tc.reason || e.Status != 0 {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		if calls.Load() != tc.calls {
			t.Errorf("%s: %d calls, want %d", tc.name, calls.Load(), tc.calls)
		}
		if s := fmt.Sprintf("%+v %v", err, e.Cause); strings.Contains(s, "LEAKME") || strings.Contains(s, testKey) {
			t.Errorf("%s: the error leaks: %s", tc.name, s)
		}
	}
}

// The one retry is spent by whichever failure comes first.
func TestChatRetryIsSpentOnce(t *testing.T) {
	t.Parallel()
	script := func(steps ...func() (*http.Response, error)) (*Client, *atomic.Int32) {
		var calls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return steps[min(int(calls.Add(1))-1, len(steps)-1)]()
		})}
		c := NewClient(hc, "https://api.example.com")
		c.wait = time.Millisecond
		return c, &calls
	}
	refused := func() (*http.Response, error) { return nil, &net.OpError{Op: "dial", Err: errors.New("refused")} }
	status := func(code int, body string) func() (*http.Response, error) {
		return func() (*http.Response, error) {
			return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
	}
	req := ChatRequest{Model: "m/x", User: "q", Schema: json.RawMessage(testSchema)}

	c, calls := script(refused, status(502, ""), status(200, okReply("{}")))
	_, err := c.Chat(t.Context(), testKey, req)
	if e, ok := errors.AsType[*Error](err); !ok || e.Status != 502 || calls.Load() != 2 {
		t.Errorf("a dial failure then a 502: err = %v after %d calls", err, calls.Load())
	}
	c, calls = script(status(502, ""), refused, status(200, okReply("{}")))
	_, err = c.Chat(t.Context(), testKey, req)
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream || e.Status != 0 || calls.Load() != 2 {
		t.Errorf("a 502 then a dial failure: err = %v after %d calls", err, calls.Load())
	}
	c, calls = script(refused, status(200, okReply("{}")))
	got, err := c.Chat(t.Context(), testKey, req)
	if err != nil || got.Text != "{}" || calls.Load() != 2 {
		t.Errorf("a dial failure then success: %+v, %v after %d calls", got, err, calls.Load())
	}
}

func TestChatTimeoutIsNeverRetried(t *testing.T) {
	t.Parallel()
	c, hits := newTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		// The server watches for a closed connection only once the body is read.
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := c.Chat(ctx, testKey, ChatRequest{Model: "m/x", User: "q", Schema: json.RawMessage(testSchema)})
	var e *Error
	if !errors.As(err, &e) || e.Reason != ReasonTimeout || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if hits.Load() != 1 {
		t.Errorf("%d requests, want 1", hits.Load())
	}
}

func TestChatCanceled(t *testing.T) {
	t.Parallel()
	started := make(chan struct{})
	c, _ := newTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		<-started
		cancel()
	}()
	_, err := c.Chat(ctx, testKey, ChatRequest{Model: "m/x", User: "q", Schema: json.RawMessage(testSchema)})
	var e *Error
	if !errors.As(err, &e) || e.Reason != ReasonCanceled || !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestResponseSizeCaps(t *testing.T) {
	t.Parallel()
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big-ok":
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxReply+1))
		case "/exact-ok":
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxReply))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(bytes.Repeat([]byte("e"), 1<<20))
		}
	})
	_, err := c.once(t.Context(), wireRequest{method: http.MethodGet, path: "/big-ok", maxBody: maxReply})
	var e *Error
	if !errors.As(err, &e) || e.Reason != ReasonUpstream {
		t.Errorf("a reply over the cap: err = %v", err)
	}
	res, err := c.once(t.Context(), wireRequest{method: http.MethodGet, path: "/exact-ok", maxBody: maxReply})
	if err != nil || len(res.body) != maxReply {
		t.Errorf("a reply at the cap: %d bytes, %v", len(res.body), err)
	}
	res, err = c.once(t.Context(), wireRequest{method: http.MethodGet, path: "/err", maxBody: maxReply})
	if err != nil || res.status != 400 || len(res.body) != maxErrorBody {
		t.Errorf("an error body: status %d, %d bytes, %v", res.status, len(res.body), err)
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		reason Reason
		hits   int32
	}{
		{"known key", 200, "", 1},
		{"unauthorized", 401, ReasonAuth, 1},
		{"forbidden", 403, ReasonAuth, 1},
		{"rate limited is not retried", 429, ReasonUpstream, 1},
		{"server error is retried to the limit", 500, ReasonUpstream, 3},
	} {
		var req *http.Request
		c, hits := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			req = r
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, `{"email":"someone@example.com","LEAKME":"`+testKey+`"}`)
		})
		err := c.Verify(t.Context(), testKey)
		if tc.reason == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
		} else if e, ok := errors.AsType[*Error](err); !ok || e.Reason != tc.reason || e.Status != tc.status {
			t.Errorf("%s: err = %v", tc.name, err)
		} else if strings.Contains(err.Error(), "LEAKME") || strings.Contains(err.Error(), "example.com") {
			t.Errorf("%s: the account data is in the error: %v", tc.name, err)
		}
		if hits.Load() != tc.hits {
			t.Errorf("%s: %d requests, want %d", tc.name, hits.Load(), tc.hits)
		}
		if req.Method != http.MethodGet || req.URL.Path != "/v1/me" || req.Header.Get("Authorization") != "Bearer "+testKey ||
			req.Header.Get("Content-Type") != "" || req.Header.Get("User-Agent") != "ostiole" {
			t.Errorf("%s: request %s %s %v", tc.name, req.Method, req.URL.Path, req.Header)
		}
	}
}

func TestVerifyRetrySucceeds(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	c := NewClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		status := 200
		if calls.Add(1) == 1 {
			status = 503
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}, "https://api.example.com")
	c.wait = time.Millisecond
	if err := c.Verify(t.Context(), testKey); err != nil || calls.Load() != 2 {
		t.Errorf("err = %v after %d calls", err, calls.Load())
	}
}

func TestVerifyWithoutKey(t *testing.T) {
	t.Parallel()
	c, hits := newTestClient(t, func(http.ResponseWriter, *http.Request) {})
	if e, ok := errors.AsType[*Error](c.Verify(t.Context(), "")); !ok || e.Reason != ReasonAuth {
		t.Errorf("err = %v", e)
	}
	if hits.Load() != 0 {
		t.Error("a request went out")
	}
}

func TestVerifyUnreachable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	c := NewClient(&http.Client{}, url)
	c.wait = time.Millisecond
	err := c.Verify(t.Context(), testKey)
	var e *Error
	if !errors.As(err, &e) || e.Reason != ReasonUpstream {
		t.Fatalf("err = %v", err)
	}
	for _, s := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%v", e.Cause)} {
		if strings.Contains(s, testKey) {
			t.Errorf("the key is in %q", s)
		}
	}
}

func TestSafeIdent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in    string
		upper bool
		want  string
	}{
		{"abc-1_2.x", false, "abc-1_2.x"},
		{"Abc", false, ""},
		{"Abc", true, "Abc"},
		{"", false, ""},
		{strings.Repeat("a", 64), false, strings.Repeat("a", 64)},
		{strings.Repeat("a", 65), false, ""},
		{"a b", false, ""},
		{"a\nb", true, ""},
		{"é", true, ""},
	} {
		if got := safeIdent(tc.in, tc.upper); got != tc.want {
			t.Errorf("safeIdent(%q, %v) = %q, want %q", tc.in, tc.upper, got, tc.want)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"12", 12 * time.Second},
		{"-3", 0},
		{"junk", 0},
		{now.Add(30 * time.Second).Format(http.TimeFormat), 30 * time.Second},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0},
	} {
		h := http.Header{}
		if tc.in != "" {
			h.Set("Retry-After", tc.in)
		}
		if got := retryAfter(h, now); got != tc.want {
			t.Errorf("retryAfter(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestStripFence(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`{"a":1}`:                 `{"a":1}`,
		"```json\n{\"a\":1}\n```": `{"a":1}`,
		"```\n{\"a\":1}\n```":     `{"a":1}`,
		"```{\"a\":1}```":         `{"a":1}`,
		"  ```json\n[1]\n```  ":   `[1]`,
		"```":                     "```",
		"``````":                  "",
		"text ``` mid":            "text ``` mid",
	} {
		if got := string(stripFence([]byte(in))); got != want {
			t.Errorf("stripFence(%q) = %q, want %q", in, got, want)
		}
	}
}

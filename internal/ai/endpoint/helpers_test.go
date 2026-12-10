package endpoint

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint/endpointtest"
)

const (
	testKey    = "sk-example-key-123"
	testSchema = `{"type":"object","properties":{"zeta":{"type":"string"},"alpha":{"type":"string"}},"required":["zeta","alpha"]}`
)

func testReq(mode Mode) ChatRequest {
	return ChatRequest{Model: "example-model", System: "be brief", User: "open <port> 80 & 443", Schema: json.RawMessage(testSchema), Mode: mode}
}

func newFake(t *testing.T, cfg endpointtest.Config) (*Client, *endpointtest.Server) {
	t.Helper()
	fake := endpointtest.New(t, cfg)
	return New(fake.Client(), fake.URL(), Options{RetryWait: time.Millisecond}), fake
}

// newHandler is a client for a server whose behaviour the test writes.
func newHandler(t *testing.T, h http.HandlerFunc) (*Client, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return New(srv.Client(), srv.URL+"/v1", Options{RetryWait: time.Millisecond}), &hits
}

func okReply(content string) string {
	return `{"choices":[{"message":{"content":` + quote(content) + `},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func decodeBody(t *testing.T, r endpointtest.Request) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatalf("body %q: %v", r.Body, err)
	}
	return m
}

func keysOf(m map[string]json.RawMessage) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func statusReply(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

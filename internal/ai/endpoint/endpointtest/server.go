// Package endpointtest is a fake OpenAI-compatible server for tests of code
// that talks to one. It imports only the standard library.
package endpointtest

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ListMode is how the fake answers GET /v1/models.
type ListMode int

// The ways the fake can answer the model list.
const (
	// ListObject answers {"data":[{"id":...}]}.
	ListObject ListMode = iota
	// ListArray answers a bare array of {"id":...}.
	ListArray
	// ListNone answers 404, as a server with no list does.
	ListNone
	// List401 answers 401.
	List401
)

// Config is what the fake does. The zero value is a server that wants no key,
// accepts all five reply modes and lists two models.
type Config struct {
	// Key, when set, is the bearer token every request needs; others get 401.
	Key string
	// Modes are the reply modes a chat request may use, by name
	// ("schema-effort", "schema-completion-effort", "schema", "object",
	// "prompt"). Nil accepts all; any
	// other request is refused with a 400.
	Modes []string
	// List says how the model list answers.
	List ListMode
	// Models are the listed ids; two example names when nil.
	Models []string
	// RawList, when set, is the exact body of a successful model list.
	RawList string
	// Reply is the content of a successful chat reply. When empty, a request
	// that carries a JSON schema is answered with an object holding every key
	// the schema requires, as a server that honours the schema does, and any
	// other request with {"items":[],"explanation":"ok"}.
	Reply string
	// IgnoreFormat makes the fake answer as a proxy that silently drops
	// response_format: the empty Reply is always {"items":[],"explanation":"ok"}.
	IgnoreFormat bool
	// Gate, when set, holds every request, once it is recorded, until the
	// channel is closed. A held request ends when its caller goes away or the
	// test ends. Held and Ended tell a test when to act, so it needs no wait.
	Gate <-chan struct{}
	// Delay holds every answer back after the Gate; the wait ends when the
	// request does.
	Delay time.Duration
	// Oversize makes a successful reply larger than any client should read.
	Oversize bool
	// RedirectTo, when set, answers every request with a redirect there.
	RedirectTo string
	// EchoKey puts the bearer token it received into every error's code and
	// into X-Request-Id, as a careless proxy would.
	EchoKey bool
	// ContextRefusal refuses every chat request with a 400 that names the
	// context length.
	ContextRefusal bool
	// MaxOutput, when positive, refuses a chat request whose token cap is
	// above it with a 400 that names max_tokens and not the context length.
	MaxOutput int
	// ChatStatus, when set, answers every chat request with it, with ChatCode
	// as the error code.
	ChatStatus int
	// ChatCode is the error code of a ChatStatus answer.
	ChatCode string
	// FailFirst answers the first n requests, of any kind, with FailStatus
	// (503 when zero).
	FailFirst  int
	FailStatus int
}

// Request is one request the fake received.
type Request struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
}

// Server is the fake. It records every request.
type Server struct {
	srv *httptest.Server

	held  chan struct{}
	ended chan struct{}
	done  chan struct{}

	mu      sync.Mutex
	cfg     Config
	reqs    []Request
	failed  int
	aborted int
}

const signalBuffer = 1024

// New starts a fake that is closed when the test ends.
func New(tb testing.TB, cfg Config) *Server {
	tb.Helper()
	s := &Server{
		cfg:   cfg,
		held:  make(chan struct{}, signalBuffer),
		ended: make(chan struct{}, signalBuffer),
		done:  make(chan struct{}),
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	tb.Cleanup(func() {
		close(s.done)
		s.srv.Close()
	})
	return s
}

// URL is the endpoint's base, ending in /v1: a normal form.
func (s *Server) URL() string { return s.srv.URL + "/v1" }

// Client is a client that reaches the fake and follows no redirect.
func (s *Server) Client() *http.Client {
	c := *s.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// Set changes the configuration while the fake runs.
func (s *Server) Set(f func(*Config)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.cfg)
}

// Requests returns what the fake received, oldest first.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reqs)
}

// Reset forgets the recorded requests.
func (s *Server) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs, s.failed, s.aborted = nil, 0, 0
}

// Held receives once for each request that reached the Gate. It holds 1024
// signals; later ones are dropped.
func (s *Server) Held() <-chan struct{} { return s.held }

// Ended receives once for each request whose caller went away while the fake
// held it back with the Gate or Delay. It holds 1024 signals.
func (s *Server) Ended() <-chan struct{} { return s.ended }

// Await takes n signals from Held or Ended. It fails the test after 30 s, a
// guard against a hang and not a window the test depends on.
func Await(tb testing.TB, ch <-chan struct{}, n int) {
	tb.Helper()
	timeout := time.After(30 * time.Second)
	for range n {
		select {
		case <-ch:
		case <-timeout:
			tb.Fatalf("the fake did not signal %d times", n)
		}
	}
}

// Aborted counts the requests whose caller went away while the fake held
// them back with the Gate or Delay.
func (s *Server) Aborted() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.aborted
}

// ModeOf names the reply mode a chat request body uses: "schema-effort",
// "schema-completion-effort", "schema", "object" or "prompt", and "" for a
// body that fits none.
func ModeOf(body []byte) string {
	var b struct {
		ResponseFormat *struct {
			Type string `json:"type"`
		} `json:"response_format"`
		ReasoningEffort     string `json:"reasoning_effort"`
		MaxTokens           int    `json:"max_tokens"`
		MaxCompletionTokens int    `json:"max_completion_tokens"`
	}
	if json.Unmarshal(body, &b) != nil {
		return ""
	}
	switch {
	case b.ResponseFormat == nil && b.ReasoningEffort == "" && b.MaxTokens > 0 && b.MaxCompletionTokens == 0:
		return "prompt"
	case b.ResponseFormat == nil:
		return ""
	case b.ResponseFormat.Type == "json_object" && b.ReasoningEffort == "" && b.MaxTokens > 0 && b.MaxCompletionTokens == 0:
		return "object"
	case b.ResponseFormat.Type != "json_schema":
		return ""
	case b.MaxTokens > 0 && b.MaxCompletionTokens == 0:
		return "schema-effort"
	case b.ReasoningEffort != "" && b.MaxTokens == 0 && b.MaxCompletionTokens > 0:
		return "schema-completion-effort"
	case b.ReasoningEffort == "" && b.MaxTokens == 0 && b.MaxCompletionTokens > 0:
		return "schema"
	}
	return ""
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	cfg := s.cfg
	s.reqs = append(s.reqs, Request{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: body})
	fail := s.failed < cfg.FailFirst
	if fail {
		s.failed++
	}
	s.mu.Unlock()

	if cfg.RedirectTo != "" {
		http.Redirect(w, r, cfg.RedirectTo, http.StatusFound)
		return
	}
	if cfg.Gate != nil {
		signal(s.held)
		if !s.wait(r, cfg.Gate, nil) {
			return
		}
	}
	if cfg.Delay > 0 {
		timer := time.NewTimer(cfg.Delay)
		defer timer.Stop()
		if !s.wait(r, nil, timer.C) {
			return
		}
	}
	rid := "req-test"
	if cfg.EchoKey {
		rid = got
	}
	if rid != "" {
		w.Header().Set("X-Request-Id", rid)
	}
	refuse := func(status int, code, msg string) {
		if cfg.EchoKey {
			code = got
		}
		writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": msg}})
	}
	switch {
	case fail:
		status := cfg.FailStatus
		if status == 0 {
			status = http.StatusServiceUnavailable
		}
		refuse(status, "server_error", "try later")
		return
	case cfg.Key != "" && got != cfg.Key:
		refuse(http.StatusUnauthorized, "invalid_api_key", "bad key")
		return
	}
	switch r.URL.Path {
	case "/v1/models":
		if r.Method != http.MethodGet {
			refuse(http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
			return
		}
		s.list(w, cfg, refuse)
	case "/v1/chat/completions":
		if r.Method != http.MethodPost {
			refuse(http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
			return
		}
		s.chat(w, body, cfg, refuse)
	default:
		refuse(http.StatusNotFound, "not_found", "no such path")
	}
}

// wait holds a request until gate is closed or timer fires; a nil one never
// does. It reports false when the caller went away or the test ended first.
func (s *Server) wait(r *http.Request, gate <-chan struct{}, timer <-chan time.Time) bool {
	select {
	case <-gate:
		return true
	case <-timer:
		return true
	case <-r.Context().Done():
		s.mu.Lock()
		s.aborted++
		s.mu.Unlock()
		signal(s.ended)
	case <-s.done:
	}
	return false
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Server) list(w http.ResponseWriter, cfg Config, refuse func(int, string, string)) {
	switch {
	case cfg.List == ListNone:
		refuse(http.StatusNotFound, "not_found", "no such path")
		return
	case cfg.List == List401:
		refuse(http.StatusUnauthorized, "invalid_api_key", "bad key")
		return
	case cfg.Oversize:
		writeRaw(w, http.StatusOK, `{"data":[{"id":"`+strings.Repeat("a", 5<<20)+`"}]}`)
		return
	case cfg.RawList != "":
		writeRaw(w, http.StatusOK, cfg.RawList)
		return
	}
	ids := cfg.Models
	if ids == nil {
		ids = []string{"example-model-b", "example-model-a"}
	}
	entries := make([]map[string]any, len(ids))
	for i, id := range ids {
		entries[i] = map[string]any{"id": id, "object": "model"}
	}
	if cfg.List == ListArray {
		writeJSON(w, http.StatusOK, entries)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": entries})
}

func (s *Server) chat(w http.ResponseWriter, body []byte, cfg Config, refuse func(int, string, string)) {
	if cfg.ChatStatus != 0 {
		refuse(cfg.ChatStatus, cfg.ChatCode, "refused")
		return
	}
	var caps struct {
		MaxTokens           int `json:"max_tokens"`
		MaxCompletionTokens int `json:"max_completion_tokens"`
	}
	_ = json.Unmarshal(body, &caps)
	switch {
	case cfg.ContextRefusal:
		refuse(http.StatusBadRequest, "context_length_exceeded", "This model's maximum context length is 8192 tokens. However, you requested 16050 tokens.")
		return
	case cfg.MaxOutput > 0 && max(caps.MaxTokens, caps.MaxCompletionTokens) > cfg.MaxOutput:
		refuse(http.StatusBadRequest, "invalid_request_error", "max_tokens is too large: this model supports at most "+strconv.Itoa(cfg.MaxOutput)+" completion tokens.")
		return
	case cfg.Modes != nil && !slices.Contains(cfg.Modes, ModeOf(body)):
		refuse(http.StatusBadRequest, "unsupported_parameter", "Unsupported parameter in the request.")
		return
	}
	reply := cfg.Reply
	if reply == "" {
		reply = defaultReply(body, cfg.IgnoreFormat)
	}
	if cfg.Oversize {
		reply = strings.Repeat("a", 5<<20)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": reply}, "finish_reason": "stop"}},
		"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
	})
}

const looseReply = `{"items":[],"explanation":"ok"}`

// defaultReply answers a request that carries a schema with an object that
// holds each required key, of the type its property names, and anything else
// with looseReply.
func defaultReply(body []byte, ignore bool) string {
	if ignore {
		return looseReply
	}
	var req struct {
		ResponseFormat struct {
			JSONSchema struct {
				Schema struct {
					Required   []string `json:"required"`
					Properties map[string]struct {
						Type any `json:"type"`
					} `json:"properties"`
				} `json:"schema"`
			} `json:"json_schema"`
		} `json:"response_format"`
	}
	if json.Unmarshal(body, &req) != nil || len(req.ResponseFormat.JSONSchema.Schema.Required) == 0 {
		return looseReply
	}
	sch := req.ResponseFormat.JSONSchema.Schema
	obj := map[string]any{}
	for _, k := range sch.Required {
		switch sch.Properties[k].Type {
		case "array":
			obj[k] = []any{}
		case "object":
			obj[k] = map[string]any{}
		case "boolean":
			obj[k] = false
		case "integer", "number":
			obj[k] = 0
		case "string":
			obj[k] = ""
		default:
			obj[k] = nil
		}
	}
	b, _ := json.Marshal(obj)
	return string(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(v)
	writeRaw(w, status, buf.String())
}

func writeRaw(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

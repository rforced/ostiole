package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/endpoint/endpointtest"
	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/fetch"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

const (
	aiChatPath   = "/v1/chat/completions"
	aiModelsPath = "/v1/models"
)

const (
	aiKeyGood  = "sk-example-key-123"
	aiKeyOther = "sk-example-key-456"
	aiKeyWrong = "sk-example-key-wrong"
	aiModelA   = "example-org/model-a"
	aiModelB   = "example-org/model-b"
)

// aiHarness is a server with the assistant wired to a fake OpenAI-compatible
// endpoint on the loopback, which the test egress rule takes for an address
// inside the network, and an administrator signed in.
type aiHarness struct {
	srv      *httptest.Server
	api      *api
	as       *auth.Service
	tokens   *auth.Tokens
	settings *ai.Store
	models   *ai.ModelCache
	fake     *endpointtest.Server
	dir      string
}

func newAIHarness(t *testing.T, edit ...func(*Deps)) *aiHarness {
	t.Helper()
	dir := t.TempDir()
	fake := endpointtest.New(t, endpointtest.Config{})
	settings := ai.NewStore(dir)
	models := ai.NewModelCache()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := auth.NewTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	deps := Deps{
		Engine: eng, Auth: as, Tokens: tokens, Audit: audit.Open(dir),
		AI: AIDeps{Store: settings, Egress: fetch.Inside(), Models: models, retryWait: time.Millisecond},
	}
	for _, f := range edit {
		f(&deps)
	}
	handler, a := build(deps)
	srv := httptest.NewServer(handler)
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	return &aiHarness{srv: srv, api: a, as: as, tokens: tokens, settings: settings, models: models, fake: fake, dir: dir}
}

// ready is settings that are on, against the fake, with a probed mode.
func (h *aiHarness) ready() ai.Settings {
	return ai.Settings{Enabled: true, Endpoint: h.fake.URL(), Model: aiModelA, Mode: endpoint.ModeSchemaEffort, Key: aiKeyGood}
}

// setUp writes settings that are on, as a save would have.
func (h *aiHarness) setUp(t *testing.T) ai.Settings {
	t.Helper()
	if err := h.settings.Set(h.ready()); err != nil {
		t.Fatal(err)
	}
	return h.settings.Get()
}

// saveOff writes settings that are off, at the fake, with a key and a model and
// no probed mode: what a save that moved the endpoint leaves.
func (h *aiHarness) saveOff(t *testing.T) {
	t.Helper()
	s := h.ready()
	s.Enabled, s.Mode = false, ""
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
}

// put saves as the administrator. The body is filled in with the fake's
// endpoint and the stored stamp unless it has its own, and a nil value sends
// null.
func (h *aiHarness) put(t *testing.T, body map[string]any) (int, []byte) {
	t.Helper()
	b := map[string]any{"endpoint": h.fake.URL(), "basedOn": h.settings.Get().Stamp()}
	maps.Copy(b, body)
	return h.reply(t, http.MethodPut, "/api/v1/ai/settings", b)
}

func (h *aiHarness) reply(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	resp, raw := do(t, h.srv, method, path, body)
	return resp.StatusCode, raw
}

// resetLimits forgets what each caller has done, for a test that makes more
// calls than a bucket holds without testing the bucket.
func (h *aiHarness) resetLimits() {
	h.api.limits.mu.Lock()
	defer h.api.limits.mu.Unlock()
	h.api.limits.hits = nil
}

// holdAt makes the fake hold each request, once it is recorded, until release
// is called or the test ends; Held says when one has arrived, so a test waits
// on no clock.
func holdAt(t *testing.T, f *endpointtest.Server) (release func()) {
	t.Helper()
	gate := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	f.Set(func(c *endpointtest.Config) { c.Gate = gate })
	return release
}

// calls is how many requests a path has had at the fake.
func calls(f *endpointtest.Server, path string) int {
	n := 0
	for _, r := range f.Requests() {
		if r.Path == path {
			n++
		}
	}
	return n
}

// auths are the Authorization headers a path got at the fake, oldest first.
func auths(f *endpointtest.Server, path string) []string {
	var out []string
	for _, r := range f.Requests() {
		if r.Path == path {
			out = append(out, r.Header.Get("Authorization"))
		}
	}
	return out
}

func lastAuth(f *endpointtest.Server, path string) string {
	a := auths(f, path)
	if len(a) == 0 {
		return "(no request)"
	}
	return a[len(a)-1]
}

// expectCalls runs f and checks how many chat requests and model lists it
// made at the fake, and that nothing else was asked.
func (h *aiHarness) expectCalls(t *testing.T, what string, chat, list int, f func()) {
	t.Helper()
	chatBefore, listBefore, totalBefore := calls(h.fake, aiChatPath), calls(h.fake, aiModelsPath), len(h.fake.Requests())
	f()
	if got := calls(h.fake, aiChatPath) - chatBefore; got != chat {
		t.Errorf("%s: %d chat calls, want %d", what, got, chat)
	}
	if got := calls(h.fake, aiModelsPath) - listBefore; got != list {
		t.Errorf("%s: %d model lists, want %d", what, got, list)
	}
	if got := len(h.fake.Requests()) - totalBefore; got != chat+list {
		t.Errorf("%s: %d requests in all, want %d", what, got, chat+list)
	}
}

func (h *aiHarness) tokenDo(t *testing.T, token, method, path string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, h.srv.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// fields reads a JSON object's keys.
func fields(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not a JSON object: %v: %s", err, raw)
	}
	return m
}

func wantStatus(t *testing.T, what string, got, want int, raw []byte) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: %d %s, want %d", what, got, raw, want)
	}
}

// The three-way split: an operator may read whether it is ready, an
// administrator does the rest, a viewer nothing. Every call here is one that
// makes no request to the endpoint, so the matrix never needs a fake that
// answers: the save is refused for its endpoint after the role check, and
// nothing is saved for the others to find.
func TestAIRoleMatrix(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	rank := map[auth.Role]int{auth.RoleViewer: 1, auth.RoleOperator: 2, auth.RoleAdmin: 3}
	routes := []struct {
		method, path string
		body         any
		need         auth.Role
		ok           int
	}{
		{http.MethodGet, "/api/v1/ai/settings", nil, auth.RoleOperator, http.StatusOK},
		{http.MethodPut, "/api/v1/ai/settings", map[string]any{"enabled": false, "endpoint": "not a url", "basedOn": "", "model": ""}, auth.RoleAdmin, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/ai/test", nil, auth.RoleAdmin, http.StatusConflict},
		{http.MethodGet, "/api/v1/ai/models", nil, auth.RoleAdmin, http.StatusOK},
		{http.MethodPost, "/api/v1/ai/models/refresh", nil, auth.RoleAdmin, http.StatusConflict},
	}
	type caller struct {
		name string
		role auth.Role
		do   func(method, path string, body any) (int, []byte)
	}
	var callers []caller
	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleOperator, auth.RoleAdmin} {
		cookie := signedInAs(t, h.as, "session-"+string(role), role)
		callers = append(callers, caller{"session " + string(role), role, func(method, path string, body any) (int, []byte) {
			resp, raw := doAs(t, h.srv, cookie, method, path, body)
			return resp.StatusCode, raw
		}})
		token := mintToken(t, h.srv, "token-"+string(role), string(role))
		callers = append(callers, caller{"token " + string(role), role, func(method, path string, body any) (int, []byte) {
			return h.tokenDo(t, token, method, path, body)
		}})
	}
	for _, c := range callers {
		for _, rt := range routes {
			got, raw := c.do(rt.method, rt.path, rt.body)
			want := rt.ok
			if rank[c.role] < rank[rt.need] {
				want = http.StatusForbidden
			}
			if got != want {
				t.Errorf("%s %s %s: %d %s, want %d", c.name, rt.method, rt.path, got, raw, want)
			}
		}
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("the matrix made %d requests to the endpoint", n)
	}
	// And nobody gets in without credentials.
	for _, rt := range routes {
		resp, _ := (&http.Client{}).Do(mustRequest(t, rt.method, h.srv.URL+rt.path))
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s with no credentials: %d", rt.method, rt.path, resp.StatusCode)
		}
		resp.Body.Close()
	}
}

func mustRequest(t *testing.T, method, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(RequestHeader, RequestHeaderValue)
	return req
}

var aiRoutes = []struct{ method, path string }{
	{http.MethodGet, "/api/v1/ai/settings"},
	{http.MethodPut, "/api/v1/ai/settings"},
	{http.MethodPost, "/api/v1/ai/test"},
	{http.MethodGet, "/api/v1/ai/models"},
	{http.MethodPost, "/api/v1/ai/models/refresh"},
}

func TestAIEndpointsAnswer503WithoutAnAssistant(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	for _, rt := range aiRoutes {
		resp, raw := do(t, srv, rt.method, rt.path, map[string]any{})
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("%s %s = %d %s, want 503", rt.method, rt.path, resp.StatusCode, raw)
		}
	}
}

// A nil egress is the router's own rule, which is what every router runs
// with: the routes answer, and none is a 503. The stored endpoint is the fake
// under the name localhost, which the rule refuses at the dial, so no request
// is made and no name is resolved beyond the host's own.
func TestAIRoutesAnswerWithTheRoutersOwnEgressRule(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t, func(d *Deps) { d.AI.Egress = nil })
	at := strings.Replace(h.fake.URL(), "127.0.0.1", "localhost", 1)
	if err := h.settings.Set(ai.Settings{Endpoint: at, Model: aiModelA}); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"enabled": false, "endpoint": at, "model": aiModelA}
	for _, rt := range aiRoutes {
		body["basedOn"] = h.settings.Get().Stamp()
		resp, raw := do(t, h.srv, rt.method, rt.path, body)
		if resp.StatusCode == http.StatusServiceUnavailable {
			t.Errorf("%s %s = %d %s", rt.method, rt.path, resp.StatusCode, raw)
		}
		switch rt.path {
		case "/api/v1/ai/test":
			if got := fields(t, raw); resp.StatusCode != http.StatusOK || got["reason"] != "endpoint_refused" {
				t.Errorf("test = %d %s, want the dial refused", resp.StatusCode, raw)
			}
		case "/api/v1/ai/models/refresh":
			if got := fields(t, raw); resp.StatusCode != http.StatusUnprocessableEntity || got["code"] != "endpoint_refused" {
				t.Errorf("refresh = %d %s, want the dial refused", resp.StatusCode, raw)
			}
		}
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("%d requests reached the fake", n)
	}
}

// An operator sees the four fields the Ask AI button needs and no more; the
// path of the endpoint is the administrator's.
func TestAISettingsShapeByRole(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	status, raw := h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	wantStatus(t, "admin reads a router never set up", status, http.StatusOK, raw)
	got := fields(t, raw)
	if got["enabled"] != false || got["ready"] != false || got["model"] != "" || got["host"] != "" || got["endpoint"] != "" ||
		got["keySet"] != false || got["plainHttp"] != false || got["updated"] != "" {
		t.Errorf("fresh settings = %s", raw)
	}
	if _, ok := got["mode"]; ok {
		t.Errorf("a mode before any probe: %s", raw)
	}
	if _, ok := got["effort"]; ok {
		t.Errorf("an effort before any endpoint: %s", raw)
	}

	set := h.setUp(t)
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	resp, raw := doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil)
	wantStatus(t, "operator reads", resp.StatusCode, http.StatusOK, raw)
	got = fields(t, raw)
	host := strings.TrimSuffix(strings.TrimPrefix(h.fake.URL(), "http://"), "/v1")
	if len(got) != 4 || got["enabled"] != true || got["ready"] != true || got["model"] != aiModelA || got["host"] != host {
		t.Errorf("operator reply = %s", raw)
	}
	viewer := signedInAs(t, h.as, "eyes", auth.RoleViewer)
	if resp, raw := doAs(t, h.srv, viewer, http.MethodGet, "/api/v1/ai/settings", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer reads = %d %s, want 403", resp.StatusCode, raw)
	}

	_, raw = h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	got = fields(t, raw)
	if got["endpoint"] != h.fake.URL() || got["keySet"] != true || got["mode"] != "schema-effort" || got["plainHttp"] != true ||
		got["updated"] != set.Stamp() || got["updated"] == "" || got["host"] != host || got["ready"] != true || got["effort"] != "low" {
		t.Errorf("admin reply = %s", raw)
	}
	if strings.Contains(string(raw), aiKeyGood) {
		t.Errorf("the key is in %s", raw)
	}
}

// Each call the endpoint may get, and each action that must make none.
func TestAICallsToTheEndpointFollowTheTable(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.fake.Set(func(c *endpointtest.Config) { c.Models = []string{aiModelB, aiModelA} })

	h.expectCalls(t, "GET /settings", 0, 0, func() {
		status, raw := h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
		wantStatus(t, "GET /settings", status, http.StatusOK, raw)
	})
	h.expectCalls(t, "GET /models", 0, 0, func() {
		status, raw := h.reply(t, http.MethodGet, "/api/v1/ai/models", nil)
		wantStatus(t, "GET /models", status, http.StatusOK, raw)
		got := fields(t, raw)
		if m, ok := got["models"].([]any); !ok || len(m) != 0 {
			t.Errorf("models before a fetch = %s, want an empty list", raw)
		}
		if _, ok := got["fetchedAt"]; ok || got["state"] != "none" || got["skipped"] != float64(0) {
			t.Errorf("before a fetch: %s", raw)
		}
	})
	h.expectCalls(t, "a first save that leaves it off, with a key", 0, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": false, "model": aiModelA, "key": aiKeyGood})
		wantStatus(t, "PUT off", status, http.StatusOK, raw)
		got := fields(t, raw)
		if got["keySet"] != true || got["enabled"] != false || got["endpoint"] != h.fake.URL() || got["updated"] == "" {
			t.Errorf("reply = %s", raw)
		}
		if _, ok := got["mode"]; ok {
			t.Errorf("a mode with no probe: %s", raw)
		}
		if _, ok := got["keyCleared"]; ok {
			t.Errorf("keyCleared on a first save: %s", raw)
		}
	})
	if s := h.settings.Get(); s.Key != aiKeyGood || s.Enabled || s.Endpoint != h.fake.URL() || s.Model != aiModelA || s.Mode != "" {
		t.Errorf("stored = %v", s)
	}
	h.expectCalls(t, "POST /models/refresh", 0, 1, func() {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
		wantStatus(t, "refresh", status, http.StatusOK, raw)
		var got aiModelsReply
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.State != ai.ModelsListed || len(got.Models) != 2 || got.Models[0].ID != aiModelA || got.Models[1].ID != aiModelB || got.FetchedAt == nil {
			t.Errorf("refresh = %s", raw)
		}
	})
	if got := lastAuth(h.fake, aiModelsPath); got != "Bearer "+aiKeyGood {
		t.Errorf("the saved key was sent as %q", got)
	}
	h.expectCalls(t, "GET /models after a fetch", 0, 0, func() {
		_, raw := h.reply(t, http.MethodGet, "/api/v1/ai/models", nil)
		var got aiModelsReply
		if err := json.Unmarshal(raw, &got); err != nil || got.State != ai.ModelsListed || len(got.Models) != 2 {
			t.Errorf("models = %s", raw)
		}
	})
	h.expectCalls(t, "turning it on", 1, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelA})
		wantStatus(t, "PUT on", status, http.StatusOK, raw)
		got := fields(t, raw)
		if got["enabled"] != true || got["ready"] != true || got["mode"] != "schema-effort" {
			t.Errorf("reply = %s", raw)
		}
	})
	if got := lastAuth(h.fake, aiChatPath); got != "Bearer "+aiKeyGood {
		t.Errorf("the probe sent %q", got)
	}
	h.expectCalls(t, "saving what is already saved", 0, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelA})
		wantStatus(t, "PUT same", status, http.StatusOK, raw)
	})
	h.expectCalls(t, "a changed model", 1, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelB})
		wantStatus(t, "PUT model", status, http.StatusOK, raw)
	})
	h.expectCalls(t, "a changed key", 1, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelB, "key": aiKeyOther})
		wantStatus(t, "PUT key", status, http.StatusOK, raw)
	})
	if got := lastAuth(h.fake, aiChatPath); got != "Bearer "+aiKeyOther {
		t.Errorf("the new key was sent as %q", got)
	}
	h.expectCalls(t, "the same key typed again", 0, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelB, "key": aiKeyOther})
		wantStatus(t, "PUT same key", status, http.StatusOK, raw)
	})
	h.expectCalls(t, "POST /test", 1, 0, func() {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
		wantStatus(t, "test", status, http.StatusOK, raw)
		if got := fields(t, raw); got["ok"] != true || got["mode"] != "schema-effort" {
			t.Errorf("test = %s", raw)
		}
	})
	h.expectCalls(t, "removing the key while on", 0, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelB, "clearKey": true})
		wantStatus(t, "PUT clearKey", status, http.StatusOK, raw)
		got := fields(t, raw)
		if got["keySet"] != false || got["enabled"] != false || got["ready"] != false {
			t.Errorf("reply = %s", raw)
		}
		if _, ok := got["keyCleared"]; ok {
			t.Errorf("a removal the admin asked for is not keyCleared: %s", raw)
		}
	})
	if s := h.settings.Get(); s.Key != "" || s.Enabled || s.Model != aiModelB || s.Mode != "" {
		t.Errorf("stored after clearKey = %v", s)
	}
	h.expectCalls(t, "switching off with the key kept", 0, 0, func() {
		h.put(t, map[string]any{"enabled": false, "model": aiModelA, "key": aiKeyGood})
		status, raw := h.put(t, map[string]any{"enabled": false, "model": aiModelA})
		wantStatus(t, "PUT off", status, http.StatusOK, raw)
		if got := fields(t, raw); got["keySet"] != true {
			t.Errorf("the key was dropped: %s", raw)
		}
	})
}

// An endpoint that drops response_format and answers any object is not
// honouring the schema, so the save does not store a schema format for it: the
// probe steps down to object.
func TestAIProbeStepsDownForAnEndpointThatIgnoresTheFormat(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.saveOff(t)
	h.fake.Set(func(c *endpointtest.Config) { c.IgnoreFormat = true })
	h.expectCalls(t, "a proxy that drops response_format", 4, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelA})
		wantStatus(t, "save", status, http.StatusOK, raw)
		if got := fields(t, raw); got["mode"] != "object" || got["enabled"] != true {
			t.Errorf("reply = %s", raw)
		}
	})
	if s := h.settings.Get(); s.Mode != endpoint.ModeObject || !s.Enabled {
		t.Errorf("stored = %v", s)
	}
}

// The fixed probe sends the real proposal schema and two fixed lines, and
// the first mode the endpoint takes is the one stored.
func TestAIProbeStoresTheModeTheEndpointAccepts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		accepts []string
		want    string
		chat    int
	}{
		{nil, "schema-effort", 1},
		{[]string{"schema-completion-effort", "schema", "object", "prompt"}, "schema-completion-effort", 2},
		{[]string{"schema", "object", "prompt"}, "schema", 3},
		{[]string{"object", "prompt"}, "object", 4},
		{[]string{"prompt"}, "prompt", 5},
	} {
		h := newAIHarness(t)
		h.saveOff(t)
		h.fake.Set(func(c *endpointtest.Config) { c.Modes = tc.accepts })
		h.expectCalls(t, tc.want, tc.chat, 0, func() {
			status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelA})
			wantStatus(t, tc.want, status, http.StatusOK, raw)
			if got := fields(t, raw); got["mode"] != tc.want {
				t.Errorf("%s: reply = %s", tc.want, raw)
			}
		})
		if s := h.settings.Get(); s.Mode != endpoint.Mode(tc.want) || !s.Enabled {
			t.Errorf("%s: stored = %v", tc.want, s)
		}
		last := h.fake.Requests()[tc.chat-1]
		var body struct {
			Model    string `json:"model"`
			Messages []struct{ Role, Content string }
			Format   *struct {
				JSONSchema struct {
					Schema json.RawMessage `json:"schema"`
				} `json:"json_schema"`
			} `json:"response_format"`
		}
		if err := json.Unmarshal(last.Body, &body); err != nil || body.Model != aiModelA || len(body.Messages) != 2 ||
			body.Messages[0].Content != "Answer with JSON only." || body.Messages[1].Content != "Return no items and the explanation ok." {
			t.Errorf("%s: probe body = %s (%v)", tc.want, last.Body, err)
		}
		if strings.HasPrefix(tc.want, "schema") && (body.Format == nil || len(body.Format.JSONSchema.Schema) < 100) {
			t.Errorf("%s: the probe did not carry the proposal schema: %s", tc.want, last.Body)
		}
	}
}

func TestAISaveRefusals(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.saveOff(t)
	on := map[string]any{"enabled": true, "model": aiModelA, "key": aiKeyGood}
	with := func(extra map[string]any) map[string]any {
		b := maps.Clone(on)
		maps.Copy(b, extra)
		return b
	}
	for _, tc := range []struct {
		name   string
		cfg    endpointtest.Config
		body   map[string]any
		status int
		code   string
		chat   int
	}{
		{"no endpoint", endpointtest.Config{}, with(map[string]any{"endpoint": nil}), 400, "", 0},
		{"no basedOn", endpointtest.Config{}, with(map[string]any{"basedOn": nil}), 400, "", 0},
		{"an unknown field", endpointtest.Config{}, with(map[string]any{"unknown": true}), 400, "", 0},
		{"an endpoint that is not a URL", endpointtest.Config{}, with(map[string]any{"endpoint": "not a url"}), 400, "", 0},
		{"another scheme", endpointtest.Config{}, with(map[string]any{"endpoint": "ftp://api.example.com/v1"}), 400, "", 0},
		{"userinfo", endpointtest.Config{}, with(map[string]any{"endpoint": "https://user:pw@api.example.com/v1"}), 400, "", 0},
		{"an empty endpoint", endpointtest.Config{}, with(map[string]any{"endpoint": ""}), 400, "", 0},
		{"on with no model", endpointtest.Config{}, with(map[string]any{"model": ""}), 400, "", 0},
		{"a key of the wrong shape", endpointtest.Config{}, with(map[string]any{"key": "has a space"}), 400, "", 0},
		{"a model name of the wrong shape", endpointtest.Config{}, with(map[string]any{"model": "not a model"}), 400, "", 0},
		{"a key and clearKey together", endpointtest.Config{}, with(map[string]any{"clearKey": true}), 400, "", 0},
		{"a stale form", endpointtest.Config{}, with(map[string]any{"basedOn": "2020-01-01T00:00:00Z"}), 409, "settings_changed", 0},
		{"an unknown effort", endpointtest.Config{}, with(map[string]any{"effort": "max"}), 400, "", 0},
		{"an empty effort", endpointtest.Config{}, with(map[string]any{"effort": ""}), 400, "", 0},
		{"an effort with no endpoint", endpointtest.Config{}, map[string]any{"endpoint": "", "effort": "low"}, 400, "", 0},
		{"a key the endpoint refuses", endpointtest.Config{Key: aiKeyWrong}, on, 422, "key_refused", 1},
		{"a model the endpoint does not know", endpointtest.Config{ChatStatus: 404}, on, 422, "model_refused", 1},
		{"a missing model by its code", endpointtest.Config{ChatStatus: 400, ChatCode: "model_not_found"}, on, 422, "model_refused", 1},
		{"a context that is too small", endpointtest.Config{ContextRefusal: true}, on, 422, "too_small", 1},
		{"a request nothing takes", endpointtest.Config{Modes: []string{}}, on, 422, "request_refused", 5},
		{"no credit", endpointtest.Config{ChatStatus: 402}, on, 502, "quota", 1},
		{"a failing server", endpointtest.Config{ChatStatus: 500}, on, 502, "upstream", 1},
	} {
		h.fake.Set(func(c *endpointtest.Config) { *c = tc.cfg })
		h.fake.Reset()
		h.resetLimits()
		before := h.settings.Get()
		status, raw := h.put(t, tc.body)
		if status != tc.status {
			t.Errorf("%s: %d %s, want %d", tc.name, status, raw, tc.status)
		}
		if code, _ := fields(t, raw)["code"].(string); code != tc.code {
			t.Errorf("%s: code %q, want %q: %s", tc.name, code, tc.code, raw)
		}
		if got := calls(h.fake, aiChatPath); got != tc.chat {
			t.Errorf("%s: %d chat calls, want %d", tc.name, got, tc.chat)
		}
		for _, secret := range []string{aiKeyGood, aiKeyWrong} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s: the key is in the answer: %s", tc.name, raw)
			}
		}
		if strings.Contains(string(raw), "ai endpoint:") {
			t.Errorf("%s: the package's prefix is in the answer: %s", tc.name, raw)
		}
		if after := h.settings.Get(); after != before {
			t.Fatalf("%s: a refused save changed the settings: %v", tc.name, after)
		}
	}
}

func TestAIEffortRefusalsSayWhy(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.saveOff(t)
	for _, tc := range []struct {
		body map[string]any
		want string
	}{
		{map[string]any{"effort": "max"}, "reasoning effort must be default, low, medium or high"},
		{map[string]any{"effort": ""}, "reasoning effort must be default, low, medium or high"},
		{map[string]any{"endpoint": "", "effort": "high"}, "reasoning effort needs an endpoint"},
	} {
		status, raw := h.put(t, tc.body)
		if msg, _ := fields(t, raw)["error"].(string); status != http.StatusBadRequest || msg != tc.want {
			t.Errorf("%v = %d %s, want 400 %q", tc.body, status, raw, tc.want)
		}
	}
}

func TestAIEffortIsSavedSentAndKept(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.saveOff(t)
	on := map[string]any{"enabled": true, "model": aiModelA, "key": aiKeyGood}
	body := maps.Clone(on)
	body["effort"] = "high"
	status, raw := h.put(t, body)
	wantStatus(t, "save at high", status, http.StatusOK, raw)
	if got := fields(t, raw)["effort"]; got != "high" {
		t.Errorf("effort in the answer = %v, want high: %s", got, raw)
	}
	if s := h.settings.Get(); s.Effort != endpoint.EffortHigh {
		t.Errorf("saved effort = %q, want high", s.Effort)
	}
	reqs := h.fake.Requests()
	if len(reqs) == 0 || !strings.Contains(string(reqs[len(reqs)-1].Body), `"reasoning_effort":"high"`) {
		t.Errorf("the probe did not ask for high effort: %v", reqs)
	}

	h.fake.Reset()
	h.resetLimits()
	status, raw = h.put(t, on)
	wantStatus(t, "save with no effort", status, http.StatusOK, raw)
	if s := h.settings.Get(); s.Effort != endpoint.EffortHigh || s.Mode == "" {
		t.Errorf("a save with no effort left %+v, want high and the probed mode", s)
	}
	if got := calls(h.fake, aiChatPath); got != 0 {
		t.Errorf("a save that changed nothing probed %d times", got)
	}

	body["effort"] = "medium"
	status, raw = h.put(t, body)
	wantStatus(t, "save at medium", status, http.StatusOK, raw)
	if got := calls(h.fake, aiChatPath); got != 1 {
		t.Errorf("changing the effort probed %d times, want 1", got)
	}
}

func TestAITooSmallPointsAtALowerEffort(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.saveOff(t)
	h.fake.Set(func(c *endpointtest.Config) { c.ContextRefusal = true })
	for _, tc := range []struct {
		effort string
		lower  bool
	}{{"default", false}, {"low", false}, {"medium", true}, {"high", true}} {
		h.resetLimits()
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelA, "key": aiKeyGood, "effort": tc.effort})
		got := fields(t, raw)
		msg, _ := got["error"].(string)
		if status != http.StatusUnprocessableEntity || got["code"] != "too_small" {
			t.Errorf("%s: %d %s, want 422 too_small", tc.effort, status, raw)
		}
		if strings.Contains(msg, "try a lower effort") != tc.lower {
			t.Errorf("%s: %q, lower effort hint want %v", tc.effort, msg, tc.lower)
		}
		for _, name := range []string{"low", "medium", "high", "default"} {
			if strings.Contains(msg, " "+name+" ") || strings.HasSuffix(msg, " "+name) {
				t.Errorf("%s: %q names an effort", tc.effort, msg)
			}
		}
	}
}

// What an administrator reads when the dial rule refuses, and that no
// answer repeats the list wording.
func TestAIEndpointRefusalsAreImmediate(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t, func(d *Deps) { d.AI.Egress = nil })
	for _, tc := range []struct{ endpoint, want string }{
		{"http://127.0.0.1:11434/v1", "loopback"},
		{"https://127.0.0.1/v1", "loopback"},
		{"http://localhost:11434/v1", "loopback"},
		{"https://localhost/v1", "loopback"},
		{"http://ollama.localhost:11434/v1", "loopback"},
		{"http://[::1]:8080/v1", "loopback"},
		{"http://169.254.169.254/v1", "loopback"},
		{"http://0.0.0.0/v1", "loopback"},
		{"http://203.0.113.9/v1", "plain http is allowed only to a private address"},
		{"http://[2001:db8::9]/v1", "plain http is allowed only to a private address"},
	} {
		status, raw := h.put(t, map[string]any{"enabled": false, "endpoint": tc.endpoint, "model": aiModelA})
		if status != http.StatusUnprocessableEntity || fields(t, raw)["code"] != "endpoint_refused" || !strings.Contains(string(raw), tc.want) {
			t.Errorf("%s: %d %s, want 422 endpoint_refused with %q", tc.endpoint, status, raw, tc.want)
		}
		if strings.Contains(string(raw), "list") {
			t.Errorf("%s: the answer uses the list wording: %s", tc.endpoint, raw)
		}
		if s := h.settings.Get(); s.Endpoint != "" {
			t.Fatalf("%s: a refused save stored %v", tc.endpoint, s)
		}
	}
	// What the rule lets through is saved with no call, off.
	for _, ok := range []string{"https://203.0.113.9/v1", "http://10.0.0.5:8080/v1", "http://192.168.1.2/v1", "http://[fd00::5]/v1", "http://llm.lan/v1", "https://api.example.com/v1"} {
		status, raw := h.put(t, map[string]any{"enabled": false, "endpoint": ok, "model": aiModelA})
		if status != http.StatusOK {
			t.Errorf("%s: %d %s, want 200", ok, status, raw)
		}
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("%d requests", n)
	}
}

// A name is judged when it is dialed, on the address it resolved to. With the
// router's own rule the name localhost, stored as a restore would, is refused
// for every call, and the endpoint behind it is never reached. Nothing here
// resolves a name outside this host.
func TestAIDialRefusalsReachNoEndpoint(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t, func(d *Deps) { d.AI.Egress = nil })
	for _, base := range []string{h.fake.URL(), strings.Replace(h.fake.URL(), "127.0.0.1", "localhost", 1)} {
		s := h.ready()
		s.Endpoint, s.Enabled, s.Mode = base, false, ""
		if err := h.settings.Set(s); err != nil {
			t.Fatal(err)
		}
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
		if status != http.StatusUnprocessableEntity || fields(t, raw)["code"] != "endpoint_refused" || !strings.Contains(string(raw), "loopback") {
			t.Errorf("%s: refresh = %d %s", base, status, raw)
		}
		h.resetLimits()
		status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
		if status != http.StatusOK || fields(t, raw)["ok"] != false || fields(t, raw)["reason"] != "endpoint_refused" {
			t.Errorf("%s: test = %d %s", base, status, raw)
		}
		// A save that leaves it on dials the saved endpoint and is refused there.
		h.resetLimits()
		status, raw = h.put(t, map[string]any{"enabled": true, "endpoint": base, "model": aiModelA})
		if status != http.StatusUnprocessableEntity || fields(t, raw)["code"] != "endpoint_refused" {
			t.Errorf("%s: save = %d %s", base, status, raw)
		}
		if got := h.settings.Get(); got.Enabled || got.Endpoint != base {
			t.Errorf("%s: stored = %v", base, got)
		}
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("%d requests reached the fake", n)
	}
}

// An endpoint that is saved is not judged against the dial rule again on a
// save, so the switch and Remove work for one the router now refuses, as after
// a restore from another router or a readdressed LAN.
func TestAISavedEndpointIsNotJudgedAgain(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t, func(d *Deps) { d.AI.Egress = nil })
	h.setUp(t)
	status, raw := h.put(t, map[string]any{"enabled": false, "model": aiModelA})
	if got := fields(t, raw); status != http.StatusOK || got["enabled"] != false || got["keySet"] != true {
		t.Fatalf("switching off = %d %s", status, raw)
	}
	status, raw = h.put(t, map[string]any{"enabled": false, "model": aiModelA, "clearKey": true})
	if got := fields(t, raw); status != http.StatusOK || got["keySet"] != false || got["endpoint"] != h.fake.URL() {
		t.Fatalf("Remove = %d %s", status, raw)
	}
	// A new endpoint that the rule refuses is refused at once, as before.
	status, raw = h.put(t, map[string]any{"enabled": false, "endpoint": "http://127.0.0.1:1/v1", "model": aiModelA})
	if status != http.StatusUnprocessableEntity || fields(t, raw)["code"] != "endpoint_refused" {
		t.Errorf("a new loopback endpoint = %d %s", status, raw)
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("%d requests", n)
	}
}

// A save that changes the endpoint leaves the assistant off and makes no call,
// whatever the request says; turning it on is a save of its own, which probes.
func TestAIEndpointChangeLeavesTheAssistantOff(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	other := endpointtest.New(t, endpointtest.Config{})
	for _, tc := range []struct {
		name string
		from func()
	}{
		{"a first save", func() {}},
		{"a move while on", func() { h.setUp(t) }},
	} {
		tc.from()
		h.fake.Reset()
		other.Reset()
		status, raw := h.put(t, map[string]any{"enabled": true, "endpoint": other.URL(), "model": aiModelA, "key": aiKeyOther})
		wantStatus(t, tc.name, status, http.StatusOK, raw)
		got := fields(t, raw)
		if got["enabled"] != false || got["ready"] != false || got["keySet"] != true || got["endpoint"] != other.URL() {
			t.Errorf("%s: reply = %s", tc.name, raw)
		}
		if _, ok := got["mode"]; ok {
			t.Errorf("%s: a mode that was never probed here: %s", tc.name, raw)
		}
		if s := h.settings.Get(); s.Enabled || s.Mode != "" || s.Key != aiKeyOther {
			t.Errorf("%s: stored = %v", tc.name, s)
		}
		if len(h.fake.Requests())+len(other.Requests()) != 0 {
			t.Errorf("%s: a save that moved the endpoint made a call", tc.name)
		}
		// Back to the first endpoint for the next case.
		if status, raw := h.put(t, map[string]any{"enabled": false, "model": aiModelA, "endpoint": h.fake.URL()}); status != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.name, status, raw)
		}
	}
	// Turning it on afterwards probes, with the key of this endpoint.
	status, raw := h.put(t, map[string]any{"enabled": true, "endpoint": other.URL(), "model": aiModelA, "key": aiKeyOther})
	wantStatus(t, "the move", status, http.StatusOK, raw)
	status, raw = h.put(t, map[string]any{"enabled": true, "endpoint": other.URL(), "model": aiModelA})
	if got := fields(t, raw); status != http.StatusOK || got["enabled"] != true || got["mode"] != "schema-effort" {
		t.Fatalf("turning on = %d %s", status, raw)
	}
	if got := lastAuth(other, aiChatPath); got != "Bearer "+aiKeyOther {
		t.Errorf("the probe sent %q", got)
	}
}

// An empty endpoint with the switch off is not set up: the key, the model and
// the mode go, the model list goes, the archive carries no section and the
// stamp stays so a form built before still saves. With the switch on, or with
// a key, it is a mistake.
func TestAIClearTheEndpoint(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	set := h.setUp(t)
	h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	if _, raw := h.reply(t, http.MethodGet, "/api/v1/ai/models", nil); fields(t, raw)["state"] != "listed" {
		t.Fatal("no list to drop")
	}
	for name, body := range map[string]map[string]any{
		"on":             {"enabled": true, "endpoint": "", "model": aiModelA},
		"with a new key": {"enabled": false, "endpoint": "", "key": aiKeyOther},
	} {
		if status, raw := h.put(t, body); status != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, status, raw)
		}
	}
	if got := h.settings.Get(); got != set {
		t.Fatalf("a refused clear changed the settings: %v", got)
	}
	status, raw := h.put(t, map[string]any{"enabled": false, "endpoint": "", "model": aiModelA})
	wantStatus(t, "clear", status, http.StatusOK, raw)
	got := fields(t, raw)
	if got["enabled"] != false || got["endpoint"] != "" || got["keySet"] != false || got["model"] != "" || got["host"] != "" || got["plainHttp"] != false {
		t.Errorf("reply = %s", raw)
	}
	if _, ok := got["mode"]; ok {
		t.Errorf("a mode survived: %s", raw)
	}
	if _, ok := got["keyCleared"]; ok {
		t.Errorf("keyCleared although the admin asked: %s", raw)
	}
	if got["updated"] == "" || got["updated"] == set.Stamp() {
		t.Errorf("the stamp is %v after the clear, was %q", got["updated"], set.Stamp())
	}
	if s := h.settings.Get(); s.Endpoint != "" || s.Key != "" || s.Model != "" || s.Mode != "" || s.Enabled {
		t.Errorf("stored = %v", s)
	}
	if _, raw := h.reply(t, http.MethodGet, "/api/v1/ai/models", nil); fields(t, raw)["state"] != "none" {
		t.Errorf("the model list survived: %s", raw)
	}
	if h.api.assistant.Store.Archive() != nil {
		t.Error("an assistant that is not set up has an archive section")
	}
	// The form's stamp still works, and clearing it again is nothing.
	updated, _ := got["updated"].(string)
	before := h.settings.Get()
	status, raw = h.reply(t, http.MethodPut, "/api/v1/ai/settings", map[string]any{"enabled": false, "endpoint": "", "model": "", "basedOn": updated})
	wantStatus(t, "clear again", status, http.StatusOK, raw)
	if h.settings.Get() != before {
		t.Error("clearing what is not set up wrote the file")
	}
	status, raw = h.reply(t, http.MethodPut, "/api/v1/ai/settings", map[string]any{"enabled": false, "endpoint": h.fake.URL(), "model": aiModelA, "basedOn": updated})
	wantStatus(t, "save after the clear", status, http.StatusOK, raw)

	var page struct {
		Entries []audit.Event `json:"entries"`
	}
	_, auditRaw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	if err := json.Unmarshal(auditRaw, &page); err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, e := range page.Entries {
		if e.Action == audit.AISettings {
			details = append(details, e.Detail)
		}
	}
	if len(details) != 2 || details[1] != "endpoint removed, off, no model, key removed" {
		t.Errorf("audit details = %q", details)
	}
}

// A file that reads as not set up but holds something still has a clear: the
// card is told (damaged), it is replaced so no key stays at rest, and the audit
// line says the key was removed when the file could be read far enough to see
// one, and says nothing of it when not. Clearing the clean one is nothing again.
func TestAIClearOverAFileThatReadsAsNotSetUp(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, file, detail string }{
		{"a file with a key and no endpoint", `{"enabled":true,"model":"` + aiModelA + `","key":"` + aiKeyGood + `","updated":"2026-12-01T00:00:00Z"}`,
			"unreadable settings cleared, off, no model, key removed"},
		{"a file that is not JSON", `{"key": "` + aiKeyGood + `", `, "unreadable settings cleared, off, no model"},
	} {
		h := newAIHarness(t)
		path := filepath.Join(h.dir, ai.SettingsFile)
		if err := os.WriteFile(path, []byte(tc.file), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := h.settings.Get(); got != (ai.Settings{}) {
			t.Fatalf("%s: reads as %v", tc.name, got)
		}
		_, raw := h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
		if got := fields(t, raw); got["damaged"] != true || got["enabled"] != false || got["endpoint"] != "" {
			t.Errorf("%s: GET = %s, want damaged", tc.name, raw)
		}
		op := signedInAs(t, h.as, "ops", auth.RoleOperator)
		if resp, raw := doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil); resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "damaged") {
			t.Errorf("%s: an operator reads %s", tc.name, raw)
		}
		status, raw := h.put(t, map[string]any{"enabled": false, "endpoint": ""})
		wantStatus(t, tc.name, status, http.StatusOK, raw)
		if _, ok := fields(t, raw)["damaged"]; ok {
			t.Errorf("%s: the reply to the clear says damaged: %s", tc.name, raw)
		}
		if disk, _ := os.ReadFile(path); bytes.Contains(disk, []byte(aiKeyGood)) {
			t.Errorf("%s: the key is still at rest: %s", tc.name, disk)
		}
		if _, damaged, _ := h.settings.Snapshot(); damaged {
			t.Errorf("%s: the file is still damaged", tc.name)
		}
		before := h.settings.Get()
		if status, raw = h.put(t, map[string]any{"enabled": false, "endpoint": ""}); status != http.StatusOK || h.settings.Get() != before {
			t.Errorf("%s: a second clear = %d %s, stored %v", tc.name, status, raw, h.settings.Get())
		}
		_, auditRaw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
		if n := strings.Count(string(auditRaw), `"detail":"`+tc.detail+`"`); n != 1 || bytes.Contains(auditRaw, []byte(aiKeyGood)) {
			t.Errorf("%s: audit holds %d lines of %q: %s", tc.name, n, tc.detail, auditRaw)
		}
	}
}

// A save of an endpoint over a damaged file replaces it, and the audit line
// says so, and says the key was removed when the file held one and none was
// typed.
func TestAISaveOverADamagedFileIsAudited(t *testing.T) {
	t.Parallel()
	held := `{"enabled":true,"model":"` + aiModelA + `","key":"` + aiKeyGood + `","updated":"2026-12-01T00:00:00Z"}`
	for _, tc := range []struct {
		name, file, typed, key string
	}{
		{"a key in the file, none typed", held, "", "key removed"},
		{"a key in the file, one typed", held, aiKeyOther, "key set"},
		{"a file that is not JSON", `{"key": "` + aiKeyGood + `", `, "", "no key"},
	} {
		h := newAIHarness(t)
		path := filepath.Join(h.dir, ai.SettingsFile)
		if err := os.WriteFile(path, []byte(tc.file), 0o600); err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"enabled": false, "model": ""}
		if tc.typed != "" {
			body["key"] = tc.typed
		}
		status, raw := h.put(t, body)
		wantStatus(t, tc.name, status, http.StatusOK, raw)
		if disk, _ := os.ReadFile(path); bytes.Contains(disk, []byte(aiKeyGood)) {
			t.Errorf("%s: the old key is still at rest: %s", tc.name, disk)
		}
		host := strings.TrimSuffix(strings.TrimPrefix(h.fake.URL(), "http://"), "/v1")
		want := `"detail":"unreadable settings replaced, off, endpoint ` + host + `, no model, ` + tc.key + `"`
		_, auditRaw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
		if !strings.Contains(string(auditRaw), want) || bytes.Contains(auditRaw, []byte(aiKeyGood)) || bytes.Contains(auditRaw, []byte(aiKeyOther)) {
			t.Errorf("%s: audit = %s, want %s", tc.name, auditRaw, want)
		}
	}
}

// A reply to a read is one look at the file: it never says damaged beside an
// endpoint, or an empty endpoint with the file fine, however the file is
// swapped meanwhile.
func TestAISettingsReplyIsOneSnapshot(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	path := filepath.Join(h.dir, ai.SettingsFile)
	good := `{"enabled":false,"endpoint":"` + h.fake.URL() + `","key":"","model":"","mode":"","updated":"2026-12-01T00:00:00Z"}`
	bad := `{"endpoint": 7}`
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			content := good
			if i%2 == 1 {
				content = bad
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				return
			}
		}
	}()
	for range 3000 {
		rep := h.api.aiReply(true)
		if rep.Damaged && (rep.Endpoint == nil || *rep.Endpoint != "" || rep.Enabled) {
			t.Fatalf("a reply says damaged beside settings: %+v", rep)
		}
		if !rep.Damaged && rep.Endpoint != nil && *rep.Endpoint != "" && *rep.Endpoint != h.fake.URL() {
			t.Fatalf("a reply holds an endpoint that was never saved: %+v", rep)
		}
	}
	close(stop)
	<-done
}

// A Test and a Load models may name the stamp of the card they were pressed
// on. A saved stamp that differs is a 409 before anything is dialled; the
// same stamp, no body and an empty object are all the same call.
func TestAITestAndListTakeTheStampOfTheirCard(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/api/v1/ai/test", "/api/v1/ai/models/refresh"} {
		h := newAIHarness(t)
		h.saveOff(t)
		stamp := h.settings.Get().Stamp()
		stale := map[string]any{"basedOn": "2020-01-01T00:00:00Z"}
		for name, body := range map[string]any{"a stale stamp": stale, "an empty stamp": map[string]any{"basedOn": ""}} {
			h.resetLimits()
			status, raw := h.reply(t, http.MethodPost, path, body)
			if got := fields(t, raw); status != http.StatusConflict || got["code"] != "settings_changed" {
				t.Errorf("%s, %s = %d %s, want 409 settings_changed", path, name, status, raw)
			}
		}
		if n := len(h.fake.Requests()); n != 0 {
			t.Errorf("%s: %d requests reached the endpoint for a stale card", path, n)
		}
		// A Test that finds the format moves the stamp, so each call reads it anew.
		for name, body := range map[string]func() any{
			"the stamp":       func() any { return map[string]any{"basedOn": h.settings.Get().Stamp()} },
			"an empty object": func() any { return map[string]any{} },
			"no body":         func() any { return nil },
		} {
			h.resetLimits()
			if status, raw := h.reply(t, http.MethodPost, path, body()); status != http.StatusOK {
				t.Errorf("%s, %s = %d %s, want 200", path, name, status, raw)
			}
		}
		h.resetLimits()
		// Nothing else in the body is read: what is dialled is what is saved.
		before := len(h.fake.Requests())
		if status, raw := h.reply(t, http.MethodPost, path, map[string]any{"endpoint": "http://192.0.2.1/v1", "key": aiKeyOther}); status != http.StatusOK {
			t.Errorf("%s, a field it does not know = %d %s, want 200", path, status, raw)
		}
		if len(h.fake.Requests()) == before {
			t.Errorf("%s: the saved endpoint was not the one called", path)
		}
		noKeyAt(t, path, h.fake, aiKeyOther)
		h.resetLimits()
		if status, raw := h.reply(t, http.MethodPost, path, "basedOn"); status != http.StatusBadRequest {
			t.Errorf("%s, text = %d %s, want 400", path, status, raw)
		}
		// Whatever follows the object is refused, a stray bracket included.
		for _, body := range []string{`{}}`, `{}]`, `{} {}`, `{"basedOn":"` + h.settings.Get().Stamp() + `"}}`, `{`, `{"basedOn":`} {
			h.resetLimits()
			req, err := http.NewRequest(http.MethodPost, h.srv.URL+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(RequestHeader, RequestHeaderValue)
			resp, err := h.srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s with the body %q = %d, want 400", path, body, resp.StatusCode)
			}
		}
		for _, body := range []string{``, ` `, "{}\n", ` {"basedOn":null} `} {
			h.resetLimits()
			req, err := http.NewRequest(http.MethodPost, h.srv.URL+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(RequestHeader, RequestHeaderValue)
			resp, err := h.srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("%s with the body %q = %d, want 200", path, body, resp.StatusCode)
			}
		}
		// A stale card is told even when nothing is saved: the answer is the
		// stamp's, not not_set_up.
		empty := newAIHarness(t)
		status, raw := empty.reply(t, http.MethodPost, path, map[string]any{"basedOn": stamp})
		if got := fields(t, raw); status != http.StatusConflict || got["code"] != "settings_changed" {
			t.Errorf("%s with nothing saved = %d %s, want 409 settings_changed", path, status, raw)
		}
	}
}

// A failed model list keeps its own code where the card has a sentence for it,
// and is a 502 upstream otherwise.
func TestAIListFailuresKeepTheirCodes(t *testing.T) {
	t.Parallel()
	of := func(r endpoint.Reason) error { return &endpoint.Error{Reason: r} }
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"a refused key", of(endpoint.ReasonAuth), http.StatusUnprocessableEntity, "key_refused"},
		{"a refused address", of(endpoint.ReasonEndpoint), http.StatusUnprocessableEntity, "endpoint_refused"},
		{"a refused certificate", &endpoint.Error{Reason: endpoint.ReasonUpstream, Cause: &tls.CertificateVerificationError{}}, http.StatusBadGateway, "certificate"},
		{"a name that does not resolve", &endpoint.Error{Reason: endpoint.ReasonUpstream, UnknownHost: true}, http.StatusBadGateway, "unknown_host"},
		{"no credit", of(endpoint.ReasonQuota), http.StatusBadGateway, "quota"},
		{"too slow", of(endpoint.ReasonTimeout), http.StatusBadGateway, "timeout"},
		{"given up on", of(endpoint.ReasonCanceled), http.StatusBadGateway, "canceled"},
		{"a refused request", of(endpoint.ReasonRequest), http.StatusBadGateway, "upstream"},
		{"a context too small", of(endpoint.ReasonTooLarge), http.StatusBadGateway, "upstream"},
		{"an unknown model", of(endpoint.ReasonModel), http.StatusBadGateway, "upstream"},
		{"a broken server", of(endpoint.ReasonUpstream), http.StatusBadGateway, "upstream"},
	} {
		ref, ok := errors.AsType[*aiRefusal](listRefusal(tc.err))
		if !ok || ref.status != tc.status || ref.code != tc.code {
			t.Errorf("%s: %+v, want %d %s", tc.name, ref, tc.status, tc.code)
		}
	}
}

// A model that answers, but not with a JSON object, is told apart from a
// broken server: in a save it is a 422 with its own code, in a Test its own
// reason, and nothing is stored.
func TestAIProbeTellsAModelThatIgnoresTheFormat(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.saveOff(t)
	h.fake.Set(func(c *endpointtest.Config) { c.Reply = "Sure, here are some rules you could add." })
	status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelA})
	if got := fields(t, raw); status != http.StatusUnprocessableEntity || got["code"] != "bad_reply" || strings.Contains(string(raw), "rules you could add") {
		t.Errorf("save = %d %s, want 422 bad_reply with none of the reply", status, raw)
	}
	if s := h.settings.Get(); s.Enabled || s.Mode != "" {
		t.Errorf("stored = %v", s)
	}
	status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
	if got := fields(t, raw); status != http.StatusOK || got["ok"] != false || got["reason"] != "bad_reply" {
		t.Errorf("test = %d %s, want reason bad_reply", status, raw)
	}
}

// A name that does not resolve has its own code in every answer, and the same
// word as the reason in the Test.
func TestAIUnknownHostHasItsOwnSentence(t *testing.T) {
	t.Parallel()
	gone := &endpoint.Error{Reason: endpoint.ReasonUpstream, UnknownHost: true, Cause: &net.DNSError{Err: "no such host", Name: "llm.example.org", IsNotFound: true}}
	plain := &endpoint.Error{Reason: endpoint.ReasonUpstream, Status: http.StatusBadGateway}

	if f := failureOf(gone, ""); f.reason != "unknown_host" || f.code != "unknown_host" || f.status != http.StatusBadGateway || f.msg != unknownHostText {
		t.Errorf("failureOf = %+v", f)
	}
	if f := failureOf(plain, ""); f.reason != "upstream" || f.msg == unknownHostText {
		t.Errorf("an ordinary failure = %+v", f)
	}
	for name, err := range map[string]error{"save": probeRefusal(gone, ""), "refresh": listRefusal(gone), "ask": new(askLog).fail(gone)} {
		ref, ok := errors.AsType[*aiRefusal](err)
		if !ok || ref.code != "unknown_host" || ref.status != http.StatusBadGateway || !strings.Contains(ref.msg, unknownHostText) {
			t.Errorf("%s: %#v", name, err)
		}
	}
	if strings.Contains(probeRefusal(gone, "").Error(), "llm.example.org") {
		t.Error("the name is in the answer")
	}
}

func TestAITestResults(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
	if status != http.StatusConflict || fields(t, raw)["code"] != "not_set_up" {
		t.Errorf("nothing saved = %d %s", status, raw)
	}
	if err := h.settings.Set(ai.Settings{Endpoint: h.fake.URL(), Key: aiKeyGood}); err != nil {
		t.Fatal(err)
	}
	if status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/test", nil); status != http.StatusConflict || fields(t, raw)["code"] != "not_set_up" {
		t.Errorf("no model saved = %d %s", status, raw)
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Fatalf("%d requests with nothing to test", n)
	}

	// A test that works stores the mode it found, once.
	off := h.ready()
	off.Enabled, off.Mode = false, ""
	if err := h.settings.Set(off); err != nil {
		t.Fatal(err)
	}
	h.fake.Set(func(c *endpointtest.Config) { c.Modes = []string{"object", "prompt"} })
	status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
	if got := fields(t, raw); status != http.StatusOK || got["ok"] != true || got["mode"] != "object" {
		t.Fatalf("test = %d %s", status, raw)
	}
	stored := h.settings.Get()
	if stored.Mode != endpoint.ModeObject || stored.Enabled || stored.Key != aiKeyGood {
		t.Errorf("stored = %v", stored)
	}
	h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
	if again := h.settings.Get(); again.Updated != stored.Updated {
		t.Errorf("a test that found the stored mode rewrote the settings: %v -> %v", stored.Updated, again.Updated)
	}

	// A failed test stores nothing, and leaves a feature that is on on.
	if err := h.settings.Set(h.ready()); err != nil {
		t.Fatal(err)
	}
	h.fake.Set(func(c *endpointtest.Config) { *c = endpointtest.Config{} })
	for _, tc := range []struct {
		name   string
		cfg    endpointtest.Config
		reason string
	}{
		{"a refused key", endpointtest.Config{Key: aiKeyWrong}, "auth"},
		{"no credit", endpointtest.Config{ChatStatus: 402}, "quota"},
		{"an unknown model", endpointtest.Config{ChatStatus: 404}, "model"},
		{"a small context", endpointtest.Config{ContextRefusal: true}, "too_small"},
		{"a request nothing takes", endpointtest.Config{Modes: []string{}}, "request_refused"},
		{"a failing server", endpointtest.Config{ChatStatus: 503}, "upstream"},
	} {
		h.fake.Set(func(c *endpointtest.Config) { *c = tc.cfg })
		h.resetLimits()
		before := h.settings.Get()
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
		got := fields(t, raw)
		if status != http.StatusOK || got["ok"] != false || got["reason"] != tc.reason {
			t.Errorf("%s: %d %s, want ok false, reason %s", tc.name, status, raw, tc.reason)
		}
		if _, ok := got["mode"]; ok {
			t.Errorf("%s: a mode with a failed test: %s", tc.name, raw)
		}
		if after := h.settings.Get(); after != before || !after.Enabled {
			t.Errorf("%s: a failed test changed the settings: %v", tc.name, after)
		}
	}
	// It probes what is saved: nothing in a body is read.
	h.fake.Set(func(c *endpointtest.Config) { *c = endpointtest.Config{} })
	h.fake.Reset()
	h.resetLimits()
	body := map[string]any{"key": aiKeyOther, "endpoint": "https://api.example.com/v1", "model": aiModelB}
	if status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/test", body); status != http.StatusOK || fields(t, raw)["ok"] != true {
		t.Errorf("test = %d %s", status, raw)
	}
	if got := lastAuth(h.fake, aiChatPath); got != "Bearer "+aiKeyGood {
		t.Errorf("the probe sent %q", got)
	}
}

func TestAITestReportsATimeout(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t, func(d *Deps) { d.AI.probeTimeout = 100 * time.Millisecond })
	h.setUp(t)
	holdAt(t, h.fake)
	status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
	if got := fields(t, raw); status != http.StatusOK || got["ok"] != false || got["reason"] != "timeout" {
		t.Errorf("test = %d %s", status, raw)
	}
	status, raw = h.put(t, map[string]any{"enabled": true, "model": aiModelB})
	if status != http.StatusBadGateway || fields(t, raw)["code"] != "timeout" {
		t.Errorf("save = %d %s", status, raw)
	}
	if h.settings.Get().Model != aiModelA {
		t.Error("a save that timed out wrote")
	}
}

func TestAIModelsRefresh(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	if status != http.StatusConflict || fields(t, raw)["code"] != "no_endpoint" {
		t.Errorf("no endpoint = %d %s", status, raw)
	}
	// No key is needed, and none is sent.
	if err := h.settings.Set(ai.Settings{Endpoint: h.fake.URL()}); err != nil {
		t.Fatal(err)
	}
	h.fake.Set(func(c *endpointtest.Config) {
		c.Models = []string{"Zeta", "alpha", "alpha", "bad name", "/models/example-7b.Q4_K_M.gguf"}
	})
	status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	var got aiModelsReply
	if err := json.Unmarshal(raw, &got); err != nil || status != http.StatusOK {
		t.Fatalf("refresh = %d %s", status, raw)
	}
	var ids []string
	for _, m := range got.Models {
		ids = append(ids, m.ID)
	}
	if strings.Join(ids, ",") != "/models/example-7b.Q4_K_M.gguf,alpha,Zeta" || got.Skipped != 1 || got.State != ai.ModelsListed || got.FetchedAt == nil {
		t.Errorf("list = %s", raw)
	}
	if lastAuth(h.fake, aiModelsPath) != "" {
		t.Errorf("a key was sent with none saved: %q", lastAuth(h.fake, aiModelsPath))
	}

	// An endpoint with no list says so, and the cache remembers it.
	h.fake.Set(func(c *endpointtest.Config) { c.List = endpointtest.ListNone })
	status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	if got := fields(t, raw); status != http.StatusOK || got["state"] != "unlisted" || got["fetchedAt"] == nil {
		t.Errorf("no list = %d %s", status, raw)
	}
	_, raw = h.reply(t, http.MethodGet, "/api/v1/ai/models", nil)
	if got := fields(t, raw); got["state"] != "unlisted" {
		t.Errorf("GET after an unlisted refresh = %s", raw)
	}

	// A refused key is 422; a server that fails is 502.
	h.fake.Set(func(c *endpointtest.Config) { c.List = endpointtest.List401 })
	status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	if status != http.StatusUnprocessableEntity || fields(t, raw)["code"] != "key_refused" {
		t.Errorf("a refused key = %d %s", status, raw)
	}
	h.fake.Set(func(c *endpointtest.Config) { *c = endpointtest.Config{FailFirst: 1000} })
	if status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil); status != http.StatusBadGateway {
		t.Errorf("a failing server = %d %s", status, raw)
	}
	// A list has no chat request to refuse: a gateway that answers its list
	// with a 400, 413 or 422 is failing, and the answer is not about the model.
	for _, code := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity} {
		gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"error":{"message":"tenant header missing"}}`, code)
		}))
		t.Cleanup(gw.Close)
		if err := h.settings.Set(ai.Settings{Endpoint: gw.URL + "/v1"}); err != nil {
			t.Fatal(err)
		}
		status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
		got := fields(t, raw)
		msg, _ := got["error"].(string)
		if status != http.StatusBadGateway || got["code"] != "upstream" || !strings.HasPrefix(msg, "could not load the endpoint's models") ||
			strings.Contains(msg, "token") || strings.Contains(msg, "context") || strings.Contains(msg, "model may not") {
			t.Errorf("a list refused with %d = %d %s, want 502 upstream with a list sentence", code, status, raw)
		}
	}
	// An endpoint that cannot be reached is a 502 too.
	if err := h.settings.Set(ai.Settings{Endpoint: "http://127.0.0.1:1/v1"}); err != nil {
		t.Fatal(err)
	}
	if status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil); status != http.StatusBadGateway {
		t.Errorf("an unreachable endpoint = %d %s", status, raw)
	}
}

// The list is kept for the endpoint it came from: another endpoint, or a
// changed key, reads as nothing fetched.
func TestAIModelListFollowsTheEndpoint(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	other := endpointtest.New(t, endpointtest.Config{})
	if status, raw := h.put(t, map[string]any{"enabled": false, "model": aiModelA, "key": aiKeyGood}); status != http.StatusOK {
		t.Fatalf("save: %d %s", status, raw)
	}
	state := func() string {
		_, raw := h.reply(t, http.MethodGet, "/api/v1/ai/models", nil)
		s, _ := fields(t, raw)["state"].(string)
		return s
	}
	h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	if state() != "listed" {
		t.Fatal("a refresh was not kept")
	}
	// The same key typed again changes nothing.
	h.put(t, map[string]any{"enabled": false, "model": aiModelA, "key": aiKeyGood})
	if state() != "listed" {
		t.Error("an unchanged save dropped the list")
	}
	// A save of the model, or a switch, keeps the list: it is of the endpoint
	// and the key, which did not change.
	h.put(t, map[string]any{"enabled": false, "model": aiModelB, "key": aiKeyGood})
	if state() != "listed" {
		t.Error("a changed model dropped the list")
	}
	h.put(t, map[string]any{"enabled": true, "model": aiModelB})
	if state() != "listed" {
		t.Error("turning it on dropped the list")
	}
	h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
	if state() != "listed" {
		t.Error("a test that stored its mode dropped the list")
	}
	// Another process writes the file, as `restore --with-ai` does, even with
	// the same endpoint and key: what the daemon holds is not what it was
	// fetched with.
	cli := ai.NewStore(h.dir)
	written := cli.Get()
	if err := cli.Set(written); err != nil {
		t.Fatal(err)
	}
	if state() != "none" {
		t.Error("a write by another process kept the list")
	}
	h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	h.put(t, map[string]any{"enabled": false, "model": aiModelA, "key": aiKeyOther})
	if state() != "none" {
		t.Error("a changed key kept the list")
	}
	h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	h.put(t, map[string]any{"enabled": false, "model": aiModelA, "endpoint": other.URL()})
	if state() != "none" {
		t.Error("another endpoint kept the list")
	}
	if n := len(other.Requests()); n != 0 {
		t.Errorf("%d requests to an endpoint that was only saved", n)
	}
}

// One model list is fetched at a time in the daemon, whoever asks: a second
// is turned away with its own code before it counts against its caller's
// budget, and the list is read again once the first is done.
func TestAIModelRefreshRunsOneAtATime(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.setUp(t)
	release := holdAt(t, h.fake)
	first := make(chan int, 1)
	go func() {
		status, _ := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
		first <- status
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	other := signedInAs(t, h.as, "second-admin", auth.RoleAdmin)
	resp, raw := doAs(t, h.srv, other, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	if got := fields(t, raw); resp.StatusCode != http.StatusTooManyRequests || got["code"] != "models_busy" || resp.Header.Get("Retry-After") != "5" {
		t.Errorf("a second fetch = %d %s, Retry-After %q", resp.StatusCode, raw, resp.Header.Get("Retry-After"))
	}
	if n := calls(h.fake, aiModelsPath); n != 1 {
		t.Errorf("%d model lists while one is in flight", n)
	}
	release()
	if status := <-first; status != http.StatusOK {
		t.Errorf("the first fetch = %d", status)
	}
	if resp, raw := doAs(t, h.srv, other, http.MethodPost, "/api/v1/ai/models/refresh", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("after the first: %d %s", resp.StatusCode, raw)
	}
	// The refused one cost its caller nothing.
	h.api.limits.mu.Lock()
	n := len(h.api.limits.hits["refresh|user:second-admin"])
	h.api.limits.mu.Unlock()
	if n != 1 {
		t.Errorf("%d refreshes counted for the caller that was turned away once, want 1", n)
	}
}

// A list longer than the client reads says so.
func TestAIModelListSaysWhenItWasCut(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.setUp(t)
	ids := make([]string, 2100)
	for i := range ids {
		ids[i] = "model-" + strconv.Itoa(1000+i)
	}
	h.fake.Set(func(c *endpointtest.Config) { c.Models = ids })
	status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	var got aiModelsReply
	if err := json.Unmarshal(raw, &got); err != nil || status != http.StatusOK {
		t.Fatalf("refresh = %d %s", status, raw)
	}
	if len(got.Models) != 2000 || !got.Truncated {
		t.Errorf("%d models, truncated %t", len(got.Models), got.Truncated)
	}
	_, raw = h.reply(t, http.MethodGet, "/api/v1/ai/models", nil)
	if fields(t, raw)["truncated"] != true {
		t.Errorf("GET after a cut list = %s", raw)
	}
	h.fake.Set(func(c *endpointtest.Config) { c.Models = []string{aiModelA} })
	_, raw = h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	if fields(t, raw)["truncated"] != false {
		t.Errorf("a short list is truncated: %s", raw)
	}
}

// A server whose certificate the system does not trust is its own answer, so
// the card can say what to do: for Test, for Load models and for a save that
// leaves it on. A key never goes out on such a connection.
func TestAICertificateRefusedIsItsOwnAnswer(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	var hits atomic.Int32
	tls := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	tls.Config.ErrorLog = log.New(io.Discard, "", 0)
	tls.StartTLS()
	t.Cleanup(tls.Close)
	s := h.ready()
	s.Endpoint, s.Enabled, s.Mode = tls.URL+"/v1", false, ""
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
	status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
	if got := fields(t, raw); status != http.StatusOK || got["ok"] != false || got["reason"] != "certificate" {
		t.Errorf("test = %d %s", status, raw)
	}
	status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	if got := fields(t, raw); status != http.StatusBadGateway || got["code"] != "certificate" || !strings.Contains(string(raw), "self-signed") {
		t.Errorf("refresh = %d %s", status, raw)
	}
	status, raw = h.put(t, map[string]any{"enabled": true, "endpoint": s.Endpoint, "model": aiModelA})
	if got := fields(t, raw); status != http.StatusBadGateway || got["code"] != "certificate" {
		t.Errorf("save = %d %s", status, raw)
	}
	if got := h.settings.Get(); got.Enabled || got.Mode != "" {
		t.Errorf("a save that failed on a certificate wrote: %v", got)
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests got past the handshake", hits.Load())
	}
}

// A Test that rewrites the stored mode changes what goes out, so it is
// recorded, with the host and the key's state and never the key.
func TestAITestRecordsTheModeItFound(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.saveOff(t)
	host := strings.TrimSuffix(strings.TrimPrefix(h.fake.URL(), "http://"), "/v1")
	h.fake.Set(func(c *endpointtest.Config) { c.Modes = []string{"object"} })
	status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
	if got := fields(t, raw); status != http.StatusOK || got["mode"] != "object" {
		t.Fatalf("test = %d %s", status, raw)
	}
	// The same answer again changes nothing, so it records nothing.
	h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
	_, auditRaw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	var page struct {
		Entries []audit.Event `json:"entries"`
	}
	if err := json.Unmarshal(auditRaw, &page); err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, e := range page.Entries {
		if e.Action == audit.AISettings {
			details = append(details, e.Detail)
		}
	}
	want := "request format found by a test, off, endpoint " + host + ", model " + aiModelA + ", key set"
	if len(details) != 1 || details[0] != want {
		t.Errorf("details = %q, want [%q]", details, want)
	}
	if bytes.Contains(auditRaw, []byte(aiKeyGood)) {
		t.Error("the key is in the audit log")
	}
}

func TestAIModelRefreshIsLimitedPerCaller(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.setUp(t)
	for i := range 30 {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
		wantStatus(t, "refresh "+strconv.Itoa(i+1), status, http.StatusOK, raw)
	}
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the 31st = %d %s, want 429", resp.StatusCode, raw)
	}
	wait, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil || wait < 1 || wait > 3600 {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	if n := calls(h.fake, aiModelsPath); n != 30 {
		t.Errorf("%d model lists, want 30", n)
	}
	// The 409 for a missing endpoint does not wait on the limit.
	if err := h.settings.Set(ai.Settings{}); err != nil {
		t.Fatal(err)
	}
	if status, _ := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil); status != http.StatusConflict {
		t.Errorf("no endpoint over the limit = %d, want 409", status)
	}
}

// The key is in no response, whatever the call or the way it fails, even
// from an endpoint that echoes it into its error codes, and in no audit
// entry; the entries say what was saved without it.
func TestAIKeyIsInNoResponseAndNoAuditDetail(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	host := strings.TrimSuffix(strings.TrimPrefix(h.fake.URL(), "http://"), "/v1")
	var seen [][]byte
	keep := func(_ int, raw []byte) { seen = append(seen, raw) }
	keep(h.put(t, map[string]any{"enabled": false, "model": aiModelA, "key": aiKeyGood}))
	keep(h.put(t, map[string]any{"enabled": true, "model": aiModelA}))
	keep(h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil))
	keep(h.reply(t, http.MethodGet, "/api/v1/ai/models", nil))
	keep(h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil))
	keep(h.reply(t, http.MethodPost, "/api/v1/ai/test", nil))
	// A proxy that puts the key it was sent into its error codes and its
	// request ids, for each way a call can fail.
	h.fake.Set(func(c *endpointtest.Config) { c.Key, c.EchoKey = aiKeyWrong, true })
	keep(h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil))
	keep(h.reply(t, http.MethodPost, "/api/v1/ai/test", nil))
	keep(h.put(t, map[string]any{"enabled": true, "model": aiModelA, "key": aiKeyOther}))
	h.fake.Set(func(c *endpointtest.Config) {
		*c = endpointtest.Config{EchoKey: true, ChatStatus: 400, ChatCode: aiKeyGood}
	})
	keep(h.reply(t, http.MethodPost, "/api/v1/ai/test", nil))
	keep(h.put(t, map[string]any{"enabled": true, "model": aiModelB}))
	keep(h.put(t, map[string]any{"enabled": true, "model": aiModelA, "key": aiKeyGood + " x"}))
	keep(h.put(t, map[string]any{"enabled": true, "model": aiModelA, "key": aiKeyGood, "unknown": aiKeyGood}))
	h.fake.Set(func(c *endpointtest.Config) { *c = endpointtest.Config{} })
	h.resetLimits()
	keep(h.put(t, map[string]any{"enabled": true, "model": aiModelA, "key": aiKeyOther}))
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	opResp, opRaw := doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil)
	keep(opResp.StatusCode, opRaw)
	keep(h.put(t, map[string]any{"enabled": false, "model": aiModelA, "clearKey": true}))
	_, auditRaw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	seen = append(seen, auditRaw)
	file, err := os.ReadFile(filepath.Join(h.dir, audit.FileName))
	if err != nil {
		t.Fatal(err)
	}
	seen = append(seen, file)
	for i, raw := range seen {
		for _, secret := range []string{aiKeyGood, aiKeyOther, aiKeyWrong} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Errorf("response %d holds a key: %s", i, raw)
			}
		}
	}

	var page struct {
		Entries []audit.Event `json:"entries"`
	}
	if err := json.Unmarshal(auditRaw, &page); err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, e := range page.Entries {
		if e.Action == audit.AISettings {
			details = append(details, e.Detail)
			if e.By.Name != "admin" || e.By.Role != "admin" || e.Target != "" {
				t.Errorf("entry = %+v", e)
			}
			if strings.Contains(e.Detail, "/v1") {
				t.Errorf("the endpoint's path is in %q", e.Detail)
			}
		}
	}
	// Newest first: the removal, the changed key, turning on, the first save.
	want := []string{
		"off, endpoint " + host + ", model " + aiModelA + ", key removed",
		"on, endpoint " + host + ", model " + aiModelA + ", key set",
		"on, endpoint " + host + ", model " + aiModelA + ", key set",
		"off, endpoint " + host + ", model " + aiModelA + ", key set",
	}
	if len(details) != len(want) {
		t.Fatalf("details = %q, want %q", details, want)
	}
	for i := range want {
		if details[i] != want[i] {
			t.Errorf("detail %d = %q, want %q", i, details[i], want[i])
		}
	}
	// The stored file is the one place the key lives, at 0600.
	info, err := os.Stat(filepath.Join(h.dir, ai.SettingsFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("settings file: %v %v", info, err)
	}
}

// The probe is one budget for Test and for a save that probes: six a minute
// per caller. A save that makes no call is never limited.
func TestAIProbeIsLimitedPerCaller(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.setUp(t)
	for i := range 3 {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
		wantStatus(t, "test "+strconv.Itoa(i+1), status, http.StatusOK, raw)
	}
	keys := []string{aiKeyOther, aiKeyGood, aiKeyOther}
	for i, key := range keys {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelA, "key": key})
		wantStatus(t, "save "+strconv.Itoa(i+1), status, http.StatusOK, raw)
	}
	before := calls(h.fake, aiChatPath)
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/test", nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the seventh probe = %d %s, want 429", resp.StatusCode, raw)
	}
	if wait, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || wait < 1 || wait > 60 {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	stamp := h.settings.Get().Stamp()
	resp, raw = do(t, h.srv, http.MethodPut, "/api/v1/ai/settings", map[string]any{"enabled": true, "endpoint": h.fake.URL(), "basedOn": stamp, "model": aiModelA, "key": aiKeyGood})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("a save that probes over the limit = %d %s, want 429", resp.StatusCode, raw)
	}
	if calls(h.fake, aiChatPath) != before {
		t.Error("a limited call reached the endpoint")
	}
	if s := h.settings.Get(); s.Key != aiKeyOther || s.Stamp() != stamp {
		t.Errorf("a limited save changed the key: %v", s)
	}
	// Nothing here calls out, so nothing waits.
	for _, body := range []map[string]any{
		{"enabled": true, "model": aiModelA},
		{"enabled": false, "model": aiModelA},
		{"enabled": false, "model": aiModelA, "clearKey": true},
	} {
		if status, raw := h.put(t, body); status != http.StatusOK {
			t.Errorf("%v = %d %s", body, status, raw)
		}
	}
	// Another account has a bucket of its own.
	other := signedInAs(t, h.as, "other", auth.RoleAdmin)
	if err := h.settings.Set(h.ready()); err != nil {
		t.Fatal(err)
	}
	resp2, raw2 := doAs(t, h.srv, other, http.MethodPost, "/api/v1/ai/test", nil)
	wantStatus(t, "another account", resp2.StatusCode, http.StatusOK, raw2)
}

// A person is one caller however many tokens they mint: the buckets and the
// one-at-a-time place follow the owning account. A router token, which has
// no owner, is a caller of its own.
func TestAILimitsFollowTheOwnerNotTheToken(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.setUp(t)
	first, second, third := mintToken(t, h.srv, "first", "admin"), mintToken(t, h.srv, "second", "admin"), mintToken(t, h.srv, "third", "admin")
	test := func(token string) (int, []byte) {
		if token == "" {
			return h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
		}
		return h.tokenDo(t, token, http.MethodPost, "/api/v1/ai/test", nil)
	}
	for i := range 2 {
		status, raw := test("")
		wantStatus(t, "session "+strconv.Itoa(i+1), status, http.StatusOK, raw)
	}
	for i := range 2 {
		status, raw := test(first)
		wantStatus(t, "first token "+strconv.Itoa(i+1), status, http.StatusOK, raw)
		status, raw = test(second)
		wantStatus(t, "second token "+strconv.Itoa(i+1), status, http.StatusOK, raw)
	}
	for who, token := range map[string]string{"the session": "", "the first token": first, "the second token": second, "a third token": third} {
		if status, raw := test(token); status != http.StatusTooManyRequests {
			t.Errorf("%s after six tests by one person = %d %s, want 429", who, status, raw)
		}
	}
	if n := calls(h.fake, aiChatPath); n != 6 {
		t.Errorf("%d probes, want 6", n)
	}
	for _, name := range []string{"router-one", "router-two"} {
		_, secret, err := h.tokens.Create(name, auth.RoleAdmin, 0, "cli", "", auth.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		status, raw := test(secret)
		wantStatus(t, name, status, http.StatusOK, raw)
	}
}

// Writing a rateLimited error, whatever the route, sets Retry-After, and a
// busy answer says which place was taken.
func TestRateLimitedErrorSetsRetryAfter(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		wait time.Duration
		want string
	}{
		{time.Second, "1"}, {1500 * time.Millisecond, "2"}, {42 * time.Second, "42"}, {time.Millisecond, "1"}, {0, "1"},
	} {
		w := httptest.NewRecorder()
		err := &rateLimited{wait: tc.wait}
		writeError(w, statusFor(err), err)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != tc.want {
			t.Errorf("wait %v: %d, Retry-After %q, want %q", tc.wait, w.Code, w.Header().Get("Retry-After"), tc.want)
		}
		if code, _ := fields(t, w.Body.Bytes())["code"].(string); code != "" {
			t.Errorf("a plain limit has the code %q", code)
		}
	}
	w := httptest.NewRecorder()
	err := &rateLimited{wait: aiBusyWait, code: "ask_busy", msg: "busy"}
	writeError(w, statusFor(err), err)
	if got := fields(t, w.Body.Bytes()); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "5" || got["code"] != "ask_busy" || got["error"] != "busy" {
		t.Errorf("busy: %d %v, Retry-After %q", w.Code, got, w.Header().Get("Retry-After"))
	}
	// An error that is not a limit sets none.
	w = httptest.NewRecorder()
	writeError(w, http.StatusBadGateway, &upstream{context.DeadlineExceeded})
	if w.Header().Get("Retry-After") != "" {
		t.Errorf("Retry-After on a 502: %q", w.Header().Get("Retry-After"))
	}
}

// blockedSave starts a save that has to probe, either turning the feature on
// or changing the key of one that is on, and holds it at the endpoint. A key
// is saved either way. finish lets the endpoint answer and returns what the
// held save got.
func (h *aiHarness) blockedSave(t *testing.T, on bool) (finish func() (int, []byte)) {
	t.Helper()
	s := h.ready()
	s.Enabled = on
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"enabled": true, "model": aiModelA}
	if on {
		body["key"] = aiKeyOther
	}
	release := holdAt(t, h.fake)
	type result struct {
		status int
		raw    []byte
	}
	slow := make(chan result, 1)
	go func() {
		status, raw := h.put(t, body)
		slow <- result{status, raw}
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	return func() (int, []byte) {
		release()
		r := <-slow
		return r.status, r.raw
	}
}

// within runs f and fails the test when it has not finished in five seconds,
// which it would not if it waited on the held save: that one is held until the
// test lets it go.
func within(t *testing.T, what string, f func() (int, []byte)) (int, []byte) {
	t.Helper()
	type result struct {
		status int
		raw    []byte
	}
	done := make(chan result, 1)
	go func() {
		status, raw := f()
		done <- result{status, raw}
	}()
	select {
	case r := <-done:
		return r.status, r.raw
	case <-time.After(5 * time.Second):
		t.Fatalf("%s waited on a save that was waiting on the endpoint", what)
		return 0, nil
	}
}

// Removing a key or turning the feature off never waits on the endpoint,
// even while another save is waiting on it, and the save that was waiting
// then finds the settings moved and writes nothing.
func TestAISaveDoesNotHoldTheSettingsAcrossTheNetwork(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		on   bool
		body map[string]any
		want func(s ai.Settings) bool
	}{
		{"clearKey while turning on", false, map[string]any{"enabled": false, "model": aiModelA, "clearKey": true}, func(s ai.Settings) bool { return s.Key == "" && !s.Enabled }},
		{"clearKey while changing the key", true, map[string]any{"enabled": false, "model": aiModelA, "clearKey": true}, func(s ai.Settings) bool { return s.Key == "" && !s.Enabled }},
		{"off while changing the key", true, map[string]any{"enabled": false, "model": aiModelA}, func(s ai.Settings) bool { return s.Key == aiKeyGood && !s.Enabled }},
	} {
		h := newAIHarness(t)
		finish := h.blockedSave(t, tc.on)
		status, raw := within(t, tc.name, func() (int, []byte) { return h.put(t, tc.body) })
		wantStatus(t, tc.name+" while a save waits on the endpoint", status, http.StatusOK, raw)
		status, raw = finish()
		if status != http.StatusConflict || fields(t, raw)["code"] != "settings_changed" {
			t.Errorf("%s: the waiting save = %d %s, want 409 settings_changed", tc.name, status, raw)
		}
		if s := h.settings.Get(); !tc.want(s) {
			t.Errorf("%s: stored = %v", tc.name, s)
		}
	}
}

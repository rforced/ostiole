package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

const aiChatPath = "/v1/openai/chat/completions"

const (
	aiKeyGood    = "sk-example-key-123"
	aiKeyOther   = "sk-example-key-456"
	aiKeyRefused = "sk-example-key-refused"
	aiKeyBroke   = "sk-example-key-nocredit"
	aiModelB     = "example-org/model-b"
	aiModelOld   = "example-org/retired"
	aiModelNoZDR = "example-org/no-zdr"
)

// fakeDeepInfra is the API with a counter on every path. A key it does not
// know is 401, and aiKeyBroke is 402.
type fakeDeepInfra struct {
	srv *httptest.Server

	mu    sync.Mutex
	hits  map[string]int
	auths map[string][]string
	// chat answers the chat call; with none it is 404. bodies are the chat
	// requests it received.
	chat   func(w http.ResponseWriter, r *http.Request, body []byte)
	bodies [][]byte
	// gate holds every /v1/me answer until it is closed; arrived hears each
	// request that is being held.
	gate    chan struct{}
	arrived chan struct{}
}

func newFakeDeepInfra(t *testing.T) *fakeDeepInfra {
	t.Helper()
	f := &fakeDeepInfra{hits: map[string]int{}, auths: map[string][]string{}, arrived: make(chan struct{}, 8)}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hits[r.URL.Path]++
		f.auths[r.URL.Path] = append(f.auths[r.URL.Path], r.Header.Get("Authorization"))
		f.mu.Unlock()
		switch r.URL.Path {
		case aiChatPath:
			body, _ := io.ReadAll(r.Body)
			f.mu.Lock()
			f.bodies = append(f.bodies, body)
			chat := f.chat
			f.mu.Unlock()
			if chat == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			chat(w, r, body)
		case "/v1/me":
			f.mu.Lock()
			gate := f.gate
			f.mu.Unlock()
			if gate != nil {
				select {
				case f.arrived <- struct{}{}:
				default:
				}
				select {
				case <-gate:
				case <-r.Context().Done():
					return
				}
			}
			switch strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") {
			case aiKeyGood, aiKeyOther:
				_, _ = io.WriteString(w, `{"email":"someone@example.com"}`)
			case aiKeyBroke:
				w.WriteHeader(http.StatusPaymentRequired)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		case "/models/list":
			entry := func(name string, edit func(map[string]any)) map[string]any {
				e := map[string]any{
					"model_name": name, "type": "text-generation",
					"tags":       []string{"reasoning", "structured-output"},
					"pricing":    map[string]any{"cents_per_input_token": 2e-05, "cents_per_output_token": 6e-05},
					"max_tokens": 1048576, "deprecated": nil, "private": 0, "zdr": true,
				}
				if edit != nil {
					edit(e)
				}
				return e
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				entry(ai.DefaultModel, nil),
				entry(aiModelB, nil),
				entry(aiModelOld, func(e map[string]any) { e["deprecated"] = 1722034191 }),
				entry(aiModelNoZDR, func(e map[string]any) { e["zdr"] = false }),
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// calls is how many requests a path has had.
func (f *fakeDeepInfra) calls(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[path]
}

// total is every request, whatever the path.
func (f *fakeDeepInfra) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.hits {
		n += c
	}
	return n
}

func (f *fakeDeepInfra) lastAuth(path string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.auths[path]
	if len(a) == 0 {
		return ""
	}
	return a[len(a)-1]
}

// aiHarness is a server with the assistant wired to a fake DeepInfra, and an
// administrator signed in.
type aiHarness struct {
	srv      *httptest.Server
	as       *auth.Service
	tokens   *auth.Tokens
	settings *ai.Store
	fake     *fakeDeepInfra
	dir      string
}

func newAIHarness(t *testing.T, edit ...func(*Deps)) *aiHarness {
	t.Helper()
	dir := t.TempDir()
	fake := newFakeDeepInfra(t)
	client := ai.NewClient(fake.srv.Client(), fake.srv.URL)
	settings := ai.NewStore(dir)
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
		AI: AIDeps{Store: settings, Client: client, Catalog: ai.NewCatalog(client)},
	}
	for _, f := range edit {
		f(&deps)
	}
	srv := httptest.NewServer(Handler(deps))
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", credentials{Username: "admin", Password: testPassword})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	return &aiHarness{srv: srv, as: as, tokens: tokens, settings: settings, fake: fake, dir: dir}
}

// put saves the settings as the administrator and answers the reply.
func (h *aiHarness) put(t *testing.T, body map[string]any) (int, []byte) {
	t.Helper()
	resp, raw := do(t, h.srv, http.MethodPut, "/api/v1/ai/settings", body)
	return resp.StatusCode, raw
}

func (h *aiHarness) reply(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	resp, raw := do(t, h.srv, method, path, body)
	return resp.StatusCode, raw
}

// expectCalls runs f and checks how many calls it made to /v1/me and
// /models/list, and that nothing else was asked.
func (h *aiHarness) expectCalls(t *testing.T, what string, me, list int, f func()) {
	t.Helper()
	meBefore, listBefore, totalBefore := h.fake.calls("/v1/me"), h.fake.calls("/models/list"), h.fake.total()
	f()
	if got := h.fake.calls("/v1/me") - meBefore; got != me {
		t.Errorf("%s: %d calls to /v1/me, want %d", what, got, me)
	}
	if got := h.fake.calls("/models/list") - listBefore; got != list {
		t.Errorf("%s: %d calls to /models/list, want %d", what, got, list)
	}
	if got := h.fake.total() - totalBefore; got != me+list {
		t.Errorf("%s: %d calls in all, want %d", what, got, me+list)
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
// makes no request to DeepInfra, so the matrix never needs a fake that
// answers.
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
		{http.MethodPut, "/api/v1/ai/settings", map[string]any{"enabled": false, "model": ai.DefaultModel}, auth.RoleAdmin, http.StatusOK},
		{http.MethodPost, "/api/v1/ai/key/test", map[string]any{}, auth.RoleAdmin, http.StatusOK},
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
	if n := h.fake.total(); n != 0 {
		t.Errorf("the matrix made %d calls to DeepInfra", n)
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

func TestAIEndpointsAnswer503WithoutAnAssistant(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/ai/settings"},
		{http.MethodPut, "/api/v1/ai/settings"},
		{http.MethodPost, "/api/v1/ai/key/test"},
		{http.MethodGet, "/api/v1/ai/models"},
		{http.MethodPost, "/api/v1/ai/models/refresh"},
	} {
		resp, raw := do(t, srv, rt.method, rt.path, map[string]any{})
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("%s %s = %d %s, want 503", rt.method, rt.path, resp.StatusCode, raw)
		}
	}
}

// An operator sees the three fields the Ask AI button needs and no more.
func TestAISettingsShapeByRole(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	if err := h.settings.Set(ai.Settings{Enabled: true, Model: ai.DefaultModel, Key: aiKeyGood}); err != nil {
		t.Fatal(err)
	}
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	resp, raw := doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil)
	wantStatus(t, "operator reads", resp.StatusCode, http.StatusOK, raw)
	got := fields(t, raw)
	if len(got) != 3 || got["enabled"] != true || got["ready"] != true || got["model"] != ai.DefaultModel {
		t.Errorf("operator reply = %s", raw)
	}
	viewer := signedInAs(t, h.as, "eyes", auth.RoleViewer)
	if resp, raw := doAs(t, h.srv, viewer, http.MethodGet, "/api/v1/ai/settings", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer reads = %d %s, want 403", resp.StatusCode, raw)
	}

	status, raw := h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	wantStatus(t, "admin reads", status, http.StatusOK, raw)
	got = fields(t, raw)
	if got["keySet"] != true || got["modelState"] != "unknown" || got["ready"] != true {
		t.Errorf("admin reply before any catalog = %s", raw)
	}
	if _, ok := got["inPerM"]; ok {
		t.Errorf("a price came from a catalog that was never fetched: %s", raw)
	}

	// After a fetch the state and the price are known, and a model the
	// catalog calls deprecated is not ready.
	h.expectCalls(t, "refresh", 0, 1, func() {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
		wantStatus(t, "refresh", status, http.StatusOK, raw)
	})
	_, raw = h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	got = fields(t, raw)
	if got["modelState"] != "ok" || got["inPerM"] != 0.2 || got["outPerM"] != 0.6 {
		t.Errorf("admin reply after the catalog = %s", raw)
	}
	if err := h.settings.Set(ai.Settings{Enabled: true, Model: aiModelOld, Key: aiKeyGood}); err != nil {
		t.Fatal(err)
	}
	_, raw = h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
	got = fields(t, raw)
	if got["modelState"] != "deprecated" || got["ready"] != false {
		t.Errorf("a deprecated model = %s", raw)
	}
	if _, ok := got["inPerM"]; ok {
		t.Errorf("a price for a model the catalog does not offer: %s", raw)
	}
}

// Each call DeepInfra may get, and each action that must make none.
func TestAICallsToDeepInfraFollowTheTable(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	def := ai.DefaultModel

	h.expectCalls(t, "GET /settings", 0, 0, func() {
		status, raw := h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
		wantStatus(t, "GET /settings", status, http.StatusOK, raw)
		if got := fields(t, raw); got["enabled"] != false || got["ready"] != false || got["keySet"] != false || got["modelState"] != "unknown" {
			t.Errorf("fresh settings = %s", raw)
		}
	})
	h.expectCalls(t, "GET /models", 0, 0, func() {
		status, raw := h.reply(t, http.MethodGet, "/api/v1/ai/models", nil)
		wantStatus(t, "GET /models", status, http.StatusOK, raw)
		got := fields(t, raw)
		if m, ok := got["models"].([]any); !ok || len(m) != 0 {
			t.Errorf("models before a fetch = %s, want an empty list", raw)
		}
		if _, ok := got["fetchedAt"]; ok {
			t.Errorf("fetchedAt before a fetch: %s", raw)
		}
	})
	h.expectCalls(t, "PUT that leaves it off, with a key", 0, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": false, "model": def, "key": aiKeyGood})
		wantStatus(t, "PUT off", status, http.StatusOK, raw)
		if got := fields(t, raw); got["keySet"] != true || got["enabled"] != false {
			t.Errorf("reply = %s", raw)
		}
	})
	if s := h.settings.Get(); s.Key != aiKeyGood || s.Enabled {
		t.Errorf("stored = %v", s)
	}
	h.expectCalls(t, "GET /settings with a key saved", 0, 0, func() {
		h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil)
		h.reply(t, http.MethodGet, "/api/v1/ai/models", nil)
	})
	h.expectCalls(t, "POST /key/test with no key in the body", 1, 0, func() {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/key/test", map[string]any{})
		wantStatus(t, "key test", status, http.StatusOK, raw)
		if got := fields(t, raw); got["ok"] != true {
			t.Errorf("key test = %s", raw)
		}
	})
	if got := h.fake.lastAuth("/v1/me"); got != "Bearer "+aiKeyGood {
		t.Errorf("the stored key was sent as %q", got)
	}
	h.expectCalls(t, "turning it on", 1, 1, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": def})
		wantStatus(t, "PUT on", status, http.StatusOK, raw)
		got := fields(t, raw)
		if got["enabled"] != true || got["ready"] != true || got["modelState"] != "ok" || got["inPerM"] != 0.2 {
			t.Errorf("reply = %s", raw)
		}
	})
	if got := h.fake.lastAuth("/models/list"); got != "" {
		t.Errorf("the catalog was asked with a key: %q", got)
	}
	h.expectCalls(t, "saving what is already saved", 0, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": def})
		wantStatus(t, "PUT same", status, http.StatusOK, raw)
	})
	h.expectCalls(t, "a changed model", 0, 1, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelB})
		wantStatus(t, "PUT model", status, http.StatusOK, raw)
	})
	h.expectCalls(t, "a changed key", 1, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelB, "key": aiKeyOther})
		wantStatus(t, "PUT key", status, http.StatusOK, raw)
	})
	if got := h.fake.lastAuth("/v1/me"); got != "Bearer "+aiKeyOther {
		t.Errorf("the new key was sent as %q", got)
	}
	h.expectCalls(t, "GET /models after a fetch", 0, 0, func() {
		status, raw := h.reply(t, http.MethodGet, "/api/v1/ai/models", nil)
		wantStatus(t, "GET /models", status, http.StatusOK, raw)
		var got aiModelsReply
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Models) != 2 || got.FetchedAt == nil {
			t.Errorf("models = %s", raw)
		}
		if got.Models[0].ID != ai.DefaultModel || !got.Models[0].Default || got.Models[0].InPerM != 0.2 || got.Models[0].Context != 1048576 || !got.Models[0].Reasoning {
			t.Errorf("first model = %+v", got.Models[0])
		}
	})
	h.expectCalls(t, "removing the key while on", 0, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelB, "clearKey": true})
		wantStatus(t, "PUT clearKey", status, http.StatusOK, raw)
		if got := fields(t, raw); got["keySet"] != false || got["enabled"] != false || got["ready"] != false {
			t.Errorf("reply = %s", raw)
		}
	})
	if s := h.settings.Get(); s.Key != "" || s.Enabled || s.Model != aiModelB {
		t.Errorf("stored after clearKey = %v", s)
	}
	h.expectCalls(t, "POST /models/refresh with no key", 0, 0, func() {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
		wantStatus(t, "refresh", status, http.StatusConflict, raw)
		if got := fields(t, raw); got["code"] != "no_key" {
			t.Errorf("refresh = %s, want code no_key", raw)
		}
	})
	h.expectCalls(t, "saving a key while off", 0, 0, func() {
		h.put(t, map[string]any{"enabled": false, "model": def, "key": aiKeyGood})
	})
	h.expectCalls(t, "POST /models/refresh with a key, the feature off", 0, 1, func() {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
		wantStatus(t, "refresh", status, http.StatusOK, raw)
		var got aiModelsReply
		if err := json.Unmarshal(raw, &got); err != nil || len(got.Models) != 2 || got.FetchedAt == nil {
			t.Errorf("refresh = %s", raw)
		}
	})
	h.expectCalls(t, "switching off with the key kept", 0, 0, func() {
		status, raw := h.put(t, map[string]any{"enabled": false, "model": def})
		wantStatus(t, "PUT off", status, http.StatusOK, raw)
		if got := fields(t, raw); got["keySet"] != true {
			t.Errorf("the key was dropped: %s", raw)
		}
	})
}

func TestAIKeyTestResults(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	for _, tc := range []struct {
		name   string
		body   map[string]any
		calls  int
		wantOK bool
		reason string
	}{
		{"no key anywhere", map[string]any{}, 0, false, "no_key"},
		{"a key of the wrong shape", map[string]any{"key": "has a space"}, 0, false, "format"},
		{"a key DeepInfra knows", map[string]any{"key": aiKeyGood}, 1, true, ""},
		{"a key DeepInfra refuses", map[string]any{"key": aiKeyRefused}, 1, false, "auth"},
		{"an account out of credit", map[string]any{"key": aiKeyBroke}, 1, false, "quota"},
	} {
		h.expectCalls(t, tc.name, tc.calls, 0, func() {
			status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/key/test", tc.body)
			wantStatus(t, tc.name, status, http.StatusOK, raw)
			got := fields(t, raw)
			reason, _ := got["reason"].(string)
			if got["ok"] != tc.wantOK || reason != tc.reason {
				t.Errorf("%s: %s", tc.name, raw)
			}
		})
	}
	// With the feature off and no key saved, a typed key is all that can
	// reach DeepInfra, and it is not stored by the test.
	if s := h.settings.Get(); s.Key != "" {
		t.Errorf("a tested key was stored: %v", s)
	}
	h.fake.srv.Close()
	status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/key/test", map[string]any{"key": aiKeyGood})
	wantStatus(t, "unreachable", status, http.StatusOK, raw)
	if got := fields(t, raw); got["ok"] != false || got["reason"] != "upstream" {
		t.Errorf("unreachable: %s", raw)
	}
}

func TestAISaveRefusals(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	def := ai.DefaultModel
	for _, tc := range []struct {
		name     string
		body     map[string]any
		status   int
		code     string
		me, list int
	}{
		{"on with no key", map[string]any{"enabled": true, "model": def}, 400, "", 0, 0},
		{"a key of the wrong shape", map[string]any{"enabled": false, "model": def, "key": "has a space"}, 400, "", 0, 0},
		{"a forbidden vendor", map[string]any{"enabled": false, "model": "Anthropic/claude-example"}, 400, "", 0, 0},
		{"another forbidden vendor", map[string]any{"enabled": true, "model": "google/gemma-example", "key": aiKeyGood}, 400, "", 0, 0},
		{"a model name of the wrong shape", map[string]any{"enabled": false, "model": "not a model"}, 400, "", 0, 0},
		{"a key and clearKey together", map[string]any{"enabled": false, "model": def, "key": aiKeyGood, "clearKey": true}, 400, "", 0, 0},
		{"a key DeepInfra refuses", map[string]any{"enabled": true, "model": def, "key": aiKeyRefused}, 422, "key_refused", 1, 0},
		{"a deprecated model", map[string]any{"enabled": true, "model": aiModelOld, "key": aiKeyGood}, 422, "model_refused", 1, 1},
		{"a model without zero retention", map[string]any{"enabled": true, "model": aiModelNoZDR, "key": aiKeyGood}, 422, "model_refused", 1, 1},
		{"a model nobody lists", map[string]any{"enabled": true, "model": "example-org/unlisted", "key": aiKeyGood}, 422, "model_refused", 1, 1},
	} {
		h.expectCalls(t, tc.name, tc.me, tc.list, func() {
			status, raw := h.put(t, tc.body)
			if status != tc.status {
				t.Errorf("%s: %d %s, want %d", tc.name, status, raw, tc.status)
			}
			if code, _ := fields(t, raw)["code"].(string); code != tc.code {
				t.Errorf("%s: code %q, want %q: %s", tc.name, code, tc.code, raw)
			}
			for _, secret := range []string{aiKeyGood, aiKeyRefused} {
				if strings.Contains(string(raw), secret) {
					t.Errorf("%s: the key is in the answer: %s", tc.name, raw)
				}
			}
		})
		if s := h.settings.Get(); s.Enabled || s.Key != "" || s.Model != def {
			t.Fatalf("%s: a refused save changed the settings: %v", tc.name, s)
		}
	}
}

// The network never stands in the way of turning it off, and a save that
// has to ask refuses when it cannot.
func TestAISaveWhenDeepInfraIsUnreachable(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	def := ai.DefaultModel
	status, raw := h.put(t, map[string]any{"enabled": true, "model": def, "key": aiKeyGood})
	wantStatus(t, "turn on", status, http.StatusOK, raw)
	h.fake.srv.Close()

	// A new key cannot be checked, so it is not saved.
	status, raw = h.put(t, map[string]any{"enabled": true, "model": def, "key": aiKeyOther})
	if status != http.StatusBadGateway || strings.Contains(string(raw), aiKeyOther) || !strings.Contains(string(raw), "could not check the key with DeepInfra, so nothing was saved") {
		t.Errorf("a new key = %d %s, want 502 saying why and that nothing was saved", status, raw)
	}
	// Nor a new model.
	status, raw = h.put(t, map[string]any{"enabled": true, "model": aiModelB})
	if status != http.StatusBadGateway || !strings.Contains(string(raw), "could not load DeepInfra's models to check this one, so nothing was saved") {
		t.Errorf("a new model = %d %s, want 502 saying why and that nothing was saved", status, raw)
	}
	if s := h.settings.Get(); s.Key != aiKeyGood || s.Model != def || !s.Enabled {
		t.Errorf("a refused save changed the settings: %v", s)
	}
	// Nothing changed, nothing to ask.
	status, raw = h.put(t, map[string]any{"enabled": true, "model": def})
	wantStatus(t, "unchanged", status, http.StatusOK, raw)
	// Turning off and removing the key work with the WAN down.
	status, raw = h.put(t, map[string]any{"enabled": false, "model": def})
	wantStatus(t, "off", status, http.StatusOK, raw)
	status, raw = h.put(t, map[string]any{"enabled": false, "model": def, "clearKey": true})
	wantStatus(t, "clearKey", status, http.StatusOK, raw)
	if s := h.settings.Get(); s.Key != "" || s.Enabled {
		t.Errorf("stored = %v", s)
	}
	// Loading the catalog needs a saved key, and then the network.
	status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	wantStatus(t, "refresh without a key", status, http.StatusConflict, raw)
	if err := h.settings.Set(ai.Settings{Model: def, Key: aiKeyGood}); err != nil {
		t.Fatal(err)
	}
	status, raw = h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
	wantStatus(t, "refresh", status, http.StatusBadGateway, raw)
}

// The key is in no response, whatever the call or the way it fails, and in
// no audit entry; the entries say what was saved without it.
func TestAIKeyIsInNoResponseAndNoAuditDetail(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	def := ai.DefaultModel
	var seen [][]byte
	keep := func(_ int, raw []byte) { seen = append(seen, raw) }
	keep(h.put(t, map[string]any{"enabled": true, "model": def, "key": aiKeyGood}))
	keep(h.reply(t, http.MethodGet, "/api/v1/ai/settings", nil))
	keep(h.reply(t, http.MethodGet, "/api/v1/ai/models", nil))
	keep(h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil))
	keep(h.reply(t, http.MethodPost, "/api/v1/ai/key/test", map[string]any{}))
	keep(h.reply(t, http.MethodPost, "/api/v1/ai/key/test", map[string]any{"key": aiKeyRefused}))
	keep(h.put(t, map[string]any{"enabled": true, "model": def, "key": aiKeyRefused}))
	keep(h.put(t, map[string]any{"enabled": true, "model": def, "key": aiKeyGood + " x"}))
	keep(h.put(t, map[string]any{"enabled": true, "model": def, "key": aiKeyGood, "unknown": aiKeyGood}))
	keep(h.put(t, map[string]any{"enabled": true, "model": def, "key": aiKeyOther}))
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	opResp, opRaw := doAs(t, h.srv, op, http.MethodGet, "/api/v1/ai/settings", nil)
	keep(opResp.StatusCode, opRaw)
	keep(h.reply(t, http.MethodPut, "/api/v1/ai/settings", map[string]any{"enabled": false, "model": def, "clearKey": true}))
	_, auditRaw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	seen = append(seen, auditRaw)
	file, err := os.ReadFile(filepath.Join(h.dir, audit.FileName))
	if err != nil {
		t.Fatal(err)
	}
	seen = append(seen, file)
	for i, raw := range seen {
		for _, secret := range []string{aiKeyGood, aiKeyOther, aiKeyRefused} {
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
		}
	}
	// Newest first: the removal, the changed key, the first save.
	want := []string{
		"off, model " + def + ", key removed",
		"on, model " + def + ", key set",
		"on, model " + def + ", key set",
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

func TestAIKeyTestIsLimitedPerCaller(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	body := map[string]any{"key": aiKeyGood}
	for i := range 6 {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/key/test", body)
		wantStatus(t, "test "+strconv.Itoa(i+1), status, http.StatusOK, raw)
	}
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/key/test", body)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the seventh = %d %s, want 429", resp.StatusCode, raw)
	}
	wait, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil || wait < 1 || wait > 60 {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	if n := h.fake.calls("/v1/me"); n != 6 {
		t.Errorf("%d calls to DeepInfra, want 6: the limited one must not go out", n)
	}
	// A typed key of the wrong shape, and an empty one, make no call and are
	// not counted against the limit.
	if status, _ := h.reply(t, http.MethodPost, "/api/v1/ai/key/test", map[string]any{"key": "has a space"}); status != http.StatusOK {
		t.Errorf("a key of the wrong shape over the limit = %d", status)
	}
	// Another account has a bucket of its own.
	other := signedInAs(t, h.as, "other", auth.RoleAdmin)
	resp2, raw2 := doAs(t, h.srv, other, http.MethodPost, "/api/v1/ai/key/test", body)
	wantStatus(t, "another account", resp2.StatusCode, http.StatusOK, raw2)
}

// A person is one caller however many tokens they mint: the buckets and the
// one-at-a-time place follow the owning account. A router token, which has
// no owner, is a caller of its own.
func TestAILimitsFollowTheOwnerNotTheToken(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	body := map[string]any{"key": aiKeyGood}
	first, second, third := mintToken(t, h.srv, "first", "admin"), mintToken(t, h.srv, "second", "admin"), mintToken(t, h.srv, "third", "admin")
	for i := range 2 {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/key/test", body)
		wantStatus(t, "session "+strconv.Itoa(i+1), status, http.StatusOK, raw)
	}
	for i := range 2 {
		status, raw := h.tokenDo(t, first, http.MethodPost, "/api/v1/ai/key/test", body)
		wantStatus(t, "first token "+strconv.Itoa(i+1), status, http.StatusOK, raw)
		status, raw = h.tokenDo(t, second, http.MethodPost, "/api/v1/ai/key/test", body)
		wantStatus(t, "second token "+strconv.Itoa(i+1), status, http.StatusOK, raw)
	}
	for who, send := range map[string]func() (int, []byte){
		"the session":      func() (int, []byte) { return h.reply(t, http.MethodPost, "/api/v1/ai/key/test", body) },
		"the first token":  func() (int, []byte) { return h.tokenDo(t, first, http.MethodPost, "/api/v1/ai/key/test", body) },
		"the second token": func() (int, []byte) { return h.tokenDo(t, second, http.MethodPost, "/api/v1/ai/key/test", body) },
		"a third token":    func() (int, []byte) { return h.tokenDo(t, third, http.MethodPost, "/api/v1/ai/key/test", body) },
	} {
		if status, raw := send(); status != http.StatusTooManyRequests {
			t.Errorf("%s after six tests by one person = %d %s, want 429", who, status, raw)
		}
	}
	if n := h.fake.calls("/v1/me"); n != 6 {
		t.Errorf("%d calls to DeepInfra, want 6", n)
	}
	for _, name := range []string{"router-one", "router-two"} {
		_, secret, err := h.tokens.Create(name, auth.RoleAdmin, 0, "cli", "", auth.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		status, raw := h.tokenDo(t, secret, http.MethodPost, "/api/v1/ai/key/test", body)
		wantStatus(t, name, status, http.StatusOK, raw)
	}
}

// blockedSave starts a save that leaves the feature on with a changed key,
// or turns it on, and leaves it waiting on DeepInfra. A key is saved either
// way. finish lets DeepInfra answer and returns what the waiting save got.
func (h *aiHarness) blockedSave(t *testing.T, on bool) (finish func() (int, []byte)) {
	t.Helper()
	if err := h.settings.Set(ai.Settings{Enabled: on, Model: ai.DefaultModel, Key: aiKeyGood}); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"enabled": true, "model": ai.DefaultModel}
	if on {
		body["key"] = aiKeyOther
	}
	gate := make(chan struct{})
	h.fake.mu.Lock()
	h.fake.gate = gate
	h.fake.mu.Unlock()
	type result struct {
		status int
		raw    []byte
	}
	slow := make(chan result, 1)
	go func() {
		status, raw := h.put(t, body)
		slow <- result{status, raw}
	}()
	select {
	case <-h.fake.arrived:
	case <-time.After(10 * time.Second):
		close(gate)
		t.Fatal("the save never reached DeepInfra")
	}
	return func() (int, []byte) {
		close(gate)
		select {
		case r := <-slow:
			return r.status, r.raw
		case <-time.After(10 * time.Second):
			t.Fatal("the waiting save never finished")
			return 0, nil
		}
	}
}

// within runs f and fails the test when it takes over three seconds.
func within(t *testing.T, what string, release func(), f func() (int, []byte)) (int, []byte) {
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
	case <-time.After(3 * time.Second):
		release()
		t.Fatalf("%s waited on a save that was waiting on DeepInfra", what)
		return 0, nil
	}
}

// Removing a key or turning the feature off never waits on DeepInfra, even
// while another save is waiting on it, and the save that was waiting then
// finds the settings moved and writes nothing.
func TestAISaveDoesNotHoldTheSettingsAcrossTheNetwork(t *testing.T) {
	t.Parallel()
	def := ai.DefaultModel
	for _, tc := range []struct {
		name string
		on   bool
		body map[string]any
		want func(s ai.Settings) bool
	}{
		{"clearKey while turning on", false, map[string]any{"enabled": false, "model": def, "clearKey": true}, func(s ai.Settings) bool { return s.Key == "" && !s.Enabled }},
		{"clearKey while changing the key", true, map[string]any{"enabled": false, "model": def, "clearKey": true}, func(s ai.Settings) bool { return s.Key == "" && !s.Enabled }},
		{"off while changing the key", true, map[string]any{"enabled": false, "model": def}, func(s ai.Settings) bool { return s.Key == aiKeyGood && !s.Enabled }},
	} {
		h := newAIHarness(t)
		finish := h.blockedSave(t, tc.on)
		status, raw := within(t, tc.name, func() { finish() }, func() (int, []byte) { return h.put(t, tc.body) })
		wantStatus(t, tc.name+" while a save waits on DeepInfra", status, http.StatusOK, raw)
		status, raw = finish()
		if status != http.StatusConflict || fields(t, raw)["code"] != "settings_changed" {
			t.Errorf("%s: the waiting save = %d %s, want 409 settings_changed", tc.name, status, raw)
		}
		if s := h.settings.Get(); !tc.want(s) {
			t.Errorf("%s: stored = %v", tc.name, s)
		}
	}
}

// A save that has to ask DeepInfra counts against the key-test and catalog
// limits; a save that makes no call is never limited.
func TestAISaveIsLimitedOnlyWhenItCallsDeepInfra(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	def := ai.DefaultModel
	keys := []string{aiKeyGood, aiKeyOther}
	for i := range 6 {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": def, "key": keys[i%2]})
		wantStatus(t, "save "+strconv.Itoa(i+1), status, http.StatusOK, raw)
	}
	meBefore := h.fake.calls("/v1/me")
	resp, raw := do(t, h.srv, http.MethodPut, "/api/v1/ai/settings", map[string]any{"enabled": true, "model": def, "key": keys[0]})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the seventh = %d %s, want 429", resp.StatusCode, raw)
	}
	if wait, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || wait < 1 || wait > 60 {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	if h.fake.calls("/v1/me") != meBefore {
		t.Error("a limited save reached DeepInfra")
	}
	if s := h.settings.Get(); s.Key != keys[1] {
		t.Errorf("a limited save changed the key: %v", s)
	}
	// Nothing here calls out, so nothing waits.
	if status, raw := h.put(t, map[string]any{"enabled": true, "model": def}); status != http.StatusOK {
		t.Errorf("an unchanged save = %d %s", status, raw)
	}
	if status, raw := h.put(t, map[string]any{"enabled": false, "model": def}); status != http.StatusOK {
		t.Errorf("switching off = %d %s", status, raw)
	}
	if status, raw := h.put(t, map[string]any{"enabled": false, "model": def, "clearKey": true}); status != http.StatusOK {
		t.Errorf("removing the key = %d %s", status, raw)
	}

	// Each model check counts against the catalog's own limit.
	h2 := newAIHarness(t)
	if status, raw := h2.put(t, map[string]any{"enabled": true, "model": def, "key": aiKeyGood}); status != http.StatusOK {
		t.Fatalf("turn on: %d %s", status, raw)
	}
	models := []string{aiModelB, def}
	for i := range 29 {
		status, raw := h2.put(t, map[string]any{"enabled": true, "model": models[i%2]})
		wantStatus(t, "model change "+strconv.Itoa(i+1), status, http.StatusOK, raw)
	}
	if status, raw := h2.put(t, map[string]any{"enabled": true, "model": models[1]}); status != http.StatusTooManyRequests {
		t.Errorf("the 31st catalog check = %d %s, want 429", status, raw)
	}
}

func TestAIModelRefreshIsLimitedPerCaller(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	if err := h.settings.Set(ai.Settings{Model: ai.DefaultModel, Key: aiKeyGood}); err != nil {
		t.Fatal(err)
	}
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
	if n := h.fake.calls("/models/list"); n != 30 {
		t.Errorf("%d catalog fetches, want 30", n)
	}
	// The 409 for a missing key does not wait on the limit.
	if err := h.settings.Set(ai.Settings{Model: ai.DefaultModel}); err != nil {
		t.Fatal(err)
	}
	if status, _ := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil); status != http.StatusConflict {
		t.Errorf("no key over the limit = %d, want 409", status)
	}
}

// Writing a rateLimited error, whatever the route, sets Retry-After.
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
	}
	// An error that is not a limit sets none.
	w := httptest.NewRecorder()
	writeError(w, http.StatusBadGateway, &upstream{context.DeadlineExceeded})
	if w.Header().Get("Retry-After") != "" {
		t.Errorf("Retry-After on a 502: %q", w.Header().Get("Retry-After"))
	}
}

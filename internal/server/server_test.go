package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/fwlog"
	"ostiole/internal/logging"
	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

const testPassword = "correct horse battery"

// newTestServer returns a server whose client is already logged in as
// "admin" and sends the CSRF header.
func newTestServer(t *testing.T) (*httptest.Server, *nfttest.Fake) {
	t.Helper()
	srv, fake, dir := newServerIn(t)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	return srv, fake
}

// setupBody is the first account's request, admin with a setup code just made
// in dir, which is where the server under test keeps its accounts.
func setupBody(t *testing.T, dir string) setupRequest { return setupBodyAs(t, dir, "admin") }

func setupBodyAs(t *testing.T, dir, name string) setupRequest {
	t.Helper()
	svc, err := auth.OpenAccounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	code, err := svc.IssueSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	return setupRequest{Username: name, Password: testPassword, Code: code}
}

// newServerIn returns a server with no account yet, and the directory it keeps
// its files in.
func newServerIn(t *testing.T) (*httptest.Server, *nfttest.Fake, string) {
	t.Helper()
	dir := t.TempDir()
	fake := &nfttest.Fake{TableJSON: `{"nftables":[{"rule":{"chain":"zone_lan","comment":"id:allow-lan","expr":[{"counter":{"packets":1,"bytes":2}}]}}]}`}
	eng := engine.New(store.New(dir), fake, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, a := build(Deps{Engine: eng, Auth: as})
	// No starter reads the host's links: the WAN starts on DHCP and the LAN
	// as a plain link unless a test seeds them.
	a.seedWAN = func(string) (*model.WANSeed, error) { return nil, nil }
	a.seedLAN = func(string) (*model.LANSeed, error) { return nil, nil }
	srv := httptest.NewServer(h)
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	return srv, fake, dir
}

func do(t *testing.T, srv *httptest.Server, method, path string, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, srv.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(RequestHeader, RequestHeaderValue)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

// revision is the configuration's revision as GET /api/v1/config gives it
// in the ETag, the base an apply of a draft read now sends.
func revision(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	resp, raw := do(t, srv, http.MethodGet, "/api/v1/config", nil)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		t.Fatalf("read config: %d %s", resp.StatusCode, raw)
	}
	rev, err := strconv.Unquote(resp.Header.Get("ETag"))
	if err != nil || rev == "" {
		t.Fatalf("ETag %q: %v", resp.Header.Get("ETag"), err)
	}
	return rev
}

func starter() *model.Config {
	return model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "10.0.0.1/24", WAN: "eth0"})
}

func TestHealth(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(Handler(Deps{}))
	defer srv.Close()

	resp, raw := do(t, srv, http.MethodGet, "/api/v1/health", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body healthResponse
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "ok" {
		t.Errorf("status = %q, want ok", body.Status)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", got)
	}
	if got := resp.Header.Get("Content-Security-Policy"); got == "" {
		t.Error("missing Content-Security-Policy")
	}
	// The test client is on the loopback, which is where the updater's
	// own probe comes from, so the build is reported.
	if body.Version == "" {
		t.Error("the loopback was told no version")
	}
}

// A version number is what tells a scanner which bugs to try, so it goes
// only to the loopback, a session, or a token.
func TestHealthKeepsTheVersionFromStrangers(t *testing.T) {
	t.Parallel()
	srv, as, tokens := roleServer(t)
	a := &api{auth: as, tokens: tokens}

	probe := func(remote string, auth func(*http.Request)) healthResponse {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.RemoteAddr = remote
		if auth != nil {
			auth(req)
		}
		rec := httptest.NewRecorder()
		a.health(rec, req)
		var body healthResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Status != "ok" {
			t.Errorf("status = %q", body.Status)
		}
		return body
	}

	if got := probe("203.0.113.5:44321", nil); got.Version != "" || got.Commit != "" {
		t.Errorf("a stranger was told %+v", got)
	}
	if got := probe("127.0.0.1:44321", nil); got.Version == "" {
		t.Error("the loopback was told no version")
	}
	secret := mintToken(t, srv, "monitor", "viewer")
	withTok := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+secret) }
	if got := probe("203.0.113.5:44321", withTok); got.Version == "" {
		t.Error("a token holder was told no version")
	}
	// A token that may only fetch a certificate is not inside.
	_, restricted, err := tokens.Create("proxy", auth.RoleAdmin, 0, "test", "", auth.Limits{Certificates: []string{"web"}})
	if err != nil {
		t.Fatal(err)
	}
	withRestricted := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+restricted) }
	if got := probe("203.0.113.5:44321", withRestricted); got.Version != "" || got.Commit != "" {
		t.Errorf("a restricted token was told %+v", got)
	}
}

func TestUnknownAPIRouteIsJSON404(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(Handler(Deps{}))
	defer srv.Close()

	resp, _ := do(t, srv, http.MethodGet, "/api/v1/nope", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("content-type = %q", ct)
	}
}

func TestEngineEndpointsWithoutDeps(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(Handler(Deps{}))
	defer srv.Close()
	resp, _ := do(t, srv, http.MethodGet, "/api/v1/status", nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	resp, _ = do(t, srv, http.MethodGet, "/api/v1/setup", nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("setup = %d, want 503", resp.StatusCode)
	}
}

func TestAuthFlow(t *testing.T) {
	t.Parallel()
	srv, _, dir := newServerIn(t)

	resp, raw := do(t, srv, http.MethodGet, "/api/v1/setup", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"needed":true`) {
		t.Fatalf("setup status: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := do(t, srv, http.MethodGet, "/api/v1/status", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status without session: %d, want 401", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "admin", Password: testPassword}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("login before setup: %d, want 401", resp.StatusCode)
	}
	weak := setupBody(t, dir)
	weak.Password = "short"
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/setup", weak); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("weak password: %d, want 422", resp.StatusCode)
	}
	resp, _ = do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d", resp.StatusCode)
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Fatalf("session cookie = %+v", cookie)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/setup", setupRequest{Username: "x", Password: testPassword, Code: "AAAA-AAAA-AAAA"}); resp.StatusCode != http.StatusConflict {
		t.Errorf("second setup: %d, want 409", resp.StatusCode)
	}

	resp, raw = do(t, srv, http.MethodGet, "/api/v1/auth/me", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"username":"admin"`) {
		t.Fatalf("me: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := do(t, srv, http.MethodGet, "/api/v1/status", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("status with session: %d", resp.StatusCode)
	}

	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/auth/logout", nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodGet, "/api/v1/status", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status after logout: %d, want 401", resp.StatusCode)
	}

	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "admin", Password: "wrong password!"}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("bad login: %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "admin", Password: testPassword}); resp.StatusCode != http.StatusOK {
		t.Errorf("good login: %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodGet, "/api/v1/status", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("status after login: %d", resp.StatusCode)
	}
}

// The sign-in page names the router before anyone has signed in, once
// the saved configuration gives it a hostname.
func TestLoginPageNamesTheRouter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as}))
	t.Cleanup(srv.Close)
	bare := httptest.NewServer(Handler(Deps{}))
	t.Cleanup(bare.Close)

	hostname := func(srv *httptest.Server) string {
		t.Helper()
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/auth/login", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login page: %d %s", resp.StatusCode, raw)
		}
		var body loginPageResponse
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		return body.Hostname
	}

	if got := hostname(bare); got != "" {
		t.Errorf("no engine: hostname = %q", got)
	}
	if got := hostname(srv); got != "" {
		t.Errorf("no configuration: hostname = %q", got)
	}
	if _, err := eng.Store().Save(starter(), "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	if got := hostname(srv); got != "fw" {
		t.Errorf("hostname = %q, want fw", got)
	}
}

// Sign-ins are evidence, so they are written whatever the level, as
// sshd's are. Not parallel: it swaps the default logger.
func TestSignInsAreLoggedAtEveryLevel(t *testing.T) {
	var buf safeBuffer
	lvl := new(slog.LevelVar)
	lvl.Set(slog.LevelError)
	was := slog.Default()
	slog.SetDefault(slog.New(logging.Handler(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: lvl}))))
	t.Cleanup(func() { slog.SetDefault(was) })
	srv, _ := newTestServer(t)
	do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "admin", Password: "wrong password!"})
	do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "admin", Password: testPassword})
	got := buf.String()
	if !strings.Contains(got, `msg="sign-in refused" user=admin`) || !strings.Contains(got, `msg="signed in" user=admin`) {
		t.Errorf("at the error level the log holds:\n%s", got)
	}
}

// safeBuffer is a buffer a handler writes from the server's goroutines.
type safeBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestLoginRateLimit(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	for range auth.MaxFailures {
		do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "admin", Password: "wrong password!"})
	}
	resp, _ := do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "admin", Password: testPassword})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
}

func TestCSRFGuard(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	body := func() io.Reader { return strings.NewReader(`{"username":"admin","password":"` + testPassword + `"}`) }

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/login", body())
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("no header: %d, want 403", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/login", body())
	req.Header.Set(RequestHeader, RequestHeaderValue)
	req.Header.Set("Origin", "https://evil.example")
	resp, _ = srv.Client().Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("foreign origin: %d, want 403", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/login", body())
	req.Header.Set(RequestHeader, RequestHeaderValue)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, _ = srv.Client().Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site: %d, want 403", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/login", body())
	req.Header.Set(RequestHeader, RequestHeaderValue)
	req.Header.Set("Origin", srv.URL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, _ = srv.Client().Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("same origin: %d, want 200", resp.StatusCode)
	}

	// GETs are never blocked by the guard.
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/api/v1/health", nil)
	resp, _ = srv.Client().Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET without header: %d", resp.StatusCode)
	}
}

func TestApplyImmediateFlow(t *testing.T) {
	t.Parallel()
	srv, fake := newTestServer(t)

	resp, _ := do(t, srv, http.MethodGet, "/api/v1/config", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("config before apply: %d, want 404", resp.StatusCode)
	}

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(starter())})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	var res engine.ApplyResult
	if err := json.Unmarshal(raw, &res); err != nil || res.Pending || res.Ruleset == "" {
		t.Fatalf("apply result = %+v, %v", res, err)
	}
	if fake.Last() != res.Ruleset {
		t.Error("runner did not receive the ruleset")
	}

	resp, raw = do(t, srv, http.MethodGet, "/api/v1/config", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"hostname":"fw"`) {
		t.Fatalf("config after apply: %d %s", resp.StatusCode, raw)
	}
	resp, raw = do(t, srv, http.MethodGet, "/api/v1/ruleset", nil)
	if resp.StatusCode != http.StatusOK || string(raw) != res.Ruleset {
		t.Fatalf("ruleset: %d", resp.StatusCode)
	}
	resp, raw = do(t, srv, http.MethodGet, "/api/v1/status", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"tableLoaded":true`) {
		t.Fatalf("status: %d %s", resp.StatusCode, raw)
	}
	resp, raw = do(t, srv, http.MethodGet, "/api/v1/counters", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"allow-lan"`) {
		t.Fatalf("counters: %d %s", resp.StatusCode, raw)
	}
	resp, raw = do(t, srv, http.MethodGet, "/api/v1/config/revisions", nil)
	if resp.StatusCode != http.StatusOK || string(bytes.TrimSpace(raw)) != "[]" {
		t.Fatalf("revisions: %d %s", resp.StatusCode, raw)
	}
}

func TestApplyConfirmAndRevertFlow(t *testing.T) {
	t.Parallel()
	srv, fake := newTestServer(t)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(starter())}); resp.StatusCode != http.StatusOK {
		t.Fatalf("first apply: %d %s", resp.StatusCode, raw)
	}
	second := starter()
	second.System.Hostname = "second"
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(second), ConfirmTimeoutSeconds: 60})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"pending":true`) {
		t.Fatalf("pending apply: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(second)}); resp.StatusCode != http.StatusConflict {
		t.Errorf("apply while pending: %d, want 409", resp.StatusCode)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply/confirm", nil); resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"archived"`) {
		t.Fatalf("confirm: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/apply/confirm", nil); resp.StatusCode != http.StatusConflict {
		t.Errorf("double confirm: %d, want 409", resp.StatusCode)
	}
	_, raw = do(t, srv, http.MethodGet, "/api/v1/config/revisions", nil)
	var revs []store.Revision
	if err := json.Unmarshal(raw, &revs); err != nil || len(revs) != 1 {
		t.Fatalf("revisions = %s (%v)", raw, err)
	}
	resp, raw = do(t, srv, http.MethodGet, "/api/v1/config/revisions/"+revs[0].ID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"hostname":"fw"`) {
		t.Fatalf("revision: %d %s", resp.StatusCode, raw)
	}

	third := starter()
	third.System.Hostname = "third"
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(third), ConfirmTimeoutSeconds: 60}); resp.StatusCode != http.StatusOK {
		t.Fatal("third apply")
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/apply/revert", nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revert: %d", resp.StatusCode)
	}
	if !strings.Contains(fake.Last(), "second") && !strings.Contains(fake.Last(), "table inet ostiole {") {
		t.Error("revert did not restore a full ruleset")
	}
	_, raw = do(t, srv, http.MethodGet, "/api/v1/config", nil)
	if !strings.Contains(string(raw), `"hostname":"second"`) {
		t.Errorf("config after revert: %s", raw)
	}
}

// A browser drops every request in flight when the computer's addresses
// change, and an apply can change them. The status names the apply
// awaiting confirmation, so the page that lost the reply can tell its own.
func TestTheStatusNamesTheApplyAwaitingConfirmation(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	pending := func() *engine.PendingStatus {
		t.Helper()
		_, raw := do(t, srv, http.MethodGet, "/api/v1/status", nil)
		var st engine.Status
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatalf("status %s: %v", raw, err)
		}
		return st.Pending
	}

	long := applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(starter()), ConfirmTimeoutSeconds: 60, Tag: strings.Repeat("x", 65)}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", long); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a 65-byte tag: %d %s, want 400", resp.StatusCode, raw)
	}
	if p := pending(); p != nil {
		t.Fatalf("a refused apply is pending: %+v", p)
	}

	tagged := applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(starter()), ConfirmTimeoutSeconds: 60, Tag: "tab-one"}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", tagged); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	if p := pending(); p == nil || p.Tag != "tab-one" {
		t.Fatalf("pending = %+v, want the tag tab-one", p)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply/confirm", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm: %d %s", resp.StatusCode, raw)
	}
	if p := pending(); p != nil {
		t.Fatalf("pending after the confirm = %+v", p)
	}
}

func TestApplyValidationAndBadRequests(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(&model.Config{Version: model.SchemaVersion})})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid config: %d %s", resp.StatusCode, raw)
	}
	var er errorResponse
	if err := json.Unmarshal(raw, &er); err != nil || len(er.Issues) == 0 || er.Error != "invalid configuration" {
		t.Fatalf("error body = %s", raw)
	}

	for _, body := range []string{`{}`, `not json`, `{"config":{},"bogus":1}`, `{"config":{"version":1},"baseRevision":"none","confirmTimeoutSeconds":-1}`} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/apply", strings.NewReader(body))
		req.Header.Set(RequestHeader, RequestHeaderValue)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("body %q: %d, want 400", body, resp.StatusCode)
		}
	}

	resp, raw = do(t, srv, http.MethodPost, "/api/v1/check", configRequest{Config: (*draftConfig)(starter())})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "table inet ostiole") {
		t.Fatalf("check: %d %s", resp.StatusCode, raw)
	}
}

// An apply names the revision its draft was read from. A draft read
// before somebody else's apply would undo it, so it is refused, in a way
// a client can tell from an apply awaiting confirmation.
func TestApplyRefusesAStaleDraft(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	apply := func(base, hostname string, confirm int) (int, errorResponse) {
		t.Helper()
		c := starter()
		c.System.Hostname = hostname
		resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply",
			applyRequest{BaseRevision: base, Config: (*draftConfig)(c), ConfirmTimeoutSeconds: confirm})
		var er errorResponse
		if resp.StatusCode != http.StatusOK {
			if err := json.Unmarshal(raw, &er); err != nil {
				t.Fatalf("error body %s: %v", raw, err)
			}
		}
		return resp.StatusCode, er
	}

	if status, er := apply("", "fw", 0); status != http.StatusBadRequest {
		t.Fatalf("apply with no base: %d %+v", status, er)
	}
	first := revision(t, srv)
	if first != store.NoSum {
		t.Fatalf("revision with nothing saved = %q, want %q", first, store.NoSum)
	}
	if status, er := apply(first, "fw", 0); status != http.StatusOK {
		t.Fatalf("first apply: %d %+v", status, er)
	}
	read := revision(t, srv)
	if read == first {
		t.Fatal("the revision did not change with the apply")
	}
	if status, er := apply(read, "theirs", 0); status != http.StatusOK {
		t.Fatalf("their apply: %d %+v", status, er)
	}
	if status, er := apply(read, "mine", 0); status != http.StatusConflict || er.Code != "stale" {
		t.Fatalf("apply of a stale draft: %d %+v", status, er)
	}
	_, raw := do(t, srv, http.MethodGet, "/api/v1/config", nil)
	var saved model.Config
	if err := json.Unmarshal(raw, &saved); err != nil || saved.System.Hostname != "theirs" {
		t.Fatalf("saved after a stale draft = %q, %v", saved.System.Hostname, err)
	}

	if status, er := apply(`"`+revision(t, srv)+`"`, "pending", 60); status != http.StatusOK {
		t.Fatalf("apply with the ETag as sent: %d %+v", status, er)
	}
	if status, er := apply(revision(t, srv), "mine", 0); status != http.StatusConflict || er.Code != "" {
		t.Fatalf("apply while one awaits confirmation: %d %+v", status, er)
	}
}

func TestConfirmAfterApplyWasUndoneReturnsConflict(t *testing.T) {
	t.Parallel()
	srv, _, dir := newServerIn(t)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir)); resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(starter())}); resp.StatusCode != http.StatusOK {
		t.Fatalf("first apply: %d %s", resp.StatusCode, raw)
	}
	second := starter()
	second.System.Hostname = "second"
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(second), ConfirmTimeoutSeconds: 60}); resp.StatusCode != http.StatusOK {
		t.Fatalf("pending apply: %d %s", resp.StatusCode, raw)
	}
	if err := store.New(dir).RemoveState(store.PendingFile); err != nil {
		t.Fatal(err)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply/confirm", nil); resp.StatusCode != http.StatusConflict {
		t.Fatalf("confirm after undo: %d %s, want 409", resp.StatusCode, raw)
	}
}

// The revision hashes the secrets a viewer's copy leaves out, and a viewer
// cannot apply, so a viewer is not given it.
func TestConfigRevisionIsForOperators(t *testing.T) {
	t.Parallel()
	srv, _, _ := roleServer(t)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(starter())}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	viewer := mintToken(t, srv, "dashboard", "viewer")
	resp, raw := withToken(t, srv, http.MethodGet, "/api/v1/config", viewer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer config: %d %s", resp.StatusCode, raw)
	}
	if etag := resp.Header.Get("ETag"); etag != "" {
		t.Errorf("viewer ETag = %q, want none", etag)
	}
	operator := mintToken(t, srv, "editor", "operator")
	if resp, _ := withToken(t, srv, http.MethodGet, "/api/v1/config", operator); resp.Header.Get("ETag") == "" {
		t.Error("an operator is not given the revision")
	}
}

// A page left open across an update sends its draft in the shape the
// release before wrote. It is brought up to date rather than refused, and
// a field no version knows is refused as before.
func TestCheckTakesADraftFromBeforeAnUpdate(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	cfg := starter()
	cfg.Services.DNS.Resolver = model.ResolverRecursive
	body, err := json.Marshal(configRequest{Config: (*draftConfig)(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	body = bytes.Replace(body, []byte(`"version":`+strconv.Itoa(model.SchemaVersion)), []byte(`"version":6`), 1)
	body = bytes.Replace(body, []byte(`"resolver":"recursive"`), []byte(`"resolver":"validate"`), 1)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/check", json.RawMessage(body)); resp.StatusCode != http.StatusOK {
		t.Fatalf("check an older draft: %d %s", resp.StatusCode, raw)
	}

	body = bytes.Replace(body, []byte(`"version":6`), []byte(`"version":6,"surplus":true`), 1)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/check", json.RawMessage(body)); resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "surplus") {
		t.Errorf("check with an unknown field: %d %s, want 400 naming it", resp.StatusCode, raw)
	}
}

// The rules page asks for the system rules of the draft it is editing, so
// the endpoint takes a configuration rather than reading the saved one.
func TestSystemRules(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/rules/system", configRequest{})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("no config: %d %s", resp.StatusCode, raw)
	}

	resp, raw = do(t, srv, http.MethodPost, "/api/v1/rules/system", configRequest{Config: (*draftConfig)(starter())})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("system rules: %d %s", resp.StatusCode, raw)
	}
	var rows []nft.SystemRule
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	var lockout, tail bool
	for _, r := range rows {
		if strings.HasPrefix(r.Description, "Anti-lockout") && len(r.Zones) == 1 && r.Zones[0] == "lan" {
			lockout = true
		}
		if r.After && r.Action == "drop" {
			tail = true
		}
	}
	if !lockout || !tail {
		t.Errorf("rows lack the anti-lockout row for lan or a closing drop: %s", raw)
	}
}

// The NAT page reads the automatic rules of its draft the same way, so a
// mode switched a moment ago shows what it writes before it is applied.
func TestSystemNAT(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/nat/system", configRequest{})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("no config: %d %s", resp.StatusCode, raw)
	}

	cfg := starter()
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/nat/system", configRequest{Config: (*draftConfig)(cfg)})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("automatic: %d %s", resp.StatusCode, raw)
	}
	var rows []nft.SystemNAT
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Zone != "wan" || !slices.Equal(rows[0].Interfaces, []string{"eth0"}) {
		t.Errorf("automatic: want one row for wan on eth0, got %s", raw)
	}

	// Manual writes nothing of its own, and says so with a list, not null.
	cfg.NAT.Outbound.Mode = model.OutboundManual
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/nat/system", configRequest{Config: (*draftConfig)(cfg)})
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(raw)) != "[]" {
		t.Errorf("manual: %d %s", resp.StatusCode, raw)
	}
}

func TestLiveInterfaces(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	resp, raw := do(t, srv, http.MethodGet, "/api/v1/interfaces/live", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"name":"lo"`) {
		t.Fatalf("live interfaces: %d %s", resp.StatusCode, raw)
	}
}

func TestTimezones(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	resp, raw := do(t, srv, http.MethodGet, "/api/v1/system/timezones", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("timezones: %d %s", resp.StatusCode, raw)
	}
	var got struct {
		Zones   []string `json:"zones"`
		Current string   `json:"current"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	// UTC leads the list whatever the host has installed, and the clock
	// always reads as something.
	if len(got.Zones) == 0 || got.Zones[0] != "UTC" {
		t.Errorf("zones = %v", got.Zones)
	}
	if got.Current == "" {
		t.Error("current is empty")
	}
}

func TestStarter(t *testing.T) {
	t.Parallel()
	srv := starterServer(t, &seedStub{})
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/starter", starterRequest{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("starter: %d %s", resp.StatusCode, raw)
	}
	var cfg model.Config
	if err := json.Unmarshal(raw, &cfg); err != nil || len(cfg.Interfaces) != 2 || cfg.System.Hostname != "fw" {
		t.Fatalf("starter config = %s (%v)", raw, err)
	}
	// The anti-lockout rule keeps open the port the wizard is reached on.
	if want := srv.Listener.Addr().(*net.TCPAddr).Port; int(cfg.System.Management.WebPort) != want {
		t.Errorf("starter webPort = %d, want the UI's own %d", cfg.System.Management.WebPort, want)
	}
	// DNS forwards to Quad9, not to whatever this host's resolv.conf
	// names, which is usually the ISP.
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/config/starter", starterRequest{LAN: "eth1", LANAddress: "192.168.1.1/24", Services: true})
	cfg = model.Config{}
	if err := json.Unmarshal(raw, &cfg); resp.StatusCode != http.StatusOK || err != nil {
		t.Fatalf("starter with services: %d %s (%v)", resp.StatusCode, raw, err)
	}
	if dns := cfg.Services.DNS; dns.Resolver != "" || !slices.Equal(dns.Upstreams, model.Quad9()) {
		t.Errorf("starter dns = %+v, want forwarding to Quad9", dns)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/config/starter", starterRequest{LAN: "eth1"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("missing lanAddress: %d, want 400", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/config/starter", starterRequest{LAN: "eth1", LANAddress: "not-cidr"}); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("bad address: %d, want 422", resp.StatusCode)
	}
}

// The tunnel dialog takes a pasted private key and shows its public key. A
// paste that is no key is refused without being repeated back.
func TestWireGuardPublicKey(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/wireguard/keys", map[string]string{"kind": "pair"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pair: %d %s", resp.StatusCode, raw)
	}
	var pair struct {
		PrivateKey string `json:"privateKey"`
		PublicKey  string `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &pair); err != nil {
		t.Fatal(err)
	}
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/wireguard/keys", map[string]string{"kind": "public", "privateKey": pair.PrivateKey + "\n"})
	var got struct {
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &got); resp.StatusCode != http.StatusOK || err != nil || got.PublicKey != pair.PublicKey {
		t.Errorf("public: %d %s, want %s", resp.StatusCode, raw, pair.PublicKey)
	}
	for _, bad := range []string{"not-a-key", "c2hvcnQ=", ""} {
		resp, raw := do(t, srv, http.MethodPost, "/api/v1/wireguard/keys", map[string]string{"kind": "public", "privateKey": bad})
		if resp.StatusCode != http.StatusBadRequest || (bad != "" && strings.Contains(string(raw), bad)) {
			t.Errorf("%q: %d %s, want 400 without the key", bad, resp.StatusCode, raw)
		}
	}
}

func TestHSTSOnlyOverTLS(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(Handler(Deps{}))
	defer plain.Close()
	resp, _ := do(t, plain, http.MethodGet, "/api/v1/health", nil)
	if resp.Header.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS sent over plain HTTP")
	}
	secure := httptest.NewTLSServer(Handler(Deps{}))
	defer secure.Close()
	req, _ := http.NewRequest(http.MethodGet, secure.URL+"/api/v1/health", nil)
	resp, err := secure.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Strict-Transport-Security") == "" {
		t.Error("HSTS missing over TLS")
	}
}

func TestChangePassword(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/auth/password", passwordChange{Current: "wrong password!", New: "a completely new one"}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong current: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/auth/password", passwordChange{Current: testPassword, New: "short"}); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("weak new: %d", resp.StatusCode)
	}
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/auth/password", passwordChange{Current: testPassword, New: "a completely new one"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("change: %d %s", resp.StatusCode, raw)
	}
	// Still logged in with the re-issued session.
	if resp, _ := do(t, srv, http.MethodGet, "/api/v1/auth/me", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("me after change: %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "admin", Password: testPassword}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("old password still works: %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "admin", Password: "a completely new one"}); resp.StatusCode != http.StatusOK {
		t.Errorf("new password rejected: %d", resp.StatusCode)
	}
}

func TestFirewallLogEndpoints(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fake := &nfttest.Fake{}
	eng := engine.New(store.New(dir), fake, nil, slog.New(slog.DiscardHandler))
	as, _ := auth.NewService(dir)
	ring := fwlog.NewRing(10)
	srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as, Log: ring}))
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	if resp, _ := do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir)); resp.StatusCode != http.StatusCreated {
		t.Fatal("setup")
	}

	// A rule the running ruleset logged without a verdict, from before the
	// prefix carried one. The API answers for it from the configuration;
	// without that the log page calls every such packet "unknown" and its
	// blocked/allowed filter has nothing to sort on.
	cfg := model.Starter(model.StarterOptions{
		Hostname: "fw", LAN: "ost-lan0", LANAddress: "192.168.9.1/24", WAN: "ost-wan0",
	})
	cfg.Rules = append(cfg.Rules, model.Rule{
		ID: "old-drop", Enabled: true, Zone: "wan", Action: model.ActionDrop,
		Protocol: model.ProtocolAny, Log: true,
	})
	if _, err := eng.Store().Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	ring.Add(fwlog.Entry{Prefix: "ostiole:old-drop: ", Kind: "rule", RuleID: "old-drop", Proto: "tcp", Src: "203.0.113.9"})
	if _, raw := do(t, srv, http.MethodGet, "/api/v1/log/recent?limit=5", nil); !strings.Contains(string(raw), `"action":"drop"`) {
		t.Errorf("an untagged rule entry was served without the rule's action: %s", raw)
	}

	ring.Add(fwlog.Entry{Prefix: "ostiole:z:lan:drop: ", Kind: "zone-drop", Zone: "lan", Action: "drop", Proto: "tcp", Src: "10.0.0.5", Dst: "10.0.0.1", DstPort: 22})
	resp, raw := do(t, srv, http.MethodGet, "/api/v1/log/recent?limit=5", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"zone":"lan"`) {
		t.Fatalf("recent: %d %s", resp.StatusCode, raw)
	}
	// A page at most: the whole ring is copied under the feed's lock.
	for _, limit := range []string{"0", "1001", "10000000"} {
		if resp, _ := do(t, srv, http.MethodGet, "/api/v1/log/recent?limit="+limit, nil); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("limit %s: %d", limit, resp.StatusCode)
		}
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/log/stream", nil)
	resp2, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if ct := resp2.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type = %q", ct)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		ring.Add(fwlog.Entry{Prefix: "ostiole:r:web-in:accept: ", Kind: "rule", RuleID: "web-in", Action: "accept", Proto: "tcp", DstPort: 443})
	}()
	buf := make([]byte, 4096)
	var got string
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(got, `"ruleId":"web-in"`) && time.Now().Before(deadline) {
		n, err := resp2.Body.Read(buf)
		got += string(buf[:n])
		if err != nil {
			break
		}
	}
	if !strings.Contains(got, "data: ") || !strings.Contains(got, `"ruleId":"web-in"`) {
		t.Errorf("stream = %q", got)
	}

	plain := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as}))
	defer plain.Close()
	plain.Client().Jar = jar
	if resp, _ := do(t, plain, http.MethodGet, "/api/v1/log/recent", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("without ring: %d, want 503", resp.StatusCode)
	}
}

func interfaceLoopDraft(version int) map[string]any {
	cfg := model.Starter(model.StarterOptions{
		Hostname: "fw", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0",
	})
	cfg.Version = version
	cfg.Gateways = nil
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{
			Name: "br0", Enabled: true, Zone: "lan",
			IPv4:   model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"},
			IPv6:   model.IPv6{Mode: model.AddrNone},
			Bridge: &model.Bridge{Members: []string{"eth2", "br0.10"}},
		},
		model.Interface{
			Name: "br0.10", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone},
			VLAN: &model.VLAN{Parent: "br0", ID: 10},
		},
	)
	return map[string]any{"config": cfg}
}

func TestCheckMigratesVersion18InterfaceLoopDraft(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/check", interfaceLoopDraft(18))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("v18 check: %d %s", resp.StatusCode, raw)
	}
}

func TestCheckRefusesVersion19InterfaceLoopDraft(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer(t)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/check", interfaceLoopDraft(19))
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "interface parent loop") {
		t.Fatalf("v19 check: %d %s, want 422 with interface parent loop", resp.StatusCode, raw)
	}
}

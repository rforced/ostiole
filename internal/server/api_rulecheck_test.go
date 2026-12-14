package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/rulecheck"
	"ostiole/internal/store"
)

// risksDraft is the starter router with a wide accept on its external zone.
func risksDraft() *model.Config {
	cfg := starter()
	cfg.Rules = append(cfg.Rules, model.Rule{ID: "wan-web", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
		Destination: model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}})
	return cfg
}

// risksOf posts a body straight to the handler with a store that holds saved,
// when there is one.
func risksOf(t *testing.T, saved *model.Config, body any) (int, []byte) {
	t.Helper()
	dir := t.TempDir()
	if saved != nil {
		if _, err := store.New(dir).Save(saved, "", store.Author{}); err != nil {
			t.Fatal(err)
		}
	}
	a := &api{engine: engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if err := a.configRisks(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/risks", bytes.NewReader(raw))); err != nil {
		rec = httptest.NewRecorder()
		writeError(rec, statusFor(err), err)
	}
	return rec.Code, rec.Body.Bytes()
}

func TestConfigRisksAreWhatTheDraftAddsToTheSavedConfiguration(t *testing.T) {
	t.Parallel()
	saved := starter()
	draft := risksDraft()
	status, raw := risksOf(t, saved, configRequest{Config: (*draftConfig)(draft)})
	if status != http.StatusOK {
		t.Fatalf("risks: %d %s", status, raw)
	}
	var got configRisksReply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Risks) != 1 || got.Risks[0].Kind != "rule" || got.Risks[0].ID != "wan-web" || !slices.Equal(got.Risks[0].Codes, []string{"opens_wan"}) {
		t.Errorf("risks = %+v, want the new wan accept", got.Risks)
	}

	// The saved configuration is the one in the store, not one the body sends.
	status, raw = risksOf(t, draft, configRequest{Config: (*draftConfig)(draft)})
	if status != http.StatusOK || string(raw) != `{"risks":[]}`+"\n" {
		t.Errorf("a draft that is the saved configuration: %d %q", status, raw)
	}

	// Nothing saved compares against an empty configuration.
	status, raw = risksOf(t, nil, configRequest{Config: (*draftConfig)(draft)})
	if status != http.StatusOK || !strings.Contains(string(raw), `"id":"wan-web"`) {
		t.Errorf("nothing saved: %d %s", status, raw)
	}
}

func TestConfigRisksRefusals(t *testing.T) {
	t.Parallel()
	invalid := risksDraft()
	invalid.Zones = nil
	for _, tc := range []struct {
		name   string
		body   any
		status int
		want   string
	}{
		{"no config", map[string]any{}, http.StatusBadRequest, "config is required"},
		{"a null config", map[string]any{"config": nil}, http.StatusBadRequest, "config is required"},
		{"a field of another route", map[string]any{"config": risksDraft(), "kind": "draft"}, http.StatusBadRequest, ""},
		{"a body that is no object", "not a request", http.StatusBadRequest, ""},
		{"a draft that does not validate", configRequest{Config: (*draftConfig)(invalid)}, http.StatusUnprocessableEntity, `"issues"`},
	} {
		status, raw := risksOf(t, starter(), tc.body)
		if status != tc.status || !strings.Contains(string(raw), tc.want) {
			t.Errorf("%s: %d %s, want %d with %q", tc.name, status, raw, tc.status, tc.want)
		}
	}
}

func TestConfigRisksAreForEveryRole(t *testing.T) {
	t.Parallel()
	srv, _, _ := roleServer(t)
	body := configRequest{Config: (*draftConfig)(risksDraft())}
	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleOperator, auth.RoleAdmin} {
		token := mintToken(t, srv, "risks-"+string(role), string(role))
		resp, raw := sendAs(t, srv, "/api/v1/config/risks", token, body)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d %s", role, resp.StatusCode, raw)
			continue
		}
		var got configRisksReply
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(got.Risks, func(r rulecheck.Risk) bool { return r.ID == "wan-web" }) {
			t.Errorf("%s: risks = %s", role, raw)
		}
	}
	if got := probe(t, srv, http.MethodPost, "/api/v1/config/risks", ""); got != http.StatusUnauthorized {
		t.Errorf("no credentials: %d", got)
	}
}

func TestRiskTypesAreAmongTheGeneratedTypes(t *testing.T) {
	t.Parallel()
	names := map[string]bool{}
	for _, typ := range APITypes() {
		names[typ.Name()] = true
	}
	for _, want := range []string{"configRisksReply", "Risk"} {
		if !names[want] {
			t.Errorf("%s is not generated", want)
		}
	}
}

// feedsConfig is a router with a wan accept that reads its sources from a list
// whose URL holds a credential.
func feedsConfig(entry string) *model.Config {
	cfg := risksDraft()
	cfg.Aliases = []model.Alias{{Name: "feeds", Type: model.AliasHosts, Entries: []string{entry, "198.51.100.0/24"}}}
	cfg.Rules[len(cfg.Rules)-1].Source = model.Endpoint{Alias: "feeds"}
	return cfg
}

// A viewer is shown the configuration with its secrets blanked. Posting it
// back says nothing about the secret: a guess at the credential gets the answer
// the wrong one gets.
func TestConfigRisksNeverDependOnASecret(t *testing.T) {
	t.Parallel()
	const credentialed = "https://user:S3CRET@lists.example.net/block.txt?apikey=S3CRET"
	saved := feedsConfig(credentialed)
	for _, guess := range []string{
		saved.Redacted().Aliases[0].Entries[0],
		credentialed,
		"https://user:guess@lists.example.net/block.txt?apikey=guess",
	} {
		status, raw := risksOf(t, saved, configRequest{Config: (*draftConfig)(feedsConfig(guess))})
		if status != http.StatusOK || string(raw) != `{"risks":[]}`+"\n" {
			t.Errorf("a draft with %q: %d %s, want no risks", guess, status, raw)
		}
	}
	status, raw := risksOf(t, saved, configRequest{Config: (*draftConfig)(feedsConfig("https://lists.example.net/other.txt"))})
	if status != http.StatusOK || !strings.Contains(string(raw), `"id":"wan-web"`) {
		t.Errorf("a list at another path: %d %s, want the accept in view", status, raw)
	}
}

func risksWithAPI(t *testing.T, a *api, body any) (int, http.Header, []byte) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if err := a.configRisks(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/risks", bytes.NewReader(raw))); err != nil {
		rec = httptest.NewRecorder()
		writeError(rec, statusFor(err), err)
	}
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

func TestConfigRisksBucketAndHold(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := store.New(dir).Save(starter(), "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a := &api{
		engine: engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler)),
		limits: limiter{now: func() time.Time { return now }},
	}
	body := configRequest{Config: (*draftConfig)(risksDraft())}

	// One-at-a-time per-caller hold returns 429 risks_busy without blocking
	// another caller or a concurrent review by the same caller.
	who := a.limiterKey(httptest.NewRequest(http.MethodPost, "/api/v1/config/risks", nil))
	release, err := a.limits.holdRisks(who)
	if err != nil {
		t.Fatalf("holdRisks: %v", err)
	}
	status, hdr, raw := risksWithAPI(t, a, body)
	if status != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" || !strings.Contains(string(raw), `"code":"risks_busy"`) {
		t.Errorf("concurrent risks = %d Retry-After=%q body=%s, want 429 risks_busy", status, hdr.Get("Retry-After"), raw)
	}
	if relOther, err := a.limits.holdRisks("user:other"); err != nil {
		t.Errorf("other caller holdRisks = %v, want nil", err)
	} else {
		relOther()
	}
	if relRev, err := a.limits.holdReview(who); err != nil {
		t.Errorf("same caller holdReview while risks held = %v, want nil", err)
	} else {
		relRev()
	}
	release()

	// 60 a minute per caller; runs with no assistant configured.
	for i := range 60 {
		status, _, raw := risksWithAPI(t, a, body)
		if status != http.StatusOK {
			t.Fatalf("call %d: %d %s", i+1, status, raw)
		}
	}
	status, hdr, raw = risksWithAPI(t, a, body)
	if status != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" {
		t.Errorf("call 61: %d Retry-After=%q body=%s, want 429 with Retry-After", status, hdr.Get("Retry-After"), raw)
	}
	now = now.Add(time.Minute + time.Second)
	status, _, raw = risksWithAPI(t, a, body)
	if status != http.StatusOK {
		t.Errorf("after window: %d %s, want 200", status, raw)
	}
}

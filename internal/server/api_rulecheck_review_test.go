package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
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

func reviewDraft() *model.Config {
	cfg := starter()
	cfg.Rules = []model.Rule{
		{
			ID: "lan-all", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny,
		},
		{
			ID: "lan-drop-web", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{"198.51.100.80"}, Ports: []string{"443"}},
		},
		{
			ID: "lan-off", Enabled: false, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolAny,
		},
	}
	return cfg
}

func reviewOf(t *testing.T, a *api, body any) (int, http.Header, []byte) {
	t.Helper()
	if a == nil {
		a = &api{}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rules/review", bytes.NewReader(raw))
	if err := a.rulesReview(rec, req); err != nil {
		rec = httptest.NewRecorder()
		writeError(rec, statusFor(err), err)
	}
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

func TestRulesReviewFindsShadowedAndWideRules(t *testing.T) {
	t.Parallel()
	status, _, raw := reviewOf(t, nil, configRequest{Config: (*draftConfig)(reviewDraft())})
	if status != http.StatusOK {
		t.Fatalf("review: %d %s", status, raw)
	}
	var got rulesReviewReply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.PairBudgetExhausted {
		t.Error("pairBudgetExhausted = true, want false")
	}
	if got.NotJudged[rulecheck.SkipDisabled] != 1 {
		t.Errorf("notJudged = %v, want disabled=1", got.NotJudged)
	}
	if len(got.Findings) != 2 {
		t.Fatalf("findings = %+v, want 2 (shadowed warning, wide note)", got.Findings)
	}
	if got.Findings[0].Code != rulecheck.CodeShadowed || got.Findings[0].Reason != rulecheck.ReasonOverridden || got.Findings[0].Level != rulecheck.LevelWarning {
		t.Errorf("finding[0] = %+v, want shadowed/overridden/warning", got.Findings[0])
	}
	if got.Findings[1].Code != rulecheck.CodeWide || got.Findings[1].Level != rulecheck.LevelNote {
		t.Errorf("finding[1] = %+v, want wide/note", got.Findings[1])
	}
}

func TestRulesReviewRefusals(t *testing.T) {
	t.Parallel()
	invalid := reviewDraft()
	invalid.Zones = nil
	for _, tc := range []struct {
		name   string
		body   any
		status int
		want   string
	}{
		{"no config", map[string]any{}, http.StatusBadRequest, "config is required"},
		{"null config", map[string]any{"config": nil}, http.StatusBadRequest, "config is required"},
		{"unknown field", map[string]any{"config": reviewDraft(), "kind": "review"}, http.StatusBadRequest, ""},
		{"non-object body", "not a request", http.StatusBadRequest, ""},
		{"invalid draft", configRequest{Config: (*draftConfig)(invalid)}, http.StatusUnprocessableEntity, `"issues"`},
	} {
		status, _, raw := reviewOf(t, nil, tc.body)
		if status != tc.status || !strings.Contains(string(raw), tc.want) {
			t.Errorf("%s: %d %s, want %d with %q", tc.name, status, raw, tc.status, tc.want)
		}
	}
}

func TestRulesReviewWorksForEveryRoleWithoutAI(t *testing.T) {
	t.Parallel()
	srv, _, _ := roleServer(t)
	body := configRequest{Config: (*draftConfig)(reviewDraft())}
	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleOperator, auth.RoleAdmin} {
		token := mintToken(t, srv, "review-"+string(role), string(role))
		resp, raw := sendAs(t, srv, "/api/v1/rules/review", token, body)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d %s", role, resp.StatusCode, raw)
			continue
		}
		var got rulesReviewReply
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if role == auth.RoleViewer {
			// Nothing is saved, and a viewer's review reads the saved configuration.
			if got.Findings == nil || len(got.Findings) != 0 {
				t.Errorf("viewer with nothing saved: findings = %s, want []", raw)
			}
			continue
		}
		if !slices.ContainsFunc(got.Findings, func(f rulecheck.ReviewFinding) bool {
			return f.Code == rulecheck.CodeShadowed && len(f.Items) > 0 && f.Items[0].ID == "lan-drop-web"
		}) {
			t.Errorf("%s: findings = %s", role, raw)
		}
	}
	if got := probe(t, srv, http.MethodPost, "/api/v1/rules/review", ""); got != http.StatusUnauthorized {
		t.Errorf("no credentials: %d", got)
	}
}

func TestRulesReviewBucketAndPairBudget(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a := &api{limits: limiter{now: func() time.Time { return now }}}
	body := configRequest{Config: (*draftConfig)(reviewDraft())}

	for i := range 60 {
		status, _, raw := reviewOf(t, a, body)
		if status != http.StatusOK {
			t.Fatalf("call %d: %d %s", i+1, status, raw)
		}
	}
	status, hdr, raw := reviewOf(t, a, body)
	if status != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" {
		t.Errorf("call 61: %d Retry-After=%q body=%s, want 429 with Retry-After", status, hdr.Get("Retry-After"), raw)
	}

	// Past the window the bucket refills; test the 20000 pair budget too.
	now = now.Add(time.Minute + time.Second)
	big := starter()
	big.Rules = nil
	for i := range 210 {
		big.Rules = append(big.Rules, model.Rule{
			ID: fmt.Sprintf("r-%03d", i), Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{"198.51.100.10"}, Ports: []string{fmt.Sprintf("%d", 1000+i)}},
		})
	}
	status, _, raw = reviewOf(t, a, configRequest{Config: (*draftConfig)(big)})
	if status != http.StatusOK {
		t.Fatalf("big review: %d %s", status, raw)
	}
	var got rulesReviewReply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.PairBudgetExhausted || got.NotJudged[rulecheck.SkipPairBudget] == 0 {
		t.Errorf("big review = %+v, want pairBudgetExhausted and too_many_rules > 0", got)
	}
}

func TestRulesReviewTypesAreAmongTheGeneratedTypes(t *testing.T) {
	t.Parallel()
	names := map[string]bool{}
	for _, typ := range APITypes() {
		names[typ.Name()] = true
	}
	for _, want := range []string{"rulesReviewReply", "ReviewFinding", "ReviewItem", "ReviewAction"} {
		if !names[want] {
			t.Errorf("%s is not generated", want)
		}
	}
}

func TestRulesReviewNeverDependsOnASecret(t *testing.T) {
	t.Parallel()
	const credentialed = "https://user:S3CRET@lists.example.net/block.txt?apikey=S3CRET"
	base := feedsConfig(credentialed)
	_, _, want := reviewOf(t, nil, configRequest{Config: (*draftConfig)(base)})
	for _, variant := range []*model.Config{
		base.Redacted(),
		feedsConfig("https://user:guess@lists.example.net/block.txt?apikey=guess"),
	} {
		status, _, got := reviewOf(t, nil, configRequest{Config: (*draftConfig)(variant)})
		if status != http.StatusOK || string(got) != string(want) {
			t.Errorf("variant differed: %d %s, want %s", status, got, want)
		}
	}
	if strings.Contains(string(want), "S3CRET") {
		t.Errorf("review reply leaked secret: %s", want)
	}
}

func TestRulesReviewHoldRejectsConcurrentSameCaller(t *testing.T) {
	t.Parallel()
	a := &api{}
	body := configRequest{Config: (*draftConfig)(reviewDraft())}

	who := a.limiterKey(httptest.NewRequest(http.MethodPost, "/api/v1/rules/review", nil))
	release, err := a.limits.holdReview(who)
	if err != nil {
		t.Fatalf("first holdReview: %v", err)
	}
	status, hdr, raw := reviewOf(t, a, body)
	if status != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" || !strings.Contains(string(raw), `"code":"review_busy"`) {
		t.Errorf("concurrent review = %d Retry-After=%q body=%s, want 429 review_busy", status, hdr.Get("Retry-After"), raw)
	}
	// Another caller is not blocked by the first caller's hold.
	releaseOther, err := a.limits.holdReview("user:other")
	if err != nil {
		t.Errorf("other caller holdReview = %v, want nil", err)
	} else {
		releaseOther()
	}
	release()

	status, _, raw = reviewOf(t, a, body)
	if status != http.StatusOK {
		t.Errorf("review after release = %d %s, want 200", status, raw)
	}
}

func TestRulesReviewCancelledContextWritesNothing(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(configRequest{Config: (*draftConfig)(reviewDraft())})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/rules/review", bytes.NewReader(raw))
	if err := (&api{}).rulesReview(rec, req); err != nil {
		t.Errorf("err = %v, want nil on cancelled context", err)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("wrote body %q on cancelled context, want nothing", rec.Body.String())
	}
}

// withPPPoE adds a WAN link with a PPPoE password, a secret a viewer's
// redacted copy blanks, so that copy no longer validates.
func withPPPoE(t *testing.T, cfg *model.Config) *model.Config {
	t.Helper()
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{Name: "eth5", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}},
		model.Interface{Name: "ppp0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrPPP}, IPv6: model.IPv6{Mode: model.AddrNone},
			PPPoE: &model.PPPoE{Parent: "eth5", Username: "isp-user", Password: "pppoe-secret"}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Redacted().Validate() == nil {
		t.Fatal("the redacted copy validates, so this test checks nothing")
	}
	return cfg
}

// savedServer is a server whose store holds saved, with an admin set up.
func savedServer(t *testing.T, saved *model.Config) (*httptest.Server, *auth.Service) {
	t.Helper()
	dir := t.TempDir()
	if _, err := store.New(dir).Save(saved, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as}))
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir)); resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	return srv, as
}

func TestRulesReviewReadsAViewersSavedConfig(t *testing.T) {
	t.Parallel()
	saved := withPPPoE(t, reviewDraft())
	srv, as := savedServer(t, saved)
	viewer := signedInAs(t, as, "eyes", auth.RoleViewer)
	shadowed := func(raw []byte) bool {
		var got rulesReviewReply
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(got.Findings, func(f rulecheck.ReviewFinding) bool {
			return f.Code == rulecheck.CodeShadowed && len(f.Items) > 0 && f.Items[0].ID == "lan-drop-web"
		})
	}
	body := configRequest{Config: (*draftConfig)(saved.Redacted())}
	if resp, raw := doAs(t, srv, viewer, http.MethodPost, "/api/v1/rules/review", body); resp.StatusCode != http.StatusOK || !shadowed(raw) {
		t.Errorf("a viewer's review of the redacted copy = %d %s, want the saved shadowed rule", resp.StatusCode, raw)
	}
	other := starter()
	body.Config = (*draftConfig)(other)
	if resp, raw := doAs(t, srv, viewer, http.MethodPost, "/api/v1/rules/review", body); resp.StatusCode != http.StatusOK || !shadowed(raw) {
		t.Errorf("a viewer's review with a body of their own = %d %s, want the saved shadowed rule", resp.StatusCode, raw)
	}
	op := signedInAs(t, as, "ops", auth.RoleOperator)
	if resp, raw := doAs(t, srv, op, http.MethodPost, "/api/v1/rules/review", body); resp.StatusCode != http.StatusOK || shadowed(raw) {
		t.Errorf("an operator's review of their draft = %d %s, want the draft's findings", resp.StatusCode, raw)
	}
	body.Config = (*draftConfig)(saved.Redacted())
	if resp, raw := doAs(t, srv, op, http.MethodPost, "/api/v1/rules/review", body); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("an operator's review of a draft with a blank secret = %d %s, want 422", resp.StatusCode, raw)
	}
}

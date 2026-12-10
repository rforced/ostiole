package ai

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func entry(name string, edit ...func(map[string]any)) map[string]any {
	e := map[string]any{
		"model_name": name,
		"type":       "text-generation",
		"tags":       []string{"reasoning", "structured-output", "json"},
		"pricing":    map[string]any{"cents_per_input_token": 2e-05, "cents_per_output_token": 6e-05},
		"max_tokens": 1048576,
		"deprecated": nil,
		"private":    0,
		"zdr":        true,
	}
	for _, f := range edit {
		f(e)
	}
	return e
}

func set(k string, v any) func(map[string]any) { return func(e map[string]any) { e[k] = v } }

func without(k string) func(map[string]any) { return func(e map[string]any) { delete(e, k) } }

func body(t *testing.T, entries ...map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func ids(ms []Model) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.ID
	}
	return out
}

func TestParseCatalog(t *testing.T) {
	t.Parallel()
	raw := body(t,
		entry(DefaultModel),
		entry("example-org/Beta-9", set("max_tokens", 262144), set("tags", []string{"structured-output"}),
			set("pricing", map[string]any{"cents_per_input_token": 0.000149, "cents_per_output_token": 0.0003})),
		entry("example-org/alpha-1", without("max_tokens"), without("pricing")),
		entry("example-org/not-text", set("type", "embeddings")),
		entry("example-org/no-zdr", set("zdr", false)),
		entry("example-org/zdr-missing", without("zdr")),
		entry("example-org/zdr-string", set("zdr", "true")),
		entry("example-org/zdr-one", set("zdr", 1)),
		entry("example-org/retired", set("deprecated", 1722034191)),
		entry("example-org/zero-deprecated", set("deprecated", 0)),
		entry("example-org/private", set("private", 1)),
		entry("example-org/untagged", set("tags", []string{"json"})),
		entry("example-org/no-tags", without("tags")),
		entry("anthropic/claude-example"),
		entry("Anthropic/Claude-Example"),
		entry("google/gemma-example"),
		entry("GOOGLE/gemma-example-2"),
		entry("example-org/bad name"),
		entry(""),
		entry("example-org/twice"),
		entry("example-org/twice", set("zdr", false)),
		entry("example-org/twice-reversed", set("zdr", false)),
		entry("example-org/twice-reversed"),
	)
	models, states, err := parseCatalog([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{DefaultModel, "example-org/alpha-1", "example-org/Beta-9", "example-org/zero-deprecated"}
	if got := ids(models); !slices.Equal(got, want) {
		t.Errorf("models = %v, want %v", got, want)
	}
	byID := map[string]Model{}
	for _, m := range models {
		byID[m.ID] = m
	}
	if d := byID[DefaultModel]; d.InPerM != 0.2 || d.OutPerM != 0.6 || d.Context != 1048576 || !d.Reasoning || !d.Default {
		t.Errorf("default = %+v", d)
	}
	if b := byID["example-org/Beta-9"]; b.InPerM != 1.49 || b.OutPerM != 3 || b.Context != 262144 || b.Reasoning || b.Default {
		t.Errorf("beta = %+v", b)
	}
	if a := byID["example-org/alpha-1"]; a.InPerM != 0 || a.OutPerM != 0 || a.Context != 0 {
		t.Errorf("alpha = %+v", a)
	}
	for id, want := range map[string]State{
		DefaultModel:                  StateOK,
		"example-org/no-zdr":          StateNotZDR,
		"example-org/zdr-missing":     StateNotZDR,
		"example-org/zdr-string":      StateNotZDR,
		"example-org/zdr-one":         StateNotZDR,
		"example-org/retired":         StateDeprecated,
		"example-org/private":         StateDeprecated,
		"example-org/untagged":        StateDeprecated,
		"example-org/no-tags":         StateDeprecated,
		"example-org/twice":           StateNotZDR,
		"example-org/twice-reversed":  StateNotZDR,
		"example-org/zero-deprecated": StateOK,
	} {
		if got := states[id]; got != want {
			t.Errorf("state of %s = %q, want %q", id, got, want)
		}
	}
	for _, id := range []string{"example-org/not-text", "anthropic/claude-example", "Anthropic/Claude-Example", "google/gemma-example", "example-org/bad name", ""} {
		if _, ok := states[id]; ok {
			t.Errorf("%q has a state", id)
		}
	}
}

func TestParseCatalogSkipsWhatDoesNotParse(t *testing.T) {
	t.Parallel()
	raw := `[` + body(t, entry("example-org/a"))[1:len(body(t, entry("example-org/a")))-1] +
		`,{"model_name":"example-org/b","type":"text-generation","tags":"structured-output","zdr":true,"private":0},` +
		`"junk",7,null,` + body(t, entry("example-org/c"))[1:len(body(t, entry("example-org/c")))-1] + `]`
	models, _, err := parseCatalog([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ids(models), []string{"example-org/a", "example-org/c"}; !slices.Equal(got, want) {
		t.Errorf("models = %v, want %v", got, want)
	}
}

func TestParseCatalogShape(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"object": `{"models":[]}`,
		"string": `"x"`,
		"empty":  ``,
		"junk":   `<html>`,
	} {
		if _, _, err := parseCatalog([]byte(raw)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	models, states, err := parseCatalog([]byte(`[]`))
	if err != nil || len(models) != 0 || len(states) != 0 {
		t.Errorf("an empty list: %v %v %v", models, states, err)
	}
}

func TestPerMillion(t *testing.T) {
	t.Parallel()
	neg, huge := -1.0, 2e6
	for _, tc := range []struct {
		in   *float64
		want float64
	}{
		{f64(2e-05), 0.2},
		{f64(6e-05), 0.6},
		{f64(0.000149), 1.49},
		{f64(0.0003), 3},
		{f64(0), 0},
		{nil, 0},
		{&neg, 0},
		{&huge, 0},
	} {
		if got := perMillion(tc.in); got != tc.want {
			t.Errorf("perMillion(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// catalogServer answers /models/list with whatever body it holds, a status
// when failing is set, and counts the requests.
type catalogServer struct {
	mu      sync.Mutex
	body    string
	failing bool
	hits    atomic.Int32
	headers atomic.Pointer[http.Header]
	delay   time.Duration
}

func (s *catalogServer) set(body string, failing bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body, s.failing = body, failing
}

func newCatalog(t *testing.T, s *catalogServer) (*Catalog, *clock) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		h := r.Header.Clone()
		s.headers.Store(&h)
		if r.URL.Path != "/models/list" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		time.Sleep(s.delay)
		s.mu.Lock()
		body, failing := s.body, s.failing
		s.mu.Unlock()
		if failing {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	client := NewClient(srv.Client(), srv.URL)
	client.wait = time.Millisecond
	cat := NewCatalog(client)
	clk := &clock{t: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	cat.now = clk.now
	return cat, clk
}

func TestCatalogFetchesOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	s := &catalogServer{}
	s.set(body(t, entry(DefaultModel)), false)
	cat, _ := newCatalog(t, s)

	if models, at := cat.Cached(); len(models) != 0 || !at.IsZero() {
		t.Errorf("Cached before a fetch = %v, %v", models, at)
	}
	if st := cat.State(DefaultModel); st != StateUnknown {
		t.Errorf("State before a fetch = %q", st)
	}
	if s.hits.Load() != 0 {
		t.Fatalf("reading the cache fetched (%d requests)", s.hits.Load())
	}

	models, at, err := cat.Refresh(t.Context())
	if err != nil || len(models) != 1 || at.IsZero() {
		t.Fatalf("Refresh = %v, %v, %v", models, at, err)
	}
	if cat.State(DefaultModel) != StateOK || cat.State("example-org/other") != StateDeprecated {
		t.Errorf("states: %q, %q", cat.State(DefaultModel), cat.State("example-org/other"))
	}
	if cached, cat0 := cat.Cached(); len(cached) != 1 || !cat0.Equal(at) {
		t.Errorf("Cached = %v, %v", cached, cat0)
	}
	if s.hits.Load() != 1 {
		t.Errorf("%d requests, want 1", s.hits.Load())
	}
	h := *s.headers.Load()
	for name := range h {
		switch name {
		case "User-Agent", "Accept-Encoding":
		default:
			t.Errorf("the catalog request carries %s", name)
		}
	}
	if h.Get("User-Agent") != "ostiole" {
		t.Errorf("User-Agent = %q", h.Get("User-Agent"))
	}
}

func TestCatalogCachedCopyIsPrivate(t *testing.T) {
	t.Parallel()
	s := &catalogServer{}
	s.set(body(t, entry(DefaultModel)), false)
	cat, _ := newCatalog(t, s)
	models, _, err := cat.Refresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	models[0].ID = "tampered"
	cached, _ := cat.Cached()
	cached[0].ID = "tampered"
	if again, _ := cat.Cached(); again[0].ID != DefaultModel {
		t.Errorf("a caller changed the cache: %v", again)
	}
}

func TestCatalogAllowedFollowsTheCacheAge(t *testing.T) {
	t.Parallel()
	s := &catalogServer{}
	s.set(body(t, entry(DefaultModel)), false)
	cat, clk := newCatalog(t, s)
	ctx := t.Context()

	st, err := cat.Allowed(ctx, DefaultModel)
	if err != nil || st != StateOK || s.hits.Load() != 1 {
		t.Fatalf("first ask: %q, %v, %d requests", st, err, s.hits.Load())
	}
	clk.add(59 * time.Minute)
	if st, err := cat.Allowed(ctx, DefaultModel); err != nil || st != StateOK || s.hits.Load() != 1 {
		t.Errorf("inside the hour: %q, %v, %d requests", st, err, s.hits.Load())
	}
	clk.add(2 * time.Minute)
	if st, err := cat.Allowed(ctx, DefaultModel); err != nil || st != StateOK || s.hits.Load() != 2 {
		t.Errorf("past the hour: %q, %v, %d requests", st, err, s.hits.Load())
	}

	// The model turns deprecated: the next fetch refuses it, never swaps it.
	s.set(body(t, entry(DefaultModel, set("deprecated", 1790000000))), false)
	clk.add(2 * time.Hour)
	if st, err := cat.Allowed(ctx, DefaultModel); err != nil || st != StateDeprecated {
		t.Errorf("deprecated: %q, %v", st, err)
	}
	s.set(body(t, entry(DefaultModel, set("zdr", false))), false)
	clk.add(2 * time.Hour)
	if st, err := cat.Allowed(ctx, DefaultModel); err != nil || st != StateNotZDR {
		t.Errorf("lost zdr: %q, %v", st, err)
	}
}

func TestCatalogFailsClosedAfterADay(t *testing.T) {
	t.Parallel()
	s := &catalogServer{}
	s.set(body(t, entry(DefaultModel)), false)
	cat, clk := newCatalog(t, s)
	ctx := t.Context()
	_, at, err := cat.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}

	s.set("", true)
	clk.add(3 * time.Hour)
	before := s.hits.Load()
	if st, err := cat.Allowed(ctx, DefaultModel); err != nil || st != StateOK {
		t.Errorf("a failed fetch with a 3 hour old cache: %q, %v", st, err)
	}
	if s.hits.Load() <= before {
		t.Error("a stale cache was not refreshed")
	}

	clk.add(21*time.Hour + time.Minute)
	st, err := cat.Allowed(ctx, DefaultModel)
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream || e.Status != 503 {
		t.Errorf("a failed fetch with a 24 hour old cache: err = %v", err)
	}
	if st != StateUnknown {
		t.Errorf("state = %q, want unknown", st)
	}
	if cat.State(DefaultModel) != StateUnknown {
		t.Error("State trusts a catalog over a day old")
	}
	// The listing is still there for a picker; only the verdict is gone.
	if models, got := cat.Cached(); len(models) != 1 || !got.Equal(at) {
		t.Errorf("Cached = %v, %v", models, got)
	}

	s.set(body(t, entry(DefaultModel)), false)
	if st, err := cat.Allowed(ctx, DefaultModel); err != nil || st != StateOK {
		t.Errorf("after the host is back: %q, %v", st, err)
	}
}

func TestCatalogFailedRefreshKeepsTheCache(t *testing.T) {
	t.Parallel()
	s := &catalogServer{}
	s.set(body(t, entry(DefaultModel)), false)
	cat, clk := newCatalog(t, s)
	_, at, err := cat.Refresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	clk.add(time.Minute)
	for name, bad := range map[string]string{"not a list": `{"a":1}`, "junk": `<html>`} {
		s.set(bad, false)
		if _, _, err := cat.Refresh(t.Context()); err == nil {
			t.Errorf("%s: no error", name)
		}
		if models, got := cat.Cached(); len(models) != 1 || !got.Equal(at) {
			t.Errorf("%s: Cached = %v, %v", name, models, got)
		}
	}
	s.set("", true)
	if _, _, err := cat.Refresh(t.Context()); err == nil {
		t.Error("a 503: no error")
	}
	if models, got := cat.Cached(); len(models) != 1 || !got.Equal(at) {
		t.Errorf("Cached = %v, %v", models, got)
	}
}

func TestCatalogRefusesForbiddenModelsWithoutAFetch(t *testing.T) {
	t.Parallel()
	s := &catalogServer{}
	s.set(body(t, entry("anthropic/claude-example")), false)
	cat, _ := newCatalog(t, s)
	for _, id := range []string{"anthropic/claude-example", "Google/Gemma-Example", "", "has space"} {
		if st, err := cat.Allowed(t.Context(), id); err != nil || st != StateNotZDR {
			t.Errorf("Allowed(%q) = %q, %v", id, st, err)
		}
		if st := cat.State(id); st != StateNotZDR {
			t.Errorf("State(%q) = %q", id, st)
		}
	}
	if s.hits.Load() != 0 {
		t.Errorf("%d requests", s.hits.Load())
	}
}

func TestCatalogConcurrentAsksShareOneFetch(t *testing.T) {
	t.Parallel()
	s := &catalogServer{delay: 50 * time.Millisecond}
	s.set(body(t, entry(DefaultModel)), false)
	cat, _ := newCatalog(t, s)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if st, err := cat.Allowed(t.Context(), DefaultModel); err != nil || st != StateOK {
				t.Errorf("Allowed = %q, %v", st, err)
			}
		})
	}
	wg.Wait()
	if s.hits.Load() != 1 {
		t.Errorf("%d fetches, want 1", s.hits.Load())
	}
}

func TestCatalogErrorsCarryNoBody(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"message":"LEAKME"}}`)
	}))
	defer srv.Close()
	cat := NewCatalog(NewClient(srv.Client(), srv.URL))
	_, _, err := cat.Refresh(t.Context())
	e, ok := errors.AsType[*Error](err)
	if !ok || e.Reason != ReasonConfig || e.Status != 400 {
		t.Fatalf("err = %v", err)
	}
	if got := err.Error(); got != "deepinfra: config HTTP 400" {
		t.Errorf("error text = %q", got)
	}
}

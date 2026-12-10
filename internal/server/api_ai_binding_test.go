package server

import (
	"net/http"
	"strings"
	"testing"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint/endpointtest"
)

// noKeyAt fails the test when a request the fake ever received carried the
// key, in any header.
func noKeyAt(t *testing.T, what string, f *endpointtest.Server, keys ...string) {
	t.Helper()
	for _, r := range f.Requests() {
		for name, values := range r.Header {
			for _, v := range values {
				for _, k := range keys {
					if strings.Contains(v, k) {
						t.Errorf("%s: %s %s carried a key in %s", what, r.Method, r.Path, name)
					}
				}
			}
		}
		for _, k := range keys {
			if strings.Contains(string(r.Body), k) {
				t.Errorf("%s: %s %s had a key in its body", what, r.Method, r.Path)
			}
		}
	}
}

// bound is a harness with the assistant on at the fake with aiKeyGood, and a
// second endpoint that has never been told that key.
func bound(t *testing.T) (*aiHarness, *endpointtest.Server) {
	t.Helper()
	h := newAIHarness(t)
	h.setUp(t)
	return h, endpointtest.New(t, endpointtest.Config{})
}

// The J2 pin. A save that changes the endpoint drops the saved key, whatever
// else it does, so no request another endpoint receives carries it, across
// save, Test, Load models and ask. The same save leaves the assistant off and
// makes no call, whatever it asked.
func TestAIKeyNeverFollowsAChangedEndpoint(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body func(other *endpointtest.Server) map[string]any
	}{
		{"off", func(o *endpointtest.Server) map[string]any {
			return map[string]any{"enabled": false, "endpoint": o.URL(), "model": aiModelA}
		}},
		{"asking to stay on, with no key typed", func(o *endpointtest.Server) map[string]any {
			return map[string]any{"enabled": true, "endpoint": o.URL(), "model": aiModelA}
		}},
		{"asking to stay on, with another model", func(o *endpointtest.Server) map[string]any {
			return map[string]any{"enabled": true, "endpoint": o.URL(), "model": aiModelB}
		}},
	} {
		h, other := bound(t)
		status, raw := h.put(t, tc.body(other))
		wantStatus(t, tc.name, status, http.StatusOK, raw)
		got := fields(t, raw)
		if got["keyCleared"] != true || got["keySet"] != false || got["endpoint"] != other.URL() || got["enabled"] != false {
			t.Errorf("%s: reply = %s", tc.name, raw)
		}
		if s := h.settings.Get(); s.Key != "" || s.Endpoint != other.URL() || s.Enabled || s.Mode != "" {
			t.Errorf("%s: stored = %v", tc.name, s)
		}
		if n := len(other.Requests()); n != 0 {
			t.Errorf("%s: the save made %d calls to the new endpoint", tc.name, n)
		}
		// Every way of calling the new endpoint afterwards.
		h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
		h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
		if status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/ask", map[string]any{"question": "allow dns", "config": starter()}); status != http.StatusConflict {
			t.Errorf("%s: an ask while off = %d %s", tc.name, status, raw)
		}
		h.put(t, map[string]any{"enabled": true, "endpoint": other.URL(), "model": aiModelA})
		noKeyAt(t, tc.name, other, aiKeyGood)
		if n := len(h.fake.Requests()); n != 0 {
			t.Errorf("%s: %d requests to the old endpoint", tc.name, n)
		}
		if len(other.Requests()) == 0 {
			t.Errorf("%s: the new endpoint was never called", tc.name)
		}
		for _, a := range auths(other, aiChatPath) {
			if a != "" {
				t.Errorf("%s: a call to the new endpoint was authorised: %q", tc.name, a)
			}
		}
	}
}

// Each part of the endpoint counts: a scheme, a port, a path. A form of the
// same normal form keeps the key.
func TestAIKeyIsBoundToTheNormalForm(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		endpoint func(base string) string
		kept     bool
	}{
		{"a trailing slash", func(b string) string { return b + "/" }, true},
		{"a pasted full URL", func(b string) string { return b + "/chat/completions" }, true},
		{"another path", func(b string) string { return strings.TrimSuffix(b, "/v1") + "/v2" }, false},
		{"a path under a tenant", func(b string) string { return strings.TrimSuffix(b, "/v1") + "/t1/v1" }, false},
		{"another port", func(string) string { return "http://127.0.0.1:1/v1" }, false},
		{"another scheme", func(b string) string { return strings.Replace(b, "http://", "https://", 1) }, false},
		{"another host", func(b string) string { return strings.Replace(b, "127.0.0.1", "127.0.0.2", 1) }, false},
	} {
		h := newAIHarness(t)
		s := h.ready()
		s.Enabled, s.Mode = false, ""
		if err := h.settings.Set(s); err != nil {
			t.Fatal(err)
		}
		status, raw := h.put(t, map[string]any{"enabled": false, "endpoint": tc.endpoint(h.fake.URL()), "model": aiModelA})
		wantStatus(t, tc.name, status, http.StatusOK, raw)
		got := fields(t, raw)
		if kept := got["keySet"] == true; kept != tc.kept || (got["keyCleared"] == true) == tc.kept {
			t.Errorf("%s: kept %t, want %t: %s", tc.name, kept, tc.kept, raw)
		}
		if st := h.settings.Get(); (st.Key == aiKeyGood) != tc.kept {
			t.Errorf("%s: stored key %q", tc.name, st.Key)
		}
	}
}

// A key typed in the save that moves the endpoint goes with the new endpoint
// and only there: the save leaves it off, and turning it on probes with that
// key.
func TestAITypedKeyGoesToTheNewEndpoint(t *testing.T) {
	t.Parallel()
	h, other := bound(t)
	status, raw := h.put(t, map[string]any{"enabled": true, "endpoint": other.URL(), "model": aiModelA, "key": aiKeyOther})
	wantStatus(t, "move with a key", status, http.StatusOK, raw)
	if got := fields(t, raw); got["keySet"] != true || got["enabled"] != false {
		t.Errorf("reply = %s", raw)
	}
	if _, ok := fields(t, raw)["keyCleared"]; ok {
		t.Errorf("keyCleared although a key was typed: %s", raw)
	}
	if n := len(other.Requests()); n != 0 {
		t.Errorf("the move made %d calls", n)
	}
	status, raw = h.put(t, map[string]any{"enabled": true, "endpoint": other.URL(), "model": aiModelA})
	if got := fields(t, raw); status != http.StatusOK || got["enabled"] != true {
		t.Fatalf("turning on = %d %s", status, raw)
	}
	if got := lastAuth(other, aiChatPath); got != "Bearer "+aiKeyOther {
		t.Errorf("the probe sent %q", got)
	}
	noKeyAt(t, "the new endpoint", other, aiKeyGood)
	if s := h.settings.Get(); s.Key != aiKeyOther || s.Endpoint != other.URL() {
		t.Errorf("stored = %v", s)
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("%d requests to the old endpoint", n)
	}
}

// Another save moves only the endpoint while a probe is out; the probe's save
// finds the stamp changed and writes nothing, so the key it carried never
// lands beside the endpoint it was not typed for, and the endpoint that was
// probed never sees the key of the other.
func TestAIRacingSavesCannotCarryAKeyAcrossEndpoints(t *testing.T) {
	t.Parallel()
	h, other := bound(t)
	// A key change at A, held in its probe.
	release := holdAt(t, h.fake)
	type result struct {
		status int
		raw    []byte
	}
	slow := make(chan result, 1)
	go func() {
		status, raw := h.put(t, map[string]any{"enabled": true, "model": aiModelA, "key": aiKeyOther})
		slow <- result{status, raw}
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	// Meanwhile the endpoint moves, with no key.
	status, raw := h.put(t, map[string]any{"enabled": false, "endpoint": other.URL(), "model": aiModelA})
	wantStatus(t, "the endpoint moves", status, http.StatusOK, raw)
	release()
	r := <-slow
	if r.status != http.StatusConflict || fields(t, r.raw)["code"] != "settings_changed" {
		t.Fatalf("the held save = %d %s, want 409 settings_changed", r.status, r.raw)
	}
	if s := h.settings.Get(); s.Endpoint != other.URL() || s.Key != "" || s.Enabled {
		t.Errorf("stored = %v: the held save's key landed beside another endpoint", s)
	}
	noKeyAt(t, "the other endpoint", other, aiKeyGood, aiKeyOther)
}

// A Test that was probing endpoint A when the admin moved to B stores nothing,
// and B is never sent A's key.
func TestAITestOutlivedByAnEndpointChangeStoresNothing(t *testing.T) {
	t.Parallel()
	h, other := bound(t)
	off := h.ready()
	off.Enabled, off.Mode = false, ""
	if err := h.settings.Set(off); err != nil {
		t.Fatal(err)
	}
	release := holdAt(t, h.fake)
	type result struct {
		status int
		raw    []byte
	}
	slow := make(chan result, 1)
	go func() {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/test", nil)
		slow <- result{status, raw}
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	status, raw := h.put(t, map[string]any{"enabled": false, "endpoint": other.URL(), "model": aiModelA})
	wantStatus(t, "the move", status, http.StatusOK, raw)
	release()
	r := <-slow
	if got := fields(t, r.raw); r.status != http.StatusConflict || got["code"] != "settings_changed" {
		t.Fatalf("the test = %d %s, want 409 settings_changed", r.status, r.raw)
	}
	if s := h.settings.Get(); s.Mode != "" || s.Endpoint != other.URL() || s.Key != "" {
		t.Errorf("stored = %v: the test wrote its mode over the move", s)
	}
	noKeyAt(t, "the other endpoint", other, aiKeyGood)
}

// A model list that was coming back from A when the endpoint moved to B is
// not kept for B.
func TestAIModelListOutlivedByAnEndpointChangeIsNotKept(t *testing.T) {
	t.Parallel()
	h, other := bound(t)
	release := holdAt(t, h.fake)
	type result struct {
		status int
		raw    []byte
	}
	done := make(chan result, 1)
	go func() {
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil)
		done <- result{status, raw}
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	status, raw := h.put(t, map[string]any{"enabled": false, "endpoint": other.URL(), "model": aiModelA})
	wantStatus(t, "the move", status, http.StatusOK, raw)
	release()
	r := <-done
	if got := fields(t, r.raw); r.status != http.StatusConflict || got["code"] != "settings_changed" {
		t.Errorf("the list of the old endpoint = %d %s, want 409 settings_changed", r.status, r.raw)
	}
	_, raw = h.reply(t, http.MethodGet, "/api/v1/ai/models", nil)
	if got := fields(t, raw); got["state"] != "none" {
		t.Errorf("the list of the old endpoint is kept: %s", raw)
	}
	if got := h.models.Get(h.settings.Get().Stamp()); got.State != ai.ModelsNone {
		t.Errorf("the cache holds %+v for the moved settings", got)
	}
}

// A Test or a Load models that ran while the settings changed in any way, even
// one that keeps the endpoint and the mode, says so with a 409 and shows
// nothing, so the card never pairs an answer with settings it was not about.
func TestAITestAndListOutlivedByAnyChangeAreNotShown(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, method, path string
		change             func(s *ai.Settings)
	}{
		{"a test, key replaced", http.MethodPost, "/api/v1/ai/test", func(s *ai.Settings) { s.Key = aiKeyOther }},
		{"a test, model changed", http.MethodPost, "/api/v1/ai/test", func(s *ai.Settings) { s.Model = aiModelB }},
		{"a list, key replaced", http.MethodPost, "/api/v1/ai/models/refresh", func(s *ai.Settings) { s.Key = aiKeyOther }},
		{"a list, model changed", http.MethodPost, "/api/v1/ai/models/refresh", func(s *ai.Settings) { s.Model = aiModelB }},
	} {
		h := newAIHarness(t)
		h.setUp(t)
		release := holdAt(t, h.fake)
		type result struct {
			status int
			raw    []byte
		}
		done := make(chan result, 1)
		go func() {
			status, raw := h.reply(t, tc.method, tc.path, nil)
			done <- result{status, raw}
		}()
		endpointtest.Await(t, h.fake.Held(), 1)
		moved := h.settings.Get()
		tc.change(&moved)
		if err := h.settings.Set(moved); err != nil {
			t.Fatal(err)
		}
		release()
		r := <-done
		if got := fields(t, r.raw); r.status != http.StatusConflict || got["code"] != "settings_changed" {
			t.Errorf("%s = %d %s, want 409 settings_changed", tc.name, r.status, r.raw)
		}
		if s := h.settings.Get(); s.Key != moved.Key || s.Model != moved.Model || s.Mode != moved.Mode {
			t.Errorf("%s: stored %v, want the change alone %v", tc.name, s, moved)
		}
		if got := h.models.Get(h.settings.Get().Stamp()); got.State != ai.ModelsNone {
			t.Errorf("%s: the cache holds %+v for the moved settings", tc.name, got)
		}
	}
}

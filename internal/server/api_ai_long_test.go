package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint/endpointtest"
	"ostiole/internal/auth"
)

// shortAsk is a harness whose ask deadline is far under the real one.
func shortAsk(t *testing.T, wait time.Duration) *askHarness {
	t.Helper()
	h := newAskHarness(t)
	h.api.assistant.askTimeout = wait
	h.say(`{"items":[],"warnings":[],"explanation":"late"}`)
	return h
}

func waitForLog(t *testing.T, h *askHarness, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(h.log.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("the log never said %q: %q", want, h.log.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// askFree says the caller's place and the daemon's are both free: a second ask
// goes through, and asks from four other callers can all be held at once.
func askFree(t *testing.T, h *askHarness) {
	t.Helper()
	h.fake.Set(func(c *endpointtest.Config) { c.Gate = nil })
	if status, raw := h.ask(t, askQuestion, ""); status != http.StatusOK {
		t.Errorf("an ask after the slot should be free: %d %s", status, raw)
	}
	h.api.limits.mu.Lock()
	defer h.api.limits.mu.Unlock()
	if h.api.limits.asking != 0 || len(h.api.limits.busy) != 0 {
		t.Errorf("places still held: %d in the daemon, %v", h.api.limits.asking, h.api.limits.busy)
	}
}

// The deadline ends the ask with 502 timeout, frees both places, and the log
// says why.
func TestAIAskEndsAtItsDeadline(t *testing.T) {
	t.Parallel()
	h := shortAsk(t, time.Second)
	holdAt(t, h.fake)
	status, raw := h.ask(t, askQuestion, "")
	if got := fields(t, raw); status != http.StatusBadGateway || got["code"] != "timeout" || !strings.Contains(string(raw), `"the endpoint did not answer in time"`) {
		t.Errorf("ask = %d %s, want 502 timeout", status, raw)
	}
	endpointtest.Await(t, h.fake.Held(), 1)
	endpointtest.Await(t, h.fake.Ended(), 1)
	waitForLog(t, h, "outcome=failed reason=timeout")
	h.api.assistant.askTimeout = 0
	askFree(t, h)
}

// The browser giving up ends the call to the endpoint at once, gives both
// places back and is logged as canceled. The audit entry stands.
func TestAIAskEndsWhenTheBrowserAborts(t *testing.T) {
	t.Parallel()
	h := shortAsk(t, 0)
	holdAt(t, h.fake)
	ctx, cancel := context.WithCancel(t.Context())
	raw, err := json.Marshal(aiAskRequest{Question: askQuestion, Config: (*draftConfig)(h.cfg)})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.srv.URL+"/api/v1/ai/ask", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(RequestHeader, RequestHeaderValue)
	done := make(chan error, 1)
	go func() {
		resp, err := h.srv.Client().Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		done <- err
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	cancel()
	if err := <-done; err == nil {
		t.Error("the aborted request succeeded")
	}
	endpointtest.Await(t, h.fake.Ended(), 1)
	waitForLog(t, h, "outcome=failed reason=canceled")
	if got := len(h.auditAsks(t)); got != 1 {
		t.Errorf("%d audit entries, want the aborted ask's", got)
	}
	askFree(t, h)
}

// The daemon takes four asks at once, whoever asks. The fifth is turned away
// with its own code, and it is not an ask.
func TestAIAskHoldsFourInTheDaemon(t *testing.T) {
	t.Parallel()
	h := shortAsk(t, 0)
	release := holdAt(t, h.fake)
	type result struct {
		status int
		raw    []byte
	}
	results := make(chan result, aiAsksInFlight)
	// Every account is signed in before the first ask starts.
	var askers []*http.Cookie
	for i := range aiAsksInFlight + 1 {
		askers = append(askers, signedInAs(t, h.as, "asker-"+string(rune('a'+i)), auth.RoleOperator))
	}
	for _, cookie := range askers[:aiAsksInFlight] {
		go func() {
			resp, raw := doAs(t, h.srv, cookie, http.MethodPost, "/api/v1/ai/ask", aiAskRequest{Question: askQuestion, Config: (*draftConfig)(h.cfg)})
			results <- result{resp.StatusCode, raw}
		}()
	}
	endpointtest.Await(t, h.fake.Held(), aiAsksInFlight)
	resp, raw := doAs(t, h.srv, askers[aiAsksInFlight], http.MethodPost, "/api/v1/ai/ask", aiAskRequest{Question: askQuestion, Config: (*draftConfig)(h.cfg)})
	if got := fields(t, raw); resp.StatusCode != http.StatusTooManyRequests || got["code"] != "ask_busy_router" || resp.Header.Get("Retry-After") != "5" {
		t.Errorf("the fifth ask = %d %s, Retry-After %q", resp.StatusCode, raw, resp.Header.Get("Retry-After"))
	}
	release()
	for range aiAsksInFlight {
		select {
		case r := <-results:
			wantStatus(t, "a held ask", r.status, http.StatusOK, r.raw)
		case <-time.After(10 * time.Second):
			t.Fatal("a held ask never finished")
		}
	}
	// The refused one wrote no audit entry; the four did.
	if got := len(h.auditAsks(t)); got != aiAsksInFlight {
		t.Errorf("%d audit entries, want %d", got, aiAsksInFlight)
	}
	askFree(t, h)
}

// The daemon shutting down ends a running ask.
func TestAIAskEndsWhenTheDaemonShutsDown(t *testing.T) {
	t.Parallel()
	h := shortAsk(t, 0)
	holdAt(t, h.fake)
	type result struct {
		status int
		raw    []byte
	}
	done := make(chan result, 1)
	go func() {
		status, raw := h.ask(t, askQuestion, "")
		done <- result{status, raw}
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	h.api.endStreams()
	r := <-done
	if got := fields(t, r.raw); r.status != http.StatusBadGateway || got["code"] != "canceled" {
		t.Errorf("ask = %d %s, want 502 canceled", r.status, r.raw)
	}
	endpointtest.Await(t, h.fake.Ended(), 1)
	waitForLog(t, h, "outcome=failed reason=canceled")
}

// A probe and a model list are bounded and cancelled the same way.
func TestAIProbeAndListEndWhenTheDaemonShutsDown(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	h.setUp(t)
	holdAt(t, h.fake)
	done := make(chan struct{}, 2)
	go func() { h.reply(t, http.MethodPost, "/api/v1/ai/test", nil); done <- struct{}{} }()
	go func() { h.reply(t, http.MethodPost, "/api/v1/ai/models/refresh", nil); done <- struct{}{} }()
	endpointtest.Await(t, h.fake.Held(), 2)
	h.api.endStreams()
	for range 2 {
		<-done
	}
	endpointtest.Await(t, h.fake.Ended(), 2)
}

// What a handler that takes minutes meets in the HTTP server as Run builds it,
// with the timeouts shrunk. It reads its body to the end as decodeJSON does,
// then outlives the read timeout and the idle timeout and still has its
// context. Without the read to the end no background read starts, and the
// test would pass for the wrong reason.
func TestAHandlerOutlivesTheServersReadAndIdleTimeouts(t *testing.T) {
	t.Parallel()
	timeouts := httpTimeouts{readHeader: 100 * time.Millisecond, read: 150 * time.Millisecond, idle: 150 * time.Millisecond}
	const work = 700 * time.Millisecond
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Question string }
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		select {
		case <-time.After(work):
		case <-r.Context().Done():
			http.Error(w, "the context ended", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, "done")
	})
	for _, proto := range []string{"HTTP/1.1", "HTTP/2 over TLS"} {
		ts := httptest.NewUnstartedServer(nil)
		ts.Config = newHTTPServer("", handler, slog.New(slog.DiscardHandler), timeouts)
		if proto == "HTTP/2 over TLS" {
			ts.EnableHTTP2 = true
			ts.StartTLS()
		} else {
			ts.Start()
		}
		t.Cleanup(ts.Close)
		post := func(ctx context.Context) (*http.Response, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL, strings.NewReader(`{"question":"allow dns"}`))
			if err != nil {
				return nil, err
			}
			return ts.Client().Do(req)
		}
		resp, err := post(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", proto, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(raw) != "done" {
			t.Errorf("%s: %d %s, want the handler to finish its work", proto, resp.StatusCode, raw)
		}
		if want := map[string]int{"HTTP/1.1": 1, "HTTP/2 over TLS": 2}[proto]; resp.ProtoMajor != want {
			t.Errorf("%s: the exchange was HTTP/%d", proto, resp.ProtoMajor)
		}

		// A client that gives up still cancels the handler's context.
		gone := make(chan struct{})
		ts2 := httptest.NewUnstartedServer(nil)
		ts2.Config = newHTTPServer("", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			var body struct{ Question string }
			_ = decodeJSON(r, &body)
			select {
			case <-r.Context().Done():
				close(gone)
			case <-time.After(10 * time.Second):
			}
		}), slog.New(slog.DiscardHandler), timeouts)
		if proto == "HTTP/2 over TLS" {
			ts2.EnableHTTP2 = true
			ts2.StartTLS()
		} else {
			ts2.Start()
		}
		t.Cleanup(ts2.Close)
		ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts2.URL, strings.NewReader(`{"question":"allow dns"}`))
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := ts2.Client().Do(req); err == nil {
			resp.Body.Close()
			t.Errorf("%s: the abandoned request answered", proto)
		}
		cancel()
		select {
		case <-gone:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the handler's context did not end when the client left", proto)
		}
	}
}

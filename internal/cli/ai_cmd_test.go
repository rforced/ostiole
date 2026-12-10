package cli

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/fetch"
)

const aiTestKey = "key-example-123"

// On a router the assistant's endpoint is held to the router's own rule, which
// refuses the loopback. With the test flag the loopback counts as inside the
// network, and a redirect is still an answer, never followed to where the key
// would go.
func TestAIEgressWithTheLoopbackFlag(t *testing.T) {
	t.Parallel()
	var hits, other atomic.Int32
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			hits.Add(1)
			auth.Store(r.Header.Get("Authorization"))
			_, _ = w.Write([]byte(`{"data":[{"id":"example-model"}]}`))
		case "/redirect/models":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		default:
			other.Add(1)
		}
	}))
	defer srv.Close()

	list := func(g *globals, base string) (endpoint.ModelList, error) {
		return endpoint.New(g.aiEgress().KeyedClient(), base, endpoint.Options{}).Models(t.Context(), aiTestKey)
	}
	g := &globals{}
	if g.aiEgress() != nil {
		t.Error("a router has its own rule, which is nil")
	}
	if _, err := list(g, srv.URL+"/v1"); !errors.Is(err, fetch.ErrNotAllowed) {
		t.Errorf("a loopback endpoint without the flag: %v, want %v", err, fetch.ErrNotAllowed)
	}
	if hits.Load() != 0 {
		t.Error("the loopback server was reached")
	}

	g.aiOnLoopback = true
	got, err := list(g, srv.URL+"/v1")
	if err != nil || len(got.IDs) != 1 {
		t.Fatalf("with the flag: %v, %+v", err, got)
	}
	if hits.Load() != 1 || auth.Load() != "Bearer "+aiTestKey {
		t.Errorf("hits %d, Authorization %v", hits.Load(), auth.Load())
	}
	if _, err := list(g, srv.URL+"/redirect"); err == nil {
		t.Error("a redirect was taken for an answer")
	}
	if other.Load() != 0 {
		t.Error("a redirect was followed")
	}
}

func TestAIOnLoopbackFlagIsHidden(t *testing.T) {
	t.Parallel()
	f := newRootCmd().PersistentFlags().Lookup("ai-on-loopback")
	if f == nil || !f.Hidden || f.DefValue != "false" {
		t.Errorf("flag = %+v", f)
	}
	if newRootCmd().PersistentFlags().Lookup("deepinfra-api") != nil {
		t.Error("--deepinfra-api is still there")
	}
}

package cli

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

const aiTestKey = "key-example-123"

func TestAIClientWithTheStandInFlag(t *testing.T) {
	t.Parallel()
	var hits, other atomic.Int32
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/me":
			hits.Add(1)
			auth.Store(r.Header.Get("Authorization"))
			_, _ = w.Write([]byte(`{}`))
		case "/redirect/v1/me":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		default:
			other.Add(1)
		}
	}))
	defer srv.Close()
	g := &globals{deepinfraAPI: srv.URL + "/"}
	if err := g.aiClient().Verify(t.Context(), aiTestKey); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 || auth.Load() != "Bearer "+aiTestKey {
		t.Errorf("hits %d, Authorization %v", hits.Load(), auth.Load())
	}
	// A redirect is an answer, never followed to where the key would go.
	g.deepinfraAPI = srv.URL + "/redirect"
	if err := g.aiClient().Verify(t.Context(), aiTestKey); err == nil {
		t.Error("a redirect was taken for an answer")
	}
	if other.Load() != 0 {
		t.Error("a redirect was followed")
	}
}

func TestDeepInfraFlagIsHidden(t *testing.T) {
	t.Parallel()
	f := newRootCmd().PersistentFlags().Lookup("deepinfra-api")
	if f == nil || !f.Hidden || f.DefValue != "" {
		t.Errorf("flag = %+v", f)
	}
}

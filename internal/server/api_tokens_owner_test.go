package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
)

// readThen is a request body that runs fn when the handler first reads it,
// which is after the session was checked and before the token is.
type readThen struct {
	io.Reader
	fn func()
}

func (b *readThen) Read(p []byte) (int, error) {
	if b.fn != nil {
		b.fn()
		b.fn = nil
	}
	return b.Reader.Read(p)
}

// The account a token is made for can change while the request is read, or
// after the handler checked it and before the token is saved. Either way the
// token is refused with the answer the handler gives that account, and nothing
// is saved, shown or recorded. The store does not change on cue, so the change
// runs in the body's read or in a swap of the shared create; these tests are
// not parallel because they swap a variable.
func TestTokenForAnAccountThatChangedMeanwhileIsRefused(t *testing.T) {
	cases := []struct {
		name   string
		had    auth.Role
		body   map[string]any
		change func(as *auth.Service, tokens *auth.Tokens) error
		status int
		says   string
	}{
		{"deleted", auth.RoleOperator, map[string]any{"name": "made", "role": "operator"},
			func(as *auth.Service, tokens *auth.Tokens) error { return auth.DeleteAccount(as, tokens, "quill") },
			http.StatusUnauthorized, errUnauthorized.Error()},
		{"renamed", auth.RoleOperator, map[string]any{"name": "made", "role": "operator"},
			func(as *auth.Service, tokens *auth.Tokens) error {
				return auth.RenameAccount(as, tokens, "quill", "quail")
			},
			http.StatusUnauthorized, errUnauthorized.Error()},
		{"demoted", auth.RoleOperator, map[string]any{"name": "made", "role": "operator"},
			func(as *auth.Service, _ *auth.Tokens) error { return as.SetRole("quill", auth.RoleViewer) },
			http.StatusBadRequest, "a token cannot have more than your role"},
		{"no longer an administrator", auth.RoleAdmin, map[string]any{"name": "made", "role": "viewer", "certificates": []string{"web"}},
			func(as *auth.Service, _ *auth.Tokens) error { return as.SetRole("quill", auth.RoleOperator) },
			http.StatusBadRequest, "only an admin can make a certificate token"},
	}
	for _, c := range cases {
		for _, when := range []string{"while the request is read", "after the checks"} {
			t.Run(c.name+" "+when, func(t *testing.T) {
				var as *auth.Service
				var tokens *auth.Tokens
				site := recordServerWith(t, func(d *Deps) { as, tokens = d.Auth, d.Tokens })
				if err := as.CreateUser("quill", testPassword, c.had); err != nil {
					t.Fatal(err)
				}
				sess, err := as.SignIn("quill")
				if err != nil {
					t.Fatal(err)
				}
				change := func() {
					if err := c.change(as, tokens); err != nil {
						t.Error(err)
					}
				}
				was := createOwnedToken
				t.Cleanup(func() { createOwnedToken = was })
				var reached bool
				createOwnedToken = func(svc *auth.Service, tk *auth.Tokens, name string, role auth.Role, ttl time.Duration, createdBy, owner string, limits auth.Limits) (auth.Token, string, error) {
					reached = true
					if when == "after the checks" {
						change()
					}
					return was(svc, tk, name, role, ttl, createdBy, owner, limits)
				}
				raw, err := json.Marshal(c.body)
				if err != nil {
					t.Fatal(err)
				}
				body := io.Reader(bytes.NewReader(raw))
				if when == "while the request is read" {
					body = &readThen{Reader: body, fn: change}
				}
				req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/tokens", body)
				req.RemoteAddr = "[192.0.2.1]:40000"
				req.Header.Set(RequestHeader, RequestHeaderValue)
				req.AddCookie(&http.Cookie{Name: SessionCookie, Value: sess.ID})
				rec := httptest.NewRecorder()
				site.h.ServeHTTP(rec, req)

				var got errorResponse
				if rec.Code != c.status || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Error != c.says {
					t.Errorf("%d %s, want %d saying %q", rec.Code, rec.Body, c.status, c.says)
				}
				if strings.Contains(rec.Body.String(), auth.TokenPrefix) {
					t.Errorf("the answer holds a secret: %s", rec.Body)
				}
				if when == "after the checks" && !reached {
					t.Error("the handler did not make the token through CreateOwnedToken")
				}
				fresh, err := auth.NewTokens(site.dir)
				if err != nil {
					t.Fatal(err)
				}
				for where, list := range map[string][]auth.Token{"memory": tokens.List(), "disk": fresh.List()} {
					if len(list) != 0 {
						t.Errorf("%s: tokens %+v, want none", where, list)
					}
				}
				if events := site.events(t); slices.ContainsFunc(events, func(e audit.Event) bool { return e.Action == audit.TokenCreate }) {
					t.Errorf("recorded %+v, want no token made", events)
				}
			})
		}
	}
}

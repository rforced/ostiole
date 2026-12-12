package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/auth"
)

// A token write that is refused because tokens.json cannot be read answers
// 503 with its own code, naming the file, and the tokens already made go on
// working.
func TestTokenWriteAnswers503WhileTheFileCannotBeRead(t *testing.T) {
	t.Parallel()
	srv, as, _ := roleServer(t)
	secret := mintToken(t, srv, "watcher", "viewer")
	path := filepath.Join(as.Dir(), auth.TokensFile)
	broken := []byte("{\"tokens\": [oops")
	if err := os.WriteFile(path, broken, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, method, path string
		body               any
	}{
		{"create", http.MethodPost, "/api/v1/auth/tokens", map[string]any{"name": "another", "role": "viewer"}},
		{"delete own", http.MethodDelete, "/api/v1/auth/tokens/watcher", nil},
		{"delete any", http.MethodDelete, "/api/v1/tokens/watcher", nil},
	}
	for _, tc := range cases {
		resp, raw := do(t, srv, tc.method, tc.path, tc.body)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("%s: %d %s, want 503", tc.name, resp.StatusCode, raw)
			continue
		}
		var got errorResponse
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Code != "store_unreadable" || !strings.Contains(got.Error, auth.TokensFile) {
			t.Errorf("%s: answer = %+v, want code store_unreadable and a message naming %s", tc.name, got, auth.TokensFile)
		}
	}
	if now, _ := os.ReadFile(path); string(now) != string(broken) {
		t.Errorf("the broken file was written over: %q", now)
	}
	if resp, raw := withToken(t, srv, http.MethodGet, "/api/v1/status", secret); resp.StatusCode != http.StatusOK {
		t.Errorf("the token stopped working: %d %s", resp.StatusCode, raw)
	}
}

// A token is checked against its owner as users.json holds it, so a create
// while that file cannot be read is refused with 503 naming it, and no token
// is saved.
func TestTokenCreateAnswers503WhileTheUsersFileCannotBeRead(t *testing.T) {
	t.Parallel()
	srv, as, tokens := roleServer(t)
	path := filepath.Join(as.Dir(), auth.UsersFile)
	if err := os.WriteFile(path, brokenUsers, 0o600); err != nil {
		t.Fatal(err)
	}

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{"name": "made", "role": "viewer"})
	unreadableAnswer(t, resp, raw, as.Dir(), auth.UsersFile)
	if now, _ := os.ReadFile(path); string(now) != string(brokenUsers) {
		t.Errorf("the broken file was written over: %q", now)
	}
	fresh, err := auth.NewTokens(as.Dir())
	if err != nil {
		t.Fatal(err)
	}
	for where, list := range map[string][]auth.Token{"memory": tokens.List(), "disk": fresh.List()} {
		if len(list) != 0 {
			t.Errorf("%s: tokens %+v, want none", where, list)
		}
	}
}

// The token routes answer 500 with the code, naming tokens.json, when the
// write fails, and leave the file as it was. Their locks are the tokens'
// first, so that is the file named whichever store would have failed.
func TestTokenWritesAnswer500WhileTheStoreCannotBeSaved(t *testing.T) {
	for _, w := range []struct {
		name         string
		method, path string
		body         any
	}{
		{"create", http.MethodPost, "/api/v1/auth/tokens", map[string]string{"name": "late", "role": "viewer"}},
		{"delete your own", http.MethodDelete, "/api/v1/auth/tokens/", nil},
		{"delete", http.MethodDelete, "/api/v1/tokens/", nil},
	} {
		t.Run(w.name, func(t *testing.T) {
			s, root := newStoreSite(t, true)
			made := jsonOf[createdToken](t, s.expect(t, http.StatusCreated, "", http.MethodPost, "/api/v1/auth/tokens", map[string]string{"name": "kept", "role": "viewer"}))
			path := filepath.Join(s.dir, auth.TokensFile)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			target := w.path
			if w.body == nil {
				target += made.ID
			}
			logged := captureLog(t)

			mend := breakStore(t, s.dir)
			resp, raw := s.call(t, "", w.method, target, w.body)
			mend()
			unsavedAnswer(t, resp, raw, root, auth.TokensFile, logged.String())
			if now, _ := os.ReadFile(path); string(now) != string(before) {
				t.Errorf("the file changed: %q", now)
			}
		})
	}
}

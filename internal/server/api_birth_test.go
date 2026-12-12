package server

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

// brokenTokens is a tokens.json that will not parse.
var brokenTokens = []byte("{\"tokens\": [oops")

// A new account is born beside the tokens: while tokens.json cannot be read
// the request is refused with 503 naming it, and no account is made.
func TestAccountBirthAnswers503WhileTheTokensCannotBeRead(t *testing.T) {
	t.Parallel()
	t.Run("setup", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
		as, err := auth.NewService(dir)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := auth.NewTokens(dir)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as, Tokens: tokens}))
		t.Cleanup(srv.Close)
		path := filepath.Join(dir, auth.TokensFile)
		if err := os.WriteFile(path, brokenTokens, 0o600); err != nil {
			t.Fatal(err)
		}

		resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", credentials{Username: "admin", Password: testPassword})
		unreadableAnswer(t, resp, raw, dir, auth.TokensFile)
		if now, _ := os.ReadFile(path); !bytes.Equal(now, brokenTokens) {
			t.Errorf("the broken file was written over: %q", now)
		}
		if !as.NeedsSetup() {
			t.Error("the first account was made")
		}
	})
	t.Run("create an account", func(t *testing.T) {
		t.Parallel()
		srv, as, _ := roleServer(t)
		path := filepath.Join(as.Dir(), auth.TokensFile)
		if err := os.WriteFile(path, brokenTokens, 0o600); err != nil {
			t.Fatal(err)
		}

		body := map[string]string{"username": "watcher", "password": testPassword, "role": "viewer"}
		resp, raw := do(t, srv, http.MethodPost, "/api/v1/users", body)
		unreadableAnswer(t, resp, raw, as.Dir(), auth.TokensFile)
		if now, _ := os.ReadFile(path); !bytes.Equal(now, brokenTokens) {
			t.Errorf("the broken file was written over: %q", now)
		}
		if _, ok := as.Account("watcher"); ok {
			t.Error("the account was made")
		}
	})
}

// An account made through the API does not inherit a token an earlier account
// of its name left.
func TestCreatedAccountDoesNotInheritAStrayToken(t *testing.T) {
	t.Parallel()
	srv, as, _ := roleServer(t)
	other, err := auth.NewTokens(as.Dir())
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := other.Create("left", auth.RoleViewer, 0, "admin", "watcher", auth.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	body := map[string]string{"username": "watcher", "password": testPassword, "role": "viewer"}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/users", body); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := withToken(t, srv, http.MethodGet, "/api/v1/status", secret); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("the stray token: %d %s, want 401", resp.StatusCode, raw)
	}
}

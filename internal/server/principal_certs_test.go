package server

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/acme"
	"ostiole/internal/auth"
	"ostiole/internal/certs"
	"ostiole/internal/engine"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

// A certificate token hands out private keys, which only an administrator
// may make it do. It stops with its owner's administrator role, on every
// route that serves them, and a refused request is not counted as use.
func TestCertificateTokenFollowsItsOwnersRole(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	cs := certs.NewStore(filepath.Join(dir, "certs"))
	tokens := tokensFor(t, dir)
	srv := httptest.NewServer(Handler(Deps{
		Engine: eng, Auth: as, CertStore: cs, Tokens: tokens,
		Renewer: &acme.Renewer{Store: cs, Config: eng.Effective},
	}))
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", credentials{Username: "admin", Password: testPassword}); resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	certPEM, keyPEM, err := certs.GenerateSelfSigned([]string{"web.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Write("web", certs.Files{Cert: certPEM, FullChain: certPEM, Key: keyPEM}); err != nil {
		t.Fatal(err)
	}

	mint := func(name, owner string) string {
		t.Helper()
		_, secret, err := tokens.Create(name, auth.RoleViewer, 0, owner, owner, auth.Limits{Certificates: []string{"web"}})
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	owner := func(name string) {
		t.Helper()
		if err := as.CreateUser(name, testPassword, auth.RoleAdmin); err != nil {
			t.Fatal(err)
		}
	}
	// reach asks every route that serves the key, and says what each answered
	// and whether any of them served key material.
	reach := func(secret string) (codes [3]int, served bool) {
		t.Helper()
		for i, route := range []struct{ method, path, body string }{
			{http.MethodGet, "/api/v1/certificates/web/files/key.pem", ""},
			{http.MethodGet, "/api/v1/certificates/web/files", ""},
			{http.MethodPost, "/api/v1/certificates/web/pkcs12", `{"password":"hunter2"}`},
		} {
			req, err := http.NewRequest(route.method, srv.URL+route.path, bytes.NewReader([]byte(route.body)))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+secret)
			resp, err := (&http.Client{}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			codes[i] = resp.StatusCode
			served = served || strings.Contains(string(raw), "PRIVATE KEY") || (i == 2 && resp.StatusCode == http.StatusOK)
		}
		return codes, served
	}
	allow := [3]int{http.StatusOK, http.StatusOK, http.StatusOK}
	refuse := [3]int{http.StatusUnauthorized, http.StatusUnauthorized, http.StatusUnauthorized}
	lastUsed := func(name string) bool {
		t.Helper()
		for _, tok := range tokens.List() {
			if tok.Name == name {
				return tok.LastUsedAt != nil
			}
		}
		t.Fatalf("no token called %s", name)
		return false
	}

	owner("steward")
	steward := mint("steward-proxy", "steward")
	router := mint("router-proxy", "")
	for name, secret := range map[string]string{"steward": steward, "router": router} {
		if codes, served := reach(secret); codes != allow || !served {
			t.Fatalf("%s's token before any change: %v, key served %v", name, codes, served)
		}
	}

	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleOperator} {
		name := "keeper-" + string(role)
		owner(name)
		used := mint(name+"-proxy", name)
		idle := mint(name+"-idle", name)
		if codes, served := reach(used); codes != allow || !served {
			t.Fatalf("%s owner, before the demotion: %v, key served %v", role, codes, served)
		}

		if err := as.SetRole(name, role); err != nil {
			t.Fatal(err)
		}
		if codes, served := reach(used); codes != refuse || served {
			t.Errorf("a %s owner's certificate token: %v, key served %v, want 401 on every route and no key", role, codes, served)
		}
		if codes, served := reach(idle); codes != refuse || served {
			t.Errorf("a %s owner's unused certificate token: %v, key served %v", role, codes, served)
		}
		if lastUsed(name + "-idle") {
			t.Error("a refused request was recorded as the token's use")
		}

		if err := as.SetRole(name, auth.RoleAdmin); err != nil {
			t.Fatal(err)
		}
		if codes, served := reach(used); codes != allow || !served {
			t.Errorf("after its owner is an administrator again: %v, key served %v", codes, served)
		}
		if err := as.DeleteUser(name); err != nil {
			t.Fatal(err)
		}
		if codes, served := reach(used); codes != refuse || served {
			t.Errorf("a deleted owner's certificate token: %v, key served %v", codes, served)
		}
		if codes, _ := reach(idle); codes != refuse || lastUsed(name+"-idle") {
			t.Errorf("a deleted owner's unused token: %v, used %v; want 401 and not recorded", codes, lastUsed(name+"-idle"))
		}
	}

	for name, secret := range map[string]string{"steward": steward, "router": router} {
		if codes, served := reach(secret); codes != allow || !served {
			t.Errorf("%s's token after the others changed: %v, key served %v", name, codes, served)
		}
	}
}

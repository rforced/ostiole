package server

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

// The cookie of an account the command line deleted is refused, and the cookie
// of one that is still there is not.
func TestAPrincipalIsRefusedTheCookieOfADeletedAccount(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as}))
	t.Cleanup(srv.Close)
	gone := signedInAs(t, as, "root", auth.RoleAdmin)
	kept := signedInAs(t, as, "spare", auth.RoleAdmin)
	for _, c := range []*http.Cookie{gone, kept} {
		if resp, raw := doAs(t, srv, c, http.MethodGet, "/api/v1/status", nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("before the delete: %d %s", resp.StatusCode, raw)
		}
	}

	cli, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.DeleteUser("root"); err != nil {
		t.Fatal(err)
	}
	if resp, raw := doAs(t, srv, gone, http.MethodGet, "/api/v1/status", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("the deleted account's cookie: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := doAs(t, srv, kept, http.MethodGet, "/api/v1/status", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("the other account's cookie: %d %s", resp.StatusCode, raw)
	}
}

package cli

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
)

func runTokens(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := newTokensCmd(&globals{configDir: dir})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// A certificate token hands out private keys, so only an administrator may
// own one. Other tokens and router tokens are as they were.
func TestCertificateTokenNeedsAnAdministratorOwner(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	svc, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, role := range map[string]auth.Role{"keeper": auth.RoleAdmin, "reader": auth.RoleViewer, "editor": auth.RoleOperator} {
		if err := svc.CreateUser(name, "correct horse battery", role); err != nil {
			t.Fatal(err)
		}
	}

	for _, owner := range []string{"reader", "editor"} {
		if out, err := runTokens(t, dir, "create", owner+"-proxy", "--owner", owner, "--certificates", "web"); err == nil || !strings.Contains(err.Error(), "administrator") {
			t.Errorf("%s's certificate token: %v, %q; want an error saying an administrator", owner, err, out)
		}
	}
	for _, args := range [][]string{
		{"create", "keeper-proxy", "--owner", "keeper", "--certificates", "web"},
		{"create", "router-proxy", "--certificates", "web"},
		{"create", "reader-scrape", "--owner", "reader"},
	} {
		if out, err := runTokens(t, dir, args...); err != nil {
			t.Errorf("%v: %v %q", args, err, out)
		}
	}
	tk, err := auth.NewTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tok := range tk.List() {
		names = append(names, tok.Name)
	}
	if slices.Contains(names, "reader-proxy") || slices.Contains(names, "editor-proxy") || len(names) != 3 {
		t.Errorf("tokens made = %v, want the other three and neither reader-proxy nor editor-proxy", names)
	}
}

// The owner can change after the command starts and before the token is saved.
// The token is then refused, saying why, and none is saved, printed or
// recorded. The store does not change on cue, so the change runs in a swap of
// the shared create; this test is not parallel because it swaps a variable.
func TestTokenForAnOwnerThatChangedMeanwhileIsRefused(t *testing.T) {
	cases := []struct {
		name   string
		had    auth.Role
		args   []string
		change func(svc *auth.Service, tk *auth.Tokens) error
		want   error
		says   string
	}{
		{"deleted", auth.RoleViewer, []string{"create", "made", "--owner", "watcher"},
			func(svc *auth.Service, tk *auth.Tokens) error { return auth.DeleteAccount(svc, tk, "watcher") },
			auth.ErrNoSuchUser, `"watcher"`},
		{"renamed", auth.RoleViewer, []string{"create", "made", "--owner", "watcher"},
			func(svc *auth.Service, tk *auth.Tokens) error {
				return auth.RenameAccount(svc, tk, "watcher", "observer")
			},
			auth.ErrNoSuchUser, `"watcher"`},
		{"demoted", auth.RoleOperator, []string{"create", "made", "--owner", "watcher", "--role", "operator"},
			func(svc *auth.Service, _ *auth.Tokens) error { return svc.SetRole("watcher", auth.RoleViewer) },
			auth.ErrTokenAboveOwner, "owner's role"},
		{"no longer an administrator", auth.RoleAdmin, []string{"create", "made", "--owner", "watcher", "--certificates", "web"},
			func(svc *auth.Service, _ *auth.Tokens) error { return svc.SetRole("watcher", auth.RoleOperator) },
			auth.ErrCertificateOwner, "administrator"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			svc, err := auth.NewService(dir)
			if err != nil {
				t.Fatal(err)
			}
			for name, role := range map[string]auth.Role{"keeper": auth.RoleAdmin, "watcher": c.had} {
				if err := svc.CreateUser(name, "correct horse battery", role); err != nil {
					t.Fatal(err)
				}
			}
			was := createOwnedToken
			t.Cleanup(func() { createOwnedToken = was })
			var swapped bool
			createOwnedToken = func(svc *auth.Service, tk *auth.Tokens, name string, role auth.Role, ttl time.Duration, createdBy, owner string, limits auth.Limits) (auth.Token, string, error) {
				swapped = true
				if err := c.change(svc, tk); err != nil {
					t.Error(err)
				}
				return was(svc, tk, name, role, ttl, createdBy, owner, limits)
			}

			out, err := runTokens(t, dir, c.args...)
			if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%v, want %v saying %q", err, c.want, c.says)
			}
			if strings.Contains(out, auth.TokenPrefix) {
				t.Errorf("a secret was printed: %q", out)
			}
			if !swapped {
				t.Error("the command did not make the token through CreateOwnedToken")
			}
			tk, err := auth.NewTokens(dir)
			if err != nil {
				t.Fatal(err)
			}
			if list := tk.List(); len(list) != 0 {
				t.Errorf("tokens %+v, want none", list)
			}
			if events := eventsOf(t, dir); slices.ContainsFunc(events, func(e audit.Event) bool { return e.Action == audit.TokenCreate }) {
				t.Errorf("recorded %+v, want no token made", events)
			}
		})
	}
}

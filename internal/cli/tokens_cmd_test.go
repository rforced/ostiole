package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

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

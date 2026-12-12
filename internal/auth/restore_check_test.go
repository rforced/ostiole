package auth

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// restoreAccount is an account a backup could hold.
func restoreAccount(name string, role Role) User {
	return User{Username: name, Hash: "$argon2id$stub", Role: role}
}

// A set of accounts that would lock everyone out, or that holds an account the
// restore would misread, is refused with nothing written: not the accounts,
// not the tokens, not the sessions.
func TestRestoreRefusesAccountSetsItWouldMisread(t *testing.T) {
	var (
		noAdmin     = []User{restoreAccount("watcher", RoleViewer), restoreAccount("runner", RoleOperator)}
		unknownCase = []User{restoreAccount("alice", RoleAdmin), restoreAccount("watcher", "Viewer")}
		unknownRoot = []User{restoreAccount("alice", RoleAdmin), restoreAccount("watcher", "root")}
		duplicate   = []User{restoreAccount("alice", RoleAdmin), restoreAccount("alice", RoleViewer)}
		onlyUnknown = []User{restoreAccount("alice", "superuser")}
	)
	cases := []struct {
		name  string
		users []User
		want  error
	}{
		{"no administrator", noAdmin, ErrNoAdministrator},
		{"a role that differs in case", unknownCase, ErrUnknownRole},
		{"a role of root", unknownRoot, ErrUnknownRole},
		{"only an unknown role", onlyUnknown, ErrUnknownRole},
		{"a duplicate name", duplicate, errNamedTwice},
	}
	for _, c := range cases {
		for _, via := range []string{"Restore", "RestoreAccounts"} {
			t.Run(c.name+" through "+via, func(t *testing.T) {
				r := newRestoreRig(t)
				r.signIn(t, "alice")
				files := []string{UsersFile, TokensFile, SessionsFile}
				before := make(map[string][]byte)
				for _, f := range files {
					raw, err := os.ReadFile(filepath.Join(r.dir, f))
					if err != nil {
						t.Fatal(err)
					}
					before[f] = raw
				}

				var err error
				if via == "Restore" {
					err = r.daemon.Restore(c.users)
				} else {
					_, _, err = RestoreAccounts(r.daemon, r.tk, c.users)
				}

				if !errors.Is(err, c.want) {
					t.Fatalf("err = %v, want %v", err, c.want)
				}
				for _, f := range files {
					raw, rerr := os.ReadFile(filepath.Join(r.dir, f))
					if rerr != nil {
						t.Fatal(rerr)
					}
					if !bytes.Equal(raw, before[f]) {
						t.Errorf("%s changed:\nbefore %s\nafter  %s", f, before[f], raw)
					}
				}
				if !r.authenticates(r.router) {
					t.Error("the router token was revoked")
				}
			})
		}
	}
}

// An account with no role is an administrator, which is how a backup from
// before roles restores.
func TestRestoreTakesAnAccountWithNoRoleAsAdministrator(t *testing.T) {
	r := newRestoreRig(t)
	users := []User{restoreAccount("alice", ""), restoreAccount("watcher", RoleViewer)}

	if _, _, err := RestoreAccounts(r.daemon, r.tk, users); err != nil {
		t.Fatalf("restore: %v", err)
	}

	for _, u := range r.restart(t).Accounts() {
		if u.Username == "alice" && u.Role != RoleAdmin {
			t.Errorf("alice restored as %q, want admin", u.Role)
		}
	}
	if n := len(r.restart(t).Users()); n != 2 {
		t.Errorf("%d accounts restored, want 2", n)
	}
}

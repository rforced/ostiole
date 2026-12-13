package cli

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/auth"
	"ostiole/internal/backup"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

// limitedConfig is one interface whose management is limited to 203.0.113.7.
func limitedConfig(t *testing.T) *model.Config {
	t.Helper()
	in, gws := cloudLink()
	cfg, err := model.StarterSingle(model.SingleOptions{
		Interface: in, Gateways: gws, WebPort: 9443, ManagementSources: []string{"203.0.113.7"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// pathsRouter is a router with a fake firewall, as at the console of a box the
// links of cloudLinks belong to.
func pathsRouter(t *testing.T, dir string) (*globals, *nfttest.Fake) {
	t.Helper()
	linksWith(t, cloudLinks(), nil)
	procWith(t, loginAbove())
	g := &globals{configDir: dir}
	fake := &nfttest.Fake{}
	g.eng = engine.New(g.store(), fake, nil, slog.New(slog.DiscardHandler))
	return g, fake
}

func writeBackup(t *testing.T, cfg *model.Config, users []auth.User) string {
	t.Helper()
	a, err := backup.Create(cfg, backup.Options{Users: users})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "backup.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A hand edit to config.json is not what runs, so restore judges the backup
// against no configuration, as apply does.
func TestRestoreAfterAHandEditRefusesAListThatLeavesOutTheSSHClient(t *testing.T) {
	dir, _ := accountWithToken(t)
	g, fake := pathsRouter(t, dir)
	svc, err := auth.OpenAccounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.store().Save(singleWith(t, "203.0.113.9"), "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(singleWith(t, "203.0.113.7"), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, store.ConfigFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	file := writeBackup(t, singleWith(t, "203.0.113.7"), svc.Users())
	t.Setenv("SSH_CONNECTION", sshSession)

	out, err := runCmd(t, newRestoreCmd(g), file, "--apply", "--yes")

	if err == nil || !strings.Contains(err.Error(), "your SSH session comes from 203.0.113.9") {
		t.Fatalf("err = %v, want a refusal\n%s", err, out)
	}
	if len(fake.Applied()) != 0 {
		t.Errorf("a refused restore applied %d rulesets", len(fake.Applied()))
	}
}

func TestRestoreRefusesSourcesThatLeaveOutTheSSHClient(t *testing.T) {
	const refused = "your SSH session comes from 203.0.113.9, which the management sources of zone wan do not admit"
	for _, tc := range []struct {
		name    string
		env     string
		args    []string
		refused bool
	}{
		{"an address outside the list", sshSession, []string{"--apply", "--yes"}, true},
		{"an address outside the list, with accounts", sshSession, []string{"--apply", "--yes", "--with-users"}, true},
		{"an address inside the list", "203.0.113.7 50000 192.0.2.10 22", []string{"--apply", "--yes"}, false},
		{"the flag that goes on", sshSession, []string{"--apply", "--yes", "--allow-lockout"}, false},
		{"the console", "", []string{"--apply", "--yes"}, false},
		{"a report only", sshSession, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := accountWithToken(t)
			g, fake := pathsRouter(t, dir)
			svc, err := auth.OpenAccounts(dir)
			if err != nil {
				t.Fatal(err)
			}
			file := writeBackup(t, limitedConfig(t), svc.Users())
			was := epochOf(t, dir)
			t.Setenv("SSH_CONNECTION", tc.env)

			out, err := runCmd(t, newRestoreCmd(g), append([]string{file}, tc.args...)...)

			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), refused) ||
					!strings.Contains(err.Error(), "add 203.0.113.9 to the zone's management sources in the backup, or pass --allow-lockout") {
					t.Fatalf("err = %v\n%s", err, out)
				}
				if len(fake.Applied()) != 0 || g.store().Exists() {
					t.Errorf("a refused restore applied %d rulesets, configuration saved %v", len(fake.Applied()), g.store().Exists())
				}
				if now := epochOf(t, dir); now != was {
					t.Errorf("a refused restore replaced the accounts: epoch %q, was %q", now, was)
				}
				for _, e := range eventsOf(t, dir) {
					if strings.HasPrefix(e.Action, "accounts-restore") {
						t.Errorf("a refused restore recorded %s", e.Action)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("restore: %v\n%s", err, out)
			}
			if tc.args == nil {
				if !strings.Contains(out, "nothing changed; pass --apply") || len(fake.Applied()) != 0 {
					t.Errorf("a report changed something: %d rulesets\n%s", len(fake.Applied()), out)
				}
				return
			}
			if len(fake.Applied()) != 1 || !strings.Contains(out, "restored and committed") {
				t.Errorf("applied %d rulesets\n%s", len(fake.Applied()), out)
			}
		})
	}
}

// Removing what nothing uses leaves the lists as they are, so it goes on from
// any address, as an apply of the saved configuration does.
func TestUnusedRemoveLeavesTheListsAlone(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  string
		args []string
	}{
		{"an address outside the list", sshSession, []string{"--remove", "-y"}},
		{"an address inside the list", "203.0.113.7 50000 192.0.2.10 22", []string{"--remove", "-y"}},
		{"the console", "", []string{"--remove", "-y"}},
		{"a list only", sshSession, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := limitedConfig(t)
			cfg.Aliases = []model.Alias{{Name: "spare_hosts", Type: model.AliasHosts, Entries: []string{"203.0.113.0/24"}}}
			if _, err := store.New(dir).Save(cfg, "", store.Author{}); err != nil {
				t.Fatal(err)
			}
			g, fake := pathsRouter(t, dir)
			t.Setenv("SSH_CONNECTION", tc.env)

			out, err := runCmd(t, newUnusedCmd(g), tc.args...)
			if err != nil {
				t.Fatalf("unused: %v\n%s", err, out)
			}
			c, err := g.store().Load()
			if err != nil {
				t.Fatal(err)
			}
			if tc.args == nil {
				if len(fake.Applied()) != 0 || len(c.Aliases) != 1 {
					t.Errorf("a list changed something: %d rulesets, %d aliases", len(fake.Applied()), len(c.Aliases))
				}
				return
			}
			if len(fake.Applied()) != 1 || len(c.Aliases) != 0 || !strings.HasSuffix(out, "removed and committed\n") {
				t.Errorf("applied %d rulesets, %d aliases left\n%s", len(fake.Applied()), len(c.Aliases), out)
			}
		})
	}
}

// unused never changes a list, so it does not look for the SSH session and
// has no --allow-lockout.
func TestUnusedDoesNotLookForTheSSHSession(t *testing.T) {
	dir := t.TempDir()
	cfg := limitedConfig(t)
	cfg.Aliases = []model.Alias{{Name: "spare_hosts", Type: model.AliasHosts, Entries: []string{"203.0.113.0/24"}}}
	if _, err := store.New(dir).Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	g, fake := pathsRouter(t, dir)
	read := procWith(t, fakeProc{parent: map[int]int{os.Getpid(): 500, 500: 1}, conn: map[int]string{500: sshSession}, pty: true})
	t.Setenv("SSH_CONNECTION", "")
	if out, err := runCmd(t, newUnusedCmd(g), "--remove", "-y"); err != nil || len(fake.Applied()) != 1 {
		t.Fatalf("unused: %v, %d rulesets applied\n%s", err, len(fake.Applied()), out)
	}
	if len(*read) != 0 {
		t.Errorf("read the environment of %v", *read)
	}
	if newUnusedCmd(g).Flags().Lookup("allow-lockout") != nil {
		t.Error("unused still has --allow-lockout")
	}
}

// A backup that holds the lists the router already runs is not refused from
// an address those lists leave out, and one that changes them is.
func TestRestoreIsJudgedAgainstWhatTheRouterRuns(t *testing.T) {
	for _, tc := range []struct {
		name    string
		saved   []string
		backup  []string
		refused bool
	}{
		{"the same lists", []string{"203.0.113.7"}, []string{"203.0.113.7"}, false},
		{"a list that drops the address", []string{"203.0.113.9"}, []string{"203.0.113.7"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			saved := limitedConfig(t)
			saved.Zones[0].AntiLockout.Sources = tc.saved
			if _, err := store.New(dir).Save(saved, "", store.Author{}); err != nil {
				t.Fatal(err)
			}
			g, fake := pathsRouter(t, dir)
			next := limitedConfig(t)
			next.Zones[0].AntiLockout.Sources = tc.backup
			file := writeBackup(t, next, nil)
			t.Setenv("SSH_CONNECTION", sshSession)

			out, err := runCmd(t, newRestoreCmd(g), file, "--apply", "--yes")
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "your SSH session comes from 203.0.113.9") || len(fake.Applied()) != 0 {
					t.Fatalf("err = %v, %d rulesets\n%s", err, len(fake.Applied()), out)
				}
				return
			}
			if err != nil || len(fake.Applied()) != 1 {
				t.Fatalf("restore: %v, %d rulesets\n%s", err, len(fake.Applied()), out)
			}
		})
	}
}

// A restore from a shell that cannot name its session goes on when the backup
// holds the lists the router runs, and is refused when it changes them.
func TestRestoreFromAnUnsureSession(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backup  []string
		refused bool
	}{
		{"the same lists", []string{"203.0.113.7"}, false},
		{"a list that changes", []string{"203.0.113.8"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := store.New(dir).Save(limitedConfig(t), "", store.Author{}); err != nil {
				t.Fatal(err)
			}
			g, fake := pathsRouter(t, dir)
			procWith(t, fakeProc{parent: map[int]int{os.Getpid(): 500, 500: 1}, pty: true})
			next := limitedConfig(t)
			next.Zones[0].AntiLockout.Sources = tc.backup
			file := writeBackup(t, next, nil)

			out, err := runCmd(t, newRestoreCmd(g), file, "--apply", "--yes")
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "this shell cannot tell where your SSH session comes from") || len(fake.Applied()) != 0 {
					t.Fatalf("err = %v, %d rulesets\n%s", err, len(fake.Applied()), out)
				}
				return
			}
			if err != nil || len(fake.Applied()) != 1 {
				t.Fatalf("restore: %v, %d rulesets\n%s", err, len(fake.Applied()), out)
			}
		})
	}
}

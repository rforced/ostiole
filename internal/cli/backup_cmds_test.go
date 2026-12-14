package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/backup"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/nft/nfttest"
)

// accountsBackup is a backup that carries the accounts of dir.
func accountsBackup(t *testing.T, dir string) string {
	t.Helper()
	svc, err := auth.OpenAccounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	a, err := backup.Create(cfg, backup.Options{Users: svc.Users()})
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

// backupOfUsers is a backup that carries exactly these accounts.
func backupOfUsers(t *testing.T, users []auth.User) string {
	t.Helper()
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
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

// restoreSetup is a router that holds accounts, and a backup that carries them.
func restoreSetup(t *testing.T) (g *globals, backupFile string) {
	t.Helper()
	dir, _ := accountWithToken(t)
	file := accountsBackup(t, dir)
	g = aiRouter(t)
	g.configDir = dir
	g.eng = engine.New(g.store(), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	return g, file
}

// runRestoreWithUsers runs the restore of accounts with a fake firewall.
func runRestoreWithUsers(t *testing.T, g *globals, file string) (out string, err error) {
	t.Helper()
	return runCmd(t, newRestoreCmd(g), file, "--apply", "--yes", "--with-users")
}

// restoreWithUsers runs the restore of accounts in a router that already holds
// them.
func restoreWithUsers(t *testing.T) (g *globals, out string, err error) {
	t.Helper()
	g, file := restoreSetup(t)
	out, err = runRestoreWithUsers(t, g, file)
	return g, out, err
}

// A restore of the accounts is recorded with how many came back and how many
// owned tokens went, and says only what is true.
func TestRestoreWithUsersIsRecordedWithBothCounts(t *testing.T) {
	g, out, err := restoreWithUsers(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "restored 2 account(s) and revoked 1 owned token(s); everyone must sign in again") {
		t.Errorf("output %q", out)
	}
	var got []audit.Event
	for _, e := range eventsOf(t, g.configDir) {
		if e.Action == audit.AccountsRestore || e.Action == audit.AccountsRestoreFailed {
			got = append(got, e)
		}
	}
	if len(got) != 1 || got[0].Action != audit.AccountsRestore || got[0].Detail != audit.RestoreDetail(2, 1) {
		t.Fatalf("recorded %+v, want one %s with %q", got, audit.AccountsRestore, audit.RestoreDetail(2, 1))
	}
	if got[0].By.Kind != audit.Shell {
		t.Errorf("by %+v, want the shell", got[0].By)
	}
	tokens, err := auth.NewTokens(g.configDir)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(tokens.ListOwned("watcher")); n != 0 {
		t.Errorf("%d owned tokens left", n)
	}
}

// A backup whose accounts include no administrator is refused whole: the
// command fails, nothing is recorded, and the accounts stay as they were.
func TestRestoreWithUsersRefusesABackupWithNoAdministrator(t *testing.T) {
	g, _ := restoreSetup(t)
	var viewers []auth.User
	svc, err := auth.OpenAccounts(g.configDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range svc.Users() {
		if u.RoleOf() == auth.RoleViewer {
			viewers = append(viewers, u)
		}
	}
	if len(viewers) != 1 {
		t.Fatalf("%d viewers in the setup, want 1", len(viewers))
	}
	file := backupOfUsers(t, viewers)
	usersBefore, err := os.ReadFile(filepath.Join(g.configDir, auth.UsersFile))
	if err != nil {
		t.Fatal(err)
	}
	eventsBefore := len(eventsOf(t, g.configDir))
	_, sumBefore, errBefore := g.store().LoadSum()

	out, err := runRestoreWithUsers(t, g, file)

	if !errors.Is(err, auth.ErrNoAdministrator) {
		t.Fatalf("%v\n%s, want an error that is ErrNoAdministrator", err, out)
	}
	if _, sumAfter, errAfter := g.store().LoadSum(); sumAfter != sumBefore || !errors.Is(errAfter, errBefore) {
		t.Errorf("stored configuration changed: sum %q -> %q, err %v -> %v", sumBefore, sumAfter, errBefore, errAfter)
	}
	if got, err := os.ReadFile(filepath.Join(g.configDir, auth.UsersFile)); err != nil || string(got) != string(usersBefore) {
		t.Errorf("users.json changed or unreadable (%v):\n%s", err, got)
	}
	if n := len(eventsOf(t, g.configDir)); n != eventsBefore {
		t.Errorf("%d events recorded, want %d", n, eventsBefore)
	}
}

// A restore that failed and could not put the tokens back is recorded as that,
// never as done, and the error says what is left. Not parallel: it swaps a
// variable.
func TestRestoreThatCouldNotBeUndoneIsRecordedAsFailed(t *testing.T) {
	was := restoreAccounts
	t.Cleanup(func() { restoreAccounts = was })
	restoreAccounts = func(*auth.Service, *auth.Tokens, []auth.User) (int, error, error) {
		return 3, nil, errors.Join(errors.New("rename /secret/dir/users.json: file exists"), fmt.Errorf("%w: rename /secret/dir/tokens.json: file exists", auth.ErrUndoFailed))
	}

	g, out, err := restoreWithUsers(t)

	if !errors.Is(err, auth.ErrUndoFailed) {
		t.Fatalf("%v\n%s, want an error that is ErrUndoFailed", err, out)
	}
	for _, want := range []string{"the configuration was committed, but the accounts were not restored", "the accounts are unchanged", "3 owned token(s) are revoked"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error %q lacks %q", err, want)
		}
	}
	var got []audit.Event
	for _, e := range eventsOf(t, g.configDir) {
		if strings.HasPrefix(e.Action, "accounts-restore") {
			got = append(got, e)
		}
	}
	if len(got) != 1 || got[0].Action != audit.AccountsRestoreFailed || got[0].Detail != audit.RestoreFailedDetail(3) {
		t.Fatalf("recorded %+v, want one %s with %q", got, audit.AccountsRestoreFailed, audit.RestoreFailedDetail(3))
	}
	if s := got[0].Sentence(); strings.Contains(s, "Restored") {
		t.Errorf("the entry reads as done: %q", s)
	}
}

// When the saved sessions could not be ended the restore stands, and the
// operator is told to remove the file instead of being told everyone signs in
// again. The file is a directory with something in it, so neither the write
// nor the removal can work, as root too.
func TestRestoreWithSessionsThatCouldNotBeEndedWarns(t *testing.T) {
	g, file := restoreSetup(t)
	sessions := filepath.Join(g.configDir, auth.SessionsFile)
	if err := os.RemoveAll(sessions); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sessions, "in"), 0o700); err != nil {
		t.Fatal(err)
	}
	was := epochOf(t, g.configDir)

	out, err := runRestoreWithUsers(t, g, file)

	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, "everyone must sign in again") {
		t.Errorf("the output says the sessions ended: %q", out)
	}
	for _, want := range []string{"restored 2 account(s) and revoked 1 owned token(s)", "warning", "directory not empty", sessions, "before the daemon starts"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output %q lacks %q", out, want)
		}
	}
	var got []audit.Event
	for _, e := range eventsOf(t, g.configDir) {
		if strings.HasPrefix(e.Action, "accounts-restore") {
			got = append(got, e)
		}
	}
	if len(got) != 1 || got[0].Action != audit.AccountsRestore || got[0].Detail != audit.RestoreDetail(2, 1) {
		t.Errorf("recorded %+v, want one %s with %q", got, audit.AccountsRestore, audit.RestoreDetail(2, 1))
	}
	if now := epochOf(t, g.configDir); now == "" || now == was {
		t.Errorf("the users file's epoch is %q, was %q; want a restore's new one", now, was)
	}
	tokens, err := auth.NewTokens(g.configDir)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(tokens.ListOwned("watcher")); n != 0 {
		t.Errorf("%d owned tokens left", n)
	}
}

// epochOf is the epoch marker users.json holds in dir.
func epochOf(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, auth.UsersFile))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Epoch string `json:"epoch"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Epoch
}

func TestRestorePreviewPrintsBlankedPaths(t *testing.T) {
	g := aiRouter(t)
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.Zones = append(cfg.Zones, model.Zone{Name: "vpn"})
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name:      "wg0",
		Zone:      "vpn",
		Enabled:   true,
		IPv4:      model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.2/24"},
		IPv6:      model.IPv6{Mode: model.AddrNone},
		WireGuard: &model.WireGuard{PrivateKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}, // gitleaks:allow
	})
	cfg.Crons = []model.Cron{{
		ID:       "notify",
		Enabled:  true,
		Schedule: "@hourly",
		Kind:     model.CronCommand,
		Command:  "/usr/bin/curl",
		Args:     []string{"-H", "Authorization: Bearer hunter2", "https://example.com"},
	}}
	a, err := backup.Create(cfg, backup.Options{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "redacted.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := runCmd(t, newRestoreCmd(g), file)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"secrets were left out of this backup; fill these in again before you apply:",
		"  interfaces[wg0].wireguard.privateKey",
		"  crons[notify].enabled",
		"  crons[notify].args[1]",
		"cron jobs that need them are turned off until you turn them back on",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	// Without a cron turned off, the list prints and the cron line does not.
	cfg.Crons = nil
	keyOnly, err := backup.Create(cfg, backup.Options{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	keyRaw, err := keyOnly.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "redacted-key.json")
	if err := os.WriteFile(keyFile, keyRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runCmd(t, newRestoreCmd(g), keyFile)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "  interfaces[wg0].wireguard.privateKey") || strings.Contains(out, "cron jobs that need them") {
		t.Errorf("output with no cron turned off:\n%s", out)
	}

	// A redacted backup with no blanked list keeps the older notice.
	plainCfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	plain, err := backup.Create(plainCfg, backup.Options{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	plainRaw, err := plain.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	plainFile := filepath.Join(t.TempDir(), "redacted-empty.json")
	if err := os.WriteFile(plainFile, plainRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runCmd(t, newRestoreCmd(g), plainFile)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "secrets were left out of this backup; validation names each one it needs") {
		t.Errorf("output lacks fallback line:\n%s", out)
	}
	if strings.Contains(out, "fill these in again") {
		t.Errorf("output unexpectedly printed blanked header:\n%s", out)
	}
}

func TestRestorePreviewStripsControlCharacters(t *testing.T) {
	g := aiRouter(t)
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.Aliases = []model.Alias{{
		Name:    "bad\x1b[31m\u202ealias",
		Type:    model.AliasHosts,
		Entries: []string{"192.0.2.10"},
	}}
	a, err := backup.Create(cfg, backup.Options{
		Hostname: "gw\x1b[2J\u202e",
		Ostiole:  "v1\x1b[31m",
		Note:     "hi\x1b[1m\u202enote",
		Redact:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "escape.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := runCmd(t, newRestoreCmd(g), file)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("output kept control or format runes: %q", out)
	}
	for _, want := range []string{
		"backup of gw[2J taken ",
		" by ostiole v1[31m",
		"note: hi[1mnote",
		"aliases[bad[31malias]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestRestoreErrorStripsControlCharacters(t *testing.T) {
	g := aiRouter(t)
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.DNSProviders = []model.DNSProvider{{ID: "p", Kind: "cloudflare", Settings: map[string]string{"\x1b[31mBOOM": "x"}}}
	a, err := backup.Create(cfg, backup.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = runCmd(t, newRestoreCmd(g), file)
	if err == nil {
		t.Fatal("restore accepted an invalid backup")
	}
	if !strings.Contains(err.Error(), "BOOM") || strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("error = %q, want the key without its escape", err)
	}
}

func TestRestoreApplyErrorStripsControlCharacters(t *testing.T) {
	g := aiRouter(t)
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.DNSProviders = []model.DNSProvider{{ID: "p", Kind: "cloudflare", Settings: map[string]string{"token": "x", "\x1b[31mBOOM": "x"}}}
	a, err := backup.Create(cfg, backup.Options{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "redacted-invalid.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = runCmd(t, newRestoreCmd(g), file, "--apply", "--yes")
	if err == nil {
		t.Fatal("restore applied an invalid backup")
	}
	if !strings.Contains(err.Error(), "BOOM") || strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("error = %q, want the key without its escape", err)
	}
}

// A restore whose apply fails or whose confirmation window lapses leaves the
// accounts, their owned tokens and the audit log alone. Not parallel: it swaps
// package variables and stdin.
func TestRestoreWithUsersLeavesAccountsAloneWhenApplyDoesNotStick(t *testing.T) {
	checkUnchanged := func(t *testing.T, g *globals, epochBefore string, eventsBefore int, called bool) {
		t.Helper()
		if called {
			t.Error("restoreAccounts ran even though the configuration did not stick")
		}
		if now := epochOf(t, g.configDir); now != epochBefore {
			t.Errorf("epoch changed to %q, was %q", now, epochBefore)
		}
		tokens, err := auth.NewTokens(g.configDir)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(tokens.ListOwned("watcher")); n != 1 {
			t.Errorf("%d owned tokens left, want 1", n)
		}
		if n := len(eventsOf(t, g.configDir)); n != eventsBefore {
			t.Errorf("%d events recorded, want %d", n, eventsBefore)
		}
	}

	t.Run("apply fails", func(t *testing.T) {
		g, file := restoreSetup(t)
		g.eng = engine.New(g.store(), &nfttest.Fake{ApplyErr: errors.New("nft refused")}, nil, slog.New(slog.DiscardHandler))
		called := false
		was := restoreAccounts
		t.Cleanup(func() { restoreAccounts = was })
		restoreAccounts = func(as *auth.Service, tk *auth.Tokens, users []auth.User) (int, error, error) {
			called = true
			return was(as, tk, users)
		}
		epochBefore := epochOf(t, g.configDir)
		eventsBefore := len(eventsOf(t, g.configDir))

		out, err := runRestoreWithUsers(t, g, file)

		if err == nil || !strings.Contains(err.Error(), "nft refused") {
			t.Fatalf("err = %v\n%s, want the apply error", err, out)
		}
		checkUnchanged(t, g, epochBefore, eventsBefore, called)
	})

	t.Run("confirmation not given", func(t *testing.T) {
		g, file := restoreSetup(t)
		called := false
		was := restoreAccounts
		t.Cleanup(func() { restoreAccounts = was })
		restoreAccounts = func(as *auth.Service, tk *auth.Tokens, users []auth.User) (int, error, error) {
			called = true
			return was(as, tk, users)
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		oldStdin := os.Stdin
		os.Stdin = r
		oldTerm := stdinIsTerminal
		stdinIsTerminal = func() bool { return true }
		t.Cleanup(func() {
			stdinIsTerminal = oldTerm
			os.Stdin = oldStdin
			_ = w.Close()
			_ = r.Close()
		})
		epochBefore := epochOf(t, g.configDir)
		eventsBefore := len(eventsOf(t, g.configDir))

		out, err := runCmd(t, newRestoreCmd(g), file, "--apply", "--with-users", "--confirm-timeout", "50ms")

		if err == nil || !strings.Contains(err.Error(), "not confirmed in time") {
			t.Fatalf("err = %v\n%s, want the unconfirmed revert error", err, out)
		}
		checkUnchanged(t, g, epochBefore, eventsBefore, called)
	})
}

// Pressing Enter in the confirmation window commits the configuration and then
// restores the accounts. Not parallel: it swaps stdinIsTerminal and stdin.
func TestRestoreWithUsersConfirmsAndRestoresAccounts(t *testing.T) {
	g, file := restoreSetup(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = r
	oldTerm := stdinIsTerminal
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() {
		stdinIsTerminal = oldTerm
		os.Stdin = oldStdin
		_ = w.Close()
		_ = r.Close()
	})
	epochBefore := epochOf(t, g.configDir)

	out, err := runCmd(t, newRestoreCmd(g), file, "--apply", "--with-users", "--confirm-timeout", "5s")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"confirmed and committed",
		"restored 2 account(s) and revoked 1 owned token(s); everyone must sign in again",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "confirmed and committed") > strings.Index(out, "restored 2 account(s)") {
		t.Errorf("accounts were restored before confirmation:\n%s", out)
	}
	if now := epochOf(t, g.configDir); now == "" || now == epochBefore {
		t.Errorf("epoch = %q, was %q; want a new epoch", now, epochBefore)
	}
	tokens, err := auth.NewTokens(g.configDir)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(tokens.ListOwned("watcher")); n != 0 {
		t.Errorf("%d owned tokens left, want 0", n)
	}
}

func TestAISummaryLineCoversBothSwitches(t *testing.T) {
	t.Parallel()
	base := backup.AISummary{Host: "api.example.com", Model: "acme/model-a", KeySet: true}
	for _, tc := range []struct {
		name string
		s    backup.AISummary
		want string
	}{
		{
			"neither switch, on",
			backup.AISummary{Enabled: true, Host: base.Host, Model: base.Model, KeySet: true},
			"AI assistant settings: on, acme/model-a at api.example.com, with a key",
		},
		{
			"report alone, on",
			backup.AISummary{Enabled: true, Report: true, Host: base.Host, Model: base.Model, KeySet: true},
			"AI assistant settings: on, acme/model-a at api.example.com, with a key, status report summaries on",
		},
		{
			"report alone, off",
			backup.AISummary{Enabled: false, Report: true, Host: base.Host, Model: base.Model, KeySet: true},
			"AI assistant settings: off, acme/model-a at api.example.com, with a key, status report summaries on, effective only while the assistant is on",
		},
		{
			"sendLogs alone, on",
			backup.AISummary{Enabled: true, SendLogs: true, Host: base.Host, Model: base.Model, KeySet: true},
			"AI assistant settings: on, acme/model-a at api.example.com, with a key, firewall log lines on",
		},
		{
			"sendLogs alone, off",
			backup.AISummary{Enabled: false, SendLogs: true, Host: base.Host, Model: base.Model, KeySet: true},
			"AI assistant settings: off, acme/model-a at api.example.com, with a key, firewall log lines on, effective only while the assistant is on",
		},
		{
			"both switches, on",
			backup.AISummary{Enabled: true, Report: true, SendLogs: true, Host: base.Host, Model: base.Model, KeySet: true},
			"AI assistant settings: on, acme/model-a at api.example.com, with a key, status report summaries and firewall log lines on",
		},
		{
			"both switches, off",
			backup.AISummary{Enabled: false, Report: true, SendLogs: true, Host: base.Host, Model: base.Model, KeySet: true},
			"AI assistant settings: off, acme/model-a at api.example.com, with a key, status report summaries and firewall log lines on, effective only while the assistant is on",
		},
	} {
		if got := aiSummaryLine(&tc.s); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestRestoreWithAICarriesSendLogs(t *testing.T) {
	t.Parallel()
	g := aiRouter(t)
	g.eng = engine.New(g.store(), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	a, err := backup.Create(cfg, backup.Options{
		AI: &backup.AISettings{
			Enabled:  true,
			SendLogs: true,
			Endpoint: "https://api.example.com/v1",
			Model:    "acme/model-a",
			Mode:     "schema",
			Key:      "sk-test-key",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "ai-logs.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	preview, err := runCmd(t, newRestoreCmd(g), file)
	if err != nil {
		t.Fatalf("preview: %v\n%s", err, preview)
	}
	if !strings.Contains(preview, "firewall log lines on") {
		t.Errorf("preview lacks log switch:\n%s", preview)
	}

	out, err := runCmd(t, newRestoreCmd(g), file, "--apply", "--yes", "--with-ai")
	if err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	got := g.aiStore().Get()
	if !got.Enabled || got.Report || !got.SendLogs {
		t.Errorf("restored settings = %+v, want enabled and sendLogs only", got)
	}
	var found bool
	for _, e := range eventsOf(t, g.configDir) {
		if e.Action == audit.AISettings && strings.Contains(e.Detail, "restored from a backup, on, log lines on,") {
			found = true
		}
	}
	if !found {
		t.Errorf("audit log lacks restored log lines detail: %+v", eventsOf(t, g.configDir))
	}
}

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/audit"
	"ostiole/internal/engine"
	"ostiole/internal/nft/nfttest"
)

func aiAuditEvents(t *testing.T, dir string) []audit.Event {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, audit.FileName))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var e audit.Event
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		if e.Action == audit.AISettings {
			out = append(out, e)
		}
	}
	return out
}

// A restore of the settings is logged like the web's, without the key; a
// restore that leaves them alone logs nothing of them.
func TestRestoreWithAIIsAudited(t *testing.T) {
	t.Parallel()
	file := aiBackupFile(t, `{"enabled":true,"model":"example-org/model-1","key":"`+aiTestKey+`"}`)
	g := aiRouter(t)
	g.eng = engine.New(g.store(), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))

	if _, err := runCmd(t, newRestoreCmd(g), file, "--apply", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := aiAuditEvents(t, g.configDir); len(got) != 0 {
		t.Fatalf("a restore without --with-ai logged %+v", got)
	}
	if _, err := runCmd(t, newRestoreCmd(g), file, "--apply", "--yes", "--with-ai"); err != nil {
		t.Fatal(err)
	}
	got := aiAuditEvents(t, g.configDir)
	if len(got) != 1 {
		t.Fatalf("events = %+v, want one", got)
	}
	if want := "restored from a backup, on, model example-org/model-1, key set"; got[0].Detail != want || got[0].By.Kind != audit.Shell {
		t.Errorf("event = %+v, want detail %q", got[0], want)
	}
	raw, err := os.ReadFile(filepath.Join(g.configDir, audit.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(aiTestKey)) {
		t.Error("the key is in the audit log")
	}
}

// The settings are written only once the restore has gone through: not when
// it cannot ask for confirmation, and not when the configuration is refused.
func TestRestoreWithAIWritesNothingUntilTheRestoreSucceeds(t *testing.T) {
	t.Parallel()
	file := aiBackupFile(t, `{"enabled":true,"model":"example-org/model-1","key":"`+aiTestKey+`"}`)
	settings := func(g *globals) string { return filepath.Join(g.configDir, "ai.json") }
	quiet := func(t *testing.T, g *globals) {
		t.Helper()
		if _, err := os.Stat(settings(g)); err == nil {
			t.Error("the settings were written")
		}
		if got := aiAuditEvents(t, g.configDir); len(got) != 0 {
			t.Errorf("an AI settings event was logged: %+v", got)
		}
	}

	g := aiRouter(t)
	g.eng = engine.New(g.store(), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	out, err := runCmd(t, newRestoreCmd(g), file, "--apply", "--with-ai")
	if err == nil || !strings.Contains(err.Error(), "confirmation needs an interactive terminal") {
		t.Fatalf("without a terminal and without --yes: %v\n%s", err, out)
	}
	quiet(t, g)

	g = aiRouter(t)
	g.eng = engine.New(g.store(), &nfttest.Fake{ApplyErr: errors.New("nft refused")}, nil, slog.New(slog.DiscardHandler))
	if out, err = runCmd(t, newRestoreCmd(g), file, "--apply", "--yes", "--with-ai"); err == nil {
		t.Fatalf("an apply that failed succeeded:\n%s", out)
	}
	quiet(t, g)

	g = aiRouter(t)
	g.eng = engine.New(g.store(), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	if out, err = runCmd(t, newRestoreCmd(g), file, "--apply", "--yes", "--with-ai"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := g.aiStore().Get(); !got.Enabled || got.Key != aiTestKey {
		t.Errorf("settings = %+v after a restore that went through", got)
	}
	if got := aiAuditEvents(t, g.configDir); len(got) != 1 {
		t.Errorf("events = %+v, want one", got)
	}
}

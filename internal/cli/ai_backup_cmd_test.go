package cli

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
	"ostiole/internal/backup"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

const aiTestEndpoint = "https://api.example.com/v1"

// aiSection is an archived assistant section that is on.
const aiSection = `{"enabled":true,"endpoint":"` + aiTestEndpoint + `","model":"example-org/model-1","mode":"schema","key":"` + aiTestKey + `"}`

func aiRouter(t *testing.T) *globals {
	t.Helper()
	dir := t.TempDir()
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	if _, err := store.New(dir).Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	return &globals{configDir: dir}
}

func runCmd(t *testing.T, cmd *cobra.Command, args ...string) (string, error) {
	t.Helper()
	cmd.SetArgs(args)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	return out.String(), err
}

func TestBackupCarriesTheAISettings(t *testing.T) {
	t.Parallel()
	g := aiRouter(t)
	file := filepath.Join(t.TempDir(), "backup.json")
	if _, err := runCmd(t, newBackupCmd(g), "-o", file); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(file); strings.Contains(string(raw), `"assistant"`) {
		t.Error("a router that never used the assistant writes an assistant section")
	}

	if err := g.aiStore().Set(ai.Settings{Enabled: true, Endpoint: aiTestEndpoint, Model: "example-org/model-1", Mode: endpoint.ModeObject, Key: aiTestKey}); err != nil {
		t.Fatal(err)
	}
	if _, err := runCmd(t, newBackupCmd(g), "-o", file); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	a, err := backup.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if a.AI == nil || !a.AI.Enabled || a.AI.Endpoint != aiTestEndpoint || a.AI.Model != "example-org/model-1" || a.AI.Mode != endpoint.ModeObject || a.AI.Key != aiTestKey {
		t.Errorf("AI = %+v", a.AI)
	}

	redacted := filepath.Join(t.TempDir(), "redacted.json")
	if _, err := runCmd(t, newBackupCmd(g), "--redact", "-o", redacted); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(redacted)
	if strings.Contains(string(raw), aiTestKey) || strings.Contains(string(raw), `"assistant"`) {
		t.Error("a redacted backup carries the assistant's settings")
	}
}

func aiBackupFile(t *testing.T, section string) string {
	t.Helper()
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	a, err := backup.Create(cfg, backup.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if section != "" {
		var file map[string]json.RawMessage
		if err := json.Unmarshal(raw, &file); err != nil {
			t.Fatal(err)
		}
		file["assistant"] = json.RawMessage(section)
		if raw, err = json.Marshal(file); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "backup.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRestoreWithAIWritesTheSettingsOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	file := aiBackupFile(t, aiSection)
	g := aiRouter(t)
	fake := &nfttest.Fake{}
	g.eng = engine.New(g.store(), fake, nil, slog.New(slog.DiscardHandler))
	settings := filepath.Join(g.configDir, "ai.json")

	out, err := runCmd(t, newRestoreCmd(g), file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "AI assistant settings: on, example-org/model-1 at api.example.com, with a key\n") || strings.Contains(out, aiTestKey) {
		t.Errorf("the report was\n%s", out)
	}
	if _, err := os.Stat(settings); err == nil {
		t.Error("a report wrote the settings")
	}

	out, err = runCmd(t, newRestoreCmd(g), file, "--apply", "--yes")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "were left alone; pass --with-ai") || strings.Contains(out, aiTestKey) {
		t.Errorf("the restore said\n%s", out)
	}
	if _, err := os.Stat(settings); err == nil {
		t.Error("a restore without --with-ai wrote the settings")
	}

	out, err = runCmd(t, newRestoreCmd(g), file, "--apply", "--yes", "--with-ai")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "restored the AI assistant settings; no call was made to the endpoint") || strings.Contains(out, aiTestKey) {
		t.Errorf("the restore said\n%s", out)
	}
	got := g.aiStore().Get()
	if !got.Enabled || got.Endpoint != aiTestEndpoint || got.Model != "example-org/model-1" || got.Mode != endpoint.ModeSchema || got.Key != aiTestKey {
		t.Errorf("settings = %+v", got)
	}
	info, err := os.Stat(settings)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the settings file: %v, %v", info, err)
	}
}

func TestRestoreWithAIRefusesWhatItCannotRestoreBeforeChangingAnything(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		section string
		want    string
	}{
		"no section":             {``, "this backup holds no AI assistant settings"},
		"an empty section":       {`{}`, "the AI assistant settings in this backup cannot be read"},
		"an unreadable one":      {`[]`, "the AI assistant settings in this backup cannot be read"},
		"a bad model":            {`{"endpoint":"` + aiTestEndpoint + `","model":"not a model"}`, "the AI assistant settings in this backup cannot be read"},
		"a key and no endpoint":  {`{"model":"example-org/model-1","key":"k"}`, "the AI assistant settings in this backup cannot be read"},
		"an endpoint not normal": {`{"endpoint":"HTTPS://API.example.com/v1/"}`, "the AI assistant settings in this backup cannot be read"},
		"on without a mode":      {`{"enabled":true,"endpoint":"` + aiTestEndpoint + `","model":"example-org/model-1"}`, "the AI assistant settings in this backup cannot be read"},
	} {
		g := aiRouter(t)
		fake := &nfttest.Fake{}
		g.eng = engine.New(g.store(), fake, nil, slog.New(slog.DiscardHandler))
		out, err := runCmd(t, newRestoreCmd(g), aiBackupFile(t, tc.section), "--apply", "--yes", "--with-ai")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v\n%s", name, err, out)
		}
		if len(fake.Applied()) != 0 {
			t.Errorf("%s: the configuration was applied", name)
		}
		if _, err := os.Stat(filepath.Join(g.configDir, "ai.json")); err == nil {
			t.Errorf("%s: the settings were written", name)
		}
	}
}

func TestRestoreReportsABadAISectionWithoutFailing(t *testing.T) {
	t.Parallel()
	g := aiRouter(t)
	out, err := runCmd(t, newRestoreCmd(g), aiBackupFile(t, `{"enabled":"yes"}`))
	if err != nil || !strings.Contains(out, "the AI assistant settings in this backup cannot be read") {
		t.Errorf("err = %v\n%s", err, out)
	}
}

// The summary says it in the words of the restore preview in the web.
func TestAISummaryLineWords(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   *backup.AISummary
		want string
	}{
		{nil, ""},
		{&backup.AISummary{Invalid: true}, "the AI assistant settings in this backup cannot be read"},
		{&backup.AISummary{Enabled: true, Model: "example-org/model-1", Host: "api.example.com", KeySet: true}, "AI assistant settings: on, example-org/model-1 at api.example.com, with a key"},
		{&backup.AISummary{Model: "example-org/model-1", Host: "api.example.com"}, "AI assistant settings: off, example-org/model-1 at api.example.com, without a key"},
		{&backup.AISummary{Host: "api.example.com"}, "AI assistant settings: off, api.example.com, without a key"},
		{&backup.AISummary{Model: "example-org/model-1"}, "AI assistant settings: off, example-org/model-1, without a key"},
		{&backup.AISummary{}, "AI assistant settings: off, without a key"},
		{&backup.AISummary{Enabled: true, Report: true, Model: "example-org/model-1", Host: "api.example.com", KeySet: true}, "AI assistant settings: on, example-org/model-1 at api.example.com, with a key, status report summaries on"},
		{&backup.AISummary{Report: true, Host: "api.example.com"}, "AI assistant settings: off, api.example.com, without a key, status report summaries on, effective only while the assistant is on"},
	} {
		if got := aiSummaryLine(tc.in); got != tc.want {
			t.Errorf("%+v = %q, want %q", tc.in, got, tc.want)
		}
	}
}

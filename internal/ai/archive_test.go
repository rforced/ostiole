package ai

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/backup"
)

func TestStoreNeverUsedHasNoArchiveSection(t *testing.T) {
	t.Parallel()
	if NewStore(t.TempDir()).Archive() != nil {
		t.Error("a router that never used the feature has an archive section")
	}
}

func TestStoreSeesAnotherWritersArchive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	daemon, cli := NewStore(dir), NewStore(dir)
	if err := daemon.Set(Settings{Endpoint: testEndpoint, Key: testKey}); err != nil {
		t.Fatal(err)
	}
	other := ready()
	other.Key = "restored-key-value"
	if err := cli.Set(other); err != nil {
		t.Fatal(err)
	}
	if got := daemon.Archive(); got == nil || got.Key != "restored-key-value" {
		t.Errorf("Archive = %+v", got)
	}
}

func TestStoreArchive(t *testing.T) {
	t.Parallel()
	s := NewStore(t.TempDir())
	if s.Archive() != nil {
		t.Error("nothing saved is no section")
	}
	if err := s.Set(Settings{Endpoint: testEndpoint}); err != nil {
		t.Fatal(err)
	}
	if got := s.Archive(); got == nil || got.Endpoint != testEndpoint || got.Enabled || got.Key != "" {
		t.Errorf("an endpoint alone: %+v", got)
	}
	if err := s.Set(ready()); err != nil {
		t.Fatal(err)
	}
	want := backup.AISettings{Enabled: true, Endpoint: testEndpoint, Model: testModel, Mode: endpoint.ModeSchema, Key: testKey}
	if got := s.Archive(); got == nil || *got != want {
		t.Errorf("on: %+v, want %+v", got, want)
	}
	withReport := ready()
	withReport.Report = true
	if err := s.Set(withReport); err != nil {
		t.Fatal(err)
	}
	want.Report = true
	if got := s.Archive(); got == nil || *got != want {
		t.Errorf("with the report switch: %+v, want %+v", got, want)
	}
}

// A restore puts the report switch back as the backup had it, whether the
// assistant is on or off.
func TestStoreRestoreCarriesTheReportSwitch(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{true, false} {
		in := backup.AISettings{Enabled: enabled, Report: true, Endpoint: testEndpoint, Model: testModel, Mode: endpoint.ModeSchema, Key: testKey}
		s := NewStore(t.TempDir())
		if err := s.Restore(&in); err != nil {
			t.Fatal(err)
		}
		if got := s.Get(); !got.Report || got.Enabled != enabled {
			t.Errorf("enabled %t: restored %+v", enabled, got)
		}
		if got := s.Archive(); got == nil || *got != in {
			t.Errorf("enabled %t: archive %+v, want %+v", enabled, got, in)
		}
	}
	// A backup taken with it off puts it off over a router that had it on.
	s := NewStore(t.TempDir())
	if err := s.Set(Settings{Endpoint: testEndpoint, Report: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(&backup.AISettings{Endpoint: testEndpoint}); err != nil {
		t.Fatal(err)
	}
	if s.Get().Report {
		t.Error("a restore of a section with the switch off left it on")
	}
}

// A restore puts the log lines switch back as the backup had it, alone or
// alongside Report, whether the assistant is on or off.
func TestStoreRestoreCarriesTheSendLogsSwitch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		enabled, rep, lg bool
	}{
		{"logs alone, on", true, false, true},
		{"logs alone, off", false, false, true},
		{"report alone, on", true, true, false},
		{"both switches, on", true, true, true},
		{"both switches, off", false, true, true},
	} {
		in := backup.AISettings{Enabled: tc.enabled, Report: tc.rep, SendLogs: tc.lg, Endpoint: testEndpoint, Model: testModel, Mode: endpoint.ModeSchema, Key: testKey}
		s := NewStore(t.TempDir())
		if err := s.Restore(&in); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := s.Get(); got.Enabled != tc.enabled || got.Report != tc.rep || got.SendLogs != tc.lg {
			t.Errorf("%s: restored %+v", tc.name, got)
		}
		if got := s.Archive(); got == nil || *got != in {
			t.Errorf("%s: archive %+v, want %+v", tc.name, got, in)
		}
	}
	// A backup taken with it off puts it off over a router that had it on.
	s := NewStore(t.TempDir())
	if err := s.Set(Settings{Endpoint: testEndpoint, SendLogs: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(&backup.AISettings{Endpoint: testEndpoint}); err != nil {
		t.Fatal(err)
	}
	if s.Get().SendLogs {
		t.Error("a restore of a section with sendLogs off left it on")
	}
}

func TestStoreRestoreCarriesTheLogAnalysisSwitch(t *testing.T) {
	t.Parallel()
	in := backup.AISettings{Enabled: true, Report: true, SendLogs: true, LogAnalysis: true, Endpoint: testEndpoint, Model: testModel, Mode: endpoint.ModeSchema, Key: testKey}
	s := NewStore(t.TempDir())
	if err := s.Restore(&in); err != nil {
		t.Fatal(err)
	}
	if got := s.Get(); !got.LogAnalysis || !got.Report || !got.SendLogs {
		t.Errorf("restored %+v", got)
	}
	if got := s.Archive(); got == nil || *got != in {
		t.Errorf("archive %+v, want %+v", got, in)
	}
	if err := s.Restore(&backup.AISettings{Endpoint: testEndpoint}); err != nil {
		t.Fatal(err)
	}
	if s.Get().LogAnalysis {
		t.Error("restore with logAnalysis off left it on")
	}
}

func TestStoreRestore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.Restore(nil); err == nil {
		t.Error("restoring no section did not fail")
	}
	in := backup.AISettings{Enabled: true, Endpoint: testEndpoint, Model: testModel, Mode: endpoint.ModeObject, Key: testKey}
	if err := s.Restore(&in); err != nil {
		t.Fatal(err)
	}
	if got := NewStore(dir).Get(); !got.Enabled || got.Endpoint != testEndpoint || got.Model != testModel || got.Mode != endpoint.ModeObject || got.Key != testKey {
		t.Errorf("restored %+v", got)
	}
	// The pair is the archive's own: a section for another endpoint replaces
	// the key with its own and never keeps this one.
	other := backup.AISettings{Endpoint: "https://llm.example.org/v1"}
	if err := s.Restore(&other); err != nil {
		t.Fatal(err)
	}
	if got := s.Get(); got.Enabled || got.Endpoint != other.Endpoint || got.Key != "" || got.Model != "" || got.Mode != "" {
		t.Errorf("restored %+v", got)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "ai.json"))
	for name, bad := range map[string]*backup.AISettings{
		"bad key":           {Endpoint: testEndpoint, Key: "a b"},
		"bad model":         {Endpoint: testEndpoint, Model: "a b"},
		"on without a mode": {Enabled: true, Endpoint: testEndpoint, Model: testModel},
		"no endpoint":       {Key: testKey},
		"another normal":    {Endpoint: "https://API.example.com/v1"},
	} {
		if err := s.Restore(bad); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "ai.json")); !bytes.Equal(before, after) {
		t.Error("a refused restore changed the file")
	}
}

func TestAISettingsNeverPrintTheirKey(t *testing.T) {
	t.Parallel()
	for _, got := range []string{
		fmt.Sprintf("%+v", &backup.AISettings{Key: testKey}),
		fmt.Sprintf("%#v", backup.AISettings{Key: testKey}),
		fmt.Sprint(backup.AISettings{Key: testKey}),
	} {
		if strings.Contains(got, testKey) {
			t.Errorf("the key is in %q", got)
		}
	}
}

// The effort goes into the archive once saved and comes back on restore.
func TestStoreArchiveCarriesTheEffort(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.Set(ready()); err != nil {
		t.Fatal(err)
	}
	if got := s.Archive(); got == nil || got.Effort != "" {
		t.Errorf("an unsaved effort: %+v", got)
	}
	v := ready()
	v.Effort = endpoint.EffortDefault
	if err := s.Set(v); err != nil {
		t.Fatal(err)
	}
	a := s.Archive()
	if a == nil || a.Effort != endpoint.EffortDefault {
		t.Fatalf("archive %+v", a)
	}
	if err := s.Set(ready()); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(a); err != nil {
		t.Fatal(err)
	}
	if got := NewStore(dir).Get(); got.Effort != endpoint.EffortDefault {
		t.Errorf("restored %+v", got)
	}
	if err := s.Restore(&backup.AISettings{Endpoint: testEndpoint, Effort: "max"}); err == nil {
		t.Error("an unknown effort was restored")
	}
}

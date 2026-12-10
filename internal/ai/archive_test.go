package ai

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	if err := daemon.Set(Settings{Key: testKey}); err != nil {
		t.Fatal(err)
	}
	if err := cli.Set(Settings{Enabled: true, Model: "example-org/model-2-longer-name", Key: "restored-key-value"}); err != nil {
		t.Fatal(err)
	}
	if got := daemon.Archive(); got == nil || got.Key != "restored-key-value" {
		t.Errorf("Archive = %+v", got)
	}
}

func TestStoreArchive(t *testing.T) {
	t.Parallel()
	s := NewStore(t.TempDir())
	if err := s.Set(Settings{Model: "example-org/model-1"}); err != nil {
		t.Fatal(err)
	}
	if s.Archive() != nil {
		t.Error("off with no key, whatever the model, is no section")
	}
	if err := s.Set(Settings{Model: "example-org/model-1", Key: testKey}); err != nil {
		t.Fatal(err)
	}
	if got := s.Archive(); got == nil || got.Enabled || got.Key != testKey || got.Model != "example-org/model-1" {
		t.Errorf("a saved key while off: %+v", got)
	}
	if err := s.Set(Settings{Enabled: true, Key: testKey}); err != nil {
		t.Fatal(err)
	}
	if got := s.Archive(); got == nil || !got.Enabled || got.Model != DefaultModel {
		t.Errorf("on: %+v", got)
	}
}

func TestStoreRestore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.Restore(nil); err == nil {
		t.Error("restoring no section did not fail")
	}
	if err := s.Restore(&backup.AISettings{Enabled: true, Model: "example-org/model-1", Key: testKey}); err != nil {
		t.Fatal(err)
	}
	if got := NewStore(dir).Get(); !got.Enabled || got.Model != "example-org/model-1" || got.Key != testKey {
		t.Errorf("restored %+v", got)
	}
	if err := s.Restore(&backup.AISettings{Key: testKey}); err != nil {
		t.Fatal(err)
	}
	if got := s.Get(); got.Enabled || got.Model != DefaultModel {
		t.Errorf("restored %+v", got)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "ai.json"))
	for name, bad := range map[string]*backup.AISettings{
		"bad key":         {Key: "a b"},
		"forbidden model": {Model: "google/gemma-example", Key: testKey},
		"on without key":  {Enabled: true},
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

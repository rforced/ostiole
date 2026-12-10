package ai

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/backup"
)

func TestStoreMissingFileIsOff(t *testing.T) {
	t.Parallel()
	s := NewStore(t.TempDir())
	if got := s.Get(); got != (Settings{Model: DefaultModel}) {
		t.Errorf("Get = %+v", got)
	}
}

func TestStoreSetAndGet(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	when := time.Date(2026, 12, 9, 10, 11, 12, 345, time.UTC)
	s.now = func() time.Time { return when }
	if err := s.Set(Settings{Enabled: true, Model: "example-org/model-1", Key: testKey}); err != nil {
		t.Fatal(err)
	}
	want := Settings{Enabled: true, Model: "example-org/model-1", Key: testKey, Updated: when.Truncate(time.Second)}
	if got := s.Get(); got != want {
		t.Errorf("Get = %+v, want %+v", got, want)
	}
	info, err := os.Stat(filepath.Join(dir, "ai.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ai.json"))
	var disk map[string]any
	if err := json.Unmarshal(raw, &disk); err != nil || disk["key"] != testKey || disk["enabled"] != true || disk["model"] != "example-org/model-1" || disk["updated"] != "2026-12-09T10:11:12Z" {
		t.Errorf("file = %s (%v)", raw, err)
	}
	// A new process reads what the daemon wrote.
	if got := NewStore(dir).Get(); got != want {
		t.Errorf("a second store reads %+v", got)
	}
}

func TestStoreSetCreatesItsDirectory(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "etc", "ostiole")
	if err := NewStore(dir).Set(Settings{Key: testKey}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("dir: %v, %v", info, err)
	}
}

func TestStoreSetChecksShape(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	for name, tc := range map[string]struct {
		in   Settings
		want error
	}{
		"bad key":          {Settings{Key: "a b"}, backup.ErrAIKeyFormat},
		"forbidden model":  {Settings{Model: "anthropic/claude-example", Key: testKey}, backup.ErrAIModelForbidden},
		"bad model":        {Settings{Model: "a b", Key: testKey}, backup.ErrAIModelShape},
		"on without a key": {Settings{Enabled: true}, nil},
	} {
		err := s.Set(tc.in)
		if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ai.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused save wrote the file: %v", err)
	}
	if err := s.Set(Settings{Key: testKey}); err != nil {
		t.Fatal(err)
	}
	if got := s.Get(); got.Model != DefaultModel || got.Enabled {
		t.Errorf("Get = %+v", got)
	}
	// An empty key removes it.
	if err := s.Set(Settings{Model: DefaultModel}); err != nil || s.Get().Key != "" {
		t.Errorf("clearing the key: %v, %+v", err, s.Get())
	}
}

// The CLI's restore writes the file from another process. The daemon must
// show it, and its next save must start from it.
func TestStoreSeesAnotherWriter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	daemon := NewStore(dir)
	if err := daemon.Set(Settings{Model: "example-org/model-1", Key: testKey}); err != nil {
		t.Fatal(err)
	}
	if daemon.Get().Key != testKey {
		t.Fatal("daemon does not see its own write")
	}
	cli := NewStore(dir)
	if err := cli.Set(Settings{Enabled: true, Model: "example-org/model-2-longer-name", Key: "restored-key-value"}); err != nil {
		t.Fatal(err)
	}
	if got := daemon.Get(); got.Key != "restored-key-value" || got.Model != "example-org/model-2-longer-name" || !got.Enabled {
		t.Errorf("the daemon reads %+v after the restore", got)
	}

	if err := os.Remove(filepath.Join(dir, "ai.json")); err != nil {
		t.Fatal(err)
	}
	if got := daemon.Get(); got != (Settings{Model: DefaultModel}) {
		t.Errorf("after the file went: %+v", got)
	}
}

func TestStoreDamagedFileReadsAsOffAndLogsNoContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ai.json")
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(prev)

	damaged := `{"enabled": true, "key": "` + testKey + `", "model": `
	if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStore(dir)
	if got := s.Get(); got != (Settings{Model: DefaultModel}) {
		t.Errorf("Get = %+v", got)
	}
	_ = s.Get()
	if bytes.Contains(logs.Bytes(), []byte(testKey)) || bytes.Count(logs.Bytes(), []byte("level=")) != 1 {
		t.Errorf("log = %q", logs.String())
	}
	// The next save replaces it.
	if err := s.Set(Settings{Key: testKey}); err != nil || s.Get().Key != testKey {
		t.Errorf("Set over a damaged file: %v, %+v", err, s.Get())
	}
}

func TestStoreFillsAnEmptyModel(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ai.json"), []byte(`{"enabled":false,"key":"`+testKey+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := NewStore(dir).Get(); got.Model != DefaultModel || got.Key != testKey {
		t.Errorf("Get = %+v", got)
	}
}

func TestStoreConcurrentUse(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 20 {
				if i%2 == 0 {
					_ = s.Set(Settings{Key: testKey})
				} else {
					_ = s.Get()
				}
			}
		})
	}
	wg.Wait()
}

func TestSettingsNeverPrintTheirKey(t *testing.T) {
	t.Parallel()
	v := Settings{Enabled: true, Model: "example-org/model-1", Key: testKey}
	for _, got := range []string{fmt.Sprint(v), fmt.Sprintf("%v %+v %#v %s", v, v, v, &v)} {
		if strings.Contains(got, testKey) {
			t.Errorf("the key is in %q", got)
		}
	}
	if got := fmt.Sprint(v); got != "{enabled:true model:example-org/model-1 key:set}" {
		t.Errorf("String = %q", got)
	}
}

package ai

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A write by another process that lands in the same timestamp tick with the
// same length is still a new file, and the daemon must read it.
func TestStoreSeesAReplacementWithTheSameTimeAndSize(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "ai.json")
	fixed := time.Date(2026, 12, 9, 10, 11, 12, 0, time.UTC)
	daemon := NewStore(dir)
	daemon.now = func() time.Time { return fixed }
	if err := daemon.Set(Settings{Endpoint: testEndpoint, Model: "example-org/model-1", Key: "restored-key-aaaa"}); err != nil {
		t.Fatal(err)
	}
	if daemon.Get().Key != "restored-key-aaaa" {
		t.Fatal("daemon does not see its own write")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	cli := NewStore(dir)
	cli.now = func() time.Time { return fixed }
	if err := cli.Set(Settings{Endpoint: testEndpoint, Model: "example-org/model-1", Key: "restored-key-bbbb"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got := daemon.Get().Key; got != "restored-key-bbbb" {
		t.Errorf("the daemon still reads %q after a replacement of the same size and time", got)
	}
}

// A read that fails once is tried again; it is not remembered as an off
// switch until the file changes.
func TestStoreRetriesAReadThatFailed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := NewStore(dir).Set(ready()); err != nil {
		t.Fatal(err)
	}
	s := NewStore(dir)
	fail := true
	s.readFile = func(path string) ([]byte, error) {
		if fail {
			return nil, errors.New("input/output error")
		}
		return os.ReadFile(path)
	}
	if got := s.Get(); got.Enabled || got.Key != "" {
		t.Errorf("a failed read gave %+v, want off", got)
	}
	fail = false
	if got := s.Get(); !got.Enabled || got.Key != testKey {
		t.Errorf("the next read gave %+v, want the saved settings", got)
	}
}

// A file that holds what Set would refuse reads as not set up.
func TestStoreReadsAFileSetWouldRefuseAsOff(t *testing.T) {
	t.Parallel()
	const ep = `"endpoint":"https://api.example.com/v1"`
	for name, content := range map[string]string{
		"a key with a space":        `{"enabled":false,` + ep + `,"model":"example-org/model-1","key":"has a space"}`,
		"a bad model name":          `{"enabled":false,` + ep + `,"model":"not a model","key":"` + testKey + `"}`,
		"an endpoint not normal":    `{"enabled":false,"endpoint":"HTTPS://API.example.com/v1/","key":"` + testKey + `"}`,
		"an endpoint with userinfo": `{"enabled":false,"endpoint":"https://user:pw@api.example.com/v1","key":"` + testKey + `"}`,
		"on without a mode":         `{"enabled":true,` + ep + `,"model":"example-org/model-1","key":"` + testKey + `"}`,
		"an unknown mode":           `{"enabled":false,` + ep + `,"model":"example-org/model-1","mode":"magic"}`,
		"a key and no endpoint":     `{"enabled":false,"key":"` + testKey + `"}`,
		"a model and no endpoint":   `{"enabled":false,"model":"example-org/model-1"}`,
		"on and no endpoint":        `{"enabled":true,"model":"example-org/model-1","mode":"schema","key":"` + testKey + `"}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ai.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := NewStore(dir).Get(); got != (Settings{}) {
			t.Errorf("%s: Get = %+v, want not set up", name, got)
		}
	}
}

// A fault that stays is logged once, not on every read. Not parallel: it
// swaps the default logger.
func TestStoreLogsAFaultOnce(t *testing.T) {
	dir := t.TempDir()
	if err := NewStore(dir).Set(Settings{Endpoint: testEndpoint, Model: "example-org/model-1", Key: testKey}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(prev)
	s := NewStore(dir)
	s.readFile = func(string) ([]byte, error) { return nil, errors.New("input/output error") }
	for range 3 {
		_ = s.Get()
	}
	if n := bytes.Count(logs.Bytes(), []byte("level=")); n != 1 {
		t.Errorf("%d log lines for one fault:\n%s", n, logs.String())
	}
}

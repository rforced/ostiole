package cron

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/backup"
	"ostiole/internal/model"
)

const aiEndpoint = "https://api.example.com/v1"

// The assistant's settings save outside Apply, so the remote run has to see
// them change on its own: a new, rotated or removed key goes up, and a
// quiet night with the same settings does not.
func TestRemoteBackupCarriesAndWatchesTheAISettings(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	var reads atomic.Int32
	section := &backup.AISettings{Enabled: true, Endpoint: aiEndpoint, Model: "example-org/model-1", Mode: endpoint.ModeSchema, Key: "key-one"}
	c.actions.AI = func() *backup.AISettings {
		reads.Add(1)
		return section
	}

	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if got := reads.Load(); got != 1 {
		t.Errorf("the run read the settings %d times, want once", got)
	}
	if c.sent == nil || c.sent.AI == nil || *c.sent.AI != *section {
		t.Fatalf("the copy carries %+v", c.sent.AI)
	}

	c.nextNight()
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if got := c.attempts(); got != 1 {
		t.Errorf("a night with the same settings reached the bucket: %d runs", got)
	}

	for name, next := range map[string]*backup.AISettings{
		"a rotated key":        {Enabled: true, Endpoint: aiEndpoint, Model: "example-org/model-1", Mode: endpoint.ModeSchema, Key: "key-two"},
		"another model":        {Enabled: true, Endpoint: aiEndpoint, Model: "example-org/model-2", Mode: endpoint.ModeSchema, Key: "key-two"},
		"another endpoint":     {Enabled: true, Endpoint: "https://llm.example.com/v1", Model: "example-org/model-2", Mode: endpoint.ModeSchema, Key: "key-two"},
		"another mode":         {Enabled: true, Endpoint: "https://llm.example.com/v1", Model: "example-org/model-2", Mode: endpoint.ModePrompt, Key: "key-two"},
		"the feature off":      {Endpoint: "https://llm.example.com/v1", Model: "example-org/model-2", Mode: endpoint.ModePrompt, Key: "key-two"},
		"the key removed":      {Endpoint: "https://llm.example.com/v1", Model: "example-org/model-2", Mode: endpoint.ModePrompt},
		"set up no more":       nil,
		"the feature on again": {Enabled: true, Endpoint: aiEndpoint, Model: "example-org/model-1", Mode: endpoint.ModeSchema, Key: "key-three"},
	} {
		before := c.attempts()
		section = next
		c.nextNight()
		if _, err := c.scheduled(t); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.attempts() != before+1 {
			t.Errorf("%s did not reach the bucket", name)
		}
		if next == nil && c.sent.AI != nil || next != nil && (c.sent.AI == nil || *c.sent.AI != *next) {
			t.Errorf("%s: the copy carries %+v, want %+v", name, c.sent.AI, next)
		}
	}
}

func TestRemoteBackupWithoutTheAssistantCarriesNoSection(t *testing.T) {
	t.Parallel()
	for name, ai := range map[string]func() *backup.AISettings{
		"no source":   nil,
		"never used":  func() *backup.AISettings { return nil },
		"no endpoint": func() *backup.AISettings { return &backup.AISettings{Model: "example-org/model-1"} },
	} {
		c := newCopier(t)
		c.actions.AI = ai
		if _, err := c.scheduled(t); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.sent.AI != nil {
			t.Errorf("%s: the copy carries %+v", name, c.sent.AI)
		}
	}
}

func TestLocalBackupCarriesTheAISettings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := config()
	var reads atomic.Int32
	actions := &Actions{
		Config:    func() *model.Config { return cfg },
		Version:   "test",
		BackupDir: dir,
		AI: func() *backup.AISettings {
			reads.Add(1)
			return &backup.AISettings{Enabled: true, Endpoint: aiEndpoint, Model: "example-org/model-1", Mode: endpoint.ModeSchema, Key: "key-one"}
		},
	}
	if _, err := actions.Run(context.Background(), model.Cron{ID: "nightly", Kind: model.CronBackup, Keep: 2}); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("files = %v, %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	got, err := backup.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.AI == nil || !got.AI.Enabled || got.AI.Key != "key-one" || got.AI.Endpoint != aiEndpoint || reads.Load() != 1 {
		t.Errorf("the file carries %+v after %d reads", got.AI, reads.Load())
	}

	// With the feature unused, the file is as it was before the section.
	other := t.TempDir()
	actions.BackupDir = other
	actions.AI = func() *backup.AISettings { return nil }
	if _, err := actions.Run(context.Background(), model.Cron{ID: "nightly", Kind: model.CronBackup, Keep: 2}); err != nil {
		t.Fatal(err)
	}
	files, _ = filepath.Glob(filepath.Join(other, "*.json"))
	if len(files) != 1 {
		t.Fatalf("files = %v", files)
	}
	if raw, _ := os.ReadFile(files[0]); strings.Contains(string(raw), `"assistant"`) {
		t.Error("a file from a router that never used the assistant has an assistant section")
	}
}

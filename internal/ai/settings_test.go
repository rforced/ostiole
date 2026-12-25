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

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/backup"
)

const (
	testKey      = "sk-example-key-123"
	testEndpoint = "https://api.example.com/v1"
	testModel    = "example-org/model-1"
)

// ready is settings that are on, with every field set.
func ready() Settings {
	return Settings{Enabled: true, Endpoint: testEndpoint, Key: testKey, Model: testModel, Mode: endpoint.ModeSchema}
}

func TestStoreMissingFileIsNotSetUp(t *testing.T) {
	t.Parallel()
	s := NewStore(t.TempDir())
	if got := s.Get(); got != (Settings{}) {
		t.Errorf("Get = %+v", got)
	}
}

func TestStoreSetAndGet(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	when := time.Date(2026, 12, 9, 10, 11, 12, 345, time.UTC)
	s.now = func() time.Time { return when }
	if err := s.Set(ready()); err != nil {
		t.Fatal(err)
	}
	want := ready()
	want.Updated = when.Truncate(time.Second)
	if got := s.Get(); got != want {
		t.Errorf("Get = %+v, want %+v", got, want)
	}
	if got := want.Stamp(); got != "2026-12-09T10:11:12Z" {
		t.Errorf("Stamp = %q", got)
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
	if err := json.Unmarshal(raw, &disk); err != nil || disk["key"] != testKey || disk["enabled"] != true || disk["model"] != testModel ||
		disk["endpoint"] != testEndpoint || disk["mode"] != "schema" || disk["updated"] != "2026-12-09T10:11:12Z" {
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
	if err := NewStore(dir).Set(Settings{Endpoint: testEndpoint, Key: testKey}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("dir: %v, %v", info, err)
	}
}

func TestStoreSetChecksTheInvariants(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	for name, tc := range map[string]struct {
		in   Settings
		want error
	}{
		"bad key":                                  {Settings{Endpoint: testEndpoint, Key: "a b"}, backup.ErrAIKeyFormat},
		"bad model":                                {Settings{Endpoint: testEndpoint, Model: "a b"}, endpoint.ErrModelShape},
		"a key without an endpoint":                {Settings{Key: testKey}, nil},
		"a model without an endpoint":              {Settings{Model: testModel}, nil},
		"a mode without an endpoint":               {Settings{Mode: endpoint.ModeSchema}, nil},
		"on without an endpoint":                   {Settings{Enabled: true}, nil},
		"an endpoint not in its normal form":       {Settings{Endpoint: "https://API.example.com/v1/"}, nil},
		"an endpoint with a query":                 {Settings{Endpoint: "https://api.example.com/v1?a=b"}, nil},
		"an unknown mode":                          {Settings{Endpoint: testEndpoint, Mode: "other"}, nil},
		"on without a model":                       {Settings{Enabled: true, Endpoint: testEndpoint, Mode: endpoint.ModeSchema}, nil},
		"on without a mode":                        {Settings{Enabled: true, Endpoint: testEndpoint, Model: testModel}, nil},
		"the report switch without an endpoint":    {Settings{Report: true}, nil},
		"the log lines switch without an endpoint": {Settings{SendLogs: true}, nil},
		"an effort without an endpoint":            {Settings{Effort: endpoint.EffortHigh}, nil},
		"an unknown effort":                        {Settings{Endpoint: testEndpoint, Effort: "max"}, nil},
		"the completion rung without an effort":    {Settings{Endpoint: testEndpoint, Effort: endpoint.EffortDefault, Mode: endpoint.ModeSchemaCompletionEffort}, nil},
	} {
		err := s.Set(tc.in)
		if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ai.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused save wrote the file: %v", err)
	}
	// A key, a model or an endpoint alone is fine while off, and so is none.
	for _, ok := range []Settings{
		{Endpoint: testEndpoint},
		{Endpoint: testEndpoint, Key: testKey},
		{Endpoint: testEndpoint, Model: testModel, Mode: endpoint.ModeObject},
		// The report and log lines switches are stored as set, with the assistant off too.
		{Endpoint: testEndpoint, Report: true},
		{Endpoint: testEndpoint, SendLogs: true},
		{Endpoint: testEndpoint, Report: true, SendLogs: true},
		{Endpoint: testEndpoint, Effort: endpoint.EffortDefault, Mode: endpoint.ModeSchemaEffort},
		{Endpoint: testEndpoint, Effort: endpoint.EffortHigh, Mode: endpoint.ModeSchemaCompletionEffort},
		{Endpoint: testEndpoint, Mode: endpoint.ModeSchemaCompletionEffort},
		ready(),
		{},
	} {
		if err := s.Set(ok); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	// An empty key removes it.
	if err := s.Set(Settings{Endpoint: testEndpoint}); err != nil || s.Get().Key != "" {
		t.Errorf("clearing the key: %v, %+v", err, s.Get())
	}
}

// The CLI's restore writes the file from another process. The daemon must
// show it, and its next save must start from it.
func TestStoreSeesAnotherWriter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	daemon := NewStore(dir)
	if err := daemon.Set(Settings{Endpoint: testEndpoint, Model: testModel, Key: testKey}); err != nil {
		t.Fatal(err)
	}
	if daemon.Get().Key != testKey {
		t.Fatal("daemon does not see its own write")
	}
	cli := NewStore(dir)
	other := ready()
	other.Endpoint, other.Key, other.Model = "https://llm.example.org/v1", "restored-key-value", "example-org/model-2-longer-name"
	if err := cli.Set(other); err != nil {
		t.Fatal(err)
	}
	if got := daemon.Get(); got.Key != "restored-key-value" || got.Endpoint != other.Endpoint || got.Model != other.Model || !got.Enabled {
		t.Errorf("the daemon reads %+v after the restore", got)
	}

	if err := os.Remove(filepath.Join(dir, "ai.json")); err != nil {
		t.Fatal(err)
	}
	if got := daemon.Get(); got != (Settings{}) {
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
	if got := s.Get(); got != (Settings{}) {
		t.Errorf("Get = %+v", got)
	}
	_ = s.Get()
	if bytes.Contains(logs.Bytes(), []byte(testKey)) || bytes.Count(logs.Bytes(), []byte("level=")) != 1 {
		t.Errorf("log = %q", logs.String())
	}
	// The next save replaces it.
	if err := s.Set(Settings{Endpoint: testEndpoint, Key: testKey}); err != nil || s.Get().Key != testKey {
		t.Errorf("Set over a damaged file: %v, %+v", err, s.Get())
	}
}

// An ai.json from before the endpoint existed holds a key and a model that
// are bound to nothing: it reads as not set up, and the key is not returned.
func TestStoreFileWithoutAnEndpointIsNotSetUp(t *testing.T) {
	dir := t.TempDir()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(prev)
	old := `{"enabled":true,"model":"example-org/model-1","key":"` + testKey + `","updated":"2026-12-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, "ai.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStore(dir)
	if got := s.Get(); got != (Settings{}) {
		t.Errorf("Get = %+v, want not set up", got)
	}
	if s.Archive() != nil {
		t.Error("an old file has an archive section")
	}
	if strings.Contains(logs.String(), testKey) {
		t.Errorf("the log holds the key: %s", logs.String())
	}
	// The next save rewrites it.
	if err := s.Set(Settings{Endpoint: testEndpoint}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "ai.json")); bytes.Contains(raw, []byte(testKey)) {
		t.Errorf("the old key survived the rewrite: %s", raw)
	}
}

// Snapshot tells a file that holds something Get hides from one that holds
// nothing: a missing file, an empty one and a valid one are not damaged. It
// says a key was in the file when the file could be read far enough to see.
func TestStoreSnapshotTellsAHiddenFileFromAnEmptyOne(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		file         string
		damaged, key bool
	}{
		{"no file", "", false, false},
		{"empty settings", `{"enabled":false,"endpoint":"","key":"","model":"","mode":""}`, false, false},
		{"valid settings", `{"enabled":false,"endpoint":"` + testEndpoint + `","key":"` + testKey + `","model":"","mode":""}`, false, false},
		{"not JSON", `{"key": "` + testKey + `", `, true, false},
		{"a key and no endpoint", `{"enabled":false,"endpoint":"","key":"` + testKey + `","model":"","mode":""}`, true, true},
		{"a model and no endpoint", `{"enabled":true,"endpoint":"","key":"","model":"` + testModel + `","mode":""}`, true, false},
		{"the report switch and no endpoint", `{"enabled":false,"report":true,"endpoint":"","key":"","model":"","mode":""}`, true, false},
		{"the log lines switch and no endpoint", `{"enabled":false,"sendLogs":true,"endpoint":"","key":"","model":"","mode":""}`, true, false},
		{"an endpoint that is not normal", `{"endpoint":"https://API.example.com/v1/","key":"` + testKey + `"}`, true, true},
	} {
		dir := t.TempDir()
		if tc.file != "" {
			if err := os.WriteFile(filepath.Join(dir, "ai.json"), []byte(tc.file), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s := NewStore(dir)
		cur, damaged, key := s.Snapshot()
		if damaged != tc.damaged || key != tc.key {
			t.Errorf("%s: Snapshot = %t, %t, want %t, %t", tc.name, damaged, key, tc.damaged, tc.key)
		}
		if cur != s.Get() || (damaged && cur != (Settings{})) {
			t.Errorf("%s: Snapshot holds %v, Get %v", tc.name, cur, s.Get())
		}
		if !tc.damaged {
			continue
		}
		if err := s.Set(Settings{}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if _, damaged, key := s.Snapshot(); damaged || key {
			t.Errorf("%s: still damaged after a write", tc.name)
		}
		if raw, _ := os.ReadFile(filepath.Join(dir, "ai.json")); bytes.Contains(raw, []byte(testKey)) {
			t.Errorf("%s: the key is still on disk: %s", tc.name, raw)
		}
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
					_ = s.Set(Settings{Endpoint: testEndpoint, Key: testKey})
				} else {
					_ = s.Get()
				}
			}
		})
	}
	wg.Wait()
}

// The stamp only grows, whatever the clock does: a second save in the same
// second, a clock that went back, and a save by another process.
func TestStoreStampOnlyGrows(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	now := time.Date(2026, 12, 9, 10, 11, 12, 900_000_000, time.UTC)
	s.now = func() time.Time { return now }
	if got := s.Get().Stamp(); got != "" {
		t.Errorf("stamp before any save = %q", got)
	}
	var stamps []time.Time
	save := func() {
		t.Helper()
		if err := s.Set(Settings{Endpoint: testEndpoint}); err != nil {
			t.Fatal(err)
		}
		stamps = append(stamps, s.Get().Updated)
	}
	save()
	save()
	save()
	now = now.Add(-time.Hour)
	save()
	now = now.Add(time.Hour + 10*time.Second)
	save()
	for i := 1; i < len(stamps); i++ {
		if !stamps[i].After(stamps[i-1]) {
			t.Errorf("stamp %d (%v) does not follow %v", i, stamps[i], stamps[i-1])
		}
	}
	if want := time.Date(2026, 12, 9, 10, 11, 14, 0, time.UTC); !stamps[2].Equal(want) {
		t.Errorf("the third save in one second is %v, want %v", stamps[2], want)
	}
	// Another process saving in the same second does not repeat the stamp.
	last := s.Get().Updated
	cli := NewStore(dir)
	cli.now = func() time.Time { return last }
	if err := cli.Set(Settings{Endpoint: testEndpoint}); err != nil {
		t.Fatal(err)
	}
	if got := s.Get().Updated; !got.After(last) {
		t.Errorf("stamp after the other writer = %v, not after %v", got, last)
	}
}

func TestSettingsNeverPrintTheirKeyOrPath(t *testing.T) {
	t.Parallel()
	v := ready()
	v.Endpoint = "https://api.example.com:8443/tenant-4711/v1"
	for _, got := range []string{fmt.Sprint(v), fmt.Sprintf("%v %+v %#v %s", v, v, v, &v)} {
		if strings.Contains(got, testKey) || strings.Contains(got, "tenant-4711") || strings.Contains(got, "https://") {
			t.Errorf("the key or the path is in %q", got)
		}
	}
	if got := fmt.Sprint(v); got != "{enabled:true report:false logs:false analysis:false host:api.example.com:8443 model:example-org/model-1 mode:schema key:set}" {
		t.Errorf("String = %q", got)
	}
}

// A file from before the report switch has none, and one that sets it reads
// back as set, off or on with the assistant.
func TestStoreReadsTheReportSwitch(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		file string
		want bool
	}{
		"an older file": {`{"enabled":false,"endpoint":"` + testEndpoint + `","key":"","model":"","mode":""}`, false},
		"set":           {`{"enabled":false,"report":true,"endpoint":"` + testEndpoint + `","key":"","model":"","mode":""}`, true},
		"unset":         {`{"enabled":false,"report":false,"endpoint":"` + testEndpoint + `","key":"","model":"","mode":""}`, false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ai.json"), []byte(tc.file), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := NewStore(dir).Get(); got.Report != tc.want || got.Endpoint != testEndpoint {
			t.Errorf("%s: Get = %+v, want report %t", name, got, tc.want)
		}
	}
}

func TestTheReportSwitchIsWrittenOnlyWhenSet(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.Set(Settings{Endpoint: testEndpoint}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ai.json"))
	if bytes.Contains(raw, []byte("report")) {
		t.Errorf("an unset switch is in the file: %s", raw)
	}
	if err := s.Set(Settings{Endpoint: testEndpoint, Report: true}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "ai.json"))
	if !bytes.Contains(raw, []byte(`"report": true`)) || !s.Get().Report {
		t.Errorf("a set switch is not kept: %s", raw)
	}
}

func TestTheReportSwitchShowsInTheSettingsString(t *testing.T) {
	t.Parallel()
	v := ready()
	v.Report = true
	if got := v.String(); !strings.Contains(got, "report:true") || strings.Contains(got, testKey) {
		t.Errorf("String = %q", got)
	}
	got := backup.AISettings{Enabled: true, Report: true, Endpoint: testEndpoint, Key: testKey}.String()
	if got != "{enabled:true report:true logs:false analysis:false host:api.example.com model: mode: key:set}" {
		t.Errorf("backup String = %q", got)
	}
}

// A file from before the log lines switch has none, and one that sets it reads
// back as set, off or on with the assistant.
func TestStoreReadsTheSendLogsSwitch(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		file string
		want bool
	}{
		"an older file": {`{"enabled":false,"endpoint":"` + testEndpoint + `","key":"","model":"","mode":""}`, false},
		"set":           {`{"enabled":false,"sendLogs":true,"endpoint":"` + testEndpoint + `","key":"","model":"","mode":""}`, true},
		"unset":         {`{"enabled":false,"sendLogs":false,"endpoint":"` + testEndpoint + `","key":"","model":"","mode":""}`, false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ai.json"), []byte(tc.file), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := NewStore(dir).Get(); got.SendLogs != tc.want || got.Report || got.Endpoint != testEndpoint {
			t.Errorf("%s: Get = %+v, want sendLogs %t and report false", name, got, tc.want)
		}
	}
}

func TestTheSendLogsSwitchIsWrittenOnlyWhenSet(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.Set(Settings{Endpoint: testEndpoint}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ai.json"))
	if bytes.Contains(raw, []byte("sendLogs")) {
		t.Errorf("an unset switch is in the file: %s", raw)
	}
	if err := s.Set(Settings{Endpoint: testEndpoint, SendLogs: true}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "ai.json"))
	if !bytes.Contains(raw, []byte(`"sendLogs": true`)) || bytes.Contains(raw, []byte("report")) || !s.Get().SendLogs || s.Get().Report {
		t.Errorf("a set switch is not kept alone: %s", raw)
	}
}

func TestTheSendLogsSwitchShowsInTheSettingsString(t *testing.T) {
	t.Parallel()
	v := ready()
	v.SendLogs = true
	if got := v.String(); !strings.Contains(got, "report:false logs:true") || strings.Contains(got, testKey) {
		t.Errorf("String = %q", got)
	}
	got := backup.AISettings{Enabled: true, SendLogs: true, Endpoint: testEndpoint, Key: testKey}.String()
	if got != "{enabled:true report:false logs:true analysis:false host:api.example.com model: mode: key:set}" {
		t.Errorf("backup String = %q", got)
	}
}

func TestStoreReadsAndWritesTheLogAnalysisSwitch(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.Set(Settings{LogAnalysis: true}); err == nil {
		t.Error("allowed logAnalysis without an endpoint")
	}
	if err := s.Set(Settings{Endpoint: testEndpoint}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ai.json"))
	if bytes.Contains(raw, []byte("logAnalysis")) {
		t.Errorf("an unset switch is in the file: %s", raw)
	}
	if err := s.Set(Settings{Endpoint: testEndpoint, LogAnalysis: true}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "ai.json"))
	if !bytes.Contains(raw, []byte(`"logAnalysis": true`)) || !s.Get().LogAnalysis || s.Get().Report || s.Get().SendLogs {
		t.Errorf("a set switch is not kept alone: %s", raw)
	}
	if got := s.Get().String(); !strings.Contains(got, "analysis:true") {
		t.Errorf("String = %q", got)
	}
	got := backup.AISettings{Enabled: true, LogAnalysis: true, Endpoint: testEndpoint, Key: testKey}.String()
	if got != "{enabled:true report:false logs:false analysis:true host:api.example.com model: mode: key:set}" {
		t.Errorf("backup String = %q", got)
	}
}

// A file from before the effort choice has none and reads as low; an unknown
// effort marks the file damaged, so the assistant stays off.
func TestStoreReadsTheEffort(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		file    string
		want    endpoint.Effort
		damaged bool
	}{
		"an older file":                  {`{"enabled":true,"endpoint":"` + testEndpoint + `","key":"","model":"` + testModel + `","mode":"schema"}`, "", false},
		"default":                        {`{"enabled":true,"effort":"default","endpoint":"` + testEndpoint + `","key":"","model":"` + testModel + `","mode":"schema"}`, endpoint.EffortDefault, false},
		"high":                           {`{"enabled":true,"effort":"high","endpoint":"` + testEndpoint + `","key":"","model":"` + testModel + `","mode":"schema"}`, endpoint.EffortHigh, false},
		"unknown":                        {`{"enabled":true,"effort":"max","endpoint":"` + testEndpoint + `","key":"","model":"` + testModel + `","mode":"schema"}`, "", true},
		"default on the completion rung": {`{"enabled":true,"effort":"default","endpoint":"` + testEndpoint + `","key":"","model":"` + testModel + `","mode":"schema-completion-effort"}`, "", true},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ai.json"), []byte(tc.file), 0o600); err != nil {
			t.Fatal(err)
		}
		got, damaged, _ := NewStore(dir).Snapshot()
		if got.Effort != tc.want || damaged != tc.damaged || got.Enabled == tc.damaged {
			t.Errorf("%s: Snapshot = %+v damaged %t, want effort %q damaged %t", name, got, damaged, tc.want, tc.damaged)
		}
	}
}

func TestTheEffortIsWrittenOnlyWhenSetAndNeverPrinted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.Set(Settings{Endpoint: testEndpoint}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ai.json"))
	if bytes.Contains(raw, []byte("effort")) {
		t.Errorf("an unset effort is in the file: %s", raw)
	}
	if err := s.Set(Settings{Endpoint: testEndpoint, Effort: endpoint.EffortMedium}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "ai.json"))
	if !bytes.Contains(raw, []byte(`"effort": "medium"`)) || s.Get().Effort != endpoint.EffortMedium {
		t.Errorf("a set effort is not kept: %s", raw)
	}
	v := ready()
	v.Effort = endpoint.EffortMedium
	if got := fmt.Sprintf("%v %+v %#v", v, v, v); strings.Contains(got, "medium") || strings.Contains(got, "effort") {
		t.Errorf("the effort is in %q", got)
	}
}

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/backup"
	"ostiole/internal/model"
	"ostiole/internal/s3/s3test"
)

// aiBackup is a backup file of the starter configuration carrying section.
func aiBackup(t *testing.T, section *backup.AISettings, passphrase string) []byte {
	t.Helper()
	a, err := backup.Create(starter(), backup.Options{Ostiole: "test", AI: section, Passphrase: passphrase})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// withAIField replaces the archive's assistant field with raw JSON, which
// Create would never write.
func withAIField(t *testing.T, file []byte, raw string) []byte {
	t.Helper()
	return withField(t, file, "assistant", raw)
}

func withField(t *testing.T, file []byte, name, raw string) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(file, &m); err != nil {
		t.Fatal(err)
	}
	m[name] = json.RawMessage(raw)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (h *aiHarness) restore(t *testing.T, body map[string]any) (int, []byte) {
	t.Helper()
	return h.reply(t, http.MethodPost, "/api/v1/ai/settings/restore", body)
}

// Only an administrator restores the settings; the answer to an empty body
// shows who got past the gate, and nothing reaches the endpoint.
func TestAIRestoreIsForAdministrators(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	rank := map[auth.Role]int{auth.RoleViewer: 1, auth.RoleOperator: 2, auth.RoleAdmin: 3}
	const path = "/api/v1/ai/settings/restore"
	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleOperator, auth.RoleAdmin} {
		want := http.StatusBadRequest
		if rank[role] < rank[auth.RoleAdmin] {
			want = http.StatusForbidden
		}
		cookie := signedInAs(t, h.as, "session-"+string(role), role)
		if resp, raw := doAs(t, h.srv, cookie, http.MethodPost, path, map[string]any{}); resp.StatusCode != want {
			t.Errorf("session %s: %d %s, want %d", role, resp.StatusCode, raw, want)
		}
		token := mintToken(t, h.srv, "token-"+string(role), string(role))
		if status, raw := h.tokenDo(t, token, http.MethodPost, path, map[string]any{}); status != want {
			t.Errorf("token %s: %d %s, want %d", role, status, raw, want)
		}
	}
	resp, err := (&http.Client{}).Do(mustRequest(t, http.MethodPost, h.srv.URL+path))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no credentials: %d", resp.StatusCode)
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("%d calls to the endpoint", n)
	}

	srv, _ := newTestServer(t)
	if resp, raw := do(t, srv, http.MethodPost, path, map[string]any{}); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("without an assistant: %d %s, want 503", resp.StatusCode, raw)
	}
}

func TestAIRestoreWritesTheSectionAsArchived(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	host := strings.TrimSuffix(strings.TrimPrefix(h.fake.URL(), "http://"), "/v1")
	archived := &backup.AISettings{Enabled: true, Endpoint: "https://llm.example.org/v1", Model: aiModelB, Mode: endpoint.ModeObject, Key: aiKeyOther}
	file := aiBackup(t, archived, "")
	// Something else is saved, which the restore replaces whole. A restore to
	// another endpoint stays on, unlike a save: the archive's mode was found
	// where the backup was taken, and no call is made here.
	h.setUp(t)
	h.expectCalls(t, "restore", 0, 0, func() {
		status, raw := h.restore(t, map[string]any{"data": file})
		wantStatus(t, "restore", status, http.StatusOK, raw)
		got := fields(t, raw)
		if got["enabled"] != true || got["model"] != aiModelB || got["keySet"] != true || got["ready"] != true ||
			got["endpoint"] != archived.Endpoint || got["mode"] != "object" || got["host"] != "llm.example.org" {
			t.Errorf("reply = %s", raw)
		}
		if strings.Contains(string(raw), aiKeyOther) {
			t.Errorf("the key is in the reply: %s", raw)
		}
	})
	if s := h.settings.Get(); !s.Enabled || s.Endpoint != archived.Endpoint || s.Model != aiModelB || s.Mode != endpoint.ModeObject || s.Key != aiKeyOther {
		t.Errorf("stored = %v", s)
	}

	_, auditRaw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	if bytes.Contains(auditRaw, []byte(aiKeyOther)) {
		t.Errorf("the key is in the audit log: %s", auditRaw)
	}
	var page struct {
		Entries []audit.Event `json:"entries"`
	}
	if err := json.Unmarshal(auditRaw, &page); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range page.Entries {
		if e.Action == audit.AISettings {
			found = true
			if want := "restored from a backup, on, endpoint llm.example.org, model " + aiModelB + ", key set"; e.Detail != want || e.By.Name != "admin" {
				t.Errorf("entry = %+v, want detail %q", e, want)
			}
		}
	}
	if !found {
		t.Error("the restore was not audited")
	}

	// An archived off stays off, key and all. The pair is the archive's: the
	// key that was saved for another endpoint does not come along.
	off := aiBackup(t, &backup.AISettings{Endpoint: h.fake.URL(), Model: aiModelA, Key: aiKeyGood}, "")
	status, raw := h.restore(t, map[string]any{"data": off})
	wantStatus(t, "restore off", status, http.StatusOK, raw)
	if s := h.settings.Get(); s.Enabled || s.Endpoint != h.fake.URL() || s.Model != aiModelA || s.Key != aiKeyGood || s.Mode != "" {
		t.Errorf("stored = %v", s)
	}
	if got := fields(t, raw); got["enabled"] != false || got["keySet"] != true || got["ready"] != false || got["host"] != host {
		t.Errorf("reply = %s", raw)
	}
	noKey := aiBackup(t, &backup.AISettings{Endpoint: "https://llm.example.org/v1"}, "")
	if status, raw := h.restore(t, map[string]any{"data": noKey}); status != http.StatusOK {
		t.Fatalf("restore with no key: %d %s", status, raw)
	}
	if s := h.settings.Get(); s.Endpoint != "https://llm.example.org/v1" || s.Key != "" || s.Model != "" {
		t.Errorf("the saved key followed the endpoint: %v", s)
	}
}

func TestAIRestoreRefusals(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	// The bucket is off in a saved configuration.
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, h.srv), Config: (*draftConfig)(starter())}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	keep := h.setUp(t)
	section := &backup.AISettings{Enabled: true, Endpoint: "https://llm.example.org/v1", Model: aiModelB, Mode: endpoint.ModeSchema, Key: aiKeyOther}
	plain := aiBackup(t, nil, "")
	for _, tc := range []struct {
		name string
		body map[string]any
		want string
	}{
		{"no AI section", map[string]any{"data": plain}, "this backup holds no AI assistant settings"},
		{"no endpoint is no section", map[string]any{"data": aiBackup(t, &backup.AISettings{Model: aiModelB}, "")}, "this backup holds no AI assistant settings"},
		{"a section under the key an earlier build wrote is ignored", map[string]any{"data": withField(t, plain, "ai", `{"enabled":true,"model":"`+aiModelB+`","key":"`+aiKeyOther+`"}`)}, "this backup holds no AI assistant settings"},
		{"a section of the wrong type", map[string]any{"data": withAIField(t, plain, `[]`)}, "the AI assistant settings in this backup cannot be read"},
		{"a section with a field of the wrong type", map[string]any{"data": withAIField(t, plain, `{"enabled":"yes","key":"`+aiKeyOther+`"}`)}, "the AI assistant settings in this backup cannot be read"},
		{"a section without an endpoint", map[string]any{"data": withAIField(t, plain, `{"enabled":false,"model":"`+aiModelB+`","key":"`+aiKeyOther+`"}`)}, "the AI assistant settings in this backup cannot be read"},
		{"an endpoint that is not a normal form", map[string]any{"data": withAIField(t, plain, `{"endpoint":"HTTPS://llm.example.org/v1/","key":"`+aiKeyOther+`"}`)}, "the AI assistant settings in this backup cannot be read"},
		{"an endpoint with a credential", map[string]any{"data": withAIField(t, plain, `{"endpoint":"https://user:secret@llm.example.org/v1"}`)}, "the AI assistant settings in this backup cannot be read"},
		{"a model of the wrong shape", map[string]any{"data": withAIField(t, plain, `{"endpoint":"https://llm.example.org/v1","model":"not a model"}`)}, "the AI assistant settings in this backup cannot be read"},
		{"a section with a key of the wrong shape", map[string]any{"data": withAIField(t, plain, `{"endpoint":"https://llm.example.org/v1","key":"has a space"}`)}, "the AI assistant settings in this backup cannot be read"},
		{"an unknown mode", map[string]any{"data": withAIField(t, plain, `{"endpoint":"https://llm.example.org/v1","model":"`+aiModelB+`","mode":"magic"}`)}, "the AI assistant settings in this backup cannot be read"},
		{"on with no mode", map[string]any{"data": withAIField(t, plain, `{"enabled":true,"endpoint":"https://llm.example.org/v1","model":"`+aiModelB+`"}`)}, "the AI assistant settings in this backup cannot be read"},
		{"not a backup", map[string]any{"data": []byte("hello")}, "not an Ostiole backup file"},
		{"an encrypted backup without its passphrase", map[string]any{"data": aiBackup(t, section, "one")}, "passphrase is needed"},
		{"the wrong passphrase", map[string]any{"data": aiBackup(t, section, "one"), "passphrase": "two"}, "does not open"},
		{"nothing sent", map[string]any{}, "send a backup file or the name of a remote copy"},
		{"a file and a copy", map[string]any{"data": plain, "remote": "x"}, "not both"},
		{"a copy with the bucket off", map[string]any{"remote": "x"}, "remote backup is off"},
	} {
		status, raw := h.restore(t, tc.body)
		if status != http.StatusBadRequest || !strings.Contains(string(raw), tc.want) {
			t.Errorf("%s: %d %s, want 400 with %q", tc.name, status, raw, tc.want)
		}
		for _, secret := range []string{aiKeyOther, aiKeyGood} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s: a key is in the answer: %s", tc.name, raw)
			}
		}
		if got := h.settings.Get(); got != keep {
			t.Fatalf("%s: a refused restore changed the settings: %v", tc.name, got)
		}
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("%d calls to the endpoint", n)
	}
	// Something that is not JSON at all.
	resp, _ := do(t, h.srv, http.MethodPost, "/api/v1/ai/settings/restore", "not an object")
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a body that is not an object = %d", resp.StatusCode)
	}
}

// The body is a whole backup, so it is read to 8 MiB and not to the 1 MiB
// of other requests.
func TestAIRestoreBodyCap(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	a, err := backup.Create(starter(), backup.Options{
		Note: strings.Repeat("x", 2<<20), AI: &backup.AISettings{Endpoint: "https://llm.example.org/v1", Model: aiModelB, Key: aiKeyOther},
	})
	if err != nil {
		t.Fatal(err)
	}
	file, err := a.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	status, raw := h.restore(t, map[string]any{"data": file})
	wantStatus(t, "a backup over 1 MiB", status, http.StatusOK, raw)
	if got := h.settings.Get(); got.Key != aiKeyOther || got.Model != aiModelB {
		t.Errorf("stored = %v", got)
	}
	status, raw = h.restore(t, map[string]any{"data": bytes.Repeat([]byte("x"), 9<<20)})
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "could not read the uploaded file") {
		t.Errorf("a body over 8 MiB = %d %.200s", status, raw)
	}
}

func TestAIRestoreFromTheBucket(t *testing.T) {
	t.Parallel()
	bucket := s3test.New(t, "0055abc", "not-a-real-key")
	h := newAIHarness(t, func(d *Deps) {
		d.Bucket = func(r model.RemoteBackup, hostname string) (*backup.Remote, error) {
			return &backup.Remote{S3: bucket.Client(), Prefix: r.PrefixOr(), Hostname: backup.SafeHostname(hostname), Keep: r.Keep, Days: r.Days}, nil
		}
	})
	cfg := starter()
	cfg.Backup.Remote = model.RemoteBackup{
		Enabled: true, Endpoint: "https://s3.example.com", Bucket: bucket.Name,
		KeyID: "0055abc", Secret: "not-a-real-key", Passphrase: "correct horse",
	}
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, h.srv), Config: (*draftConfig)(cfg)}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	store := func(section *backup.AISettings, when time.Time) {
		a, err := backup.Create(cfg, backup.Options{Passphrase: "correct horse", AI: section, Now: func() time.Time { return when }})
		if err != nil {
			t.Fatal(err)
		}
		body, err := a.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		bucket.Store(model.DefaultBackupPrefix+a.Filename(), body, when)
	}
	store(nil, time.Date(2026, 9, 19, 3, 0, 0, 0, time.UTC))
	store(&backup.AISettings{Enabled: true, Endpoint: "https://llm.example.org/v1", Model: aiModelB, Mode: endpoint.ModeSchema, Key: aiKeyOther}, time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC))
	keys := listedKeys(t, h.srv)
	if len(keys) != 2 {
		t.Fatalf("keys = %v", keys)
	}
	// Newest first: the copy with the section, then the one without.
	h.expectCalls(t, "restore from the bucket", 0, 0, func() {
		status, raw := h.restore(t, map[string]any{"remote": keys[1]})
		wantStatus(t, "the older copy", status, http.StatusBadRequest, raw)
		if !strings.Contains(string(raw), "holds no AI assistant settings") {
			t.Errorf("older copy: %s", raw)
		}
		status, raw = h.restore(t, map[string]any{"remote": keys[0]})
		wantStatus(t, "the newer copy", status, http.StatusOK, raw)
		if strings.Contains(string(raw), aiKeyOther) {
			t.Errorf("the key is in the reply: %s", raw)
		}
	})
	if s := h.settings.Get(); !s.Enabled || s.Model != aiModelB || s.Key != aiKeyOther {
		t.Errorf("stored = %v", s)
	}
	if status, raw := h.restore(t, map[string]any{"remote": "not-a-copy"}); status != http.StatusBadRequest {
		t.Errorf("a name that is no copy = %d %s", status, raw)
	}
	// The bucket answers an operator's listing and restore without the key.
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	resp, raw := doAs(t, h.srv, op, http.MethodPost, "/api/v1/config/backup/remote/restore", map[string]any{"key": keys[0]})
	wantStatus(t, "an operator's remote restore", resp.StatusCode, http.StatusOK, raw)
	if strings.Contains(string(raw), aiKeyOther) {
		t.Errorf("the key reached an operator: %s", raw)
	}
	if got := h.settings.Get(); got.Key != aiKeyOther || got.Model != aiModelB {
		t.Errorf("an operator's restore changed the settings: %v", got)
	}
}

// A restore never waits on a save that is waiting on the endpoint.
func TestAIRestoreDoesNotWaitOnASaveThatWaitsOnTheEndpoint(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	file := aiBackup(t, &backup.AISettings{Endpoint: h.fake.URL(), Model: aiModelB, Key: aiKeyOther}, "")
	finish := h.blockedSave(t, false)
	status, raw := within(t, "restore", func() (int, []byte) { return h.restore(t, map[string]any{"data": file}) })
	wantStatus(t, "restore while a save waits on the endpoint", status, http.StatusOK, raw)
	status, raw = finish()
	if status != http.StatusConflict || fields(t, raw)["code"] != "settings_changed" {
		t.Errorf("the waiting save = %d %s, want 409 settings_changed", status, raw)
	}
	if s := h.settings.Get(); s.Key != aiKeyOther || s.Model != aiModelB || s.Enabled {
		t.Errorf("stored = %v", s)
	}
}

func TestAIRestoreCarriesTheSendLogsSwitch(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	archived := &backup.AISettings{
		Enabled:  true,
		SendLogs: true,
		Endpoint: "https://llm.example.org/v1",
		Model:    aiModelB,
		Mode:     endpoint.ModeObject,
		Key:      aiKeyOther,
	}
	file := aiBackup(t, archived, "")
	status, raw := h.restore(t, map[string]any{"data": file})
	wantStatus(t, "restore sendLogs", status, http.StatusOK, raw)
	got := fields(t, raw)
	if got["sendLogs"] != true || got["logsReady"] != true || got["report"] != false {
		t.Errorf("reply = %s", raw)
	}
	if _, ok := got["reportReady"]; ok {
		t.Errorf("reportReady with only sendLogs restored: %s", raw)
	}
	if s := h.settings.Get(); !s.SendLogs || s.Report || !s.Enabled {
		t.Errorf("stored = %v", s)
	}
	_, auditRaw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	want := "restored from a backup, on, log lines on, endpoint llm.example.org, model " + aiModelB + ", key set"
	if !strings.Contains(string(auditRaw), want) {
		t.Errorf("audit = %s, want %q", auditRaw, want)
	}
}

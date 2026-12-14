package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
	"ostiole/internal/auth"
	"ostiole/internal/backup"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/s3"
	"ostiole/internal/s3/s3test"
	"ostiole/internal/store"
)

// Under the race detector, age's own work factor costs the backup tests
// seconds a file, and the router's password hashing costs every sign-in.
func TestMain(m *testing.M) {
	backup.WorkFactor = 10
	auth.HashMemory = 64
	m.Run()
}

// backupServer is a signed-in admin with a configuration to back up: a
// starter with a tunnel, so there is a secret in it worth redacting.
func backupServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv, _, _ := roleServer(t)
	cfg := starter()
	cfg.Zones = append(cfg.Zones, model.Zone{Name: "vpn"})
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name:      "wg0",
		Zone:      "vpn",
		Enabled:   true,
		IPv4:      model.IPv4{Mode: model.AddrStatic, Address: "10.66.0.1/24"},
		IPv6:      model.IPv6{Mode: model.AddrNone},
		WireGuard: &model.WireGuard{PrivateKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}, // gitleaks:allow
	})
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(cfg)})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	return srv
}

// A passphrase travels in the body, so the download is a POST and the
// file that comes back opens only with that passphrase.
func TestBackupDownloadEncrypts(t *testing.T) {
	t.Parallel()
	srv := backupServer(t)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/backup",
		map[string]any{"passphrase": "correct horse battery"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("backup: %d %s", resp.StatusCode, raw)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/octet-stream" {
		t.Errorf("content type = %q", got)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, ".json.age") {
		t.Errorf("content disposition = %q", cd)
	}
	if !backup.IsEncrypted(raw) {
		t.Fatal("the file is not encrypted")
	}
	if _, err := backup.Decrypt(raw, "correct horse battery"); err != nil {
		t.Errorf("decrypt: %v", err)
	}
}

func TestBackupDownloadRedacts(t *testing.T) {
	t.Parallel()
	srv := backupServer(t)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/backup", map[string]any{"redact": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("backup: %d %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=") {
		t.Error("the tunnel key is in a redacted backup")
	}
	// Accounts and redaction do not go together.
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/config/backup",
		map[string]any{"redact": true, "users": true})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("redacted backup with accounts = %d %s, want 400", resp.StatusCode, raw)
	}
}

// Restoring an encrypted backup needs its passphrase, and says so rather
// than reporting that the file is not a backup at all.
func TestRestoreNeedsThePassphrase(t *testing.T) {
	t.Parallel()
	srv := backupServer(t)
	_, file := do(t, srv, http.MethodPost, "/api/v1/config/backup",
		map[string]any{"passphrase": "one"})

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/restore", map[string]any{"data": file})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "passphrase is needed") {
		t.Errorf("no passphrase = %d %s", resp.StatusCode, raw)
	}
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/config/restore",
		map[string]any{"data": file, "passphrase": "two"})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "does not open") {
		t.Errorf("wrong passphrase = %d %s", resp.StatusCode, raw)
	}
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/config/restore",
		map[string]any{"data": file, "passphrase": "one"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("right passphrase = %d %s", resp.StatusCode, raw)
	}
	var res restoreResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res.Config == nil || res.Config.System.Hostname != "fw" {
		t.Errorf("config = %+v", res.Config)
	}
}

// remoteServer is a signed-in admin whose saved configuration names a
// bucket, with two copies already in it. The bucket is the in-memory one
// and is reached through Deps rather than through the endpoint: the
// configuration can only name an https service, and this one is not.
func remoteServer(t *testing.T) (*httptest.Server, *s3test.Bucket, *auth.Service) {
	t.Helper()
	return remoteServerIn(t, t.TempDir())
}

// remoteServerIn is remoteServer in a directory the test can read, which
// is where the router remembers its last upload.
func remoteServerIn(t *testing.T, dir string) (*httptest.Server, *s3test.Bucket, *auth.Service) {
	t.Helper()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	bucket := s3test.New(t, "0055abc", "not-a-real-key")
	srv := httptest.NewServer(Handler(Deps{
		Engine: eng,
		Auth:   as,
		Bucket: func(r model.RemoteBackup, hostname string) (*backup.Remote, error) {
			return &backup.Remote{
				S3:       bucket.Client(),
				Prefix:   r.PrefixOr(),
				Hostname: backup.SafeHostname(hostname),
				Keep:     r.Keep,
				Days:     r.Days,
			}, nil
		},
	}))
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup",
		setupBody(t, dir)); resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}

	cfg := starter()
	cfg.Backup.Remote = model.RemoteBackup{
		Enabled:    true,
		Endpoint:   "https://s3.us-west-004.example.com",
		Bucket:     bucket.Name,
		KeyID:      "0055abc",
		Secret:     "not-a-real-key",
		Passphrase: "correct horse",
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(cfg)}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	for _, when := range []time.Time{
		time.Date(2026, 9, 19, 3, 0, 0, 0, time.UTC),
		time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC),
	} {
		a, err := backup.Create(cfg, backup.Options{Passphrase: "correct horse", Now: func() time.Time { return when }})
		if err != nil {
			t.Fatal(err)
		}
		body, err := a.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		bucket.Store(model.DefaultBackupPrefix+a.Filename(), body, when)
	}
	return srv, bucket, as
}

func TestRemoteCopiesAreListedNewestFirst(t *testing.T) {
	t.Parallel()
	srv, _, _ := remoteServer(t)

	resp, raw := do(t, srv, http.MethodGet, "/api/v1/config/backup/remote", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %d %s", resp.StatusCode, raw)
	}
	var res remoteCopiesResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if !res.Enabled || len(res.Copies) != 2 {
		t.Fatalf("response = %+v", res)
	}
	if !strings.Contains(res.Copies[0].Name, "20260920") {
		t.Errorf("copies are not newest first: %+v", res.Copies)
	}
	if res.Copies[0].Hostname != "fw" || res.Copies[0].Size == 0 {
		t.Errorf("first copy = %+v", res.Copies[0])
	}
}

func TestRemoteCopiesAreEmptyWhenTheCopiesAreOff(t *testing.T) {
	t.Parallel()
	srv, bucket, _ := remoteServer(t)
	cfg := starter()
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(cfg)}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	before := len(bucket.Seen())

	resp, raw := do(t, srv, http.MethodGet, "/api/v1/config/backup/remote", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %d %s", resp.StatusCode, raw)
	}
	var res remoteCopiesResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res.Enabled || len(res.Copies) != 0 {
		t.Errorf("response = %+v, want it switched off and empty", res)
	}
	if n := len(bucket.Seen()) - before; n != 0 {
		t.Errorf("the bucket saw %d requests while the copies were off", n)
	}
}

func TestRemoteRestoreReadsOneCopy(t *testing.T) {
	t.Parallel()
	srv, _, _ := remoteServer(t)
	key := model.DefaultBackupPrefix + "fw-20260920-030000.json.age"

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/backup/remote/restore",
		map[string]any{"key": key})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restore: %d %s", resp.StatusCode, raw)
	}
	var res restoreResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res.Config == nil || res.Config.System.Hostname != "fw" {
		t.Errorf("config = %+v", res.Config)
	}
	if res.Summary.Hostname != "fw" {
		t.Errorf("summary = %+v", res.Summary)
	}
	// The copy is of the configuration that is saved, so there is
	// nothing to change — an empty list, never a missing one.
	if res.Changes == nil || len(res.Changes) != 0 {
		t.Errorf("changes = %v, want an empty list", res.Changes)
	}

	// A passphrase in the body wins, and a wrong one says so rather than
	// reporting that the file is not a backup.
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/config/backup/remote/restore",
		map[string]any{"key": key, "passphrase": "wrong"})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "does not open") {
		t.Errorf("wrong passphrase = %d %s", resp.StatusCode, raw)
	}

	// Nothing but a backup under the prefix is fetched at all.
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/config/backup/remote/restore",
		map[string]any{"key": "../etc/shadow"})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "not one of the router's backups") {
		t.Errorf("a key that is not a backup = %d %s", resp.StatusCode, raw)
	}
}

func TestRemoteCopiesReportWhatTheBucketRefused(t *testing.T) {
	t.Parallel()
	srv, bucket, _ := remoteServer(t)
	bucket.FailOnce(s3.OpList, http.StatusForbidden, "AccessDenied")

	resp, raw := do(t, srv, http.MethodGet, "/api/v1/config/backup/remote", nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(raw), "the key may not list") {
		t.Errorf("refused list = %d %s", resp.StatusCode, raw)
	}
}

func TestRemoteBackupRoutesNeedAnOperator(t *testing.T) {
	t.Parallel()
	srv, _, as := remoteServer(t)
	// Sign in as somebody who may only look, which replaces the admin's
	// cookie in the jar.
	if err := as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	login(t, srv, "watcher")
	if resp, _ := do(t, srv, http.MethodGet, "/api/v1/config/backup/remote", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a viewer listing the copies = %d", resp.StatusCode)
	}
	for path, body := range map[string]any{
		"/api/v1/config/backup/remote/restore":    map[string]any{"key": "x"},
		"/api/v1/config/backup/remote/delete":     map[string]any{"key": "x"},
		"/api/v1/config/backup/remote/delete-all": map[string]any{"keys": []string{"x"}},
	} {
		if resp, _ := do(t, srv, http.MethodPost, path, body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("a viewer at %s = %d", path, resp.StatusCode)
		}
	}
}

// listedKeys is what the page shows, and so what it sends to Delete all.
func listedKeys(t *testing.T, srv *httptest.Server) []string {
	t.Helper()
	resp, raw := do(t, srv, http.MethodGet, "/api/v1/config/backup/remote", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %d %s", resp.StatusCode, raw)
	}
	var res remoteCopiesResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, c := range res.Copies {
		keys = append(keys, c.Key)
	}
	return keys
}

// An operator may delete a copy, every version of it, but emptying the
// folder in one step is an admin's.
func TestAnOperatorDeletesOneCopyButNotAll(t *testing.T) {
	t.Parallel()
	srv, bucket, as := remoteServer(t)
	bucket.SetVersioned(true)
	key := model.DefaultBackupPrefix + "fw-20260920-030000.json.age"
	bucket.Store(key, []byte("taken again"), time.Date(2026, 9, 20, 3, 0, 1, 0, time.UTC))
	if err := as.CreateUser("ops", testPassword, auth.RoleOperator); err != nil {
		t.Fatal(err)
	}
	login(t, srv, "ops")

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/backup/remote/delete", map[string]any{"key": key})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete: %d %s", resp.StatusCode, raw)
	}
	var res backup.Removed
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res != (backup.Removed{Copies: 1, Versions: 2}) {
		t.Errorf("removed %+v, want one copy of two versions", res)
	}
	if vs := bucket.Versions(key); len(vs) != 0 {
		t.Errorf("the bucket still holds %+v", vs)
	}

	left := bucket.Keys()
	resp, _ = do(t, srv, http.MethodPost, "/api/v1/config/backup/remote/delete-all", map[string]any{"keys": left})
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("an operator deleting all = %d, want 403", resp.StatusCode)
	}
	if got := bucket.Keys(); len(got) != 1 {
		t.Errorf("the bucket holds %v after a refused delete", got)
	}
}

func TestAnAdminEmptiesTheFolder(t *testing.T) {
	t.Parallel()
	srv, bucket, _ := remoteServer(t)
	listed := listedKeys(t, srv)
	bucket.SetVersioned(true)
	bucket.Store(listed[0], []byte("taken again"), time.Date(2026, 9, 20, 3, 0, 1, 0, time.UTC))
	// Another router's copy its prune has hidden, which the page never
	// showed.
	hidden := model.DefaultBackupPrefix + "fw2-20260918-030000.json.age"
	bucket.Store(hidden, []byte("x"), time.Date(2026, 9, 18, 3, 0, 0, 0, time.UTC))
	bucket.Hide(hidden, time.Date(2026, 9, 19, 3, 0, 0, 0, time.UTC))

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/backup/remote/delete-all", map[string]any{"keys": listed})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete all: %d %s", resp.StatusCode, raw)
	}
	var res backup.Removed
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res != (backup.Removed{Copies: 3, Versions: 5}) {
		t.Errorf("removed %+v, want three copies of five versions", res)
	}
	if held := bucket.Held(); len(held) != 0 {
		t.Errorf("the folder still holds %v", held)
	}
}

// A scheduled run sends nothing while the bucket holds a copy of what the
// router runs. Deleting that copy from the page has to end that, or the
// router would go on resting on a copy that is gone.
func TestDeletingTheCopyTheRouterRestsOnMakesTheNextRunUpload(t *testing.T) {
	t.Parallel()
	// resting is a router whose last upload was the newest copy in the
	// bucket; it returns that copy's key and the older one's.
	resting := func(t *testing.T) (srv *httptest.Server, bucket *s3test.Bucket, st *store.Store, newest, older string) {
		t.Helper()
		dir := t.TempDir()
		srv, bucket, _ = remoteServerIn(t, dir)
		keys := listedKeys(t, srv)
		if len(keys) != 2 {
			t.Fatalf("the bucket lists %v, want two copies", keys)
		}
		st = store.New(dir)
		last := backup.Last{Sum: "abc123", Key: keys[0], At: time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC)}
		if err := last.Write(st); err != nil {
			t.Fatal(err)
		}
		return srv, bucket, st, keys[0], keys[1]
	}
	remove := func(t *testing.T, srv *httptest.Server, key string) int {
		t.Helper()
		resp, _ := do(t, srv, http.MethodPost, "/api/v1/config/backup/remote/delete", map[string]any{"key": key})
		return resp.StatusCode
	}

	t.Run("another copy", func(t *testing.T) {
		t.Parallel()
		srv, _, st, newest, older := resting(t)
		if code := remove(t, srv, older); code != http.StatusOK {
			t.Fatalf("delete = %d", code)
		}
		if got, ok := backup.ReadLast(st); !ok || got.Key != newest {
			t.Errorf("the router rests on %+v, %v after an older copy went, want %s still", got, ok, newest)
		}
	})
	t.Run("that copy", func(t *testing.T) {
		t.Parallel()
		srv, _, st, newest, _ := resting(t)
		if code := remove(t, srv, newest); code != http.StatusOK {
			t.Fatalf("delete = %d", code)
		}
		if got, ok := backup.ReadLast(st); ok {
			t.Errorf("the router still rests on %+v, which was deleted", got)
		}
	})
	t.Run("every copy", func(t *testing.T) {
		t.Parallel()
		srv, _, st, newest, older := resting(t)
		resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/backup/remote/delete-all",
			map[string]any{"keys": []string{newest, older}})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("delete all: %d %s", resp.StatusCode, raw)
		}
		if got, ok := backup.ReadLast(st); ok {
			t.Errorf("the router still rests on %+v after the folder was emptied", got)
		}
	})
	// The copy expired, or was deleted at the bucket, after the page
	// listed it. The delete finds nothing and says so; the router has
	// learnt the copy is gone all the same.
	t.Run("that copy, gone before the delete", func(t *testing.T) {
		t.Parallel()
		srv, _, st, _, _ := resting(t)
		gone := model.DefaultBackupPrefix + "fw-20260921-030000.json.age"
		last := backup.Last{Sum: "abc123", Key: gone, At: time.Date(2026, 9, 21, 3, 0, 0, 0, time.UTC)}
		if err := last.Write(st); err != nil {
			t.Fatal(err)
		}
		if code := remove(t, srv, gone); code != http.StatusOK {
			t.Fatalf("delete = %d", code)
		}
		if got, ok := backup.ReadLast(st); ok {
			t.Errorf("the router still rests on %+v, which the bucket does not hold", got)
		}
	})
	// Refused part of the way in, a delete has still taken versions that
	// cannot be put back, so the copy is no longer one to rest on.
	t.Run("that copy, with the delete cut short", func(t *testing.T) {
		t.Parallel()
		srv, bucket, st, newest, _ := resting(t)
		bucket.SetVersioned(true)
		bucket.Store(newest, []byte("taken again"), time.Date(2026, 9, 20, 3, 0, 1, 0, time.UTC))
		bucket.PassOnce(s3.OpDeleteVersion)
		bucket.FailOnce(s3.OpDeleteVersion, http.StatusForbidden, "AccessDenied")
		if code := remove(t, srv, newest); code == http.StatusOK {
			t.Fatal("a delete cut short reported success")
		}
		if left := bucket.Versions(newest); len(left) != 1 {
			t.Fatalf("the bucket holds %d versions of the copy, want the delete cut short after one", len(left))
		}
		if got, ok := backup.ReadLast(st); ok {
			t.Errorf("the router still rests on %+v after a delete took part of it", got)
		}
	})
	// The record goes before the copy does. Where it cannot be dropped,
	// or cannot be read to tell whether it names the copy, the copy stays:
	// deleted, the router would rest on it for good.
	t.Run("a record that cannot be dropped", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		srv, bucket, _ := remoteServerIn(t, dir)
		keys := listedKeys(t, srv)
		// A directory with something in it is neither read nor removed,
		// whoever asks.
		stuck := filepath.Join(dir, backup.LastFile)
		if err := os.MkdirAll(filepath.Join(stuck, "held"), 0o700); err != nil {
			t.Fatal(err)
		}
		for path, body := range map[string]any{
			"/api/v1/config/backup/remote/delete":     map[string]any{"key": keys[0]},
			"/api/v1/config/backup/remote/delete-all": map[string]any{"keys": keys},
		} {
			if resp, _ := do(t, srv, http.MethodPost, path, body); resp.StatusCode == http.StatusOK {
				t.Errorf("%s went ahead with the record still in place", path)
			}
		}
		if got := bucket.Keys(); len(got) != len(keys) {
			t.Errorf("the bucket holds %v, want every copy kept", got)
		}
	})
	// A request refused before anything is sent changes nothing, the
	// record included.
	t.Run("a request refused before anything is sent", func(t *testing.T) {
		t.Parallel()
		srv, bucket, st, newest, _ := resting(t)
		for _, req := range []struct {
			path string
			body any
		}{
			{"/api/v1/config/backup/remote/delete", map[string]any{}},
			{"/api/v1/config/backup/remote/delete", map[string]any{"key": ""}},
			{"/api/v1/config/backup/remote/delete-all", map[string]any{"keys": []string{}}},
			{"/api/v1/config/backup/remote/delete-all", map[string]any{"keys": []string{newest, model.DefaultBackupPrefix + "notes.txt"}}},
		} {
			if resp, raw := do(t, srv, http.MethodPost, req.path, req.body); resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s %v = %d %s, want it refused", req.path, req.body, resp.StatusCode, raw)
			}
			if got, ok := backup.ReadLast(st); !ok || got.Key != newest {
				t.Fatalf("after %s %v the router rests on %+v, %v, want %s still", req.path, req.body, got, ok, newest)
			}
		}
		if got := bucket.Keys(); len(got) != 2 {
			t.Errorf("the bucket holds %v, want both copies", got)
		}
	})
}

// Nothing a browser sends reaches the bucket unless it is a copy under
// the prefix.
func TestARemoteDeleteOfSomethingElseSendsNothing(t *testing.T) {
	t.Parallel()
	srv, bucket, _ := remoteServer(t)
	listed := listedKeys(t, srv)
	before := len(bucket.Seen())
	for _, tc := range []struct {
		path string
		body any
		want string
	}{
		{"/api/v1/config/backup/remote/delete", map[string]any{"key": "ostiole/notes.txt"}, "not one of the router's backups"},
		{"/api/v1/config/backup/remote/delete-all", map[string]any{"keys": []string{listed[0], "../etc/shadow"}}, "not one of the router's backups"},
		{"/api/v1/config/backup/remote/delete-all", map[string]any{"keys": []string{}}, "no copies were named"},
		{"/api/v1/config/backup/remote/delete-all", map[string]any{}, "no copies were named"},
	} {
		resp, raw := do(t, srv, http.MethodPost, tc.path, tc.body)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), tc.want) {
			t.Errorf("%s %v = %d %s, want 400 %q", tc.path, tc.body, resp.StatusCode, raw, tc.want)
		}
	}
	if n := len(bucket.Seen()) - before; n != 0 {
		t.Errorf("the bucket saw %d requests", n)
	}
	if got := bucket.Keys(); len(got) != 2 {
		t.Errorf("the bucket holds %v", got)
	}
}

func TestARemoteDeleteNeedsTheCopiesOn(t *testing.T) {
	t.Parallel()
	srv, bucket, _ := remoteServer(t)
	key := listedKeys(t, srv)[0]
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(starter())}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/backup/remote/delete", map[string]any{"key": key})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "remote backup is off") {
		t.Errorf("delete with the copies off = %d %s", resp.StatusCode, raw)
	}
	if got := bucket.Keys(); len(got) != 2 {
		t.Errorf("the bucket holds %v", got)
	}
}

func TestARemoteDeleteReportsWhatTheBucketRefused(t *testing.T) {
	t.Parallel()
	srv, bucket, _ := remoteServer(t)
	key := listedKeys(t, srv)[0]
	bucket.FailOnce(s3.OpDeleteVersion, http.StatusForbidden, "AccessDenied")
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/backup/remote/delete", map[string]any{"key": key})
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(raw), "the key may not delete versions") {
		t.Errorf("refused delete = %d %s", resp.StatusCode, raw)
	}
	if got := bucket.Keys(); len(got) != 2 {
		t.Errorf("the bucket holds %v", got)
	}
}

// A redacted backup restores as a draft whose validation names each
// secret it is missing.
func TestRestoreOfARedactedBackupSaysWhatIsMissing(t *testing.T) {
	t.Parallel()
	srv := backupServer(t)
	_, file := do(t, srv, http.MethodPost, "/api/v1/config/backup", map[string]any{"redact": true})

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/restore", map[string]any{"data": file})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restore: %d %s", resp.StatusCode, raw)
	}
	var res restoreResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if !res.Summary.Redacted {
		t.Error("the summary does not say the secrets are missing")
	}
	wantBlanked := []string{"interfaces[wg0].wireguard.privateKey"}
	if !slices.Equal(res.Summary.Blanked, wantBlanked) {
		t.Errorf("summary.blanked = %q, want %q", res.Summary.Blanked, wantBlanked)
	}
	err := res.Config.Validate()
	if err == nil || !strings.Contains(err.Error(), "wireguard.privateKey") {
		t.Errorf("validation = %v, want it to name the tunnel key", err)
	}
}

// A viewer comparing the saved configuration with anything reads no
// secret in the changes, the way it reads none in the configuration.
func TestAViewersDiffCarriesNoSecret(t *testing.T) {
	t.Parallel()
	var as *auth.Service
	srv := newTestServerWith(t, func(d *Deps) { as = d.Auth })
	cfg := starter()
	cfg.Backup.Remote = model.RemoteBackup{
		Endpoint: "https://s3.example.net", Bucket: "router-backups", KeyID: "0055abc", Secret: "hunter2", Passphrase: "correct horse",
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, srv), Config: (*draftConfig)(cfg)}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	if err := as.CreateUser("eyes", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "eyes", Password: testPassword}); resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d %s", resp.StatusCode, raw)
	}
	for _, from := range []string{"current", "running"} {
		resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/diff", map[string]any{"from": from, "toConfig": starter()})
		if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "hunter2") {
			t.Errorf("%s: %d %s", from, resp.StatusCode, raw)
		}
	}
}

// The archive carries the assistant's settings and key, as the MaxMind key
// travels in the configuration, and a redacted one carries neither.
func TestBackupDownloadCarriesTheAISettings(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	if resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/apply", applyRequest{BaseRevision: revision(t, h.srv), Config: (*draftConfig)(starter())}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	download := func(body map[string]any) []byte {
		t.Helper()
		resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/config/backup", body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("backup: %d %s", resp.StatusCode, raw)
		}
		return raw
	}

	// A router that never used the feature writes the file it always did.
	raw := download(map[string]any{})
	if strings.Contains(string(raw), `"assistant"`) {
		t.Errorf("a router that never set the assistant up has a section: %s", raw)
	}
	if a, err := backup.Parse(raw); err != nil || a.AI != nil || a.AIInvalid {
		t.Errorf("parsed: %+v %v", a, err)
	}

	set := h.ready()
	set.Model = aiModelB
	if err := h.settings.Set(set); err != nil {
		t.Fatal(err)
	}
	want := backup.AISettings{Enabled: true, Endpoint: h.fake.URL(), Model: aiModelB, Mode: endpoint.ModeSchemaEffort, Key: aiKeyGood}
	a, err := backup.Parse(download(map[string]any{}))
	if err != nil || a.AI == nil || *a.AI != want {
		t.Errorf("section = %v, %v; want %v", a.AI, err, want)
	}
	enc, err := backup.Decrypt(download(map[string]any{"passphrase": "correct horse battery"}), "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if a, err := backup.Parse(enc); err != nil || a.AI == nil || *a.AI != want {
		t.Errorf("encrypted section = %v, %v", a.AI, err)
	}
	// Off with a key is still saved, so the key is not lost with the switch.
	if err := h.settings.Set(ai.Settings{Endpoint: h.fake.URL(), Model: aiModelA, Key: aiKeyGood}); err != nil {
		t.Fatal(err)
	}
	if a, err := backup.Parse(download(map[string]any{})); err != nil || a.AI == nil || a.AI.Enabled || a.AI.Key != aiKeyGood || a.AI.Endpoint != h.fake.URL() {
		t.Errorf("off with a key: %v, %v", a.AI, err)
	}

	redacted := download(map[string]any{"redact": true})
	if strings.Contains(string(redacted), aiKeyGood) || strings.Contains(string(redacted), `"assistant"`) {
		t.Errorf("a redacted backup holds the assistant's section: %s", redacted)
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("a backup called the endpoint %d times", n)
	}
}

// An operator may restore a configuration into the draft. Nothing it reads
// back holds the key, and it never writes the settings file.
func TestConfigRestoresLeaveTheAISettingsAlone(t *testing.T) {
	t.Parallel()
	h := newAIHarness(t)
	keep := ai.Settings{Endpoint: h.fake.URL(), Model: aiModelA, Key: aiKeyGood}
	if err := h.settings.Set(keep); err != nil {
		t.Fatal(err)
	}
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	file := aiBackup(t, &backup.AISettings{Enabled: true, Endpoint: "https://llm.example.org/v1", Model: aiModelB, Mode: endpoint.ModeSchema, Key: aiKeyOther}, "")
	resp, raw := doAs(t, h.srv, op, http.MethodPost, "/api/v1/config/restore", map[string]any{"data": file})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restore: %d %s", resp.StatusCode, raw)
	}
	for _, secret := range []string{aiKeyOther, aiKeyGood} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("a key is in the restore answer: %s", raw)
		}
	}
	var res restoreResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if got := res.Summary.AI; got == nil || !got.Enabled || got.Host != "llm.example.org" || got.Model != aiModelB || !got.KeySet || got.Invalid {
		t.Errorf("summary.ai = %+v", got)
	}
	if got := h.settings.Get(); got.Enabled != keep.Enabled || got.Endpoint != keep.Endpoint || got.Model != keep.Model || got.Key != keep.Key {
		t.Errorf("a configuration restore wrote the settings: %v", got)
	}

	// A section that cannot be read never fails the configuration restore.
	bad := withAIField(t, aiBackup(t, nil, ""), `{"enabled":"yes"}`)
	resp, raw = doAs(t, h.srv, op, http.MethodPost, "/api/v1/config/restore", map[string]any{"data": bad})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restore with a bad section: %d %s", resp.StatusCode, raw)
	}
	res = restoreResponse{}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if got := res.Summary.AI; got == nil || !got.Invalid || got.KeySet {
		t.Errorf("summary.ai for a bad section = %+v", got)
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("a restore called the endpoint %d times", n)
	}
}

// restoreResponse never grows a field that could hold the key: the
// operator's restores answer with it.
func TestRestoreResponseCannotHoldTheAIKey(t *testing.T) {
	t.Parallel()
	for _, typ := range []reflect.Type{reflect.TypeFor[restoreResponse](), reflect.TypeFor[backup.Summary](), reflect.TypeFor[backup.AISummary]()} {
		for f := range typ.Fields() {
			if f.Type == reflect.TypeFor[*backup.AISettings]() || f.Type == reflect.TypeFor[backup.AISettings]() ||
				f.Type == reflect.TypeFor[*backup.Archive]() || strings.EqualFold(f.Name, "Key") {
				t.Errorf("%s.%s could carry the key", typ.Name(), f.Name)
			}
		}
	}
}

func TestRemoteBucketUsesConfirmedCopyWhileStoreUnapplied(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	st := store.New(dir)
	eng := engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	bucket := s3test.New(t, "0055abc", "not-a-real-key")
	var gotEndpoint, gotBucket string
	var bucketCalls int
	srv := httptest.NewServer(Handler(Deps{
		Engine: eng,
		Auth:   as,
		Bucket: func(r model.RemoteBackup, hostname string) (*backup.Remote, error) {
			bucketCalls++
			gotEndpoint = r.Endpoint
			gotBucket = r.Bucket
			return &backup.Remote{
				S3:       bucket.Client(),
				Prefix:   r.PrefixOr(),
				Hostname: backup.SafeHostname(hostname),
				Keep:     r.Keep,
				Days:     r.Days,
			}, nil
		},
	}))
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir)); resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}

	confirmed := starter()
	confirmed.Backup.Remote = model.RemoteBackup{
		Enabled:    true,
		Endpoint:   "https://confirmed.example.com",
		Bucket:     bucket.Name,
		KeyID:      "0055abc",
		Secret:     "not-a-real-key",
		Passphrase: "correct horse",
	}
	if _, err := eng.Apply(t.Context(), confirmed, engine.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}

	unapplied := starter()
	unapplied.Backup.Remote = model.RemoteBackup{
		Enabled:    true,
		Endpoint:   "https://unapplied.example.com",
		Bucket:     "unapplied-bucket",
		KeyID:      "0055abc",
		Secret:     "not-a-real-key",
		Passphrase: "correct horse",
	}
	if _, err := st.Save(unapplied, "# init\n", store.Author{Unapplied: true}); err != nil {
		t.Fatal(err)
	}

	resp, raw := do(t, srv, http.MethodGet, "/api/v1/config/backup/remote", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %d %s", resp.StatusCode, raw)
	}
	if gotEndpoint != "https://confirmed.example.com" || gotBucket != bucket.Name {
		t.Errorf("bucket called with (%q, %q), want confirmed (%q, %q)", gotEndpoint, gotBucket, "https://confirmed.example.com", bucket.Name)
	}

	// Confirmed off, unapplied on: must not contact the unapplied bucket.
	off := starter()
	if _, err := eng.Apply(t.Context(), off, engine.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(unapplied, "# init\n", store.Author{Unapplied: true}); err != nil {
		t.Fatal(err)
	}
	callsBefore := bucketCalls
	resp, raw = do(t, srv, http.MethodGet, "/api/v1/config/backup/remote", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list while confirmed off: %d %s", resp.StatusCode, raw)
	}
	var res remoteCopiesResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res.Enabled || bucketCalls != callsBefore {
		t.Errorf("enabled=%v bucketCalls=%d (was %d); want off and no bucket contact", res.Enabled, bucketCalls, callsBefore)
	}
}

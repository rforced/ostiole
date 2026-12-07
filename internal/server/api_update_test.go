package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
	"ostiole/internal/update"
)

// updaterServer serves the updater built for its directory behind an
// admin session.
func updaterServer(t *testing.T, build func(dir string) *update.Manager) (*httptest.Server, *auth.Service) {
	t.Helper()
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as, Updater: build(dir)}))
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", credentials{Username: "admin", Password: testPassword})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	return srv, as
}

// checkedUpdater has already checked once. It is given no client, so
// anything reaching for GitHub from these endpoints would fail here rather
// than quietly work.
func checkedUpdater(dir string) *update.Manager {
	updater := &update.Manager{Current: "0.3.0", Cache: update.NewCache(dir)}
	updater.Cache.Update(func(s *update.Snapshot) {
		*s = update.Snapshot{
			LastCheck: time.Now().Add(-2 * time.Hour), Channel: update.Stable,
			Current: "0.3.0", Latest: "0.4.0", Available: true,
			Release: &update.Release{Version: "0.4.0", Tag: "v0.4.0"},
		}
	})
	return updater
}

// The dashboard draws its "an update is waiting" line from here on every
// page load: it has to be answerable by a viewer, and out of what the
// last scheduled check wrote down rather than by asking GitHub again.
func TestUpdateStatusServesTheCachedCheck(t *testing.T) {
	t.Parallel()
	srv, as := updaterServer(t, checkedUpdater)
	if err := as.SetPassword("watcher", testPassword); err != nil {
		t.Fatal(err)
	}
	if err := as.SetRole("watcher", auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "watcher", Password: testPassword}); resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d %s", resp.StatusCode, raw)
	}

	resp, raw := do(t, srv, http.MethodGet, "/api/v1/update/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s, want a viewer to see what is waiting", resp.StatusCode, raw)
	}
	var body struct {
		Check  update.Snapshot `json:"check"`
		Status update.Status   `json:"status"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if body.Check.Latest != "0.4.0" || !body.Check.Available || body.Check.LastCheck.IsZero() {
		t.Errorf("check = %+v", body.Check)
	}
	if body.Check.Release == nil || body.Check.Release.Tag != "v0.4.0" {
		t.Errorf("release = %+v, want the card's tag, date and notes", body.Check.Release)
	}
	// And the other half of the answer: nothing is installing.
	if body.Status.State != update.Idle {
		t.Errorf("status = %+v", body.Status)
	}

	// Asking GitHub is still the admin's to do.
	if resp, raw := do(t, srv, http.MethodGet, "/api/v1/update/check", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("check: %d %s, want 403 for a viewer", resp.StatusCode, raw)
	}
}

// Pressing Install is one request that hands the work to the background.
// The answer is the progress so far, a second press while it runs is
// refused, and a channel the server does not know is a bad request rather
// than a download from nowhere.
func TestUpdateApplyStartsOnceAndReportsItsProgress(t *testing.T) {
	t.Parallel()
	// GitHub, holding the door: the check never finishes until the test
	// lets it go, so the update stays in its first state throughout.
	release := make(chan struct{})
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(github.Close)
	t.Cleanup(func() { close(release) })
	srv, _ := updaterServer(t, func(dir string) *update.Manager {
		return &update.Manager{
			Client:    &update.Client{Repo: update.DefaultRepo, BaseURL: github.URL},
			Installer: &update.Installer{Binary: filepath.Join(dir, "ostiole")},
			Current:   "0.3.0",
			Cache:     update.NewCache(dir),
		}
	})

	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/update/apply", map[string]string{"channel": "nightly"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown channel: %d %s, want 400", resp.StatusCode, raw)
	}

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/update/apply", nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("apply: %d %s, want 202", resp.StatusCode, raw)
	}
	var st update.Status
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.State != update.Checking {
		t.Errorf("status = %+v, want the first state of the run", st)
	}

	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/update/apply", nil); resp.StatusCode != http.StatusConflict {
		t.Errorf("second apply: %d %s, want 409 while one runs", resp.StatusCode, raw)
	}
	// And the page polling meanwhile sees the same run.
	resp, raw = do(t, srv, http.MethodGet, "/api/v1/update/status", nil)
	var body struct {
		Status update.Status `json:"status"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || body.Status.State != update.Checking {
		t.Errorf("status: %d %+v", resp.StatusCode, body.Status)
	}
}

// A server with no updater wired in, which is how the dev and e2e servers
// run, answers the button with a 503 rather than a panic.
func TestUpdateApplyWithoutAnUpdater(t *testing.T) {
	t.Parallel()
	srv, _, _ := roleServer(t)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/update/apply", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("apply: %d %s, want 503", resp.StatusCode, raw)
	}
}

// The button checks the channel the page shows, which may be a draft's.
// Only a check of the channel the router follows is written down; one of
// another channel is answered and forgotten, or the dashboard would lose
// the warning for the release it does follow.
func TestUpdateCheckOfAnotherChannelLeavesTheCacheAlone(t *testing.T) {
	t.Parallel()
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rel := func(tag string, pre bool) map[string]any {
			return map[string]any{
				"tag_name": tag, "prerelease": pre, "published_at": "2026-09-15T00:00:00Z",
				"body": "Security-Release: yes", "html_url": "https://example.com/" + tag,
				"assets": []map[string]any{{"name": update.AssetName(tag[1:]), "browser_download_url": "https://example.com/x", "size": 1}},
			}
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{rel("v0.5.0-beta.1", true), rel("v0.4.0", false)})
	}))
	t.Cleanup(github.Close)
	var m *update.Manager
	srv, _ := updaterServer(t, func(dir string) *update.Manager {
		m = checkedUpdater(dir)
		m.Client = &update.Client{Repo: update.DefaultRepo, BaseURL: github.URL, RetryWait: time.Millisecond}
		return m
	})
	before := m.Cached()

	check := func(channel string) update.Check {
		t.Helper()
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/update/check?channel="+channel, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", channel, resp.StatusCode, raw)
		}
		var body updateCheckReply
		if err := json.Unmarshal(raw, &body); err != nil || body.Check == nil {
			t.Fatalf("%s: %s, %v", channel, raw, err)
		}
		return *body.Check
	}
	if got := check("beta"); got.Channel != update.Beta || got.Latest != "0.5.0-beta.1" || !got.Available {
		t.Errorf("the page is shown %+v, want what the beta channel has", got)
	}
	if after := m.Cached(); !reflect.DeepEqual(after, before) {
		t.Errorf("a check of the beta channel changed what is known about stable:\n%+v\n%+v", after, before)
	}

	if got := check("stable"); got.Channel != update.Stable || got.Latest != "0.4.0" {
		t.Errorf("stable = %+v", got)
	}
	if after := m.Cached(); !after.LastCheck.After(before.LastCheck) || after.Channel != update.Stable {
		t.Errorf("a check of the channel in force was not written down: %+v", after)
	}
}

package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
	"ostiole/internal/sysupdate"
)

// scriptedRunner answers the package manager commands from a table, so
// the API tests never touch the router they run on.
type scriptedRunner struct{ out map[string]string }

func (s scriptedRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	// On a router with systemd the commands are run outside the daemon's
	// sandbox, so what they are is after the `--`. Answering both spellings
	// keeps this test the same wherever it runs.
	if cmd, _, ok := strings.Cut(line, " -- "); ok && strings.HasPrefix(cmd, "systemd-run") {
		_, line, _ = strings.Cut(line, " -- ")
	}
	return []byte(s.out[line]), nil
}

// recorder notes every command line before the script answers it.
type recorder struct {
	sysupdate.Runner
	mu  sync.Mutex
	ran []string
}

func (r *recorder) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.ran = append(r.ran, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	r.mu.Unlock()
	return r.Runner.Run(ctx, name, args...)
}

// saw reports whether a command line held part.
func (r *recorder) saw(part string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.ran, func(line string) bool { return strings.Contains(line, part) })
}

// dnfScript is a router with two updates waiting, one a security fix.
var dnfScript = scriptedRunner{out: map[string]string{
	"dnf -q --setopt=*.countme=0 --refresh check-update":              "bash.x86_64 5.2.26-4.el10 baseos\nopenssl-libs.x86_64 1:3.2.2-12.el10 baseos\n",
	"dnf -q --setopt=*.countme=0 --cacheonly check-update --security": "openssl-libs.x86_64 1:3.2.2-12.el10 baseos\n",
	"rpm -q --qf %{NAME} %{EVR}\\n openssl-libs bash":                 "openssl-libs 1:3.2.2-11.el10\nbash 5.2.26-3.el10\n",
	"dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r":    "No core libraries or services have been updated since boot-up.\nReboot should not be necessary.",
}}

func updateServer(t *testing.T, root bool) (*httptest.Server, *engine.Engine, *auth.Service) {
	t.Helper()
	return updateServerWith(t, root, dnfScript)
}

func updateServerWith(t *testing.T, root bool, run sysupdate.Runner) (*httptest.Server, *engine.Engine, *auth.Service) {
	t.Helper()
	return updateServerOptions(t, sysupdate.Options{Run: run, Root: root})
}

func updateServerOptions(t *testing.T, o sysupdate.Options) (*httptest.Server, *engine.Engine, *auth.Service) {
	t.Helper()
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	o.PackageManager, o.StateDir, o.Log = "dnf", dir, slog.New(slog.DiscardHandler)
	packages := sysupdate.New(o)
	srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as, Packages: packages}))
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	return srv, eng, as
}

func TestSystemUpdatesReportsTheModeInForce(t *testing.T) {
	t.Parallel()
	srv, eng, _ := updateServer(t, true)

	// Nothing has been configured, so the defaults are what the page
	// shows: security fixes, weekly.
	resp, raw := do(t, srv, http.MethodGet, "/api/v1/system/updates", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	var st sysupdate.Status
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode != string(model.UpdateSecurity) || st.DefaultMode != string(model.UpdateSecurity) {
		t.Errorf("mode = %q, default = %q", st.Mode, st.DefaultMode)
	}
	if st.CheckSchedule != model.DefaultUpdateCheckSchedule || st.InstallSchedule != model.DefaultUpdateSchedule {
		t.Errorf("check = %q, install = %q", st.CheckSchedule, st.InstallSchedule)
	}
	if st.Manager != "dnf" || !st.Available || !st.SecurityCapable {
		t.Errorf("status = %+v", st)
	}

	// A check fills in what is waiting.
	resp, raw = do(t, srv, http.MethodPost, "/api/v1/system/updates/check", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("check: %d %s", resp.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Pending.Packages) != 2 || st.Pending.Security != 1 {
		t.Errorf("pending = %+v", st.Pending)
	}
	if st.RebootRequired {
		t.Error("a reboot was reported that dnf did not ask for")
	}

	// A configured mode and schedules are what the page shows next.
	cfg := starter()
	cfg.Updates.System.Mode = model.UpdateManual
	cfg.Updates.System.CheckSchedule = "0 2 * * *"
	cfg.Updates.System.InstallSchedule = "0 3 * * 1"
	if _, err := eng.Store().Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	_, raw = do(t, srv, http.MethodGet, "/api/v1/system/updates", nil)
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode != string(model.UpdateManual) {
		t.Errorf("mode = %q", st.Mode)
	}
	if st.CheckSchedule != "0 2 * * *" || st.InstallSchedule != "0 3 * * 1" {
		t.Errorf("check = %q, install = %q", st.CheckSchedule, st.InstallSchedule)
	}
}

// The page names the packages never to upgrade as it shows them, applied
// or not, and the install holds back what it names. An entry that would
// reach the package manager as a flag is refused.
func TestSystemUpdateApplyHoldsBackWhatThePageNames(t *testing.T) {
	t.Parallel()
	run := &recorder{Runner: dnfScript}
	srv, _, _ := updateServerWith(t, true, run)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/system/updates/apply", map[string]any{"exclude": []string{"-y"}}); resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(raw), "does not look like a package name") {
		t.Errorf("a flag on the list: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/system/updates/apply", map[string]any{"exclude": []string{"bash"}}); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	// Until the install and its re-check are over, so nothing writes to
	// the state directory once the test has removed it.
	waitUntil(t, func() bool {
		_, raw := do(t, srv, http.MethodGet, "/api/v1/system/updates", nil)
		var st sysupdate.Status
		return json.Unmarshal(raw, &st) == nil && !st.Running
	})
	if !run.saw("upgrade --security --exclude=bash") {
		t.Error("the install did not hold bash back")
	}
}

// gatedRunner holds the install until the test lets it go.
type gatedRunner struct {
	sysupdate.Runner
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *gatedRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if slices.Contains(args, "upgrade") {
		g.once.Do(func() { close(g.entered) })
		<-g.release
	}
	return g.Runner.Run(ctx, name, args...)
}

// A check refreshes the repository metadata, which an update in progress is
// reading, so the button is refused until the update ends.
func TestSystemUpdateCheckWaitsForARunningUpdate(t *testing.T) {
	t.Parallel()
	gate := &gatedRunner{Runner: dnfScript, entered: make(chan struct{}), release: make(chan struct{})}
	srv, _, _ := updateServerOptions(t, sysupdate.Options{Run: gate, Root: true, Direct: true})
	defer func() {
		select {
		case <-gate.release:
		default:
			close(gate.release)
		}
	}()
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/system/updates/apply", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, raw)
	}
	<-gate.entered
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/system/updates/check", nil)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "an update is already running") {
		t.Errorf("check during an update: %d %s", resp.StatusCode, raw)
	}
	close(gate.release)
	waitUntil(t, func() bool {
		_, raw := do(t, srv, http.MethodGet, "/api/v1/system/updates", nil)
		var st sysupdate.Status
		return json.Unmarshal(raw, &st) == nil && !st.Running
	})
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/system/updates/check", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("check after the update: %d %s", resp.StatusCode, raw)
	}
}

func TestSystemUpdatesExplainsAnUnprivilegedBox(t *testing.T) {
	t.Parallel()
	srv, _, _ := updateServer(t, false)
	_, raw := do(t, srv, http.MethodGet, "/api/v1/system/updates", nil)
	var st sysupdate.Status
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.Available || !strings.Contains(st.Unavailable, "root") {
		t.Errorf("status = %+v, want an honest explanation", st)
	}
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/system/updates/check", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("check: %d %s, want it refused with a reason", resp.StatusCode, raw)
	}
}

func TestSystemUpdateEndpointsNeedTheirRoles(t *testing.T) {
	t.Parallel()
	srv, _, as := updateServer(t, true)
	// Sign in as somebody who may only look, which replaces the admin's
	// cookie in the jar.
	if err := as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "watcher", Password: testPassword}); resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d %s", resp.StatusCode, raw)
	}
	for _, path := range []string{"/api/v1/system/updates/apply", "/api/v1/system/reboot"} {
		if resp, raw := do(t, srv, http.MethodPost, path, nil); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d %s, want 403 for a viewer", path, resp.StatusCode, raw)
		}
	}
	// Reading is still allowed: knowing the router is behind is not a
	// privileged act.
	if resp, _ := do(t, srv, http.MethodGet, "/api/v1/system/updates", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("read: %d, want a viewer to see what is waiting", resp.StatusCode)
	}
}

func TestSystemUpdatesAreHiddenWithoutAPackageManager(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as}))
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir)); resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	if resp, _ := do(t, srv, http.MethodGet, "/api/v1/system/updates", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503 where nothing drives a package manager", resp.StatusCode)
	}
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/model"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/services"
	"ostiole/internal/store"
	"ostiole/internal/tailscale"
	"ostiole/internal/tspkg"
)

// pkgHost is the router the runner thinks it is on.
type pkgHost struct{ unavailable, stale bool }

func (h pkgHost) Available() bool { return !h.unavailable }
func (pkgHost) Origin() string    { return "tailscale" }
func (h pkgHost) RepoStale() bool { return h.stale }

// countHost counts the questions the runner puts to the host, which every
// status starts with.
type countHost struct {
	pkgHost
	asked *atomic.Int32
}

func (h countHost) Available() bool {
	h.asked.Add(1)
	return h.pkgHost.Available()
}

// pkgJobs refuses every job with err, which is how a failed install shows.
type pkgJobs struct{ err error }

func (j pkgJobs) StartJob(context.Context, string, []string, time.Duration) (tspkg.Job, error) {
	return nil, j.err
}
func (pkgJobs) AttachJob(context.Context, string) (tspkg.Job, bool) { return nil, false }

// pkgRig is a server with the package runner behind it, and the handler to
// send requests to as each of two signed-in accounts from any address.
type pkgRig struct {
	h        http.Handler
	dir      string
	backend  *services.Tailscale
	store    *store.Store
	eng      *engine.Engine
	log      *audit.Log
	runner   *tspkg.Runner
	sessions map[string]string
}

type pkgOptions struct {
	unit  tsUnit
	cli   *tsCLI
	cfg   *model.Config
	host  pkgHost
	jobs  tspkg.Jobs
	noPkg bool
	watch TailscaleWatcher
}

func newPkgRig(t *testing.T, o pkgOptions) *pkgRig {
	t.Helper()
	dir := t.TempDir()
	st := store.New(dir)
	if o.cfg != nil {
		if _, err := st.Save(o.cfg, "table inet ostiole {}\n", store.Author{}); err != nil {
			t.Fatal(err)
		}
	}
	log := audit.Open(dir)
	eng := engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler)).WithAudit(log)
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := as.Setup("alice", testPassword); err != nil {
		t.Fatal(err)
	}
	if err := as.CreateUser("carol", testPassword, auth.RoleOperator); err != nil {
		t.Fatal(err)
	}
	backend := &services.Tailscale{
		Dir: services.TailscaleDir(dir), Cmd: o.unit,
		LookPath: func(string) string { return "/usr/sbin/tailscaled" },
	}
	if o.jobs == nil {
		o.jobs = pkgJobs{err: errors.New("no job in this test")}
	}
	rig := &pkgRig{dir: dir, backend: backend, store: st, eng: eng, log: log, sessions: map[string]string{}}
	rig.runner = &tspkg.Runner{
		Engine: eng, Store: st, Backend: backend, Jobs: o.jobs, Host: o.host, Audit: log,
		Interval: 10 * time.Millisecond, Log: slog.New(slog.DiscardHandler),
	}
	deps := Deps{Engine: eng, Auth: as, Audit: log, Tailscale: backend, Units: o.unit.systemd(), TSWatch: o.watch}
	if !o.noPkg {
		deps.TSPackage = rig.runner
	}
	if o.cli != nil {
		deps.TSClient = &tailscale.Client{Bin: "tailscale", Run: o.cli}
	}
	rig.h = Handler(deps)
	for _, name := range []string{"alice", "carol"} {
		sess, err := as.Login(name, testPassword, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		rig.sessions[name] = sess.ID
	}
	return rig
}

func (rig *pkgRig) send(as, address, method, path string, body any) *httptest.ResponseRecorder {
	var rdr *strings.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = strings.NewReader(string(raw))
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = address + ":40000"
	req.Header.Set(RequestHeader, RequestHeaderValue)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: rig.sessions[as]})
	rec := httptest.NewRecorder()
	rig.h.ServeHTTP(rec, req)
	return rec
}

func (rig *pkgRig) status(t *testing.T, address string) tailscaleStatus {
	t.Helper()
	rec := rig.send("alice", address, http.MethodGet, "/api/v1/tailscale/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d %s", rec.Code, rec.Body)
	}
	var got tailscaleStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// order leaves an order for the runner, as a committed apply would.
func (rig *pkgRig) order(t *testing.T, o services.TailscaleOrders) {
	t.Helper()
	if err := o.Save(services.TailscaleDir(rig.dir)); err != nil {
		t.Fatal(err)
	}
}

func orderByAlice() *services.TailscaleOrder {
	return &services.TailscaleOrder{Sum: "abc", At: time.Now(), By: "alice"}
}

// The runner is the only thing that says where the package stands; a daemon
// without one says it cannot.
func TestTailscaleStatusCarriesThePackage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		opts  pkgOptions
		order *services.TailscaleOrders
		state string
	}{
		{"no runner", pkgOptions{noPkg: true}, nil, tspkg.StateUnavailable},
		{"not root", pkgOptions{host: pkgHost{unavailable: true}}, nil, tspkg.StateUnavailable},
		{"nothing wanted", pkgOptions{cfg: model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "10.0.0.1/24", WAN: "eth0"})}, nil, tspkg.StateAbsent},
		{"an install ordered", pkgOptions{cfg: tailscaleConfig()}, &services.TailscaleOrders{Install: orderByAlice()}, tspkg.StateInstalling},
		{"a removal ordered", pkgOptions{cfg: tailscaleConfig(), unit: tsUnit{installed: true}}, &services.TailscaleOrders{Remove: orderByAlice()}, tspkg.StateRemoving},
		{"installed and in use", pkgOptions{cfg: tailscaleConfig(), unit: tsUnit{installed: true, active: true}}, nil, tspkg.StateInstalled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rig := newPkgRig(t, tc.opts)
			if tc.order != nil {
				rig.order(t, *tc.order)
			}
			if got := rig.status(t, "192.0.2.1").Package; got.State != tc.state || got.Origin == "" {
				t.Errorf("package = %+v, want state %s and an origin", got, tc.state)
			}
		})
	}
}

// The page cannot tell from the address bar whether a peer reached the
// router over the tailnet, so the server says.
func TestViaTailnet(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		remote string
		want   bool
	}{
		{"100.64.0.1:1", true},
		{"100.127.255.254:1", true},
		{"[fd7a:115c:a1e0::5]:1", true},
		{"[fd7a:115c:a1e0:ab12:4843:cd96:6200:1]:1", true},
		{"[::ffff:100.100.1.2]:1", true},
		{"100.63.255.255:1", false},
		{"100.128.0.0:1", false},
		{"192.0.2.1:1", false},
		{"[2001:db8::1]:1", false},
		{"[fd7a:115c:a1e1::1]:1", false},
		{"not an address", false},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.remote
		if got := viaTailnet(req); got != tc.want {
			t.Errorf("viaTailnet(%q) = %v, want %v", tc.remote, got, tc.want)
		}
	}

	rig := newPkgRig(t, pkgOptions{})
	if !rig.status(t, "100.101.102.103").ViaTailnet {
		t.Error("a tailnet client was not told it came over the tailnet")
	}
	if rig.status(t, "192.0.2.77").ViaTailnet {
		t.Error("a LAN client was told it came over the tailnet")
	}
}

// A login waits for the package, and says why in the package's own terms.
func TestTailscaleLoginRefusals(t *testing.T) {
	t.Parallel()
	login := func(t *testing.T, rig *pkgRig) string {
		t.Helper()
		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("login: %d %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	cli := &tsCLI{status: tsRunningStatus}

	t.Run("an install under way", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli})
		rig.order(t, services.TailscaleOrders{Install: orderByAlice()})
		if got := login(t, rig); !strings.Contains(got, "Tailscale is still being installed") {
			t.Errorf("error = %s", got)
		}
	})
	t.Run("a removal under way", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}})
		rig.order(t, services.TailscaleOrders{Remove: orderByAlice()})
		if got := login(t, rig); !strings.Contains(got, "Tailscale is being removed; try again in a minute") {
			t.Errorf("error = %s", got)
		}
	})
	t.Run("a removal waiting for an apply, with the package there", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}})
		rig.order(t, services.TailscaleOrders{Remove: orderByAlice()})
		pendingApply(t, rig)
		if got := rig.status(t, "192.0.2.1").Package.State; got != tspkg.StateWaitingApply {
			t.Fatalf("state = %s, want waiting-apply", got)
		}
		if got := login(t, rig); !strings.Contains(got, "Tailscale is waiting to be removed") {
			t.Errorf("error = %s", got)
		}
	})
	t.Run("a removal waiting for an apply, with the package gone", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli})
		rig.order(t, services.TailscaleOrders{Remove: orderByAlice()})
		pendingApply(t, rig)
		got := login(t, rig)
		if !strings.Contains(got, "Tailscale is waiting to be removed") || strings.Contains(got, "installed") {
			t.Errorf("error = %s", got)
		}
	})
	t.Run("an install waiting for an apply", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli})
		rig.order(t, services.TailscaleOrders{Install: orderByAlice()})
		pendingApply(t, rig)
		if got := login(t, rig); !strings.Contains(got, "Tailscale is still being installed") {
			t.Errorf("error = %s", got)
		}
	})
	t.Run("an install that failed", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, jobs: pkgJobs{err: errors.New("the repository could not be read")}})
		rig.order(t, services.TailscaleOrders{Install: orderByAlice()})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); rig.runner.Run(ctx) }()
		t.Cleanup(func() { cancel(); <-done })
		waitFor(t, func() bool { return rig.status(t, "192.0.2.1").Package.State == tspkg.StateInstallFailed }, "the install never failed")
		got := login(t, rig)
		if !strings.Contains(got, "Tailscale could not be installed: the repository could not be read") {
			t.Errorf("error = %s", got)
		}
		if strings.Contains(got, "repair") {
			t.Errorf("the error still names the repair command: %s", got)
		}
	})
	t.Run("a router that cannot install it", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, noPkg: true})
		if got := login(t, rig); !strings.Contains(got, "This router cannot install Tailscale from here") {
			t.Errorf("error = %s", got)
		}
	})
}

// landingEngine runs before first, as a commit that lands while the retry
// waits for the engine to be idle.
type landingEngine struct {
	*engine.Engine
	before func()
}

func (l landingEngine) WhileIdle(fn func() error) (engine.Idle, error) {
	l.before()
	return l.Engine.WhileIdle(fn)
}

func TestTailscalePackageRetry(t *testing.T) {
	t.Parallel()
	jobs := pkgJobs{err: errors.New("the repository could not be read")}
	retry := func(rig *pkgRig, as string) *httptest.ResponseRecorder {
		return rig.send(as, "192.0.2.1", http.MethodPost, "/api/v1/tailscale/package/retry", nil)
	}

	t.Run("an operator is refused", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), jobs: jobs})
		if rec := retry(rig, "carol"); rec.Code != http.StatusForbidden {
			t.Fatalf("retry as an operator: %d %s", rec.Code, rec.Body)
		}
		events, _ := rig.log.Events()
		for _, e := range events {
			if e.Action == audit.TailscaleRetry {
				t.Errorf("a refused retry was audited: %+v", e)
			}
		}
	})
	t.Run("an administrator's is audited and answers the status", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), jobs: jobs})
		rig.order(t, services.TailscaleOrders{Install: orderByAlice()})
		rec := retry(rig, "alice")
		if rec.Code != http.StatusOK {
			t.Fatalf("retry: %d %s", rec.Code, rec.Body)
		}
		var got tailscaleStatus
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Package.State != tspkg.StateInstalling {
			t.Errorf("package = %+v", got.Package)
		}
		var seen bool
		events, _ := rig.log.Events()
		for _, e := range events {
			if e.Action == audit.TailscaleRetry {
				seen = true
				if e.By.Name != "alice" {
					t.Errorf("retry by %+v, want alice", e.By)
				}
				if e.Detail != "" {
					t.Errorf("retry detail = %q, want none for a job that was only tried again", e.Detail)
				}
			}
		}
		if !seen {
			t.Errorf("no %s event in %+v", audit.TailscaleRetry, events)
		}
	})
	t.Run("a package that went missing is ordered in the administrator's name", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), jobs: jobs})
		// The last apply left Tailscale on, and the package is not there.
		if err := writeTSEnv(rig.dir); err != nil {
			t.Fatal(err)
		}
		if got := rig.status(t, "192.0.2.1").Package.State; got != tspkg.StateMissing {
			t.Fatalf("state = %s, want missing", got)
		}
		if rec := retry(rig, "alice"); rec.Code != http.StatusOK {
			t.Fatalf("retry: %d %s", rec.Code, rec.Body)
		}
		orders, err := services.LoadTailscaleOrders(services.TailscaleDir(rig.dir))
		if err != nil || orders.Install == nil || orders.Install.By != "alice" {
			t.Errorf("orders = %+v, %v", orders, err)
		}
		events, _ := rig.log.Events()
		var seen bool
		for _, e := range events {
			if e.Action == audit.TailscaleRetry {
				seen = true
				if e.Detail != "install" {
					t.Errorf("retry detail = %q, want install", e.Detail)
				}
			}
		}
		if !seen {
			t.Errorf("no %s event in %+v", audit.TailscaleRetry, events)
		}
	})
	t.Run("a package that went missing but was ordered meanwhile is audited as a retry only", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), jobs: jobs})
		if err := writeTSEnv(rig.dir); err != nil {
			t.Fatal(err)
		}
		// A commit's install order lands between the page's look and the retry.
		rig.runner.Engine = landingEngine{Engine: rig.eng, before: func() {
			rig.order(t, services.TailscaleOrders{Install: &services.TailscaleOrder{Sum: "abc", At: time.Now(), By: "bob"}})
		}}
		if rec := retry(rig, "alice"); rec.Code != http.StatusOK {
			t.Fatalf("retry: %d %s", rec.Code, rec.Body)
		}
		orders, err := services.LoadTailscaleOrders(services.TailscaleDir(rig.dir))
		if err != nil || orders.Install == nil || orders.Install.By != "bob" {
			t.Errorf("orders = %+v, %v, want bob's install left as it was", orders, err)
		}
		events, _ := rig.log.Events()
		var seen bool
		for _, e := range events {
			if e.Action == audit.TailscaleRetry {
				seen = true
				if e.Detail != "" {
					t.Errorf("retry detail = %q, want none: no install was ordered", e.Detail)
				}
			}
		}
		if !seen {
			t.Errorf("no %s event in %+v", audit.TailscaleRetry, events)
		}
	})
	t.Run("a router that cannot install it answers 400", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{noPkg: true})
		if rec := retry(rig, "alice"); rec.Code != http.StatusBadRequest {
			t.Fatalf("retry: %d %s", rec.Code, rec.Body)
		}
	})
	t.Run("an apply waiting for its confirm answers 400 with the reason", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), jobs: jobs})
		pendingApply(t, rig)
		rec := retry(rig, "alice")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tspkg.ErrNotIdle.Error()) {
			t.Fatalf("retry: %d %s", rec.Code, rec.Body)
		}
	})
}

// The order to remove or install Tailscale comes from what the router runs,
// so an operator may not apply a configuration that differs from it on
// Tailscale, whatever the saved configuration says (D16).
func TestOperatorMayNotApplyWhatTurnsTailscaleOnOrOff(t *testing.T) {
	t.Parallel()
	off := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "10.0.0.1/24", WAN: "eth0"})
	for _, tc := range []struct {
		name    string
		saved   *model.Config
		applied bool
		next    *model.Config
		as      string
		refused bool
	}{
		{"saved off, running, keeps it off", off, true, off, "carol", true},
		{"saved on, not running, keeps it on", tailscaleConfig(), false, tailscaleConfig(), "carol", true},
		{"saved off, not running, turns it on", off, false, tailscaleConfig(), "carol", true},
		{"saved on, running, turns it off", tailscaleConfig(), true, off, "carol", true},
		{"saved on, running, keeps it on", tailscaleConfig(), true, tailscaleConfig(), "carol", false},
		{"saved off, not running, keeps it off", off, false, off, "carol", false},
		{"an administrator, saved off, running, keeps it off", off, true, off, "alice", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rig := newPkgRig(t, pkgOptions{cfg: tc.saved})
			if tc.applied {
				if err := writeTSEnv(rig.dir); err != nil {
					t.Fatal(err)
				}
			}
			rec := rig.send(tc.as, "192.0.2.1", http.MethodPost, "/api/v1/check", configRequest{Config: (*draftConfig)(tc.next)})
			if !tc.refused {
				if rec.Code != http.StatusOK {
					t.Fatalf("check: %d %s", rec.Code, rec.Body)
				}
				return
			}
			if rec.Code != http.StatusForbidden || strings.Count(rec.Body.String(), "Tailscale on or off") != 1 {
				t.Fatalf("check: %d %s, want 403 naming Tailscale on or off once", rec.Code, rec.Body)
			}
		})
	}
}

// pendingApply leaves an apply waiting for its confirm.
func pendingApply(t *testing.T, rig *pkgRig) {
	t.Helper()
	cfg := tailscaleConfig()
	cfg.System.Hostname = "other"
	if _, err := rig.eng.Apply(context.Background(), cfg, engine.ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rig.eng.Revert(context.Background(), audit.Actor{}) })
}

// writeTSEnv is what an apply that turned Tailscale on leaves behind.
func writeTSEnv(dir string) error {
	tsDir := services.TailscaleDir(dir)
	if err := os.MkdirAll(tsDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(tsDir, "env"), []byte("TS_PORT=41641\n"), 0o600)
}

// The dashboard says nothing about a daemon that is not meant to run, and
// raises its own warning for a package job that failed or a package that went
// missing.
func TestTailscalePackageWarnings(t *testing.T) {
	t.Parallel()
	down := install.UnitStates{}
	tile := func() []ServiceState {
		return []ServiceState{{Name: "Tailscale", Unit: services.TailscaleUnit, State: stateMissing, Want: true}}
	}
	inactive := func() []ServiceState {
		return []ServiceState{{Name: "Tailscale", Unit: services.TailscaleUnit, State: stateInactive, Want: true}}
	}
	titles := func(ws []Warning) []string {
		var out []string
		for _, w := range ws {
			out = append(out, w.Title)
		}
		return out
	}
	onlyServiceDown := func(ws []Warning) []Warning {
		return slices.DeleteFunc(ws, func(w Warning) bool { return w.Kind != "service-down" })
	}
	run := func(t *testing.T, rig *pkgRig, svcs []ServiceState) []Warning {
		t.Helper()
		a := &api{engine: rig.eng, tsPackage: rig.runner, audit: rig.log}
		return onlyServiceDown(a.warnings(context.Background(), tailscaleConfig(), engine.Status{}, svcs, nil, down, tailscale.Link{}))
	}

	t.Run("an install under way", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig()})
		rig.order(t, services.TailscaleOrders{Install: orderByAlice()})
		if got := titles(run(t, rig, tile())); len(got) != 0 {
			t.Errorf("warnings = %q, want none", got)
		}
	})
	t.Run("installed, stopped", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), unit: tsUnit{installed: true}})
		if got := titles(run(t, rig, inactive())); len(got) != 1 || got[0] != "Tailscale is not running" {
			t.Errorf("warnings = %q, want the daemon's", got)
		}
	})
	t.Run("a removal under way keeps the daemon's quiet", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), unit: tsUnit{installed: true}})
		rig.order(t, services.TailscaleOrders{Remove: orderByAlice()})
		if got := titles(run(t, rig, inactive())); len(got) != 0 {
			t.Errorf("warnings = %q, want none", got)
		}
	})
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig()})
		if err := writeTSEnv(rig.dir); err != nil {
			t.Fatal(err)
		}
		got := run(t, rig, tile())
		if len(got) != 1 || got[0].Title != "Tailscale is not installed" || !strings.Contains(got[0].Detail, "VPN › Tailscale") {
			t.Errorf("warnings = %+v", got)
		}
	})
	t.Run("an install and a removal that failed", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			order services.TailscaleOrders
			unit  tsUnit
			title string
		}{
			{services.TailscaleOrders{Install: orderByAlice()}, tsUnit{}, "Tailscale could not be installed"},
			{services.TailscaleOrders{Remove: orderByAlice()}, tsUnit{installed: true}, "Tailscale could not be removed"},
		} {
			rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), unit: tc.unit, jobs: pkgJobs{err: errors.New("the repository could not be read")}})
			rig.order(t, tc.order)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); rig.runner.Run(ctx) }()
			waitFor(t, func() bool {
				s := rig.runner.Status(ctx).State
				return s == tspkg.StateInstallFailed || s == tspkg.StateRemoveFailed
			}, "the job never failed")
			got := run(t, rig, nil)
			cancel()
			<-done
			if len(got) != 1 || got[0].Title != tc.title || !strings.Contains(got[0].Detail, "the repository could not be read. Details under VPN › Tailscale.") {
				t.Errorf("%s: warnings = %+v", tc.title, got)
			}
		}
	})
	t.Run("a key rotation that failed", func(t *testing.T) {
		t.Parallel()
		rig := newPkgRig(t, pkgOptions{
			cfg: tailscaleConfig(), unit: tsUnit{installed: true, active: true}, host: pkgHost{stale: true},
			jobs: pkgJobs{err: errors.New("the signing key could not be read")},
		})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); rig.runner.Run(ctx) }()
		waitFor(t, func() bool { return rig.runner.Status(ctx).Error != "" }, "the rotation never failed")
		got := run(t, rig, nil)
		cancel()
		<-done
		if len(got) != 1 || got[0].Title != "Tailscale's repository key could not be replaced" ||
			!strings.Contains(got[0].Detail, "the signing key could not be read. Details under VPN › Tailscale.") {
			t.Errorf("warnings = %+v", got)
		}
	})
	t.Run("no runner", func(t *testing.T) {
		t.Parallel()
		a := &api{}
		got := titles(onlyServiceDown(a.warnings(context.Background(), tailscaleConfig(), engine.Status{}, tile(), nil, down, tailscale.Link{})))
		if len(got) != 0 {
			t.Errorf("warnings = %q, want none from a router that cannot run the package", got)
		}
	})
}

// A router that never had Tailscale is not asked where the package stands on
// every poll of the dashboard and every tick of the notifier.
func TestTailscalePackageIsAskedOnlyWhereTailscaleIsInPlay(t *testing.T) {
	t.Parallel()
	off := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "10.0.0.1/24", WAN: "eth0"})
	disabled := tailscaleConfig()
	disabled.Interfaces[1].Enabled = false
	units := install.ReadUnits(context.Background(), fakeUnits{state: map[string][2]string{
		services.Unit: {"active", "enabled"},
	}}, services.Unit, services.TailscaleUnit)
	for _, tc := range []struct {
		name  string
		cfg   *model.Config
		env   bool
		order *services.TailscaleOrders
		asked bool
	}{
		{"nothing of Tailscale", off, false, nil, false},
		{"no configuration", nil, false, nil, false},
		{"an interface that is off", disabled, false, nil, false},
		{"Tailscale on in the configuration", tailscaleConfig(), false, nil, true},
		{"the last apply left it on", off, true, nil, true},
		{"a removal ordered", off, false, &services.TailscaleOrders{Remove: orderByAlice()}, true},
		{"an install ordered", off, false, &services.TailscaleOrders{Install: orderByAlice()}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rig := newPkgRig(t, pkgOptions{cfg: tc.cfg})
			asked := &atomic.Int32{}
			rig.runner.Host = countHost{pkgHost: pkgHost{}, asked: asked}
			if tc.env {
				if err := writeTSEnv(rig.dir); err != nil {
					t.Fatal(err)
				}
			}
			if tc.order != nil {
				rig.order(t, *tc.order)
			}
			a := &api{engine: rig.eng, tsPackage: rig.runner, audit: rig.log, tailscale: &services.Tailscale{Dir: services.TailscaleDir(rig.dir)}}
			a.warnings(context.Background(), tc.cfg, engine.Status{}, nil, nil, units, tailscale.Link{})
			if got := asked.Load() > 0; got != tc.asked {
				t.Errorf("the package was asked = %v, want %v", got, tc.asked)
			}
		})
	}

	// The tile is the dashboard's only when the configuration has the interface.
	for _, tc := range []struct {
		name  string
		cfg   *model.Config
		asked bool
	}{
		{"a tile for nothing", off, false},
		{"a tile for an interface that is off", disabled, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rig := newPkgRig(t, pkgOptions{cfg: tc.cfg})
			asked := &atomic.Int32{}
			rig.runner.Host = countHost{pkgHost: pkgHost{}, asked: asked}
			a := &api{engine: rig.eng, tsPackage: rig.runner, audit: rig.log, tailscale: &services.Tailscale{Dir: services.TailscaleDir(rig.dir)}}
			a.serviceStates(context.Background(), tc.cfg, units, tailscale.Link{})
			if got := asked.Load() > 0; got != tc.asked {
				t.Errorf("the package was asked = %v, want %v", got, tc.asked)
			}
		})
	}
}

// Where the daemon's unit is not, the tile says what the package is doing in
// place of an instruction to run a command.
func TestTailscaleTileSaysWhereThePackageStands(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		state tspkg.Status
		want  string
	}{
		{tspkg.Status{State: tspkg.StateInstalling}, "Tailscale is being installed."},
		{tspkg.Status{State: tspkg.StateWaitingConfirmOn}, "Tailscale is installed once the apply is confirmed."},
		{tspkg.Status{State: tspkg.StateInstallFailed, Error: "no route"}, "Tailscale could not be installed: no route"},
		{tspkg.Status{State: tspkg.StateMissing}, "Install it under VPN › Tailscale."},
		{tspkg.Status{State: tspkg.StateUnavailable}, "This router cannot install Tailscale from here."},
		{tspkg.Status{State: tspkg.StateAbsent}, "Tailscale is installed when it is turned on."},
	} {
		if got := tailscalePackageNote(tc.state); !strings.Contains(got, tc.want) {
			t.Errorf("%s: note = %q, want %q", tc.state.State, got, tc.want)
		}
		if strings.Contains(tailscalePackageNote(tc.state), "repair") {
			t.Errorf("%s: the tile still names the repair command", tc.state.State)
		}
	}
}

// The tile for a daemon whose unit is not there says where the package
// stands, not what to run.
func TestTailscaleTileNamesThePackageNotTheRepairCommand(t *testing.T) {
	t.Parallel()
	rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig()})
	rig.order(t, services.TailscaleOrders{Install: orderByAlice()})
	a := &api{tailscale: &services.Tailscale{}, tsPackage: rig.runner}
	units := install.ReadUnits(context.Background(), fakeUnits{state: map[string][2]string{
		services.Unit: {"active", "enabled"},
	}}, services.Unit, services.TailscaleUnit)
	for _, s := range a.serviceStates(context.Background(), tailscaleConfig(), units, tailscale.Link{}) {
		if s.Unit != services.TailscaleUnit {
			continue
		}
		if s.State != stateMissing || s.Detail != "Tailscale is being installed." {
			t.Errorf("tile = %+v", s)
		}
		return
	}
	t.Error("no Tailscale tile")
}

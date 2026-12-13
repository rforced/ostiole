package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/services"
	"ostiole/internal/store"
	"ostiole/internal/tailscale"
)

// tsUnit answers `systemctl cat` and `is-active` for the Tailscale unit.
type tsUnit struct {
	installed bool
	active    bool
}

func (u tsUnit) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	switch {
	case len(args) >= 1 && args[0] == "cat":
		if u.installed {
			return []byte("[Unit]"), nil
		}
		return nil, errors.New("no such unit")
	case len(args) >= 1 && args[0] == "is-active":
		if u.active {
			return []byte("active\n"), nil
		}
		return []byte("inactive\n"), errors.New("exit 3")
	}
	return nil, nil
}

// systemd answers the two calls the status strip and the dashboard make
// about every unit, from the same state.
func (u tsUnit) systemd() fakeUnits {
	state := map[string][2]string{}
	if u.installed {
		active := "inactive"
		if u.active {
			active = "active"
		}
		state[services.TailscaleUnit] = [2]string{active, "enabled"}
	}
	return fakeUnits{state: state}
}

// tsCLI is the tailscale command line, answering with canned output. A
// login goes on in its own goroutine, so the record is locked.
type tsCLI struct {
	status  string
	statErr error
	stream  string
	// hold, when set, keeps tailscale up running until it is closed; upErr
	// is how it then ends. With endOnCancel, up also ends, as "up-ended", when
	// its context does, as the real one is killed.
	hold        chan struct{}
	upErr       error
	endOnCancel bool

	mu    sync.Mutex
	calls [][]string
	upCtx context.Context
	// upAt is when up was run.
	upAt time.Time
	// key is what the key file up was pointed at held when up started.
	key string
}

// loginEnded waits for the context of tailscale up to end. The handler ends it
// last, once it has pushed the preferences or decided not to.
func (c *tsCLI) loginEnded(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	ctx := c.upCtx
	c.mu.Unlock()
	if ctx == nil {
		t.Fatal("up was never run")
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the login never ended")
	}
}

func (c *tsCLI) note(name string, args []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, append([]string{name}, args...))
}

func (c *tsCLI) ran(verb string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, call := range c.calls {
		if len(call) > 1 && call[1] == verb {
			return strings.Join(call, " "), true
		}
	}
	return "", false
}

func (c *tsCLI) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	c.note(name, args)
	if len(args) > 0 && args[0] == "status" {
		return []byte(c.status), c.statErr
	}
	return nil, nil
}

func (c *tsCLI) Stream(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	c.note(name, args)
	c.mu.Lock()
	c.upCtx, c.upAt = ctx, time.Now()
	for _, arg := range args {
		if path, ok := strings.CutPrefix(arg, "--auth-key=file:"); ok {
			raw, _ := os.ReadFile(path)
			c.key = string(raw)
		}
	}
	c.mu.Unlock()
	return io.NopCloser(strings.NewReader(c.stream)), func() error {
		if c.hold != nil && c.endOnCancel {
			select {
			case <-c.hold:
			case <-ctx.Done():
				c.note(name, []string{"up-ended"})
				return ctx.Err()
			}
		} else if c.hold != nil {
			<-c.hold
		}
		return c.upErr
	}, nil
}

func (c *tsCLI) keyRead() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.key
}

// at is where the first call of verb is in the order of the calls, -1 when
// there is none.
func (c *tsCLI) at(verb string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.IndexFunc(c.calls, func(call []string) bool { return len(call) > 1 && call[1] == verb })
}

const tsRunningStatus = `{"BackendState":"Running","TailscaleIPs":["100.101.102.103"],
"Self":{"HostName":"fw","DNSName":"fw.tail1.ts.net."},
"CurrentTailnet":{"Name":"example.com","MagicDNSSuffix":"tail1.ts.net"},
"Peer":{"a":{"HostName":"phone","Online":false},"b":{"HostName":"laptop","Online":true}}}`

// markApplied leaves what an apply of cfg, with Tailscale on, leaves: the
// environment file the daemon's unit reads and the preference list.
func markApplied(t *testing.T, ts *services.Tailscale, cfg *model.Config) {
	t.Helper()
	if err := os.MkdirAll(ts.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := ts.Render(cfg)
	if err != nil || len(files) == 0 {
		t.Fatalf("render: %v %v", files, err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(ts.Dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func newTailscaleServer(t *testing.T, unit tsUnit, cli *tsCLI, cfg *model.Config) (*httptest.Server, *auth.Service) {
	t.Helper()
	dir := t.TempDir()
	st := store.New(dir)
	if cfg != nil {
		if _, err := st.Save(cfg, "table inet ostiole {}\n", store.Author{}); err != nil {
			t.Fatal(err)
		}
	}
	eng := engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	ts := &services.Tailscale{Dir: dir, Cmd: unit, LookPath: func(string) string { return "/usr/sbin/tailscaled" }}
	if cfg != nil && cfg.TailscaleEnabled() {
		markApplied(t, ts, cfg)
	}
	deps := Deps{Engine: eng, Auth: as, Tailscale: ts, Units: unit.systemd()}
	if cli != nil {
		deps.TSClient = &tailscale.Client{Bin: "tailscale", Run: cli}
	}
	srv := httptest.NewServer(Handler(deps))
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir)); resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	return srv, as
}

func tailscaleConfig() *model.Config {
	return &model.Config{
		Version: model.SchemaVersion,
		System:  model.System{Hostname: "fw", Management: model.Management{WebPort: 443, SSHPort: 22}},
		Zones:   []model.Zone{{Name: "lan", AntiLockout: model.AntiLockout{Enabled: true}}, {Name: "tailnet"}},
		Interfaces: []model.Interface{
			{Name: "eth1", Zone: "lan", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.1.1/24"},
				IPv6: model.IPv6{Mode: model.AddrNone}},
			{Name: model.TailscaleDevice, Zone: "tailnet", Enabled: true,
				IPv4:      model.IPv4{Mode: model.AddrNone},
				IPv6:      model.IPv6{Mode: model.AddrNone},
				Tailscale: &model.Tailscale{Port: 41641, Hostname: "fw"}},
		},
		NAT: model.NAT{Outbound: model.OutboundNAT{Mode: model.OutboundAutomatic}},
	}
}

func getTailscaleStatus(t *testing.T, srv *httptest.Server) tailscaleStatus {
	t.Helper()
	resp, raw := do(t, srv, http.MethodGet, "/api/v1/tailscale/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: %d %s", resp.StatusCode, raw)
	}
	var got tailscaleStatus
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// A router without the daemon answers the status route rather than
// failing it: the page has a line for every one of these.
func TestTailscaleStatusIsNeverAnError(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		unit    tsUnit
		cli     *tsCLI
		setUp   bool
		running bool
	}{
		{"no unit", tsUnit{}, &tsCLI{status: tsRunningStatus}, false, false},
		{"unit but stopped", tsUnit{installed: true}, &tsCLI{status: tsRunningStatus}, true, false},
		{"no client", tsUnit{installed: true, active: true}, nil, true, false},
		{"daemon will not answer", tsUnit{installed: true, active: true},
			&tsCLI{statErr: errors.New("exit 1")}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := newTailscaleServer(t, tc.unit, tc.cli, nil)
			got := getTailscaleStatus(t, srv)
			if got.SetUp != tc.setUp || got.Running != tc.running {
				t.Errorf("setUp/running = %v/%v, want %v/%v", got.SetUp, got.Running, tc.setUp, tc.running)
			}
			if got.Peers == nil || got.IPs == nil || got.Health == nil {
				t.Errorf("a list came back null: %+v", got)
			}
		})
	}
}

// An online peer carries a zero LastSeen rather than no field, and a node
// that has not logged in carries a zero KeyExpiry. Neither is a date.
func TestTailscaleStatusDropsTheZeroTimes(t *testing.T) {
	t.Parallel()
	const raw = `{"BackendState":"Running","Self":{"HostName":"fw","KeyExpiry":"0001-01-01T00:00:00Z"},
"Peer":{"a":{"HostName":"laptop","Online":true,"LastSeen":"0001-01-01T00:00:00Z"}}}`
	srv, _ := newTailscaleServer(t, tsUnit{installed: true, active: true}, &tsCLI{status: raw}, nil)
	got := getTailscaleStatus(t, srv)
	if got.KeyExpiry != nil {
		t.Errorf("KeyExpiry = %v, want none", got.KeyExpiry)
	}
	if len(got.Peers) != 1 || got.Peers[0].LastSeen != nil {
		t.Errorf("peers = %+v, want no last seen", got.Peers)
	}
}

// Relay is a peer's DERP home region and stays set on a direct
// connection, so the path is only knowable while traffic is flowing.
// Reporting it any other way calls an idle direct peer relayed.
func TestTailscaleStatusReportsThePathOnlyWhenActive(t *testing.T) {
	t.Parallel()
	const raw = `{"BackendState":"Running","Peer":{
"a":{"HostName":"direct","Online":true,"Active":true,"Relay":"ord","CurAddr":"203.0.113.9:41641"},
"b":{"HostName":"relayed","Online":true,"Active":true,"Relay":"ord","CurAddr":""},
"c":{"HostName":"idle","Online":true,"Active":false,"Relay":"ord","CurAddr":""}}}`
	srv, _ := newTailscaleServer(t, tsUnit{installed: true, active: true}, &tsCLI{status: raw}, nil)

	got := map[string]tailscalePeer{}
	for _, p := range getTailscaleStatus(t, srv).Peers {
		got[p.HostName] = p
	}
	if p := got["direct"]; !p.Active || p.DirectAddr != "203.0.113.9:41641" || p.Relay != "ord" {
		t.Errorf("direct peer = %+v, want active with both the endpoint and its home region", p)
	}
	if p := got["relayed"]; !p.Active || p.DirectAddr != "" {
		t.Errorf("relayed peer = %+v", p)
	}
	if p := got["idle"]; p.Active {
		t.Errorf("idle peer = %+v, want active false", p)
	}
}

func TestTailscaleStatusReportsTheTailnet(t *testing.T) {
	t.Parallel()
	srv, _ := newTailscaleServer(t, tsUnit{installed: true, active: true}, &tsCLI{status: tsRunningStatus}, nil)
	got := getTailscaleStatus(t, srv)
	if !got.Running || got.State != tailscale.StateRunning {
		t.Fatalf("status = %+v", got)
	}
	if got.DNSName != "fw.tail1.ts.net." || got.Tailnet != "example.com" {
		t.Errorf("node = %q on %q", got.DNSName, got.Tailnet)
	}
	// The ones that are up come first, so the table does not reshuffle.
	if len(got.Peers) != 2 || got.Peers[0].HostName != "laptop" || got.Peers[1].HostName != "phone" {
		t.Errorf("peers = %+v", got.Peers)
	}
}

func TestTailscaleLoginReturnsTheAuthURL(t *testing.T) {
	t.Parallel()
	cli := &tsCLI{
		status: tsRunningStatus,
		stream: `{"AuthURL":"https://login.tailscale.com/a/abc"}` + "\n",
	}
	srv, _ := newTailscaleServer(t, tsUnit{installed: true, active: true}, cli, tailscaleConfig())

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-x"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d %s", resp.StatusCode, raw)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["authUrl"] != "https://login.tailscale.com/a/abc" {
		t.Errorf("answer = %v", got)
	}
	argv, ok := cli.ran("up")
	if !ok {
		t.Fatal("up was never run")
	}
	for _, want := range []string{"--reset", "--hostname=fw", "--netfilter-mode=off", "--auth-key=file:"} {
		if !strings.Contains(argv, want) {
			t.Errorf("missing %s in %s", want, argv)
		}
	}
	if strings.Contains(argv, "tskey-x") || cli.keyRead() != "tskey-x" {
		t.Errorf("up = %q with a key file holding %q, want the key in the file only", argv, cli.keyRead())
	}
	// up does not define these, so giving them to it would fail the login.
	for _, never := range []string{"--auto-update", "--update-check", "--webclient"} {
		if strings.Contains(argv, never) {
			t.Errorf("up was given %s: %s", never, argv)
		}
	}
	// They are pushed once the node is up, because --reset took them back
	// to defaults and one of those phones home.
	waitFor(t, func() bool {
		argv, ok := cli.ran("set")
		return ok && strings.Contains(argv, "--update-check=false")
	}, "the preferences up does not take were never pushed")
}

// A login that fails has already had --reset applied, so the preferences
// that phone home are pushed back all the same.
func TestTailscaleLoginThatFailsStillPushesThePreferences(t *testing.T) {
	t.Parallel()
	cli := &tsCLI{
		status: tsRunningStatus,
		stream: "{\n\t\"Error\": \"invalid key: not found\"\n}\n",
	}
	srv, _ := newTailscaleServer(t, tsUnit{installed: true, active: true}, cli, tailscaleConfig())

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-wrong"})
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("login with a refused key: %d %s", resp.StatusCode, raw)
	}
	waitFor(t, func() bool {
		argv, ok := cli.ran("set")
		return ok && strings.Contains(argv, "--update-check=false")
	}, "the preferences up does not take were not pushed after a failed login")
}

// waitFor polls until cond holds, for work a handler left running behind
// it.
func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	for range 100 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error(msg)
}

// A login joins the router to a tailnet of the caller's choosing, so it is the
// administrator's, like a logout.
func TestTailscaleLoginIsAdminOnly(t *testing.T) {
	t.Parallel()
	cli := &tsCLI{
		status: tsRunningStatus,
		stream: `{"AuthURL":"https://login.tailscale.com/a/abc"}` + "\n",
	}
	srv, as := newTailscaleServer(t, tsUnit{installed: true, active: true}, cli, tailscaleConfig())
	if err := as.CreateUser("hand", testPassword, auth.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/auth/login",
		credentials{Username: "hand", Password: testPassword}); resp.StatusCode != http.StatusOK {
		t.Fatalf("sign in as the operator: %d %s", resp.StatusCode, raw)
	}
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-x"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("login as an operator: %d %s", resp.StatusCode, raw)
	}
	if _, ok := cli.ran("up"); ok {
		t.Error("an operator's login reached tailscale up")
	}
}

// The link signs the node in as whoever opens it, so a viewer or an operator
// who polls the status while an administrator logs in must not be given it.
func TestTailscaleStatusGivesTheLoginLinkOnlyToAnAdministrator(t *testing.T) {
	t.Parallel()
	const link = "https://login.tailscale.com/a/abc"
	cli := &tsCLI{status: `{"BackendState":"NeedsLogin","AuthURL":"` + link + `"}`}
	srv, as := newTailscaleServer(t, tsUnit{installed: true, active: true}, cli, nil)
	for _, name := range []string{"hand", "look"} {
		role := auth.RoleOperator
		if name == "look" {
			role = auth.RoleViewer
		}
		if err := as.CreateUser(name, testPassword, role); err != nil {
			t.Fatal(err)
		}
	}

	// The administrator who set the router up is signed in first.
	if got := getTailscaleStatus(t, srv); got.AuthURL != link || got.State != "NeedsLogin" {
		t.Errorf("administrator: state %q, authUrl %q, want the link", got.State, got.AuthURL)
	}
	for _, name := range []string{"hand", "look"} {
		if resp, raw := do(t, srv, http.MethodPost, "/api/v1/auth/login",
			credentials{Username: name, Password: testPassword}); resp.StatusCode != http.StatusOK {
			t.Fatalf("sign in as %s: %d %s", name, resp.StatusCode, raw)
		}
		if got := getTailscaleStatus(t, srv); got.AuthURL != "" || got.State != "NeedsLogin" {
			t.Errorf("%s: state %q, authUrl %q, want the state and no link", name, got.State, got.AuthURL)
		}
	}
}

// Nothing to log in until the interface is in the saved configuration.
func TestTailscaleLoginNeedsAnAppliedInterface(t *testing.T) {
	t.Parallel()
	srv, _ := newTailscaleServer(t, tsUnit{installed: true, active: true}, &tsCLI{status: tsRunningStatus}, nil)
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("login without an interface: %d %s", resp.StatusCode, raw)
	}
	if !strings.Contains(string(raw), "apply the Tailscale interface first") {
		t.Errorf("error = %s", raw)
	}
}

// The login reads the configuration, so a server without an engine says it is
// unavailable, as the other routes that read it do.
func TestTailscaleLoginNeedsTheEngine(t *testing.T) {
	t.Parallel()
	cli := &tsCLI{status: tsRunningStatus}
	srv := newTestServerWith(t, func(d *Deps) {
		d.Engine = nil
		d.Tailscale = &services.Tailscale{Dir: t.TempDir(), Cmd: tsUnit{installed: true, active: true},
			LookPath: func(string) string { return "/usr/sbin/tailscaled" }}
		d.TSClient = &tailscale.Client{Bin: "tailscale", Run: cli}
	})
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("login without an engine: %d %s", resp.StatusCode, raw)
	}
	if _, ok := cli.ran("up"); ok {
		t.Error("a login without an engine reached tailscale up")
	}
}

func TestTailscaleLogoutIsAdminOnly(t *testing.T) {
	t.Parallel()
	cli := &tsCLI{status: tsRunningStatus}
	srv, as := newTailscaleServer(t, tsUnit{installed: true, active: true}, cli, tailscaleConfig())
	if err := as.CreateUser("hand", testPassword, auth.RoleOperator); err != nil {
		t.Fatal(err)
	}

	resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/logout", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout as admin: %d %s", resp.StatusCode, raw)
	}
	if _, ok := cli.ran("logout"); !ok {
		t.Error("logout not run")
	}

	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/auth/login",
		credentials{Username: "hand", Password: testPassword}); resp.StatusCode != http.StatusOK {
		t.Fatalf("sign in as the operator: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/logout", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout as an operator: %d %s", resp.StatusCode, raw)
	}
}

// The services strip says whether the daemon is there, so the page can
// tell "not installed" from "not joined" before anything is applied.
func TestServicesStatusReportsTailscale(t *testing.T) {
	t.Parallel()
	srv, _ := newTailscaleServer(t, tsUnit{installed: true, active: true}, &tsCLI{status: tsRunningStatus}, nil)
	resp, raw := do(t, srv, http.MethodGet, "/api/v1/services/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("services status: %d %s", resp.StatusCode, raw)
	}
	var got struct {
		TailscaleSetUp   bool `json:"tailscaleSetUp"`
		TailscaleRunning bool `json:"tailscaleRunning"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.TailscaleSetUp || !got.TailscaleRunning {
		t.Errorf("services status = %+v", got)
	}
}

func TestTailscaleStatusReportsActiveExitNode(t *testing.T) {
	t.Parallel()
	const raw = `{"BackendState":"Running","Peer":{
"a":{"HostName":"ams-vps","DNSName":"ams-1.tail1.ts.net.","TailscaleIPs":["100.64.0.9"],"Online":true,"ExitNodeOption":true,"ExitNode":true}}}`
	srv, _ := newTailscaleServer(t, tsUnit{installed: true, active: true}, &tsCLI{status: raw}, nil)
	got := getTailscaleStatus(t, srv)
	if got.ExitNode != "ams-1" {
		t.Errorf("exitNode = %q, want ams-1", got.ExitNode)
	}
}

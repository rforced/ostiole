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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/notify"
	"ostiole/internal/services"
	"ostiole/internal/store"
	"ostiole/internal/tailscale"
	"ostiole/internal/tspkg"
)

type stubTSWatch struct {
	mu           sync.Mutex
	link         tailscale.Link
	linkCalls    atomic.Int32
	reloginOK    bool
	reloginCalls atomic.Int32
	settled      []bool
}

func (s *stubTSWatch) Link() tailscale.Link {
	s.linkCalls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.link
}

func (s *stubTSWatch) Relogin() (func(bool), bool) {
	s.reloginCalls.Add(1)
	s.mu.Lock()
	ok := s.reloginOK
	s.mu.Unlock()
	if !ok {
		return nil, false
	}
	return func(started bool) {
		s.mu.Lock()
		s.settled = append(s.settled, started)
		s.mu.Unlock()
	}, true
}

func (s *stubTSWatch) settledList() []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bool(nil), s.settled...)
}

// blockingSetCLI extends tsCLI so tests can block `tailscale set` and fail `Stream`.
type blockingSetCLI struct {
	tsCLI
	streamErr error
	setGate   chan struct{}
	setCalled chan struct{}
	setOnce   sync.Once
}

func (b *blockingSetCLI) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if len(args) > 0 && args[0] == "set" && b.setGate != nil {
		b.setOnce.Do(func() {
			if b.setCalled != nil {
				close(b.setCalled)
			}
		})
		<-b.setGate
	}
	return b.tsCLI.Run(ctx, name, args...)
}

func (b *blockingSetCLI) Stream(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	if b.streamErr != nil {
		b.note(name, args)
		return nil, nil, b.streamErr
	}
	return b.tsCLI.Stream(ctx, name, args...)
}

func TestTailscaleStatusReportsLinkFields(t *testing.T) {
	t.Parallel()
	since := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name      string
		link      tailscale.Link
		unit      tsUnit
		statErr   error
		wantLink  string
		wantSince string
	}{
		{"ok", tailscale.Link{State: tailscale.LinkOK}, tsUnit{installed: true, active: true}, nil, "ok", ""},
		{"off goes out empty", tailscale.Link{State: tailscale.LinkOff}, tsUnit{installed: true, active: true}, nil, "", ""},
		{"empty goes out empty", tailscale.Link{}, tsUnit{installed: true, active: true}, nil, "", ""},
		{"cut-off", tailscale.Link{State: tailscale.LinkCutOff, Since: &since}, tsUnit{installed: true, active: true}, nil, "cut-off", "2026-12-12T12:00:00Z"},
		{"removed", tailscale.Link{State: tailscale.LinkRemoved, Since: &since}, tsUnit{installed: true, active: true}, nil, "removed", "2026-12-12T12:00:00Z"},
		{"needs-login", tailscale.Link{State: tailscale.LinkNeedsLogin, Since: &since}, tsUnit{installed: true, active: true}, nil, "needs-login", "2026-12-12T12:00:00Z"},
		{"daemon does not answer still reports link", tailscale.Link{State: tailscale.LinkCutOff, Since: &since}, tsUnit{installed: true, active: true}, errors.New("exit 1"), "cut-off", "2026-12-12T12:00:00Z"},
		{"stopped unit still reports link", tailscale.Link{State: tailscale.LinkCutOff, Since: &since}, tsUnit{installed: true, active: false}, nil, "cut-off", "2026-12-12T12:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			watch := &stubTSWatch{link: tc.link}
			srv := newTestServerWith(t, func(d *Deps) {
				d.Tailscale = &services.Tailscale{
					Dir: t.TempDir(), Cmd: tc.unit,
					LookPath: func(string) string { return "/usr/sbin/tailscaled" },
				}
				d.TSClient = &tailscale.Client{Bin: "tailscale", Run: &tsCLI{status: tsRunningStatus, statErr: tc.statErr}}
				d.TSWatch = watch
			})
			got := getTailscaleStatus(t, srv)
			if got.Link != tc.wantLink || got.LinkSince != tc.wantSince {
				t.Errorf("link/linkSince = %q/%q, want %q/%q", got.Link, got.LinkSince, tc.wantLink, tc.wantSince)
			}
		})
	}
}

func TestTailscaleOverviewTileAndServices(t *testing.T) {
	t.Parallel()
	since := time.Now().Add(-2 * time.Minute)
	cfg := tailscaleConfig()

	activeUnits := install.ReadUnits(context.Background(), fakeUnits{state: map[string][2]string{
		services.TailscaleUnit: {"active", "enabled"},
	}}, services.TailscaleUnit)
	stoppedUnits := install.ReadUnits(context.Background(), fakeUnits{state: map[string][2]string{
		services.TailscaleUnit: {"inactive", "enabled"},
	}}, services.TailscaleUnit)

	a := &api{
		tailscale: &services.Tailscale{Dir: t.TempDir(), LookPath: func(string) string { return "/usr/sbin/tailscaled" }},
		tsWatch:   &stubTSWatch{link: tailscale.Link{State: tailscale.LinkCutOff, Since: &since}},
	}

	findTS := func(svcs []ServiceState) ServiceState {
		for _, s := range svcs {
			if s.Unit == services.TailscaleUnit {
				return s
			}
		}
		t.Fatal("Tailscale tile missing")
		return ServiceState{}
	}

	// Active unit gets trouble + detail, keeps state "active", and emits no service-down warning.
	for _, tc := range []struct {
		state   string
		trouble string
		detail  string
	}{
		{tailscale.LinkCutOff, "not connected", "Not connected to Tailscale's servers."},
		{tailscale.LinkRemoved, "removed", "Removed from the tailnet."},
		{tailscale.LinkNeedsLogin, "needs a login", "Log in under VPN › Tailscale."},
	} {
		link := tailscale.Link{State: tc.state, Since: &since}
		svcs := a.serviceStates(context.Background(), cfg, activeUnits, link)
		tile := findTS(svcs)
		if tile.State != stateActive || tile.Trouble != tc.trouble || tile.Detail != tc.detail {
			t.Errorf("%s active tile = %+v", tc.state, tile)
		}
		ws := a.warnings(context.Background(), cfg, engine.Status{}, svcs, nil, activeUnits, link)
		for _, w := range ws {
			if w.Kind == "service-down" {
				t.Errorf("%s emitted unexpected service-down warning: %+v", tc.state, w)
			}
		}
	}

	// Stopped unit gets no trouble and keeps empty detail.
	svcs := a.serviceStates(context.Background(), cfg, stoppedUnits, tailscale.Link{State: tailscale.LinkCutOff, Since: &since})
	tile := findTS(svcs)
	if tile.State != stateInactive || tile.Trouble != "" || tile.Detail != "" {
		t.Errorf("stopped tile = %+v, want empty trouble/detail", tile)
	}

	// System › Services does not set trouble or trouble detail on an active unit.
	a.units = fakeUnits{state: map[string][2]string{
		services.TailscaleUnit: {"active", "enabled"},
	}}
	for _, u := range a.serviceUnits(context.Background(), cfg) {
		if u.Unit == services.TailscaleUnit && u.Detail != "" {
			t.Errorf("ServiceUnit.Detail = %q, want empty", u.Detail)
		}
	}
}

func TestTailscaleLinkWarningThresholdAndKey(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 12, 12, 10, 0, 0, time.UTC)

	young := now.Add(-4*time.Minute - 59*time.Second)
	if w, ok := tailscaleLinkWarning(tailscale.Link{State: tailscale.LinkCutOff, Since: &young}, now); ok {
		t.Errorf("warning before 5m: %+v", w)
	}

	old := now.Add(-5 * time.Minute)
	cases := []struct {
		state string
		title string
	}{
		{tailscale.LinkCutOff, "Tailscale is not connected to its servers"},
		{tailscale.LinkRemoved, "This router was removed from the tailnet"},
		{tailscale.LinkNeedsLogin, "Tailscale needs a login"},
	}
	tr := &notify.Tracker{}
	for i, tc := range cases {
		w, ok := tailscaleLinkWarning(tailscale.Link{State: tc.state, Since: &old}, now)
		if !ok || w.Kind != "tailscale-link" || w.Level != "warn" || w.Key != "link" ||
			w.Title != tc.title || w.Detail != "Details under VPN › Tailscale." {
			t.Fatalf("%s: warning = %+v, %v", tc.state, w, ok)
		}
		conds := warningConditions([]Warning{w})
		events := tr.Observe(conds, now)
		if i == 0 {
			events = append(events, tr.Observe(conds, now.Add(time.Minute))...)
			if len(events) != 1 || events[0].Title != tc.title {
				t.Fatalf("first trouble events = %+v", events)
			}
		} else if len(events) != 0 {
			// Fixed key keeps a title change as one condition with no second notice.
			t.Errorf("title change to %s emitted extra events: %+v", tc.state, events)
		}
	}
	// Warning stays up during an unconfirmed turn-off when effective config has
	// Tailscale disabled and tailscaleInPlay(cfg) is false.
	a := &api{}
	offCfg := starter()
	if a.tailscaleInPlay(offCfg) {
		t.Fatal("starter config unexpectedly in play")
	}
	since := time.Now().Add(-6 * time.Minute)
	ws := a.warnings(context.Background(), offCfg, engine.Status{}, nil, nil, install.UnitStates{},
		tailscale.Link{State: tailscale.LinkCutOff, Since: &since})
	if w := warning(Overview{Warnings: ws}, "tailscale-link"); w == nil || w.Key != "link" {
		t.Errorf("unconfirmed turn-off warnings = %+v, want tailscale-link warning kept", ws)
	}
}

func TestTailscaleLinkGoneConditionsAndSingleRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	buildAPI := func(t *testing.T, cfg *model.Config, watch *stubTSWatch) *api {
		t.Helper()
		dir := t.TempDir()
		st := store.New(dir)
		if _, err := st.Save(cfg, "table inet ostiole {}\n", store.Author{}); err != nil {
			t.Fatal(err)
		}
		eng := engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
		_, a := build(Deps{Engine: eng, TSWatch: watch})
		return a
	}

	hasGone := func(conds []notify.Condition) bool {
		for _, c := range conds {
			if c.Kind == "tailscale-link" && c.Key == "link" && c.Gone {
				return true
			}
		}
		return false
	}

	t.Run("saved without Tailscale and watcher off emits Gone and reads Link once", func(t *testing.T) {
		t.Parallel()
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkOff}}
		cfg := starter()
		a := buildAPI(t, cfg, watch)
		conds, ok := a.conditions(ctx, cfg)
		if !ok {
			t.Fatal("conditions returned not ok")
		}
		if !hasGone(conds) {
			t.Errorf("missing Gone condition in %+v", conds)
		}
		if got := watch.linkCalls.Load(); got != 1 {
			t.Errorf("Link() called %d times in one look, want 1", got)
		}
	})

	t.Run("saved without Tailscale but watcher empty emits no Gone", func(t *testing.T) {
		t.Parallel()
		watch := &stubTSWatch{link: tailscale.Link{}}
		cfg := starter()
		a := buildAPI(t, cfg, watch)
		conds, ok := a.conditions(ctx, cfg)
		if !ok {
			t.Fatal("conditions returned not ok")
		}
		if hasGone(conds) {
			t.Errorf("unexpected Gone while watcher empty: %+v", conds)
		}
		if got := watch.linkCalls.Load(); got != 1 {
			t.Errorf("Link() called %d times, want 1", got)
		}
	})

	t.Run("saved with Tailscale enabled and watcher off alone emits no Gone", func(t *testing.T) {
		t.Parallel()
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkOff}}
		cfg := tailscaleConfig()
		a := buildAPI(t, cfg, watch)
		conds, ok := a.conditions(ctx, cfg)
		if !ok {
			t.Fatal("conditions returned not ok")
		}
		if hasGone(conds) {
			t.Errorf("unexpected Gone when saved config still enables Tailscale: %+v", conds)
		}
	})

	t.Run("tailscaleLinkGone never fires beside a tailscale-link warning", func(t *testing.T) {
		t.Parallel()
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkOff}}
		cfg := starter()
		a := buildAPI(t, cfg, watch)
		ws := []Warning{{Kind: "tailscale-link", Level: "warn", Key: "link", Title: "x"}}
		if a.tailscaleLinkGone(ctx, tailscale.Link{State: tailscale.LinkOff}, ws) {
			t.Error("tailscaleLinkGone returned true beside a tailscale-link warning")
		}
	})

	t.Run("package StateMissing emits Gone while StateWaitingConfirmOff holds", func(t *testing.T) {
		t.Parallel()
		// Package removed by hand while saved config still enables Tailscale -> StateMissing (ExpectNo) -> Gone.
		rigMissing := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), unit: tsUnit{installed: false}})
		markApplied(t, rigMissing.backend, tailscaleConfig())
		if got := rigMissing.runner.Status(ctx).State; got != tspkg.StateMissing {
			t.Fatalf("package state = %q, want %q", got, tspkg.StateMissing)
		}
		_, aMissing := build(Deps{
			Engine:    rigMissing.eng,
			TSPackage: rigMissing.runner,
			TSWatch:   &stubTSWatch{link: tailscale.Link{State: tailscale.LinkOff}},
		})
		conds, ok := aMissing.conditions(ctx, tailscaleConfig())
		if !ok || !hasGone(conds) {
			t.Errorf("StateMissing conditions = %+v (ok=%v), want Gone", conds, ok)
		}

		// Unconfirmed turn-off -> StateWaitingConfirmOff (ExpectHold) -> no Gone.
		rigHold := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), unit: tsUnit{installed: true}})
		if _, err := rigHold.eng.Apply(ctx, starter(), engine.ApplyOptions{ConfirmTimeout: time.Minute}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rigHold.eng.Revert(context.Background(), audit.Actor{}) })
		if got := rigHold.runner.Status(ctx).State; got != tspkg.StateWaitingConfirmOff {
			t.Fatalf("package state = %q, want %q", got, tspkg.StateWaitingConfirmOff)
		}
		_, aHold := build(Deps{
			Engine:    rigHold.eng,
			TSPackage: rigHold.runner,
			TSWatch:   &stubTSWatch{link: tailscale.Link{State: tailscale.LinkOff}},
		})
		conds, ok = aHold.conditions(ctx, starter())
		if !ok || hasGone(conds) {
			t.Errorf("StateWaitingConfirmOff conditions = %+v (ok=%v), want no Gone", conds, ok)
		}
	})
}

func TestTailscaleLoginSingleFlightAndHeldLink(t *testing.T) {
	t.Parallel()

	t.Run("second login refused while up runs and while prefs push runs, then accepted", func(t *testing.T) {
		t.Parallel()
		hold := make(chan struct{})
		setGate := make(chan struct{})
		setCalled := make(chan struct{})
		cli := &blockingSetCLI{
			tsCLI: tsCLI{
				status: `{"BackendState":"Starting"}`,
				stream: `{"AuthURL":"https://login.tailscale.com/a/held"}` + "\n",
				hold:   hold,
			},
			setGate:   setGate,
			setCalled: setCalled,
		}
		srv, as := newTailscaleServerWithCLI(t, tsUnit{installed: true, active: true}, cli, tailscaleConfig(), nil)
		if err := as.CreateUser("hand", testPassword, auth.RoleOperator); err != nil {
			t.Fatal(err)
		}
		if err := as.CreateUser("look", testPassword, auth.RoleViewer); err != nil {
			t.Fatal(err)
		}

		resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("first login: %d %s", resp.StatusCode, raw)
		}

		// While up runs: admin gets held authUrl even though daemon status is Starting with no AuthURL.
		if got := getTailscaleStatus(t, srv); got.AuthURL != "https://login.tailscale.com/a/held" {
			t.Errorf("admin authUrl while running = %q, want held link", got.AuthURL)
		}
		// Once the daemon reaches NeedsMachineAuth or online Running, held authUrl is omitted
		// even though up / restoreTailscalePrefs still holds the single-flight guard.
		cli.status = `{"BackendState":"NeedsMachineAuth"}`
		if got := getTailscaleStatus(t, srv); got.AuthURL != "" {
			t.Errorf("admin authUrl in NeedsMachineAuth = %q, want empty", got.AuthURL)
		}
		cli.status = `{"BackendState":"Running","Self":{"Online":true}}`
		if got := getTailscaleStatus(t, srv); got.AuthURL != "" {
			t.Errorf("admin authUrl in online Running = %q, want empty", got.AuthURL)
		}
		cli.status = `{"BackendState":"Running","Self":{"Online":false}}`
		if got := getTailscaleStatus(t, srv); got.AuthURL != "https://login.tailscale.com/a/held" {
			t.Errorf("admin authUrl in offline Running = %q, want held link", got.AuthURL)
		}
		cli.status = `{"BackendState":"Starting"}`
		// Operator and viewer get no link.
		for _, who := range []string{"hand", "look"} {
			c := loginAsClient(t, srv, who)
			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/tailscale/status", nil)
			r, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var st tailscaleStatus
			_ = json.NewDecoder(r.Body).Decode(&st)
			_ = r.Body.Close()
			if st.AuthURL != "" {
				t.Errorf("%s got authUrl %q while login running", who, st.AuthURL)
			}
		}

		// Second login while up runs is refused.
		resp, raw = do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "A login is already running") {
			t.Fatalf("second login while up runs: %d %s", resp.StatusCode, raw)
		}

		// Let up finish; set is blocked by setGate -> guard MUST still be held!
		close(hold)
		select {
		case <-setCalled:
		case <-time.After(5 * time.Second):
			t.Fatal("restoreTailscalePrefs never reached set")
		}
		resp, raw = do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "A login is already running") {
			t.Fatalf("second login during prefs push: %d %s", resp.StatusCode, raw)
		}

		// Let set finish -> guard is freed, and stale daemon AuthURL is not sent outside NeedsLogin.
		cli.status = `{"BackendState":"Starting","AuthURL":"https://login.tailscale.com/a/stale"}`
		close(setGate)
		cli.loginEnded(t)
		if got := getTailscaleStatus(t, srv); got.AuthURL != "" {
			t.Errorf("authUrl after login ended in Starting = %q, want empty", got.AuthURL)
		}

		// A fresh login is accepted now.
		cli.hold = nil
		cli.setGate = nil
		resp, raw = do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login after guard freed: %d %s", resp.StatusCode, raw)
		}
		cli.loginEnded(t)
	})

	t.Run("command that did not start frees guard immediately", func(t *testing.T) {
		t.Parallel()
		cli := &blockingSetCLI{
			tsCLI:     tsCLI{status: tsRunningStatus, stream: `{"BackendState":"Running"}` + "\n"},
			streamErr: errors.New("exec: not found"),
		}
		srv, _ := newTailscaleServerWithCLI(t, tsUnit{installed: true, active: true}, cli, tailscaleConfig(), nil)
		resp, _ := do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
		if resp.StatusCode == http.StatusOK {
			t.Fatal("expected start failure")
		}
		cli.streamErr = nil
		resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("retry after failed start: %d %s", resp.StatusCode, raw)
		}
		cli.loginEnded(t)
	})
}

func TestTailscaleReloginEndpoint(t *testing.T) {
	t.Parallel()
	since := time.Now().Add(-2 * time.Minute)

	t.Run("admin only", func(t *testing.T) {
		t.Parallel()
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkRemoved, Since: &since}, reloginOK: true}
		cli := &tsCLI{status: tsRunningStatus, stream: `{"AuthURL":"https://login.tailscale.com/a/re"}` + "\n"}
		rig := newPkgRigWithWatch(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}}, watch)
		markApplied(t, rig.backend, tailscaleConfig())

		rec := rig.send("carol", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/relogin", map[string]string{})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("operator relogin = %d %s, want 403", rec.Code, rec.Body)
		}
		if watch.reloginCalls.Load() != 0 {
			t.Error("operator relogin reached watcher")
		}
	})

	t.Run("needs engine", func(t *testing.T) {
		t.Parallel()
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkRemoved, Since: &since}, reloginOK: true}
		srv := newTestServerWith(t, func(d *Deps) {
			d.Engine = nil
			d.TSWatch = watch
		})
		resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/relogin", map[string]string{})
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("relogin without engine = %d %s, want 503", resp.StatusCode, raw)
		}
	})

	t.Run("refused when not removed leaves guard free and never calls settle", func(t *testing.T) {
		t.Parallel()
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkCutOff, Since: &since}, reloginOK: false}
		cli := &tsCLI{status: tsRunningStatus, stream: `{"AuthURL":"https://login.tailscale.com/a/re"}` + "\n"}
		rig := newPkgRigWithWatch(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}}, watch)
		markApplied(t, rig.backend, tailscaleConfig())

		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/relogin", map[string]string{})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "still in the tailnet") {
			t.Fatalf("not removed relogin = %d %s", rec.Code, rec.Body)
		}
		if got := watch.settledList(); len(got) != 0 {
			t.Errorf("settle called on refused relogin: %v", got)
		}
		// Guard was freed: a subsequent accepted relogin proceeds.
		watch.mu.Lock()
		watch.reloginOK = true
		watch.link = tailscale.Link{State: tailscale.LinkRemoved, Since: &since}
		watch.mu.Unlock()
		rec = rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/relogin", map[string]string{})
		if rec.Code != http.StatusOK {
			t.Fatalf("accepted relogin after refusal = %d %s", rec.Code, rec.Body)
		}
		cli.loginEnded(t)
	})

	t.Run("refused over tailnet address", func(t *testing.T) {
		t.Parallel()
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkRemoved, Since: &since}, reloginOK: true}
		cli := &tsCLI{status: tsRunningStatus, stream: `{"AuthURL":"https://login.tailscale.com/a/re"}` + "\n"}
		rig := newPkgRigWithWatch(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}}, watch)
		markApplied(t, rig.backend, tailscaleConfig())

		for _, addr := range []string{"100.64.0.10", "[fd7a:115c:a1e0::10]"} {
			rec := rig.send("alice", addr, http.MethodPost, "/api/v1/tailscale/relogin", map[string]string{})
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "connected through Tailscale") {
				t.Errorf("%s: relogin = %d %s", addr, rec.Code, rec.Body)
			}
		}
		if watch.reloginCalls.Load() != 0 {
			t.Error("tailnet refusal reached watcher.Relogin")
		}
	})

	t.Run("force-reauth, settle(true), prefs push and audited error without auth key", func(t *testing.T) {
		t.Parallel()
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkRemoved, Since: &since}, reloginOK: true}
		cli := &tsCLI{
			status: tsRunningStatus,
			stream: `{"Error":"invalid key tskey-secret-relogin: not found"}` + "\n",
			upErr:  errors.New("exit status 1"),
		}
		rig := newPkgRigWithWatch(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}}, watch)
		markApplied(t, rig.backend, tailscaleConfig())

		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/relogin", map[string]string{"authKey": "tskey-secret-relogin"})
		if rec.Code == http.StatusOK {
			t.Fatalf("failed relogin returned 200: %s", rec.Body)
		}
		argv, ok := cli.ran("up")
		if !ok || !strings.Contains(argv, "--force-reauth") || !strings.Contains(argv, "--accept-risk=lose-ssh") {
			t.Errorf("relogin argv = %q", argv)
		}
		if got := watch.settledList(); len(got) != 1 || !got[0] {
			t.Errorf("settled = %v, want [true]", got)
		}
		pushed(t, cli)
		events, err := rig.log.Events()
		if err != nil {
			t.Fatal(err)
		}
		var found *audit.Event
		for i := range events {
			if events[i].Action == audit.TailscaleRelogin {
				found = &events[i]
			}
		}
		if found == nil || !strings.HasPrefix(found.Detail, "error: ") || strings.Contains(found.Detail, "tskey-secret-relogin") {
			t.Errorf("relogin audit = %+v, want error without key", found)
		}
	})

	t.Run("settle(false) when command fails to start", func(t *testing.T) {
		t.Parallel()
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkRemoved, Since: &since}, reloginOK: true}
		cli := &blockingSetCLI{
			tsCLI:     tsCLI{status: tsRunningStatus},
			streamErr: errors.New("exec: no such file"),
		}
		srv, _ := newTailscaleServerWithCLI(t, tsUnit{installed: true, active: true}, cli, tailscaleConfig(), watch)
		resp, raw := do(t, srv, http.MethodPost, "/api/v1/tailscale/relogin", map[string]string{})
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("failed start returned 200: %s", raw)
		}
		if got := watch.settledList(); len(got) != 1 || got[0] {
			t.Errorf("settled = %v, want [false]", got)
		}
	})

	t.Run("turn-off ending an in-flight relogin settles false and leaves no relogin.json", func(t *testing.T) {
		t.Parallel()
		hold := make(chan struct{})
		t.Cleanup(sync.OnceFunc(func() { close(hold) }))
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkRemoved, Since: &since}, reloginOK: true}
		cli := &tsCLI{status: tsRunningStatus, hold: hold, endOnCancel: true}
		rig := newPkgRigWithWatch(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}}, watch)
		markApplied(t, rig.backend, tailscaleConfig())

		replied := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			replied <- rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/relogin", map[string]string{})
		}()
		waitFor(t, func() bool { _, ok := cli.ran("up"); return ok }, "relogin up never ran")

		off := &services.Tailscale{
			Dir: rig.backend.Dir, Cmd: tsUnit{installed: true, active: true},
			Client:   &tailscale.Client{Bin: "tailscale", Run: cli},
			LookPath: func(string) string { return "/usr/sbin/tailscaled" },
		}
		if err := off.Apply(t.Context(), network.Files{}); err != nil {
			t.Fatal(err)
		}
		select {
		case rec := <-replied:
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Tailscale was turned off") {
				t.Errorf("relogin reply = %d %s", rec.Code, rec.Body)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("relogin never answered")
		}
		if got := watch.settledList(); len(got) != 1 || got[0] {
			t.Errorf("settled = %v, want [false] when ended by turn-off", got)
		}
		if _, ok := rig.backend.ReloginStore().Load(); ok {
			t.Error("relogin.json left behind after turn-off")
		}
	})

	t.Run("auth-key relogin waiting for NeedsMachineAuth audits final outcome on exit", func(t *testing.T) {
		t.Parallel()
		hold := make(chan struct{})
		release := sync.OnceFunc(func() { close(hold) })
		t.Cleanup(release)
		watch := &stubTSWatch{link: tailscale.Link{State: tailscale.LinkRemoved, Since: &since}, reloginOK: true}
		cli := &tsCLI{
			status: `{"BackendState":"NeedsMachineAuth"}`,
			stream: `{"BackendState":"NeedsMachineAuth"}` + "\n",
			hold:   hold,
			upErr:  errors.New("timeout waiting for approval"),
		}
		rig := newPkgRigWithWatch(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}}, watch)
		markApplied(t, rig.backend, tailscaleConfig())

		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/relogin", map[string]string{"authKey": "tskey-auth-wait"})
		if rec.Code != http.StatusOK {
			t.Fatalf("relogin = %d %s", rec.Code, rec.Body)
		}
		events, err := rig.log.Events()
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			if ev.Action == audit.TailscaleRelogin {
				t.Fatalf("audited before NeedsMachineAuth resolved: %+v", ev)
			}
		}
		release()
		cli.loginEnded(t)
		events, err = rig.log.Events()
		if err != nil {
			t.Fatal(err)
		}
		var found *audit.Event
		for i := range events {
			if events[i].Action == audit.TailscaleRelogin {
				found = &events[i]
			}
		}
		if found == nil || found.Detail != "error: timeout waiting for approval" {
			t.Errorf("audit = %+v, want error: timeout waiting for approval", found)
		}
	})
}

func newTailscaleServerWithCLI(t *testing.T, unit tsUnit, cli tailscale.Runner, cfg *model.Config, watch TailscaleWatcher) (*httptest.Server, *auth.Service) {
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
	deps := Deps{Engine: eng, Auth: as, Tailscale: ts, Units: unit.systemd(), TSWatch: watch}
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

func loginAsClient(t *testing.T, srv *httptest.Server, user string) *http.Client {
	t.Helper()
	c := &http.Client{}
	body, _ := json.Marshal(credentials{Username: user, Password: testPassword})
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/login", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(RequestHeader, RequestHeaderValue)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s: %d", user, resp.StatusCode)
	}
	cookies := resp.Cookies()
	return &http.Client{
		Transport: cookieRoundTripper{base: http.DefaultTransport, cookies: cookies},
	}
}

type cookieRoundTripper struct {
	base    http.RoundTripper
	cookies []*http.Cookie
}

func (c cookieRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	for _, ck := range c.cookies {
		clone.AddCookie(ck)
	}
	return c.base.RoundTrip(clone)
}

func newPkgRigWithWatch(t *testing.T, o pkgOptions, watch TailscaleWatcher) *pkgRig {
	t.Helper()
	o.watch = watch
	return newPkgRig(t, o)
}

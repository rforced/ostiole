package server

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/model"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/notify"
	"ostiole/internal/services"
	"ostiole/internal/store"
	"ostiole/internal/tailscale"
	"ostiole/internal/tspkg"
)

type stubTSWatch struct {
	mu        sync.Mutex
	link      tailscale.Link
	linkCalls atomic.Int32
}

func (s *stubTSWatch) Link() tailscale.Link {
	s.linkCalls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.link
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

	svcs := a.serviceStates(context.Background(), cfg, stoppedUnits, tailscale.Link{State: tailscale.LinkCutOff, Since: &since})
	tile := findTS(svcs)
	if tile.State != stateInactive || tile.Trouble != "" || tile.Detail != "" {
		t.Errorf("stopped tile = %+v, want empty trouble/detail", tile)
	}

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
			t.Errorf("title change to %s emitted extra events: %+v", tc.state, events)
		}
	}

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

package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/services"
	"ostiole/internal/tailscale"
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
		ws := a.warnings(context.Background(), cfg, engine.Status{}, svcs, nil, activeUnits)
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

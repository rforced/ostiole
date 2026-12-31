package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/model"
	"ostiole/internal/tailscale"
)

// publicSite is accounts and a configuration whose wan zone answers the
// internet: anti-lockout on, no list of sources.
type publicSite struct {
	as  *auth.Service
	cfg *model.Config
}

func newPublicSite(t *testing.T) *publicSite {
	t.Helper()
	as, err := auth.NewService(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := as.Setup("alice", testPassword); err != nil {
		t.Fatal(err)
	}
	cfg := starter()
	wan, ok := cfg.Zone("wan")
	if !ok {
		t.Fatal("missing wan zone")
	}
	wan.AntiLockout = model.AntiLockout{Enabled: true}
	return &publicSite{as: as, cfg: cfg}
}

func (s *publicSite) warning() *Warning {
	a := &api{auth: s.as}
	ws := a.warnings(context.Background(), s.cfg, engine.Status{}, nil, nil, install.UnitStates{}, tailscale.Link{})
	return warning(Overview{Warnings: ws}, "management-public-no-mfa")
}

func (s *publicSite) secondStep(t *testing.T, name string) {
	t.Helper()
	if err := s.as.EnableTOTP(name, "JBSWY3DPEHPK3PXP", time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func TestWarnsWhenAnAdminHasNoSecondStepOnAPublicZone(t *testing.T) {
	t.Parallel()
	s := newPublicSite(t)
	w := s.warning()
	if w == nil || w.Level != "warn" || w.Title != "The web UI answers on the internet without a second step" ||
		w.Detail != "An administrator has no authenticator app or passkey. They can add one under Account." {
		t.Fatalf("warning = %+v", w)
	}

	if err := s.as.CreateUser("bob", testPassword, auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	s.secondStep(t, "alice")
	if w := s.warning(); w == nil {
		t.Error("one administrator with a second step and one without did not warn")
	}
	s.secondStep(t, "bob")
	if w := s.warning(); w != nil {
		t.Errorf("every administrator has a second step, warned: %+v", w)
	}
}

// Only an administrator counts: it is the account that can hand out accounts
// and run commands as root, which mayChange keeps from an operator. An
// operator can change rules too, so this is the line the warning draws, not a
// claim that an operator's sign-in does not matter.
func TestMissingSecondStepWarnsOnlyForAdministrators(t *testing.T) {
	t.Parallel()
	s := newPublicSite(t)
	s.secondStep(t, "alice")
	if err := s.as.CreateUser("carol", testPassword, auth.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if err := s.as.CreateUser("dave", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if w := s.warning(); w != nil {
		t.Errorf("an operator and a viewer with no second step warned: %+v", w)
	}
}

func TestPublicNoSecondStepWarningGoesWhenTheZoneIsNotOpen(t *testing.T) {
	t.Parallel()
	s := newPublicSite(t)
	wan, _ := s.cfg.Zone("wan")
	eth0, _ := s.cfg.Interface("eth0")
	for name, edit := range map[string]func(){
		"anti-lockout off":    func() { wan.AntiLockout = model.AntiLockout{} },
		"a source list":       func() { wan.AntiLockout.Sources = []string{"203.0.113.0/24"} },
		"no interface in wan": func() { eth0.Enabled = false },
		"a zone that is not external": func() {
			wan.External = false
			if lan, ok := s.cfg.Zone("lan"); ok {
				lan.AntiLockout = model.AntiLockout{Enabled: true}
			}
		},
	} {
		saved, savedIn := *wan, *eth0
		edit()
		if w := s.warning(); w != nil {
			t.Errorf("%s: warned: %+v", name, w)
		}
		*wan, *eth0 = saved, savedIn
		if w := s.warning(); w == nil {
			t.Fatalf("%s: the zone was not put back", name)
		}
	}
}

// With the web port at 0 anti-lockout opens SSH alone, and the web UI is not
// what faces the internet.
func TestPublicNoSecondStepWarningNeedsAWebPort(t *testing.T) {
	t.Parallel()
	s := newPublicSite(t)
	s.cfg.System.Management.WebPort = 0
	if w := s.warning(); w != nil {
		t.Errorf("no web port, warned: %+v", w)
	}
	s.cfg.System.Management.WebPort = 9443
	if w := s.warning(); w == nil {
		t.Error("the web port is open and the warning is gone")
	}
}

func TestPublicNoSecondStepWarningNeedsAccounts(t *testing.T) {
	t.Parallel()
	s := newPublicSite(t)
	ws := (&api{}).warnings(context.Background(), s.cfg, engine.Status{}, nil, nil, install.UnitStates{}, tailscale.Link{})
	if w := warning(Overview{Warnings: ws}, "management-public-no-mfa"); w != nil {
		t.Errorf("an api without accounts warned: %+v", w)
	}
}

// The dashboard is readable by a viewer, and the warning tells of how an
// administrator's account opens, so it is shown to administrators alone. One
// of them is told when it is theirs.
func TestSecondStepWarningIsShownToAdministratorsOnly(t *testing.T) {
	t.Parallel()
	g := newGuardServer(t)
	if rec := g.apply(t, "127.0.0.1:4000", guardConfig(model.AntiLockout{Enabled: true}, model.AntiLockout{Enabled: true})); rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	overview := func(session string) *Warning {
		t.Helper()
		rec := g.sendAs(t, session, "192.0.2.1:4000", http.MethodGet, "/api/v1/overview", nil)
		var ov Overview
		if err := json.Unmarshal(rec.Body.Bytes(), &ov); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("overview: %d %s (%v)", rec.Code, rec.Body, err)
		}
		return warning(ov, "management-public-no-mfa")
	}
	check := func(who, session, detail string) {
		t.Helper()
		switch w := overview(session); {
		case detail == "" && w != nil:
			t.Errorf("%s was shown the warning: %+v", who, w)
		case detail != "" && (w == nil || w.Detail != detail):
			t.Errorf("%s: warning = %+v, want %q", who, w, detail)
		}
	}
	admin := g.session
	bob := g.sessionOf(t, "bob", auth.RoleAdmin)
	operator := g.sessionOf(t, "carol", auth.RoleOperator)
	viewer := g.sessionOf(t, "dave", auth.RoleViewer)

	both := "You and 1 other administrator have no authenticator app or passkey. Add yours under Account."
	check("admin, with bob", admin, both)
	check("bob, with admin", bob, both)
	check("an operator", operator, "")
	check("a viewer", viewer, "")

	s := &publicSite{as: g.auth}
	s.secondStep(t, "bob")
	check("the one administrator without", admin, "You have no authenticator app or passkey. Add one under Account.")
	check("the administrator who has one", bob, "An administrator has no authenticator app or passkey. They can add one under Account.")
	check("a viewer, with one administrator without", viewer, "")

	s.secondStep(t, "admin")
	check("admin, once every administrator has one", admin, "")
}

// The warning is built from the accounts, and the reader's copy reads them
// again. When the last administrator without a second step enrolled between
// the two, the warning is gone, not worded for no one.
func TestSecondStepWarningGoesWhenTheLastAdministratorEnrolledBeforeItIsRead(t *testing.T) {
	t.Parallel()
	s := newPublicSite(t)
	a := &api{auth: s.as}
	built := []Warning{{Kind: warnNoSecondStep, Level: "warn", Detail: secondStepDetail([]string{"alice"}, "")}, {Kind: "other", Level: "info"}}
	s.secondStep(t, "alice")

	r := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	r = r.WithContext(context.WithValue(r.Context(), routePrincipal{}, Principal{Name: "alice", Role: auth.RoleAdmin}))
	got := a.forReader(r, built)
	if len(got) != 1 || got[0].Kind != "other" {
		t.Errorf("warnings = %+v, want only the other one", got)
	}
}

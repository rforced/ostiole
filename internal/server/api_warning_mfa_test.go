package server

import (
	"context"
	"testing"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/model"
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
	ws := a.warnings(context.Background(), s.cfg, engine.Status{}, nil, nil, install.UnitStates{})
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
		w.Detail != "Add an authenticator app or a passkey under Account." {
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

// Only an account that can change the configuration counts: an operator or
// a viewer with no second step is not what the warning is about.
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
	ws := (&api{}).warnings(context.Background(), s.cfg, engine.Status{}, nil, nil, install.UnitStates{})
	if w := warning(Overview{Warnings: ws}, "management-public-no-mfa"); w != nil {
		t.Errorf("an api without accounts warned: %+v", w)
	}
}

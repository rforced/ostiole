package server

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/model"
	"ostiole/internal/notify"
	"ostiole/internal/store"
	"ostiole/internal/sysupdate"
	"ostiole/internal/tailscale"
	"ostiole/internal/update"
)

const (
	packagesTitle = "Security updates are waiting"
	releaseTitle  = "Ostiole 0.4.0 fixes a security problem"
	// looksToEnd is how many looks it takes the tracker to call a notice
	// over: its ten looks of warm-up, then two without it.
	looksToEnd = 13
)

// auckland is far enough ahead of UTC that a router's Monday morning is
// still Sunday evening in UTC.
func auckland(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Pacific/Auckland")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// withWaiting is a package manager whose last check found one security fix
// and one other upgrade.
func withWaiting(t *testing.T, change func(*sysupdate.Snapshot)) *sysupdate.Manager {
	t.Helper()
	packages := sysupdate.New(sysupdate.Options{
		PackageManager: "dnf", StateDir: t.TempDir(), Root: true, Direct: true, Log: slog.New(slog.DiscardHandler),
	})
	packages.State.Update(func(s *sysupdate.Snapshot) {
		s.Pending = sysupdate.Pending{Packages: []sysupdate.Package{{Name: "openssl", Security: true}, {Name: "vim"}}, Security: 1}
		if change != nil {
			change(s)
		}
	})
	return packages
}

// noVersion is the note the restart script leaves when the release it put
// back did not say what it was.
const noVersion = "\n"

// withRelease is an updater on 0.3.0 whose last check found 0.4.0. A
// version in rolledBack is a failed install, as the restart script leaves it.
func withRelease(t *testing.T, security bool, rolledBack string) *update.Manager {
	t.Helper()
	dir := t.TempDir()
	note := filepath.Join(dir, update.RolledBackFile)
	m := &update.Manager{Current: "0.3.0", Cache: update.NewCache(dir), Installer: &update.Installer{RolledBack: note}}
	m.Cache.Update(func(s *update.Snapshot) {
		*s = update.Snapshot{
			LastCheck: time.Now(), Channel: update.Stable, Current: "0.3.0", Latest: "0.4.0", Available: true,
			Security: security, Release: &update.Release{Version: "0.4.0", Tag: "v0.4.0"},
		}
		if security {
			s.SecurityReleases = []string{"v0.4.0"}
		}
	})
	if rolledBack != "" {
		if err := os.WriteFile(note, []byte(rolledBack), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// withTitle finds a warning by kind and title, since the reboot warning
// shares the kind.
func withTitle(ws []Warning, kind, title string) *Warning {
	for i := range ws {
		if ws[i].Kind == kind && ws[i].Title == title {
			return &ws[i]
		}
	}
	return nil
}

func TestPackageSecurityWarning(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		mode   model.UpdateMode
		mutate func(*model.Config)
		snap   func(*sysupdate.Snapshot)
		want   string
	}{
		{name: "manual", mode: model.UpdateManual, want: "warn"},
		{name: "manual and failed", mode: model.UpdateManual, snap: func(s *sysupdate.Snapshot) { s.LastError = "dnf: exit status 1" }, want: "warn"},
		{name: "failed", mode: model.UpdateSecurity, snap: func(s *sysupdate.Snapshot) { s.LastError = "dnf: exit status 1" }, want: "warn"},
		{name: "failed on all", mode: model.UpdateAll, snap: func(s *sysupdate.Snapshot) { s.LastError = "dnf: exit status 1" }, want: "warn"},
		{name: "held by name", mode: model.UpdateSecurity, mutate: func(c *model.Config) { c.Updates.System.Exclude = []string{"openssl"} }, want: "warn"},
		{name: "held by glob", mode: model.UpdateAll, mutate: func(c *model.Config) { c.Updates.System.Exclude = []string{"open*"} }, want: "warn"},
		{name: "held package is not the fix", mode: model.UpdateSecurity, mutate: func(c *model.Config) { c.Updates.System.Exclude = []string{"vim"} }, want: "info"},
		{name: "never runs", mode: model.UpdateSecurity, mutate: func(c *model.Config) { c.Updates.System.InstallSchedule = "0 0 31 2 *" }, want: "warn"},
		{name: "cannot be read", mode: model.UpdateAll, mutate: func(c *model.Config) { c.Updates.System.InstallSchedule = "99 4 * * 0" }, want: "warn"},
		{name: "installs itself", mode: model.UpdateSecurity, want: "info"},
		{name: "installs itself on all", mode: model.UpdateAll, want: "info"},
		{name: "default mode", want: "info"},
		{name: "disabled", mode: model.UpdateDisabled, want: ""},
		{name: "disabled and failed", mode: model.UpdateDisabled, snap: func(s *sysupdate.Snapshot) { s.LastError = "x" }, want: ""},
		{name: "no security fix", mode: model.UpdateManual, snap: func(s *sysupdate.Snapshot) { s.Pending.Security = 0 }, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, a := build(Deps{Packages: withWaiting(t, tc.snap)})
			cfg := starter()
			cfg.Updates.System.Mode = tc.mode
			if tc.mutate != nil {
				tc.mutate(cfg)
			}
			w, ok := a.packageSecurityWarning(cfg, now)
			if tc.want == "" {
				if ok {
					t.Fatalf("warned: %+v", w)
				}
				return
			}
			if !ok || w.Level != tc.want {
				t.Fatalf("warning = %+v, %v, want level %s", w, ok, tc.want)
			}
			if w.Kind != notify.KindOSUpdates || w.Title != packagesTitle || w.Key != "" {
				t.Errorf("kind, title or key moved with the cause: %+v", w)
			}
			if why := a.packages.Status().LastError; why != "" && strings.Contains(w.Detail, why) {
				t.Errorf("the dashboard shows the raw error: %+v", w)
			}
		})
	}

	t.Run("no package manager", func(t *testing.T) {
		t.Parallel()
		if w, ok := (&api{}).packageSecurityWarning(nil, now); ok {
			t.Errorf("warned: %+v", w)
		}
	})
	t.Run("no settings", func(t *testing.T) {
		t.Parallel()
		_, a := build(Deps{Packages: withWaiting(t, nil)})
		if w, ok := a.packageSecurityWarning(nil, now); !ok || w.Level != "warn" {
			t.Errorf("warning = %+v, %v, want warn: nothing installs until a configuration is saved", w, ok)
		}
	})
	t.Run("held names", func(t *testing.T) {
		t.Parallel()
		packages := withWaiting(t, func(s *sysupdate.Snapshot) {
			s.Pending.Packages = nil
			for _, n := range []string{"a1", "b2", "c3", "d4", "e5"} {
				s.Pending.Packages = append(s.Pending.Packages, sysupdate.Package{Name: n, Security: true})
			}
			s.Pending.Security = 5
		})
		_, a := build(Deps{Packages: packages})
		cfg := starter()
		cfg.Updates.System.Exclude = []string{"*"}
		w, ok := a.packageSecurityWarning(cfg, now)
		if !ok || w.Level != "warn" || !strings.Contains(w.Detail, "a1, b2, c3") || strings.Contains(w.Detail, "d4") || !strings.Contains(w.Detail, "2 more") {
			t.Errorf("warning = %+v, %v, want three names and a count of the rest", w, ok)
		}
	})
	t.Run("the router's day", func(t *testing.T) {
		t.Parallel()
		_, a := build(Deps{Packages: withWaiting(t, nil)})
		cfg := starter()
		cfg.System.Timezone = "Pacific/Auckland"
		// Sunday in UTC, Monday in Auckland: the coming Sunday is six days off there.
		w, ok := a.packageSecurityWarning(cfg, now)
		if !ok || !strings.Contains(w.Detail, "Sunday at 04:30") {
			t.Errorf("warning = %+v, %v, want the install on Sunday at 04:30 in the router's zone", w, ok)
		}
	})
}

func TestReleaseSecurityWarning(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	cases := []struct {
		name       string
		mode       model.UpdateMode
		security   bool
		rolledBack string
		// channel is the one the check was of, as the snapshot says; "-" is none.
		channel update.Channel
		mutate  func(*model.Config)
		want    string
	}{
		{name: "manual", mode: model.UpdateManual, security: true, want: "warn"},
		{name: "installs itself", mode: model.UpdateSecurity, security: true, want: "info"},
		{name: "installs itself on all", mode: model.UpdateAll, security: true, want: "info"},
		{name: "default mode", security: true, want: "info"},
		{name: "rolled back", mode: model.UpdateSecurity, security: true, rolledBack: "0.4.0", want: "warn"},
		{name: "rolled back on all", mode: model.UpdateAll, security: true, rolledBack: "0.4.0", want: "warn"},
		{name: "rolled back, by hand", mode: model.UpdateManual, security: true, rolledBack: "0.4.0", want: "warn"},
		{name: "an older rollback", mode: model.UpdateSecurity, security: true, rolledBack: "0.2.0", want: "info"},
		{name: "another release failed", mode: model.UpdateSecurity, security: true, rolledBack: "0.3.1", want: "info"},
		{name: "a release that did not say", mode: model.UpdateAll, security: true, rolledBack: noVersion, want: "warn"},
		{name: "a check of the beta channel", mode: model.UpdateSecurity, security: true, channel: update.Beta, want: ""},
		{name: "a check of the channel in force", mode: model.UpdateSecurity, security: true, channel: update.Stable, want: "info"},
		{name: "a check from before channels", mode: model.UpdateSecurity, security: true, channel: "-", want: "info"},
		{name: "beta in force", mode: model.UpdateSecurity, security: true, channel: update.Beta,
			mutate: func(c *model.Config) { c.Updates.Ostiole.Channel = model.ChannelBeta }, want: "info"},
		{name: "never runs", mode: model.UpdateSecurity, security: true, mutate: func(c *model.Config) { c.Updates.Ostiole.InstallSchedule = "0 0 31 2 *" }, want: "warn"},
		{name: "cannot be read", mode: model.UpdateAll, security: true, mutate: func(c *model.Config) { c.Updates.Ostiole.InstallSchedule = "99 4 * * 0" }, want: "warn"},
		{name: "disabled", mode: model.UpdateDisabled, security: true, want: ""},
		{name: "a plain release", mode: model.UpdateManual, want: ""},
		{name: "a plain release, rolled back", mode: model.UpdateSecurity, rolledBack: "0.4.0", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := withRelease(t, tc.security, tc.rolledBack)
			if tc.channel != "" {
				ch := tc.channel
				if ch == "-" {
					ch = ""
				}
				m.Cache.Update(func(s *update.Snapshot) { s.Channel = ch })
			}
			_, a := build(Deps{Updater: m})
			cfg := starter()
			cfg.Updates.Ostiole.Mode = tc.mode
			if tc.mutate != nil {
				tc.mutate(cfg)
			}
			w, ok := a.releaseSecurityWarning(cfg, now)
			if tc.want == "" {
				if ok {
					t.Fatalf("warned: %+v", w)
				}
				if c, ok := a.releaseCondition(cfg, now); ok && tc.channel != "" {
					t.Errorf("a notice for another channel's release: %+v", c)
				}
				return
			}
			if !ok || w.Level != tc.want {
				t.Fatalf("warning = %+v, %v, want level %s", w, ok, tc.want)
			}
			if w.Kind != notify.KindUpdate || w.Title != releaseTitle || w.Key != "" {
				t.Errorf("kind, title or key moved with the cause: %+v", w)
			}
			if tc.rolledBack == noVersion && strings.Contains(w.Detail, "0.4.0") {
				t.Errorf("a failure of no known release is put on 0.4.0: %+v", w)
			}
		})
	}

	t.Run("no updater", func(t *testing.T) {
		t.Parallel()
		if w, ok := (&api{}).releaseSecurityWarning(nil, now); ok {
			t.Errorf("warned: %+v", w)
		}
	})
	t.Run("a release with nothing to install", func(t *testing.T) {
		t.Parallel()
		m := withRelease(t, true, "")
		m.Cache.Update(func(s *update.Snapshot) { s.Available, s.Security = false, false })
		_, a := build(Deps{Updater: m})
		cfg := starter()
		cfg.Updates.Ostiole.Mode = model.UpdateManual
		if w, ok := a.releaseSecurityWarning(cfg, now); ok {
			t.Errorf("warned: %+v", w)
		}
		if c, ok := a.releaseCondition(cfg, now); ok {
			t.Errorf("notice: %+v", c)
		}
		// Whatever the snapshot says about security, the warning and the
		// notice agree there is nothing to install.
		if w, ok := releaseWarning(update.Snapshot{Latest: "0.4.0", Current: "0.3.0", Security: true}, update.Status{}, cfg, now); ok {
			t.Errorf("warned: %+v", w)
		}
	})
	t.Run("no settings", func(t *testing.T) {
		t.Parallel()
		_, a := build(Deps{Updater: withRelease(t, true, "")})
		if w, ok := a.releaseSecurityWarning(nil, now); !ok || w.Level != "warn" {
			t.Errorf("warning = %+v, %v, want warn: nothing installs until a configuration is saved", w, ok)
		}
	})
	t.Run("a plain release", func(t *testing.T) {
		t.Parallel()
		_, a := build(Deps{Updater: withRelease(t, false, "")})
		cfg := starter()
		if w, ok := a.releaseSecurityWarning(cfg, now); ok {
			t.Errorf("warned: %+v", w)
		}
		c, ok := a.releaseCondition(cfg, now)
		if !ok || c.Kind != notify.KindUpdate || c.Level != notify.LevelInfo || !c.Once || c.Title == releaseTitle || strings.Contains(c.Title, "security") {
			t.Errorf("notice = %+v, %v, want the plain one", c, ok)
		}
	})
	t.Run("the notice in every mode", func(t *testing.T) {
		t.Parallel()
		_, a := build(Deps{Updater: withRelease(t, true, "")})
		for _, mode := range []model.UpdateMode{model.UpdateManual, model.UpdateSecurity, model.UpdateAll, model.UpdateDisabled} {
			cfg := starter()
			cfg.Updates.Ostiole.Mode = mode
			if c, ok := a.releaseCondition(cfg, now); !ok || c.Title != releaseTitle || c.Level != notify.LevelInfo || !c.Once {
				t.Errorf("%s: notice = %+v, %v", mode, c, ok)
			}
		}
	})
	t.Run("already running it", func(t *testing.T) {
		t.Parallel()
		m := withRelease(t, true, "")
		m.Current = "0.4.0"
		_, a := build(Deps{Updater: m})
		if w, ok := a.releaseSecurityWarning(starter(), now); ok {
			t.Errorf("warned about the release it runs: %+v", w)
		}
	})
	t.Run("a rollback keeps its own warning", func(t *testing.T) {
		t.Parallel()
		_, a := build(Deps{Updater: withRelease(t, true, "0.4.0")})
		ws := a.warnings(context.Background(), starter(), engine.Status{}, nil, nil, install.UnitStates{}, tailscale.Link{})
		if w := withTitle(ws, notify.KindUpdate, releaseTitle); w == nil || w.Level != "warn" {
			t.Errorf("security warning = %+v", w)
		}
		if w := warning(Overview{Warnings: ws}, "update-rolled-back"); w == nil {
			t.Error("the rollback warning is gone")
		}
	})
}

// The dashboard asks for both on every load, and neither may ask anybody
// anything: they read what the checks stored.
func TestSecurityWarningsAreOnTheDashboard(t *testing.T) {
	t.Parallel()
	_, a := build(Deps{Packages: withWaiting(t, nil), Updater: withRelease(t, true, "")})
	cfg := starter()
	cfg.Updates.System.Mode = model.UpdateManual
	ws := a.warnings(context.Background(), cfg, engine.Status{}, nil, nil, install.UnitStates{}, tailscale.Link{})
	if w := withTitle(ws, notify.KindOSUpdates, packagesTitle); w == nil || w.Level != "warn" {
		t.Errorf("packages = %+v", w)
	}
	if w := withTitle(ws, notify.KindUpdate, releaseTitle); w == nil || w.Level != "info" {
		t.Errorf("release = %+v", w)
	}
}

// A router that was told "Security updates are waiting" by the notice this
// replaced hears nothing more, and not that it ended.
func TestSecurityWarningKeepsAnOldNoticeQuiet(t *testing.T) {
	t.Parallel()
	_, a := build(Deps{Packages: withWaiting(t, nil)})
	cfg := starter()
	cfg.Updates.System.Mode = model.UpdateManual
	w, ok := a.packageSecurityWarning(cfg, time.Now())
	if !ok {
		t.Fatal("no warning")
	}
	tracker := &notify.Tracker{}
	old := notify.Condition{Kind: notify.KindOSUpdates, Level: notify.LevelInfo, Title: packagesTitle, Detail: "1 of 2 waiting packages are security fixes."}
	for range 2 {
		tracker.Observe([]notify.Condition{old}, time.Now())
	}
	for range 20 {
		if ev := tracker.Observe(warningConditions([]Warning{w}), time.Now()); len(ev) != 0 {
			t.Fatalf("the notice went out again: %+v", ev)
		}
	}
}

// observe is one look of the tracker at what an overview and a notice
// would say about the updates.
func observe(t *testing.T, a *api, cfg *model.Config, tracker *notify.Tracker) []notify.Event {
	t.Helper()
	ws := a.warnings(context.Background(), cfg, engine.Status{}, nil, nil, install.UnitStates{}, tailscale.Link{})
	var conds []notify.Condition
	for _, c := range warningConditions(ws) {
		if c.Kind == notify.KindOSUpdates || c.Kind == notify.KindUpdate {
			conds = append(conds, c)
		}
	}
	if c, ok := a.releaseCondition(cfg, time.Now()); ok {
		conds = append(conds, c)
	}
	conds = append(conds, a.packageConditions(cfg)...)
	return tracker.Observe(conds, time.Now())
}

// seen is how many events were about a kind, and at which levels.
func seen(events []notify.Event, kind string) []string {
	var out []string
	for _, e := range events {
		if e.Kind == kind {
			out = append(out, e.Level+" "+e.Title)
		}
	}
	return out
}

func TestSecurityNoticesAreOnePerCondition(t *testing.T) {
	t.Parallel()
	packages := withWaiting(t, func(s *sysupdate.Snapshot) { s.LastError = "dnf: exit status 1" })
	_, a := build(Deps{Packages: packages, Updater: withRelease(t, true, "0.4.0")})
	cfg := starter()

	// Both fail: the failure and the fixes still waiting are two notices,
	// and the release is one, though the warning and the notice both say it.
	tracker := &notify.Tracker{}
	var events []notify.Event
	for range 3 {
		events = append(events, observe(t, a, cfg, tracker)...)
	}
	if got := seen(events, notify.KindOSUpdates); len(got) != 2 ||
		!slices.Contains(got, "warn "+packagesTitle) || !slices.Contains(got, "warn Package updates did not install") {
		t.Errorf("packages: %q", got)
	}
	if got := seen(events, notify.KindUpdate); len(got) != 1 || got[0] != "warn "+releaseTitle {
		t.Errorf("release: %q", got)
	}

	// Everything installs by itself: nothing about the packages, and the
	// plain notice of the release at info.
	healthy := withWaiting(t, nil)
	_, a = build(Deps{Packages: healthy, Updater: withRelease(t, true, "")})
	tracker = &notify.Tracker{}
	events = nil
	for range 3 {
		events = append(events, observe(t, a, cfg, tracker)...)
	}
	if got := seen(events, notify.KindOSUpdates); len(got) != 0 {
		t.Errorf("packages: %q, want nothing for fixes that install themselves", got)
	}
	if got := seen(events, notify.KindUpdate); len(got) != 1 || got[0] != "info "+releaseTitle {
		t.Errorf("release: %q", got)
	}
}

// An installed release says nothing when it is over, at either level.
func TestReleaseNoticeEndsQuietly(t *testing.T) {
	t.Parallel()
	for _, mode := range []model.UpdateMode{model.UpdateManual, model.UpdateSecurity} {
		m := withRelease(t, true, "")
		_, a := build(Deps{Updater: m})
		cfg := starter()
		cfg.Updates.Ostiole.Mode = mode
		tracker := &notify.Tracker{}
		for range 3 {
			observe(t, a, cfg, tracker)
		}
		m.Current = "0.4.0"
		for range 20 {
			if events := observe(t, a, cfg, tracker); len(events) != 0 {
				t.Fatalf("%s: %+v", mode, events)
			}
		}
	}
}

// One release is told once, whatever happens to the mode, the install or
// the daemon.
func TestReleaseNoticeSurvivesAModeSwitch(t *testing.T) {
	t.Parallel()
	m := withRelease(t, true, "")
	_, a := build(Deps{Updater: m})
	cfg := starter()
	state := store.New(t.TempDir())
	tracker := &notify.Tracker{State: state}
	var events []notify.Event
	// Long enough for the tracker to start ending what is gone.
	look := func(tr *notify.Tracker) {
		for range looksToEnd {
			events = append(events, observe(t, a, cfg, tr)...)
		}
	}
	cfg.Updates.Ostiole.Mode = model.UpdateManual
	look(tracker)
	cfg.Updates.Ostiole.Mode = model.UpdateSecurity
	look(tracker)
	cfg.Updates.Ostiole.Mode = model.UpdateDisabled
	look(tracker)
	cfg.Updates.Ostiole.Mode = model.UpdateAll
	if err := os.WriteFile(m.Installer.RolledBack, []byte("0.4.0"), 0o600); err != nil {
		t.Fatal(err)
	}
	look(tracker)
	look(&notify.Tracker{State: state})
	if got := seen(events, notify.KindUpdate); len(got) != 1 {
		t.Errorf("events = %q, want one", got)
	}
}

// A newer security release takes the place of the one before it: it is
// told, and the one it replaces ends without a word.
func TestReleaseNoticeForASupersededRelease(t *testing.T) {
	t.Parallel()
	m := withRelease(t, true, "")
	_, a := build(Deps{Updater: m})
	cfg := starter()
	tracker := &notify.Tracker{}
	var events []notify.Event
	for range looksToEnd {
		events = append(events, observe(t, a, cfg, tracker)...)
	}
	m.Cache.Update(func(s *update.Snapshot) {
		s.Latest, s.Release, s.SecurityReleases = "0.5.0", &update.Release{Version: "0.5.0", Tag: "v0.5.0"}, []string{"v0.5.0"}
	})
	for range looksToEnd {
		events = append(events, observe(t, a, cfg, tracker)...)
	}
	got := seen(events, notify.KindUpdate)
	if len(got) != 2 || got[0] != "info "+releaseTitle || got[1] != "info Ostiole 0.5.0 fixes a security problem" {
		t.Errorf("events = %q, want each release once and no end", got)
	}
}

func TestNextInstall(t *testing.T) {
	t.Parallel()
	loc := auckland(t)
	// Sunday evening in UTC, Monday morning in Auckland.
	now := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC).In(loc)
	next, ok := nextInstall(model.DefaultUpdateSchedule, now)
	if !ok || next.Weekday() != time.Sunday || next.Hour() != 4 || next.Minute() != 30 || next.Location() != loc || !next.After(now) {
		t.Errorf("next = %v, %v, want the coming Sunday at 04:30 in Auckland", next, ok)
	}
	if next.Sub(now) > 7*24*time.Hour {
		t.Errorf("next = %v is more than a week from %v", next, now)
	}
	for _, schedule := range []string{"0 0 31 2 *", "99 4 * * 0", "nonsense", ""} {
		if next, ok := nextInstall(schedule, now); ok {
			t.Errorf("%q ran at %v", schedule, next)
		}
	}
}

func TestWhenPhrase(t *testing.T) {
	t.Parallel()
	loc := auckland(t)
	// A Monday morning.
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, loc)
	at := func(month time.Month, day, year int) time.Time {
		return time.Date(year, month, day, 4, 30, 0, 0, loc)
	}
	for name, tc := range map[string]struct {
		next     time.Time
		has, not []string
	}{
		"later today":  {time.Date(2026, 12, 7, 17, 0, 0, 0, loc), []string{"today", "17:00"}, []string{"on "}},
		"tomorrow":     {at(time.December, 8, 2026), []string{"on Tuesday at 04:30"}, nil},
		"six days":     {at(time.December, 13, 2026), []string{"on Sunday at 04:30"}, nil},
		"a week":       {at(time.December, 14, 2026), []string{"on 14 December at 04:30"}, []string{"Monday"}},
		"this year":    {at(time.December, 30, 2026), []string{"30 December"}, []string{"2026"}},
		"another year": {at(time.January, 4, 2027), []string{"4 January 2027"}, nil},
	} {
		got := whenPhrase(tc.next, now)
		for _, s := range tc.has {
			if !strings.Contains(got, s) {
				t.Errorf("%s: %q lacks %q", name, got, s)
			}
		}
		for _, s := range tc.not {
			if strings.Contains(got, s) {
				t.Errorf("%s: %q has %q", name, got, s)
			}
		}
	}

	// A week that holds the clocks going forward is still seven days.
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	before := time.Date(2026, 3, 23, 12, 0, 0, 0, berlin)
	if got := whenPhrase(time.Date(2026, 3, 30, 4, 30, 0, 0, berlin), before); !strings.Contains(got, "30 March") {
		t.Errorf("across the change of clocks: %q, want the date", got)
	}
	// The same weekday a week on is a date, so a weekday never means today.
	if got := whenPhrase(before.AddDate(0, 0, 7), before); strings.Contains(got, "Monday") || strings.Contains(got, "today") {
		t.Errorf("a week on: %q", got)
	}
}

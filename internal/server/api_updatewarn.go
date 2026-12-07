package server

import (
	"fmt"
	"strings"
	"time"

	"ostiole/internal/cron"
	"ostiole/internal/model"
	"ostiole/internal/notify"
	"ostiole/internal/update"
)

// nextInstall is when a schedule next runs after now, in now's zone. It
// is false when the schedule cannot be read or never fires.
func nextInstall(schedule string, now time.Time) (time.Time, bool) {
	s, err := cron.Parse(schedule)
	if err != nil {
		return time.Time{}, false
	}
	return s.Next(now)
}

// whenPhrase says when next is, by calendar days in now's zone, for a
// sentence that goes on after "installs".
func whenPhrase(next, now time.Time) string {
	next = next.In(now.Location())
	at := next.Format("15:04")
	day := func(t time.Time) time.Time {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	days := int(day(next).Sub(day(now)) / (24 * time.Hour))
	switch {
	case days <= 0:
		return "today at " + at
	case days < 7:
		return "on " + next.Weekday().String() + " at " + at
	case next.Year() == now.Year():
		return "on " + next.Format("2 January") + " at " + at
	}
	return "on " + next.Format("2 January 2006") + " at " + at
}

// packageSecurityWarning is security fixes waiting among the packages.
// Its kind and title never change with the cause, which the detail
// words, so a router already notified is not notified again when the
// level moves, and muting os-updates still mutes it. It is warn when this
// router will not install them itself, and info when it will.
func (a *api) packageSecurityWarning(cfg *model.Config, now time.Time) (Warning, bool) {
	var updates model.Updates
	if cfg != nil {
		updates, now = cfg.Updates, now.In(cfg.System.Location())
	}
	mode := updates.SystemMode()
	// Nothing runs on a schedule until a configuration is saved.
	byHand := cfg == nil || mode == model.UpdateManual
	if a.packages == nil || !a.packages.Available() || mode == model.UpdateDisabled {
		return Warning{}, false
	}
	st := a.packages.Status()
	n := st.Pending.Security
	if n <= 0 {
		return Warning{}, false
	}
	w := Warning{Kind: notify.KindOSUpdates, Level: "warn", Title: "Security updates are waiting"}
	lead := securityCount(n, len(st.Pending.Packages))
	held := st.Pending.HeldSecurity(updates.System.Exclude)
	switch {
	case byHand:
		w.Detail = lead + " This router installs them by hand, under System › Updates."
	case st.LastError != "":
		w.Detail = lead + " The last install failed. See why under System › Updates."
	case len(held) > 0:
		w.Detail = lead + " Never upgrade holds back " + nameList(held) + ". The list is under System › Updates."
	default:
		next, ok := nextInstall(updates.SystemInstallSchedule(), now)
		if !ok {
			w.Detail = lead + " The install schedule never runs. Change it under System › Updates."
			break
		}
		w.Level = "info"
		w.Detail = lead + " They install " + whenPhrase(next, now) + ", or now under System › Updates."
	}
	return w, true
}

func securityCount(n, total int) string {
	noun := "packages"
	if total == 1 {
		noun = "package"
	}
	if n == 1 {
		return fmt.Sprintf("1 of %d waiting %s is a security fix.", total, noun)
	}
	return fmt.Sprintf("%d of %d waiting packages are security fixes.", n, total)
}

// nameList names up to three packages and counts the rest.
func nameList(names []string) string {
	if len(names) > 3 {
		return strings.Join(names[:3], ", ") + fmt.Sprintf(" and %d more", len(names)-3)
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// updateTitle is the headline of a release of Ostiole, for the dashboard
// and for the notice. It does not depend on the mode, or a mode switch
// would notify again.
func updateTitle(s update.Snapshot) string {
	if s.Security {
		return "Ostiole " + s.Latest + " fixes a security problem"
	}
	return "Ostiole " + s.Latest + " is available"
}

// ostioleCheck is what the last check found about the channel this router
// follows. A snapshot from the channel it followed before says nothing
// about it.
func (a *api) ostioleCheck(cfg *model.Config) (update.Snapshot, bool) {
	if a.updater == nil {
		return update.Snapshot{}, false
	}
	var updates model.Updates
	if cfg != nil {
		updates = cfg.Updates
	}
	s := a.updater.Cached()
	if s.Channel != "" && s.Channel != update.Channel(updates.OstioleChannel()) {
		return update.Snapshot{}, false
	}
	return s, true
}

// releaseSecurityWarning is a release of Ostiole that fixes a security
// problem. Its kind and title are those of the release notice, so a
// router already notified is not notified again, and muting
// update-available still mutes it. A plain release has none.
func (a *api) releaseSecurityWarning(cfg *model.Config, now time.Time) (Warning, bool) {
	s, ok := a.ostioleCheck(cfg)
	if !ok {
		return Warning{}, false
	}
	return releaseWarning(s, a.updater.Status(), cfg, now)
}

// releaseWarning is releaseSecurityWarning for one reading of the check
// and of the install, so a notice built from it cannot name one release
// in its title and another in its detail.
func releaseWarning(s update.Snapshot, st update.Status, cfg *model.Config, now time.Time) (Warning, bool) {
	var updates model.Updates
	if cfg != nil {
		updates, now = cfg.Updates, now.In(cfg.System.Location())
	}
	mode := updates.OstioleMode()
	if mode == model.UpdateDisabled || !s.Available || !s.Security || s.Latest == "" {
		return Warning{}, false
	}
	w := Warning{Kind: notify.KindUpdate, Level: "warn", Title: updateTitle(s)}
	lead := "This router runs " + s.Current + "."
	failed := st.State == update.Failed && (st.Version == "" || strings.TrimPrefix(st.Version, "v") == strings.TrimPrefix(s.Latest, "v"))
	switch {
	// Nothing runs on a schedule until a configuration is saved.
	case cfg == nil || mode == model.UpdateManual:
		w.Detail = "This router runs " + s.Current + " and installs releases by hand, under System › Updates."
	case failed && st.Version == "":
		w.Detail = lead + " The last install failed. See why under System › Updates."
	case failed:
		w.Detail = lead + " Installing " + s.Latest + " failed. See why under System › Updates."
	default:
		next, ok := nextInstall(updates.OstioleInstallSchedule(), now)
		if !ok {
			w.Detail = lead + " The install schedule never runs. Change it under System › Updates."
			break
		}
		w.Level = "info"
		w.Detail = lead + " It installs " + s.Latest + " " + whenPhrase(next, now) + ", or now under System › Updates."
	}
	return w, true
}

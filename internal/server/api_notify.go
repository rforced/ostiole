package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"ostiole/internal/feeds"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/notify"
	"ostiole/internal/wafevent"
	"ostiole/internal/waflog"
)

func (a *api) registerNotify(mux *router) {
	mux.HandleFunc("GET /api/v1/notifications", a.readNoEngine(a.notificationStatus))
	mux.HandleFunc("POST /api/v1/notifications/test", a.admin(a.needEngine(a.testNotifications)))
}

// notificationStatus says how each target has done and what went out.
func (a *api) notificationStatus(w http.ResponseWriter, _ *http.Request) error {
	st := notify.Status{Targets: map[string]notify.TargetStatus{}, Recent: []notify.Record{}}
	if a.notifier != nil {
		st = a.notifier.Status()
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

// kindNotifyFailed is the dashboard's warning that notices are failing.
const kindNotifyFailed = "notify-failed"

// targetName is how a target reads in a sentence.
var targetName = map[string]string{notify.TargetEmail: "Mail", notify.TargetWebhook: "Webhook"}

// testResult is what one target made of the test.
type testResult struct {
	Target string `json:"target"`
	Error  string `json:"error,omitempty"`
}

// testNotifications sends a test to the targets the settings in the body
// switch on: the draft, so that they can be tried before they are applied.
func (a *api) testNotifications(w http.ResponseWriter, r *http.Request) error {
	if a.notifier == nil {
		return &unavailable{errors.New("nothing sends notifications on this router")}
	}
	var settings model.Notifications
	if err := decodeJSON(r, &settings); err != nil {
		return err
	}
	if err := settings.Validate(); err != nil {
		return err
	}
	// The saved configuration names the router and the zone.
	saved, _ := a.engine.Store().Load()
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	results, err := a.notifier.Test(ctx, settings, saved)
	if err != nil {
		return &badRequest{err}
	}
	out := make([]testResult, 0, len(results))
	for target, err := range results {
		res := testResult{Target: target}
		if err != nil {
			res.Error = err.Error()
		}
		out = append(out, res)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	writeJSON(w, http.StatusOK, out)
	return nil
}

// watchEvery is how often the warnings are looked at for a notice.
const watchEvery = time.Minute

// watchConditions looks at what the router is in once a minute and
// notifies what began and what ended. It reads the configuration the
// notifier sends by, and while that has notifications off, nothing about
// them is kept.
func (a *api) watchConditions(ctx context.Context) {
	every := a.watchEvery
	if every <= 0 {
		every = watchEvery
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		switch cfg := a.engine.Effective(); {
		case cfg == nil || !cfg.Notifications.Enabled:
			a.tracker.Reset()
			a.notifier.Forget()
		default:
			if now, ok := a.conditions(ctx, cfg); ok {
				for _, e := range a.tracker.Observe(now, time.Now()) {
					a.notifier.Notify(e)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// conditions is what the router is in that a notice could be about: the
// dashboard's warnings, and what only a notice says. ok is false when a
// source could not say, which is no reason to call everything over.
func (a *api) conditions(ctx context.Context, cfg *model.Config) ([]notify.Condition, bool) {
	st, err := a.engine.Status(ctx)
	if err != nil {
		return nil, false
	}
	links, err := network.Discover()
	if err != nil {
		// With no links every interface reads as missing.
		return nil, false
	}
	units := a.readUnits(ctx, cfg)
	out := warningConditions(a.warnings(ctx, cfg, st, a.serviceStates(ctx, cfg, units), summarizeLinks(cfg, links), units))
	if c, ok := a.releaseCondition(cfg, time.Now()); ok {
		out = append(out, c)
	}
	out = append(out, a.packageConditions(cfg)...)
	out = append(out, a.feedConditions(cfg)...)
	return out, true
}

// releaseCondition is a release of Ostiole waiting to be installed. A
// security release takes the dashboard warning's title, whatever the
// mode, and its detail when there is a warning, so the notice says when
// the release installs.
func (a *api) releaseCondition(cfg *model.Config, now time.Time) (notify.Condition, bool) {
	s, ok := a.ostioleCheck(cfg)
	if !ok || !s.Available || s.Latest == "" {
		return notify.Condition{}, false
	}
	detail := "This router runs " + s.Current + "."
	if w, ok := releaseWarning(s, a.updater.Status(), cfg, now); ok {
		detail = w.Detail
	}
	return notify.Condition{Kind: notify.KindUpdate, Level: notify.LevelInfo, Once: true, Title: updateTitle(s), Detail: detail}, true
}

// warningConditions are the dashboard's warnings a notice is sent for.
func warningConditions(ws []Warning) []notify.Condition {
	var out []notify.Condition
	for _, w := range ws {
		// A notice about notices failing would go the way they fail.
		if w.Level != "warn" || w.Kind == kindNotifyFailed {
			continue
		}
		// The end of an undo, a skipped log read or a release that is now running says nothing.
		out = append(out, notify.Condition{Kind: w.Kind, Key: w.Key, Title: w.Title, Detail: w.Detail, Once: w.Kind == "apply-undone" || w.Key == "logs-skipped" || w.Kind == notify.KindUpdate})
	}
	return out
}

// packageConditions are the operating system's: an install that failed.
// A reboot and security fixes waiting are dashboard warnings. Disabled has
// none, because nothing refreshes what the last check and install found.
func (a *api) packageConditions(cfg *model.Config) []notify.Condition {
	mode := cfg.Updates.SystemMode()
	if a.packages == nil || !a.packages.Available() || mode == model.UpdateDisabled {
		return nil
	}
	st := a.packages.Status()
	var out []notify.Condition
	if st.LastError != "" {
		out = append(out, notify.Condition{Kind: notify.KindOSUpdates, Title: "Package updates did not install", Detail: st.LastError})
	}
	return out
}

// feedConditions are the lists that stopped refreshing: an address list
// the firewall matches on, or a blocklist the resolver refuses from.
func (a *api) feedConditions(cfg *model.Config) []notify.Condition {
	var out []notify.Condition
	if a.feedCache != nil {
		for _, f := range a.feedCache.Statuses(cfg) {
			if !f.Stale || f.LastError == "" {
				continue
			}
			name := "Address list " + f.Alias
			if f.Alias == feeds.BogonAlias {
				name = "The bogon list"
			}
			out = append(out, notify.Condition{Kind: notify.KindFeed, Title: name + " is not refreshing", Detail: f.LastError})
		}
	}
	if a.blockCache != nil {
		for _, l := range a.blockCache.Statuses(cfg) {
			if !l.Enabled || !l.Stale || l.LastError == "" {
				continue
			}
			out = append(out, notify.Condition{Kind: notify.KindFeed, Title: "Blocklist " + l.Name + " is not refreshing", Detail: l.LastError})
		}
	}
	return out
}

// The WAF's count is taken from the events log every ten minutes, before a
// busy stretch can push what it counts out of the log, and sent once a day
// at nine in the router's zone.
const (
	wafEvery = 10 * time.Minute
	wafHour  = 9
)

// watchWAF counts what the web application firewall blocked and sends the
// count once a day. It is counted per site only: which clients and which
// addresses stay on the router.
func (a *api) watchWAF(ctx context.Context) {
	tick := time.NewTicker(wafEvery)
	defer tick.Stop()
	var c wafCount
	sentOn := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		cfg := a.engine.Effective()
		if cfg == nil || !cfg.Notifications.Enabled || !wafOn(cfg) {
			c = wafCount{}
			continue
		}
		if c.since.IsZero() {
			c = wafCount{since: now, from: now, sites: map[string]int{}}
			continue
		}
		a.countBlocked(&c, now)
		local := now.In(cfg.System.Location())
		day := local.Format(time.DateOnly)
		if local.Hour() < wafHour || sentOn == day {
			continue
		}
		sentOn = day
		if e, ok := c.notice(cfg.System.Location()); ok {
			a.notifier.Notify(e)
		}
		c = wafCount{since: now, from: now, sites: map[string]int{}}
	}
}

// wafCount is what the WAF blocked from one moment on, by site.
type wafCount struct {
	// from is when the count began, since how far it has been read.
	from, since time.Time
	sites       map[string]int
	// capped says the events log had let go of some of what was counted
	// for, so the count is a floor.
	capped bool
}

// wafOn reports whether any site the proxy serves is inspected.
func wafOn(cfg *model.Config) bool {
	if !cfg.ProxyEnabled() {
		return false
	}
	for _, s := range cfg.Services.Proxy.Sites {
		if s.Enabled && s.WAF != "" {
			return true
		}
	}
	return false
}

// countBlocked adds to c what the proxy blocked from c.since to until.
func (a *api) countBlocked(c *wafCount, until time.Time) {
	if a.waflog == nil {
		return
	}
	whole := a.waflog.Between(c.since, until, func(e *waflog.Entry) {
		if e.Verdict != wafevent.VerdictBlocked {
			return
		}
		site := e.Site
		if site == "" {
			site = "no site"
		}
		c.sites[site]++
	})
	c.capped = c.capped || !whole
	c.since = until
}

// notice is the count as a notice, false when nothing was blocked.
func (c wafCount) notice(loc *time.Location) (notify.Event, bool) {
	total := 0
	sites := make([]string, 0, len(c.sites))
	for site, n := range c.sites {
		total += n
		sites = append(sites, site)
	}
	if total == 0 {
		return notify.Event{}, false
	}
	sort.Slice(sites, func(i, j int) bool {
		if c.sites[sites[i]] != c.sites[sites[j]] {
			return c.sites[sites[i]] > c.sites[sites[j]]
		}
		return sites[i] < sites[j]
	})
	parts := make([]string, len(sites))
	for i, site := range sites {
		parts[i] = fmt.Sprintf("%d to %s", c.sites[site], site)
	}
	count := strconv.Itoa(total) + " requests"
	if total == 1 {
		count = "a request"
	}
	if c.capped {
		count = "at least " + count
	}
	return notify.Event{
		Kind: notify.KindWAF, Level: notify.LevelInfo, Title: "The web application firewall blocked " + count,
		Detail: "Since " + c.from.In(loc).Format("2006-01-02 15:04") + ": " + strings.Join(parts, ", ") +
			". The requests are under Services › Reverse proxy › Events.",
	}, true
}

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ostiole/internal/feeds"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/notify"
	"ostiole/internal/tailscale"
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
	tsLink := a.tailscaleLink()
	ws := a.warnings(ctx, cfg, st, a.serviceStates(ctx, cfg, units, tsLink), summarizeLinks(cfg, links), units, tsLink)
	out := warningConditions(ws)
	if a.tailscaleLinkGone(ctx, tsLink, ws) {
		out = append(out, notify.Condition{Kind: "tailscale-link", Key: "link", Gone: true})
	}
	if c, ok := a.releaseCondition(cfg, time.Now()); ok {
		out = append(out, c)
	}
	out = append(out, a.packageConditions(cfg)...)
	out = append(out, a.feedConditions(cfg)...)
	return out, true
}

// tailscaleLinkGone reports whether the tailscale-link condition should end
// without a Resolved notice: the server's own saved configuration or package
// state agrees Tailscale is off for good, the watcher reads off, and this look
// produced no tailscale-link warning.
func (a *api) tailscaleLinkGone(ctx context.Context, tsLink tailscale.Link, ws []Warning) bool {
	if tsLink.State != tailscale.LinkOff {
		return false
	}
	for _, w := range ws {
		if w.Kind == "tailscale-link" {
			return false
		}
	}
	if a.engine != nil {
		if saved := a.engine.Glance().Saved; saved != nil && !saved.TailscaleEnabled() {
			return true
		}
	}
	return a.tsPackage != nil && a.tsPackage.Status(ctx).Expect() == tailscale.ExpectNo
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
		// The end of an undo, a skipped log read, an unapplied config or a release that is now running says nothing.
		out = append(out, notify.Condition{Kind: w.Kind, Key: w.Key, Title: w.Title, Detail: w.Detail, Once: w.Kind == "apply-undone" || w.Kind == "config-unapplied" || w.Key == "logs-skipped" || w.Kind == notify.KindUpdate})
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

// The tally reads the WAF events log every ten minutes, before a busy stretch
// can push what it counts out of the log, and the notice goes out once a day
// at nine in the router's zone.
const (
	wafEvery = 10 * time.Minute
	wafHour  = 9
)

// watchWAF sends the day's count of what the web application firewall
// blocked, which the tally keeps. It is counted per site only: which clients
// and which addresses stay on the router.
func (a *api) watchWAF(ctx context.Context) {
	if a.wafNotice == nil {
		return
	}
	tick := time.NewTicker(wafEvery)
	defer tick.Stop()
	n := a.wafNotice
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if e, ok := n.step(a.engine.Effective(), time.Now()); ok {
			a.notifier.Notify(e)
		}
	}
}

// wafNoticer decides when the day's count goes out and what it holds: the
// whole hours from where the last one stopped, since the tally counts by the
// hour and the next count starts where this one ends. While the daily report
// is on, that carries the count and this sends none.
type wafNoticer struct {
	tally *wafTally

	mu     sync.Mutex
	from   time.Time
	sentOn string
}

// step is one look at the clock. It starts counting at the hour it first sees
// notices and the WAF on, and forgets that count while either is off.
func (n *wafNoticer) step(cfg *model.Config, now time.Time) (notify.Event, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if cfg == nil || !cfg.Notifications.Enabled || !wafOn(cfg) {
		n.from = time.Time{}
		return notify.Event{}, false
	}
	if n.from.IsZero() {
		n.from = now.Truncate(time.Hour)
		return notify.Event{}, false
	}
	loc := cfg.System.Location()
	local := now.In(loc)
	day := local.Format(time.DateOnly)
	if local.Hour() < wafHour || n.sentOn == day {
		return notify.Event{}, false
	}
	n.sentOn = day
	to := now.Truncate(time.Hour)
	if cfg.Notifications.Report.Enabled {
		n.from = to
		return notify.Event{}, false
	}
	w := n.tally.window(n.from, to)
	n.from = to
	return wafCount{from: w.Since, sites: w.Blocked, capped: w.Capped}.notice(loc)
}

// markSent notes that the day's report carried the count, so switching the
// report off later that day does not send one late, and the next count starts
// at the hour the report's ended.
func (n *wafNoticer) markSent(now time.Time, loc *time.Location) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sentOn = now.In(loc).Format(time.DateOnly)
	if !n.from.IsZero() {
		n.from = now.Truncate(time.Hour)
	}
}

// wafCount is what the WAF blocked from one moment on, by site.
type wafCount struct {
	// from is when the count began.
	from  time.Time
	sites map[string]int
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

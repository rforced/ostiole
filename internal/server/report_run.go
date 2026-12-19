package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ostiole/internal/cron"
	"ostiole/internal/model"
	"ostiole/internal/notify"
	"ostiole/internal/report"
)

// reportRunTimeout bounds one run of the daily report as a whole: the sources,
// the summary at its longest deadline and the queueing.
var reportRunTimeout = reportSourcesTimeout + aiDeadlinesHigh.report + 30*time.Second

const (
	// reportSpacing is how long after a scheduled run another on the same
	// local date still counts as the same day's, by the monotonic clock.
	reportSpacing = 20 * time.Hour
)

// Reports is how the daily report's cron reaches the server. The runner starts
// before the server is built, so the cron holds this, and the server attaches
// itself to it. Until then a run says the daemon is still starting.
type Reports struct {
	api atomic.Pointer[api]
	// clock is time.Now when nil.
	clock func() time.Time

	mu sync.Mutex
	// at is when the last scheduled run began and date the local date it read
	// then. at is a monotonic reading, so a clock stepped back cannot make
	// another run look a day away.
	at     time.Time
	date   string
	marked bool
}

// NewReports returns a holder with no server attached.
func NewReports() *Reports { return &Reports{} }

func (h *Reports) now() time.Time {
	if h.clock != nil {
		return h.clock()
	}
	return time.Now()
}

// Run builds the status report and queues it as a notice. It is the cron's
// action.
func (h *Reports) Run(ctx context.Context) (string, error) {
	a := h.api.Load()
	if a == nil {
		return "", errors.New("the daemon is still starting")
	}
	return a.runReport(ctx, h)
}

// repeats says a scheduled run already went on this local date, less than
// reportSpacing ago.
func (h *Reports) repeats(now time.Time, loc *time.Location) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.marked && now.Sub(h.at) < reportSpacing && h.date == now.In(loc).Format(time.DateOnly)
}

func (h *Reports) mark(now time.Time, loc *time.Location) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.at, h.date, h.marked = now, now.In(loc).Format(time.DateOnly), true
}

// reportRunContext is the one context of a run: it keeps what the caller put
// in it, such as who pressed Run now, but not its end, so a closed tab does
// not cut the run short. It ends at its bound or when the daemon stops.
func (a *api) reportRunContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), reportRunTimeout)
	go func() {
		select {
		case <-a.stopping:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// reportOn says the configuration sends the daily report somewhere.
func reportOn(cfg *model.Config) bool {
	if cfg == nil {
		return false
	}
	n := cfg.Notifications
	return n.Enabled && n.Report.Enabled && (n.Email.Enabled || n.Webhook.Enabled)
}

// runReport is the daily report: build it plain, add the AI's summary when
// that is on, keep it and queue it as a notice. A scheduled run skips a day
// it already sent. A failed summary never fails the run; a report that could
// not be queued does.
func (a *api) runReport(parent context.Context, h *Reports) (string, error) {
	ctx, cancel := a.reportRunContext(parent)
	defer cancel()
	var cfg *model.Config
	if a.engine != nil {
		cfg = a.engine.Effective()
	}
	if !reportOn(cfg) {
		return "off", nil
	}
	if a.notifier == nil {
		return "", errors.New("nothing sends notices on this router")
	}
	loc := cfg.System.Location()
	now := h.now()
	scheduled := cron.BySchedule(parent)
	if scheduled && h.repeats(now, loc) {
		return "", cron.ErrSkipped
	}
	trigger, by := report.RunNow, ""
	if scheduled {
		trigger = report.Daily
	} else if who, ok := runCallerOf(parent); ok {
		by = who.actor.Name
	}
	to := now.In(loc)
	gen := a.reports.Gen()
	rep := a.buildReport(ctx, cfg, trigger, to.AddDate(0, 0, -1), to, by)
	line := a.dailySummary(ctx, &rep)
	cleared, err := a.commitReport(h, rep, gen, now, loc, scheduled)
	if err != nil {
		return "", err
	}
	if cleared {
		return reportCleared, nil
	}
	return "queued, " + line, nil
}

// commitReport keeps rep and queues its notice, and for a scheduled run marks
// the day as sent. A Clear since gen was read took what the report holds, so
// nothing is kept, queued or marked, and the WAF count notice, which a sent
// report replaces, goes out as it would without one. The Clear and this block
// never overlap, so a notice is never queued after the Clear that should have
// taken it.
func (a *api) commitReport(h *Reports, rep report.Report, gen uint64, now time.Time, loc *time.Location, scheduled bool) (cleared bool, err error) {
	notice := reportNotice(rep, now)
	a.clearMu.Lock()
	defer a.clearMu.Unlock()
	if a.reports.Gen() != gen {
		return true, nil
	}
	a.reports.Add(rep, gen, now, a.memoryKeep())
	if err := a.notifier.QueueReport(notice); err != nil {
		return false, err
	}
	if scheduled {
		h.mark(now, loc)
		if a.wafNotice != nil {
			a.wafNotice.markSent(now, loc)
		}
	}
	return false, nil
}

// reportCleared is what a run says when a Clear came during it.
const reportCleared = "not sent: the logs were cleared during the run"

// reportNotice is the report as a notice: its code title, and its text cut for
// each class of target.
func reportNotice(rep report.Report, at time.Time) notify.Event {
	fit := report.Fit(rep.Notice())
	level := notify.LevelInfo
	if rep.Level == report.LevelWarn {
		level = notify.LevelWarn
	}
	return notify.Event{
		Title: rep.Title, Level: level, Time: at, Detail: fit[notify.ClassLong],
		Fitted: map[string]string{notify.ClassShort: fit[notify.ClassShort], notify.ClassMedium: fit[notify.ClassMedium], notify.ClassLong: fit[notify.ClassLong]},
	}
}

func (a *api) registerReportRun(mux *router) {
	mux.HandleFunc("GET /api/v1/reports/time-check", a.readNoEngine(a.reportTimeCheck))
}

// timeCheckReply names the first day in the next year on which the router's
// clock skips the time asked about, and the first on which it has it twice.
type timeCheckReply struct {
	Skipped  string `json:"skipped,omitempty"`
	Repeated string `json:"repeated,omitempty"`
}

// reportTimeCheck says whether the router's zone skips or repeats a time of
// day, for the note under the report's time field: a skipped time sends no
// report that day, and a repeated one sends one.
func (a *api) reportTimeCheck(w http.ResponseWriter, r *http.Request) error {
	h, m, ok := parseClock(r.URL.Query().Get("time"))
	if !ok {
		return &badRequest{errors.New("time is HH:MM")}
	}
	loc := time.UTC
	if a.engine != nil {
		if cfg := a.engine.Effective(); cfg != nil {
			loc = cfg.System.Location()
		}
	}
	writeJSON(w, http.StatusOK, timeCheck(time.Now().In(loc), loc, h*60+m))
	return nil
}

func parseClock(s string) (hour, minute int, ok bool) {
	hh, mm, found := strings.Cut(s, ":")
	if !found || len(hh) != 2 || len(mm) != 2 {
		return 0, 0, false
	}
	hour, err1 := strconv.Atoi(hh)
	minute, err2 := strconv.Atoi(mm)
	return hour, minute, err1 == nil && err2 == nil && hour >= 0 && hour < 24 && minute >= 0 && minute < 60
}

// timeCheck looks at the 366 days from now's date in loc for a day on which
// the wall clock has no such minute of the day, or has it twice. It asks each
// day directly, so a change at midnight is found as well as one at night.
func timeCheck(now time.Time, loc *time.Location, minute int) timeCheckReply {
	var out timeCheckReply
	y, mo, d := now.Date()
	for i := range 366 {
		wall := time.Date(y, mo, d+i, minute/60, minute%60, 0, 0, time.UTC)
		day := wall.Format(time.DateOnly)
		// The instants the wall clock could mean: one for each offset the zone
		// has around that day, that the zone really has the clock at then.
		var instants []time.Time
		for _, around := range []time.Duration{-24 * time.Hour, 24 * time.Hour} {
			_, offset := wall.Add(around).In(loc).Zone()
			at := wall.Add(-time.Duration(offset) * time.Second)
			if _, got := at.In(loc).Zone(); got == offset && !slices.ContainsFunc(instants, at.Equal) {
				instants = append(instants, at)
			}
		}
		switch {
		case len(instants) == 0 && out.Skipped == "":
			out.Skipped = day
		case len(instants) > 1 && out.Repeated == "":
			out.Repeated = day
		}
		if out.Skipped != "" && out.Repeated != "" {
			break
		}
	}
	return out
}

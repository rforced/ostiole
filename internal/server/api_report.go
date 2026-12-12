package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/model"
	"ostiole/internal/report"
)

func (a *api) registerReports(mux *router) {
	mux.HandleFunc("GET /api/v1/reports", a.read(a.reportList))
	mux.HandleFunc("GET /api/v1/reports/{id}", a.read(a.reportGet))
	mux.HandleFunc("POST /api/v1/reports", a.read(a.reportBuild))
}

// reportEntry is one line of the list of kept reports.
type reportEntry struct {
	ID         string       `json:"id"`
	At         time.Time    `json:"at"`
	Window     string       `json:"window,omitempty"`
	Trigger    string       `json:"trigger"`
	Level      report.Level `json:"level"`
	Title      string       `json:"title"`
	Summarised bool         `json:"summarised"`
}

// reportRequest is the body of a request to build a report: how far back it
// looks, "24h" when absent.
type reportRequest struct {
	Window string `json:"window,omitempty"`
}

// reportView is a report as the caller may read it: only an administrator is
// told who asked for it.
func (a *api) reportView(r *http.Request, rep report.Report) report.Report {
	if !a.isAdmin(r) {
		rep.By = ""
	}
	return rep
}

func (a *api) reportList(w http.ResponseWriter, _ *http.Request) error {
	kept := a.reports.List(time.Now(), a.memoryKeep())
	out := make([]reportEntry, len(kept))
	for i, rep := range kept {
		out[i] = reportEntry{
			ID: rep.ID, At: rep.At, Window: rep.Window, Trigger: rep.Trigger, Level: rep.Level, Title: rep.Title,
			Summarised: rep.Summary != nil && rep.Summary.State == report.SummaryOK,
		}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (a *api) reportGet(w http.ResponseWriter, r *http.Request) error {
	rep, ok := a.reports.Get(r.PathValue("id"), time.Now(), a.memoryKeep())
	if !ok {
		return &notFound{errors.New("no such report; it may have aged out")}
	}
	writeJSON(w, http.StatusOK, a.reportView(r, rep))
	return nil
}

// reportBuild builds a plain report of the last day or week and returns it.
// It sends nothing. An operator's or an administrator's is kept; a viewer's is
// only returned.
func (a *api) reportBuild(w http.ResponseWriter, r *http.Request) error {
	var req reportRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	var span time.Duration
	switch req.Window {
	case "", "24h":
		span = 24 * time.Hour
	case "7d":
		span = 7 * 24 * time.Hour
	default:
		return &badRequest{errors.New(`the window is "24h" or "7d"`)}
	}
	if err := a.limits.take("report-build", a.limiterKey(r)); err != nil {
		return err
	}
	cfg := a.engine.Effective()
	if cfg == nil {
		return &unavailable{errors.New("nothing is running yet")}
	}
	to := time.Now().In(cfg.System.Location())
	gen := a.reports.Gen()
	rep := a.buildReport(r.Context(), cfg, report.Manual, to.Add(-span), to, a.actor(r).Name)
	if p, ok := a.caller(r); ok && p.Role.Allows(auth.RoleOperator) {
		a.reports.Add(rep, gen, time.Now(), a.memoryKeep())
	}
	writeJSON(w, http.StatusOK, a.reportView(r, rep))
	return nil
}

// buildReport reads the sources and builds the plain report of from to to. by
// is who asked, empty for the schedule.
func (a *api) buildReport(ctx context.Context, cfg *model.Config, trigger string, from, to time.Time, by string) report.Report {
	rep := report.Build(a.reportInput(ctx, cfg, trigger, from, to, trigger == report.Daily), from, to)
	rep.By = by
	return rep
}

// clearReports empties the kept reports and drops the report notices that
// have not got through: they hold addresses and names that a Clear of a log is
// meant to take. One waiting in the queue goes, and one waiting to try again
// is not tried again; an attempt already under way may finish.
func (a *api) clearReports() {
	a.clearMu.Lock()
	defer a.clearMu.Unlock()
	if a.reports != nil {
		a.reports.Clear()
	}
	if a.notifier != nil {
		a.notifier.DropReports()
	}
}

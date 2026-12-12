package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
	"ostiole/internal/audit"
	"ostiole/internal/report"
)

func (a *api) registerReportSummary(mux *router) {
	mux.HandleFunc("GET /api/v1/reports/{id}/outgoing", a.write(a.needAI(a.reportOutgoing)))
	mux.HandleFunc("POST /api/v1/reports/{id}/summary", a.write(a.needAI(a.reportSummary)))
}

// reportOutgoing is what a summary of a report sends: the two messages and the
// hash of both, which a request for the summary can carry back.
type reportOutgoing struct {
	System string `json:"system"`
	User   string `json:"user"`
	Hash   string `json:"hash"`
}

// reportStale is the 409 for a preview hash that no longer matches.
type reportStale struct {
	Error   string         `json:"error"`
	Code    string         `json:"code"`
	Preview reportOutgoing `json:"preview"`
}

// reportSummaryRequest is the optional body of a request for a summary.
type reportSummaryRequest struct {
	PreviewHash string `json:"previewHash,omitempty"`
}

// reportNeeds is the summary's own switch, which counts only while the
// assistant is on: aiCall asks for it after that check.
func reportNeeds(s ai.Settings) *aiRefusal {
	if !s.Report {
		return &aiRefusal{status: http.StatusConflict, code: "report_ai_off", msg: "the AI summary of status reports is off"}
	}
	return nil
}

func (a *api) reportOutgoing(w http.ResponseWriter, r *http.Request) error {
	rep, ok := a.reports.Get(r.PathValue("id"), time.Now(), a.memoryKeep())
	if !ok {
		return &notFound{errors.New("no such report; it may have aged out")}
	}
	s := a.assistant.Store.Get()
	if refusal := aiReady(s); refusal != nil {
		return refusal
	}
	if refusal := reportNeeds(s); refusal != nil {
		return refusal
	}
	if err := a.limits.take("preview", a.limiterKey(r)); err != nil {
		return err
	}
	system, user := report.Prompt(rep.Digest(), s.Mode)
	writeJSON(w, http.StatusOK, reportOutgoing{System: system, User: user, Hash: report.Hash(system, user)})
	return nil
}

// reportSummary asks the endpoint for the summary of a kept report. A call
// that failed, or a reply that did not do, is a 200 with the report and a
// failed summary that says why; the plain report is still the answer.
func (a *api) reportSummary(w http.ResponseWriter, r *http.Request) error {
	var req reportSummaryRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	id := r.PathValue("id")
	rep, err := a.reports.Begin(id, time.Now(), a.memoryKeep())
	switch {
	case errors.Is(err, report.ErrNotFound):
		return &notFound{errors.New("no such report; it may have aged out")}
	case errors.Is(err, report.ErrBusy):
		return &rateLimited{wait: aiBusyWait, code: "summary_busy", msg: "a summary of this report is already being made"}
	case errors.Is(err, report.ErrDone):
		writeJSON(w, http.StatusOK, a.reportView(r, rep))
		return nil
	case err != nil:
		return err
	}
	finished := false
	defer func() {
		if !finished {
			a.reports.Abort(id)
		}
	}()
	err = a.summarise(r.Context(), &rep, summaryCall{
		who: a.limiterKey(r), user: a.actor(r).Name, previewHash: req.PreviewHash,
		audit: func() { a.record(r, audit.ReportSummary, "", "") },
	})
	if stale, ok := errors.AsType[*aiStale](err); ok {
		writeJSON(w, http.StatusConflict, stale.Body)
		return nil
	}
	if err != nil {
		return err
	}
	finished = true
	a.reports.Finish(rep)
	writeJSON(w, http.StatusOK, a.reportView(r, rep))
	return nil
}

// summaryCall is who a summary is charged to and what runs before its call.
type summaryCall struct {
	who, user   string
	previewHash string
	audit       func()
}

// summarise makes the one call for rep's summary through aiCall and puts the
// result in rep. A call that was made and failed, or a reply that did not do,
// leaves a failed summary in rep and returns nil. An error is a refusal before
// any call, which leaves rep as it was: a switch that is off, a limit, a busy
// pool, a stale preview.
func (a *api) summarise(ctx context.Context, rep *report.Report, c summaryCall) error {
	var outgoing reportOutgoing
	reply, log, err := a.aiCall(ctx, aiJob{
		kind: "report", bucket: "report", who: c.who, user: c.user,
		needs: reportNeeds,
		plan: func(mode endpoint.Mode) (string, string, string, error) {
			system, user := report.Prompt(rep.Digest(), mode)
			outgoing = reportOutgoing{System: system, User: user, Hash: report.Hash(system, user)}
			return system, user, outgoing.Hash, nil
		},
		schema:      report.Schema(),
		previewHash: c.previewHash,
		stale: func() any {
			return reportStale{Error: "what would be sent has changed since the preview", Code: "stale_preview", Preview: outgoing}
		},
		audit: c.audit,
	})
	now := time.Now()
	if err != nil {
		if refusal, ok := errors.AsType[*aiRefusal](err); ok && refusal.status == http.StatusBadGateway {
			rep.Merge(report.Failed(refusal.code, refusal.model, now))
			return nil
		}
		return err
	}
	defer log.write(ctx, a.assistant.Log)
	fail := func(reason string) {
		log.outcome, log.reason = "failed", reason
		rep.Merge(report.Failed(reason, log.model, now))
	}
	switch {
	case reply.Refused:
		fail(report.ReasonRefused)
	case reply.Truncated:
		fail(report.ReasonTruncated)
	default:
		sum, err := report.Decode([]byte(reply.Text), rep)
		if err != nil {
			reason := report.ReasonBadReply
			if why, ok := errors.AsType[*report.Error](err); ok {
				reason = why.Reason()
			}
			fail(reason)
			break
		}
		sum.Model, sum.At = log.model, now
		rep.Merge(sum)
		log.outcome = "ok"
	}
	return nil
}

// dailySummary adds the AI's summary to a report of the daily run, when the
// assistant and the report switch are on, and says in a word how the report
// went out. A run by hand is charged to whoever pressed Run now, a scheduled
// one to the daemon. Whatever goes wrong, the plain report is the result.
func (a *api) dailySummary(ctx context.Context, rep *report.Report) string {
	if a.assistant.Store == nil {
		return "plain"
	}
	if s := a.assistant.Store.Get(); aiReady(s) != nil || reportNeeds(s) != nil {
		return "plain"
	}
	c := summaryCall{who: "system:report", user: "system"}
	if who, ok := runCallerOf(ctx); ok {
		c.who, c.user = who.key, who.actor.Name
		c.audit = func() { a.audit.Add(audit.Event{Action: audit.ReportSummary, By: who.actor}) }
	}
	if err := a.summarise(ctx, rep, c); err != nil {
		return "plain (" + refusalWord(err) + ")"
	}
	if rep.Summary != nil && rep.Summary.State == report.SummaryOK {
		return "AI summary"
	}
	if rep.Summary != nil {
		return "plain (" + rep.Summary.Reason + ")"
	}
	return "plain"
}

// refusalWord is the code a refusal carries, for the line on the Crons page.
func refusalWord(err error) string {
	if refusal, ok := errors.AsType[*aiRefusal](err); ok {
		return refusal.code
	}
	if limit, ok := errors.AsType[*rateLimited](err); ok {
		if limit.code != "" {
			return limit.code
		}
		return "limit"
	}
	return "error"
}

package server

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/pseudo"
	"ostiole/internal/audit"
	"ostiole/internal/model"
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

// reportMap is the stand-ins for the names the digest holds, built from the
// configuration the router runs, as the rule assistant builds its own.
func (a *api) reportMap(cfg *model.Config) *pseudo.Map {
	m := pseudo.Build(cfg, a.aiDevices())
	m.AddPrivate(a.aiPrivateNames()...)
	return m
}

func (a *api) reportOutgoing(w http.ResponseWriter, r *http.Request) error {
	gen := a.reports.Gen()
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
	cfg := a.engine.Effective()
	if cfg == nil {
		return &unavailable{errors.New("nothing is running yet")}
	}
	d, err := a.reportDigest(&rep, cfg, gen)
	if why, ok := errors.AsType[reasoned](err); ok {
		return &aiRefusal{status: http.StatusBadGateway, code: why.Reason(), msg: why.Error()}
	}
	if err != nil {
		return err
	}
	system, user := report.Prompt(d, s.Mode)
	writeJSON(w, http.StatusOK, reportOutgoing{System: system, User: user, Hash: report.Hash(system, user)})
	return nil
}

// reportDigests keeps the digest of each report that has one. A digest is
// frozen when it is first built, so a second look at it needs neither the
// stand-in map nor a second build.
type reportDigests struct {
	mu sync.Mutex
	m  map[string]digestResult
}

type digestResult struct {
	d   report.Digest
	err error
}

// reportDigestsKept bounds the cache; it is emptied when it fills, since a
// digest that is wanted again is built again.
const reportDigestsKept = 64

func (c *reportDigests) get(id string) (digestResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.m[id]
	return r, ok
}

// putAt keeps r unless current says a Clear has come since it was read. It
// checks under the lock the Clear takes, so a Clear's empty cache stays empty.
func (c *reportDigests) putAt(id string, r digestResult, current func() bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !current() {
		return
	}
	if c.m == nil || len(c.m) >= reportDigestsKept {
		c.m = map[string]digestResult{}
	}
	c.m[id] = r
}

func (c *reportDigests) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m = nil
}

// reportDigest is rep's digest, built with the stand-ins of cfg the first time
// and kept after it. gen is the store's Clear count from before the report was
// read: if a Clear has come since, the digest holds what it was meant to take
// and is not kept.
func (a *api) reportDigest(rep *report.Report, cfg *model.Config, gen uint64) (report.Digest, error) {
	if r, ok := a.digests.get(rep.ID); ok {
		return r.d, r.err
	}
	d, err := rep.Digest(a.reportMap(cfg))
	a.digests.putAt(rep.ID, digestResult{d, err}, func() bool { return a.reports.Gen() == gen })
	return d, err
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
	gen := a.reports.Gen()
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
	cfg := a.engine.Effective()
	if cfg == nil {
		return &unavailable{errors.New("nothing is running yet")}
	}
	err = a.summarise(r.Context(), cfg, &rep, summaryCall{
		who: a.limiterKey(r), user: a.actor(r).Name, previewHash: req.PreviewHash, gen: gen,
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
	// gen is the store's Clear count from before the report was read.
	gen   uint64
	audit func()
}

// summarise makes the one call for rep's summary through aiCall and puts the
// result in rep. A call that was made and failed, or a reply that did not do,
// leaves a failed summary in rep and returns nil. An error is a refusal before
// any call, which leaves rep as it was: a switch that is off, a limit, a busy
// pool, a stale preview.
func (a *api) summarise(ctx context.Context, cfg *model.Config, rep *report.Report, c summaryCall) error {
	var outgoing reportOutgoing
	reply, log, err := a.aiCall(ctx, aiJob{
		kind: "report", bucket: "report", who: c.who, user: c.user,
		needs: reportNeeds,
		plan: func(mode endpoint.Mode) (string, string, string, error) {
			d, err := a.reportDigest(rep, cfg, c.gen)
			if err != nil {
				return "", "", "", err
			}
			system, user := report.Prompt(d, mode)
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
		fail("refused")
	case reply.Truncated:
		fail("truncated_reply")
	default:
		sum, err := report.Decode([]byte(reply.Text), rep)
		if err != nil {
			reason := "bad_reply"
			if why, ok := errors.AsType[reasoned](err); ok {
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
func (a *api) dailySummary(ctx context.Context, cfg *model.Config, rep *report.Report, gen uint64) string {
	if a.assistant.Store == nil {
		return "plain"
	}
	if s := a.assistant.Store.Get(); aiReady(s) != nil || reportNeeds(s) != nil {
		return "plain"
	}
	c := summaryCall{who: "system:report", user: "system", gen: gen}
	if who, ok := runCallerOf(ctx); ok {
		c.who, c.user = who.key, who.actor.Name
		c.audit = func() { a.audit.Add(audit.Event{Action: audit.ReportSummary, By: who.actor}) }
	}
	if err := a.summarise(ctx, cfg, rep, c); err != nil {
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

package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/propose"
	"ostiole/internal/audit"
	"ostiole/internal/backup"
	"ostiole/internal/fetch"
)

// The deadlines of the calls to the endpoint by reasoning effort. Each covers
// the body read, and the probe's covers all its rungs together.
type aiDeadlines struct{ ask, report, probe time.Duration }

var (
	aiDeadlinesLow     = aiDeadlines{180 * time.Second, 90 * time.Second, 120 * time.Second}
	aiDeadlinesDefault = aiDeadlines{300 * time.Second, 180 * time.Second, 180 * time.Second}
	aiDeadlinesHigh    = aiDeadlines{480 * time.Second, 240 * time.Second, 240 * time.Second}
)

const aiListTimeout = 30 * time.Second

// The kinds of the explain calls. They are the kind of an aiJob, the name of
// the call in the daemon log, and each has the ask deadline.
const (
	aiKindExplainDraft  = "explain-draft"
	aiKindExplainItem   = "explain-item"
	aiKindExplainReview = "explain-review"
	aiKindExplainLog    = "explain-log"
	aiKindLogAnalysis   = "log-analysis"
)

// AIDeps are what the AI rule assistant needs. Without a store and a model
// cache its endpoints answer 503.
type AIDeps struct {
	// Store keeps the settings and the key.
	Store *ai.Store
	// Egress decides where a call may connect; nil is the router's own
	// rule, which is what every router runs with.
	Egress *fetch.Getter
	// Models remembers the last model list the endpoint sent.
	Models *ai.ModelCache
	// Log receives the one line each ask writes; nil is the default logger.
	Log *slog.Logger

	// The deadlines and the retry pause, which tests shrink.
	askTimeout, reportTimeout, probeTimeout, listTimeout, retryWait time.Duration
}

// deadlineFor is how long a call of kind may take at effort in mode. A kind
// that is not named has none, so a new kind fails a test instead of running
// under another one's limit.
func (d AIDeps) deadlineFor(kind string, effort endpoint.Effort, mode endpoint.Mode) (time.Duration, bool) {
	tier := effort.Effective()
	// A mode that sends no effort leaves the model at the endpoint's default,
	// which hosted reasoning models run at medium.
	if kind != "probe" && !mode.SendsEffort() {
		tier = endpoint.EffortDefault
	}
	t := aiDeadlinesDefault
	switch tier {
	case endpoint.EffortLow:
		t = aiDeadlinesLow
	case endpoint.EffortHigh:
		t = aiDeadlinesHigh
	}
	switch kind {
	case "ask", aiKindExplainDraft, aiKindExplainItem, aiKindExplainReview, aiKindExplainLog, aiKindLogAnalysis:
		return durationOr(d.askTimeout, t.ask), true
	case "report":
		return durationOr(d.reportTimeout, t.report), true
	case "probe":
		return durationOr(d.probeTimeout, t.probe), true
	case "list":
		return durationOr(d.listTimeout, aiListTimeout), true
	}
	return 0, false
}

func durationOr(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func (a *api) registerAI(mux *router) {
	mux.HandleFunc("GET /api/v1/ai/settings", a.write(a.needAI(a.aiSettings)))
	mux.HandleFunc("PUT /api/v1/ai/settings", a.admin(a.needAI(a.putAISettings)))
	mux.HandleFunc("POST /api/v1/ai/test", a.admin(a.needAI(a.testAI)))
	mux.HandleFunc("GET /api/v1/ai/models", a.admin(a.needAI(a.aiModels)))
	mux.HandleFunc("POST /api/v1/ai/models/refresh", a.admin(a.needAI(a.refreshAIModels)))
}

func (a *api) needAI(h func(w http.ResponseWriter, r *http.Request) error) func(w http.ResponseWriter, r *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		if d := a.assistant; d.Store == nil || d.Models == nil {
			return &unavailable{errors.New("the AI assistant is not available")}
		}
		return h(w, r)
	}
}

// aiRefusal is a refusal with a status and a code the page can act on.
type aiRefusal struct {
	status    int
	code, msg string
	// model is the model the call used, for a refusal after a call began.
	model string
}

func (e *aiRefusal) Error() string { return e.msg }

// aiClient is a client for base, which is a normal form. Where it may connect
// is the egress rule's, and a refusal of that rule is never retried.
func (a *api) aiClient(base string) *endpoint.Client {
	return endpoint.New(a.assistant.Egress.KeyedClient(), base, endpoint.Options{
		UserAgent: "ostiole",
		RetryWait: a.assistant.retryWait,
		Permanent: func(err error) bool {
			return errors.Is(err, fetch.ErrNotAllowed) || errors.Is(err, fetch.ErrPlainHTTP) || errors.Is(err, fetch.ErrNotPublic)
		},
	})
}

// aiContext bounds a call to the endpoint by d and ends it when the request
// does or the daemon shuts down.
func (a *api) aiContext(r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	return a.aiCallContext(r.Context(), d)
}

// aiCallContext is aiContext for a caller with no request, such as the
// daily report.
func (a *api) aiCallContext(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(parent, d)
	go func() {
		select {
		case <-a.stopping:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// aiReply reads the settings. It never calls the endpoint.
func (a *api) aiReply(admin bool) aiSettingsReply {
	s, damaged, _ := a.assistant.Store.Snapshot()
	rep := aiSettingsReply{
		Enabled: s.Enabled, Ready: s.Enabled,
		ReportReady: s.Enabled && s.Report, LogsReady: s.Enabled && s.SendLogs,
		LogAnalysisReady: s.Enabled && s.LogAnalysis,
		Model:            s.Model, Host: s.Host(),
	}
	if !admin {
		return rep
	}
	keySet, plain, updated, ep, report, sendLogs, logAnalysis := s.Key != "", strings.HasPrefix(s.Endpoint, "http://"), s.Stamp(), s.Endpoint, s.Report, s.SendLogs, s.LogAnalysis
	rep.Endpoint, rep.KeySet, rep.PlainHTTP, rep.Updated, rep.Mode, rep.Report, rep.SendLogs, rep.LogAnalysis = &ep, &keySet, &plain, &updated, s.Mode, &report, &sendLogs, &logAnalysis
	rep.Damaged = damaged
	if s.Endpoint != "" {
		rep.Effort = s.Effort.Effective()
	}
	return rep
}

func (a *api) aiSettings(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, a.aiReply(a.isAdmin(r)))
	return nil
}

// putAISettings saves the settings. The key goes with its endpoint (ai.Change):
// a save that changes the endpoint drops the saved key and leaves the
// assistant off, so that turning it on is a save of its own, which probes. An
// empty endpoint with the switch off is not set up: nothing is kept. A save
// that leaves the assistant on probes the endpoint when something that decides
// the request shape changed or the switch was off, with the endpoint and key
// the save itself would store. A save that leaves it off, or removes the key,
// makes no call, cannot fail on the network and never waits on one. The
// settings are not held across a call: a save whose probe was overtaken by
// another save finds the stamp moved and writes nothing.
func (a *api) putAISettings(w http.ResponseWriter, r *http.Request) error {
	var req aiSettingsRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Endpoint == nil || req.BasedOn == nil {
		return &badRequest{errors.New("endpoint and basedOn are required")}
	}
	req.Key = strings.TrimSpace(req.Key)
	store := a.assistant.Store
	a.aiSave.Lock()
	cur, damaged, hadKey := store.Snapshot()
	next, keyCleared, err := a.planAISave(cur, req)
	if err == nil && next.Enabled && (!cur.Enabled || next.Mode == "") {
		a.aiSave.Unlock()
		var mode endpoint.Mode
		mode, err = a.probeAISave(r, next)
		a.aiSave.Lock()
		if err == nil && store.Get().Stamp() != cur.Stamp() {
			err = aiSettingsChanged()
		}
		next.Mode = mode
	}
	defer a.aiSave.Unlock()
	if err != nil {
		return err
	}
	if next.Endpoint == "" && cur.Endpoint == "" && !damaged {
		writeJSON(w, http.StatusOK, a.aiReply(true))
		return nil
	}
	if err := store.Set(next); err != nil {
		return err
	}
	a.keepModels(cur, store.Get())
	key, note := audit.AIKeyState(next.Key != ""), ""
	if req.ClearKey || keyCleared || next.Endpoint == "" && cur.Key != "" {
		key = audit.AIKeyRemoved
	}
	switch {
	case damaged && next.Endpoint == "":
		note, key = "unreadable settings cleared", ""
		if hadKey {
			key = audit.AIKeyRemoved
		}
	case damaged:
		note = "unreadable settings replaced"
		if hadKey && next.Key == "" {
			key = audit.AIKeyRemoved
		}
	case next.Endpoint == "":
		note = "endpoint removed"
	}
	a.record(r, audit.AISettings, "", audit.AIDetail(note, next.Enabled, next.Report, next.SendLogs, next.LogAnalysis, next.Host(), next.Model, key))
	rep := a.aiReply(true)
	rep.KeyCleared = keyCleared
	writeJSON(w, http.StatusOK, rep)
	return nil
}

// keepModels follows a write of the settings with the model list: it stays for
// the same endpoint and key, whose stamp it moves to, and goes otherwise.
func (a *api) keepModels(before, after ai.Settings) {
	if before.Endpoint != after.Endpoint || before.Key != after.Key {
		a.assistant.Models.Drop()
		return
	}
	a.assistant.Models.Rebase(before.Stamp(), after.Stamp())
}

func aiSettingsChanged() error {
	return &aiRefusal{status: http.StatusConflict, code: "settings_changed",
		msg: "the settings changed since this form was loaded, so nothing was saved"}
}

// savedFor is the saved settings a Test or a model refresh is about. When the
// body names the stamp of the form it came from and the saved settings are
// not that, the answer is a 409 before anything is dialled. No body, or no
// basedOn, is no check. Any other field of the body is ignored, as the whole
// body once was: what is dialled is what is saved.
func (a *api) savedFor(r *http.Request) (ai.Settings, error) {
	var req aiBasedOnRequest
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBodyBytes))
	switch err := dec.Decode(&req); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return ai.Settings{}, &badRequest{fmt.Errorf("invalid JSON body: %w", err)}
	default:
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
				return ai.Settings{}, &badRequest{fmt.Errorf("invalid JSON body: %w", err)}
			}
			return ai.Settings{}, &badRequest{errors.New("invalid JSON body: trailing data")}
		}
	}
	s := a.assistant.Store.Get()
	if req.BasedOn != nil && *req.BasedOn != s.Stamp() {
		return ai.Settings{}, &aiRefusal{status: http.StatusConflict, code: "settings_changed",
			msg: "the settings changed since this form was loaded, so nothing was sent"}
	}
	return s, nil
}

// aiSettingsMoved is the answer to a Test or a model list that found the
// settings changed while it ran: what it learned is about settings that are
// no longer there.
func aiSettingsMoved() error {
	return &aiRefusal{status: http.StatusConflict, code: "settings_changed",
		msg: "the settings changed while this ran, so its answer is not shown; try again"}
}

// planAISave builds the settings a save leaves from the stored ones, with no
// call: the stamp, the endpoint, the key's binding and the local checks.
func (a *api) planAISave(cur ai.Settings, req aiSettingsRequest) (next ai.Settings, keyCleared bool, err error) {
	if cur.Stamp() != *req.BasedOn {
		return ai.Settings{}, false, aiSettingsChanged()
	}
	if *req.Endpoint == "" {
		switch {
		case req.Enabled:
			return ai.Settings{}, false, &badRequest{errors.New("an endpoint is needed to turn the AI assistant on")}
		case req.Key != "":
			return ai.Settings{}, false, &badRequest{errors.New("a key needs an endpoint")}
		case req.Report != nil && *req.Report:
			return ai.Settings{}, false, &badRequest{errors.New("the report switch needs an endpoint")}
		case req.SendLogs != nil && *req.SendLogs:
			return ai.Settings{}, false, &badRequest{errors.New("the log lines switch needs an endpoint")}
		case req.LogAnalysis != nil && *req.LogAnalysis:
			return ai.Settings{}, false, &badRequest{errors.New("the log analysis switch needs an endpoint")}
		case req.Effort != nil:
			return ai.Settings{}, false, &badRequest{errors.New("reasoning effort needs an endpoint")}
		}
		next, _ = ai.Change(cur, ai.ChangeRequest{})
		return next, false, nil
	}
	base, err := endpoint.Parse(*req.Endpoint)
	if err != nil {
		return ai.Settings{}, false, &badRequest{plainAIError(err)}
	}
	// A saved endpoint is not judged again, so the switch and Remove work for
	// one the rule now refuses; leaving it on still dials it and is refused
	// there.
	if base != cur.Endpoint {
		if err := a.checkLiteralEndpoint(base); err != nil {
			return ai.Settings{}, false, err
		}
	}
	if req.ClearKey && req.Key != "" {
		return ai.Settings{}, false, &badRequest{errors.New("send a key or ask for it to be removed, not both")}
	}
	if req.Effort != nil && !req.Effort.Valid() {
		return ai.Settings{}, false, &badRequest{errors.New("reasoning effort must be default, low, medium or high")}
	}
	next, keyCleared = ai.Change(cur, ai.ChangeRequest{
		Enabled: req.Enabled, Endpoint: base, Model: strings.TrimSpace(req.Model), Effort: req.Effort,
		Report: req.Report, SendLogs: req.SendLogs, LogAnalysis: req.LogAnalysis, Key: req.Key, ClearKey: req.ClearKey,
	})
	if next.Key != "" {
		if err := backup.CheckAIKey(next.Key); err != nil {
			return ai.Settings{}, false, &badRequest{err}
		}
	}
	if next.Model != "" {
		if err := endpoint.CheckModel(next.Model); err != nil {
			return ai.Settings{}, false, &badRequest{plainAIError(err)}
		}
	}
	if next.Enabled && next.Model == "" {
		return ai.Settings{}, false, &badRequest{errors.New("choose a model before turning the AI assistant on")}
	}
	return next, keyCleared, nil
}

// plainAIError is an error of the endpoint package without its prefix, which
// names the package and not what the administrator typed wrong.
func plainAIError(err error) error {
	if pe, ok := errors.AsType[*endpoint.ParseError](err); ok {
		return errors.New(pe.Why)
	}
	return errors.New(strings.TrimPrefix(err.Error(), "ai endpoint: "))
}

// checkLiteralEndpoint holds an endpoint whose host is an address to the
// egress rule now, so a pasted loopback or public-http URL is refused at once.
// localhost and the names under .localhost are judged as the loopback. Any
// other name is judged when it is dialed.
func (a *api) checkLiteralEndpoint(base string) error {
	u, err := url.Parse(base)
	if err != nil {
		return &badRequest{errors.New("the endpoint is not a URL")}
	}
	host := u.Hostname()
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if host != "localhost" && !strings.HasSuffix(host, ".localhost") {
			return nil
		}
		ip = netip.MustParseAddr("127.0.0.1")
	}
	if err := a.assistant.Egress.AllowsKeyed(u.Scheme, ip); err != nil {
		return aiEndpointRefused(err)
	}
	return nil
}

func aiEndpointRefused(err error) *aiRefusal {
	return &aiRefusal{status: http.StatusUnprocessableEntity, code: "endpoint_refused", msg: endpointRefusedText(err)}
}

func endpointRefusedText(err error) string {
	switch {
	case errors.Is(err, fetch.ErrNotAllowed):
		return "this address is the router itself, loopback or link-local; the assistant never sends there"
	case errors.Is(err, fetch.ErrPlainHTTP):
		return "plain http is allowed only to a private address; use https"
	}
	return "this router does not connect to this address"
}

// probeAISave runs the probe for a save, against the endpoint, key and model
// the save would store, and counts it against the limit of the Test button.
func (a *api) probeAISave(r *http.Request, next ai.Settings) (endpoint.Mode, error) {
	if err := a.limits.take("test", a.limiterKey(r)); err != nil {
		return "", err
	}
	mode, err := a.probeAI(r, next)
	if err != nil {
		return "", probeRefusal(err, next.Effort)
	}
	return mode, nil
}

// probeAI asks the endpoint of s a small real question in each request shape
// until one is accepted. It sends the proposal schema and two fixed lines,
// nothing from the configuration.
func (a *api) probeAI(r *http.Request, s ai.Settings) (endpoint.Mode, error) {
	d, _ := a.assistant.deadlineFor("probe", s.Effort, endpoint.ModeSchemaEffort)
	ctx, cancel := a.aiContext(r, d)
	defer cancel()
	return a.aiClient(s.Endpoint).Probe(ctx, s.Key, endpoint.ChatRequest{
		Model:  s.Model,
		Effort: s.Effort,
		System: "Answer with JSON only.",
		User:   "Return no items and the explanation ok.",
		Schema: propose.Schema(),
	})
}

// aiFailure is how a failed call to the endpoint reads to an administrator.
type aiFailure struct {
	// reason is the word POST /test answers; code the one an error answer
	// carries.
	reason, code string
	status       int
	msg          string
}

// failureOf classifies a failed probe or model list at effort. An error that
// is not an endpoint.Error reads as an upstream one.
func failureOf(err error, effort endpoint.Effort) aiFailure {
	e, ok := errors.AsType[*endpoint.Error](err)
	if !ok {
		return aiFailure{"upstream", "upstream", http.StatusBadGateway, "the endpoint did not answer properly"}
	}
	switch e.Reason {
	case endpoint.ReasonAuth:
		return aiFailure{"auth", "key_refused", http.StatusUnprocessableEntity, "the endpoint refused the key"}
	case endpoint.ReasonModel:
		return aiFailure{"model", "model_refused", http.StatusUnprocessableEntity, "the endpoint does not know this model, or its address is wrong"}
	case endpoint.ReasonEndpoint:
		return aiFailure{"endpoint_refused", "endpoint_refused", http.StatusUnprocessableEntity, endpointRefusedText(e.Cause)}
	case endpoint.ReasonTooLarge:
		if effort == endpoint.EffortMedium || effort == endpoint.EffortHigh {
			return aiFailure{"too_small", "too_small", http.StatusUnprocessableEntity,
				"the model's context is smaller than an answer needs at this reasoning effort; try a lower effort"}
		}
		return aiFailure{"too_small", "too_small", http.StatusUnprocessableEntity, "the model's context is smaller than an answer needs"}
	case endpoint.ReasonRequest:
		return aiFailure{"request_refused", "request_refused", http.StatusUnprocessableEntity,
			"the endpoint refused the request; the model may not accept this request or its reply token limit"}
	case endpoint.ReasonBadReply:
		return aiFailure{"bad_reply", "bad_reply", http.StatusUnprocessableEntity,
			"the model answered, but not with one JSON object; another model may follow the reply format"}
	case endpoint.ReasonQuota:
		return aiFailure{"quota", "quota", http.StatusBadGateway, "the endpoint says the account is out of credit"}
	case endpoint.ReasonTimeout:
		return aiFailure{"timeout", "timeout", http.StatusBadGateway, "the endpoint did not answer in time"}
	case endpoint.ReasonCanceled:
		return aiFailure{"canceled", "canceled", http.StatusBadGateway, "the request was cancelled"}
	}
	if _, bad := errors.AsType[*tls.CertificateVerificationError](e.Cause); bad {
		return aiFailure{"certificate", "certificate", http.StatusBadGateway,
			"the endpoint's certificate was refused; a server with a self-signed certificate is refused, so use http with its private address or a certificate from a public authority"}
	}
	if e.UnknownHost {
		return aiFailure{"unknown_host", "unknown_host", http.StatusBadGateway, unknownHostText}
	}
	return aiFailure{"upstream", "upstream", http.StatusBadGateway, "the endpoint did not answer properly: " + aiErrText(err)}
}

// unknownHostText is what an endpoint whose name does not resolve reads as. It
// is a reason in the Test answer and a 502 code everywhere else.
const unknownHostText = "the endpoint's name does not resolve, so check its address"

// probeRefusal is a failed probe at effort as the error a save answers with.
func probeRefusal(err error, effort endpoint.Effort) error {
	f := failureOf(err, effort)
	msg := f.msg
	if f.status == http.StatusBadGateway {
		msg += "; nothing was saved"
	}
	return &aiRefusal{status: f.status, code: f.code, msg: msg}
}

// aiErrText is a failed call as words that are safe to show: the reason, the
// status and the endpoint's request id, never a reply's text.
func aiErrText(err error) string {
	if e, ok := errors.AsType[*endpoint.Error](err); ok {
		return strings.TrimPrefix(e.Error(), "ai endpoint: ")
	}
	return "unexpected error"
}

// testAI probes the saved settings: the endpoint, the key and the model, as
// they are on disk, never anything from the request. A probe that finds a
// mode stores it. A save that moved the settings meanwhile makes the answer
// a 409, and nothing is stored. A failed probe stores nothing and leaves a
// feature that is on, on.
func (a *api) testAI(w http.ResponseWriter, r *http.Request) error {
	s, err := a.savedFor(r)
	if err != nil {
		return err
	}
	if s.Endpoint == "" || s.Model == "" {
		return &aiRefusal{status: http.StatusConflict, code: "not_set_up", msg: "save an endpoint and a model before testing"}
	}
	if err := a.limits.take("test", a.limiterKey(r)); err != nil {
		return err
	}
	mode, probeErr := a.probeAI(r, s)
	reply, err := a.settleTest(r, s, mode, probeErr)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, reply)
	return nil
}

// settleTest is the end of a Test, under the save lock: it keeps the mode the
// probe found when the settings are still the ones it started from.
func (a *api) settleTest(r *http.Request, s ai.Settings, mode endpoint.Mode, probeErr error) (aiTestReply, error) {
	a.aiSave.Lock()
	defer a.aiSave.Unlock()
	if a.assistant.Store.Get().Stamp() != s.Stamp() {
		return aiTestReply{}, aiSettingsMoved()
	}
	if probeErr != nil {
		return aiTestReply{Reason: failureOf(probeErr, s.Effort).reason}, nil
	}
	if mode != s.Mode {
		s.Mode = mode
		if err := a.assistant.Store.Set(s); err != nil {
			return aiTestReply{}, err
		}
		a.keepModels(ai.Settings{Endpoint: s.Endpoint, Key: s.Key, Updated: s.Updated}, a.assistant.Store.Get())
		a.record(r, audit.AISettings, "", audit.AIDetail("request format found by a test", s.Enabled, s.Report, s.SendLogs, s.LogAnalysis, s.Host(), s.Model, audit.AIKeyState(s.Key != "")))
	}
	return aiTestReply{OK: true, Mode: mode}, nil
}

func modelsReply(l ai.Listing) aiModelsReply {
	out := aiModelsReply{Models: make([]aiModel, len(l.IDs)), State: l.State, Skipped: l.Skipped, Truncated: l.Truncated}
	for i, id := range l.IDs {
		out.Models[i] = aiModel{ID: id}
	}
	if !l.At.IsZero() {
		at := l.At
		out.FetchedAt = &at
	}
	return out
}

// aiModels is the list as last fetched for the saved endpoint. It never
// fetches.
func (a *api) aiModels(w http.ResponseWriter, _ *http.Request) error {
	writeJSON(w, http.StatusOK, modelsReply(a.assistant.Models.Get(a.assistant.Store.Get().Stamp())))
	return nil
}

// refreshAIModels asks the saved endpoint for its models, with the saved key
// when there is one. That shows the endpoint this router's address, so it
// takes an administrator pressing the button, and one fetch at a time in the
// whole daemon, since a hostile reply is read into memory.
func (a *api) refreshAIModels(w http.ResponseWriter, r *http.Request) error {
	s, err := a.savedFor(r)
	if err != nil {
		return err
	}
	if s.Endpoint == "" {
		return &aiRefusal{status: http.StatusConflict, code: "no_endpoint", msg: "save an endpoint before loading the models"}
	}
	release, err := a.limits.holdList()
	if err != nil {
		return err
	}
	defer release()
	if err := a.limits.take("refresh", a.limiterKey(r)); err != nil {
		return err
	}
	d, _ := a.assistant.deadlineFor("list", "", "")
	ctx, cancel := a.aiContext(r, d)
	defer cancel()
	list, err := a.aiClient(s.Endpoint).Models(ctx, s.Key)
	got, err := a.settleModels(s, list, err, time.Now())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, modelsReply(got))
	return nil
}

// settleModels is the end of a refresh, under the save lock: the list is kept
// for the settings it came from, and not shown for any others.
func (a *api) settleModels(s ai.Settings, list endpoint.ModelList, err error, at time.Time) (ai.Listing, error) {
	a.aiSave.Lock()
	defer a.aiSave.Unlock()
	if a.assistant.Store.Get().Stamp() != s.Stamp() {
		return ai.Listing{}, aiSettingsMoved()
	}
	switch {
	case errors.Is(err, endpoint.ErrNoList):
		a.assistant.Models.PutUnlisted(s.Stamp(), at)
		return ai.Listing{State: ai.ModelsUnlisted, At: at}, nil
	case err != nil:
		return ai.Listing{}, listRefusal(err)
	}
	a.assistant.Models.Put(s.Stamp(), list, at)
	return ai.Listing{State: ai.ModelsListed, IDs: list.IDs, Skipped: list.Skipped, Truncated: list.Truncated, At: at}, nil
}

// listRefusal is a failed model list as the error a refresh answers with. A
// list has no chat request to refuse, so a status that would refuse one is
// the endpoint failing here: only the key, the connection rule and the
// certificate have an answer of their own, and the rest is a 502.
func listRefusal(err error) error {
	f := failureOf(err, "")
	switch f.code {
	case "model_refused", "too_small", "request_refused":
		f = aiFailure{"upstream", "upstream", http.StatusBadGateway, "the endpoint did not answer properly: " + aiErrText(err)}
	}
	msg := f.msg
	if f.status == http.StatusBadGateway {
		msg = "could not load the endpoint's models: " + msg
	}
	return &aiRefusal{status: f.status, code: f.code, msg: msg}
}

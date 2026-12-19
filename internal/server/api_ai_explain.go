package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/explain"
	"ostiole/internal/ai/propose"
	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/fwlog"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/rulecheck"
)

func (a *api) registerAIExplain(mux *router) {
	mux.HandleFunc("POST /api/v1/ai/explain/preview", a.read(a.aiExplainPreview))
	mux.HandleFunc("POST /api/v1/ai/explain", a.write(a.needAI(a.aiExplain)))
}

// explainCallKind is the kind of aiCall that serves an explanation of kind:
// its deadline and the kind in the daemon's log.
func explainCallKind(kind explain.Kind) string {
	switch kind {
	case explain.KindDraft:
		return aiKindExplainDraft
	case explain.KindReview:
		return aiKindExplainReview
	case explain.KindLog:
		return aiKindExplainLog
	}
	return aiKindExplainItem
}

// explainPlan is one explanation as it would go out: the two messages, the
// text and hash the preview shows, the facts the answer carries and the draft
// the reply's references are read against, with the saved configuration when
// the subject is the draft's changes, so a reference to an item the draft
// removed stays.
type explainPlan struct {
	cfg, saved   *model.Config
	system, user string
	facts        []string
	preview      aiPreviewReply
}

// logsNeeds is the log-line explanation's own switch, which counts only while
// the assistant is on: aiCall asks for it after aiReady.
func logsNeeds(s ai.Settings) *aiRefusal {
	if !s.SendLogs {
		return &aiRefusal{status: http.StatusConflict, code: "logs_off", msg: "sending firewall log lines to the AI assistant is off"}
	}
	return nil
}

// logExplainable reports whether e is a blocked IP packet with a known kind
// and at least one address, after withAction has filled in any legacy rule
// verdict.
func logExplainable(e fwlog.Entry) bool {
	if e.Kind == "" || e.Kind == "other" {
		return false
	}
	if e.Action != string(model.ActionDrop) && e.Action != string(model.ActionReject) {
		return false
	}
	return e.Family != "" && e.Family != "other" && (e.Src != "" || e.Dst != "")
}

// liveRouterPrefixes returns the router's live interface prefixes from the
// same link source aiDevices reads, so DHCP and PPPoE addresses count as this
// router and their IPv4 directed broadcasts are recognized.
func (a *api) liveRouterPrefixes() []netip.Prefix {
	discover := network.Discover
	if a.services != nil && a.services.Links != nil {
		discover = a.services.Links
	}
	links, err := discover()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, l := range links {
		for _, raw := range l.Addresses {
			if p, err := netip.ParsePrefix(raw); err == nil {
				if p.Addr().Is4In6() {
					u := p.Addr().Unmap()
					out = append(out, netip.PrefixFrom(u, u.BitLen()))
				} else {
					out = append(out, p)
				}
			} else if ip, err := netip.ParseAddr(raw); err == nil {
				u := ip.Unmap()
				out = append(out, netip.PrefixFrom(u, u.BitLen()))
			}
		}
	}
	return out
}

// explainRequest reads the body and refuses what no setting could change: a
// kind that is not one, a missing or unexpected draft, a target that is
// missing or not for the kind, and seq/time missing on log or sent on another
// kind.
func explainRequest(r *http.Request) (aiExplainRequest, explain.Kind, error) {
	var req aiExplainRequest
	if err := decodeJSON(r, &req); err != nil {
		return req, "", err
	}
	kind, ok := explain.ParseKind(req.Kind)
	if !ok {
		return req, "", &badRequest{errors.New("kind must be draft, rule, alias, system, review or log")}
	}
	if kind == explain.KindLog {
		if req.Config != nil {
			return req, "", &badRequest{errors.New("config is not accepted for a log entry")}
		}
		if req.Target != "" {
			return req, "", &badRequest{errors.New("target is for a rule or an alias")}
		}
		if req.Seq == 0 {
			return req, "", &badRequest{errors.New("seq is required")}
		}
		if req.Time == nil || req.Time.IsZero() {
			return req, "", &badRequest{errors.New("time is required")}
		}
		return req, kind, nil
	}
	if req.Seq != 0 || req.Time != nil {
		return req, "", &badRequest{errors.New("seq and time are for a log entry")}
	}
	if req.Config == nil {
		return req, "", &badRequest{errors.New("config is required")}
	}
	whole := kind == explain.KindDraft || kind == explain.KindSystem || kind == explain.KindReview
	switch {
	case whole && req.Target != "":
		return req, "", &badRequest{errors.New("target is for a rule or an alias")}
	case !whole && req.Target == "":
		return req, "", &badRequest{errors.New("target is required")}
	}
	return req, kind, nil
}

// planExplain builds the context, the subject and the text that would go out
// in the request shape mode. The same draft, devices, target and mode give the
// same text, which is what the hash relies on. It never reads the settings, so
// the text and the request shape of one call come from one snapshot.
func (a *api) planExplain(ctx context.Context, who string, kind explain.Kind, req aiExplainRequest, mode endpoint.Mode) (*explainPlan, error) {
	var cfg *model.Config
	if kind != explain.KindLog {
		cfg = req.Config.config()
	}
	var sub explain.Subject
	var rows []nft.SystemRule
	var rep rulecheck.Report
	var saved *model.Config
	var risks []rulecheck.Risk
	var logEntry fwlog.Entry
	switch kind {
	case explain.KindDraft:
		var err error
		saved, risks, err = func() (*model.Config, []rulecheck.Risk, error) {
			release, err := a.limits.holdRisks(who)
			if err != nil {
				return nil, nil, err
			}
			defer release()
			if err := a.limits.take("risks", who); err != nil {
				return nil, nil, err
			}
			if err := cfg.Validate(); err != nil {
				return nil, nil, err
			}
			s, err := a.savedOrEmpty()
			if err != nil {
				return nil, nil, err
			}
			return s, rulecheck.DraftRisks(s, cfg), nil
		}()
		if err != nil {
			return nil, err
		}
	case explain.KindRule:
		var ok bool
		var err error
		sub, ok, err = func() (explain.Subject, bool, error) {
			release, err := a.limits.holdRisks(who)
			if err != nil {
				return explain.Subject{}, false, err
			}
			defer release()
			if err := a.limits.take("risks", who); err != nil {
				return explain.Subject{}, false, err
			}
			s, ok := explain.Item(kind, cfg, propose.View(cfg, nil), req.Target)
			return s, ok, nil
		}()
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &aiRefusal{status: http.StatusNotFound, code: "no_such_item", msg: "the draft has no such rule"}
		}
	case explain.KindAlias:
		var ok bool
		if sub, ok = explain.Item(kind, cfg, propose.View(cfg, nil), req.Target); !ok {
			return nil, &aiRefusal{status: http.StatusNotFound, code: "no_such_item", msg: "the draft has no such alias"}
		}
	case explain.KindSystem:
		var err error
		if rows, err = a.engine.SystemRules(cfg); err != nil {
			return nil, err
		}
	case explain.KindReview:
		var err error
		rep, err = func() (rulecheck.Report, error) {
			release, err := a.limits.holdReview(who)
			if err != nil {
				return rulecheck.Report{}, err
			}
			defer release()
			if err := a.limits.take("review", who); err != nil {
				return rulecheck.Report{}, err
			}
			if err := cfg.Validate(); err != nil {
				return rulecheck.Report{}, err
			}
			return rulecheck.Review(ctx, cfg)
		}()
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, &aiRefusal{status: http.StatusBadGateway, code: "canceled", msg: "the request was cancelled"}
			}
			return nil, err
		}
		if len(rep.Findings) == 0 {
			return nil, &aiRefusal{status: http.StatusBadRequest, code: "nothing_to_explain",
				msg: "There are no findings to explain."}
		}
	case explain.KindLog:
		if a.fwlog == nil {
			return nil, &unavailable{errors.New("firewall log not available (daemon not running as root?)")}
		}
		if a.engine == nil || a.engine.Effective() == nil {
			return nil, &unavailable{errors.New("no configuration is running yet")}
		}
		cfg = a.engine.Effective()
		e, ok := a.fwlog.Get(req.Seq)
		if !ok || !e.Time.Equal(*req.Time) {
			return nil, &aiRefusal{status: http.StatusNotFound, code: "entry_gone", msg: "that log entry is no longer in memory"}
		}
		e = withAction(e, ruleActions(cfg))
		if !logExplainable(e) {
			return nil, &aiRefusal{status: http.StatusBadRequest, code: "not_explainable", msg: "only blocked packets with addresses can be explained"}
		}
		logEntry = e
	}
	devs := a.aiDevices()
	promptCtx, _, truncated := propose.Context(cfg, devs)
	switch kind {
	case explain.KindSystem:
		sub = explain.System(rows, len(promptCtx) > propose.MaxContext)
	case explain.KindDraft:
		var err error
		switch sub, err = explain.DraftWithRisks(saved, cfg, risks, len(promptCtx) > propose.MaxContext); {
		case errors.Is(err, explain.ErrNothingToExplain):
			return nil, &aiRefusal{status: http.StatusBadRequest, code: "nothing_to_explain",
				msg: "Nothing here can be sent. The draft changes only values that never leave the router, such as a password or a key."}
		case err != nil:
			return nil, err
		}
	case explain.KindReview:
		var err error
		switch sub, err = explain.Review(rep, propose.View(cfg, nil), len(promptCtx) > propose.MaxContext); {
		case errors.Is(err, explain.ErrNothingToExplain):
			return nil, &aiRefusal{status: http.StatusBadRequest, code: "nothing_to_explain",
				msg: "There are no findings to explain."}
		case err != nil:
			return nil, err
		}
	case explain.KindLog:
		sub = explain.Log(logEntry, cfg, propose.View(cfg, devs), a.liveRouterPrefixes(), len(promptCtx) > propose.MaxContext)
	}
	system, user := explain.Prompt(kind, promptCtx, sub.Text, mode)
	outgoing := "System:\n" + system + "\n\nUser:\n" + user
	sum := sha256.Sum256([]byte(outgoing))
	return &explainPlan{cfg: cfg, saved: saved, system: system, user: user, facts: sub.Facts, preview: aiPreviewReply{
		Text: outgoing, Hash: hex.EncodeToString(sum[:]), Truncated: truncated || sub.Truncated, Facts: sub.Checks,
	}}, nil
}

// planExplainFacts works out, by plain code alone, the checks of a rule or a
// log entry for a caller who cannot send to the model, without the notes on
// what was sent. An operator's rule is
// read from the draft sent; a viewer's from the saved configuration, the one
// their redacted copy came from. A log entry is read against the running
// configuration. It never reads the assistant's settings or the devices.
// Other kinds have no facts here.
func (a *api) planExplainFacts(who string, kind explain.Kind, req aiExplainRequest, operator bool) ([]string, error) {
	switch kind {
	case explain.KindRule:
		release, err := a.limits.holdRisks(who)
		if err != nil {
			return nil, err
		}
		defer release()
		if err := a.limits.take("risks", who); err != nil {
			return nil, err
		}
		cfg := req.Config.config()
		if !operator {
			// A viewer holds the redacted copy, which fails Validate, so its risks would never be checked.
			if a.engine == nil {
				return nil, &unavailable{errors.New("no configuration is saved yet")}
			}
			saved, err := a.engine.Store().Load()
			if err != nil {
				return nil, err
			}
			cfg = saved
		}
		sub, ok := explain.Item(kind, cfg, propose.View(cfg, nil), req.Target)
		if !ok {
			msg := "the draft has no such rule"
			if !operator {
				msg = "the saved configuration has no such rule"
			}
			return nil, &aiRefusal{status: http.StatusNotFound, code: "no_such_item", msg: msg}
		}
		return sub.Checks, nil
	case explain.KindLog:
		if a.fwlog == nil {
			return nil, &unavailable{errors.New("firewall log not available (daemon not running as root?)")}
		}
		if a.engine == nil || a.engine.Effective() == nil {
			return nil, &unavailable{errors.New("no configuration is running yet")}
		}
		cfg := a.engine.Effective()
		e, ok := a.fwlog.Get(req.Seq)
		if !ok || !e.Time.Equal(*req.Time) {
			return nil, &aiRefusal{status: http.StatusNotFound, code: "entry_gone", msg: "that log entry is no longer in memory"}
		}
		e = withAction(e, ruleActions(cfg))
		if !logExplainable(e) {
			return nil, &aiRefusal{status: http.StatusBadRequest, code: "not_explainable", msg: "only blocked packets with addresses can be explained"}
		}
		return explain.LogChecks(e, cfg), nil
	}
	return nil, nil
}

// aiExplainPreview sends nothing. A caller who could send gets the text that
// would go out with its facts; anyone else, viewers included, gets the facts
// alone, so the reply says nothing about the assistant's state.
func (a *api) aiExplainPreview(w http.ResponseWriter, r *http.Request) error {
	req, kind, err := explainRequest(r)
	if err != nil {
		return err
	}
	who := a.limiterKey(r)
	if err := a.limits.take("preview", who); err != nil {
		return err
	}
	p, ok := a.caller(r)
	operator := ok && p.Role.Allows(auth.RoleOperator)
	canSend := operator && a.assistant.Store != nil && a.assistant.Models != nil
	var s ai.Settings
	if canSend {
		s = a.assistant.Store.Get()
		canSend = aiReady(s) == nil && (kind != explain.KindLog || logsNeeds(s) == nil)
	}
	if !canSend {
		facts, err := a.planExplainFacts(who, kind, req, operator)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, aiPreviewReply{Facts: facts})
		return nil
	}
	plan, err := a.planExplain(r.Context(), who, kind, req, s.Mode)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, plan.preview)
	return nil
}

// aiExplain sends the draft and the subject to the model and answers with its
// explanation, cleaned and capped, or why there is none. It calls the endpoint
// only for the assistant on with an endpoint, a model and a probed mode saved,
// after every local check, and makes one call in the stored mode.
func (a *api) aiExplain(w http.ResponseWriter, r *http.Request) error {
	req, kind, err := explainRequest(r)
	if err != nil {
		return err
	}
	who := a.limiterKey(r)
	var needs func(ai.Settings) *aiRefusal
	auditAction := audit.AIExplain
	if kind == explain.KindLog {
		needs = logsNeeds
		auditAction = audit.AIExplainLog
	}
	var plan *explainPlan
	reply, log, err := a.aiCall(r.Context(), aiJob{
		kind:  explainCallKind(kind),
		who:   who,
		user:  a.actor(r).Name,
		needs: needs,
		plan: func(mode endpoint.Mode) (string, string, string, error) {
			p, err := a.planExplain(r.Context(), who, kind, req, mode)
			if err != nil {
				return "", "", "", err
			}
			plan = p
			return p.system, p.user, p.preview.Hash, nil
		},
		schema:      explain.Schema(kind),
		previewHash: req.PreviewHash,
		stale: func() any {
			return aiStaleReply{
				Error:   "what would be sent has changed since the preview",
				Code:    "stale_preview",
				Preview: plan.preview,
			}
		},
		audit: func() { a.record(r, auditAction, "", "") },
	})
	if stale, ok := errors.AsType[*aiStale](err); ok {
		writeJSON(w, http.StatusConflict, stale.Body)
		return nil
	}
	if err != nil {
		return err
	}
	defer log.write(r.Context(), a.assistant.Log)
	out := aiExplainReply{
		Model: log.model, Truncated: plan.preview.Truncated, Usage: &aiUsage{In: reply.Usage.In, Out: reply.Usage.Out},
		Facts: append([]string{}, plan.facts...), Checks: append([]string{}, plan.preview.Facts...),
		Points: []aiExplainPoint{}, Caveats: []string{}, Suggestions: []aiExplainPoint{},
	}
	finish := func(status aiExplainStatus, reason string) error {
		out.Status, out.Reason = status, reason
		log.outcome, log.reason = string(status), reason
		writeJSON(w, http.StatusOK, out)
		return nil
	}
	switch {
	case reply.Refused:
		return finish(aiExplainFailed, "refused")
	case reply.Truncated:
		return finish(aiExplainFailed, string(propose.ReasonTruncated))
	}
	ex, err := explain.Decode(kind, []byte(reply.Text), plan.cfg, plan.saved)
	if err != nil {
		reason := propose.ReasonBadReply
		if errors.Is(err, explain.ErrTruncated) {
			reason = propose.ReasonTruncated
		}
		return finish(aiExplainFailed, string(reason))
	}
	out.Summary, out.Cut = ex.Summary, ex.Cut
	for _, p := range ex.Points {
		out.Points = append(out.Points, aiExplainPoint{Kind: p.Kind, Ref: p.Ref, Text: p.Text})
	}
	out.Caveats = append(out.Caveats, ex.Caveats...)
	for _, p := range ex.Suggestions {
		out.Suggestions = append(out.Suggestions, aiExplainPoint{Kind: p.Kind, Ref: p.Ref, Text: p.Text})
	}
	return finish(aiExplained, "")
}

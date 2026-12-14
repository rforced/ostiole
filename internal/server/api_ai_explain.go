package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/explain"
	"ostiole/internal/ai/propose"
	"ostiole/internal/audit"
	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/rulecheck"
)

func (a *api) registerAIExplain(mux *router) {
	mux.HandleFunc("POST /api/v1/ai/explain/preview", a.write(a.needAI(a.aiExplainPreview)))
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

// explainRequest reads the body and refuses what no setting could change: a
// kind that is not one, one that is not built, a body with no draft, and a
// target that is missing or not for the kind. The draft, the system rules and
// the rule review take no target.
func explainRequest(r *http.Request) (aiExplainRequest, explain.Kind, error) {
	var req aiExplainRequest
	if err := decodeJSON(r, &req); err != nil {
		return req, "", err
	}
	kind, ok := explain.ParseKind(req.Kind)
	if !ok {
		return req, "", &badRequest{errors.New("kind must be draft, rule, alias, system, review or log")}
	}
	switch kind {
	case explain.KindDraft, explain.KindRule, explain.KindAlias, explain.KindSystem, explain.KindReview:
	default:
		return req, "", &badRequest{errors.New("this kind of explanation is not available")}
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
	cfg := req.Config.config()
	var sub explain.Subject
	var rows []nft.SystemRule
	var rep rulecheck.Report
	var saved *model.Config
	switch kind {
	case explain.KindDraft:
		var err error
		if err = cfg.Validate(); err != nil {
			return nil, err
		}
		if saved, err = a.savedOrEmpty(); err != nil {
			return nil, err
		}
	case explain.KindRule, explain.KindAlias:
		var ok bool
		if sub, ok = explain.Item(kind, propose.View(cfg, nil), req.Target); !ok {
			return nil, &aiRefusal{status: http.StatusNotFound, code: "no_such_item", msg: "the draft has no such " + string(kind)}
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
	}
	promptCtx, _, truncated := propose.Context(cfg, a.aiDevices())
	switch kind {
	case explain.KindSystem:
		sub = explain.System(rows, len(promptCtx) > propose.MaxContext)
	case explain.KindDraft:
		var err error
		switch sub, err = explain.Draft(saved, cfg, len(promptCtx) > propose.MaxContext); {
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
	}
	system, user := explain.Prompt(kind, promptCtx, sub.Text, mode)
	outgoing := "System:\n" + system + "\n\nUser:\n" + user
	sum := sha256.Sum256([]byte(outgoing))
	return &explainPlan{cfg: cfg, saved: saved, system: system, user: user, facts: sub.Facts, preview: aiPreviewReply{
		Text: outgoing, Hash: hex.EncodeToString(sum[:]), Truncated: truncated || sub.Truncated,
	}}, nil
}

// aiExplainPreview sends nothing.
func (a *api) aiExplainPreview(w http.ResponseWriter, r *http.Request) error {
	req, kind, err := explainRequest(r)
	if err != nil {
		return err
	}
	s := a.assistant.Store.Get()
	if refusal := aiReady(s); refusal != nil {
		return refusal
	}
	who := a.limiterKey(r)
	if err := a.limits.take("preview", who); err != nil {
		return err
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
	var plan *explainPlan
	reply, log, err := a.aiCall(r.Context(), aiJob{
		kind: explainCallKind(kind),
		who:  who,
		user: a.actor(r).Name,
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
		audit: func() { a.record(r, audit.AIExplain, "", "") },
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
		Facts: append([]string{}, plan.facts...), Points: []aiExplainPoint{}, Caveats: []string{},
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
	return finish(aiExplained, "")
}

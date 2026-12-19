package server

import (
	"context"
	"errors"
	"net/http"

	"ostiole/internal/auth"
	"ostiole/internal/model"
	"ostiole/internal/rulecheck"
	"ostiole/internal/store"
)

func (a *api) registerRuleCheck(mux *router) {
	mux.HandleFunc("POST /api/v1/config/risks", a.read(a.configRisks))
	mux.HandleFunc("POST /api/v1/rules/review", a.read(a.rulesReview))
}

// savedOrEmpty is the saved configuration, or an empty one when nothing is
// saved yet: the side a draft is compared with.
func (a *api) savedOrEmpty() (*model.Config, error) {
	cfg, err := a.engine.Store().Load()
	if errors.Is(err, store.ErrNotFound) {
		return &model.Config{}, nil
	}
	return cfg, err
}

// configRisks lists what the draft in the body opens or may lock out that the
// saved configuration does not. Nothing saved yet compares against an empty
// configuration. A draft that does not validate is 422, so no check reads an
// entry the renderer would skip. The answer never depends on a secret:
// rulecheck compares redacted copies, so a viewer cannot use the route to test
// a guess at a list URL's credential.
func (a *api) configRisks(w http.ResponseWriter, r *http.Request) error {
	var req configRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Config == nil {
		return &badRequest{errors.New("config is required")}
	}
	who := a.limiterKey(r)
	release, err := a.limits.holdRisks(who)
	if err != nil {
		return err
	}
	defer release()
	if err := a.limits.take("risks", who); err != nil {
		return err
	}
	draft := req.Config.config()
	if err := draft.Validate(); err != nil {
		return err
	}
	saved, err := a.savedOrEmpty()
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, configRisksReply{Risks: rulecheck.DraftRisks(saved, draft)})
	return nil
}

// rulesReview checks the draft in the body for shadowed rules, WAN openings
// and wide internal accepts. A draft that does not validate is 422, so the
// shadowing proof never reads an entry the renderer would skip. A viewer's
// review reads the saved configuration instead, since their redacted copy
// fails Validate; with nothing saved it is empty. The answer never reads or depends on secrets.
func (a *api) rulesReview(w http.ResponseWriter, r *http.Request) error {
	var req configRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Config == nil {
		return &badRequest{errors.New("config is required")}
	}
	who := a.limiterKey(r)
	release, err := a.limits.holdReview(who)
	if err != nil {
		return err
	}
	defer release()
	if err := a.limits.take("review", who); err != nil {
		return err
	}
	draft := req.Config.config()
	if p, ok := a.caller(r); ok && !p.Role.Allows(auth.RoleOperator) {
		saved, err := a.engine.Store().Load()
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusOK, rulesReviewReply{Report: rulecheck.Report{Findings: []rulecheck.ReviewFinding{}, NotJudged: map[string]int{}}})
			return nil
		}
		if err != nil {
			return err
		}
		draft = saved
	}
	if err := draft.Validate(); err != nil {
		return err
	}
	rep, err := rulecheck.Review(r.Context(), draft)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil
		}
		return err
	}
	writeJSON(w, http.StatusOK, rulesReviewReply{Report: rep})
	return nil
}

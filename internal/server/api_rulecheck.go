package server

import (
	"errors"
	"net/http"

	"ostiole/internal/model"
	"ostiole/internal/rulecheck"
	"ostiole/internal/store"
)

func (a *api) registerRuleCheck(mux *router) {
	mux.HandleFunc("POST /api/v1/config/risks", a.read(a.configRisks))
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

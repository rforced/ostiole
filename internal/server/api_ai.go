package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/audit"
	"ostiole/internal/backup"
)

// aiCheckTimeout bounds the calls to DeepInfra that a save, a key test or a
// catalog load makes.
const aiCheckTimeout = 30 * time.Second

// AIDeps are what the AI rule assistant needs. Without all three its
// endpoints answer 503.
type AIDeps struct {
	// Store keeps the settings and the key.
	Store *ai.Store
	// Client talks to DeepInfra.
	Client *ai.Client
	// Catalog is DeepInfra's model list.
	Catalog *ai.Catalog
	// Log receives the one line each ask writes; nil is the default logger.
	Log *slog.Logger
}

func (a *api) registerAI(mux *router) {
	mux.HandleFunc("GET /api/v1/ai/settings", a.write(a.needAI(a.aiSettings)))
	mux.HandleFunc("PUT /api/v1/ai/settings", a.admin(a.needAI(a.putAISettings)))
	mux.HandleFunc("POST /api/v1/ai/key/test", a.admin(a.needAI(a.testAIKey)))
	mux.HandleFunc("GET /api/v1/ai/models", a.admin(a.needAI(a.aiModels)))
	mux.HandleFunc("POST /api/v1/ai/models/refresh", a.admin(a.needAI(a.refreshAIModels)))
}

func (a *api) needAI(h func(w http.ResponseWriter, r *http.Request) error) func(w http.ResponseWriter, r *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		if d := a.assistant; d.Store == nil || d.Client == nil || d.Catalog == nil {
			return &unavailable{errors.New("the AI assistant is not available")}
		}
		return h(w, r)
	}
}

// aiRefusal is a refusal with a status and a code the page can act on.
type aiRefusal struct {
	status    int
	code, msg string
}

func (e *aiRefusal) Error() string { return e.msg }

// aiReply reads the settings and the cached catalog. It never calls
// DeepInfra.
func (a *api) aiReply(admin bool) aiSettingsReply {
	s := a.assistant.Store.Get()
	state := a.assistant.Catalog.State(s.Model)
	keySet := s.Key != ""
	rep := aiSettingsReply{
		Enabled: s.Enabled,
		Model:   s.Model,
		Ready:   s.Enabled && keySet && (state == ai.StateOK || state == ai.StateUnknown),
	}
	if !admin {
		return rep
	}
	rep.KeySet, rep.ModelState = &keySet, state
	models, _ := a.assistant.Catalog.Cached()
	for _, m := range models {
		if m.ID == s.Model && (m.InPerM > 0 || m.OutPerM > 0) {
			in, out := m.InPerM, m.OutPerM
			rep.InPerM, rep.OutPerM = &in, &out
		}
	}
	return rep
}

func (a *api) aiSettings(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, a.aiReply(a.isAdmin(r)))
	return nil
}

// putAISettings saves the settings. It calls DeepInfra only when the result
// is on, and only for what changed: the key, or the model and the switch.
// A save that leaves it off, or removes the key, makes no call, cannot fail
// on the network and never waits on one: the settings are not held across a
// call, so a save that was waiting finds them moved and writes nothing.
func (a *api) putAISettings(w http.ResponseWriter, r *http.Request) error {
	var req aiSettingsRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	req.Key = strings.TrimSpace(req.Key)
	if req.ClearKey && req.Key != "" {
		return &badRequest{errors.New("send a key or ask for it to be removed, not both")}
	}
	store := a.assistant.Store
	a.aiSave.Lock()
	cur := store.Get()
	next := ai.Settings{Enabled: req.Enabled, Model: req.Model, Key: cur.Key}
	if next.Model == "" {
		next.Model = ai.DefaultModel
	}
	switch {
	case req.ClearKey:
		next.Key, next.Enabled = "", false
	case req.Key != "":
		next.Key = req.Key
	}
	err := localAICheck(next)
	if err == nil && next.Enabled && (next.Key != cur.Key || !cur.Enabled || next.Model != cur.Model) {
		a.aiSave.Unlock()
		err = a.checkAISave(r, cur, next)
		a.aiSave.Lock()
		if err == nil && !sameAISettings(store.Get(), cur) {
			err = &aiRefusal{status: http.StatusConflict, code: "settings_changed",
				msg: "the settings changed while this was being checked, so nothing was saved"}
		}
	}
	defer a.aiSave.Unlock()
	if err != nil {
		return err
	}
	if err := store.Set(next); err != nil {
		return err
	}
	key := audit.AINoKey
	switch {
	case req.ClearKey:
		key = audit.AIKeyRemoved
	case next.Key != "":
		key = audit.AIKeySet
	}
	a.record(r, audit.AISettings, "", audit.AIDetail("", next.Enabled, next.Model, key))
	writeJSON(w, http.StatusOK, a.aiReply(true))
	return nil
}

func sameAISettings(a, b ai.Settings) bool {
	return a.Enabled == b.Enabled && a.Model == b.Model && a.Key == b.Key
}

func localAICheck(next ai.Settings) error {
	if next.Key != "" {
		if err := backup.CheckAIKey(next.Key); err != nil {
			return &badRequest{err}
		}
	}
	if err := backup.CheckAIModel(next.Model); err != nil {
		return &badRequest{err}
	}
	if next.Enabled && next.Key == "" {
		return &badRequest{errors.New("the AI assistant needs a key before it can be turned on")}
	}
	return nil
}

// checkAISave asks DeepInfra about what a save changed: the key, then the
// model. Each call counts against the limit of the button that makes the
// same call.
func (a *api) checkAISave(r *http.Request, cur, next ai.Settings) error {
	ctx, cancel := context.WithTimeout(r.Context(), aiCheckTimeout)
	defer cancel()
	who := a.limiterKey(r)
	if next.Key != cur.Key || !cur.Enabled {
		if err := a.limits.take("test", who); err != nil {
			return err
		}
		if err := a.checkAIKey(ctx, next.Key); err != nil {
			return err
		}
	}
	if next.Model != cur.Model || !cur.Enabled {
		if err := a.limits.take("refresh", who); err != nil {
			return err
		}
		if err := a.checkAIModel(ctx, next.Model); err != nil {
			return err
		}
	}
	return nil
}

func (a *api) checkAIKey(ctx context.Context, key string) error {
	err := a.assistant.Client.Verify(ctx, key)
	if e, ok := errors.AsType[*ai.Error](err); ok && e.Reason == ai.ReasonAuth {
		return &aiRefusal{status: http.StatusUnprocessableEntity, code: "key_refused", msg: "DeepInfra refused this key"}
	}
	if err != nil {
		return &upstream{fmt.Errorf("could not check the key with DeepInfra, so nothing was saved: %s", aiErrText(err))}
	}
	return nil
}

// checkAIModel loads a fresh catalog and holds the model to it. An
// unreachable DeepInfra refuses the save: the rule is fail-closed.
func (a *api) checkAIModel(ctx context.Context, id string) error {
	cat := a.assistant.Catalog
	if _, _, err := cat.Refresh(ctx); err != nil {
		return &upstream{fmt.Errorf("could not load DeepInfra's models to check this one, so nothing was saved: %s", aiErrText(err))}
	}
	switch cat.State(id) {
	case ai.StateOK:
		return nil
	case ai.StateNotZDR:
		return &aiRefusal{status: http.StatusUnprocessableEntity, code: "model_refused",
			msg: "this model is not covered by DeepInfra's zero-retention promise, or comes from a vendor that is not allowed"}
	}
	return &aiRefusal{status: http.StatusUnprocessableEntity, code: "model_refused",
		msg: "DeepInfra does not list this model for structured replies"}
}

// aiErrText is a failed call as words that are safe to show: the reason,
// the status and DeepInfra's request id, never a reply's text.
func aiErrText(err error) string {
	if e, ok := errors.AsType[*ai.Error](err); ok {
		return e.Error()
	}
	return "unexpected error"
}

// testAIKey asks DeepInfra about a key: the one in the body, or the saved
// one. With neither, or a key of the wrong shape, it answers without a call.
func (a *api) testAIKey(w http.ResponseWriter, r *http.Request) error {
	var req aiKeyTestRequest
	if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	key := strings.TrimSpace(req.Key)
	if key == "" {
		key = a.assistant.Store.Get().Key
	}
	switch {
	case key == "":
		writeJSON(w, http.StatusOK, aiKeyTestReply{Reason: "no_key"})
		return nil
	case backup.CheckAIKey(key) != nil:
		writeJSON(w, http.StatusOK, aiKeyTestReply{Reason: "format"})
		return nil
	}
	if err := a.limits.take("test", a.limiterKey(r)); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), aiCheckTimeout)
	defer cancel()
	err := a.assistant.Client.Verify(ctx, key)
	if err == nil {
		writeJSON(w, http.StatusOK, aiKeyTestReply{OK: true})
		return nil
	}
	reason := string(ai.ReasonUpstream)
	if e, ok := errors.AsType[*ai.Error](err); ok {
		reason = string(e.Reason)
	}
	writeJSON(w, http.StatusOK, aiKeyTestReply{Reason: reason})
	return nil
}

func modelsReply(models []ai.Model, at time.Time) aiModelsReply {
	out := aiModelsReply{Models: make([]aiModel, len(models))}
	for i, m := range models {
		out.Models[i] = aiModel{ID: m.ID, InPerM: m.InPerM, OutPerM: m.OutPerM, Context: m.Context, Reasoning: m.Reasoning, Default: m.Default}
	}
	if !at.IsZero() {
		out.FetchedAt = &at
	}
	return out
}

// aiModels is the catalog as last fetched. It never fetches.
func (a *api) aiModels(w http.ResponseWriter, _ *http.Request) error {
	writeJSON(w, http.StatusOK, modelsReply(a.assistant.Catalog.Cached()))
	return nil
}

// refreshAIModels fetches the catalog, which shows DeepInfra this router's
// address, so it needs a saved key and an admin pressing the button.
func (a *api) refreshAIModels(w http.ResponseWriter, r *http.Request) error {
	if a.assistant.Store.Get().Key == "" {
		return &aiRefusal{status: http.StatusConflict, code: "no_key", msg: "save a key before loading the models"}
	}
	if err := a.limits.take("refresh", a.limiterKey(r)); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), aiCheckTimeout)
	defer cancel()
	models, at, err := a.assistant.Catalog.Refresh(ctx)
	if err != nil {
		return &upstream{fmt.Errorf("could not load DeepInfra's models: %s", aiErrText(err))}
	}
	writeJSON(w, http.StatusOK, modelsReply(models, at))
	return nil
}

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/cron"
	"ostiole/internal/model"
)

// CronRunner reports and runs the scheduled work.
type CronRunner interface {
	Statuses() []cron.Status
	RunNow(ctx context.Context, id string, may func(model.Cron) error) error
}

func (a *api) registerCrons(mux *router) {
	mux.HandleFunc("GET /api/v1/crons", a.readNoEngine(a.cronStatus))
	mux.HandleFunc("POST /api/v1/crons/{id}/run", a.write(a.runCron))
}

// cronStatus lists the operator's crons and the work Ostiole does on its
// own account, together.
func (a *api) cronStatus(w http.ResponseWriter, _ *http.Request) error {
	out := []cron.Status{}
	if a.crons != nil {
		out = a.crons.Statuses()
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// cronRunReply says which job ran, and why it failed when it did.
type cronRunReply struct {
	ID    string `json:"id"`
	Error string `json:"error,omitempty"`
}

func (a *api) runCron(w http.ResponseWriter, r *http.Request) error {
	if a.crons == nil {
		return &unavailable{errors.New("nothing is running scheduled crons on this router")}
	}
	id := r.PathValue("id")
	if err := a.mayRun(r, id); err != nil {
		return err
	}
	// Checked again on the cron that starts, which may have changed since.
	ctx := context.WithValue(r.Context(), runCallerKey{}, runCaller{actor: a.actor(r), key: a.limiterKey(r)})
	err := a.crons.RunNow(ctx, id, func(c model.Cron) error { return a.mayRunCron(r, c) })
	if errors.Is(err, errForbidden) {
		return err
	}
	if errors.Is(err, cron.ErrNotStarted) {
		writeJSON(w, http.StatusOK, cronRunReply{ID: id, Error: err.Error()})
		return nil
	}
	// A job that ran and failed was run all the same.
	if cfg := a.engine.Effective(); cfg != nil {
		if _, ok := cfg.Cron(id); ok {
			a.record(r, audit.CronRun, id, "")
		}
	}
	if err != nil {
		// The result is recorded either way, so the page shows what
		// happened rather than only that it failed.
		writeJSON(w, http.StatusOK, cronRunReply{ID: id, Error: err.Error()})
		return nil
	}
	writeJSON(w, http.StatusOK, cronRunReply{ID: id})
	return nil
}

// runCaller is who pressed Run now: the action charges what it does to them.
type runCaller struct {
	actor audit.Actor
	// key is the limiter's name for them.
	key string
}

type runCallerKey struct{}

// runCallerOf is who pressed Run now in ctx; false for a scheduled run.
func runCallerOf(ctx context.Context) (runCaller, bool) {
	c, ok := ctx.Value(runCallerKey{}).(runCaller)
	return c, ok
}

// mayRun keeps the crons that run a command, or that install updates, or that
// send the status report, to administrators: an operator may run the rest now
// rather than wait.
func (a *api) mayRun(r *http.Request, id string) error {
	cfg := a.engine.Effective()
	if cfg == nil {
		return nil
	}
	c, ok := cfg.Cron(id)
	if !ok {
		return nil
	}
	return a.mayRunCron(r, *c)
}

func (a *api) mayRunCron(r *http.Request, c model.Cron) error {
	if c.Kind != model.CronCommand && c.Kind != model.CronSystemUpdate && c.Kind != model.CronOstioleUpdate && c.Kind != model.CronStatusReport {
		return nil
	}
	if p, ok := a.authenticate(r); ok && p.Role.Allows(auth.RoleAdmin) {
		return nil
	}
	return fmt.Errorf("%w: only an administrator can run %s now", errForbidden, c.ID)
}

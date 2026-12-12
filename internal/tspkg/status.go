package tspkg

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"ostiole/internal/engine"
	"ostiole/internal/services"
)

// packageFile is package.json, which the CLI's job command writes.
type packageFile struct {
	Source      string `json:"source"`
	Version     string `json:"version"`
	LastRemoval *struct {
		Logout string `json:"logout"`
	} `json:"lastRemoval"`
}

func (p packageFile) logout() string {
	if p.LastRemoval == nil {
		return ""
	}
	return p.LastRemoval.Logout
}

func (r *Runner) readPackage() packageFile {
	var p packageFile
	if raw, err := os.ReadFile(filepath.Join(r.dir(), "package.json")); err == nil {
		_ = json.Unmarshal(raw, &p)
	}
	return p
}

// lastLine is the last line of a job's output that says anything.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return shorten(strings.TrimSpace(lines[len(lines)-1]))
}

func shorten(s string) string {
	if len(s) <= maxErrorLength {
		return s
	}
	return strings.ToValidUTF8(s[:maxErrorLength], "") + "…"
}

// Status says where the package stands. It is worked out now, so an apply, a
// revert or an expiry shows at the next poll. A nil Runner is a daemon that
// cannot run package jobs.
func (r *Runner) Status(ctx context.Context) Status {
	if r == nil {
		return Status{State: StateUnavailable, Origin: sourceTailscale}
	}
	r.init()
	st := Status{Origin: r.Host.Origin(), Applied: r.Backend.Applied()}
	if !r.Host.Available() {
		st.State = StateUnavailable
		return st
	}
	pkg := r.readPackage()
	st.Logout = pkg.logout()
	installed := r.Backend.Installed(ctx)
	if installed {
		st.Version = pkg.Version
		switch {
		case st.Origin == sourceDistribution:
			st.Source = sourceDistribution
		case pkg.Source != "":
			st.Source = pkg.Source
		default:
			st.Source = sourceExisting
		}
	}
	st.State = r.state(installed, &st)
	if st.Error == "" && r.Host.RepoStale() {
		// A repository job that failed leaves the state as it was. It says
		// so only while there is a repository to rotate.
		r.mu.Lock()
		if h := r.holds[kindRepo.name]; h != nil && h.fails > 0 {
			st.Error = h.err
			next := h.next
			st.NextTry = &next
		}
		r.mu.Unlock()
	}
	return st
}

func (r *Runner) state(installed bool, st *Status) string {
	r.mu.Lock()
	removing := r.running[RemoveUnit] != nil
	installing := r.running[InstallUnit] != nil
	r.mu.Unlock()
	switch {
	case removing:
		return StateRemoving
	case installing:
		return StateInstalling
	}

	// One look at the engine, which never waits for an apply: a status that
	// stalled for the length of one would stall the page that polls it. The
	// saved configuration comes from the same look as the rest.
	g := r.Engine.Glance()
	saved := g.Saved
	configured := saved != nil
	if configured {
		if orders, err := services.LoadTailscaleOrders(r.dir()); err == nil && (orders.Remove != nil || orders.Install != nil) {
			return r.orderState(&orders, g, st)
		}
	}

	next := g.Config
	if g.Busy {
		// What the apply under way applies is not to be seen, and nothing
		// of it is committed yet: the saved configuration stands.
		next = saved
	}
	on := next != nil && next.TailscaleEnabled()
	was := configured && saved.TailscaleEnabled()
	switch {
	case was && !on:
		return StateWaitingConfirmOff
	case !was && on && !installed:
		return StateWaitingConfirmOn
	case installed && on:
		return StateInstalled
	case installed:
		return StateUnused
	case on && st.Applied:
		return StateMissing
	}
	return StateAbsent
}

// orderState is the state while an order waits. An apply being made is an
// apply in the way, like one awaiting its confirm: the order waits for it.
func (r *Runner) orderState(orders *services.TailscaleOrders, g engine.Glance, st *Status) string {
	k, failed, active := kindInstall, StateInstallFailed, StateInstalling
	order := orders.Install
	if orders.Remove != nil {
		k, failed, active, order = kindRemove, StateRemoveFailed, StateRemoving, orders.Remove
	}
	if g.Busy {
		return StateWaitingApply
	}
	switch g.Idle {
	case engine.IdlePending:
		return StateWaitingApply
	case engine.IdleUnfinished:
		return StateBlocked
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.holds[k.name]
	switch {
	case h == nil:
	case now.Before(h.busyUntil):
		return StateWaitingUpdates
	case h.fails > 0 && h.order == keyOf(order) && now.Before(h.next):
		st.Error = h.err
		next := h.next
		st.NextTry = &next
		return failed
	}
	return active
}

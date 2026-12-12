package server

import (
	"errors"
	"net/http"
	"strings"

	"ostiole/internal/audit"
	"ostiole/internal/model"
	"ostiole/internal/notify"
	"ostiole/internal/sysupdate"
)

func (a *api) registerSysUpdate(mux *router) {
	mux.HandleFunc("GET /api/v1/system/updates", a.readNoEngine(a.systemUpdates))
	mux.HandleFunc("POST /api/v1/system/updates/check", a.write(a.systemUpdateCheck))
	mux.HandleFunc("POST /api/v1/system/updates/apply", a.admin(a.systemUpdateApply))
	mux.HandleFunc("POST /api/v1/system/reboot", a.admin(a.systemReboot))
}

// updates is the update settings in force, which are the defaults on a
// router that has never been told otherwise.
func (a *api) updates() model.Updates {
	if a.engine == nil {
		return model.Updates{}
	}
	cfg := a.engine.Effective()
	if cfg == nil {
		return model.Updates{}
	}
	return cfg.Updates
}

// systemUpdateStatus is the status with the configured mode and
// schedules filled in, which is what the page needs to draw itself.
func (a *api) systemUpdateStatus() sysupdate.Status {
	updates := a.updates()
	mode := updates.SystemMode()
	st := a.packages.Status()
	st.Mode = string(mode)
	st.DefaultMode = string(model.DefaultSystemMode)
	st.CheckSchedule = updates.SystemCheckSchedule()
	st.InstallSchedule = updates.SystemInstallSchedule()
	return st
}

// rebootWarning is an update waiting on a reboot to take effect. Its
// kind and title are those of the notice it replaced, so a router that
// was already notified is not notified again, and muting os-updates
// still mutes it. Disabled shows none, as the updates page does.
func (a *api) rebootWarning(cfg *model.Config) (Warning, bool) {
	var updates model.Updates
	if cfg != nil {
		updates = cfg.Updates
	}
	if a.packages == nil || !a.packages.Available() || updates.SystemMode() == model.UpdateDisabled {
		return Warning{}, false
	}
	st := a.packages.Status()
	if !st.RebootRequired {
		return Warning{}, false
	}
	detail := "Reboot it under System › Updates."
	if r := st.RebootReason; r != "" {
		detail = strings.ToUpper(r[:1]) + r[1:] + ". " + detail
	}
	return Warning{Kind: notify.KindOSUpdates, Level: "warn", Title: "This router wants a reboot", Detail: detail}, true
}

func (a *api) systemUpdates(w http.ResponseWriter, _ *http.Request) error {
	if a.packages == nil {
		return &unavailable{errors.New("nothing on this router drives a package manager")}
	}
	writeJSON(w, http.StatusOK, a.systemUpdateStatus())
	return nil
}

// systemUpdateCheck asks the package manager what is waiting. It blocks,
// because refreshing metadata is what makes the answer worth having.
func (a *api) systemUpdateCheck(w http.ResponseWriter, r *http.Request) error {
	if a.packages == nil {
		return &unavailable{errors.New("nothing on this router drives a package manager")}
	}
	if _, err := a.packages.CheckNow(r.Context()); err != nil {
		return &badRequest{err}
	}
	writeJSON(w, http.StatusOK, a.systemUpdateStatus())
	return nil
}

// systemUpdateApplyRequest narrows an update to security fixes and names
// the packages to leave alone.
type systemUpdateApplyRequest struct {
	Security *bool    `json:"security"`
	Exclude  []string `json:"exclude"`
}

// systemUpdateApply starts an update in the background. The body may ask
// for security fixes alone and name the packages never to upgrade, as the
// page shows them before they are applied. Without them the configuration
// decides, and a router on manual gets everything, because pressing the
// button is asking for it.
func (a *api) systemUpdateApply(w http.ResponseWriter, r *http.Request) error {
	if a.packages == nil {
		return &unavailable{errors.New("nothing on this router drives a package manager")}
	}
	var body systemUpdateApplyRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &body); err != nil {
			return err
		}
	}
	updates := a.updates()
	security := updates.SystemMode() == model.UpdateSecurity
	if body.Security != nil {
		security = *body.Security
	}
	exclude := updates.System.Exclude
	if body.Exclude != nil {
		for _, p := range body.Exclude {
			if err := model.CheckPackage(p); err != nil {
				return &badRequest{err}
			}
		}
		exclude = body.Exclude
	}
	if err := a.packages.Start(security, exclude); err != nil {
		return &badRequest{err}
	}
	a.record(r, audit.OSUpdate, "", "")
	writeJSON(w, http.StatusOK, a.systemUpdateStatus())
	return nil
}

// rebootReply says the router is going down.
type rebootReply struct {
	Rebooting bool `json:"rebooting"`
}

// systemReboot restarts the router, which is the only way to finish a
// kernel update.
func (a *api) systemReboot(w http.ResponseWriter, r *http.Request) error {
	if a.packages == nil {
		return &unavailable{errors.New("this router cannot reboot itself from here")}
	}
	if err := a.packages.Reboot(r.Context()); err != nil {
		return &badRequest{err}
	}
	a.record(r, audit.Reboot, "", "")
	writeJSON(w, http.StatusOK, rebootReply{Rebooting: true})
	return nil
}

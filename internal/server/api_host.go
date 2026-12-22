package server

import (
	"errors"
	"net/http"
	"strings"

	"ostiole/internal/audit"
	"ostiole/internal/host"
)

func (a *api) registerHost(mux *router) {
	mux.HandleFunc("GET /api/v1/host", a.readNoEngine(a.hostStatus))
	mux.HandleFunc("POST /api/v1/host/legacy/flush", a.admin(a.hostFlushLegacy))
	mux.HandleFunc("POST /api/v1/host/networkd/remove", a.admin(a.needEngine(a.hostRemoveUnit)))
}

// hostResult is what the flush returns: what it said, and the state of the
// router afterwards, so the page never has to ask twice.
type hostResult struct {
	Output string      `json:"output,omitempty"`
	Status host.Report `json:"status"`
}

func (a *api) hostStatus(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, host.Status(r.Context(), a.host))
	return nil
}

// flushLegacyRequest names the tables to clear.
type flushLegacyRequest struct {
	Tables []string `json:"tables"`
}

// removeUnitRequest names the foreign networkd unit to move away.
type removeUnitRequest struct {
	Name string `json:"name"`
}

// hostFlushLegacy clears what an older firewall left in the kernel.
func (a *api) hostFlushLegacy(w http.ResponseWriter, r *http.Request) error {
	var body flushLegacyRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &body); err != nil {
			return err
		}
	}
	out, err := host.FlushLegacy(r.Context(), a.host, body.Tables)
	if err != nil {
		return &badRequest{err}
	}
	a.record(r, audit.LeftoversClear, "", strings.Join(body.Tables, ", "))
	writeJSON(w, http.StatusOK, hostResult{Output: out, Status: host.Status(r.Context(), a.host)})
	return nil
}

// hostRemoveUnit moves a foreign systemd-networkd file out of
// /etc/systemd/network into the configuration directory.
func (a *api) hostRemoveUnit(w http.ResponseWriter, r *http.Request) error {
	var body removeUnitRequest
	if err := decodeJSON(r, &body); err != nil {
		return err
	}
	if body.Name == "" {
		return &badRequest{errors.New("name is required")}
	}
	out, err := host.RemoveForeignUnit(r.Context(), a.host, a.engine, body.Name)
	if err != nil {
		switch {
		case errors.Is(err, host.ErrNotRoot):
			return &badRequest{err}
		case errors.Is(err, host.ErrUnitNotFound):
			return &notFound{err}
		default:
			return err
		}
	}
	a.record(r, audit.NetworkdRemove, body.Name, "")
	writeJSON(w, http.StatusOK, hostResult{Output: out, Status: host.Status(r.Context(), a.host)})
	return nil
}

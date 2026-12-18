package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"ostiole/internal/gateway"
	"ostiole/internal/model"
)

func (a *api) registerGateways(mux *router) {
	mux.HandleFunc("GET /api/v1/gateways/{name}/history", a.readNoEngine(a.gatewayHistoryRead))
	mux.HandleFunc("GET /api/v1/gateways/stream", a.readNoEngine(a.gatewayStream))
	mux.HandleFunc("GET /api/v1/gateways/strips", a.readNoEngine(a.gatewayStrips))
	mux.HandleFunc("GET /api/v1/gateways/events", a.readNoEngine(a.gatewayEvents))
	mux.HandleFunc("GET /api/v1/gateways/events/stream", a.readNoEngine(a.gatewayEventStream))
	mux.HandleFunc("POST /api/v1/gateways/suggest-monitor", a.write(a.gatewaySuggestMonitor))
	mux.HandleFunc("DELETE /api/v1/gateways/history", a.admin(a.clearOne(gateway.HistoryFileName)))
	mux.HandleFunc("DELETE /api/v1/gateways/events", a.admin(a.clearOne(gateway.EventsFileName)))
}

var errNoGatewayHistory = errors.New("the gateways' history is not kept by this daemon (not running as root?)")

// windowSpans are how far back each window reaches.
var windowSpans = map[string]time.Duration{
	gateway.Window5m:  5 * time.Minute,
	gateway.Window24h: 24 * time.Hour,
	gateway.Window30d: 30 * 24 * time.Hour,
}

// gatewayEventsShown bounds the events a history read carries.
const gatewayEventsShown = 200

type gatewayHistory struct {
	gateway.Report
	// Monitor is the address the gateway is probed at, empty for its next
	// hop.
	Monitor string          `json:"monitor,omitempty"`
	Events  []gateway.Event `json:"events"`
}

// gatewayHistoryRead serves a gateway over a window, with its events in
// the window, newest first.
func (a *api) gatewayHistoryRead(w http.ResponseWriter, r *http.Request) error {
	if a.gatewayHistory == nil {
		return &unavailable{errNoGatewayHistory}
	}
	window := r.URL.Query().Get("window")
	if window == "" {
		window = gateway.Window5m
	}
	if !slices.Contains(gateway.Windows, window) {
		return &badRequest{fmt.Errorf("window %q must be one of %s", window, strings.Join(gateway.Windows, ", "))}
	}
	name := r.PathValue("name")
	out := gatewayHistory{Events: []gateway.Event{}}
	if a.engine != nil {
		if cfg := a.engine.Effective(); cfg != nil {
			g, ok := cfg.Gateway(name)
			if !ok {
				return &notFound{fmt.Errorf("no gateway is called %q", name)}
			}
			out.Monitor = g.Monitor
		}
	}
	now := time.Now()
	out.Report = a.gatewayHistory.Read(name, window, now)
	from := now.Add(-windowSpans[window])
	for _, e := range a.gatewayHistory.Events.Recent(0) {
		if !e.Time.After(from) {
			break
		}
		if e.Gateway == name {
			out.Events = append(out.Events, e)
			if len(out.Events) == gatewayEventsShown {
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

type gatewayStrip struct {
	Name string `json:"name"`
	gateway.Strip
	// Monitor is what the gateway is probed at, empty for its next hops,
	// and Families how many it is probed in.
	Monitor  string `json:"monitor,omitempty"`
	Families int    `json:"families"`
}

// gatewayStrips serves each watched gateway's last day as the dashboard
// draws it, judged against its thresholds.
func (a *api) gatewayStrips(w http.ResponseWriter, _ *http.Request) error {
	if a.gatewayHistory == nil {
		return &unavailable{errNoGatewayHistory}
	}
	var cfg *model.Config
	if a.engine != nil {
		cfg = a.engine.Effective()
	}
	now := time.Now()
	out := []gatewayStrip{}
	for _, s := range a.gatewayStatuses() {
		var g model.Gateway
		if cfg != nil {
			if c, ok := cfg.Gateway(s.Name); ok {
				g = *c
			}
		}
		out = append(out, gatewayStrip{
			Name: s.Name, Strip: a.gatewayHistory.Strip(s.Name, now, g.SlowAbove(), g.LossyAbove(), int(s.Span/60)),
			Monitor: g.Monitor, Families: len(s.Families),
		})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// gatewayStream sends every probe as it lands.
func (a *api) gatewayStream(w http.ResponseWriter, r *http.Request) error {
	if a.gatewayHistory == nil {
		return &unavailable{errNoGatewayHistory}
	}
	ch, cancel := a.gatewayHistory.Subscribe(64)
	defer cancel()
	return streamEvents(a, w, r, ch, func(p gateway.Probe) any { return p }, nil)
}

type gatewayEventsPage struct {
	logPage[gateway.Event]
}

// gatewayEvents serves a page of the gateways' events, newest first,
// searched, one gateway's when it is named.
func (a *api) gatewayEvents(w http.ResponseWriter, r *http.Request) error {
	if a.gatewayHistory == nil {
		return &unavailable{errNoGatewayHistory}
	}
	q, before, limit, err := pageParams(r)
	if err != nil {
		return err
	}
	name := r.URL.Query().Get("gateway")
	match := gateway.EventMatcher(q)
	page, err := a.gatewayHistory.Events.Query(r.Context(), before, limit, func(e *gateway.Event) bool {
		return (name == "" || e.Gateway == name) && match(e)
	})
	if err != nil {
		return err
	}
	held, oldest := a.gatewayHistory.Events.Held()
	writeJSON(w, http.StatusOK, gatewayEventsPage{newLogPage(page, page.Entries, held, oldest)})
	return nil
}

// gatewayEventStream sends each event as it happens.
func (a *api) gatewayEventStream(w http.ResponseWriter, r *http.Request) error {
	if a.gatewayHistory == nil {
		return &unavailable{errNoGatewayHistory}
	}
	ch, cancel := a.gatewayHistory.Events.Subscribe(64)
	defer cancel()
	return streamEvents(a, w, r, ch, func(e gateway.Event) any { return e }, nil)
}

type suggestMonitorRequest struct {
	Interface string `json:"interface"`
	Address   string `json:"address,omitempty"`
	Family    string `json:"family,omitempty"`
	Target    string `json:"target,omitempty"`
}

func (a *api) gatewaySuggestMonitor(w http.ResponseWriter, r *http.Request) error {
	var req suggestMonitorRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	iface := strings.TrimSpace(req.Interface)
	if iface == "" || iface == "lo" {
		return &badRequest{errors.New("interface is required")}
	}
	var cfg *model.Config
	if a.engine != nil {
		cfg = a.engine.Effective()
	}
	addr := strings.TrimSpace(req.Address)
	var addrIP netip.Addr
	if addr != "" {
		parsed, err := netip.ParseAddr(addr)
		if err != nil || parsed.Zone() != "" || parsed.Is4In6() {
			return &badRequest{fmt.Errorf("invalid gateway address %q", req.Address)}
		}
		addrIP = parsed
	}
	if cfg != nil {
		if cfg.TunnelGateway(model.Gateway{Interface: iface, Address: addr}) {
			return &badRequest{errors.New("monitor address suggestion is not available for tunnel gateways")}
		}
		if in, ok := cfg.Interface(iface); ok && in.Tailscale != nil {
			return &badRequest{errors.New("monitor address suggestion is not available for Tailscale gateways")}
		}
		if master, enslaved := cfg.PortMaster(iface); enslaved {
			return &badRequest{fmt.Errorf("monitor address suggestion is not available for %s, which is part of %s", iface, master)}
		}
	}
	family := strings.TrimSpace(req.Family)
	switch family {
	case "", gateway.FamilyIPv4, gateway.FamilyIPv6:
	default:
		return &badRequest{fmt.Errorf("invalid family %q", req.Family)}
	}
	if addrIP.IsValid() {
		addrFam := gateway.FamilyIPv4
		if addrIP.Is6() {
			addrFam = gateway.FamilyIPv6
		}
		if family != "" && family != addrFam {
			return &badRequest{errors.New("family does not match gateway address")}
		}
		family = addrFam
	}
	if family == "" {
		family = gateway.FamilyIPv4
		if cfg != nil {
			if in, ok := cfg.Interface(iface); ok && in.IPv4.Mode == model.AddrNone && in.IPv6.Mode != model.AddrNone {
				family = gateway.FamilyIPv6
			}
		}
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		target = gateway.DefaultSuggestTarget(cfg, family)
	} else if err := gateway.ValidateSuggestTarget(target, family); err != nil {
		return &badRequest{err}
	}
	if err := a.limits.take("gateway-suggest", a.limiterKey(r)); err != nil {
		return err
	}
	ctx, cancel := contextWithTimeout(r, 10*time.Second)
	defer cancel()
	fn := a.suggestMonitor
	if fn == nil {
		fn = gateway.SuggestMonitor
	}
	res, err := fn(ctx, gateway.SuggestOptions{
		Interface:      iface,
		GatewayAddress: addr,
		Family:         family,
		Target:         target,
	})
	if err != nil {
		return diagError(err)
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

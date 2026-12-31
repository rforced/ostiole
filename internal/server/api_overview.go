package server

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/ddns"
	"ostiole/internal/engine"
	"ostiole/internal/feeds"
	"ostiole/internal/fwlog"
	"ostiole/internal/gateway"
	"ostiole/internal/install"
	"ostiole/internal/kernel"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/notify"
	"ostiole/internal/services"
	"ostiole/internal/tailscale"
	"ostiole/internal/traffic"
	"ostiole/internal/tspkg"
)

// Overview is everything the dashboard shows, gathered in one request:
// engine status, interfaces with live kernel state, the busiest rules,
// service health, and warnings about anything fighting with Ostiole.
type Overview struct {
	Status     StatusSummary    `json:"status"`
	Interfaces []LinkSummary    `json:"interfaces"`
	TopRules   []RuleCounter    `json:"topRules"`
	Blocked    nft.Counter      `json:"blocked"`
	DHCP       DHCPSummary      `json:"dhcp"`
	DNS        DNSSummary       `json:"dns"`
	Blocking   BlockingSummary  `json:"blocking"`
	Gateways   []gateway.Status `json:"gateways"`
	// UnwatchedGateways are default routes the kernel has that no
	// configured gateway covers. They carry traffic all the same, and
	// nothing fails over from them, so the dashboard shows them until one
	// is adopted under Routing.
	UnwatchedGateways []gateway.Detected `json:"unwatchedGateways"`
	Services          []ServiceState     `json:"services"`
	Warnings          []Warning          `json:"warnings"`
	// RecentBlocks are the newest packets the firewall refused and logged,
	// newest first. It is null, not empty, when there is no log listener,
	// so the dashboard can tell "nothing refused" from "cannot see".
	RecentBlocks []fwlog.Entry `json:"recentBlocks"`
	// RecentLeases are the DHCP leases handed out or renewed last, newest
	// first.
	RecentLeases []lease `json:"recentLeases"`
	// Wireless is who is on the air, present only when a radio is meant
	// to be transmitting.
	Wireless *WirelessSummary `json:"wireless,omitempty"`
}

// WirelessSummary is every network a radio carries and every client on
// them, for the dashboard.
type WirelessSummary struct {
	Networks []wirelessLiveNet `json:"networks"`
	Clients  []wirelessClient  `json:"clients"`
}

// recentLimit is how many log lines and leases the dashboard shows.
const recentLimit = 5

// StatusSummary repeats GET /status, plus a count of what is configured,
// so the dashboard needs one round trip.
type StatusSummary struct {
	Configured  bool   `json:"configured"`
	TableLoaded bool   `json:"tableLoaded"`
	Network     string `json:"network"`
	Hostname    string `json:"hostname,omitempty"`
	Zones       int    `json:"zones"`
	Rules       int    `json:"rules"`
	Revisions   int    `json:"revisions"`
}

// LinkSummary is one interface as configured and as the kernel has it.
type LinkSummary struct {
	Name        string `json:"name"`
	Zone        string `json:"zone,omitempty"`
	Description string `json:"description,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Configured  bool   `json:"configured"`
	Enabled     bool   `json:"enabled"`
	Present     bool   `json:"present"` // the kernel knows this link
	Up          bool   `json:"up"`
	Carrier     bool   `json:"carrier"`
	External    bool   `json:"external,omitempty"` // its zone is WAN-like
	HostSide    bool   `json:"hostSide,omitempty"` // what it sends is its hosts' download
	MTU         int    `json:"mtu,omitempty"`
	MAC         string `json:"mac,omitempty"`
	VLANID      int    `json:"vlanId,omitempty"`
	// Wireless marks a link on a wifi device, configured or not.
	Wireless bool   `json:"wireless,omitempty"`
	IPv4Mode string `json:"ipv4Mode,omitempty"`
	IPv6Mode string `json:"ipv6Mode,omitempty"`
	// Addresses are live, from the kernel; StaticAddresses are the ones the
	// model asks for, so a configuration that has not reached the
	// interface yet is visible.
	Addresses       []string `json:"addresses"`
	StaticAddresses []string `json:"configuredAddresses,omitempty"`
	RXBytes         uint64   `json:"rxBytes"`
	TXBytes         uint64   `json:"txBytes"`
	// RXErrors and TXErrors are the errors the kernel counted in the last
	// 72 hours (traffic.ErrorsKept); left out when there were none.
	RXErrors uint64 `json:"rxErrors,omitempty"`
	TXErrors uint64 `json:"txErrors,omitempty"`
}

// RuleCounter is one configured rule with its kernel counter.
type RuleCounter struct {
	ID          string `json:"id"`
	Description string `json:"description,omitempty"`
	Zone        string `json:"zone"`
	Action      string `json:"action"`
	Enabled     bool   `json:"enabled"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
}

// DHCPSummary counts what the DHCP server hands out.
type DHCPSummary struct {
	Enabled bool `json:"enabled"`
	Servers int  `json:"servers"`
	Static  int  `json:"static"`
	Leases  int  `json:"leases"`
	// Capacity is how many addresses the enabled pools hold, 0 when unknown.
	Capacity int `json:"capacity"`
}

// DNSSummary describes the resolver.
type DNSSummary struct {
	Enabled bool   `json:"enabled"`
	Domain  string `json:"domain,omitempty"`
	// Resolver is the mode, forward when the configuration leaves it out.
	Resolver model.ResolverMode `json:"resolver"`
	// Upstreams are where the mode sends names: addresses when forwarding,
	// certificate names over TLS, none when recursive.
	Upstreams []string `json:"upstreams,omitempty"`
	Overrides int      `json:"overrides"`
}

// blockingSummary reduces the blocking page's state to what the
// dashboard shows, so both read the same numbers from the same place.
func (a *api) blockingSummary() BlockingSummary {
	st := a.blockingState()
	out := BlockingSummary{
		Enabled: st.Enabled, Active: st.Active, Mode: st.Mode,
		Lists: st.Totals.Lists, Blocked: st.Totals.Blocked,
		MemoryMB: st.Totals.EstimatedMemoryMB, MergedAt: st.Totals.MergedAt,
		Allow: st.Totals.Allow, Deny: st.Totals.Deny,
	}
	for _, l := range st.Lists {
		if l.Stale {
			out.Stale = true
			break
		}
	}
	if a.querylog != nil && a.querylog.Enabled() {
		// The running totals, not the summary: the dashboard polls this,
		// and the summary walks every entry to name the busiest.
		total, blocked, oldest := a.querylog.Totals()
		if oldest.IsZero() {
			oldest = a.querylog.Since()
		}
		out.Queries = &QueryTotals{Total: total, Blocked: blocked, Since: oldest}
	}
	return out
}

// BlockingSummary is DNS blocking on the dashboard: whether names are
// really being refused, how many, and when the lists last changed. The
// query count is there only while the query log is on, because that is
// the only thing on this router that counts answers.
type BlockingSummary struct {
	// Enabled is whether the lists are switched on; Active is whether they
	// are doing anything, which also needs the DNS service to be running.
	Enabled bool            `json:"enabled"`
	Active  bool            `json:"active"`
	Mode    model.BlockMode `json:"mode,omitempty"`
	// Lists is how many subscriptions are on.
	Lists int `json:"lists"`
	// Blocked is what the installed merge came to, and Memory is roughly
	// what dnsmasq holds for it.
	Blocked  int        `json:"blocked"`
	MemoryMB int        `json:"memoryMb,omitempty"`
	MergedAt *time.Time `json:"mergedAt,omitempty"`
	// Stale is true when a list has not been fetched for far longer than
	// it asked to be, which usually means the router cannot reach the
	// publisher.
	Stale bool `json:"stale,omitempty"`
	// Allow and Deny are the operator's own exceptions.
	Allow int `json:"allow"`
	Deny  int `json:"deny"`
	// Queries is what the query log has seen, present only while it is on.
	Queries *QueryTotals `json:"queries,omitempty"`
}

// QueryTotals is how much the resolver has answered and how much of it was
// refused, for as far back as the query log still holds.
type QueryTotals struct {
	Total   int       `json:"total"`
	Blocked int       `json:"blocked"`
	Since   time.Time `json:"since"`
}

// ServiceState is the unit state of something Ostiole drives.
type ServiceState struct {
	Name    string `json:"name"`
	Unit    string `json:"unit,omitempty"`
	State   string `json:"state"` // active, inactive, missing, unknown
	Want    bool   `json:"want"`  // the configuration expects it to run
	Trouble string `json:"trouble,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// Warning is something on the router that needs the admin's attention.
type Warning struct {
	Kind   string `json:"kind"`
	Level  string `json:"level"` // warn or info
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
	// Key tells two warnings of a kind apart for notices when the title
	// does not stay the same.
	Key string `json:"-"`
}

// TableLister reports every nftables table on the router so the dashboard can
// warn about rulesets Ostiole does not own.
type TableLister interface {
	ListTables(ctx context.Context) ([]string, error)
}

const (
	stateActive   = "active"
	stateInactive = "inactive"
	stateMissing  = "missing"
	stateUnknown  = "unknown"
)

func (a *api) overview(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	st, err := a.engine.Status(ctx)
	if err != nil {
		return err
	}
	ov := Overview{
		Status:            StatusSummary{Configured: st.Configured, TableLoaded: st.TableLoaded, Network: st.Network},
		Interfaces:        []LinkSummary{},
		TopRules:          []RuleCounter{},
		Services:          []ServiceState{},
		Warnings:          []Warning{},
		Gateways:          []gateway.Status{},
		UnwatchedGateways: []gateway.Detected{},
		RecentLeases:      []lease{},
	}
	if a.gateways != nil {
		ov.Gateways = a.gateways.Statuses()
	}

	cfg := a.engine.Effective()
	if cfg != nil {
		ov.Status.Hostname = cfg.System.Hostname
		ov.Status.Zones = len(cfg.Zones)
		ov.Status.Rules = len(cfg.Rules)
		ov.DHCP, ov.DNS = summarizeServices(cfg)
		ov.Blocking = a.blockingSummary()
	}
	if revs, err := a.engine.Store().Revisions(); err == nil {
		ov.Status.Revisions = len(revs)
	}

	links, _ := network.Discover()
	ov.Interfaces = summarizeLinks(cfg, links)
	withErrors(ov.Interfaces, a.linkErrors())
	if found, err := gateway.Detect(cfg); err == nil {
		for _, d := range found {
			if d.Configured == "" {
				ov.UnwatchedGateways = append(ov.UnwatchedGateways, d)
			}
		}
	}

	if counters, err := a.engine.Counters(ctx); err == nil {
		ov.TopRules, ov.Blocked = topRules(cfg, counters, 5)
	}

	if a.services != nil {
		if rows, err := a.leases(links); err == nil {
			ov.DHCP.Leases = len(rows)
			ov.RecentLeases = recentLeases(rows, recentLimit)
		}
	}
	if a.fwlog != nil {
		ov.RecentBlocks = recentBlocks(cfg, a.fwlog.Recent(200), recentLimit)
	}
	if cfg != nil && len(cfg.ActiveRadios()) > 0 {
		ov.Wireless = a.wirelessSummary(ctx, cfg)
	}
	units := a.readUnits(ctx, cfg)
	tsLink := a.tailscaleLink()
	ov.Services = a.serviceStates(ctx, cfg, units, tsLink)
	ov.Warnings = a.forReader(r, a.warnings(ctx, cfg, st, ov.Services, ov.Interfaces, units, tsLink))
	writeJSON(w, http.StatusOK, ov)
	return nil
}

// serviceUnits are the units of the daemons Ostiole drives, a templated
// one by the template's own name.
var serviceUnits = []string{services.Unit, services.UnboundUnit, services.PPPoEUnit, services.UPnPUnit,
	services.TailscaleUnit, services.OpenVPNUnit, services.ProxyUnit, services.NTPUnit, services.WirelessUnit}

// readUnits asks systemd about every unit the dashboard and System ›
// Services report on at once: the services' tiles, the PPPoE sessions,
// the network's and the competing services.
func (a *api) readUnits(ctx context.Context, cfg *model.Config) install.UnitStates {
	if a.units == nil {
		return install.UnitStates{}
	}
	names := append(slices.Clone(serviceUnits), install.NetworkdUnit)
	if cfg != nil {
		for _, r := range cfg.ActiveRadios() {
			names = append(names, services.WirelessUnitFor(r.Name))
		}
		for _, n := range openvpnNames(cfg) {
			names = append(names, services.OpenVPNUnitFor(n))
		}
		for _, n := range pppoeNames(cfg) {
			names = append(names, services.PPPoEUnitFor(n))
		}
	}
	return install.ReadUnits(ctx, a.units, append(names, install.CompetitorUnits()...)...)
}

// summarizeLinks merges configured interfaces with what the kernel has.
// Configured interfaces come first, then anything else that is up; the
// loopback is left out.
func summarizeLinks(cfg *model.Config, links []network.Link) []LinkSummary {
	live := make(map[string]network.Link, len(links))
	for _, l := range links {
		live[l.Name] = l
	}
	out := []LinkSummary{}
	seen := map[string]bool{}
	var hostSide map[string]bool
	if cfg != nil {
		hostSide = cfg.HostSideLinks()
		for _, in := range cfg.Interfaces {
			s := LinkSummary{
				Name:        in.Name,
				Zone:        in.Zone,
				Description: in.Description,
				Configured:  true,
				Enabled:     in.Enabled,
				MTU:         in.MTU,
				IPv4Mode:    string(in.IPv4.Mode),
				IPv6Mode:    string(in.IPv6.Mode),
				Addresses:   []string{},
			}
			if in.IPv4.Mode == model.AddrStatic && in.IPv4.Address != "" {
				s.StaticAddresses = append(s.StaticAddresses, in.IPv4.Address)
			}
			if in.IPv6.Mode == model.AddrStatic && in.IPv6.Address != "" {
				s.StaticAddresses = append(s.StaticAddresses, in.IPv6.Address)
			}
			if in.VLAN != nil {
				s.VLANID = int(in.VLAN.ID)
			}
			if z, ok := cfg.Zone(in.Zone); ok {
				s.External = z.External
			}
			s.HostSide = hostSide[in.Name]
			l, present := live[in.Name]
			out = append(out, withLive(s, l, present))
			seen[in.Name] = true
		}
	}
	for _, l := range links {
		if seen[l.Name] || l.Kind == "loopback" {
			continue
		}
		out = append(out, withLive(LinkSummary{Name: l.Name, HostSide: hostSide[l.Name], Addresses: []string{}}, l, true))
	}
	return out
}

// withLive folds kernel state into a summary. present is false when the
// interface is configured but the kernel has no such link.
func withLive(s LinkSummary, l network.Link, present bool) LinkSummary {
	if !present {
		return s
	}
	s.Present = true
	s.Kind = l.Kind
	s.Up = l.Up
	s.Carrier = l.Carrier
	s.MAC = l.MAC
	s.RXBytes, s.TXBytes = l.RXBytes, l.TXBytes
	if l.VLANID != 0 {
		s.VLANID = l.VLANID
	}
	s.Wireless = l.Wireless
	if s.MTU == 0 {
		s.MTU = l.MTU
	}
	if len(l.Addresses) > 0 {
		s.Addresses = l.Addresses
	}
	return s
}

// linkErrors is each link's errors of the last 72 hours, none when this
// daemon counts no traffic.
func (a *api) linkErrors() map[string]traffic.Errors {
	if a.traffic == nil {
		return nil
	}
	return a.traffic.LinkErrors()
}

// withErrors puts each link's errors of the last 72 hours in its summary.
func withErrors(links []LinkSummary, errs map[string]traffic.Errors) {
	for i := range links {
		e := errs[links[i].Name]
		links[i].RXErrors, links[i].TXErrors = e.RX, e.TX
	}
}

// topRules pairs configured rules with their counters, busiest first, and
// sums the packets that fell through to a default drop or refusal.
func topRules(cfg *model.Config, counters nft.Counters, limit int) ([]RuleCounter, nft.Counter) {
	var blocked nft.Counter
	for key, c := range counters {
		_, comment, ok := strings.Cut(key, "/")
		if ok && (comment == "zone-default" || comment == "default-drop" || strings.HasPrefix(comment, "default-drop:")) {
			blocked.Packets += c.Packets
			blocked.Bytes += c.Bytes
		}
	}
	out := []RuleCounter{}
	if cfg == nil {
		return out, blocked
	}
	for _, rule := range cfg.Rules {
		c := counters[rule.ID]
		out = append(out, RuleCounter{
			ID:          rule.ID,
			Description: rule.Description,
			Zone:        rule.Zone,
			Action:      string(rule.Action),
			Enabled:     rule.Enabled,
			Packets:     c.Packets,
			Bytes:       c.Bytes,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Packets > out[j].Packets })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, blocked
}

// recentBlocks picks the refused packets out of the log: everything the
// firewall dropped or rejected. Entries arrive newest first and are kept
// that way.
func recentBlocks(cfg *model.Config, entries []fwlog.Entry, limit int) []fwlog.Entry {
	actions := ruleActions(cfg)
	out := []fwlog.Entry{}
	for _, e := range entries {
		if len(out) == limit {
			break
		}
		e = withAction(e, actions)
		switch e.Action {
		case string(model.ActionDrop), string(model.ActionReject):
		case "":
			// Nothing filled it in. The zone and chain tails are refusals
			// whatever the configuration says; a rule with no action left to
			// read is not worth calling one.
			if e.Kind == "rule" || e.Kind == "other" {
				continue
			}
		default:
			continue
		}
		out = append(out, e)
	}
	return out
}

// wirelessSummary lists the networks the active radios carry and who is
// on each. Without hostapd the clients are simply nobody.
func (a *api) wirelessSummary(ctx context.Context, cfg *model.Config) *WirelessSummary {
	out := &WirelessSummary{Networks: []wirelessLiveNet{}, Clients: a.readWirelessClients(ctx, cfg)}
	perIface := map[string]int{}
	for _, c := range out.Clients {
		perIface[c.Interface]++
	}
	for _, r := range cfg.ActiveRadios() {
		for _, in := range cfg.NetworksOn(r.Name) {
			out.Networks = append(out.Networks, wirelessLiveNet{
				Interface: in.Name, SSID: in.Wireless.SSID, Clients: perIface[in.Name],
			})
		}
	}
	return out
}

func summarizeServices(cfg *model.Config) (DHCPSummary, DNSSummary) {
	d := DHCPSummary{
		Enabled: cfg.Services.DHCP.Enabled,
		Static:  len(cfg.Services.DHCP.StaticLeases),
	}
	for _, sc := range cfg.ActiveDHCP() {
		d.Servers++
		d.Capacity += poolSize(sc.RangeStart, sc.RangeEnd)
	}
	dns := cfg.Services.DNS
	n := DNSSummary{
		Enabled:   dns.Enabled,
		Domain:    dns.Domain,
		Resolver:  dns.Resolver,
		Overrides: len(dns.HostOverrides),
	}
	// Each mode keeps the other's servers in case it is switched back, so
	// only the ones in use are named.
	switch dns.Resolver {
	case model.ResolverTLS:
		for _, u := range dns.TLSUpstreams {
			if !slices.Contains(n.Upstreams, u.Hostname) {
				n.Upstreams = append(n.Upstreams, u.Hostname)
			}
		}
	case model.ResolverRecursive:
	default:
		n.Resolver = model.ResolverForward
		n.Upstreams = cfg.DNSForwarders()
	}
	return d, n
}

// poolSize counts the addresses in an IPv4 range, 0 if it cannot tell.
func poolSize(start, end string) int {
	from, err1 := netip.ParseAddr(start)
	to, err2 := netip.ParseAddr(end)
	if err1 != nil || err2 != nil || !from.Is4() || !to.Is4() || to.Less(from) {
		return 0
	}
	f, t := from.As4(), to.As4()
	n := int64(uint32(t[0])<<24|uint32(t[1])<<16|uint32(t[2])<<8|uint32(t[3])) -
		int64(uint32(f[0])<<24|uint32(f[1])<<16|uint32(f[2])<<8|uint32(f[3])) + 1
	if n < 0 || n > 1<<20 {
		return 0
	}
	return int(n)
}

// serviceStates reports the units Ostiole drives, from what readUnits
// said about them. Without a systemctl the states stay unknown, which is
// what a non-root dev run sees.
func (a *api) serviceStates(ctx context.Context, cfg *model.Config, units install.UnitStates, tsLink tailscale.Link) []ServiceState {
	wantServices := cfg != nil && services.Enabled(cfg)
	dnsmasq := ServiceState{Name: "DHCP and DNS", Unit: services.Unit, State: stateUnknown, Want: wantServices}
	if a.services != nil {
		fillTile(&dnsmasq, units, services.Unit, "dnsmasq is not on this router. Run `ostiole repair` as root.")
	}

	resolver := ServiceState{
		Name:  "Validating resolver",
		Unit:  services.UnboundUnit,
		State: stateUnknown,
		Want:  cfg != nil && services.ResolverEnabled(cfg),
	}
	if a.resolver != nil {
		fillTile(&resolver, units, services.UnboundUnit, "unbound is not on this router. Run `ostiole repair` as root.")
	}

	upnp := ServiceState{
		Name:  "UPnP",
		Unit:  services.UPnPUnit,
		State: stateUnknown,
		Want:  cfg != nil && nft.UPnPEnabled(cfg),
	}
	if a.upnp != nil {
		fillTile(&upnp, units, services.UPnPUnit, "miniupnpd is not on this router. Run `ostiole repair` as root.")
	}

	// The tile only appears once a router has a tailnet interface: nobody
	// else is owed a line about a daemon they never asked for.
	tsWant, tsConfigured := false, false
	if cfg != nil {
		in, ok := cfg.TailscaleInterface()
		tsConfigured, tsWant = ok, ok && in.Enabled
	}
	ts := ServiceState{
		Name:  "Tailscale",
		Unit:  services.TailscaleUnit,
		State: stateUnknown,
		Want:  tsWant,
	}
	if a.tailscale != nil {
		fillTile(&ts, units, services.TailscaleUnit, "")
		if ts.State == stateMissing && tsConfigured {
			ts.Detail = tailscalePackageNote(a.tsPackage.Status(ctx))
		} else if ts.State == stateActive {
			ts.Trouble, ts.Detail = tailscaleLinkTile(tsLink)
		}
	}

	// The proxy's tile appears once it has been switched on, whether or
	// not it has a site yet: an operator setting it up wants to see it.
	proxyWant := cfg != nil && cfg.Services.Proxy.Enabled
	proxy := ServiceState{
		Name:  "Reverse proxy",
		Unit:  services.ProxyUnit,
		State: stateUnknown,
		Want:  cfg != nil && cfg.ProxyEnabled(),
	}
	if a.proxy != nil {
		fillTile(&proxy, units, services.ProxyUnit, "The proxy is not on this router. Run `ostiole repair --proxy` as root.")
	}

	// The time service is always wanted once its unit is there. Until
	// then the distribution keeps the clock, which is no failure, so the
	// tile says what to do without a warning.
	clock := ServiceState{Name: "NTP", Unit: services.NTPUnit, State: stateUnknown}
	if a.ntp != nil {
		fillTile(&clock, units, services.NTPUnit, "chronyd is not set up on this router, so the distribution keeps the clock. Run `ostiole repair` as root.")
		switch clock.State {
		case stateActive:
			clock.Want = true
		case stateInactive:
			if a.ntp.Skipped(ctx) {
				clock.Detail = "The host keeps this router's clock."
			} else {
				clock.Want = true
			}
		}
	}

	// One tile per radio that is meant to be transmitting: each is an
	// instance of the templated unit, and they fail apart.
	var radios []ServiceState
	if cfg != nil {
		for _, r := range cfg.ActiveRadios() {
			tile := ServiceState{
				Name:  "Wireless " + r.Name,
				Unit:  services.WirelessUnitFor(r.Name),
				State: stateUnknown,
				Want:  true,
			}
			if a.wireless != nil {
				fillTile(&tile, units, services.WirelessUnit, "hostapd is not on this router. Run `ostiole repair --wireless` as root.")
				// hostapd's own messages reach the journal at the default
				// priority, which the level cap drops below info, so a
				// radio that will not start is silent.
				if tile.State == stateInactive && !cfg.System.Logging.Records() {
					tile.Detail = "Why it stopped is journaled only at the info log level."
				}
			}
			radios = append(radios, tile)
		}
	}

	// One tile per configured tunnel, an instance of the templated unit
	// each; a router with none is owed no line about OpenVPN.
	var tunnels []ServiceState
	if cfg != nil {
		for _, n := range openvpnNames(cfg) {
			in, _ := cfg.Interface(n)
			tile := ServiceState{
				Name:  "OpenVPN " + n,
				Unit:  services.OpenVPNUnitFor(n),
				State: stateUnknown,
				Want:  in.Enabled,
			}
			fillTile(&tile, units, services.OpenVPNUnit, "OpenVPN is not on this router. Run `ostiole repair --openvpn` as root.")
			tunnels = append(tunnels, tile)
		}
	}

	netd := ServiceState{
		Name:  "Network",
		Unit:  install.NetworkdUnit,
		State: stateUnknown,
		Want:  cfg != nil && len(cfg.Interfaces) > 0,
	}
	if a.units != nil {
		netd.State = unitState(units.Active(install.NetworkdUnit))
	}
	if netd.State != stateActive {
		if a.units != nil && install.RevertInFlight(ctx, a.units) {
			netd.Detail = "A network handover is being undone or waits to be confirmed. Details under System › Operating System, or run `ostiole host`."
		} else {
			netd.Detail = "Run `ostiole takeover --network` to hand networking to Ostiole."
		}
	}

	// The log listener needs root; on a dev run its absence is expected,
	// so it is reported but never warned about.
	logs := ServiceState{Name: "Firewall log", State: stateInactive}
	if a.fwlog != nil {
		logs.State = stateActive
	} else {
		logs.Detail = "The daemon must run as root to read nflog."
	}
	states := []ServiceState{dnsmasq}
	if resolver.Want || resolver.State == stateActive {
		states = append(states, resolver)
	}
	if upnp.Want || upnp.State == stateActive {
		states = append(states, upnp)
	}
	if tsConfigured {
		states = append(states, ts)
	}
	states = append(states, tunnels...)
	if proxyWant || proxy.State == stateActive {
		states = append(states, proxy)
	}
	if a.ntp != nil {
		states = append(states, clock)
	}
	states = append(states, radios...)
	return append(states, netd, logs)
}

// fillTile sets a service's tile from what systemd said: missing, with
// what to run, when the unit has no file (a template's, for an instance),
// active while it runs or reloads, inactive otherwise.
func fillTile(s *ServiceState, units install.UnitStates, file, missing string) {
	_, ok := units.File(file)
	switch {
	case !units.Read():
		s.State = stateUnknown
	case !ok:
		s.State, s.Detail = stateMissing, missing
	case units.Running(s.Unit):
		s.State = stateActive
	default:
		s.State = stateInactive
	}
}

// unitState maps what is-active said onto our vocabulary.
func unitState(s string) string {
	switch s {
	case stateActive, "activating":
		return stateActive
	case "":
		return stateUnknown
	case "inactive", "failed", "deactivating":
		return stateInactive
	default:
		return s
	}
}

// warnNoSecondStep is the kind of the warning that an administrator signs in
// to a web UI open to the internet with a password alone.
const warnNoSecondStep = "management-public-no-mfa"

// publicWithoutSecondStep names the administrators with neither an
// authenticator app nor a passkey when any address on the internet can reach
// the web UI's sign-in: an external zone with an interface has anti-lockout
// on and no list of sources, and the web port is one it opens.
func (a *api) publicWithoutSecondStep(cfg *model.Config) []string {
	if a.auth == nil || cfg.System.Management.WebPort == 0 {
		return nil
	}
	open := slices.ContainsFunc(cfg.Zones, func(z model.Zone) bool {
		return z.External && z.AntiLockout.Enabled && len(z.AntiLockout.Sources) == 0 && len(cfg.ZoneInterfaces(z.Name)) > 0
	})
	if !open {
		return nil
	}
	return a.adminsWithoutSecondStep()
}

// adminsWithoutSecondStep names the administrator accounts that sign in with
// a password alone.
func (a *api) adminsWithoutSecondStep() []string {
	var out []string
	for _, name := range a.auth.Usernames() {
		if a.auth.Role(name) == auth.RoleAdmin && !a.auth.HasMFA(name) {
			out = append(out, name)
		}
	}
	return out
}

// secondStepDetail says who has no second step. The reader is the account
// reading it, whom it addresses as "you"; empty for a reader it does not
// know, as in a notice.
func secondStepDetail(missing []string, reader string) string {
	const lack = " have no authenticator app or passkey."
	switch n := len(missing); {
	case reader != "" && slices.Contains(missing, reader) && n == 1:
		return "You have no authenticator app or passkey. Add one under Account."
	case reader != "" && slices.Contains(missing, reader) && n == 2:
		return "You and 1 other administrator" + lack + " Add yours under Account."
	case reader != "" && slices.Contains(missing, reader):
		return fmt.Sprintf("You and %d other administrators", n-1) + lack + " Add yours under Account."
	case n == 1:
		return "An administrator has no authenticator app or passkey. They can add one under Account."
	default:
		return fmt.Sprintf("%d administrators", n) + lack + " They can add one under Account."
	}
}

// forReader fits the warnings to who reads them. The one about accounts
// without a second step is for administrators only, since it tells of how an
// administrator's account opens, and it speaks to the reader when theirs is
// one of them. An operator's or a viewer's overview does not carry it.
func (a *api) forReader(r *http.Request, ws []Warning) []Warning {
	i := slices.IndexFunc(ws, func(w Warning) bool { return w.Kind == warnNoSecondStep })
	if i < 0 {
		return ws
	}
	p, ok := a.caller(r)
	if !ok || !p.Role.Allows(auth.RoleAdmin) {
		return slices.Delete(ws, i, i+1)
	}
	// The last account may have enrolled since the warning was built.
	missing := a.adminsWithoutSecondStep()
	if len(missing) == 0 {
		return slices.Delete(ws, i, i+1)
	}
	reader := p.Name
	if p.Token {
		reader = p.Owner
	}
	ws[i].Detail = secondStepDetail(missing, reader)
	return ws
}

// warnings collects everything the admin should look at: rulesets and
// services that compete with Ostiole, interfaces that went missing, and
// services the configuration asks for but the router is not running.
func (a *api) warnings(ctx context.Context, cfg *model.Config, st engine.Status, svcs []ServiceState, links []LinkSummary, units install.UnitStates, tsLink tailscale.Link) []Warning {
	out := []Warning{}
	if st.Configured && !st.TableLoaded {
		out = append(out, Warning{
			Kind: "table-missing", Level: "warn",
			Title:  "The firewall ruleset is not loaded",
			Detail: "A configuration exists but table inet ostiole is not in the kernel. Apply the configuration or run `ostiole load`.",
		})
	}
	if f := st.Fallback; f != nil {
		out = append(out, Warning{
			Kind: "fallback-ruleset", Level: "warn",
			Title:  "The firewall runs its fallback ruleset",
			Detail: "The saved ruleset did not load: " + f.Reason + ". Only the web UI and SSH are reachable and nothing is forwarded until the next apply.",
		})
	}
	if r := st.Recovered; r != nil {
		out = append(out, Warning{
			Kind: "apply-undone", Level: "warn", Key: r.Since.Format(time.RFC3339),
			Title:  "An unconfirmed apply was undone",
			Detail: "The apply from " + r.Since.Local().Format("2006-01-02 15:04") + " was not confirmed and saved, so it was undone.",
		})
	}
	if u := st.Unrecovered; u != nil {
		out = append(out, Warning{
			Kind: "apply-undo-failed", Level: "warn", Key: u.ID,
			Title:  "An unconfirmed apply could not be undone",
			Detail: "The apply from " + u.Since.Local().Format("2006-01-02 15:04") + " was never confirmed, and putting the configuration before it back failed: " + u.Error + ". The router may still run it. Ostiole tries again.",
		})
	}
	if u := st.Unapplied; u != nil && st.Pending == nil {
		idle := a.engine == nil
		if !idle {
			g := a.engine.Glance()
			idle = !g.Busy && g.Idle == engine.IdleRan
		}
		if idle {
			how := "changed by hand"
			if u.Reason == "init" {
				how = "written by init"
			}
			key := u.Reason + ":" + u.Time.UTC().Format(time.RFC3339Nano)
			detail := "The saved configuration was " + how + " and has not been applied. No confirmed copy exists, so the router follows the saved configuration until you run ostiole apply."
			if u.HasConfirmed {
				detail = "The saved configuration was " + how + " and has not been applied. The router keeps running the last confirmed configuration, even across a restart, until you run ostiole apply."
			} else {
				key += ":nocopy"
			}
			out = append(out, Warning{
				Kind:   "config-unapplied",
				Level:  "warn",
				Key:    key,
				Title:  "The saved configuration has not been applied",
				Detail: detail,
			})
		}
	}
	if a.readBackSkipped {
		out = append(out, Warning{
			Kind: "logs", Level: "warn", Key: "logs-skipped",
			Title:  "The logs were not read back",
			Detail: "The last start did not finish reading the logs back from their files. What the files hold stays off the pages until the next restart.",
		})
	}
	if st.SSH != "" {
		out = append(out, Warning{
			Kind: "ssh-settings", Level: "warn",
			Title:  "SSH does not follow the configuration",
			Detail: st.SSH + ".",
		})
	}
	if st.Sysctl != "" {
		out = append(out, Warning{
			Kind: "kernel-settings", Level: "warn",
			Title:  "Kernel settings could not be written",
			Detail: "The kernel refused " + st.Sysctl + ". The next apply, restart or hourly check tries again.",
		})
	}
	if a.tables != nil {
		if tables, err := a.tables.ListTables(ctx); err == nil {
			var foreign []string
			for _, t := range tables {
				if t != nft.Table {
					foreign = append(foreign, t)
				}
			}
			if len(foreign) > 0 {
				out = append(out, Warning{
					Kind: "foreign-tables", Level: "warn",
					Title: "Other nftables rulesets are loaded",
					Detail: "Ostiole only manages " + nft.Table + ". These tables filter traffic too: " + strings.Join(foreign, ", ") +
						". Details under Diagnostics › Ruleset.",
				})
			}
		}
	}
	if a.host.Backend != "none" && (a.host.FSRoot != "" || a.host.Backend != "") {
		if units, err := network.InspectForeignUnits(a.host.FSRoot); err == nil {
			if w, ok := foreignNetworkUnitWarning(units); ok {
				out = append(out, w)
			}
		}
	}
	var names []string
	for _, c := range install.CompetitorsIn(units) {
		if c.Conflicts() {
			names = append(names, c.Name+" ("+c.Active+", "+c.Enabled+")")
		}
	}
	if len(names) > 0 {
		out = append(out, Warning{
			Kind: "conflicting-services", Level: "warn",
			Title:  "Conflicting services are running",
			Detail: "Run `ostiole takeover` to disable them: " + strings.Join(names, ", ") + ".",
		})
	}
	if w, ok := a.clockWarning(ctx, units.Active(services.NTPUnit) == stateActive); ok {
		out = append(out, w)
	}
	var tsPackage tspkg.Status
	if a.tailscaleInPlay(cfg) {
		tsPackage = a.tsPackage.Status(ctx)
		out = append(out, tailscalePackageWarnings(tsPackage)...)
	}
	if w, ok := tailscaleLinkWarning(tsLink, time.Now()); ok {
		out = append(out, w)
	}
	for _, s := range svcs {
		if s.Want && s.State != stateActive && s.State != stateUnknown {
			if s.Unit == services.TailscaleUnit && !tailscaleDaemonExpected(tsPackage) {
				continue
			}
			detail := s.Detail
			if s.Unit != "" {
				detail = strings.TrimSpace(s.Unit + " is " + s.State + ". " + detail)
			}
			out = append(out, Warning{
				Kind: "service-down", Level: "warn",
				Title:  s.Name + " is not running",
				Detail: detail,
			})
		}
	}
	var missing []string
	for _, l := range links {
		if !l.Configured || !l.Enabled || l.Present {
			continue
		}
		// tailscaled, OpenVPN and hostapd create their own interfaces, so a
		// missing one means the daemon is not running or not connected,
		// which its tile and its page already say.
		if in, ok := cfg.Interface(l.Name); ok && (in.Kind() == model.KindTailscale || in.Kind() == model.KindOpenVPN || in.Kind() == model.KindWireless) {
			continue
		}
		missing = append(missing, l.Name)
	}
	if len(missing) > 0 {
		out = append(out, Warning{
			Kind: "interface-missing", Level: "warn",
			Title:  "Configured interfaces are missing",
			Detail: "The kernel has no " + strings.Join(missing, ", ") + ". Check the cabling or the interface names.",
		})
	}
	if cfg != nil {
		// Not an error: the pool waits for the interface to come back, and
		// the page it is configured on is not the page anyone watches. Say
		// it here so "no addresses on the guest network" is one read away.
		if idle := cfg.IdleDHCP(); len(idle) > 0 {
			out = append(out, Warning{
				Kind: "dhcp-interface-off", Level: "info",
				Title:  "DHCP is configured on interfaces that are off",
				Detail: "Nothing is handed out on " + strings.Join(idle, ", ") + " until the interface is enabled.",
			})
		}
		// Info, since nothing breaks. Once such a peer leaves, the router
		// shakes hands with the address it last called from every few
		// seconds, for as long as it stays away.
		if peers := cfg.KeepaliveWithoutEndpoint(); len(peers) > 0 {
			out = append(out, Warning{
				Kind: "keepalive-no-endpoint", Level: "info",
				Title: "Keepalive is set on peers that call in",
				Detail: "Once a peer that calls in leaves, the router keeps sending handshakes to its last address. " +
					"Set Keepalive to 0 on " + strings.Join(peers, ", ") + " under VPN › WireGuard › Peers.",
			})
		}
		if missing := a.publicWithoutSecondStep(cfg); len(missing) > 0 {
			out = append(out, Warning{
				Kind: warnNoSecondStep, Level: "warn",
				Title:  "The web UI answers on the internet without a second step",
				Detail: secondStepDetail(missing, ""),
			})
		}
		if alias, ok := exemptClientsOutside(cfg); ok {
			out = append(out, Warning{
				Kind: "enforce-exempt-outside", Level: "warn",
				Title: "DNS enforcement exempts no client",
				Detail: "Alias " + alias + " holds no address inside your networks. Except these clients matches the client's own " +
					"address; to let a destination through, use Except these destinations.",
			})
		}
		if blocked := cfg.AntiLockoutPrivateBlocked(); len(blocked) > 0 {
			out = append(out, Warning{
				Kind: "anti-lockout-block-private", Level: "warn",
				Title: "Private sources are blocked before anti-lockout",
				Detail: "Blocking private sources runs ahead of anti-lockout on " + strings.Join(blocked, ", ") +
					", so management from a private upstream will be dropped. Details under Interfaces.",
			})
		}
	}
	// An alias with nothing in it changes what the rules that use it do.
	// One never fetched holds them all back: "drop unless home country"
	// drops nothing until the list is in. One known to be empty turns them
	// inside out: "drop these networks" drops nothing, and "drop unless"
	// drops everything.
	if cfg != nil {
		var statuses, inForce []feeds.Status
		if a.feedCache != nil {
			statuses = a.feedCache.Statuses(cfg)
			inForce = heldCounts(statuses, a.feedCache.For(cfg))
		}
		for _, e := range emptyRuleAliases(cfg, inForce) {
			out = append(out, Warning{Kind: "alias-empty", Level: "warn", Key: e.alias, Title: e.title(), Detail: e.detail()})
		}
		out = append(out, notLoadedWarnings(statuses)...)
	}
	for _, g := range a.gatewayStatuses() {
		if g.Unknown || g.Online || g.NeverAnswered {
			continue
		}
		target := g.Monitor
		if target == "" {
			target = g.ExitNode
		}
		detail := fmt.Sprintf("%s on %s stopped answering", target, g.Interface)
		if g.LastError != "" {
			detail += " (" + g.LastError + ")"
		}
		out = append(out, Warning{
			Kind: "gateway-down", Level: "warn",
			Title:  "Gateway " + g.Name + " is down",
			Detail: detail + failsOverTo(cfg, g),
		})
	}
	for _, g := range a.gatewayStatuses() {
		if len(g.Slow) > 0 {
			var parts []string
			for _, o := range g.Slow {
				parts = append(parts, fmt.Sprintf("%s took %.0f ms on average over %s, above %d ms.",
					o.Family, o.LatencyMS, lastSpan(o.Span), o.Limit))
			}
			out = append(out, Warning{
				Kind: "gateway-slow", Level: "warn",
				Title: "Gateway " + g.Name + " is slow", Detail: strings.Join(parts, " "),
			})
		}
		if len(g.Lossy) > 0 {
			var parts []string
			for _, o := range g.Lossy {
				parts = append(parts, fmt.Sprintf("%s lost %.0f%% of its probes over %s, above %d%%.",
					o.Family, o.LossPercent, lastSpan(o.Span), o.Limit))
			}
			out = append(out, Warning{
				Kind: "gateway-lossy", Level: "warn",
				Title: "Gateway " + g.Name + " is losing packets", Detail: strings.Join(parts, " "),
			})
		}
	}
	if routes(cfg) && !forwardingOn() {
		out = append(out, Warning{
			Kind: "forwarding-off", Level: "warn",
			Title:  "IP forwarding is off",
			Detail: "This router has interfaces in more than one zone but the kernel will not route between them.",
		})
	}
	if cfg != nil && a.shaping != nil && len(cfg.ShapedInterfaces()) > 0 {
		if pkg, missing := a.shaping.Missing(); missing {
			out = append(out, Warning{
				Kind: "tc-missing", Level: "warn",
				Title: "Traffic shaping is not running",
				Detail: "Interfaces have line speeds set, but the tc command is not installed, so nothing is holding the queue here. " +
					"Install the " + pkg + " package.",
			})
		}
	}
	// A drive that says it is failing is the one warning here that is
	// about the box rather than the network, and the one nobody sees in
	// time unless it is put in front of them.
	if a.driveHealth != nil {
		for _, h := range a.driveHealth.Failing() {
			drive := h.Model
			if drive == "" {
				drive = "The drive"
			}
			out = append(out, Warning{
				Kind: "drive-failing", Level: "warn",
				Title: "Drive " + h.Name + " reports it is failing",
				Detail: drive + " failed its own health check at " + h.Checked.Format("15:04") +
					". Back up the configuration now and replace the drive. Details under Diagnostics › Drives.",
			})
		}
	}
	out = append(out, a.discoveryWarnings()...)
	// A backup that is not reaching the bucket is only discovered when it
	// is needed, which is the worst moment to discover it.
	if cfg != nil && cfg.Backup.Remote.Enabled && a.crons != nil {
		for _, st := range a.crons.Statuses() {
			if st.ID != model.CronIDRemoteBackup || st.LastError == "" {
				continue
			}
			detail := st.LastError
			if st.LastRun != nil {
				detail += " at " + st.LastRun.In(cfg.System.Location()).Format("15:04")
			}
			out = append(out, Warning{
				Kind: "remote-backup-failed", Level: "warn",
				Title:  "Remote backup did not complete",
				Detail: detail + ". Details under System › Configuration › Remote backup.",
			})
		}
	}
	if w, ok := a.remoteExpiryWarning(cfg); ok {
		out = append(out, w)
	}
	// A certificate that stopped renewing is only noticed when a browser
	// or a service refuses it, by which time it is too late to be calm
	// about. One that is simply getting on is not worth a line.
	for _, c := range a.certificateStatus() {
		soon := c.ExpiresSoon && (c.LastError != "" || c.Serving)
		if cfg == nil || !c.Issued || (!c.Expired && !soon) {
			continue
		}
		title := "Certificate " + c.ID + " expires " + c.NotAfter.In(cfg.System.Location()).Format("2 January")
		if c.Expired {
			title = "Certificate " + c.ID + " has expired"
		}
		detail := c.LastError
		if detail == "" {
			detail = "Nothing has renewed it."
		}
		out = append(out, Warning{
			Kind: "certificate", Level: "warn", Key: c.ID,
			Title:  title,
			Detail: detail + " Details under System › Certificates › Certificates.",
		})
	}
	// Renaming or renumbering the router leaves the built-in certificate
	// naming what it was, and a browser that reaches it by a new name only
	// shows an error.
	if w, ok := a.certificateNamesWarning(cfg); ok {
		out = append(out, w)
	}
	// A record that cannot be written leaves its name on an address the
	// router may no longer have.
	if a.ddns != nil {
		for _, st := range a.ddns.Status() {
			if st.State != ddns.StateFailed {
				continue
			}
			out = append(out, Warning{
				Kind: "ddns", Level: "warn", Key: st.ID + " " + string(st.Type),
				Title:  "Dynamic DNS record " + st.Name + " (" + string(st.Type) + ") is not updating",
				Detail: st.Error + ". Details under Services › Dynamic DNS.",
			})
		}
	}
	// Full, the logs kept in memory could crowd out what the router runs.
	// Each is sized on its own page, so the warning names them all.
	if cfg != nil {
		out = append(out, logsMemoryWarnings(cfg, a.budget())...)
	}
	out = append(out, a.logFileWarnings(cfg)...)
	// A CA checks an http-01 certificate from several places at once, so a
	// port 80 open to one country fails the renewal. A warning, not a
	// refusal: the sources may be wide enough.
	if cfg != nil && cfg.ChallengesLimited() {
		out = append(out, Warning{
			Kind: "challenges-limited", Level: "warn",
			Title: "Certificate checks may not reach the proxy",
			Detail: "Every access rule that lets HTTP in from outside names its sources, and a CA checks " +
				"http-01 certificates from several places, so a renewal can fail. Details under Services › Reverse proxy › Settings.",
		})
	}
	// A notice that did not arrive is only missed by somebody waiting for
	// it, so the page they do look at says so.
	if a.notifier != nil && cfg != nil && cfg.Notifications.Enabled {
		if failing := a.notifier.Failing(cfg.Notifications); len(failing) > 0 {
			var failed []string
			for _, target := range []string{notify.TargetEmail, notify.TargetWebhook} {
				if err, ok := failing[target]; ok {
					failed = append(failed, targetName[target]+": "+err)
				}
			}
			out = append(out, Warning{
				Kind: kindNotifyFailed, Level: "warn",
				Title:  "Notifications are not getting through",
				Detail: strings.Join(failed, ". ") + ". Details under System › Notifications.",
			})
		}
	}
	// An update the restart script put back happened with nobody watching
	// when the cron ran it, and the release it wanted is still out there.
	if a.updater != nil {
		if rb, ok := a.updater.RolledBack(); ok {
			at := rb.At
			if cfg != nil {
				at = at.In(cfg.System.Location())
			}
			out = append(out, Warning{
				Kind: "update-rolled-back", Level: "warn",
				Title: "The update to " + rb.Release() + " was rolled back",
				Detail: "It did not answer after the restart at " + at.Format("2 January 15:04") +
					", so " + a.updater.Current + " was put back. Its log is under Diagnostics › Logs.",
			})
		}
	}
	if w, ok := a.rebootWarning(cfg); ok {
		out = append(out, w)
	}
	if w, ok := a.packageSecurityWarning(cfg, time.Now()); ok {
		out = append(out, w)
	}
	if w, ok := a.releaseSecurityWarning(cfg, time.Now()); ok {
		out = append(out, w)
	}
	// Installing refuses on an old kernel, but a router can be booted onto one
	// afterwards. Say so and keep filtering: a firewall that stops working
	// because of its kernel version is worse than an unsupported one.
	if v, err := kernel.Current(); err == nil && !v.Supported() {
		out = append(out, Warning{
			Kind: "kernel-unsupported", Level: "warn",
			Title: "This kernel is older than Ostiole supports",
			Detail: "Linux " + v.String() + " is running; Ostiole is tested on " + kernel.Minimum.String() +
				" and newer. Boot a newer kernel when you can.",
		})
	}
	return out
}

// memory is the router's memory in bytes, 0 when it cannot say.
func (a *api) memory() uint64 {
	if a.memTotal != nil {
		return a.memTotal()
	}
	if a.sysstat == nil {
		return 0
	}
	return a.sysstat.MemTotal()
}

type emptyAlias struct {
	alias string
	// written is an alias with no URL to fetch from, so nothing will fill it.
	written bool
	// unknown is a fetched alias whose list for its sources now was never
	// fetched; beside is set when it has addresses written beside its URLs.
	unknown, beside bool
	ports           bool
	rules           []string
	// access is the lines of the proxy's access list that use it.
	access []string
}

// users names what uses the alias, as the start of a sentence: "Rule a
// uses it", "Rules a, b and access rule c use it".
func (e emptyAlias) users() string {
	var parts []string
	for _, u := range []struct {
		noun string
		ids  []string
	}{{"rule", e.rules}, {"access rule", e.access}} {
		switch len(u.ids) {
		case 0:
		case 1:
			parts = append(parts, u.noun+" "+u.ids[0])
		default:
			parts = append(parts, u.noun+"s "+strings.Join(u.ids, ", "))
		}
	}
	s := strings.Join(parts, " and ")
	s = strings.ToUpper(s[:1]) + s[1:]
	if len(e.rules)+len(e.access) > 1 {
		return s + " use it"
	}
	return s + " uses it"
}

// title and detail are the alias-empty warning's text.
func (e emptyAlias) title() string {
	if e.written || !e.unknown {
		return "Alias " + e.alias + " has no entries"
	}
	return "Alias " + e.alias + " has no entries yet"
}

func (e emptyAlias) detail() string {
	what, every := "addresses", "every address"
	if e.ports {
		what, every = "ports", "every port"
	}
	var s string
	switch {
	case e.unknown && e.beside:
		s = "Until it is fetched, a rule that names it matches only the " + what + " written beside the URL, and one that inverts it matches nothing."
	case e.unknown:
		s = "Until it is fetched, a rule that names it matches nothing, inverted or not."
	default:
		s = "A rule that matches " + what + " in it matches none, and one that matches " + what + " not in it matches " + every + "."
	}
	if e.unknown && !e.ports {
		s += " A rule that routes addresses not in it through a gateway routes every address."
	}
	return e.users() + ". " + s + " Details under Firewall › Aliases."
}

// heldCounts sets each known list's count to what a render puts in its
// sets. A status counts the whole saved list, which a list cut back to the
// sources its alias still names may hold none of.
func heldCounts(statuses []feeds.Status, lists map[string][]string) []feeds.Status {
	out := slices.Clone(statuses)
	for i, s := range out {
		if s.Known {
			out[i].Entries = len(lists[s.Alias])
		}
	}
	return out
}

// notLoadedWarnings names each list a push could not load into the
// firewall, or that the firewall was found without.
func notLoadedWarnings(statuses []feeds.Status) []Warning {
	var out []Warning
	for _, f := range statuses {
		if f.LoadError == "" && !f.NotLoaded {
			continue
		}
		why := ""
		if f.LoadError != "" {
			why = ": " + f.LoadError
		}
		count := formatThousands(f.Entries) + " entries"
		w := Warning{Kind: "alias-not-loaded", Level: "warn", Key: f.Alias}
		switch {
		case f.Alias == feeds.BogonAlias:
			w.Title = "The bogon list could not be updated in the firewall"
			w.Detail = "The firewall could not load the newer list (" + count + ")" + why + ". It keeps the list it had."
		case f.NotLoaded:
			w.Title = "Alias " + f.Alias + " is not in the firewall"
			w.Detail = count + " are fetched, but the firewall could not load them" + why +
				". Until it does, a rule that names it matches nothing, and a rule that routes addresses not in it through a gateway routes every address."
		default:
			w.Title = "Alias " + f.Alias + " could not be updated in the firewall"
			w.Detail = "The firewall could not load the newer list (" + count + ")" + why + ". It keeps the list it had."
		}
		w.Detail += " Details under Firewall › Aliases."
		out = append(out, w)
	}
	return out
}

// formatThousands writes n with commas, as the UI does.
func formatThousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// emptyRuleAliases lists the aliases that hold no entries, fetched or
// written, with the enabled rules and access rules that use them. A
// fetched alias not known for the sources it names now counts whatever
// is written beside its URLs.
func emptyRuleAliases(cfg *model.Config, statuses []feeds.Status) []emptyAlias {
	empty := map[string]bool{}
	unknown := map[string]bool{}
	for _, f := range statuses {
		a, ok := cfg.Alias(f.Alias)
		if !ok {
			continue
		}
		if !f.Known {
			empty[f.Alias], unknown[f.Alias] = true, true
			continue
		}
		// A fetch that came back empty leaves the entries written beside
		// its URLs in the set.
		if !a.Keyed() && len(a.Written()) > 0 {
			continue
		}
		if f.Entries == 0 {
			empty[f.Alias] = true
		}
	}
	written := map[string]bool{}
	for _, a := range cfg.Aliases {
		if !a.Fetched() && len(a.Entries) == 0 {
			empty[a.Name], written[a.Name] = true, true
		}
	}
	users := map[string]*emptyAlias{}
	use := func(alias string) *emptyAlias {
		if users[alias] == nil {
			a, _ := cfg.Alias(alias)
			users[alias] = &emptyAlias{alias: alias, written: written[alias], unknown: unknown[alias],
				beside: unknown[alias] && a != nil && !a.Keyed() && len(a.Written()) > 0, ports: a != nil && a.Type == model.AliasPorts}
		}
		return users[alias]
	}
	for _, r := range cfg.Rules {
		if !r.Enabled {
			continue
		}
		for _, e := range []model.Endpoint{r.Source, r.Destination} {
			for _, name := range []string{e.Alias, e.PortAlias} {
				if !empty[name] {
					continue
				}
				if u := use(name); !slices.Contains(u.rules, r.ID) {
					u.rules = append(u.rules, r.ID)
				}
			}
		}
	}
	if cfg.ProxyEnabled() {
		for _, a := range cfg.Services.Proxy.Access {
			if a.Enabled && empty[a.Source.Alias] {
				u := use(a.Source.Alias)
				u.access = append(u.access, a.ID)
			}
		}
	}
	out := make([]emptyAlias, 0, len(users))
	for _, e := range users {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].alias < out[j].alias })
	return out
}

// exemptClientsOutside names the alias Except these clients uses when no
// address written in it is inside the router's networks.
func exemptClientsOutside(cfg *model.Config) (string, bool) {
	e := cfg.Blocking.Enforce
	enforced := e.BlockDoT || e.DoHAlias != "" || (e.RedirectDNS && cfg.Services.DNS.Enabled)
	if !enforced {
		return "", false
	}
	a, ok := cfg.Alias(e.ExemptClients)
	if !ok {
		return "", false
	}
	nets := cfg.InternalNetworks()
	for _, e := range a.Entries {
		if p, err := model.ParseAddress(e); err == nil && slices.ContainsFunc(nets, p.Overlaps) {
			return "", false
		}
	}
	return a.Name, true
}

func (a *api) gatewayStatuses() []gateway.Status {
	if a.gateways == nil {
		return nil
	}
	return a.gateways.Statuses()
}

// lastSpan says how far back a span of seconds reaches.
func lastSpan(seconds int64) string {
	if n := seconds / 60; n > 1 {
		return fmt.Sprintf("the last %d minutes", n)
	}
	return "the last minute"
}

// routes reports whether the configuration expects traffic to be routed,
// i.e. enabled interfaces live in at least two zones.
func routes(cfg *model.Config) bool {
	if cfg == nil {
		return false
	}
	zones := map[string]bool{}
	for _, in := range cfg.Interfaces {
		if in.Enabled && in.Zone != "" {
			zones[in.Zone] = true
		}
	}
	return len(zones) > 1
}

// foreignNetworkUnitWarning returns a dashboard warning when active or
// shadowed non-Ostiole systemd-networkd units exist on the host.
func foreignNetworkUnitWarning(units []network.ForeignUnit) (Warning, bool) {
	var active, shadowed []string
	for _, u := range units {
		switch u.Severity {
		case "active":
			item := u.Path
			if len(u.Links) > 0 {
				item += " (" + strings.Join(u.Links, ", ") + ")"
			}
			active = append(active, item)
		case "shadowed":
			shadowed = append(shadowed, u.Path)
		}
	}
	if len(active) > 0 {
		return Warning{
			Kind:  "foreign-network-units",
			Level: "warn",
			Title: "Other networkd files match links",
			Detail: "These systemd-networkd files are not managed by Ostiole and can still configure links: " +
				strings.Join(active, ", ") + ". See System › Operating System, which can remove the ones in /etc that no link uses, or turn off the network helper that writes them.",
		}, true
	}
	if len(shadowed) > 0 {
		return Warning{
			Kind:  "foreign-network-units",
			Level: "info",
			Title: "Blocked networkd files are present",
			Detail: "Ostiole blocks these files with " + network.NetworkdCatchAll + ": " +
				strings.Join(shadowed, ", ") + ". Remove them under System › Operating System. A cloud network helper can write them back at boot.",
		}, true
	}
	return Warning{}, false
}

func forwardingOn() bool {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return true // cannot tell; do not cry wolf
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	return err != nil || n != 0
}

// failsOverTo ends a down gateway's warning with where its traffic goes: to
// the next gateway that answers, in each family that has another one.
func failsOverTo(cfg *model.Config, g gateway.Status) string {
	if cfg == nil || g.Tunnel {
		return "."
	}
	gw, ok := cfg.Gateway(g.Name)
	if !ok {
		return "."
	}
	f4, f6 := cfg.GatewayCanFailover(*gw)
	g4, g6 := cfg.DefaultRouteFamilies(*gw)
	switch {
	case !f4 && !f6:
		return "."
	case (!g4 || f4) && (!g6 || f6):
		return ". Traffic uses the next gateway that answers."
	case f4:
		return ". IPv4 traffic uses the next gateway that answers."
	}
	return ". IPv6 traffic uses the next gateway that answers."
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"ostiole/internal/acme"
	"ostiole/internal/arrival"
	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/backup"
	"ostiole/internal/certs"
	"ostiole/internal/chrony"
	"ostiole/internal/ddns"
	"ostiole/internal/dhcplog"
	"ostiole/internal/diag"
	"ostiole/internal/discoverylog"
	"ostiole/internal/dnsblock"
	"ostiole/internal/dnslog"
	"ostiole/internal/engine"
	"ostiole/internal/feeds"
	"ostiole/internal/fwlog"
	"ostiole/internal/gateway"
	"ostiole/internal/host"
	"ostiole/internal/install"
	"ostiole/internal/loganalysis"
	"ostiole/internal/logfile"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/notify"
	"ostiole/internal/peerlog"
	"ostiole/internal/policy"
	"ostiole/internal/report"
	"ostiole/internal/requestlog"
	"ostiole/internal/services"
	"ostiole/internal/smart"
	"ostiole/internal/sshd"
	"ostiole/internal/store"
	"ostiole/internal/sysstat"
	"ostiole/internal/sysupdate"
	"ostiole/internal/tailscale"
	"ostiole/internal/timezone"
	"ostiole/internal/traffic"
	"ostiole/internal/tspkg"
	"ostiole/internal/update"
	"ostiole/internal/waflog"
	"ostiole/internal/wg"
	"ostiole/internal/wirelesslog"
)

const maxBodyBytes = 1 << 20

type api struct {
	engine    *engine.Engine
	auth      *auth.Service
	updater   *update.Manager
	packages  *sysupdate.Manager
	services  *services.Dnsmasq
	resolver  *services.Unbound
	pppoe     *services.PPPoE
	upnp      *services.UPnP
	tailscale *services.Tailscale
	tsClient  *tailscale.Client
	tsWatch   TailscaleWatcher
	tsPackage *tspkg.Runner
	// tsLogin keeps at most one Tailscale login or relogin in flight and holds
	// the link it returned until it ends.
	tsLogin struct {
		mu      sync.Mutex
		busy    bool
		authURL string
	}
	// ovpn reads the OpenVPN tunnels; nil reads this router's.
	ovpn openvpnReader
	// secureBootSkipped reports the kernel's data channel left out for
	// Secure Boot; nil looks.
	secureBootSkipped func() bool
	wireless          *services.Wireless
	// wgDevice reads a WireGuard device; nil asks the kernel.
	wgDevice wg.Device
	proxy    *services.Proxy
	ntp      *services.NTP
	chrony   *chrony.Client
	// journal reads the system journal; nil uses diag.Journal, which is
	// what a router does and a test does not.
	journal func(context.Context, diag.JournalOptions) ([]diag.JournalEntry, error)
	// suggestMonitor probes nearby router hops on demand; nil uses
	// gateway.SuggestMonitor.
	suggestMonitor func(context.Context, gateway.SuggestOptions) (*gateway.MonitorSuggestion, error)
	// wake sends a magic packet; nil uses wol.Send.
	wake  func(iface string, mac net.HardwareAddr) error
	certs *certs.Manager
	// certStore holds the certificates this router issued or was given;
	// certRenewer orders them.
	certStore *certs.Store
	renewer   *acme.Renewer
	// ddns keeps the dynamic DNS records; nil reports them all pending
	// and refuses to update or check one.
	ddns      *ddns.Updater
	tokens    *auth.Tokens
	feeds     FeedRefresher
	feedCache *feeds.Cache
	// blocklists refreshes the DNS lists; blockCache reads what they last
	// gave us.
	blocklists BlocklistRefresher
	blockCache *dnsblock.Cache
	crons      CronRunner
	// assistant is the AI rule assistant's settings, model list cache and
	// egress rule; limits counts what each caller asks of it.
	assistant AIDeps
	limits    limiter
	// aiSave serialises the reads and writes of the settings in a save and
	// a restore. It is never held across a call to the endpoint.
	aiSave sync.Mutex
	// bucket reaches the bucket the remote backups go in; nil builds the
	// client from the configuration, which is what a router does.
	bucket func(r model.RemoteBackup, hostname string) (*backup.Remote, error)
	// routes is the router the handlers were registered on, which the
	// OpenAPI description is generated from.
	routes *router
	// certHosts lists the names a regenerated certificate should cover.
	certHosts func() []string
	// seed reads the link a single-interface starter is built on; nil
	// reads this router's.
	seed func(name string) (SingleSeed, error)
	// seedWAN reads the WAN a starter with a lan is built on; nil reads this
	// router's.
	seedWAN func(name string) (*model.WANSeed, error)
	// seedLAN reads the shape of the LAN a starter is built on; nil reads
	// this router's.
	seedLAN func(name string) (*model.LANSeed, error)
	// dial probes the DNS over TLS upstreams; dot remembers the answer
	// for a minute so the status strip is not a port scan.
	dial services.Dialer
	dot  struct {
		mu   sync.Mutex
		key  string
		at   time.Time
		bad  []string
		none bool
	}
	// expiry remembers for the day whether the remote backup's copies can
	// expire between its runs: reading a year of its schedule is slow.
	expiry struct {
		mu    sync.Mutex
		key   string
		wait  time.Duration
		need  int
		short bool
	}
	fwlog *fwlog.Ring
	// audit keeps who did what; nil keeps nothing.
	audit *audit.Log
	// keepalive paces the log streams' keepalives and their checks.
	keepalive time.Duration
	// stopping closes when the server shuts down and ends the streams,
	// which otherwise last until their clients go: Shutdown waits for
	// every request, and a page left open held a restart for its whole
	// timeout.
	stopping chan struct{}
	stopOnce sync.Once
	// streams counts the streams each caller holds, at most maxStreams.
	streams struct {
		mu sync.Mutex
		by map[string]int
	}
	// querylog keeps what the DNS server answered; nil answers 503.
	querylog *dnslog.Log
	// waflog keeps what the proxy's WAF matched; nil answers 503. waf counts
	// what it blocked per site and hour; nil without the log.
	waflog *waflog.Log
	waf    *wafTally
	// seen remembers when each device was first seen; nil without DHCP.
	seen *DevicesSeen
	// reports keeps the status reports, in memory. began is when this api was
	// built, from which the logs only in memory have known the router.
	// wafNotice is the day's WAF count, which a scheduled report marks as sent.
	reports     *report.Store
	logAnalyses *loganalysis.Store
	began       time.Time
	wafNotice   *wafNoticer
	// clearMu orders a Clear of the reports against the run that commits one:
	// the run checks the Clear count, keeps the report, queues its notice and
	// marks the day under it, and clearReports works under it. It is taken
	// around nothing slower, and nothing holding another lock takes it.
	clearMu sync.Mutex
	// requests keeps what the proxy answered; nil answers 503.
	requests *requestlog.Log
	// dhcplog keeps what the DHCP server says of its clients; nil answers
	// 503.
	dhcplog *dhcplog.Log
	// wirelesslog keeps the wireless clients' coming and going; nil
	// answers 503.
	wirelesslog *wirelesslog.Log
	// discovery is the mDNS and SSDP relay; nil answers 503.
	discovery DiscoveryRelay
	// discoverylog keeps the packets the relay saw; nil answers 503.
	discoverylog *discoverylog.Log
	// wireguardLog and tailscaleLog keep the VPN peers' coming and going;
	// nil answers 503.
	wireguardLog, tailscaleLog *peerlog.Log
	// logFiles keeps the logs in files; nil reports them off.
	logFiles        *logfile.Writer
	readBackSkipped bool
	// traffic counts what crosses the router; nil answers 503.
	traffic *traffic.Counter
	// countries says which country a destination is in; nil shows none.
	countries Countries
	// memTotal is the router's memory in bytes; nil asks sysstat.
	memTotal func() uint64
	// devices caches the lease-to-name mapping the query log puts on its
	// rows, for a few seconds at a time.
	devices namers
	tables  TableLister
	units   install.Systemctl
	// control restarts and starts units on System › Services; nil when
	// this daemon cannot.
	control install.Systemctl
	// host is how the operating system underneath is reported on and prepared.
	host     host.Deps
	gateways GatewayStatuser
	// gatewayHistory keeps what the gateways' probes found; nil answers
	// 503.
	gatewayHistory *gateway.History
	// shaping reports the live traffic queues; nil hides the live figures
	// and leaves the page showing what is configured.
	shaping Shaper
	// sysstat samples CPU, memory and disk for the dashboard; nil hides
	// the endpoint.
	sysstat *sysstat.Sampler
	// drives reads what each drive says about itself; driveHealth is the
	// hourly verdict the dashboard warns from.
	drives      *smart.Client
	driveHealth *smart.Monitor
	// driveHistory keeps what each hourly check read; nil answers 503.
	driveHistory *smart.History
	// notifier sends notices, and tracker remembers which conditions it
	// sent them for; a nil notifier sends nothing.
	notifier *notify.Notifier
	tracker  *notify.Tracker
	// watchEvery replaces the minute between looks in tests.
	watchEvery time.Duration
	// kernel is what the apply guard reads of the links and routes; nil is
	// this router's.
	kernel arrival.Kernel
}

// GatewayStatuser reports what the gateway monitor knows.
type GatewayStatuser interface {
	Statuses() []gateway.Status
	// PolicyHops are cfg's gateways as policy routing uses them, by name.
	PolicyHops(cfg *model.Config) map[string]policy.Hop
}

func (a *api) register(mux *router) {
	a.registerAuth(mux)
	a.registerLog(mux)
	a.registerDiag(mux)
	a.registerDrives(mux)
	a.registerNTP(mux)
	a.registerWoL(mux)
	a.registerDDNS(mux)
	a.registerBackup(mux)
	a.registerAI(mux)
	a.registerCerts(mux)
	a.registerTokens(mux)
	a.registerUsers(mux)
	a.registerFeeds(mux)
	a.registerBlocking(mux)
	a.registerLogLimits(mux)
	a.registerQueryLog(mux)
	a.registerLogFiles(mux)
	a.registerAudit(mux)
	a.registerTraffic(mux)
	a.registerGateways(mux)
	a.registerCrons(mux)
	a.registerServices(mux)
	a.registerSysUpdate(mux)
	a.registerHost(mux)
	a.registerNotify(mux)
	a.registerReports(mux)
	a.registerReportRun(mux)
	a.registerReportSummary(mux)
	a.registerLogAnalysis(mux)
	a.registerAIAsk(mux)
	a.registerAIExplain(mux)
	a.registerRuleCheck(mux)
	a.registerMetrics(mux)
	a.registerOpenAPI(mux)
	mux.HandleFunc("GET /api/v1/status", a.read(a.status))
	mux.HandleFunc("GET /api/v1/system/stats", a.readNoEngine(a.systemStats))
	mux.HandleFunc("GET /api/v1/system/timezones", a.readNoEngine(a.timezones))
	mux.HandleFunc("GET /api/v1/overview", a.read(a.overview))
	mux.HandleFunc("GET /api/v1/config", a.read(a.getConfig))
	mux.HandleFunc("GET /api/v1/config/revisions", a.read(a.revisions))
	mux.HandleFunc("GET /api/v1/config/revisions/{id}", a.read(a.revision))
	mux.HandleFunc("POST /api/v1/config/unused", a.read(a.unusedItems))
	mux.HandleFunc("GET /api/v1/ruleset", a.read(a.ruleset))
	mux.HandleFunc("GET /api/v1/counters", a.read(a.counters))
	mux.HandleFunc("POST /api/v1/rules/system", a.read(a.systemRules))
	mux.HandleFunc("POST /api/v1/nat/system", a.read(a.systemNAT))
	mux.HandleFunc("POST /api/v1/dns/names", a.readNoEngine(a.dnsNamesHandler))
	mux.HandleFunc("DELETE /api/v1/dns/cache", a.write(a.clearDNSCache))
	mux.HandleFunc("GET /api/v1/interfaces/live", a.readNoEngine(a.liveInterfaces))
	mux.HandleFunc("POST /api/v1/interfaces/{name}/renew", a.write(a.renewLease))
	mux.HandleFunc("POST /api/v1/config/starter", a.write(a.starter))
	mux.HandleFunc("POST /api/v1/check", a.write(a.check))
	mux.HandleFunc("POST /api/v1/apply", a.write(a.apply))
	mux.HandleFunc("POST /api/v1/apply/confirm", a.write(a.confirm))
	mux.HandleFunc("POST /api/v1/apply/revert", a.write(a.revert))
	mux.HandleFunc("GET /api/v1/apply/drift", a.write(a.drift))
	mux.HandleFunc("GET /api/v1/services/status", a.readNoEngine(a.servicesStatus))
	mux.HandleFunc("GET /api/v1/dhcp/leases", a.readNoEngine(a.dhcpLeases))
	a.registerDHCPLog(mux)
	mux.HandleFunc("GET /api/v1/upnp/mappings", a.readNoEngine(a.upnpMappings))
	a.registerTailscale(mux)
	a.registerOpenVPN(mux)
	a.registerProxy(mux)
	a.registerWireless(mux)
	a.registerDiscovery(mux)
	mux.HandleFunc("POST /api/v1/wireguard/keys", a.write(a.wireguardKeys))
	mux.HandleFunc("GET /api/v1/wireguard/status", a.read(a.wireguardStatus))
	a.registerPeerLogs(mux)
	mux.HandleFunc("GET /api/v1/gateways", a.readNoEngine(a.gatewayStatus))
	mux.HandleFunc("GET /api/v1/gateways/detected", a.read(a.detectedGateways))
	mux.HandleFunc("GET /api/v1/policy", a.readNoEngine(a.policyStatus))
	mux.HandleFunc("GET /api/v1/policy/replies", a.readNoEngine(a.policyReplies))
	mux.HandleFunc("GET /api/v1/shaping", a.read(a.shapingStatus))
	mux.HandleFunc("GET /api/v1/update/check", a.admin(a.updateCheck))
	mux.HandleFunc("GET /api/v1/update/status", a.readNoEngine(a.updateStatus))
	mux.HandleFunc("POST /api/v1/update/apply", a.admin(a.updateApply))
}

type servicesStatus struct {
	SetUp   bool `json:"setUp"`
	Running bool `json:"running"`
	Leases  int  `json:"leases"`
	// Resolver is unbound, which only exists once it has been set up.
	ResolverSetUp   bool `json:"resolverSetUp"`
	ResolverRunning bool `json:"resolverRunning"`
	// PPPoE reports whether pppd and its unit are in place, which a
	// dialled line needs before it can be applied.
	PPPoESetUp bool `json:"pppoeSetUp"`
	// UPnP is miniupnpd, which answers the mapping protocols.
	UPnPSetUp   bool `json:"upnpSetUp"`
	UPnPRunning bool `json:"upnpRunning"`
	Mappings    int  `json:"mappings"`
	// Tailscale is tailscaled, which joins the tailnet.
	TailscaleSetUp   bool `json:"tailscaleSetUp"`
	TailscaleRunning bool `json:"tailscaleRunning"`
	// OpenVPN is the templated unit that dials the tunnels; running is
	// any of them.
	OpenVPNSetUp   bool `json:"openvpnSetUp"`
	OpenVPNRunning bool `json:"openvpnRunning"`
	// Wireless is hostapd, which serves the networks a radio carries.
	WirelessSetUp bool `json:"wirelessSetUp"`
	// Proxy is the sidecar that publishes what is behind the router.
	ProxySetUp   bool `json:"proxySetUp"`
	ProxyRunning bool `json:"proxyRunning"`
	// NTP is chronyd, which keeps the clock and answers the LAN.
	NTPSetUp   bool `json:"ntpSetUp"`
	NTPRunning bool `json:"ntpRunning"`
	// Discovery is the relay that carries mDNS and SSDP between networks.
	DiscoveryRunning    bool     `json:"discoveryRunning"`
	DiscoveryInterfaces []string `json:"discoveryInterfaces,omitempty"`
	DiscoveryProblem    string   `json:"discoveryProblem,omitempty"`
	// ResolverUnreachable lists the DNS over TLS upstreams that do not
	// answer on their port, when that is the resolver in use. Behind a
	// network that blocks the port every name fails silently.
	// ResolverNoneAnswer says not one of them answers.
	ResolverUnreachable []string `json:"resolverUnreachable,omitempty"`
	ResolverNoneAnswer  bool     `json:"resolverNoneAnswer,omitempty"`
}

// unreachableTLS probes the configured DNS over TLS upstreams, at most
// once a minute for the same set.
func (a *api) unreachableTLS(ctx context.Context, ups []model.TLSUpstream) ([]string, bool) {
	key := ""
	for _, u := range ups {
		key += u.Address + ","
	}
	a.dot.mu.Lock()
	defer a.dot.mu.Unlock()
	if a.dot.key == key && time.Since(a.dot.at) < time.Minute {
		return a.dot.bad, a.dot.none
	}
	a.dot.bad, a.dot.none = services.UnreachableTLS(ctx, ups, a.dial)
	a.dot.key, a.dot.at = key, time.Now()
	return a.dot.bad, a.dot.none
}

func (a *api) servicesStatus(w http.ResponseWriter, r *http.Request) error {
	st := servicesStatus{}
	// Every unit in two calls, as the dashboard asks.
	var units install.UnitStates
	var tunnels []string
	if a.engine != nil {
		if cfg := a.engine.Effective(); cfg != nil {
			tunnels = openvpnNames(cfg)
		}
	}
	if a.units != nil {
		names := slices.Clone(serviceUnits)
		for _, n := range tunnels {
			names = append(names, services.OpenVPNUnitFor(n))
		}
		units = install.ReadUnits(r.Context(), a.units, names...)
	}
	setUp := func(unit string) bool {
		_, ok := units.File(unit)
		return ok
	}
	if a.services != nil {
		st.SetUp, st.Running = setUp(services.Unit), units.Running(services.Unit)
		if leases, err := a.services.ReadLeases(); err == nil {
			st.Leases = len(leases)
		}
	}
	if a.resolver != nil {
		st.ResolverSetUp, st.ResolverRunning = setUp(services.UnboundUnit), units.Running(services.UnboundUnit)
	}
	if a.pppoe != nil {
		st.PPPoESetUp = setUp(services.PPPoEUnit)
	}
	if a.upnp != nil {
		st.UPnPSetUp, st.UPnPRunning = setUp(services.UPnPUnit), units.Running(services.UPnPUnit)
	}
	if a.tailscale != nil {
		st.TailscaleSetUp, st.TailscaleRunning = setUp(services.TailscaleUnit), units.Running(services.TailscaleUnit)
	}
	st.OpenVPNSetUp = setUp(services.OpenVPNUnit)
	for _, n := range tunnels {
		st.OpenVPNRunning = st.OpenVPNRunning || units.Running(services.OpenVPNUnitFor(n))
	}
	if a.wireless != nil {
		st.WirelessSetUp = setUp(services.WirelessUnit)
	}
	if a.proxy != nil {
		st.ProxySetUp, st.ProxyRunning = setUp(services.ProxyUnit), units.Running(services.ProxyUnit)
	}
	if a.ntp != nil {
		st.NTPSetUp, st.NTPRunning = setUp(services.NTPUnit), units.Running(services.NTPUnit)
	}
	if a.discovery != nil {
		d := a.discovery.Status()
		st.DiscoveryRunning, st.DiscoveryInterfaces, st.DiscoveryProblem = d.Running, d.Interfaces, d.Problem
	}
	if a.engine != nil {
		if cfg := a.engine.Effective(); cfg != nil && cfg.Services.DNS.Enabled && cfg.Services.DNS.Resolver == model.ResolverTLS {
			st.ResolverUnreachable, st.ResolverNoneAnswer = a.unreachableTLS(r.Context(), cfg.Services.DNS.TLSUpstreams)
		}
	}
	// The mappings are in the ruleset, so a router with no table loaded
	// reports none rather than failing the whole strip.
	if maps, err := a.engine.Mappings(r.Context()); err == nil {
		st.Mappings = len(maps)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

type dnsCacheClearReply struct {
	Cleared []string `json:"cleared"`
}

// clearDNSCache empties the caches the router is running now: dnsmasq
// always, the validating resolver when it is on. Both clear on a HUP, so
// nothing restarts. It reads the applied configuration, not a draft: a
// resolver that has not been applied is not the one holding answers.
func (a *api) clearDNSCache(w http.ResponseWriter, r *http.Request) error {
	if a.services == nil {
		return &unavailable{errors.New("DNS is not set up on this router (daemon not running as root?)")}
	}
	cfg := a.engine.Effective()
	if cfg == nil || !cfg.Services.DNS.Enabled {
		return &badRequest{errors.New("the DNS server is off")}
	}
	ctx := r.Context()
	if !a.services.Installed(ctx) {
		return &unavailable{errors.New("dnsmasq is not set up on this router: run `ostiole repair` once as root")}
	}
	cleared := []string{}
	if a.services.Active(ctx) {
		if err := a.services.Reload(ctx); err != nil {
			return err
		}
		cleared = append(cleared, "dnsmasq")
	}
	if a.resolver != nil && services.ResolverEnabled(cfg) && a.resolver.Active(ctx) {
		if err := a.resolver.Reload(ctx); err != nil {
			return err
		}
		cleared = append(cleared, "unbound")
	}
	writeJSON(w, http.StatusOK, dnsCacheClearReply{Cleared: cleared})
	return nil
}

// upnpMappings lists the holes clients have opened for themselves, read
// from the ruleset. A router with no table loaded has none rather than an
// error: the page has a line of its own for "not set up".
func (a *api) upnpMappings(w http.ResponseWriter, r *http.Request) error {
	maps, err := a.engine.Mappings(r.Context())
	if err != nil {
		if errors.Is(err, nft.ErrNoTable) {
			writeJSON(w, http.StatusOK, []nft.Mapping{})
			return nil
		}
		return err
	}
	writeJSON(w, http.StatusOK, maps)
	return nil
}

// gatewayStatus reports gateway health. Without a monitor (a dev run, or
// a daemon that is not root) the list is empty rather than an error.
func (a *api) gatewayStatus(w http.ResponseWriter, _ *http.Request) error {
	out := []gateway.Status{}
	if a.gateways != nil {
		out = a.gateways.Statuses()
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

type detectedGatewayReply struct {
	gateway.Detected
	// Suggested is the gateway this route would become on an adoptable
	// interface (gateway.Adoptable, excluding tunnels and Tailscale).
	// Whether it would carry the route depends on the draft it lands in
	// (gateway.Followable), which the caller checks.
	Suggested *model.Gateway `json:"suggested,omitempty"`
}

// detectedGateways reports the default routes the kernel already has.
// Most routers get one from DHCP before anyone configures anything, and it
// is the one carrying the traffic, so it belongs on the page whether or
// not Ostiole put it there.
func (a *api) detectedGateways(w http.ResponseWriter, _ *http.Request) error {
	cfg := a.engine.Effective()
	found, err := gateway.Detect(cfg)
	if err != nil {
		return err
	}
	suggested := gateway.SuggestAll(cfg, found)
	out := make([]detectedGatewayReply, 0, len(found))
	for i, d := range found {
		out = append(out, detectedGatewayReply{Detected: d, Suggested: suggested[i]})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// policyTarget is one gateway or group as policy routing sees it: the
// mark the firewall sets, the table that answers it, and where that table
// currently points.
type policyTarget struct {
	policy.Target
	// Rules counts the enabled firewall rules routing through this target.
	Rules int `json:"rules"`
	// NextHops are the addresses traffic goes to right now; empty means
	// the target has nothing to offer and traffic falls back or is
	// blocked.
	NextHops []string `json:"nextHops"`
}

// policyStatus explains where marked traffic goes. It reads the
// configuration the kernel is running, which during a confirmation window
// is the unconfirmed one, rather than the draft in the browser.
func (a *api) policyStatus(w http.ResponseWriter, _ *http.Request) error {
	out := []policyTarget{}
	cfg := a.engine.Effective()
	if cfg == nil {
		writeJSON(w, http.StatusOK, out)
		return nil
	}
	hops := map[string]policy.Hop{}
	if a.gateways != nil {
		hops = a.gateways.PolicyHops(cfg)
	}
	for _, t := range policy.Plan(cfg, hops) {
		pt := policyTarget{Target: t, NextHops: []string{}}
		for _, r := range cfg.Rules {
			if r.Enabled && r.Gateway == t.Name {
				pt.Rules++
			}
		}
		for _, ah := range t.ActiveHops() {
			if ah.Address == "" {
				pt.NextHops = append(pt.NextHops, ah.Interface)
				continue
			}
			addr := ah.Address
			if ip, err := netip.ParseAddr(addr); err == nil && ip.Is6() && ip.IsLinkLocalUnicast() && ah.Interface != "" {
				addr += "%" + ah.Interface
			}
			pt.NextHops = append(pt.NextHops, addr)
		}
		out = append(out, pt)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// policyReplies lists the lines and where each one's table sends the
// answers to what came in on it (ADR-0037). Like policyStatus it reads the
// configuration the kernel is running.
func (a *api) policyReplies(w http.ResponseWriter, _ *http.Request) error {
	out := []policy.Reply{}
	if cfg := a.engine.Effective(); cfg != nil {
		var err error
		if out, err = policy.Replies(cfg); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

type wireguardKeysRequest struct {
	// Kind is "pair" (default), "psk", or "public" for the public key
	// of PrivateKey.
	Kind       string `json:"kind"`
	PrivateKey string `json:"privateKey"`
}

// wireguardKeysReply carries the keys the kind asked for and no others.
type wireguardKeysReply struct {
	PrivateKey   string `json:"privateKey,omitempty"`
	PublicKey    string `json:"publicKey,omitempty"`
	PresharedKey string `json:"presharedKey,omitempty"`
}

// wireguardKeys mints a key pair for a new tunnel, or a preshared key for
// a peer. Generating them here keeps the browser out of the crypto and
// gives every router the same well-seeded source.
func (a *api) wireguardKeys(w http.ResponseWriter, r *http.Request) error {
	var req wireguardKeysRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	switch req.Kind {
	case "", "pair":
		priv, err := wg.GenerateKey()
		if err != nil {
			return err
		}
		pub, err := wg.PublicKey(priv)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, wireguardKeysReply{PrivateKey: priv, PublicKey: pub})
	case "psk":
		psk, err := wg.GeneratePSK()
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, wireguardKeysReply{PresharedKey: psk})
	case "public":
		// The error never carries the key, which is a secret either way.
		pub, err := wg.PublicKey(strings.TrimSpace(req.PrivateKey))
		if err != nil {
			return &badRequest{errors.New("not a WireGuard key: want 32 bytes, base64 encoded")}
		}
		writeJSON(w, http.StatusOK, wireguardKeysReply{PublicKey: pub})
	default:
		return &badRequest{fmt.Errorf("unknown kind %q", req.Kind)}
	}
	return nil
}

func channelFrom(s string) (update.Channel, error) {
	switch update.Channel(s) {
	case "", update.Stable:
		return update.Stable, nil
	case update.Beta:
		return update.Beta, nil
	}
	return "", &badRequest{fmt.Errorf("unknown channel %q", s)}
}

type updateCheckReply struct {
	Check  *update.Check `json:"check"`
	Status update.Status `json:"status"`
}

type updateStatusReply struct {
	Check  update.Snapshot `json:"check"`
	Status update.Status   `json:"status"`
}

func (a *api) updateCheck(w http.ResponseWriter, r *http.Request) error {
	if a.updater == nil {
		return &unavailable{errors.New("updates not available")}
	}
	ch, err := channelFrom(r.URL.Query().Get("channel"))
	if err != nil {
		return err
	}
	var chk *update.Check
	if ch == update.Channel(a.updates().OstioleChannel()) {
		chk, err = a.updater.Check(r.Context(), ch)
	} else {
		// A draft's channel is not the one this router follows, and the
		// cache holds what it found about that one.
		chk, err = a.updater.Client.Check(r.Context(), a.updater.Current, ch)
	}
	if err != nil {
		return &upstream{err}
	}
	writeJSON(w, http.StatusOK, updateCheckReply{Check: chk, Status: a.updater.Status()})
	return nil
}

// updateStatus answers both halves of "what about Ostiole itself": what
// the last scheduled check found, and whatever install is running now.
// It asks GitHub nothing, which is what lets the dashboard show a waiting
// release on every page load without an admin session or a round trip.
func (a *api) updateStatus(w http.ResponseWriter, _ *http.Request) error {
	if a.updater == nil {
		return &unavailable{errors.New("updates not available")}
	}
	writeJSON(w, http.StatusOK, updateStatusReply{Check: a.updater.Cached(), Status: a.updater.Status()})
	return nil
}

type updateApplyRequest struct {
	Channel string `json:"channel"`
}

func (a *api) updateApply(w http.ResponseWriter, r *http.Request) error {
	if a.updater == nil {
		return &unavailable{errors.New("updates not available")}
	}
	var req updateApplyRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	ch, err := channelFrom(req.Channel)
	if err != nil {
		return err
	}
	if err := a.updater.Start(ch); err != nil {
		return err
	}
	a.record(r, audit.Update, "", a.updateVersion(ch))
	writeJSON(w, http.StatusAccepted, a.updater.Status())
	return nil
}

// updateVersion is the release an install on ch is about to fetch, as the
// last check found it. The install finds its own a moment later, so this
// is empty when the check was of another channel or found nothing newer.
func (a *api) updateVersion(ch update.Channel) string {
	if s := a.updater.Cached(); s.Available && s.Channel == ch {
		return s.Latest
	}
	return ""
}

// upstream marks failures talking to something beyond this router, such as
// GitHub for a release.
type upstream struct{ err error }

func (u *upstream) Error() string { return u.err.Error() }
func (u *upstream) Unwrap() error { return u.err }

// protect requires a valid session cookie.
func (a *api) protect(h func(w http.ResponseWriter, r *http.Request) error) http.HandlerFunc {
	return a.public(func(w http.ResponseWriter, r *http.Request) error {
		if a.auth == nil {
			return &unavailable{errors.New("authentication not available")}
		}
		// A bearer skipped the CSRF guard, so it may not ride the cookie.
		if hasBearer(r) {
			return errUnauthorized
		}
		if _, ok := a.session(r); !ok {
			return errUnauthorized
		}
		return h(w, r)
	})
}

// public wraps a handler that needs no session.
func (a *api) public(h func(w http.ResponseWriter, r *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			writeError(w, statusFor(err), err)
		}
	}
}

var errUnauthorized = errors.New("authentication required")

type unavailable struct{ err error }

func (u *unavailable) Error() string { return u.err.Error() }
func (u *unavailable) Unwrap() error { return u.err }

type errorResponse struct {
	Error  string        `json:"error"`
	Code   string        `json:"code,omitempty"`
	Issues []model.Issue `json:"issues,omitempty"`
}

func writeError(w http.ResponseWriter, status int, err error) {
	resp := errorResponse{Error: err.Error()}
	if ue, ok := errors.AsType[*auth.UnsavedError](err); ok {
		slog.Error("a change could not be saved", "file", ue.File, "error", err)
		resp.Error = ue.File + " could not be saved, so nothing was changed"
		resp.Code = "store_unsaved"
	}
	if errors.Is(err, engine.ErrStale) {
		resp.Code = "stale"
	}
	if ve, ok := errors.AsType[*model.ValidationError](err); ok {
		resp.Error = "invalid configuration"
		resp.Issues = ve.Issues
	}
	if ar, ok := errors.AsType[*aiRefusal](err); ok {
		resp.Code = ar.code
	}
	if rl, ok := errors.AsType[*rateLimited](err); ok {
		w.Header().Set("Retry-After", strconv.Itoa(rl.seconds()))
		if rl.code != "" {
			resp.Code = rl.code
		}
	}
	writeJSON(w, status, resp)
}

func statusFor(err error) int {
	var ve *model.ValidationError
	var ne *nft.Error
	var be *badRequest
	var ue *install.UnseededError
	var re *install.RefusedError
	var ua *unavailable
	var up *upstream
	var nf *notFound
	var pe *services.PreflightError
	var rl *rateLimited
	var ar *aiRefusal
	switch {
	case errors.Is(err, auth.ErrStoreUnsaved):
		return http.StatusInternalServerError
	case errors.As(err, &be), errors.As(err, &ue), errors.As(err, &re):
		return http.StatusBadRequest
	case errors.As(err, &nf):
		return http.StatusNotFound
	case errors.As(err, &ua):
		return http.StatusServiceUnavailable
	case errors.As(err, &up):
		return http.StatusBadGateway
	case errors.Is(err, update.ErrBusy):
		return http.StatusConflict
	case errors.Is(err, errUnauthorized), errors.Is(err, auth.ErrInvalidCredentials),
		errors.Is(err, auth.ErrInvalidToken), errors.Is(err, auth.ErrTokenExpired):
		return http.StatusUnauthorized
	case errors.Is(err, errForbidden):
		return http.StatusForbidden
	case errors.Is(err, auth.ErrTokenNotFound), errors.Is(err, auth.ErrNoSuchUser):
		return http.StatusNotFound
	case errors.Is(err, auth.ErrRateLimited), errors.Is(err, errTooManyStreams), errors.As(err, &rl):
		return http.StatusTooManyRequests
	case errors.As(err, &ar):
		return ar.status
	case errors.Is(err, auth.ErrBusy):
		return http.StatusServiceUnavailable
	case errors.Is(err, auth.ErrSetupDone), errors.Is(err, auth.ErrUserExists),
		errors.Is(err, auth.ErrLastAdmin), errors.Is(err, auth.ErrLastAccount):
		return http.StatusConflict
	case errors.Is(err, auth.ErrUnknownRole):
		return http.StatusUnprocessableEntity
	case errors.Is(err, auth.ErrWeakPassword), errors.Is(err, auth.ErrInvalidUsername):
		return http.StatusUnprocessableEntity
	case errors.As(err, &ve), errors.As(err, &ne):
		return http.StatusUnprocessableEntity
	case errors.Is(err, engine.ErrPending), errors.Is(err, engine.ErrNothingPending),
		errors.Is(err, engine.ErrStale), errors.Is(err, engine.ErrUndone),
		errors.Is(err, host.ErrUnitHeld):
		return http.StatusConflict
	case errors.Is(err, store.ErrNotFound), errors.Is(err, nft.ErrNoTable),
		errors.Is(err, engine.ErrUnknownInterface), errors.Is(err, smart.ErrNoDevice),
		errors.Is(err, certs.ErrNoCertificate), errors.Is(err, acme.ErrUnknownCertificate):
		return http.StatusNotFound
	case errors.Is(err, acme.ErrIssuing):
		return http.StatusConflict
	case errors.Is(err, engine.ErrNotDynamic), errors.As(err, &pe):
		return http.StatusUnprocessableEntity
	case errors.Is(err, engine.ErrNoNetwork), errors.Is(err, network.ErrNotRunning):
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

type badRequest struct{ err error }

func (b *badRequest) Error() string { return b.err.Error() }
func (b *badRequest) Unwrap() error { return b.err }

// pageOf reads where a page of a long list starts and how long it is: the
// first hundred unless the query string says otherwise.
func pageOf(r *http.Request) (offset, limit int, err error) {
	q := r.URL.Query()
	offset, limit = 0, 100
	if v := q.Get("offset"); v != "" {
		if offset, err = strconv.Atoi(v); err != nil || offset < 0 {
			return 0, 0, &badRequest{fmt.Errorf("offset %q is not a place in the list", v)}
		}
	}
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > 1000 {
			return 0, 0, &badRequest{errors.New("limit must be 1-1000")}
		}
	}
	return offset, limit, nil
}

func decodeJSON(r *http.Request, v any) error {
	body := http.MaxBytesReader(nil, r.Body, maxBodyBytes)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &badRequest{fmt.Errorf("invalid JSON body: %w", err)}
	}
	// More reports false before a stray '}' or ']', so only reading on to the
	// end tells a body with trailing data from one without.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
			return &badRequest{fmt.Errorf("invalid JSON body: %w", err)}
		}
		return &badRequest{errors.New("invalid JSON body: trailing data")}
	}
	return nil
}

// statusReply is the engine's status and what applying the confirmed
// configuration again would change.
type statusReply struct {
	engine.Status
	Drift *engine.DriftStatus `json:"drift,omitempty"`
}

func (a *api) status(w http.ResponseWriter, r *http.Request) error {
	st, err := a.engine.Status(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusReply{Status: st, Drift: a.engine.DriftStatus()})
	return nil
}

// drift lists the lines applying the confirmed configuration again would
// change. They are what the configuration renders, secrets included, so
// they are an operator's, as the configuration is.
func (a *api) drift(w http.ResponseWriter, _ *http.Request) error {
	d, err := a.engine.Drift()
	if err != nil {
		return err
	}
	if d == nil {
		d = &engine.Drift{Parts: []string{}, Changes: []engine.DriftChange{}}
	}
	writeJSON(w, http.StatusOK, d)
	return nil
}

// systemStats reports CPU, memory and disk for the dashboard card. The CPU
// figure covers the time since the previous request, so the first answer
// after a restart has none.
func (a *api) systemStats(w http.ResponseWriter, _ *http.Request) error {
	if a.sysstat == nil {
		return &unavailable{errors.New("this router does not report system statistics")}
	}
	st, err := a.sysstat.Read()
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

// timezones is the list the setting's picker offers, and what the clock
// reads now. Current is the router's own answer rather than the
// configuration's, so a clock that never took the setting is visible.
type timezones struct {
	Zones   []string `json:"zones"`
	Current string   `json:"current"`
}

func (a *api) timezones(w http.ResponseWriter, _ *http.Request) error {
	sys := timezone.System{}
	writeJSON(w, http.StatusOK, timezones{Zones: sys.Zones(), Current: sys.Current()})
	return nil
}

func (a *api) getConfig(w http.ResponseWriter, r *http.Request) error {
	cfg, sum, err := a.engine.Store().LoadSum()
	// A viewer cannot apply, and the sum of the bytes behind their redacted
	// copy would let them test guesses at the secrets left out of it.
	if sum != "" && a.operator(r) {
		w.Header().Set("ETag", `"`+sum+`"`)
	}
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, a.visible(r, cfg))
	return nil
}

// visible is the configuration as the caller may see it. An operator edits
// it and saves it back whole, so needs it as it is. A viewer may only
// look, and the keys, passphrases and passwords in it are not for looking
// at: they get the copy a shared backup carries.
func (a *api) visible(r *http.Request, cfg *model.Config) *model.Config {
	if a.operator(r) {
		return cfg
	}
	return cfg.Redacted()
}

// operator reports whether the caller sees the configuration as it is.
func (a *api) operator(r *http.Request) bool {
	p, ok := a.authenticate(r)
	return ok && p.Role.Allows(auth.RoleOperator)
}

func (a *api) revisions(w http.ResponseWriter, r *http.Request) error {
	revs, err := a.engine.Store().Revisions()
	if err != nil {
		return err
	}
	if revs == nil {
		revs = []store.Revision{}
	}
	if !a.isAdmin(r) {
		for i := range revs {
			revs[i].Applied = nil
		}
	}
	writeJSON(w, http.StatusOK, revs)
	return nil
}

func (a *api) revision(w http.ResponseWriter, r *http.Request) error {
	cfg, err := a.engine.Store().LoadRevision(r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, a.visible(r, cfg))
	return nil
}

func (a *api) ruleset(w http.ResponseWriter, _ *http.Request) error {
	rs, err := a.engine.Store().LoadRuleset()
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, err = io.WriteString(w, rs)
	return err
}

func (a *api) counters(w http.ResponseWriter, r *http.Request) error {
	c, err := a.engine.Counters(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, c)
	return nil
}

// systemRules describes the rules a configuration makes Ostiole add on its
// own. It takes the configuration in the body, like check, so the rules
// page can show them for the draft being edited rather than what is saved.
func (a *api) systemRules(w http.ResponseWriter, r *http.Request) error {
	var req configRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Config == nil {
		return &badRequest{errors.New("config is required")}
	}
	rows, err := a.engine.SystemRules(req.Config.config())
	if err != nil {
		return err
	}
	if rows == nil {
		rows = []nft.SystemRule{}
	}
	writeJSON(w, http.StatusOK, rows)
	return nil
}

// systemNAT describes the outbound NAT rules a configuration makes Ostiole
// write on its own, for the draft the NAT page is editing, like
// systemRules.
func (a *api) systemNAT(w http.ResponseWriter, r *http.Request) error {
	var req configRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Config == nil {
		return &badRequest{errors.New("config is required")}
	}
	rows, err := a.engine.SystemNAT(req.Config.config())
	if err != nil {
		return err
	}
	if rows == nil {
		rows = []nft.SystemNAT{}
	}
	writeJSON(w, http.StatusOK, rows)
	return nil
}

// liveLink is a link as the kernel has it, with its errors of the last
// 72 hours in place of the kernel's totals.
type liveLink struct {
	network.Link
	RXErrors uint64 `json:"rxErrors,omitempty"`
	TXErrors uint64 `json:"txErrors,omitempty"`
}

// liveLinks gives each link its errors of the last 72 hours.
func liveLinks(links []network.Link, errs map[string]traffic.Errors) []liveLink {
	out := make([]liveLink, 0, len(links))
	for _, l := range links {
		e := errs[l.Name]
		out = append(out, liveLink{Link: l, RXErrors: e.RX, TXErrors: e.TX})
	}
	return out
}

func (a *api) liveInterfaces(w http.ResponseWriter, _ *http.Request) error {
	links, err := network.Discover()
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, liveLinks(links, a.linkErrors()))
	return nil
}

type renewRequest struct {
	// Release drops the lease and starts over instead of asking the
	// server to extend it.
	Release bool `json:"release,omitempty"`
}

// renewLease asks for a fresh lease on a dynamic interface. The body is
// optional; an empty one is a plain renew.
func (a *api) renewLease(w http.ResponseWriter, r *http.Request) error {
	var req renewRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	if err := a.engine.RenewLease(r.Context(), r.PathValue("name"), req.Release); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type starterRequest struct {
	Hostname string `json:"hostname"`
	// LAN and LANAddress are left out for a router with one interface,
	// which is then WAN alone.
	LAN               string `json:"lan,omitempty"`
	LANAddress        string `json:"lanAddress,omitempty"`
	WAN               string `json:"wan"`
	ManagementFromWAN bool   `json:"managementFromWan"`
	// Services enables DHCP and DNS on the LAN with a pool derived from
	// the LAN address and DNS forwarded to Quad9.
	Services bool `json:"services"`
	// DNSServers are where the router's own lookups go, and
	// ManagementSources limit the web UI and SSH to these addresses or
	// networks. Both are for the single-interface starter only.
	DNSServers        []string `json:"dnsServers,omitempty"`
	ManagementSources []string `json:"managementSources,omitempty"`
}

// starter builds (but does not save) a first configuration from the
// wizard's answers, so the UI can show and then apply it.
func (a *api) starter(w http.ResponseWriter, r *http.Request) error {
	var req starterRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.LAN == "" {
		return a.starterSingle(w, r, req)
	}
	if req.LANAddress == "" {
		return &badRequest{errors.New("lanAddress is required with lan")}
	}
	if len(req.DNSServers) > 0 || len(req.ManagementSources) > 0 {
		return &badRequest{errors.New("dnsServers and managementSources are for a configuration without a lan")}
	}
	// How sshd lets people in now is what the first configuration keeps:
	// the wizard is not the place to discover that SSH stopped working.
	seedLAN := a.seedLAN
	if seedLAN == nil {
		seedLAN = SeedLANLink
	}
	lan, err := seedLAN(req.LAN)
	if err != nil {
		return err
	}
	var wan *model.WANSeed
	if req.WAN != "" {
		seed := a.seedWAN
		if seed == nil {
			seed = SeedWANLink
		}
		if wan, err = seed(req.WAN); err != nil {
			return err
		}
	}
	ssh := sshd.System{}.Read(r.Context())
	cfg := model.Starter(model.StarterOptions{
		Hostname:          req.Hostname,
		LAN:               req.LAN,
		LANAddress:        req.LANAddress,
		WAN:               req.WAN,
		ManagementFromWAN: req.ManagementFromWAN,
		Services:          req.Services,
		SSHPort:           ssh.Port(),
		SSHPasswords:      ssh.Passwords,
		WebPort:           uiPort(r),
		WANSeed:           wan,
		LANSeed:           lan,
	})
	if err := cfg.Validate(); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, cfg)
	return nil
}

// starterSingle builds the first configuration of a router with one
// interface from the way the link is addressed now, so that applying it
// changes nothing about how the router is reached.
func (a *api) starterSingle(w http.ResponseWriter, r *http.Request, req starterRequest) error {
	switch {
	case req.LANAddress != "":
		return &badRequest{errors.New("lanAddress is for a configuration with a lan")}
	case req.WAN == "":
		return &badRequest{errors.New("wan is required without a lan")}
	case !req.ManagementFromWAN:
		return &badRequest{errors.New("managementFromWan cannot be off without a lan: the web UI and SSH answer on the one interface")}
	}
	seed := a.seed
	if seed == nil {
		seed = SeedSingleLink
	}
	link, err := seed(req.WAN)
	if err != nil {
		return err
	}
	ssh := sshd.System{}.Read(r.Context())
	cfg, err := model.StarterSingle(model.SingleOptions{
		Hostname:          req.Hostname,
		Interface:         *link.Interface,
		Gateways:          link.Gateways,
		Supporting:        link.Supporting,
		Routed:            &link.Routed,
		WebPort:           uiPort(r),
		SSHPort:           ssh.Port(),
		SSHPasswords:      ssh.Passwords,
		DNSServers:        req.DNSServers,
		ManagementSources: req.ManagementSources,
	})
	if err != nil {
		return &badRequest{err}
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, cfg)
	return nil
}

// SingleSeed is the link a single-interface configuration is built on, as
// it is addressed now.
type SingleSeed struct {
	Interface *model.Interface
	// Supporting are the lower virtual links networkd needs to make it.
	Supporting []model.Interface
	// Gateways are the ones its static default routes make.
	Gateways []model.Gateway
	// Routed says in which of the families the link has an address in it also
	// has a default route. An address in another is one the router's own
	// lookups cannot go out by.
	Routed model.RoutedFamilies
}

// SeedSingleLink describes the link a single-interface configuration is built
// on, as it is addressed now, with the gateways its default routes make and
// the families they are in. It refuses a link with no global address and one
// with no default route in a family it has an address in, which would leave
// the router unreachable or without a way out.
func SeedSingleLink(name string) (SingleSeed, error) {
	return seedSingle(name, func(name string) (install.SeededLink, error) { return install.SeedLink(name, true) })
}

func seedSingle(name string, seed func(string) (install.SeededLink, error)) (SingleSeed, error) {
	res, err := seed(name)
	if err != nil {
		return SingleSeed{}, err
	}
	in, routes := res.Interface, res.Routed
	addressed := func(m model.AddrMode) bool { return m != "" && m != model.AddrNone }
	routed := model.RoutedFamilies{
		IPv4: addressed(in.IPv4.Mode) && routes.IPv4,
		IPv6: addressed(in.IPv6.Mode) && routes.IPv6,
	}
	switch {
	case routed.IPv4 || routed.IPv6:
		return SingleSeed{Interface: in, Supporting: res.Supporting, Gateways: res.Gateways, Routed: routed}, nil
	case routes.IPv4 || routes.IPv6:
		// The first configuration gives the link the addresses it has, so a
		// route in the other family is one nothing sends traffic to.
		return SingleSeed{}, &install.RefusedError{Reason: fmt.Sprintf("%s has a default route only in an address family it has no address in", name)}
	}
	return SingleSeed{}, &install.RefusedError{Reason: fmt.Sprintf("%s has no default route", name)}
}

// SeedWANLink describes a router's WAN as it is addressed and made now, so
// its first configuration keeps a static address and a VLAN, bridge or bond
// keeps its shape. It is nil for a link that does not exist or is one a seed
// skips, and for a plain link with no global address, which starts on DHCP
// and SLAAC. It refuses a link with a static address and a default route with
// no gateway, which a seeded configuration cannot keep, and a shape the model
// cannot say.
func SeedWANLink(name string) (*model.WANSeed, error) {
	return seedWAN(name, func(name string) (install.SeededLink, error) { return install.SeedLink(name, false) })
}

func seedWAN(name string, seed func(string) (install.SeededLink, error)) (*model.WANSeed, error) {
	res, err := seed(name)
	if unseeded := (*install.UnseededError)(nil); errors.As(err, &unseeded) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	in := res.Interface
	if in.Kind() == model.KindPhysical && in.IPv4.Mode == model.AddrNone && in.IPv6.Mode == model.AddrNone {
		return nil, nil
	}
	return &model.WANSeed{Interface: *in, Supporting: res.Supporting, Gateways: res.Gateways, Routed: res.Routed}, nil
}

// SeedLANLink describes the shape of a router's LAN as it is made now, so a
// VLAN, bridge or bond is made again as one: networkd deletes a virtual link
// whose .netdev the first apply would drop. It is nil for a plain link and
// one a seed skips, and refuses a shape the model cannot say. The LAN's
// addresses and routes are the starter's, so they are not read.
func SeedLANLink(name string) (*model.LANSeed, error) {
	return seedLAN(name, install.SeedLinkShape)
}

func seedLAN(name string, seed func(string) (*model.Interface, []model.Interface, error)) (*model.LANSeed, error) {
	in, supporting, err := seed(name)
	if unseeded := (*install.UnseededError)(nil); errors.As(err, &unseeded) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if in.Kind() == model.KindPhysical {
		return nil, nil
	}
	return &model.LANSeed{Interface: *in, Supporting: supporting}, nil
}

// uiPort is the port this request reached the UI on, which is the one the
// first configuration's anti-lockout rule has to keep open.
func uiPort(r *http.Request) uint16 {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return 0
	}
	_, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(port, 10, 16)
	return uint16(n)
}

// draftConfig is a configuration in a request body. It is brought up to
// date before it is decoded, since the page that sent it may have been
// open across an update, and decoded as strictly as the rest of the body.
type draftConfig model.Config

// UnmarshalJSON implements json.Unmarshaler.
func (d *draftConfig) UnmarshalJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(model.Migrate(raw)))
	dec.DisallowUnknownFields()
	return dec.Decode((*model.Config)(d))
}

// config is the configuration itself, nil when the body carried none.
func (d *draftConfig) config() *model.Config { return (*model.Config)(d) }

type configRequest struct {
	Config *draftConfig `json:"config"`
}

type applyRequest struct {
	Config *draftConfig `json:"config"`
	// ConfirmTimeoutSeconds of zero commits immediately.
	ConfirmTimeoutSeconds int `json:"confirmTimeoutSeconds"`
	// BaseRevision is the ETag of the configuration the draft was read from.
	BaseRevision string `json:"baseRevision"`
	// Tag comes back in the status while the apply awaits confirmation.
	Tag string `json:"tag,omitempty"`
}

// maxApplyTag bounds the tag, which every viewer's status repeats.
const maxApplyTag = 64

func (a *api) check(w http.ResponseWriter, r *http.Request) error {
	var req configRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Config == nil {
		return &badRequest{errors.New("config is required")}
	}
	if err := a.mayChange(r, req.Config.config()); err != nil {
		return err
	}
	plan, err := a.engine.Check(r.Context(), req.Config.config())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, plan)
	return nil
}

// mayChange refuses an operator a configuration that changes what only an
// administrator may: an operator may apply, but a command cron would make
// them root and a remote backup would hand them the accounts.
func (a *api) mayChange(r *http.Request, next *model.Config) error {
	if p, ok := a.authenticate(r); ok && p.Role.Allows(auth.RoleAdmin) {
		return nil
	}
	old, err := a.engine.Store().Load()
	if errors.Is(err, store.ErrNotFound) {
		old = nil
	} else if err != nil {
		return err
	}
	parts := model.AdminChanges(old, next)
	// The order to log out and remove Tailscale, or to install it, comes
	// from what the router runs, which the saved configuration need not
	// match after `ostiole init --force` or a hand edit.
	if a.tailscale != nil && a.tailscale.Applied() != next.TailscaleEnabled() && !slices.Contains(parts, adminTailscale) {
		parts = append(parts, adminTailscale)
	}
	if len(parts) > 0 {
		return fmt.Errorf("%w: only an administrator can change %s", errForbidden, strings.Join(parts, ", "))
	}
	return nil
}

// adminTailscale is how model.AdminChanges names turning Tailscale on or off.
const adminTailscale = "Tailscale on or off"

func (a *api) apply(w http.ResponseWriter, r *http.Request) error {
	var req applyRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Config == nil {
		return &badRequest{errors.New("config is required")}
	}
	base := strings.Trim(req.BaseRevision, `"`)
	if base == "" {
		return &badRequest{errors.New("baseRevision is required")}
	}
	if req.ConfirmTimeoutSeconds < 0 || req.ConfirmTimeoutSeconds > 3600 {
		return &badRequest{errors.New("confirmTimeoutSeconds must be 0-3600")}
	}
	if len(req.Tag) > maxApplyTag {
		return &badRequest{fmt.Errorf("tag must be at most %d bytes", maxApplyTag)}
	}
	next := req.Config.config()
	if err := a.mayChange(r, next); err != nil {
		return err
	}
	// A list the guard cannot read would refuse the client as left out and
	// hide what is wrong with it.
	if err := next.Validate(); err != nil {
		return err
	}
	if err := a.keepsClientIn(r, a.running(), next); err != nil {
		return err
	}
	res, err := a.engine.Apply(r.Context(), next, engine.ApplyOptions{
		ConfirmTimeout: time.Duration(req.ConfirmTimeoutSeconds) * time.Second,
		Base:           base,
		By:             a.actor(r),
		Tag:            req.Tag,
	})
	if err != nil {
		return err
	}
	a.wakeFeeds()
	res.Archived = a.withoutAuthor(r, res.Archived)
	writeJSON(w, http.StatusOK, res)
	return nil
}

// keepsClientIn refuses an apply that would cut the client off through a
// zone's source list. An established connection survives the apply, so the
// cut would show only at the next request. The ruleset judges a management
// connection by the interface it arrives on, whatever address it was sent
// to, so that interface's zone is the one whose list counts. Only a zone
// that lets the client in under the running configuration and would not
// under the next refuses, so an edit that leaves the lists alone never does.
func (a *api) keepsClientIn(r *http.Request, running, next *model.Config) error {
	conn, ok := connOf(r)
	if !ok {
		return nil
	}
	client := conn.Client.Unmap().WithZone("")
	refusals := arrival.Judge(running, next, arrival.Resolve(a.arrivalKernel(), conn), client)
	if len(refusals) == 0 {
		return nil
	}
	issues := make([]model.Issue, len(refusals))
	for i, f := range refusals {
		message := fmt.Sprintf("your address %s is not in zone %s's management sources, so this apply would cut you off", client, f.Zone)
		if !f.Known {
			message = fmt.Sprintf("your address %s is not in zone %s's management sources, and this check could not tell which interface you came in on, so this apply could cut you off", client, f.Zone)
		}
		issues[i] = model.Issue{Path: fmt.Sprintf("zones[%d].antiLockout.sources", f.Index), Message: message}
	}
	return &model.ValidationError{Issues: issues}
}

// arrivalKernel is what the guard and the session reply read the links and
// routes from.
func (a *api) arrivalKernel() arrival.Kernel {
	if a.kernel != nil {
		return a.kernel
	}
	return arrival.System{}
}

// running is the configuration the kernel runs now: the pending one while an
// apply awaits its confirmation, whose lists are the ones every request is
// judged by, and the saved one after. Nil is a router with none.
func (a *api) running() *model.Config {
	if a.engine == nil {
		return nil
	}
	return a.engine.Effective()
}

// connOf is the two ends of the request's connection, with the zones an IPv6
// link-local address carries. It is false when the client's address cannot
// be read.
func connOf(r *http.Request) (arrival.Conn, bool) {
	client, err := netip.ParseAddr(remoteIP(r))
	if err != nil {
		return arrival.Conn{}, false
	}
	conn := arrival.Conn{Client: client}
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if ap, err := netip.ParseAddrPort(la.String()); err == nil {
			conn.Local = ap.Addr()
		}
	}
	return conn, true
}

type confirmReply struct {
	Archived *store.Revision `json:"archived"`
}

func (a *api) confirm(w http.ResponseWriter, r *http.Request) error {
	archived, err := a.engine.Confirm(r.Context(), a.actor(r))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, confirmReply{Archived: a.withoutAuthor(r, archived)})
	return nil
}

func (a *api) revert(w http.ResponseWriter, r *http.Request) error {
	if err := a.engine.Revert(r.Context(), a.actor(r)); err != nil {
		return err
	}
	a.wakeFeeds()
	w.WriteHeader(http.StatusNoContent)
	return nil
}

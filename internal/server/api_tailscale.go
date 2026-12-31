package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/model"
	"ostiole/internal/services"
	"ostiole/internal/tailscale"
	"ostiole/internal/tspkg"
)

// tailnetPrefixes are the addresses a tailnet's nodes have.
var tailnetPrefixes = []netip.Prefix{
	netip.MustParsePrefix(services.TailscaleCGNAT),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

// viaTailnet reports whether the request came from a tailnet address: a
// peer that reached the router by its tailnet address or name, or by its
// LAN address over a subnet route the router advertises, arrives from its
// tailnet address in each case.
func viaTailnet(r *http.Request) bool {
	addr, ok := clientAddr(r)
	if !ok {
		return false
	}
	for _, p := range tailnetPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// TailscaleWatcher reports the router's link to its coordination server and
// gates a forced re-authentication on the link reading removed.
type TailscaleWatcher interface {
	Link() tailscale.Link
	Relogin() (settle func(started bool), ok bool)
}

// tailscaleStatus is what the page shows. A router that has not joined a
// tailnet, or whose daemon is stopped, answers with the flags false and
// the rest empty: "not set up" is a state of the page, not an error.
type tailscaleStatus struct {
	SetUp   bool   `json:"setUp"`
	Running bool   `json:"running"`
	State   string `json:"state,omitempty"`
	// Link is the watcher's verdict on the node's link to its coordination
	// server: "ok", "cut-off", "removed", "needs-login", or empty.
	Link string `json:"link,omitempty"`
	// LinkSince is when the current trouble run began, in RFC 3339.
	LinkSince string `json:"linkSince,omitempty"`
	// AuthURL is the link to open to log this router in. It signs the node in
	// as whoever opens it, so only an administrator is given it.
	AuthURL        string          `json:"authUrl,omitempty"`
	IPs            []string        `json:"ips"`
	HostName       string          `json:"hostName,omitempty"`
	DNSName        string          `json:"dnsName,omitempty"`
	Tailnet        string          `json:"tailnet,omitempty"`
	MagicDNSSuffix string          `json:"magicDnsSuffix,omitempty"`
	KeyExpiry      *time.Time      `json:"keyExpiry,omitempty"`
	Version        string          `json:"version,omitempty"`
	ExitNode       string          `json:"exitNode,omitempty"`
	Health         []string        `json:"health"`
	Peers          []tailscalePeer `json:"peers"`
	// Package is where Tailscale's package stands: waiting for an apply to
	// be confirmed, being installed or removed, or there.
	Package tspkg.Status `json:"package"`
	// ViaTailnet says this request came over the tailnet, so an apply that
	// turns Tailscale off cannot be confirmed from where it was made.
	ViaTailnet bool `json:"viaTailnet"`
}

// tailscalePeer is one other node, in the order the page lists them.
type tailscalePeer struct {
	HostName string     `json:"hostName"`
	DNSName  string     `json:"dnsName,omitempty"`
	OS       string     `json:"os,omitempty"`
	IPs      []string   `json:"ips"`
	Routes   []string   `json:"routes"`
	Online   bool       `json:"online"`
	LastSeen *time.Time `json:"lastSeen,omitempty"`
	// Active is whether traffic is flowing. Relay and DirectAddr describe
	// the path only while it is; idle clears the direct endpoint and would
	// otherwise read as relayed.
	Active     bool   `json:"active"`
	Relay      string `json:"relay,omitempty"`
	DirectAddr string `json:"directAddr,omitempty"`
	RxBytes    int64  `json:"rxBytes,omitempty"`
	TxBytes    int64  `json:"txBytes,omitempty"`
	ExitNode   bool   `json:"exitNode,omitempty"`
	Expired    bool   `json:"expired,omitempty"`
}

func (a *api) registerTailscale(mux *router) {
	mux.HandleFunc("GET /api/v1/tailscale/status", a.readNoEngine(a.tailscaleStatus))
	mux.HandleFunc("POST /api/v1/tailscale/login", a.admin(a.needEngine(a.tailscaleLogin)))
	mux.HandleFunc("POST /api/v1/tailscale/relogin", a.admin(a.needEngine(a.tailscaleRelogin)))
	mux.HandleFunc("POST /api/v1/tailscale/logout", a.admin(a.tailscaleLogout))
	mux.HandleFunc("POST /api/v1/tailscale/package/retry", a.admin(a.tailscalePackageRetry))
}

func (a *api) tailscaleLink() tailscale.Link {
	if a.tsWatch == nil {
		return tailscale.Link{}
	}
	return a.tsWatch.Link()
}

func (a *api) tryBeginTSLogin() bool {
	a.tsLogin.mu.Lock()
	defer a.tsLogin.mu.Unlock()
	if a.tsLogin.busy {
		return false
	}
	a.tsLogin.busy = true
	a.tsLogin.authURL = ""
	return true
}

func (a *api) setTSLoginURL(url string) {
	a.tsLogin.mu.Lock()
	defer a.tsLogin.mu.Unlock()
	if a.tsLogin.busy {
		a.tsLogin.authURL = url
	}
}

func (a *api) endTSLogin() {
	a.tsLogin.mu.Lock()
	defer a.tsLogin.mu.Unlock()
	a.tsLogin.busy = false
	a.tsLogin.authURL = ""
}

func (a *api) tsLoginState() (busy bool, authURL string) {
	a.tsLogin.mu.Lock()
	defer a.tsLogin.mu.Unlock()
	return a.tsLogin.busy, a.tsLogin.authURL
}

// tailscaleStatus asks the daemon what it is doing. Every way of having
// nothing to say — no unit, no daemon running, a daemon that will not
// answer — is a status with the flags false rather than an error, because
// the page's own text covers each of them.
func (a *api) tailscaleStatus(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, a.readTailscale(r))
	return nil
}

func (a *api) readTailscale(r *http.Request) tailscaleStatus {
	ctx := r.Context()
	out := tailscaleStatus{
		IPs: []string{}, Health: []string{}, Peers: []tailscalePeer{},
		Package: a.tsPackage.Status(ctx), ViaTailnet: viaTailnet(r),
	}
	if a.tailscale == nil || !a.tailscale.Installed(ctx) {
		return out
	}
	out.SetUp = true
	if l := a.tailscaleLink(); l.State != "" && l.State != tailscale.LinkOff {
		out.Link = l.State
		if l.Since != nil && (l.State == tailscale.LinkCutOff || l.State == tailscale.LinkRemoved || l.State == tailscale.LinkNeedsLogin) {
			out.LinkSince = l.Since.UTC().Format(time.RFC3339)
		}
	}
	if !a.tailscale.Active(ctx) || a.tsClient == nil {
		return out
	}
	st, err := a.tsClient.Status(ctx)
	if err != nil {
		return out
	}
	out.Running = true
	out.State = st.BackendState
	if a.isAdmin(r) {
		busy, held := a.tsLoginState()
		settled := st.BackendState == tailscale.StateNeedsMachineAuth ||
			(st.BackendState == tailscale.StateRunning && st.Self != nil && st.Self.Online)
		if st.BackendState == tailscale.StateNeedsLogin || (busy && !settled) {
			out.AuthURL = st.AuthURL
			if out.AuthURL == "" {
				out.AuthURL = held
			}
		}
	}
	out.Version = st.Version
	if name, ok := st.ActiveExitNode(); ok {
		out.ExitNode = name
	}
	if st.TailscaleIPs != nil {
		out.IPs = st.TailscaleIPs
	}
	if st.Health != nil {
		out.Health = st.Health
	}
	if st.Self != nil {
		out.HostName = st.Self.HostName
		out.DNSName = st.Self.DNSName
		out.KeyExpiry = whenSet(st.Self.KeyExpiry)
	}
	if st.CurrentTailnet != nil {
		out.Tailnet = st.CurrentTailnet.Name
		out.MagicDNSSuffix = st.CurrentTailnet.MagicDNSSuffix
	}
	for _, p := range st.Peer {
		out.Peers = append(out.Peers, tailscalePeer{
			HostName: p.HostName, DNSName: p.DNSName, OS: p.OS,
			IPs: orEmpty(p.TailscaleIPs), Routes: orEmpty(p.PrimaryRoutes),
			Online: p.Online, LastSeen: whenSet(p.LastSeen),
			Active: p.Active, Relay: p.Relay, DirectAddr: p.CurAddr,
			RxBytes: p.RxBytes, TxBytes: p.TxBytes,
			ExitNode: p.ExitNodeOption, Expired: p.Expired,
		})
	}
	sortPeers(out.Peers)
	return out
}

// sortPeers puts the ones that are up first, then by name, so the table
// does not reshuffle every time the map is walked.
func sortPeers(peers []tailscalePeer) {
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].Online != peers[j].Online {
			return peers[i].Online
		}
		return peers[i].HostName < peers[j].HostName
	})
}

// whenSet drops a time the daemon sent as the zero value. A peer that is
// online carries "LastSeen":"0001-01-01T00:00:00Z" rather than no field at
// all, which a table would otherwise render as a date in year one.
func whenSet(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	return t
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// tailscaleLoginRequest carries the auth key, when there is one.
type tailscaleLoginRequest struct {
	AuthKey string `json:"authKey"`
}

// tailscaleLoginReply says whether a browser is needed to finish the login.
type tailscaleLoginReply struct {
	AuthURL string `json:"authUrl"`
	State   string `json:"state"`
}

// tailscaleLogin starts a login and answers as soon as it knows whether a
// browser is needed. The auth key, when there is one, is read from the body
// so it never reaches a URL or the request log.
func (a *api) tailscaleLogin(w http.ResponseWriter, r *http.Request) error {
	return a.startTailscaleLogin(w, r, false)
}

// tailscaleRelogin starts a forced re-authentication when the watcher reports
// that this router was removed from its tailnet.
func (a *api) tailscaleRelogin(w http.ResponseWriter, r *http.Request) error {
	return a.startTailscaleLogin(w, r, true)
}

func (a *api) startTailscaleLogin(w http.ResponseWriter, r *http.Request, relogin bool) error {
	var body tailscaleLoginRequest
	if err := decodeJSON(r, &body); err != nil {
		return err
	}
	authKey := strings.TrimSpace(body.AuthKey)
	if authKey != "" && !tailscale.ValidAuthKey(authKey) {
		return &badRequest{tailscale.ErrAuthKey}
	}
	if err := a.tailscaleLoginRefusal(r.Context()); err != nil {
		return err
	}
	settings, exitNode, ok := a.tailscaleSettings()
	if !ok || a.tailscale == nil || !a.tailscale.Applied() {
		return &badRequest{errors.New("apply the Tailscale interface first")}
	}
	if relogin && viaTailnet(r) {
		return &badRequest{errTailscaleReloginViaTailnet}
	}
	if !a.tryBeginTSLogin() {
		return &badRequest{errTailscaleLoginBusy}
	}
	settle := func(bool) {}
	if relogin {
		if a.tsWatch == nil {
			a.endTSLogin()
			return &badRequest{errTailscaleNotRemoved}
		}
		var ok bool
		settle, ok = a.tsWatch.Relogin()
		if !ok {
			a.endTSLogin()
			return &badRequest{errTailscaleNotRemoved}
		}
	}

	// The login is the operator's, not the request's: a browser that gives
	// up must not take the attempt with it. A turn-off ends it. The time runs
	// past up's own, so a link nobody opened ends in up's words, not a kill,
	// and starts once BeginLogin has the prefs lock, which it can wait for.
	base, end := context.WithCancel(context.WithoutCancel(r.Context()))
	var turnedOff atomic.Bool
	exited, err := a.tailscale.BeginLogin(r.Context(), func() { turnedOff.Store(true); end() })
	if err != nil {
		end()
		settle(false)
		a.endTSLogin()
		if errors.Is(err, services.ErrTailscaleOff) {
			return &badRequest{errors.New("apply the Tailscale interface first")}
		}
		return err
	}
	ctx, stopTimer := context.WithTimeout(base, tailscale.UpTimeout+15*time.Second)
	cancel := func() { stopTimer(); end() }

	action := audit.TailscaleLogin
	var (
		url  string
		done <-chan error
	)
	if relogin {
		action = audit.TailscaleRelogin
		url, done, err = a.tsClient.Relogin(ctx, tailscale.UpArgs(settings, exitNode), settings.LoginServer, authKey, a.tailscale.Dir)
	} else {
		url, done, err = a.tsClient.Login(ctx, tailscale.UpArgs(settings, exitNode), settings.LoginServer, authKey, a.tailscale.Dir)
	}
	settle(done != nil && !turnedOff.Load())

	// A login a turn-off ended failed for that reason, whatever the kill said.
	detail := func(why error) string {
		if why != nil && turnedOff.Load() {
			return "error: " + errTailscaleTurnedOff.Error()
		}
		return loginDetail(why)
	}
	// A login that needs a browser or machine approval has only begun; it is
	// recorded once up has exited, signed in or not.
	var state string
	if err == nil && done != nil {
		state = a.tsState(r.Context())
	}
	waiting := err == nil && (url != "" || state == tailscale.StateNeedsMachineAuth)
	by := a.actor(r)
	if !waiting {
		a.audit.Add(audit.Event{Action: action, By: by, Detail: detail(err)})
	}
	answer := err
	if err != nil && turnedOff.Load() {
		answer = &badRequest{errTailscaleTurnedOff}
	}
	if done == nil {
		exited()
		cancel()
		a.endTSLogin()
		return answer
	}
	if url != "" {
		a.setTSLoginURL(url)
	}
	go func() {
		defer cancel()
		defer a.endTSLogin()
		upErr := <-done
		exited()
		if waiting {
			a.audit.Add(audit.Event{Action: action, By: by, Detail: detail(upErr)})
		}
		if err == nil && upErr != nil {
			slog.Warn("tailscale login", "err", upErr)
		}
		a.restoreTailscalePrefs(context.WithoutCancel(r.Context()), err == nil && upErr == nil)
	}()
	if err != nil {
		cancel()
		return answer
	}
	writeJSON(w, http.StatusOK, tailscaleLoginReply{AuthURL: url, State: state})
	return nil
}

// loginDetail is what the audit log says of a login: nothing when it signed
// the router in, "error: " and the first line of why when it did not. Login has
// struck the key out of its errors.
func loginDetail(err error) string {
	if err == nil {
		return ""
	}
	why, _, _ := strings.Cut(err.Error(), "\n")
	return "error: " + strings.TrimSpace(why)
}

// tailscaleSettings is what the effective configuration asks of Tailscale
// now: its settings and the exit node a gateway points at. It is not ok
// while no enabled interface joins a tailnet.
func (a *api) tailscaleSettings() (settings model.Tailscale, exitNode string, ok bool) {
	cfg := a.engine.Effective()
	if cfg == nil {
		return settings, "", false
	}
	in, found := cfg.TailscaleInterface()
	if !found || !in.Enabled {
		return settings, "", false
	}
	if gw, found := cfg.ExitNode(); found {
		exitNode = gw.ExitNode
	}
	return *in.Tailscale, exitNode, true
}

// restoreTailscalePrefs pushes the preferences `up --reset` put back to their
// defaults, one of which phones home for updates. It runs however the login
// ended, since the reset lands before the login can fail, and with a time of
// its own, since the login's may be spent. What it pushes is what the last
// apply wrote, read under the turn-off's lock: nothing once an apply has
// turned Tailscale off and put the shields up, and never an older list than an
// apply pushed meanwhile. After a login that worked the whole list goes; after
// one that did not, only what up does not take, and the rest waits for the
// next apply, which writes the whole list.
func (a *api) restoreTailscalePrefs(ctx context.Context, worked bool) {
	if a.tailscale == nil || !a.tailscale.Applied() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := a.tailscale.PushIfApplied(ctx, a.tsClient, worked); err != nil {
		slog.Warn("tailscale preferences after login", "err", err)
	}
}

// What a login and a retry are told, in the page's own words.
//
//nolint:staticcheck,revive // the page's sentences start with capitals and end with full stops
var (
	errTailscaleInstalling        = errors.New("Tailscale is still being installed")
	errTailscaleRemoving          = errors.New("Tailscale is being removed; try again in a minute")
	errTailscaleWaitOn            = errors.New("Tailscale is installed once the apply is confirmed")
	errTailscaleWaitOff           = errors.New("Tailscale is waiting to be removed")
	errTailscaleMissing           = errors.New("Tailscale is on in the configuration, and its package is not on this router")
	errTailscaleCannot            = errors.New("This router cannot install Tailscale from here")
	errTailscaleNotHere           = errors.New("Tailscale is not on this router")
	errTailscaleTurnedOff         = errors.New("Tailscale was turned off")
	errTailscaleReloginViaTailnet = errors.New("You are connected through Tailscale. Logging in again would cut this session. Use another address.")
	errTailscaleLoginBusy         = errors.New("A login is already running. Open its link, or wait up to 3 minutes.")
	errTailscaleNotRemoved        = errors.New("This router is still in the tailnet. Log in again is only for a router that was removed from it.")
)

// tailscaleLoginRefusal says why a login cannot go on, from where the
// package stands. Nil when the daemon is there and no job is working on it.
func (a *api) tailscaleLoginRefusal(ctx context.Context) error {
	st := a.tsPackage.Status(ctx)
	switch st.State {
	case tspkg.StateInstalling:
		return &badRequest{errTailscaleInstalling}
	case tspkg.StateRemoving:
		return &badRequest{errTailscaleRemoving}
	case tspkg.StateRemoveFailed:
		return &badRequest{errors.New(withReason("Tailscale could not be removed", st.Error))}
	case tspkg.StateWaitingApply, tspkg.StateWaitingUpdates, tspkg.StateBlocked:
		// A login now would be logged out as soon as the removal goes on.
		if a.tailscaleOrders().Remove != nil {
			return &badRequest{errTailscaleWaitOff}
		}
	}
	if a.tailscale != nil && a.tailscale.Installed(ctx) && a.tsClient != nil {
		return nil
	}
	switch st.State {
	case tspkg.StateWaitingApply, tspkg.StateWaitingUpdates, tspkg.StateBlocked:
		return &badRequest{errTailscaleInstalling}
	case tspkg.StateWaitingConfirmOn:
		return &badRequest{errTailscaleWaitOn}
	case tspkg.StateInstallFailed:
		return &badRequest{errors.New(withReason("Tailscale could not be installed", st.Error))}
	case tspkg.StateMissing:
		return &badRequest{errTailscaleMissing}
	case tspkg.StateUnavailable:
		return &badRequest{errTailscaleCannot}
	}
	return &badRequest{errTailscaleNotHere}
}

// tailscaleOrders is what the package jobs have waiting. A file that cannot
// be read is none, as the runner takes it.
func (a *api) tailscaleOrders() services.TailscaleOrders {
	if a.tailscale == nil {
		return services.TailscaleOrders{}
	}
	orders, _ := services.LoadTailscaleOrders(a.tailscale.Dir)
	return orders
}

// tailscaleInPlay says whether the package can have anything to warn of: the
// configuration has Tailscale on, the last apply left it on, or a job is
// ordered. A router that never had Tailscale is not asked, since the package
// status costs a systemctl call and a store read on every poll.
func (a *api) tailscaleInPlay(cfg *model.Config) bool {
	if cfg != nil && cfg.TailscaleEnabled() {
		return true
	}
	return a.tailscale != nil && (a.tailscale.Applied() || !a.tailscaleOrders().Empty())
}

// withReason puts a job's error after what it did not do.
func withReason(what, why string) string {
	if why = strings.TrimSpace(why); why == "" {
		return what
	}
	return what + ": " + why
}

// tsState is the daemon's own word for what it is doing, for a login that
// needed no browser.
func (a *api) tsState(ctx context.Context) string {
	if a.tsClient == nil {
		return ""
	}
	st, err := a.tsClient.Status(ctx)
	if err != nil {
		return ""
	}
	return st.BackendState
}

// tailscaleLogout drops the node's key. The node stays in the tailnet's
// admin console, so logging in again puts this router back as it was.
func (a *api) tailscaleLogout(w http.ResponseWriter, r *http.Request) error {
	if a.tailscale == nil || !a.tailscale.Installed(r.Context()) || a.tsClient == nil {
		return &badRequest{errors.New("tailscaled is not on this router")}
	}
	if err := a.tsClient.Logout(r.Context()); err != nil {
		return err
	}
	a.record(r, audit.TailscaleLogout, "", "")
	writeJSON(w, http.StatusOK, a.readTailscale(r))
	return nil
}

// tailscalePackageRetry asks the package job to try again now, or, on a
// router whose package went missing, to install it. It answers the status.
func (a *api) tailscalePackageRetry(w http.ResponseWriter, r *http.Request) error {
	was := a.tsPackage.Status(r.Context()).State
	if was == tspkg.StateUnavailable {
		return &badRequest{errTailscaleCannot}
	}
	var by string
	if p, ok := a.caller(r); ok {
		by = p.Name
	}
	ordered, err := a.tsPackage.Retry(by)
	if err != nil {
		if errors.Is(err, tspkg.ErrNotIdle) {
			return &badRequest{err}
		}
		return err
	}
	var detail string
	if ordered {
		detail = "install"
	}
	a.record(r, audit.TailscaleRetry, "", detail)
	writeJSON(w, http.StatusOK, a.readTailscale(r))
	return nil
}

// tailscalePackageNote is what the dashboard's Tailscale tile says while the
// daemon's unit is not on the router, from where the package stands.
func tailscalePackageNote(st tspkg.Status) string {
	switch st.State {
	case tspkg.StateInstalling:
		return "Tailscale is being installed."
	case tspkg.StateRemoving:
		return "Tailscale is being removed."
	case tspkg.StateWaitingConfirmOn:
		return "Tailscale is installed once the apply is confirmed."
	case tspkg.StateWaitingConfirmOff:
		return "Tailscale is removed once the apply is confirmed."
	case tspkg.StateWaitingApply:
		return "Waiting for the pending apply to be confirmed or reverted."
	case tspkg.StateWaitingUpdates:
		return "Waiting for the package manager."
	case tspkg.StateBlocked:
		return "An apply was left unfinished. Apply again, or restart Ostiole."
	case tspkg.StateInstallFailed:
		return withReason("Tailscale could not be installed", st.Error)
	case tspkg.StateRemoveFailed:
		return withReason("Tailscale could not be removed", st.Error)
	case tspkg.StateMissing:
		return "Tailscale is on in the configuration, and its package is not on this router. Install it under VPN › Tailscale."
	case tspkg.StateUnavailable:
		return "This router cannot install Tailscale from here."
	}
	return "Tailscale is installed when it is turned on."
}

// tailscaleDaemonExpected reports whether the package is in a state where
// tailscaled should be running. In every other one the daemon is stopped,
// absent or on its way out, and a warning would only be noise.
func tailscaleDaemonExpected(st tspkg.Status) bool { return st.State == tspkg.StateInstalled }

// tailscalePackageWarnings are the dashboard's warnings for a package job
// that failed, and for a package that went missing under a configuration
// that wants it. A failed key rotation is an error on a package that is
// installed, whatever its source.
func tailscalePackageWarnings(st tspkg.Status) []Warning {
	detail := func(why string) string {
		const where = "Details under VPN › Tailscale."
		return strings.TrimLeft(strings.TrimRight(strings.TrimSpace(why), ".")+". "+where, " .")
	}
	switch st.State {
	case tspkg.StateInstallFailed:
		return []Warning{{
			Kind: "service-down", Level: "warn", Title: "Tailscale could not be installed",
			Detail: detail(st.Error),
		}}
	case tspkg.StateRemoveFailed:
		return []Warning{{
			Kind: "service-down", Level: "warn", Title: "Tailscale could not be removed",
			Detail: detail(st.Error),
		}}
	case tspkg.StateMissing:
		return []Warning{{
			Kind: "service-down", Level: "warn", Title: "Tailscale is not installed",
			Detail: "Tailscale is on in the configuration, and its package is not on this router. Install it under VPN › Tailscale.",
		}}
	case tspkg.StateInstalled:
		if st.Error == "" {
			return nil
		}
		return []Warning{{
			Kind: "service-down", Level: "warn", Title: "Tailscale's repository key could not be replaced",
			Detail: detail(st.Error),
		}}
	}
	return nil
}

const tailscaleWarnAfter = 5 * time.Minute

// tailscaleLinkTile maps a watcher link trouble state to the Overview tile's
// badge word and detail sentence.
func tailscaleLinkTile(link tailscale.Link) (trouble, detail string) {
	switch link.State {
	case tailscale.LinkCutOff:
		return "not connected", "Not connected to Tailscale's servers."
	case tailscale.LinkRemoved:
		return "removed", "Removed from the tailnet."
	case tailscale.LinkNeedsLogin:
		return "needs a login", "Log in under VPN › Tailscale."
	}
	return "", ""
}

// tailscaleLinkWarning returns the dashboard warning once a trouble run has
// lasted at least tailscaleWarnAfter.
func tailscaleLinkWarning(link tailscale.Link, now time.Time) (Warning, bool) {
	if link.Since == nil || now.Sub(*link.Since) < tailscaleWarnAfter {
		return Warning{}, false
	}
	var title string
	switch link.State {
	case tailscale.LinkCutOff:
		title = "Tailscale is not connected to its servers"
	case tailscale.LinkRemoved:
		title = "This router was removed from the tailnet"
	case tailscale.LinkNeedsLogin:
		title = "Tailscale needs a login"
	default:
		return Warning{}, false
	}
	return Warning{
		Kind:   "tailscale-link",
		Level:  "warn",
		Key:    "link",
		Title:  title,
		Detail: "Details under VPN › Tailscale.",
	}, true
}

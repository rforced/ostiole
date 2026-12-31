package server

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"ostiole/internal/auth"
	"ostiole/internal/version"
)

// router records every route as it is registered, so the OpenAPI
// description is generated from the server rather than written beside it
// and left to rot.
type router struct {
	mux    *http.ServeMux
	routes []route
}

type route struct {
	Method string
	Path   string
	Role   auth.Role
	Public bool
	// Session marks a route about the session itself, which a token
	// cannot stand in for.
	Session bool
	Summary string
}

// allowed lists the methods registered for a path, a {name} segment
// standing for any one segment, in the order they were registered.
func (r *router) allowed(path string) []string {
	var out []string
	want := strings.Split(strings.Trim(path, "/"), "/")
	for _, rt := range r.routes {
		have := strings.Split(strings.Trim(rt.Path, "/"), "/")
		if len(have) != len(want) {
			continue
		}
		match := true
		for i := range have {
			wildcard := strings.HasPrefix(have[i], "{") && strings.HasSuffix(have[i], "}")
			if have[i] != want[i] && !wildcard {
				match = false
				break
			}
		}
		if match {
			out = append(out, rt.Method)
		}
	}
	return out
}

func (r *router) HandleFunc(pattern string, h http.HandlerFunc) {
	method, path, hasMethod := strings.Cut(pattern, " ")
	if !hasMethod {
		// A catch-all like "/api/" is a fallback, not an endpoint.
		r.mux.HandleFunc(pattern, h)
		return
	}
	doc, documented := routeDocs[pattern]
	r.routes = append(r.routes, route{
		Method:  method,
		Path:    path,
		Role:    doc.role,
		Public:  doc.public,
		Session: doc.session,
		Summary: doc.summary,
	})
	if !documented {
		// A route with no entry still works; the test is what insists the
		// description stays complete.
		r.routes[len(r.routes)-1].Summary = ""
	}
	r.mux.HandleFunc(pattern, h)
}

func (r *router) Handle(pattern string, h http.Handler) { r.mux.Handle(pattern, h) }

type routeDoc struct {
	summary string
	role    auth.Role
	public  bool
	// session routes are about the cookie session: describing it, ending
	// it, changing its password. A token has none, so none is accepted.
	session bool
}

// routeDocs describes every endpoint. TestOpenAPICoversEveryRoute fails
// when a route is added without a line here, which is what keeps the
// description honest.
var routeDocs = map[string]routeDoc{
	"GET /api/v1/health":         {summary: "Report that the server is up, with its version.", public: true},
	"GET /api/v1/setup":          {summary: "Report whether the first account still has to be created (needed), and whether a setup code that works is on file (code).", public: true},
	"POST /api/v1/setup":         {summary: "Create the first administrator account. The body's code is the setup code, which every caller needs, the loopback included, and which ostiole setup-code makes. A wrong, missing or expired code is 403 with one message; an address that sent five wrong codes in 15 minutes is 429; an account that exists is 409.", public: true},
	"GET /api/v1/auth/login":     {summary: "Report the hostname the sign-in page shows, and whether an account has a passkey made on the host name the page was opened at.", public: true},
	"POST /api/v1/auth/login":    {summary: "Sign in and receive a session cookie.", public: true},
	"POST /api/v1/auth/logout":   {summary: "End the current session.", role: auth.RoleViewer, session: true},
	"GET /api/v1/auth/me":        {summary: "Describe the current session and the role it acts with, and the address this request came from.", role: auth.RoleViewer, session: true},
	"POST /api/v1/auth/password": {summary: "Change the signed-in account's password.", role: auth.RoleViewer, session: true},

	"POST /api/v1/auth/login/start":           {summary: "Start a sign-in with a passkey alone: a token and the request options for the browser, naming no account and listing no passkey, so the browser offers the passkeys it keeps for this host name. The request has to come to a host name, not an address.", public: true},
	"POST /api/v1/auth/login/totp":            {summary: "Finish a sign-in that asks for MFA, with a code from the authenticator app, and receive a session cookie.", public: true},
	"POST /api/v1/auth/login/passkey/options": {summary: "Start finishing a sign-in with a passkey: the challenge for the browser to sign. The request has to come to a host name, not an address.", public: true},
	"POST /api/v1/auth/login/passkey":         {summary: "Finish a sign-in with the passkey's signed answer and receive a session cookie: the step after the password, or the whole sign-in for a token from the start. Then the passkey names the account, and the device has to check it is the user.", public: true},
	"GET /api/v1/auth/mfa":                    {summary: "What the signed-in account has for multi-factor authentication: the authenticator app with when it was set up and last used, its passkeys, the host name a new passkey would be bound to, and any bypass started at the command line.", role: auth.RoleViewer, session: true},
	"POST /api/v1/auth/mfa/clear":             {summary: "Turn off the signed-in account's multi-factor authentication, removing its authenticator app and every passkey, on its password.", role: auth.RoleViewer, session: true},
	"POST /api/v1/auth/mfa/totp/start":        {summary: "Make a secret for an authenticator app, with the otpauth address that carries it. Nothing is enabled until a code from it is confirmed.", role: auth.RoleViewer, session: true},
	"POST /api/v1/auth/mfa/totp/confirm":      {summary: "Turn the authenticator app on with a code the secret from the start gives, replacing any app the account had.", role: auth.RoleViewer, session: true},
	"POST /api/v1/auth/mfa/passkeys/options":  {summary: "Start adding a passkey, on the account's password: the creation options for the browser. The account needs an authenticator app, and the request has to come to a host name, not an address.", role: auth.RoleViewer, session: true},
	"POST /api/v1/auth/mfa/passkeys":          {summary: "Finish adding a passkey with the browser's answer and a name of 1 to 40 characters.", role: auth.RoleViewer, session: true},
	"PATCH /api/v1/auth/mfa/passkeys/{id}":    {summary: "Rename one of the signed-in account's passkeys, 1 to 40 characters.", role: auth.RoleViewer, session: true},
	"DELETE /api/v1/auth/mfa/passkeys/{id}":   {summary: "Remove one of the signed-in account's passkeys.", role: auth.RoleViewer, session: true},
	"GET /api/v1/auth/sessions":               {summary: "List the signed-in account's sessions, most recently used first, with where each signed in from and which is this one.", role: auth.RoleViewer, session: true},
	"DELETE /api/v1/auth/sessions/{id}":       {summary: "Sign out one of the signed-in account's sessions; ending this one clears its cookie.", role: auth.RoleViewer, session: true},
	"POST /api/v1/auth/sessions/end-others":   {summary: "Sign out every session of the signed-in account but this one.", role: auth.RoleViewer, session: true},

	"GET /api/v1/status":                   {summary: "Whether a configuration is saved, loaded, and confirmed, and which parts applying it again would change.", role: auth.RoleViewer},
	"GET /api/v1/system/stats":             {summary: "CPU, memory, swap, load, disk space and the connection table on this router.", role: auth.RoleViewer},
	"GET /api/v1/system/timezones":         {summary: "The timezones this router can be set to, and the one its clock reads now.", role: auth.RoleViewer},
	"GET /api/v1/overview":                 {summary: "Everything the dashboard shows, in one request.", role: auth.RoleViewer},
	"GET /api/v1/config":                   {summary: "The saved configuration. A viewer gets it without its secrets. For an operator the ETag header is its revision, the SHA-256 of the saved bytes, or none when nothing is saved.", role: auth.RoleViewer},
	"GET /api/v1/config/revisions":         {summary: "List archived configurations, with who applied each for an admin.", role: auth.RoleViewer},
	"GET /api/v1/config/applied":           {summary: "Who applied the configuration in force, when and from where; null when nobody was recorded.", role: auth.RoleAdmin},
	"GET /api/v1/config/revisions/{id}":    {summary: "Read one archived configuration. A viewer gets it without its secrets.", role: auth.RoleViewer},
	"GET /api/v1/ruleset":                  {summary: "The nftables ruleset that is loaded.", role: auth.RoleViewer},
	"GET /api/v1/counters":                 {summary: "Per-rule packet and byte counters from the kernel.", role: auth.RoleViewer},
	"POST /api/v1/rules/system":            {summary: "The rules Ostiole adds on its own for the given configuration, in evaluation order.", role: auth.RoleViewer},
	"POST /api/v1/nat/system":              {summary: "The outbound NAT rules Ostiole writes on its own for the given configuration: the automatic masquerade.", role: auth.RoleViewer},
	"POST /api/v1/dns/names":               {summary: "The names a configuration makes the DNS server answer besides its host overrides: static leases, proxy sites and registered device names.", role: auth.RoleViewer},
	"DELETE /api/v1/dns/cache":             {summary: "Empty the DNS caches this router is running: dnsmasq, and the validating resolver when it is on.", role: auth.RoleOperator},
	"GET /api/v1/interfaces/live":          {summary: "Interfaces as the kernel has them now.", role: auth.RoleViewer},
	"POST /api/v1/interfaces/{name}/renew": {summary: "Ask for a fresh lease on a dynamic interface; release drops it first.", role: auth.RoleOperator},
	"GET /api/v1/services/status":          {summary: "Whether DHCP, DNS, the resolver, PPPoE, the mapping service, Tailscale, OpenVPN, the proxy, the time service and the discovery relay are set up and running.", role: auth.RoleViewer},
	"GET /api/v1/ntp/status":               {summary: "What the time service is doing: whether the clock is synchronised, the servers it asks, and what the LAN asked of it.", role: auth.RoleViewer},
	"GET /api/v1/dhcp/leases":              {summary: "Current DHCP leases, with the interface each was handed out on, the static lease pinning it, when it was last renewed and when its client last answered.", role: auth.RoleViewer},
	"GET /api/v1/dhcp/log":                 {summary: "A page of what the DHCP server said of its clients, newest first, searched with q and read on from before; kept at the Info and Debug log levels.", role: auth.RoleViewer},
	"GET /api/v1/dhcp/log/stream":          {summary: "What the DHCP server says of its clients, as it happens (server-sent events).", role: auth.RoleViewer},
	"DELETE /api/v1/dhcp/log":              {summary: "Empty the DHCP log and delete its files. The journal keeps the DHCP server's own lines.", role: auth.RoleAdmin},
	"GET /api/v1/discovery/log":            {summary: "A page of the packets the discovery relay saw, relayed or dropped, newest first, searched with q and read on from before.", role: auth.RoleViewer},
	"GET /api/v1/discovery/log/stream":     {summary: "The packets the discovery relay sees, as it sees them (server-sent events).", role: auth.RoleViewer},
	"DELETE /api/v1/discovery/log":         {summary: "Empty the discovery log and delete its files.", role: auth.RoleAdmin},
	"GET /api/v1/discovery/announcements":  {summary: "The services and devices the discovery relay has heard announce themselves, with the network each was heard on.", role: auth.RoleViewer},
	"GET /api/v1/upnp/mappings":            {summary: "Port mappings clients have opened over UPnP IGD, PCP, or NAT-PMP, read from the ruleset.", role: auth.RoleViewer},
	"POST /api/v1/wol/wake":                {summary: "Send the Wake on LAN packet for a MAC address onto an inside interface.", role: auth.RoleOperator},
	"GET /api/v1/ddns":                     {summary: "Each dynamic DNS record and type in force: the interface's address, what the provider holds, and when it was last read and changed.", role: auth.RoleViewer},
	"POST /api/v1/ddns/check":              {summary: "Read what the provider holds for a record in a draft, with the draft's credentials, and say what an apply would do. Nothing is written.", role: auth.RoleOperator},
	"POST /api/v1/ddns/{id}/update":        {summary: "Ask the provider about a dynamic DNS record now and put it right; the outcome shows in the status.", role: auth.RoleOperator},
	"POST /api/v1/dns-providers/test":      {summary: "Try a DNS provider's credentials as a draft holds them and read each of its domains. Nothing is written. Only kinds that can keep a dynamic DNS record.", role: auth.RoleOperator},
	"GET /api/v1/openvpn/status":           {summary: "Whether OpenVPN is set up here (setUp) and the kernel's data channel was skipped for Secure Boot (secureBootSkipped), and what each configured tunnel is doing: its state, addresses, data channel, bytes and the daemon's note on the data channel.", role: auth.RoleViewer},
	"GET /api/v1/tailscale/status":         {summary: "What the Tailscale node is doing: its state, its link to the coordination server (link and linkSince), its addresses, and the other nodes on the tailnet. Also where its package stands, and whether this request came over the tailnet. While the node is in NeedsLogin or a login started by this server is still running, an administrator also gets the link that logs it in as authUrl; no one else does, since whoever opens it signs the node in.", role: auth.RoleViewer},
	"GET /api/v1/tailscale/log":            {summary: "A page of the tailnet's peers going online and offline and changing paths, newest first, searched with q and read on from before; kept at the Info and Debug log levels.", role: auth.RoleViewer},
	"GET /api/v1/tailscale/log/stream":     {summary: "The tailnet's peers going online and offline and changing paths, as it happens (server-sent events).", role: auth.RoleViewer},
	"DELETE /api/v1/tailscale/log":         {summary: "Empty the Tailscale log and delete its files.", role: auth.RoleAdmin},
	"GET /api/v1/proxy/status":             {summary: "Whether the reverse proxy is set up and running, the ports it answers on, its upstreams, and the key exchange it negotiates.", role: auth.RoleViewer},
	"GET /api/v1/proxy/events":             {summary: "A page of what the web application firewall matched, newest first, searched with q and read on from before.", role: auth.RoleViewer},
	"GET /api/v1/proxy/events/stream":      {summary: "What the web application firewall matches, as it happens (server-sent events).", role: auth.RoleViewer},
	"DELETE /api/v1/proxy/events":          {summary: "Empty the WAF event log and delete its files. The journal keeps the proxy's own lines.", role: auth.RoleAdmin},
	"GET /api/v1/proxy/requests":           {summary: "A page of what the reverse proxy answered, newest first, searched with q and read on from before; kept at the Info and Debug log levels.", role: auth.RoleViewer},
	"GET /api/v1/proxy/requests/stream":    {summary: "What the reverse proxy answers, as it happens (server-sent events).", role: auth.RoleViewer},
	"DELETE /api/v1/proxy/requests":        {summary: "Empty the proxy request log and delete its files. The journal keeps the proxy's own lines.", role: auth.RoleAdmin},
	"GET /api/v1/wireless/radios":          {summary: "The radios this router has, what each can do, and what it is transmitting now.", role: auth.RoleViewer},
	"GET /api/v1/wireless/clients":         {summary: "The clients connected to the wireless networks, with their signal and traffic.", role: auth.RoleViewer},
	"GET /api/v1/wireless/log":             {summary: "A page of wireless clients joining and leaving, newest first, searched with q and read on from before; kept at the Info and Debug log levels.", role: auth.RoleViewer},
	"GET /api/v1/wireless/log/stream":      {summary: "Wireless clients joining and leaving, as it happens (server-sent events).", role: auth.RoleViewer},
	"DELETE /api/v1/wireless/log":          {summary: "Empty the wireless log and delete its files. The journal keeps the access points' own lines.", role: auth.RoleAdmin},
	"GET /api/v1/gateways":                 {summary: "Gateway health from the multi-WAN monitor.", role: auth.RoleViewer},
	"GET /api/v1/gateways/detected":        {summary: "Default routes the kernel already has, and the gateway each would become on a configured non-tunnel interface. Whether that gateway would carry the route depends on the interface being on, not enslaved as a port, and learning the route's family.", role: auth.RoleViewer},
	"GET /api/v1/gateways/{name}/history":  {summary: "A gateway's latency and loss over a window (5m, 24h or 30d) for each family it is probed in, with its events in the window.", role: auth.RoleViewer},
	"GET /api/v1/gateways/stream":          {summary: "Every probe of every gateway as it lands (server-sent events).", role: auth.RoleViewer},
	"GET /api/v1/gateways/strips":          {summary: "Each watched gateway's last day in ten-minute cells, judged against its thresholds, with the day's time down and worst minutes.", role: auth.RoleViewer},
	"GET /api/v1/gateways/events":          {summary: "A page of what changed on the gateways, newest first, one gateway's with gateway, searched with q and read on from before.", role: auth.RoleViewer},
	"GET /api/v1/gateways/events/stream":   {summary: "What changes on the gateways, as it happens (server-sent events).", role: auth.RoleViewer},
	"DELETE /api/v1/gateways/history":      {summary: "Forget every gateway's latency and loss and delete their files. The events stay.", role: auth.RoleAdmin},
	"DELETE /api/v1/gateways/events":       {summary: "Empty the gateways' events and delete their files.", role: auth.RoleAdmin},
	"GET /api/v1/policy":                   {summary: "Where policy-routed traffic is being sent.", role: auth.RoleViewer},
	"GET /api/v1/policy/replies":           {summary: "Where the answers to what came in on each line are sent.", role: auth.RoleViewer},
	"GET /api/v1/shaping":                  {summary: "Line speeds per interface and how the queues are behaving.", role: auth.RoleViewer},
	"GET /api/v1/log/recent":               {summary: "Recent firewall log entries, newest first.", role: auth.RoleViewer},
	"GET /api/v1/log/entries":              {summary: "A page of the firewall log, newest first, searched with q and read on from before. explainFrom is the lowest sequence number that can still be explained: the oldest held in memory, or the next to arrive when the log is empty.", role: auth.RoleViewer},
	"GET /api/v1/log/stream":               {summary: "Firewall log entries as they arrive (server-sent events).", role: auth.RoleViewer},
	"DELETE /api/v1/log":                   {summary: "Empty the firewall log and delete its files.", role: auth.RoleAdmin},
	"GET /api/v1/system/log-files":         {summary: "Whether the logs are written to files, what the files hold, and how writing them goes.", role: auth.RoleViewer},
	"GET /api/v1/audit":                    {summary: "A page of the audit log, who did what, newest first, searched with q and read on from before.", role: auth.RoleAdmin},
	"GET /api/v1/audit/stream":             {summary: "What the audit log records, as it happens (server-sent events).", role: auth.RoleAdmin},
	"DELETE /api/v1/audit":                 {summary: "Empty the audit log, leaving one entry saying who cleared it.", role: auth.RoleAdmin},
	"DELETE /api/v1/system/logs":           {summary: "Empty every log a page can clear and delete their files. The journal is kept.", role: auth.RoleAdmin},
	"GET /api/v1/traffic/interfaces":       {summary: "What each interface moved each way over a window (5m, 24h or 30d): its rate now, its totals and its points. Down is towards the hosts: what arrives on a link facing the internet, what leaves on any other.", role: auth.RoleViewer},
	"GET /api/v1/traffic/devices":          {summary: "What each device moved over a window, the busiest first, while counting per device is on.", role: auth.RoleViewer},
	"GET /api/v1/traffic/devices/{id}":     {summary: "One device over a window, with its points. The id is its hardware address, its address, or router.", role: auth.RoleViewer},
	"GET /api/v1/traffic/stream":           {summary: "Every interface's rate each second, and every device's after each read of the connection table (server-sent events).", role: auth.RoleViewer},
	"GET /api/v1/traffic/destinations":     {summary: "What each device moved with each destination over a window (1h, 24h or 7d), the most first or as sort and dir say (sort: total, destination, device, service, down, up, connections, lastSeen, country or new), searched with q, narrowed to a device, to destinations new to it (new=1) and to a country, and paged with offset. Each row says when its device first reached the destination, and its country while countries are on.", role: auth.RoleViewer},
	"DELETE /api/v1/traffic/destinations":  {summary: "Forget every destination and which of them each device has reached, and delete their files. The devices stay.", role: auth.RoleAdmin},
	"DELETE /api/v1/traffic/interfaces":    {summary: "Forget what every interface moved and its errors, and delete their files. Counting carries on.", role: auth.RoleAdmin},
	"DELETE /api/v1/traffic":               {summary: "Forget every device and what it moved, every destination and which of them each device has reached, and delete their files.", role: auth.RoleAdmin},
	"GET /api/v1/diagnostics/journal":      {summary: "Read the system journal, newest entry first. A viewer reads Ostiole's own units only.", role: auth.RoleViewer},
	"GET /api/v1/diagnostics/states":       {summary: "The connections the kernel is tracking.", role: auth.RoleViewer},
	"GET /api/v1/diagnostics/neighbours":   {summary: "The ARP and NDP tables.", role: auth.RoleViewer},

	"POST /api/v1/gateways/suggest-monitor": {summary: "Send bounded TTL 2 to 4 ICMP probes out of an interface to find a nearby router hop that answers ping.", role: auth.RoleOperator},

	"GET /api/v1/diagnostics/drives":                     {summary: "Every drive in this router: identity, health, temperature, wear, attributes and logs.", role: auth.RoleViewer},
	"GET /api/v1/diagnostics/drives/{name}":              {summary: "What one drive says about itself.", role: auth.RoleViewer},
	"GET /api/v1/diagnostics/drives/{name}/report":       {summary: "One drive's full SMART report as text, serial number included.", role: auth.RoleViewer},
	"GET /api/v1/diagnostics/drives/history":             {summary: "A page of what the hourly check read on each drive, newest first, searched with q and read on from before.", role: auth.RoleViewer},
	"GET /api/v1/diagnostics/drives/history/stream":      {summary: "What the hourly check reads on each drive, as it happens (server-sent events).", role: auth.RoleViewer},
	"DELETE /api/v1/diagnostics/drives/history":          {summary: "Empty the drive history and delete its files.", role: auth.RoleAdmin},
	"POST /api/v1/diagnostics/drives/{name}/self-test":   {summary: "Start a short, extended or conveyance self-test on a drive.", role: auth.RoleOperator},
	"DELETE /api/v1/diagnostics/drives/{name}/self-test": {summary: "Stop the self-test a drive is running.", role: auth.RoleOperator},
	"GET /api/v1/certificates":                           {summary: "Every certificate this router holds, the built-in self-signed pair, and the DNS providers this build can write to.", role: auth.RoleViewer},
	"GET /api/v1/update/status":                          {summary: "What the last check found about Ostiole's own releases, and the progress of an update that is running.", role: auth.RoleViewer},
	"GET /api/v1/system/updates":                         {summary: "What the distro package manager has waiting, and whether a reboot is.", role: auth.RoleViewer},
	"POST /api/v1/config/diff":                           {summary: "Compare two configurations.", role: auth.RoleViewer},
	"POST /api/v1/config/unused":                         {summary: "List what a configuration leaves unused or switched off.", role: auth.RoleViewer},
	"POST /api/v1/config/risks":                          {summary: "The risks a draft adds to the saved configuration, found by Ostiole's own checks with no call to a model. The body is {config}, the draft, which has to validate (422 with its issues otherwise; 400 without a config). Answers {risks}, an array that is empty when there are none: each risk has a kind (rule, portForward, oneToOne, upnp, service, zone, interface or management), an id (the id of a rule, port forward or 1:1 mapping, the name of a zone or interface, webPort, sshPort or sshPasswords for management, dns or ntp for service, empty for upnp), a zone (empty for upnp and management; the external zone for service), codes (opens_wan, may_lock_out, any_to_any, router_itself, and the notes closes and opens) and one fixed sentence that names the item by id or name only. A rule the draft removed keeps its saved id. The two configurations are compared with their secrets blanked, so a password, a key or the credentials of a list URL never change the answer. Rules moved up or down, changes to the interface this router is managed through and the proxy's access lists are not checked. One at a time per caller (429 with code risks_busy) and limited to 60 a minute per caller (429 with Retry-After); this lock and bucket are shared with AI explanations: POST /api/v1/ai/explain for kinds rule and draft, and POST /api/v1/ai/explain/preview for kind rule, and for kind draft when it builds the text.", role: auth.RoleViewer},
	"POST /api/v1/rules/review":                          {summary: "Review a draft's rules, port forwards, 1:1 NAT mappings and UPnP setting with Ostiole's own checks and no call to a model. The body is {config}, the draft, which has to validate (422 with its issues otherwise; 400 without a config). A viewer's review reads the saved configuration and not the config sent, since their redacted copy would not validate; with nothing saved, a viewer gets no findings. Answers {findings, notJudged, pairBudgetExhausted}: findings (warnings first, notes last with internal wide rules very last, at most 200) each carry code (shadowed, wan_open or wide), reason, level (warning or note), items (kind, id, zone), one fixed sentence naming items by id or name only, and actions (remove, edit or move_above with above and optional warn may_lock_out; move_above is never offered for an accept rule). notJudged counts rules left out of the shadowing proof per reason, and pairBudgetExhausted says testing stopped at the 20000 rule-pair limit or the lookup work cap. Never reads or depends on secrets. One at a time per caller (429 with code review_busy) and limited to 60 a minute per caller (429 with Retry-After).", role: auth.RoleViewer},

	"POST /api/v1/config/starter":               {summary: "Build a first configuration from the wizard's answers. With no lan it is a router with one interface: wan names the link, which is kept as it is addressed now and needs a global address and a default route (else 400); managementFromWan must be on, services is ignored, and dnsServers and managementSources may be given.", role: auth.RoleOperator},
	"POST /api/v1/check":                        {summary: "Validate a configuration and render it without applying. Changes only an administrator may apply are refused.", role: auth.RoleOperator},
	"POST /api/v1/apply":                        {summary: "Apply a configuration, optionally with a confirmation window. baseRevision is required: the ETag from GET /api/v1/config the draft was read from, with or without its quotes. When the configuration has changed since, the reply is 409 with code stale. An optional tag of up to 64 bytes comes back in GET /api/v1/status while the apply awaits confirmation, so a client whose reply was lost can tell whether its apply was made. Command crons, backups that carry accounts, updates, turning Tailscale on or off, the remote backup, notifications, management access and anti-lockout need an administrator. An apply is 422 with an issue at zones[i].antiLockout.sources when the zone the request arrived through limits management to sources that leave out the caller's address.", role: auth.RoleOperator},
	"POST /api/v1/apply/confirm":                {summary: "Confirm the pending apply.", role: auth.RoleOperator},
	"POST /api/v1/apply/revert":                 {summary: "Undo the pending apply.", role: auth.RoleOperator},
	"GET /api/v1/apply/drift":                   {summary: "What applying the saved configuration again would change: this release's render of it against what the last apply rendered, line by line.", role: auth.RoleOperator},
	"POST /api/v1/config/restore":               {summary: "Read a backup file and report what it would change.", role: auth.RoleOperator},
	"GET /api/v1/config/backup/remote":          {summary: "The backups this router has in its bucket, newest first.", role: auth.RoleOperator},
	"POST /api/v1/config/backup/remote/restore": {summary: "Read one backup out of the bucket and report what it would change.", role: auth.RoleOperator},
	"POST /api/v1/config/backup/remote/delete":  {summary: "Delete one copy from the bucket, every version of it.", role: auth.RoleOperator},
	"POST /api/v1/wireguard/keys":               {summary: "Generate a WireGuard key pair or preshared key, or give the public key of a private one.", role: auth.RoleOperator},
	"GET /api/v1/wireguard/status":              {summary: "Each tunnel's device and its peers: where each was last heard from, its last handshake, and its traffic.", role: auth.RoleViewer},
	"GET /api/v1/wireguard/log":                 {summary: "A page of the tunnels' peers connecting, going quiet and roaming, newest first, searched with q and read on from before; kept at the Info and Debug log levels.", role: auth.RoleViewer},
	"GET /api/v1/wireguard/log/stream":          {summary: "The tunnels' peers connecting, going quiet and roaming, as it happens (server-sent events).", role: auth.RoleViewer},
	"DELETE /api/v1/wireguard/log":              {summary: "Empty the WireGuard log and delete its files.", role: auth.RoleAdmin},
	"POST /api/v1/certificates/keys":            {summary: "Generate a private key for an ACME account.", role: auth.RoleOperator},
	"POST /api/v1/diagnostics/ping":             {summary: "Ping an address from this router.", role: auth.RoleOperator},
	"POST /api/v1/diagnostics/traceroute":       {summary: "Trace the route to an address.", role: auth.RoleOperator},
	"POST /api/v1/diagnostics/capture":          {summary: "Capture packets and return a pcap file.", role: auth.RoleOperator},
	"POST /api/v1/system/updates/check":         {summary: "Ask the distro package manager what is waiting.", role: auth.RoleOperator},

	"POST /api/v1/tailscale/login":                 {summary: "Log this router into its tailnet, with an auth key or a browser.", role: auth.RoleAdmin},
	"POST /api/v1/tailscale/relogin":               {summary: "Log this router into its tailnet again with a new machine key after it was removed from the tailnet, with an auth key or a browser.", role: auth.RoleAdmin},
	"POST /api/v1/tailscale/logout":                {summary: "Drop this router's tailnet key. The node stays in the admin console.", role: auth.RoleAdmin},
	"POST /api/v1/tailscale/package/retry":         {summary: "Try Tailscale's package install or removal again now, or install the package when it went missing. Refused with 400 while an apply awaits confirmation. Answers with the status as GET /api/v1/tailscale/status gives it.", role: auth.RoleAdmin},
	"POST /api/v1/config/backup":                   {summary: "Download the configuration as a backup file. Unless it is redacted it also holds the AI assistant's settings and API key, when it has any.", role: auth.RoleAdmin},
	"POST /api/v1/config/backup/remote/delete-all": {summary: "Delete every copy in the folder, hidden ones included.", role: auth.RoleAdmin},
	"POST /api/v1/ai/settings/restore":             {summary: "Write the AI assistant settings and key from a backup file, or from a copy in the bucket, as they were archived: on or off, the endpoint, the model, the request format and the key, as one set. The configuration restores never do this. It makes no call to the endpoint. A backup with no such section, or one that cannot be read, is refused with 400. Answers with the settings as GET /api/v1/ai/settings gives an administrator.", role: auth.RoleAdmin},
	"POST /api/v1/certificates/self-signed":        {summary: "Generate a new built-in self-signed certificate.", role: auth.RoleAdmin},
	"POST /api/v1/certificates/{id}/issue":         {summary: "Order a certificate now rather than waiting for the renewal cron job.", role: auth.RoleAdmin},
	"GET /api/v1/certificates/{id}/files":          {summary: "The certificate, its chain and its key. Also open to a token restricted to this certificate.", role: auth.RoleAdmin},
	"GET /api/v1/certificates/{id}/files/{name}":   {summary: "One PEM file of a certificate, as a download.", role: auth.RoleAdmin},
	"POST /api/v1/certificates/{id}/pkcs12":        {summary: "The certificate and its key as a password-protected PKCS#12 file.", role: auth.RoleAdmin},
	"GET /api/v1/tokens":                           {summary: "List every account's API tokens, and the router's, with their owners.", role: auth.RoleAdmin},
	"DELETE /api/v1/tokens/{id}":                   {summary: "Delete any API token by id or name.", role: auth.RoleAdmin},
	"GET /api/v1/auth/tokens":                      {summary: "List the signed-in account's API tokens.", role: auth.RoleViewer, session: true},
	"POST /api/v1/auth/tokens":                     {summary: "Create an API token for the signed-in account, with no more than its role; the secret is returned once. Only an admin makes a certificate token.", role: auth.RoleViewer, session: true},
	"DELETE /api/v1/auth/tokens/{id}":              {summary: "Delete one of the signed-in account's API tokens by id or name.", role: auth.RoleViewer, session: true},
	"GET /api/v1/users":                            {summary: "List accounts, their roles and their multi-factor authentication.", role: auth.RoleAdmin},
	"POST /api/v1/users":                           {summary: "Create a local account with a password and a role.", role: auth.RoleAdmin},
	"DELETE /api/v1/users/{name}":                  {summary: "Delete an account, ending its sessions and deleting its API tokens; not your own.", role: auth.RoleAdmin},
	"POST /api/v1/users/{name}/role":               {summary: "Change what an account may do; not your own.", role: auth.RoleAdmin},
	"POST /api/v1/users/{name}/password":           {summary: "Set another account's password, ending its sessions.", role: auth.RoleAdmin},
	"POST /api/v1/users/{name}/username":           {summary: "Rename an account, keeping its role and sessions.", role: auth.RoleAdmin},
	"DELETE /api/v1/users/{name}/mfa":              {summary: "Remove another account's authenticator app and passkeys; not your own. Answers with the account list.", role: auth.RoleAdmin},
	"GET /api/v1/update/check":                     {summary: "Ask GitHub now whether a newer release exists. Only the answer for the channel this router follows is cached.", role: auth.RoleAdmin},
	"POST /api/v1/update/apply":                    {summary: "Download and install a release.", role: auth.RoleAdmin},
	"POST /api/v1/system/updates/apply":            {summary: "Install the distro packages the update mode allows. The body may ask for security fixes alone and name packages never to upgrade; without them the configuration decides.", role: auth.RoleAdmin},
	"POST /api/v1/system/reboot":                   {summary: "Reboot this router.", role: auth.RoleAdmin},

	"GET /api/v1/aliases/feeds":           {summary: "When each fetched alias was last updated, and what went wrong if it did.", role: auth.RoleViewer},
	"POST /api/v1/aliases/feeds/refresh":  {summary: "Fetch every address list, country list and AS list now.", role: auth.RoleOperator},
	"POST /api/v1/aliases/inspect":        {summary: "Read a list before an alias names it: how many addresses it holds. An operator's URL has to be on a public address unless the router already fetches it.", role: auth.RoleOperator},
	"POST /api/v1/aliases/{name}/refresh": {summary: "Fetch one alias now.", role: auth.RoleOperator},
	"GET /api/v1/aliases/{name}/entries":  {summary: "A page of what a fetched alias holds, in address order. q searches it, and an address finds the networks that hold it. offset and limit page through it, 100 at a time unless limit says otherwise.", role: auth.RoleViewer},

	"GET /api/v1/blocking":                       {summary: "What DNS blocking is doing: the lists, how many names they hold, and when they were last fetched.", role: auth.RoleViewer},
	"GET /api/v1/blocking/catalog":               {summary: "The published blocklists Ostiole offers to subscribe to.", role: auth.RoleViewer},
	"GET /api/v1/blocking/ai-services":           {summary: "The AI services DNS blocking can block, with the names each is reached at.", role: auth.RoleViewer},
	"GET /api/v1/blocking/lookup":                {summary: "Whether a name is blocked, and which list blocks it.", role: auth.RoleViewer},
	"POST /api/v1/blocking/refresh":              {summary: "Fetch every DNS blocklist now.", role: auth.RoleOperator},
	"POST /api/v1/blocking/lists/{name}/refresh": {summary: "Fetch one DNS blocklist now.", role: auth.RoleOperator},
	"POST /api/v1/blocking/lists/{name}/import":  {summary: "Load a DNS blocklist from the request body, for a router with no way out to the internet.", role: auth.RoleOperator},
	"GET /api/v1/blocking/lists/{name}/names":    {summary: "A page of the names a DNS blocklist holds. q searches it, and a name finds the entry that blocks it. offset and limit page through it, 100 at a time unless limit says otherwise.", role: auth.RoleViewer},
	"GET /api/v1/logs/limits":                    {summary: "What this router's memory allows the logs kept in memory: its total, what it runs besides them, what is left for them at their largest, the most entries each may keep, and the most a fetched alias may hold.", role: auth.RoleViewer},

	"GET /api/v1/dns/queries":         {summary: "A page of what the DNS server answered, newest first, searched with q and read on from before, while the query log is on.", role: auth.RoleViewer},
	"GET /api/v1/dns/queries/stream":  {summary: "Answers from the DNS server as they are given (server-sent events).", role: auth.RoleViewer},
	"GET /api/v1/dns/queries/summary": {summary: "Totals for the query log, with the busiest names and clients.", role: auth.RoleViewer},
	"DELETE /api/v1/dns/queries":      {summary: "Empty the query log and its per-list counts, and delete its files.", role: auth.RoleAdmin},

	"GET /api/v1/notifications":       {summary: "How mail and the webhook have done, and the notices sent lately.", role: auth.RoleViewer},
	"POST /api/v1/notifications/test": {summary: "Send a test notice to the targets the settings in the body switch on.", role: auth.RoleAdmin},

	"GET /api/v1/crons":           {summary: "The operator's crons, and the work Ostiole does on its own account.", role: auth.RoleViewer},
	"POST /api/v1/crons/{id}/run": {summary: "Run a cron now. Command, update and status report crons need an administrator.", role: auth.RoleOperator},

	"GET /api/v1/system/services":                 {summary: "The units Ostiole runs, with when each started, how often systemd restarted it, how it last failed and what may be done to it now.", role: auth.RoleViewer},
	"POST /api/v1/system/services/{unit}/restart": {summary: "Restart one of the units the list offers it for. Ostiole itself answers 202 and restarts after the reply.", role: auth.RoleOperator},
	"POST /api/v1/system/services/{unit}/start":   {summary: "Start a unit the configuration wants that is not running.", role: auth.RoleOperator},

	"GET /api/v1/host":                  {summary: "What this router is: distribution, kernel, Ostiole's units, the daemons it has, who owns the addresses, and leftover rulesets.", role: auth.RoleViewer},
	"POST /api/v1/host/legacy/flush":    {summary: "Clear the rulesets an older firewall left in the kernel.", role: auth.RoleAdmin},
	"POST /api/v1/host/networkd/remove": {summary: "Move a foreign systemd-networkd file out of /etc/systemd/network into the configuration directory. Refused while Ostiole does not own networking, while an apply is pending or unfinished, or while a link or device uses the file.", role: auth.RoleAdmin},

	"GET /api/v1/ai/settings":        {summary: "Whether the AI rule assistant is on and ready to be asked, its model and the host of its endpoint, which is where a question goes. reportReady is true while status reports are summarised (the assistant is on and so is the report switch), logsReady is true while firewall log lines may be explained (the assistant is on and so is the sendLogs switch), and logAnalysisReady is true while log analysis may call the AI endpoint (the assistant is on and so is the logAnalysis switch). An administrator also gets report, sendLogs and logAnalysis, the three switches as saved, which count only while the assistant is on, the endpoint, whether a key is saved, the reasoning effort (default, low, medium or high, once an endpoint is saved), the request format the last probe found, whether the endpoint is plain http, and the updated stamp a save sends back as basedOn. damaged is true when the settings file exists but could not be read, so the assistant reads as not set up while the file may still hold a key; a save with an empty endpoint and the switch off clears it. The key is never returned, and nothing here calls the endpoint.", role: auth.RoleOperator},
	"PUT /api/v1/ai/settings":        {summary: "Save the AI rule assistant's switch, endpoint, model, reasoning effort and key, at once and outside Apply. endpoint and basedOn are required (400 without them); basedOn is the updated stamp of the read the form came from, empty when nothing was saved, and a stale one is 409 with code settings_changed. The endpoint is an OpenAI-compatible base URL, normalised. The key is bound to it: a save that changes the endpoint removes the saved key (keyCleared in the answer) unless a key is sent with it, and always leaves the assistant off, whatever enabled says, with no call; turning it on is a save of its own. An endpoint that is already saved is not judged against the dial rule again, so the switch and clearKey work for one the router now refuses; a new endpoint that is a literal address the router may not connect to (loopback, link-local, its own, or a public address over http) is 422 endpoint_refused. An empty endpoint with enabled false means not set up: the key, model and request format are dropped; an empty endpoint with enabled true, or with a key, is 400. Turning it on needs a model. effort is optional (absent keeps the saved one): default leaves it to the endpoint, and low, medium or high ask for that much reasoning, with a larger reply token limit at medium and high; any other value is 400, and so is an effort with an empty endpoint. A save that leaves it on probes the endpoint with a small request in up to five request formats and stores the first it accepts, when the key, model or effort changed or the switch was off; a failed probe refuses the save with 422 (key_refused, model_refused, too_small, request_refused, endpoint_refused, bad_reply for a model that answered without one JSON object) or 502 (quota, timeout, canceled, certificate, upstream; a name that does not resolve is unknown_host), and writes nothing. report switches the summary of status reports, sendLogs switches sending firewall log lines, and logAnalysis switches AI log analysis; all three are optional (absent keeps the saved value). Each can be set while the assistant is off, once an endpoint is saved, and a save with no endpoint that sets any of them is 400. A save that changes the endpoint, removes the key or empties the endpoint turns all three off. clearKey removes the key and turns the assistant off with no call, as does any save that leaves it off. The key is never returned.", role: auth.RoleAdmin},
	"POST /api/v1/ai/test":           {summary: "Probe the saved endpoint, key, model and reasoning effort with a small request in up to five request formats, and store the format it accepts. The body is optional: {basedOn: stamp} names the updated stamp of the form it was pressed on, and a saved stamp that differs is 409 settings_changed before anything is dialled; no body, or no basedOn, is no check. Answers 200 with ok and the mode, or ok false and a reason (auth, quota, model, too_small, request_refused, endpoint_refused, certificate, bad_reply, unknown_host, upstream, timeout, canceled); a failed probe changes nothing and a feature that is on stays on. 409 with code not_set_up without a saved endpoint and model, and 409 with code settings_changed when the settings changed while it ran, which shows nothing. Limited to 6 a minute per caller, as a save that probes is; over the limit is 429 with Retry-After.", role: auth.RoleAdmin},
	"GET /api/v1/ai/models":          {summary: "The model list as last fetched from the saved endpoint with the saved key, with its time and state: none before any fetch for these settings (or after a change of endpoint or key), listed, or unlisted for an endpoint that has no model list. skipped counts entries left out because their id is missing or one Ostiole cannot use, and truncated says the endpoint's list was longer than what was read. It never fetches.", role: auth.RoleAdmin},
	"POST /api/v1/ai/models/refresh": {summary: "Ask the saved endpoint for its models now, with the saved key when there is one, which shows it this router's address. Without a saved endpoint the answer is 409 with code no_endpoint. An endpoint with no model list is 200 with state unlisted; a refused key is 422 key_refused; a refused address is 422 endpoint_refused; a refused certificate is 502 certificate; a name that does not resolve is 502 unknown_host; an account out of credit, a list that is too slow and a call given up on are 502 quota, timeout and canceled; every other failure, including a status that would refuse a chat request, is 502 upstream with a sentence about the list. The body is optional, {basedOn: stamp} as for the test, and a stamp that differs from the saved one is 409 settings_changed before anything is dialled. The same 409 answers a fetch during which the settings changed, which shows nothing. One fetch runs at a time in the whole daemon: a second is 429 with code models_busy and Retry-After 5. Limited to 30 an hour per caller; over the limit is 429 with Retry-After.", role: auth.RoleAdmin},

	"POST /api/v1/ai/preview":                            {summary: "The exact text an ask would send to the model: the fixed instructions, the draft and the devices as JSON and the question as typed, with its SHA-256; in the two request formats that send no reply format the schema is in the text. Passwords, keys and tokens are never in it, and of a list URL only the host is. Nothing is sent. Over 1000 characters is 400 with its message. Limited to 30 a minute per caller.", role: auth.RoleOperator},
	"GET /api/v1/reports":                                {summary: "The status reports the router keeps in memory, newest first: id, time, window, what started it, level, title and whether an AI summary was made. At most 8; they are gone at a restart and when a log they came from is cleared.", role: auth.RoleViewer},
	"POST /api/v1/reports":                               {summary: "Build a plain status report of the last 24 hours (window 24h, the default) or 7 days (7d) and return it, with the sections and the attention list. It sends nothing. An operator's or an administrator's report is kept, a viewer's is only returned. At most 10 a minute per caller.", role: auth.RoleViewer},
	"GET /api/v1/reports/{id}":                           {summary: "One kept report, with its sections and its summary when one was made. 404 once it has aged out. by, who asked for it, is for administrators.", role: auth.RoleViewer},
	"GET /api/v1/reports/time-check":                     {summary: "Whether the router's time zone skips or repeats a time of day (time=HH:MM) on a day in the next year: skipped and repeated, each the first such date as YYYY-MM-DD, either absent. A skipped time sends no daily report that day.", role: auth.RoleViewer},
	"GET /api/v1/reports/{id}/outgoing":                  {summary: "The exact system and user text a summary of the report would send, and the SHA-256 of both. Sends nothing. 409 with code ai_off, not_set_up or report_ai_off while a summary could not be made. Limited to 30 a minute per caller, as a preview of a question is; over the limit is 429 with Retry-After.", role: auth.RoleOperator},
	"POST /api/v1/reports/{id}/summary":                  {summary: "Ask the AI endpoint for the report's summary, in the saved request format. The optional body previewHash that no longer matches what would be sent is 409 with code stale_preview and the new text, and nothing is sent. 200 with the report: its summary is ok, or failed with a reason (auth, quota, upstream, timeout, model_unavailable, too_large, request_refused, endpoint_refused, unknown_host, canceled, refused, truncated_reply or bad_reply) and the plain report stands. 409 ai_off, not_set_up or report_ai_off. 429 over the limit (6 a minute and 30 an hour per caller), with the assistant busy or with a summary of this report in progress (summary_busy). It writes an audit event of the caller and the time only.", role: auth.RoleOperator},
	"GET /api/v1/diagnostics/log-analysis":               {summary: "The log analyses kept in memory, newest first. At most 8; gone at a restart, when cleared, or when any source log (firewall, WAF events, proxy requests) is cleared. by is for administrators.", role: auth.RoleViewer},
	"POST /api/v1/diagnostics/log-analysis":              {summary: "Run a plain log analysis across firewall, reverse proxy WAF events, and reverse proxy requests over window (1h, 6h, 24h default, or 7d). Sends nothing. An operator's or administrator's run is kept; a viewer's is returned only. Limited to 10 a minute per caller, 1 in-flight per caller (log_analysis_busy), and 2 daemon-wide (log_analysis_busy_router).", role: auth.RoleViewer},
	"DELETE /api/v1/diagnostics/log-analysis":            {summary: "Drop every kept log analysis from memory without clearing the underlying logs. Writes an audit event.", role: auth.RoleAdmin},
	"GET /api/v1/diagnostics/log-analysis/sources":       {summary: "Availability, enabled state, held counts, and oldest timestamps of the firewall, WAF event, and proxy request logs, plus whether log files are active.", role: auth.RoleViewer},
	"GET /api/v1/diagnostics/log-analysis/{id}":          {summary: "One kept log analysis with its plain digest, deterministic findings, cross-log correlations, and optional AI report. 404 when gone. by is for administrators.", role: auth.RoleViewer},
	"GET /api/v1/diagnostics/log-analysis/{id}/outgoing": {summary: "The exact system and user text an AI log analysis call would send, its SHA-256 hash, and whether trimming applied. Sends nothing. 409 ai_off, not_set_up or log_analysis_ai_off. Limited to 30 a minute per caller.", role: auth.RoleOperator},
	"POST /api/v1/diagnostics/log-analysis/{id}/ai":      {summary: "Ask the AI endpoint to analyse a kept plain log analysis. Optional previewHash mismatch returns 409 stale_preview with the updated preview. 200 with the analysis (ai ok or failed, preserving the plain digest). 409 ai_off, not_set_up or log_analysis_ai_off. 429 over the limit (6 a minute and 30 an hour per caller) or busy (analysis_busy, ask_busy, ask_busy_router). Writes an audit event.", role: auth.RoleOperator},
	"POST /api/v1/ai/ask":                                {summary: "Ask the model for new aliases, rules, port forwards or outbound NAT rules, given the draft in the body and a question of 1 to 1000 characters. The question goes as typed with the draft and the devices as JSON, without passwords, keys and tokens; of a list URL only the host goes. An optional previewHash that no longer matches what would be sent is 409 with the new preview and nothing is sent. The feature must be on with an endpoint, a model and a probed request format saved (409 with code ai_off or not_set_up otherwise). One call is made, in the saved request format; the endpoint's refusal of that format fails the ask with request_refused. Answers 200 with status proposal (items, each with the server's risk flags), empty, invalid (issues) or failed (reason), or 502 with a code of auth, quota, upstream, timeout, model_unavailable, too_large, request_refused, endpoint_refused, unknown_host or canceled. At most 6 a minute and 60 an hour per caller, one at a time per caller (429 with code ask_busy) and four in the daemon (429 with code ask_busy_router); over a limit is 429 with Retry-After. It writes an audit event of the caller and the time only.", role: auth.RoleOperator},

	"POST /api/v1/ai/explain/preview": {summary: "The exact text an explanation would send to the model: the fixed instructions, the configuration as JSON, and the subject, with its SHA-256; in the two request formats that send no reply format the schema is in the text. The body is {kind, config, target, seq, time}: kind is draft, rule, alias, system, review or log. For every kind but log, config is the draft (refused for log), and target is the id of a rule or the name of an alias, which the draft (or the saved configuration for a viewer's rule) has to hold (404 with code no_such_item otherwise) and which draft, system, review and log do not take. For log, seq and time name one blocked firewall log entry still in memory (404 with code entry_gone when gone or its time differs; 400 with code not_explainable for accepts, kind other, empty action or entries with no addresses; 503 when the firewall log is unavailable or no configuration is running yet). The subject of a draft is its changes against the saved configuration, which the server reads itself, in three parts: the changes in the names, addresses, ports and descriptions of its zones, interfaces, aliases, schedules, gateways, VPN peers, rules, NAT and management ports, each with its old and new value and at most 100 (20 when the context is still over its cap) and a count of the rest; how many settings changed in each part of the configuration, as a section's name and a number, never a path or a value, so settings the first part does not hold, such as DHCP and DNS, are counted only; and the risks of the draft that the checks of POST /api/v1/config/risks find. A draft that changes only values that never leave the router, such as a password or a key, is 400 with code nothing_to_explain. The subject of a rule or an alias is the item as the assistant's context has it, with its description; a list inside it holds at most 50 values and a count of the rest, and of a list URL only the host is sent. A rule of a draft that validates also carries Ostiole's own risks of that rule (codes and one fixed sentence each, checked on a redacted copy), and each sentence is a fact too; for a draft that does not validate, a fact says the checks did not run. The subject of the system rules is the rows the rules page shows, at most 60 (20 when the context is still over its cap; when it cuts, half go to the rows checked after the zone's own rules, more when the other rows are fewer), each with its chain, whether it is checked after the zone's own rules (after), whether it logs and at most 50 zones, without their counter keys. The subject of a rule review is the findings of POST /api/v1/rules/review, warnings first, at most 30 (10 when the context is still over its cap), each with the view rows of the rules, port forwards or 1:1 mappings it names (lists cut at 50 values with a count); a review with no findings is 400 with code nothing_to_explain. The subject of a log entry is the entry without its raw prefix against the running configuration, together with worked-out zone, outgoing note, local time, address scopes, device rows, alias membership and matched rule row (or the entry alone when the context is still over its cap). A block Ostiole counts as routine (a default or zone drop, or a scan or flood protection drop, on an external zone; packet hardening other than block-spoofed; block-private and block-bogons) also carries expected with a fixed reason, in both sizes, and that reason is a fact too. The draft has to validate (422 otherwise, for a draft, the system rules or a rule review). A missing or unexpected field is 400. Passwords, keys and tokens are never in it, and of a list URL only the host is. truncated says a cap cut what would be sent. facts holds Ostiole's own checks of the subject, for every caller: for a rule, its risks, or that the checks did not run when the configuration does not validate; for a log entry, the routine-block reason; for other kinds none. It holds none of the sentences about what was sent, which come only with the explanation's facts. A viewer, and any caller while the assistant is off, not set up or unavailable, or for a log entry while sendLogs is off, gets 200 with facts alone and text and hash empty. A viewer's rule is read from the saved configuration, the one their redacted copy came from, and not from the config sent, so the saved configuration has to hold the target; anyone else's rule is read from the draft sent. A viewer's reply reads nothing of the assistant's settings. The facts-only reply reads none of the devices and writes no audit event. Nothing is sent. Limited to 30 a minute per caller; kind rule, and kind draft when the text is built, also take one from the 60-a-minute risks bucket shared with POST /api/v1/config/risks, one at a time per caller with it (429 with code risks_busy); kind review also takes one from the 60-a-minute review bucket shared with POST /api/v1/rules/review when the text is built.", role: auth.RoleViewer},
	"POST /api/v1/ai/explain":         {summary: "Ask the model to explain the draft in the body, a rule or an alias of it, its system rules, its rule review, or a blocked firewall log entry, as {kind, config, target, seq, time, previewHash}, in the saved request format. The draft is explained by its changes against the saved configuration and the risks the checks of POST /api/v1/config/risks find, the rule review by the findings of POST /api/v1/rules/review with the rows they name, and a log entry by seq and time against the running configuration, as the preview describes. The explanation is prose and references only: it holds no fix, no risk and no verdict. suggestions are the model's own ideas in the shape of points, at most 10 of 400 characters, never Ostiole's checks, and an empty list when it has none. A missing or unexpected field is 400; a draft that changes only values that never leave the router, or a rule review with no findings, is 400 with code nothing_to_explain; a log entry that is not a blocked IP packet with a known kind is 400 with code not_explainable; a rule or an alias the draft does not hold is 404 with code no_such_item; a log entry no longer in memory or whose time differs is 404 with code entry_gone; a draft for draft, system or review that does not validate is 422; a log request when the firewall log is unavailable or no configuration is running yet is 503. An optional previewHash that no longer matches what would be sent is 409 with code stale_preview and the new preview, and nothing is sent. The feature must be on with an endpoint, a model and a probed request format saved (409 with code ai_off or not_set_up otherwise), and log entries also need the sendLogs switch on (409 with code logs_off otherwise). Answers 200 with status explained (summary, points, caveats, suggestions) or failed (reason refused, truncated_reply or bad_reply), with the model and its usage when it answered; or 502 with a code of auth, quota, upstream, timeout, model_unavailable, too_large, request_refused, endpoint_refused, unknown_host or canceled. A point's or a suggestion's kind and ref name a rule, port forward, outbound rule, 1:1 mapping, alias or zone the configuration holds (for a draft, the saved configuration too), or are empty. The model's text is cleaned and capped, and cut says when it was. facts holds the server's own sentences about what was sent, such as how many values could not be read, Ostiole's own risks of a rule, that a blocked log entry is routine, or that a log entry was explained against the rules running now; it is there on a failed reply too and is never the model's text, which is summary, points, caveats and suggestions. checks holds only Ostiole's own checks of the item (for a rule, its risks or that the checks did not run; for a log entry, the routine-block reason; empty otherwise), with none of the sentences about what was sent, on a failed reply too. At most 6 a minute and 60 an hour per caller, one at a time per caller (429 with code ask_busy) and four in the daemon (429 with code ask_busy_router); kinds rule and draft also take one from the 60-a-minute risks bucket shared with POST /api/v1/config/risks, one at a time per caller with it (429 with code risks_busy); kind review also takes one from the 60-a-minute review bucket shared with POST /api/v1/rules/review; over a limit is 429 with Retry-After. It writes an audit event (ai.explain or ai.explain.log) of the caller and the time only, with no target.", role: auth.RoleOperator},

	"GET /metrics":             {summary: "Metrics in the Prometheus text format. A token limited to the metrics reads them and nothing else.", role: auth.RoleViewer},
	"GET /api/v1/openapi.json": {summary: "This description.", public: true},
}

func (a *api) registerOpenAPI(mux *router) {
	mux.HandleFunc("GET /api/v1/openapi.json", a.public(func(w http.ResponseWriter, r *http.Request) error {
		scheme := "https"
		if r.TLS == nil {
			scheme = "http"
		}
		writeJSON(w, http.StatusOK, a.openAPI(scheme+"://"+r.Host))
		return nil
	}))
}

// OpenAPIDocument renders the description without running a server, for
// anyone generating a client or checking it into a repository. The
// handlers are built only so the routes register themselves.
func OpenAPIDocument(baseURL string) ([]byte, error) {
	a := &api{}
	mux := &router{mux: http.NewServeMux()}
	a.routes = mux
	mux.HandleFunc("GET /api/v1/health", a.health)
	a.register(mux)
	return marshalOpenAPI(a.openAPI(baseURL))
}

// openAPI builds the description from the routes that were registered.
func (a *api) openAPI(baseURL string) map[string]any {
	paths := map[string]any{}
	sorted := append([]route{}, a.routes.routes...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Path != sorted[j].Path {
			return sorted[i].Path < sorted[j].Path
		}
		return sorted[i].Method < sorted[j].Method
	})
	for _, rt := range sorted {
		item, _ := paths[rt.Path].(map[string]any)
		if item == nil {
			item = map[string]any{}
			paths[rt.Path] = item
		}
		op := map[string]any{
			"summary":     rt.Summary,
			"operationId": operationID(rt),
			"responses": map[string]any{
				"200": map[string]any{"description": "Success"},
				"401": map[string]any{"description": "Authentication required"},
				"403": map[string]any{"description": "The caller's role does not allow this"},
			},
		}
		switch {
		case rt.Public:
			op["security"] = []any{}
		case rt.Session:
			op["security"] = []any{map[string]any{"session": []string{}}}
			op["x-required-role"] = string(rt.Role)
		default:
			op["security"] = []any{
				map[string]any{"session": []string{}},
				map[string]any{"token": []string{}},
			}
			op["x-required-role"] = string(rt.Role)
		}
		if params := pathParams(rt.Path); len(params) > 0 {
			op["parameters"] = params
		}
		item[strings.ToLower(rt.Method)] = op
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":   "Ostiole",
			"version": version.Version,
			"description": "The API behind the Ostiole web UI. Every endpoint takes either the " +
				"session cookie the UI uses or an API token in an Authorization header, " +
				"except the ones under /auth about the session itself, which take only the " +
				"cookie. Roles are admin, operator, and viewer; each endpoint says " +
				"the least it needs.",
			"license": map[string]any{"name": "AGPL-3.0-or-later"},
		},
		"servers": []any{map[string]any{"url": baseURL}},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"session": map[string]any{
					"type": "apiKey", "in": "cookie", "name": SessionCookie,
					"description": "Set by POST /api/v1/auth/login, or by the second step it " +
						"asks for when the account has MFA. Mutating requests with a " +
						"session also need the " + RequestHeader + " header.",
				},
				"token": map[string]any{
					"type": "http", "scheme": "bearer",
					"description": "An API token from POST /api/v1/auth/tokens, sent as " +
						"Authorization: Bearer ost_…",
				},
			},
		},
		"paths": paths,
	}
}

func operationID(rt route) string {
	id := strings.ToLower(rt.Method) + strings.NewReplacer("/", "_", "{", "", "}", "", ".", "_", "-", "_").
		Replace(strings.TrimPrefix(rt.Path, "/api/v1"))
	return strings.Trim(id, "_")
}

func pathParams(path string) []any {
	var out []any
	for part := range strings.SplitSeq(path, "/") {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			out = append(out, map[string]any{
				"name":     strings.Trim(part, "{}"),
				"in":       "path",
				"required": true,
				"schema":   map[string]any{"type": "string"},
			})
		}
	}
	return out
}

// marshalOpenAPI is used by the CLI to write the description to a file.
func marshalOpenAPI(doc map[string]any) ([]byte, error) {
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

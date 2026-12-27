package services

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"ostiole/internal/journald"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/wafevent"
)

// The proxy's own JSON, in structs of ours rather than Caddy's: the
// daemon never links Caddy, and the sidecar's `validate` is what says
// whether a field name is right.
type (
	jsonMap = map[string]any

	caddyConfig struct {
		Admin   caddyAdmin   `json:"admin"`
		Logging caddyLogging `json:"logging"`
		Apps    caddyApps    `json:"apps"`
	}

	caddyAdmin struct {
		Listen string      `json:"listen"`
		Config adminConfig `json:"config"`
	}

	// adminConfig: Caddy keeps a copy of every configuration it loads in
	// its state directory unless told not to. Ours is rendered from the
	// model every time, so the copy is never read.
	adminConfig struct {
		Persist bool `json:"persist"`
	}

	caddyLogging struct {
		Logs map[string]caddyLog `json:"logs"`
	}

	caddyLog struct {
		Level   string            `json:"level"`
		Writer  map[string]string `json:"writer"`
		Encoder jsonMap           `json:"encoder"`
		Exclude []string          `json:"exclude,omitempty"`
	}

	caddyApps struct {
		TLS  *tlsApp  `json:"tls,omitempty"`
		HTTP *httpApp `json:"http,omitempty"`
	}

	tlsApp struct {
		Certificates tlsCertificates `json:"certificates"`
		// DisableOCSPStapling keeps the router from asking a certificate's
		// issuer about it on a schedule (ADR-0016).
		DisableOCSPStapling bool `json:"disable_ocsp_stapling"`
	}

	tlsCertificates struct {
		LoadFiles []certKeyPair `json:"load_files"`
	}

	certKeyPair struct {
		Certificate string   `json:"certificate"`
		Key         string   `json:"key"`
		Tags        []string `json:"tags,omitempty"`
	}

	httpApp struct {
		Servers     map[string]*httpServer `json:"servers"`
		GracePeriod string                 `json:"grace_period"`
		// Metrics is switched on for the app: per server is what Caddy
		// 2.11 warns about at every reload.
		Metrics *emptyObject `json:"metrics,omitempty"`
	}

	httpServer struct {
		Listen            []string     `json:"listen"`
		AutomaticHTTPS    autoHTTPS    `json:"automatic_https"`
		Protocols         []string     `json:"protocols,omitempty"`
		Allow0RTT         *bool        `json:"allow_0rtt,omitempty"`
		ReadHeaderTimeout string       `json:"read_header_timeout"`
		IdleTimeout       string       `json:"idle_timeout"`
		MaxHeaderBytes    int          `json:"max_header_bytes"`
		TLSConnPolicies   []jsonMap    `json:"tls_connection_policies,omitempty"`
		StrictSNIHost     bool         `json:"strict_sni_host,omitempty"`
		Logs              *emptyObject `json:"logs,omitempty"`
		Routes            []httpRoute  `json:"routes,omitempty"`
		Errors            *httpErrors  `json:"errors,omitempty"`
	}

	httpErrors struct {
		Routes []httpRoute `json:"routes"`
	}

	autoHTTPS struct {
		Disable bool `json:"disable"`
	}

	// emptyObject is a switch Caddy reads as present or absent.
	emptyObject struct{}

	httpRoute struct {
		Match    []jsonMap `json:"match,omitempty"`
		Handle   []jsonMap `json:"handle,omitempty"`
		Terminal bool      `json:"terminal,omitempty"`
	}
)

// challengeUpstream is where the http-01 solver binds while the proxy
// owns port 80.
var challengeUpstream = fmt.Sprintf("127.0.0.1:%d", model.ChallengePort)

// Timeouts a listener on the internet needs. A slow request should not
// hold a connection open for as long as it likes.
const (
	proxyHeaderTimeout = "10s"
	proxyIdleTimeout   = "2m"
	proxyDialTimeout   = "10s"
	proxyHealthTimeout = "5s"
	proxyMaxHeader     = 65536
)

// proxyGracePeriod is how long a stop waits for requests still running.
// Caddy's default waits for all of them, and a player that has stopped
// reading holds its download open until Caddy's one-minute write idle
// timeout cuts it, so a restart waited that long while the sites refused
// connections. A reload does not wait: a stream outlives an apply.
const proxyGracePeriod = "5s"

// proxyStreamCloseDelay is how long the tunnels of a replaced configuration
// stay open. Without a delay Caddy says goodbye to each one inside the reload,
// which waits for as long as one client does not read.
const proxyStreamCloseDelay = "1s"

// render returns the files an enabled proxy needs: the configuration, the
// list of certificates an apply has to place, and the CA of any pool that
// speaks TLS to a private issuer.
func (p *Proxy) render(cfg *model.Config) network.Files {
	files := network.Files{}
	pr := cfg.Services.Proxy
	conf := caddyConfig{
		Admin:   caddyAdmin{Listen: "unix/" + ProxyAdminSocket, Config: adminConfig{Persist: false}},
		Logging: caddyLogging{Logs: map[string]caddyLog{"default": p.logConfig(cfg)}},
	}
	conf.Apps.TLS = p.tlsApp(pr)
	conf.Apps.HTTP = p.httpApp(cfg)

	raw, err := json.MarshalIndent(conf, "", "  ")
	if err != nil {
		// Every value here came out of a validated configuration.
		panic(err)
	}
	files[proxyConfName] = string(raw) + "\n"
	files[proxyCertList] = strings.Join(pr.Certificates(), "\n") + "\n"
	for _, pool := range pr.Pools {
		if pool.TLS && pool.TLSCAPEM != "" {
			files[poolCAName(pool.ID)] = pool.TLSCAPEM
		}
	}
	return files
}

// poolCAName is where a pool's private issuer is written. It is a public
// certificate, so it sits beside the rest rather than under certs/<id>.
func poolCAName(id string) string { return proxyCertsDir + "/pool-" + id + "-ca.pem" }

// logConfig follows system.logging.level. Caddy writes one JSON line per
// record to stderr through the writer ostiole-proxy registers, which puts
// each line's priority in front for the journal. The level comes from
// EffectiveLevel, like every other daemon's: the proxy is not capped by a
// LogLevelMax drop-in, so this file is the only thing holding it to the
// level the rest of the router runs at.
//
// A request is cut down in every line that names it, a request's line and
// an error's alike, whatever the level: no query string, which can carry a
// token, no headers either way, and no TLS details. What a request line
// keeps is what the Requests tab shows, with the site and the user agent
// put on by the routes (requestFields). The WAF's own logger is left out:
// rule by rule it says again what the audit line says, with the whole URI,
// and the audit line is redacted (wafevent).
func (p *Proxy) logConfig(cfg *model.Config) caddyLog {
	level := "WARN"
	switch cfg.System.Logging.EffectiveLevel() {
	case model.LogError:
		level = "ERROR"
	case model.LogInfo:
		level = "INFO"
	case model.LogDebug:
		level = "DEBUG"
	}
	return caddyLog{
		Level:  level,
		Writer: map[string]string{"output": journald.CaddyWriter},
		Encoder: jsonMap{
			"format": "filter",
			"wrap":   jsonMap{"format": "json"},
			"fields": jsonMap{
				"request>uri":     uriFilter(cfg.Services.Proxy.RedactedPrefixes()),
				"request>headers": jsonMap{"filter": "delete"},
				"request>tls":     jsonMap{"filter": "delete"},
				"resp_headers":    jsonMap{"filter": "delete"},
			},
		},
		Exclude: []string{wafLogger},
	}
}

// uriFilter cuts the query off a request's URI and, for each prefix given,
// replaces what follows it in the path with the marker; a bare prefix is
// left as it is. With no prefix it is the plain regexp filter. Otherwise
// it is multi_regexp, which Caddy limits to 50 operations and 1,000
// characters a pattern: this is two operations and one pattern, which
// model.ProxyRedactPathsMax keeps in bounds. The prefixes are sorted, so
// one that starts another matches first and hides more.
func uriFilter(prefixes []string) jsonMap {
	const strip = `\?.*$`
	if len(prefixes) == 0 {
		return jsonMap{"filter": "regexp", "regexp": strip, "value": ""}
	}
	quoted := make([]string, len(prefixes))
	for i, p := range prefixes {
		quoted[i] = regexp.QuoteMeta(p)
	}
	return jsonMap{"filter": "multi_regexp", "operations": []jsonMap{
		{"regexp": strip, "value": ""},
		{"regexp": "(?s)^(" + strings.Join(quoted, "|") + ").+", "value": "${1}" + wafevent.Redacted},
	}}
}

// wafLogger is the logger coraza-caddy writes each matched rule to.
const wafLogger = "http.handlers.waf"

func (p *Proxy) tlsApp(pr model.Proxy) *tlsApp {
	var pairs []certKeyPair
	for _, id := range pr.Certificates() {
		// Every certificate the proxy serves is a copy under its own
		// directory, the built-in pair included: the originals are root's
		// and the sidecar runs as nobody in particular.
		dir := filepath.Join(p.Dir, proxyCertsDir, id)
		pairs = append(pairs, certKeyPair{
			Certificate: filepath.Join(dir, "fullchain.pem"),
			Key:         filepath.Join(dir, "key.pem"),
			Tags:        []string{id},
		})
	}
	if len(pairs) == 0 {
		return nil
	}
	return &tlsApp{Certificates: tlsCertificates{LoadFiles: pairs}, DisableOCSPStapling: true}
}

// serverHeaderRoute takes the Server and Via headers off every response,
// the upstream's included. Caddy sets its own Server before any handler
// runs and reverse_proxy adds "Via: 1.1 Caddy", so the removal is
// deferred to the moment the response is written. While
// requests are logged, it puts the user agent on each request's line, the
// one header the line keeps, and what the server behind the proxy
// answered, null when none did.
func serverHeaderRoute(records bool) httpRoute {
	handle := []jsonMap{{
		"handler":  "headers",
		"response": jsonMap{"deferred": true, "delete": []string{"Server", "Via"}},
	}}
	if records {
		handle = append(handle,
			jsonMap{"handler": "log_append", "key": "user_agent", "value": "{http.request.header.User-Agent}"},
			jsonMap{"handler": "log_append", "key": "upstream_status", "value": "{http.reverse_proxy.status_code}"},
		)
	}
	return httpRoute{Handle: handle}
}

// errorRoutes answer a handler's error, the WAF's 403 among them. An
// error route has to write the response itself, and the header is taken
// off before it does. While requests are logged, an error the WAF made
// is noted on the request's line: the WAF names its errors after its
// transaction.
func errorRoutes(records bool) *httpErrors {
	var routes []httpRoute
	if records {
		routes = append(routes, httpRoute{
			Match: []jsonMap{{
				"vars": jsonMap{"{http.error.id}": []string{"{http.transaction_id}"}},
				"not":  []jsonMap{{"vars": jsonMap{"{http.transaction_id}": []string{""}}}},
			}},
			Handle: []jsonMap{{"handler": "log_append", "key": "waf", "value": "refused"}},
		})
	}
	routes = append(routes, httpRoute{Handle: []jsonMap{
		{"handler": "headers", "response": jsonMap{"delete": []string{"Server"}}},
		{"handler": "static_response", "status_code": "{http.error.status_code}"},
	}})
	return &httpErrors{Routes: routes}
}

func (p *Proxy) httpApp(cfg *model.Config) *httpApp {
	pr := cfg.Services.Proxy
	plain := &httpServer{
		Listen:         []string{fmt.Sprintf(":%d", pr.HTTPPortOr())},
		AutomaticHTTPS: autoHTTPS{Disable: true},
		// Caddy's default adds h2 and h3. On a plain listener it warns at
		// each load that it skipped them, and still answers cleartext HTTP/2.
		Protocols:         []string{"h1"},
		ReadHeaderTimeout: proxyHeaderTimeout,
		IdleTimeout:       proxyIdleTimeout,
		MaxHeaderBytes:    proxyMaxHeader,
	}
	secure := &httpServer{
		Listen:            []string{fmt.Sprintf(":%d", pr.HTTPSPortOr())},
		AutomaticHTTPS:    autoHTTPS{Disable: true},
		Protocols:         []string{"h1", "h2"},
		ReadHeaderTimeout: proxyHeaderTimeout,
		IdleTimeout:       proxyIdleTimeout,
		MaxHeaderBytes:    proxyMaxHeader,
		StrictSNIHost:     true,
	}
	if pr.HTTP3 {
		secure.Protocols = append(secure.Protocols, "h3")
		// Caddy takes QUIC early data unless told not to. A request sent
		// that way can be replayed, and a site's Allow from answers it 425.
		secure.Allow0RTT = new(bool)
	}
	// A request line per request is only worth the journal at the levels
	// that keep what the daemons say about their clients.
	if cfg.System.Logging.Records() {
		plain.Logs, secure.Logs = &emptyObject{}, &emptyObject{}
	}

	// Nothing this proxy sends names the software behind it, on the
	// ordinary path or on an error's.
	records := cfg.System.Logging.Records()
	plain.Routes = append(plain.Routes, serverHeaderRoute(records))
	secure.Routes = append(secure.Routes, serverHeaderRoute(records))
	plain.Errors, secure.Errors = errorRoutes(records), errorRoutes(records)

	// The challenge route comes next and always: with the proxy up, port
	// 80 is its, and the solver listens on model.ChallengePort behind it.
	plain.Routes = append(plain.Routes, httpRoute{
		Match: []jsonMap{{"path": []string{"/.well-known/acme-challenge/*"}}},
		Handle: []jsonMap{{
			"handler":   "reverse_proxy",
			"upstreams": []jsonMap{{"dial": challengeUpstream}},
		}},
		Terminal: true,
	})

	// {http.request.host} is the name without its port, so a proxy that is
	// not on 443 has to put its own back or the redirect lands nowhere.
	target := "https://{http.request.host}"
	if pr.HTTPSPortOr() != model.ProxyHTTPSPort {
		target += fmt.Sprintf(":%d", pr.HTTPSPortOr())
	}
	for _, site := range pr.Sites {
		if !site.Enabled {
			continue
		}
		handler := jsonMap{
			"handler": "static_response", "status_code": 308,
			"headers": jsonMap{"Location": []string{target + "{http.request.uri}"}},
		}
		if site.PlainHTTP {
			handler = p.siteSubroute(cfg, site)
		}
		plain.Routes = append(plain.Routes, httpRoute{
			Match: []jsonMap{{"host": site.Hosts}}, Handle: []jsonMap{handler}, Terminal: true,
		})
		secure.Routes = append(secure.Routes, httpRoute{
			Match: []jsonMap{{"host": site.Hosts}}, Handle: []jsonMap{p.siteSubroute(cfg, site)}, Terminal: true,
		})
		id := site.Certificate
		if id == "" {
			id = model.SelfCertificate
		}
		secure.TLSConnPolicies = append(secure.TLSConnPolicies, jsonMap{
			"match":                 jsonMap{"sni": site.Hosts},
			"certificate_selection": jsonMap{"any_tag": []string{id}},
		})
	}
	// Caddy answers a request no route takes with an empty 200. A name no
	// site claims is refused instead; the challenge route comes before this.
	refuse := httpRoute{Handle: []jsonMap{{"handler": "static_response", "status_code": 403}}}
	plain.Routes = append(plain.Routes, refuse)
	secure.Routes = append(secure.Routes, refuse)
	// So is a handshake for one. Left to the loaded certificates, a client
	// that names nothing gets any that lists the address it dialled, and the
	// built-in pair lists all of the router's.
	secure.TLSConnPolicies = append(secure.TLSConnPolicies, jsonMap{"drop": true})
	return &httpApp{
		Servers:     map[string]*httpServer{"http": plain, "https": secure},
		GracePeriod: proxyGracePeriod,
		Metrics:     &emptyObject{},
	}
}

// siteSubroute is what a matched site runs: the address check, the WAF,
// the per-path pools, and the site's own pool last.
func (p *Proxy) siteSubroute(cfg *model.Config, site model.ProxySite) jsonMap {
	pr := &cfg.Services.Proxy
	var routes []httpRoute
	if cfg.System.Logging.Records() {
		// A request's line names the site that answered it.
		routes = append(routes, httpRoute{Handle: []jsonMap{{"handler": "log_append", "key": "site", "value": site.ID}}})
	}
	if len(site.AllowFrom) > 0 {
		// An alias with nothing written in it lets no one in, rather than
		// everyone.
		routes = append(routes, httpRoute{
			Match:    []jsonMap{{"not": []jsonMap{{"remote_ip": jsonMap{"ranges": cfg.AllowFromRanges(site.AllowFrom)}}}}},
			Handle:   []jsonMap{{"handler": "static_response", "status_code": 403}},
			Terminal: true,
		})
	}
	// A WebSocket opened over HTTP/2 or HTTP/3 is a request whose body never
	// ends: the WAF would wait for that end, and Caddy cuts the body once the
	// client has been quiet for a minute. For HTTP/1.1 WebSockets the same
	// handler bounds hijacked writes so a stalled client cannot block a reload.
	checks := []jsonMap{{"handler": "ostiole_websocket"}}
	if profile, ok := pr.Profile(site.WAF); ok {
		checks = append(checks, jsonMap{
			"handler":        "waf",
			"load_owasp_crs": true,
			"directives":     wafDirectives(p.Dir, *profile, site.ID, cfg.Services.Proxy.RedactedPrefixes()...),
		})
	}
	routes = append(routes, httpRoute{Handle: checks})
	for _, path := range site.Paths {
		pool, ok := pr.Pool(path.Pool)
		if !ok {
			continue
		}
		routes = append(routes, httpRoute{
			Match:    []jsonMap{{"path": []string{path.Prefix + "*"}}},
			Handle:   []jsonMap{p.reverseProxy(*pool, site)},
			Terminal: true,
		})
	}
	if pool, ok := pr.Pool(site.Pool); ok {
		routes = append(routes, httpRoute{Handle: []jsonMap{p.reverseProxy(*pool, site)}})
	}
	return jsonMap{"handler": "subroute", "routes": routes}
}

// reverseProxy is one pool as an HTTP handler.
func (p *Proxy) reverseProxy(pool model.ProxyPool, site model.ProxySite) jsonMap {
	ups := make([]jsonMap, 0, len(pool.Upstreams))
	for _, u := range pool.Upstreams {
		ups = append(ups, jsonMap{"dial": u.Address})
	}
	h := jsonMap{"handler": "reverse_proxy", "upstreams": ups, "stream_close_delay": proxyStreamCloseDelay}
	if pool.Policy != "" {
		h["load_balancing"] = jsonMap{"selection_policy": jsonMap{"policy": pool.Policy}}
	}
	checks := jsonMap{}
	if pool.HealthPath != "" {
		interval := pool.HealthSeconds
		if interval == 0 {
			interval = model.DefaultPoolHealthSeconds
		}
		checks["active"] = jsonMap{
			"path": pool.HealthPath, "interval": seconds(interval),
			"timeout": proxyHealthTimeout, "expect_status": 2,
		}
	}
	if pool.FailSeconds > 0 {
		checks["passive"] = jsonMap{"fail_duration": seconds(pool.FailSeconds), "max_fails": 1}
	}
	if len(checks) > 0 {
		h["health_checks"] = checks
	}
	transport := jsonMap{"protocol": "http", "dial_timeout": proxyDialTimeout}
	if pool.ProxyProtocol != "" {
		transport["proxy_protocol"] = pool.ProxyProtocol
	}
	if pool.TLS {
		tls := jsonMap{}
		if pool.TLSServerName != "" {
			tls["server_name"] = pool.TLSServerName
		}
		if pool.TLSInsecure {
			tls["insecure_skip_verify"] = true
		}
		if pool.TLSCAPEM != "" {
			tls["root_ca_pem_files"] = []string{filepath.Join(p.Dir, poolCAName(pool.ID))}
		}
		transport["tls"] = tls
	}
	h["transport"] = transport
	if site.HostHeader == "upstream" {
		h["headers"] = jsonMap{"request": jsonMap{
			"set": jsonMap{"Host": []string{"{http.reverse_proxy.upstream.hostport}"}},
		}}
	}
	return h
}

func seconds(n int) string { return fmt.Sprintf("%ds", n) }

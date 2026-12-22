package services

import (
	"cmp"
	"crypto/sha256"
	"embed"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"ostiole/internal/model"
	"ostiole/internal/wafevent"
)

// The Core Rule Set application exclusion plugins, pinned in
// crs/VERSIONS and written to disk at apply time. They are static, so
// they travel with the release rather than through a render.
//
//go:embed crs/plugins/*.conf
var crsPlugins embed.FS

const crsDirName = "crs"

// crsFiles names the embedded plugin files, by their name on disk.
func crsFiles() map[string]string {
	out := map[string]string{}
	entries, err := fs.ReadDir(crsPlugins, "crs/plugins")
	if err != nil {
		return out
	}
	for _, e := range entries {
		raw, err := crsPlugins.ReadFile("crs/plugins/" + e.Name())
		if err != nil {
			continue
		}
		out[filepath.Join(crsDirName, e.Name())] = string(raw)
	}
	return out
}

// crsInclude includes an application's set file, if it ships that part.
// coraza-caddy keeps a WAF across reloads while its directives read the
// same, whatever the files they include hold, so the file's hash goes in
// first: a set that changed changes caddy.json, and the reload an apply
// then does builds the WAF again.
func crsInclude(b *strings.Builder, dir, app, part string) {
	raw, err := crsPlugins.ReadFile(fmt.Sprintf("crs/plugins/%s-%s.conf", app, part))
	if err != nil {
		return
	}
	fmt.Fprintf(b, "# sha256 %x\n", sha256.Sum256(raw))
	fmt.Fprintf(b, "Include %s\n", filepath.Join(dir, crsDirName, app+"-"+part+".conf"))
}

// cloudflareCookies matches the cookies Cloudflare's documentation lists
// it setting on a site it serves.
const cloudflareCookies = `^(?:__cf_bm|__cflb|__cfruid|__cfseq.*|__cfwaitingroom|_cfuvid|cf_clearance|cf_chl_rc_(?:i|ni|m)|cf_ob_info|cf_use_ob)$`

// The first rule ID Ostiole writes. CRS reserves 10000-99999 for local
// rules, and everything below is a counter from here, which
// model.MaxWAFExclusions keeps under the fixed request rules at 19001-19013
// (wafRequestRules) and the AI crawler rules at 19101-19113
// (wafCrawlerRules). Ostiole's own exclusion sets take a thousand each from
// 20000: vaultwarden 20000-20999, jellyfin 21000-21999, tendrils
// 22000-22999, cavu 23000-23999.
const wafRuleBase = 10000

// partsRule refuses more multipart parts than the profile allows.
const partsRule = 19003

// A multipart/form-data Content-Type is plain when PHP, which takes the
// first "boundary" in the header up to the next , or ; or the closing
// quote, and Go's mime.ParseMediaType, which Coraza reads it with, find the
// same boundary: lower-case parameter names, boundary once, charset at
// most once, nothing else. An unquoted boundary is the RFC 2046 characters
// Go also takes as a token, without the apostrophe, which other parsers
// strip (GHSA-j4wj-cxgv-hhv8).
const (
	plainBoundary = `(?:[0-9A-Za-z+_.-]{1,70}|\"[^\"\\]{1,70}\")`
	plainCharset  = `[0-9A-Za-z_.-]{1,40}`
	plainFormData = `^(?i:multipart/form-data);[ \t]*(?:boundary=` + plainBoundary + `(?:;[ \t]*charset=` + plainCharset +
		`)?|charset=` + plainCharset + `;[ \t]*boundary=` + plainBoundary + `)$`
)

// wafDirectives is one site's rule configuration, as Coraza reads it.
// The signature names the site, which is how an audit line is tied back
// to it without the rules knowing anything about Ostiole. Each of redact,
// the path prefixes the proxy hides, is one more signature, which the
// sidecar reads to keep the tail of a path out of its events.
func wafDirectives(dir string, w model.WAFProfile, siteID string, redact ...string) string {
	var b strings.Builder
	engine := "DetectionOnly"
	if w.Mode == "block" {
		engine = "On"
	}
	limit := w.BodyLimitMB
	if limit == 0 {
		limit = model.DefaultBodyLimitMB
	}
	fmt.Fprintf(&b, "SecRuleEngine %s\n", engine)
	// Saves the regexp where the value lacks a literal the pattern needs. Coraza
	// reads it as each rule loads, so it stands before the first one.
	b.WriteString("SecRxPreFilter On\n")
	b.WriteString("SecRequestBodyAccess On\n")
	fmt.Fprintf(&b, "SecRequestBodyLimit %d\n", limit*1048576)
	b.WriteString("SecRequestBodyLimitAction ProcessPartial\n")
	if w.InspectResponses {
		b.WriteString("SecResponseBodyAccess On\n")
		b.WriteString("SecResponseBodyMimeType text/plain text/html text/xml application/json application/xhtml+xml application/xml\n")
	} else {
		b.WriteString("SecResponseBodyAccess Off\n")
	}
	b.WriteString("SecResponseBodyLimit 524288\n")
	b.WriteString("SecResponseBodyLimitAction ProcessPartial\n")
	b.WriteString("SecArgumentsLimit 1000\n")
	// Coraza writes a temporary file for each file part before any rule
	// counts them, 100 at most by its own default, and calls a body with
	// more malformed. One past the profile's own cap leaves that cap's rule
	// to say why, and where an exclusion lifts it, the most a profile can
	// allow goes through.
	files := min(cmp.Or(w.MaxParts, model.DefaultMaxParts)+1, model.MaxWAFParts)
	if slices.ContainsFunc(w.Exclusions, func(e model.WAFExclusion) bool { return e.Target == "" && e.Covers(partsRule) }) {
		files = model.MaxWAFParts
	}
	fmt.Fprintf(&b, "SecUploadFileLimit %d\n", files)
	// Not @coraza.conf-recommended: it sets SecAuditLogRelevantStatus, and
	// with that unset an entry is written exactly when a rule that logs
	// matched, which is every request that scored, in both modes.
	b.WriteString("SecAuditEngine RelevantOnly\n")
	// A, H, F, K and Z: the request line and client, the producer (the
	// site signature and the engine mode), the response status, the rules
	// that matched with their data, and the terminator. F brings the
	// response headers too, which ostiole-proxy does not write. No bodies.
	// Without K a message carries only the error line and no rule at all,
	// which is an event the page cannot say anything about.
	b.WriteString("SecAuditLogParts AHFKZ\n")
	// ostiole-proxy's own format: one short line of what the Events tab
	// shows. Coraza's JSON repeats each rule's text and error line for
	// every match, and journald cuts a line that long into pieces.
	b.WriteString("SecAuditLogFormat " + wafevent.Format + "\n")
	b.WriteString("SecAuditLogType Serial\n")
	b.WriteString("SecAuditLog /dev/stderr\n")
	// Coraza's debug log goes to the WAF's own logger, which logConfig
	// leaves out, so it is off. coraza-caddy keeps a WAF, and the logger
	// it was built with, across reloads while these lines stay the same:
	// this one also rebuilds the WAFs a proxy built before that logger was
	// left out, which would go on writing through it.
	b.WriteString("SecDebugLogLevel 0\n")
	fmt.Fprintf(&b, "SecComponentSignature %q\n", wafevent.SiteSignature+siteID)
	for _, prefix := range redact {
		fmt.Fprintf(&b, "SecComponentSignature %q\n", wafevent.RedactSignature+prefix)
	}
	b.WriteString("Include @crs-setup.conf.example\n")
	// Coraza gives a rule only its own phase's default actions, and its
	// built-in log,auditlog only to phase 2. crs-setup covers phases 1, 2
	// and 5, so without these the response rules would neither log nor
	// audit, and a blocked response would be an empty 403 with no event.
	// Since CRS 4.29 crs-setup sets 3 and 4 as well, and Coraza refuses a
	// second default for a phase: scripts/update-crs.sh takes those out,
	// so a proxy still loads what an older daemon wrote.
	b.WriteString("SecDefaultAction \"phase:3,log,auditlog,pass\"\n")
	b.WriteString("SecDefaultAction \"phase:4,log,auditlog,pass\"\n")

	paranoia := w.Paranoia
	if paranoia == 0 {
		paranoia = model.DefaultParanoia
	}
	inbound, outbound := w.InboundThreshold, w.OutboundThreshold
	if inbound == 0 {
		inbound = model.DefaultInboundThreshold
	}
	if outbound == 0 {
		outbound = model.DefaultOutboundThreshold
	}
	id := wafRuleBase
	id++
	fmt.Fprintf(&b, "SecAction \"id:%d,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d\"\n",
		id, paranoia, paranoia)
	id++
	fmt.Fprintf(&b, "SecAction \"id:%d,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=%d\"\n",
		id, inbound, outbound)
	// A JSON body is read as JSON, each value an argument of its own
	// (ARGS:json.user.email), and an XML one as XML, its text in XML:/* and
	// its attribute values in XML://@*. Otherwise CRS reads either as a
	// form, the whole document one argument name, whose quotes, braces and
	// angle brackets trip the SQL rules at paranoia 2 and up. These rules are
	// @coraza.conf-recommended's, which is left out above: a body that does
	// not parse as what it says it is gives the rules nothing to read, so it
	// is refused, or in detect mode logged. An empty body is not read at
	// all. The refusal is a 403 like any other, not the recommended 400: the
	// audit line cannot see a rule's own status, and an event says what the
	// client got.
	// Leading Unicode spaces are passed over, as mime.ParseMediaType trims
	// them for the form and multipart readers. No \x escape here: it puts
	// Coraza's rx into its bytes-only matcher, which knows no \p{Z}.
	id++
	fmt.Fprintf(&b, "SecRule REQUEST_HEADERS:Content-Type \"@rx ^[\\s\\v\\p{Z}]*application/(?:[a-z0-9.-]+[+])?json\" \"id:%d,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON\"\n", id)
	id++
	fmt.Fprintf(&b, "SecRule REQUEST_HEADERS:Content-Type \"@rx ^[\\s\\v\\p{Z}]*(?:application/(?:[a-z0-9.-]+[+])?|text/)xml\" \"id:%d,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML\"\n", id)
	// A body past the limit is read up to it and no further, so what an
	// attacker puts after a limit's worth of padding no rule would see: it
	// is refused, before a JSON one cut short reads as unparseable. Coraza's
	// own Reject would refuse it before any rule, with no event to say why.
	// The ID is the base, outside the counter, so nothing below moves. A
	// profile that lets such a body through has it parsed up to the cut,
	// which no longer fails it for not parsing.
	parse := ""
	if w.PassLargeBodies {
		parse = ",chain\"\nSecRule INBOUND_DATA_ERROR \"@eq 0\" \"t:none"
	} else {
		fmt.Fprintf(&b, "SecRule INBOUND_DATA_ERROR \"@eq 1\" \"id:%d,phase:2,t:none,log,deny,msg:'Request body larger than the limit',severity:2\"\n", wafRuleBase)
	}
	// Coraza also records a body argument past SecArgumentsLimit as a body
	// error. That one alone is left to the argument limit rule below, which
	// the vaultwarden and cavu sets lift by its ID where many are expected.
	id++
	fmt.Fprintf(&b, "SecRule REQBODY_ERROR \"!@eq 0\" \"id:%d,phase:2,t:none,log,deny,msg:'Failed to parse request body',logdata:'%%{reqbody_error_msg}',severity:2,chain\"\n", id)
	fmt.Fprintf(&b, "SecRule REQBODY_ERROR_MSG \"!@rx \\A(?:[A-Z]+: )?SecArgumentsLimit exceeded\\z\" \"t:none%s\"\n", parse)
	// Coraza reads the first 1,000 arguments of the query string, of the
	// path and of the body (an XML one's attributes and texts together),
	// each counted on its own, and drops the rest,
	// where no rule sees them: a thousand harmless ones in front of an
	// attack hid it. So a request with more is refused, from the query in
	// phase 1 and from the body in phase 2, as the recommended rules 200004
	// and 200005 do. The vaultwarden set lifts the phase 2 one by its ID
	// where a whole vault is sent, so these two stay where they are.
	id++
	fmt.Fprintf(&b, "SecRule ARGUMENTS_LIMIT_REACHED \"@eq 1\" \"id:%d,phase:1,t:none,log,deny,msg:'Argument limit reached (GET/PATH args)',severity:2\"\n", id)
	id++
	fmt.Fprintf(&b, "SecRule ARGUMENTS_LIMIT_REACHED \"@eq 1\" \"id:%d,phase:2,t:none,log,deny,msg:'Argument limit reached (request body)',severity:2\"\n", id)
	// A multipart body that repeats a part's header or a parameter, two
	// filenames say, which backends settle differently, or that breaks the
	// format in a way they might read past, is refused too, as the
	// recommended rule 200003 does. One cut at the body limit, which breaks
	// off mid-part, is refused above for what it is, or let through where
	// the profile passes larger bodies.
	id++
	fmt.Fprintf(&b, "SecRule MULTIPART_STRICT_ERROR \"!@eq 0\" \"id:%d,phase:2,t:none,log,deny,msg:'Multipart request body failed strict validation',logdata:'MULTIPART_DUPLICATE_PART_HEADER=%%{MULTIPART_DUPLICATE_PART_HEADER}, MULTIPART_INVALID_QUOTING=%%{MULTIPART_INVALID_QUOTING}, MULTIPART_FILE_LIMIT_EXCEEDED=%%{MULTIPART_FILE_LIMIT_EXCEEDED}',severity:2,chain\"\n", id)
	b.WriteString("SecRule INBOUND_DATA_ERROR \"@eq 0\" \"t:none\"\n")

	for _, app := range w.Applications {
		for _, part := range []string{"config", "before"} {
			crsInclude(&b, dir, app, part)
		}
	}
	for _, e := range w.Exclusions {
		if e.Path == "" {
			continue
		}
		id++
		var ctls []string
		for _, rule := range excludedRules(e) {
			if e.Target != "" {
				ctls = append(ctls, fmt.Sprintf("ctl:ruleRemoveTargetById=%s;%s", rule, e.Target))
			} else {
				ctls = append(ctls, "ctl:ruleRemoveById="+rule)
			}
		}
		// Raw, since an exclusion's path is the one an event shows, escapes
		// and all; REQUEST_URI is decoded. A target can name its host too.
		fmt.Fprintf(&b, "SecRule REQUEST_URI_RAW \"@rx ^(?:[A-Za-z][A-Za-z0-9+.-]*:(?://[^/?]*)?)?%s\" \"id:%d,phase:1,t:none,pass,nolog,%s\"\n",
			regexp.QuoteMeta(e.Path), id, strings.Join(ctls, ","))
	}
	wafRequestRules(&b, w)
	wafCrawlerRules(&b, w)
	b.WriteString("Include @owasp_crs/*.conf\n")
	// Cloudflare's cookies are for Cloudflare, and a browser sends them to
	// every name under a zone once one name in it has been through
	// Cloudflare. Their random base64url trips the SQL comment, hex and
	// character counting rules now and then, for as long as the cookie
	// lasts. CRS leaves Google's analytics and ad cookies out the same way,
	// by name.
	b.WriteString("SecRuleUpdateTargetByTag OWASP_CRS \"!REQUEST_COOKIES:/" + cloudflareCookies + "/\"\n")
	for _, app := range w.Applications {
		crsInclude(&b, dir, app, "after")
	}
	for _, e := range w.Exclusions {
		if e.Path != "" {
			continue
		}
		for _, rule := range excludedRules(e) {
			if e.Target != "" {
				fmt.Fprintf(&b, "SecRuleUpdateTargetById %s %q\n", rule, "!"+e.Target)
			} else {
				fmt.Fprintf(&b, "SecRuleRemoveById %s\n", rule)
			}
		}
	}
	return b.String()
}

// excludedRules are the rules an exclusion lifts: its own, 942570 with
// 942190, which it was part of until CRS 4.32, and for a target of 942133
// or 942134 the rule that reads the arguments for it.
func excludedRules(e model.WAFExclusion) []string {
	switch {
	case e.Covers(942190) && !e.Covers(942570):
		return []string{e.Rule, "942570"}
	case e.Rule == "942133" && e.Target != "":
		return []string{e.Rule, "942130"}
	case e.Rule == "942134" && e.Target != "":
		return []string{e.Rule, "942131"}
	}
	return []string{e.Rule}
}

// wafRequestRules refuses requests shaped to break a backend's own request
// parser (php2shell, Broccoli2Shell) before CRS reads them. Each has a
// fixed ID, so an exclusion can lift one on a path: the path exclusions
// come before, and the global ones after.
func wafRequestRules(b *strings.Builder, w model.WAFProfile) {
	limit := func(n, def int) int {
		if n == 0 {
			return def
		}
		return n
	}
	// Coraza picks the multipart reader only for multipart/form-data, and
	// CRS then reads any other multipart body as a form: split at every &
	// and =, with the framing in the names, where a backend reads the parts.
	b.WriteString(`SecRule REQUEST_HEADERS:Content-Type "@rx ^[\s\v\p{Z}]*multipart/" "id:19009,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=MULTIPART"` + "\n")
	// Of what Caddy lets through that is a # in the query, where one backend
	// stops reading and another does not (the recommended rule 200009).
	b.WriteString(`SecRule URI_PARSE_ERROR "@eq 1" "id:19013,phase:1,t:none,log,deny,msg:'Request target does not parse',severity:2"` + "\n")
	// Coraza reads the first Content-Type, and backends do not all agree.
	b.WriteString(`SecRule &REQUEST_HEADERS:Content-Type "@gt 1" "id:19010,phase:1,t:none,log,deny,msg:'More than one Content-Type header',severity:2"` + "\n")
	b.WriteString(`SecRule REQUEST_HEADERS:Content-Type "@rx ^[\s\v\p{Z}]*(?i:multipart/form-data)" "id:19006,phase:1,t:none,log,deny,msg:'Multipart Content-Type is not plain',logdata:'%{MATCHED_VAR}',severity:2,chain"` + "\n")
	b.WriteString(`SecRule REQUEST_HEADERS:Content-Type "!@rx ` + plainFormData + `" "t:none"` + "\n")
	// Coraza never decompresses a request body, so no rule reads one sent
	// compressed, and a backend that inflates it can be the target itself.
	b.WriteString(`SecRule REQUEST_HEADERS:Content-Encoding "!@rx ^(?i:identity)$" "id:19007,phase:1,t:none,log,deny,msg:'Request body is compressed',logdata:'%{MATCHED_VAR}',severity:2"` + "\n")
	if w.RefuseMultipart {
		b.WriteString(`SecRule REQUEST_HEADERS:Content-Type "@rx ^[\s\v\p{Z}]*multipart/" "id:19008,phase:1,t:none,t:lowercase,log,deny,msg:'Multipart body refused by the profile',severity:2"` + "\n")
	}
	fmt.Fprintf(b, `SecRule &REQUEST_COOKIES "@gt %d" "id:19002,phase:1,t:none,log,deny,msg:'Too many cookies',logdata:'%%{MATCHED_VAR}',severity:2"`+"\n",
		limit(w.MaxCookies, model.DefaultMaxCookies))
	// PHP keeps per-request state for upload progress that the php2shell
	// bugs reach; no app needs the field sent through a WAF it trusts.
	b.WriteString(`SecRule MULTIPART_NAME|MULTIPART_PART_HEADERS "@contains php_session_upload_progress" "id:19001,phase:2,t:none,t:lowercase,log,deny,msg:'PHP upload progress field in a multipart body',severity:2"` + "\n")
	fmt.Fprintf(b, `SecRule &MULTIPART_NAME "@gt %d" "id:%d,phase:2,t:none,log,deny,msg:'Too many multipart parts',logdata:'%%{MATCHED_VAR}',severity:2"`+"\n",
		limit(w.MaxParts, model.DefaultMaxParts), partsRule)
	// Parsers that split the header at every ; read a file there, which the
	// FILES rules never see (the recommended rule 200016).
	b.WriteString(`SecRule MULTIPART_PART_HEADERS "@rx (?i)\bname\s*=\s*\x22(?:[^\x22\x5c]|\x5c.)*?\x5c?\bfilename\*?\s*=" "id:19011,phase:2,t:none,log,deny,msg:'Filename inside a multipart field name',severity:2"` + "\n")
	// Coraza reads a filename* in these three alone, and a backend may take a
	// name in another for a file the FILES rules never saw (200007).
	b.WriteString(`SecRule MULTIPART_FILENAME_CHARSET "!@rx ^(?:utf-8|iso-8859-1|us-ascii)$" "id:19012,phase:2,t:none,t:lowercase,log,deny,msg:'Multipart filename in an unexpected charset',logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}',severity:2"` + "\n")
	const names = "ARGS_NAMES|MULTIPART_NAME|REQUEST_COOKIES_NAMES"
	fmt.Fprintf(b, `SecRule %s "@rx ^(?:[^\[]*\[){%d}" "id:19004,phase:2,t:none,log,deny,msg:'Argument name nested too deep',severity:2"`+"\n",
		names, limit(w.MaxNameDepth, model.DefaultMaxNameDepth)+1)
	fmt.Fprintf(b, `SecRule %s "@gt %d" "id:19005,phase:2,t:none,t:length,log,deny,msg:'Argument name too long',severity:2"`+"\n",
		names, limit(w.MaxNameLength, model.DefaultMaxNameLength))
}

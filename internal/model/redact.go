package model

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"strings"
	"unicode"
)

// Redacted returns a copy with every secret blanked: what a backup for
// sharing carries. This function is the one place the secrets in a
// configuration are enumerated, and redact_test.go fails when a new one
// is added without being listed here.
func (c *Config) Redacted() *Config {
	if c == nil {
		return nil
	}
	out := c.clone()
	if out == nil {
		return nil
	}
	for i := range out.Interfaces {
		in := &out.Interfaces[i]
		if in.WireGuard != nil {
			in.WireGuard.PrivateKey = ""
			for j := range in.WireGuard.Peers {
				in.WireGuard.Peers[j].PresharedKey = ""
			}
		}
		if in.OpenVPN != nil {
			in.OpenVPN.KeyPEM = ""
			in.OpenVPN.TLSCryptKeyPEM = ""
			in.OpenVPN.TLSAuthKeyPEM = ""
			in.OpenVPN.Password = ""
		}
		if in.Wireless != nil {
			in.Wireless.Passphrase = ""
		}
		if in.PPPoE != nil {
			in.PPPoE.Password = ""
		}
		if in.Tailscale != nil {
			in.Tailscale.LoginServer = RedactURL(in.Tailscale.LoginServer)
		}
	}
	for i := range out.Crons {
		out.Crons[i].Passphrase = ""
		out.Crons[i].Args = redactArgs(out.Crons[i].Args)
	}
	out.Backup.Remote.Endpoint = RedactURL(out.Backup.Remote.Endpoint)
	out.Backup.Remote.Secret = ""
	out.Backup.Remote.Passphrase = ""
	// The key id names the account the bucket belongs to, which a shared
	// backup has no business carrying either.
	out.Backup.Remote.KeyID = ""
	for i := range out.ACME.Accounts {
		out.ACME.Accounts[i].Directory = RedactURL(out.ACME.Accounts[i].Directory)
		out.ACME.Accounts[i].PrivateKey = ""
		out.ACME.Accounts[i].EABKeyID = ""
		out.ACME.Accounts[i].EABHMAC = ""
	}
	for i := range out.DNSProviders {
		p := &out.DNSProviders[i]
		kind, known := ProviderKindOf(p.Kind)
		for key := range p.Settings {
			// An unknown kind or an unlisted key is one this build cannot read,
			// so its value is treated as a secret. The keys stay so whoever
			// restores the backup can see what to fill in.
			if f, ok := kind.Field(key); !known || !ok || f.Secret {
				p.Settings[key] = ""
			}
		}
	}
	for i := range out.Certificates {
		out.Certificates[i].KeyPEM = ""
	}
	out.Notifications.Email.Password = ""
	out.Notifications.Webhook.Token = ""
	// A chat service's webhook URL is the key to its channel.
	out.Notifications.Webhook.URL = ""
	for i := range out.Aliases {
		for j, e := range out.Aliases[i].Entries {
			if IsURLEntry(e) {
				out.Aliases[i].Entries[j] = RedactURL(e)
			}
		}
	}
	for i := range out.Blocking.Lists {
		out.Blocking.Lists[i].URL = RedactURL(out.Blocking.Lists[i].URL)
	}
	for i := range out.Services.DHCP.Servers {
		out.Services.DHCP.Servers[i].BootFile = RedactURL(out.Services.DHCP.Servers[i].BootFile)
	}
	for i := range out.Services.Proxy.Pools {
		out.Services.Proxy.Pools[i].HealthPath = redactPath(out.Services.Proxy.Pools[i].HealthPath)
	}
	s := &out.System
	s.MaxMindLicenceKey = ""
	for _, u := range []*string{&s.GeoIPv4URL, &s.GeoIPv6URL, &s.ASNURL, &s.ASNNamesURL, &s.BogonV4URL, &s.BogonV6URL} {
		*u = RedactURL(*u)
	}
	return out
}

// RedactURL blanks what in a URL is a credential: its user part, and the
// value of each query or fragment parameter named like a key or a token,
// the way a private list or a GeoIP licence carries one. The rest is left
// exactly as written, so a template keeps its {country}.
func RedactURL(raw string) string {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return raw
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if at := strings.LastIndex(rest[:end], "@"); at >= 0 {
		rest = rest[at+1:]
	}
	return scheme + "://" + redactPath(rest)
}

func redactPath(s string) string {
	out, fragment, hasFragment := strings.Cut(s, "#")
	out, query, hasQuery := strings.Cut(out, "?")
	if hasQuery {
		out += "?" + redactPairs(query)
	}
	if hasFragment {
		if strings.Contains(fragment, "=") {
			fragment = redactPairs(fragment)
		}
		out += "#" + fragment
	}
	return out
}

func redactPairs(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		sep := strings.IndexAny(s, "&;")
		var pair string
		if sep < 0 {
			pair, s = s, ""
		} else {
			pair = s[:sep]
		}
		if name, _, ok := strings.Cut(pair, "="); ok {
			n, err := url.QueryUnescape(name)
			if err != nil {
				n = name
			}
			if secretParam(n) {
				b.WriteString(name)
				b.WriteByte('=')
			} else {
				b.WriteString(pair)
			}
		} else {
			b.WriteString(pair)
		}
		if sep >= 0 {
			b.WriteByte(s[sep])
			s = s[sep+1:]
		}
	}
	return b.String()
}

// secretParam says whether a name is a credential in a query parameter, a
// header, an assignment or a flag. Hiding one that was not costs a viewer little.
func secretParam(name string) bool {
	n := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, name)
	for _, part := range []string{
		"key", "token", "secret", "pass", "pwd", "auth", "sig", "cred",
		"licen", "session", "cookie", "bearer", "hmac", "jwt", "psk",
	} {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

// redactArgs scrubs credentials out of a command cron's arguments while
// keeping every position. Unknown shapes are blanked so credentials do
// not slip through in forms this build does not recognise.
func redactArgs(args []string) []string {
	if args == nil {
		return nil
	}
	out := make([]string, len(args))
	blank := false
	for i, arg := range args {
		if blank {
			out[i] = ""
		} else {
			out[i] = redactArg(arg)
		}
		// Checked on the original arg even when blanked above, so
		// --no-auth --token abc blanks both following args.
		blank = isBlankingFlag(arg)
	}
	return out
}

func redactArg(arg string) string {
	if arg == "" {
		return ""
	}
	if out, ok := matchArgURL(arg); ok {
		return out
	}
	if strings.HasPrefix(arg, "-") && !strings.Contains(arg, "=") {
		return redactDashArg(arg)
	}
	if out, ok := matchAssignArg(arg); ok {
		return out
	}
	if out, ok := matchPlainValue(arg); ok {
		return out
	}
	if name, val, ok := strings.Cut(arg, ":"); ok && isHeaderName(name) && !isTokenShaped(name) && strings.TrimSpace(val) != "" {
		return name + ":"
	}
	return ""
}

func isBlankingFlag(arg string) bool {
	name, ok := flagName(arg)
	if !ok {
		return false
	}
	switch name {
	case "u", "U", "user", "proxy-user":
		return true
	}
	return secretParam(name)
}

func flagName(arg string) (string, bool) {
	var body string
	switch {
	case strings.HasPrefix(arg, "--"):
		body = arg[2:]
	case strings.HasPrefix(arg, "-"):
		body = arg[1:]
	default:
		return "", false
	}
	if !isFlagBody(body) {
		return "", false
	}
	return body, true
}

func isFlagBody(s string) bool {
	if s == "" || !isASCIILetter(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIILetter(c) && !isASCIIDigit(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func redactDashArg(arg string) string {
	if arg == "-" || arg == "--" {
		return arg
	}
	if strings.HasPrefix(arg, "--") {
		name := arg[2:]
		if isFlagBody(name) && !isTokenShaped(name) {
			return arg
		}
		return ""
	}
	body := arg[1:]
	if len(body) == 1 {
		if isASCIILetter(body[0]) || isASCIIDigit(body[0]) {
			return arg
		}
		return ""
	}
	if isLowerDashFlag(body) {
		return arg
	}
	return ""
}

func isLowerDashFlag(s string) bool {
	if len(s) < 2 || !isASCIILower(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isASCIILower(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

func matchArgURL(arg string) (string, bool) {
	scheme, rest, ok := strings.Cut(arg, "://")
	if !ok || !isURLScheme(scheme) {
		return "", false
	}
	lower := strings.ToLower(scheme)
	if !isHostScheme(lower) {
		return lower + "://", true
	}
	auth := rest
	if i := strings.IndexAny(auth, "/?#"); i >= 0 {
		auth = auth[:i]
	}
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		auth = auth[at+1:]
	}
	if isSafeURLAuthority(auth) {
		return lower + "://" + auth, true
	}
	return lower + "://", true
}

func isURLScheme(s string) bool {
	if s == "" || !isASCIILetter(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIILetter(c) && !isASCIIDigit(c) && c != '+' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func isHostScheme(scheme string) bool {
	switch scheme {
	case "http", "https", "ws", "wss", "ftp", "ftps", "sftp", "ssh",
		"smtp", "smtps", "mqtt", "mqtts", "tftp", "ldap", "ldaps",
		"postgres", "postgresql", "mysql", "redis", "rediss":
		return true
	}
	return false
}

func isSafeURLAuthority(auth string) bool {
	if auth == "" {
		return false
	}
	if strings.HasPrefix(auth, "[") {
		closeIdx := strings.IndexByte(auth, ']')
		if closeIdx < 0 {
			return false
		}
		tail := auth[closeIdx+1:]
		if tail != "" && (!strings.HasPrefix(tail, ":") || !isValidPort(tail[1:])) {
			return false
		}
		addr, err := netip.ParseAddr(auth[1:closeIdx])
		return err == nil && addr.Is6() && addr.Zone() == ""
	}
	host, port, hasPort := strings.Cut(auth, ":")
	if hasPort && !isValidPort(port) {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Is4()
	}
	return isSafeDNSName(host)
}

func matchAssignArg(arg string) (string, bool) {
	name, val, ok := strings.Cut(arg, "=")
	if !ok || val == "" || val[0] == '=' {
		return "", false
	}
	body, ok := assignNameBody(name)
	if !ok || isTokenShaped(body) {
		return "", false
	}
	if secretParam(name) || isBlankingFlag(name) {
		return name + "=", true
	}
	if out, ok := matchArgURL(val); ok {
		return name + "=" + out, true
	}
	if out, ok := matchPlainValue(val); ok && out != "" {
		return name + "=" + out, true
	}
	return name + "=", true
}

func assignNameBody(name string) (string, bool) {
	switch {
	case strings.HasPrefix(name, "--"):
		body := name[2:]
		return body, isAssignIdent(body)
	case strings.HasPrefix(name, "-"):
		body := name[1:]
		if len(body) == 1 {
			return body, isASCIILetter(body[0])
		}
		return body, isLowerDashFlag(body)
	default:
		return name, isAssignIdent(name)
	}
}

func isAssignIdent(s string) bool {
	if s == "" || (!isASCIILetter(s[0]) && s[0] != '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIILetter(c) && !isASCIIDigit(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func matchPlainValue(arg string) (string, bool) {
	// Reject an IP with a bad zone or zero port here rather than falling
	// through to the header rule, which would keep a prefix like "fe80:".
	if addr, err := netip.ParseAddr(arg); err == nil {
		if isSafeZone(addr.Zone()) {
			return arg, true
		}
		return "", true
	}
	if ap, err := netip.ParseAddrPort(arg); err == nil {
		if ap.Port() >= 1 && isSafeZone(ap.Addr().Zone()) {
			return arg, true
		}
		return "", true
	}
	if p, err := netip.ParsePrefix(arg); err == nil {
		if isSafeZone(p.Addr().Zone()) {
			return arg, true
		}
		return "", true
	}
	if host, port, ok := strings.Cut(arg, ":"); ok {
		if isSafeDNSName(host) && isValidPort(port) {
			return arg, true
		}
		return "", false
	}
	if isSafePath(arg) || isSafeWord(arg) {
		return arg, true
	}
	return "", false
}

func isSafeZone(z string) bool {
	if z == "" {
		return true
	}
	if len(z) > 15 {
		return false
	}
	for i := range len(z) {
		c := z[i]
		if !isASCIILetter(c) && !isASCIIDigit(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func isSafeDNSName(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	dots := 0
	start := 0
	for i := 0; i <= len(host); i++ {
		if i == len(host) || host[i] == '.' {
			label := host[start:i]
			if len(label) == 0 || isTokenShaped(label) {
				return false
			}
			if i < len(host) {
				dots++
			}
			start = i + 1
			continue
		}
		c := host[i]
		if !isASCIILetter(c) && !isASCIIDigit(c) && c != '-' {
			return false
		}
	}
	return dots > 0
}

func isValidPort(port string) bool {
	if len(port) == 0 || len(port) > 5 || port[0] == '0' {
		return false
	}
	n := 0
	for i := range len(port) {
		c := port[i]
		if !isASCIIDigit(c) {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}

func isSafePath(s string) bool {
	var rest string
	switch {
	case strings.HasPrefix(s, "/"):
		rest = s[1:]
	case strings.HasPrefix(s, "./"):
		rest = s[2:]
	case strings.HasPrefix(s, "../"):
		rest = s[3:]
	case strings.HasPrefix(s, "@/"):
		rest = s[2:]
	default:
		return false
	}
	return hasSafeParts(rest, true)
}

func isSafeWord(s string) bool {
	if s == "" {
		return false
	}
	return hasSafeParts(s, false)
}

func hasSafeParts(s string, allowSlash bool) bool {
	partLen := 0
	var hasLetter, hasDigit bool
	for i := range len(s) {
		c := s[i]
		if c == '.' || (allowSlash && c == '/') {
			if partLen >= 20 && hasLetter && hasDigit {
				return false
			}
			partLen = 0
			hasLetter, hasDigit = false, false
			continue
		}
		switch {
		case isASCIILetter(c):
			hasLetter = true
		case isASCIIDigit(c):
			hasDigit = true
		case c == '_' || c == ',' || c == '+' || c == '-':
		default:
			return false
		}
		partLen++
	}
	return partLen < 20 || !hasLetter || !hasDigit
}

func isHeaderName(s string) bool {
	if s == "" || !isASCIILetter(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIILetter(c) && !isASCIIDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isTokenShaped(s string) bool {
	if len(s) < 20 {
		return false
	}
	var hasLetter, hasDigit bool
	for i := range len(s) {
		switch {
		case isASCIILetter(s[i]):
			hasLetter = true
		case isASCIIDigit(s[i]):
			hasDigit = true
		}
		if hasLetter && hasDigit {
			return true
		}
	}
	return false
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIILower(c byte) bool {
	return c >= 'a' && c <= 'z'
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

// clone deep-copies through JSON, which is the shape the configuration is
// defined in anyway: anything that survives a round trip to disk survives
// this.
func (c *Config) clone() *Config {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil
	}
	var out Config
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return &out
}

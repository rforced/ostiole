package pseudo

import (
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"path"
	"reflect"
	"sort"
	"strings"

	"ostiole/internal/model"
)

var (
	stringType   = reflect.TypeOf("")
	providerType = reflect.TypeOf(model.DNSProvider{})
	aliasType    = reflect.TypeOf(model.Alias{})
)

// skipTypes are public services named in the config on purpose: the question
// may name them as typed, and a static lease is read by Build itself.
var skipTypes = map[reflect.Type]bool{
	reflect.TypeOf(model.NTPServer{}):   true,
	reflect.TypeOf(model.TLSUpstream{}): true,
	reflect.TypeOf(model.StaticLease{}): true,
}

// labelFields are fields whose single-label values name something of the owner's.
var labelFields = map[string]Kind{
	"Domain": Domain, "SearchDomains": Domain, "Hostname": Domain, "Host": Domain, "Domains": Domain,
	"Names": Domain, "Hosts": Domain, "Endpoint": Domain, "Server": Domain,
	"Username": Name, "SSID": Name, "ServiceName": Name, "ACName": Name, "VerifyName": Name,
	"ID": Name, "Name": Name,
}

// typedFields are single-label fields that name something of the owner's only
// on one type, since the same field name elsewhere holds a path or a flag.
var typedFields = map[string]Kind{
	"Gateway.ExitNode": Name, "RemoteBackup.Bucket": Name, "RemoteBackup.Prefix": Name,
	"ProxyPool.TLSServerName": Domain, "DHCPServer.BootFile": Name, "IPv4.VendorClass": Name,
	"DNSProvider.Settings": Name,
}

func labelKind(owner, field string) Kind {
	if k, ok := typedFields[owner+"."+field]; ok {
		return k
	}
	return labelFields[field]
}

func reflectValue(cfg *model.Config) reflect.Value { return reflect.ValueOf(cfg) }

// keyFields hold long random values: keys, key ids, tokens, HMACs and
// certificates. No one types them into a question, and their pieces would only
// make short words private.
var keyFields = map[string]bool{
	"PrivateKey": true, "PublicKey": true, "PresharedKey": true, "KeyPEM": true, "TLSCryptKeyPEM": true,
	"TLSAuthKeyPEM": true, "CertPEM": true, "CAPEM": true, "TLSCAPEM": true, "CACert": true, "EABHMAC": true,
	"EABKeyID": true, "KeyID": true, "Secret": true, "Token": true, "MaxMindLicenceKey": true,
}

// wordSecrets are the secrets a person makes up and may type: passwords and
// passphrases. Their words are private, and nothing else is read from them.
var wordSecrets = map[string]bool{"Password": true, "Passphrase": true}

// codeFields hold a value from a fixed set or a code the world shares: a
// country, a time zone, a key type, a format, a mode, a schedule, a service.
// They name nobody, and would only make common words private.
var codeFields = map[string]bool{
	"Wireless.Country": true, "System.Timezone": true, "Certificate.KeyType": true, "Certificate.Profile": true,
	"NotifyEmail.Security": true, "NotifyWebhook.Format": true, "Notifications.Mute": true, "WAFProfile.ID": true,
	"WAFProfile.Mode": true, "WAFProfile.Applications": true, "AICrawlers.Assistants": true, "AICrawlers.Search": true,
	"AICrawlers.Training": true, "ProxySite.WAF": true, "ProxySite.HostHeader": true, "Bond.LACPRate": true,
	"Bond.TransmitHashPolicy": true, "ProxyPool.Policy": true, "ProxyPool.ProxyProtocol": true, "OpenVPN.DataCiphers": true,
	"OpenVPNRemote.Proto": true, "DHCPServer.LeaseTime": true, "DHCPv6Server.LeaseTime": true, "PortScan.Hold": true,
	"Cron.Service": true, "Cron.Schedule": true, "SelfUpdates.Channel": true, "SelfUpdates.CheckSchedule": true,
	"SelfUpdates.InstallSchedule": true, "PackageUpdates.CheckSchedule": true, "PackageUpdates.InstallSchedule": true,
	"PackageUpdates.Exclude": true, "RemoteBackup.Schedule": true, "Schedule.Days": true, "Schedule.Start": true,
	"Schedule.End": true, "DNSProvider.Kind": true, "BlockList.AIServices": true, "Discovery.Services": true,
	"UPnPRule.Action": true, "WAFExclusion.Rule": true, "WAFExclusion.Target": true,
}

// pathFields hold URL paths on the owner's own sites: routes of a web
// application, such as /health or /login, not names.
var pathFields = map[string]bool{
	"ProxyPool.HealthPath": true, "ProxyPath.Prefix": true, "ProxySite.RedactPaths": true, "WAFExclusion.Path": true,
}

func skipField(owner reflect.Type, field string) bool {
	key := owner.Name() + "." + field
	// A cloud region names a public data centre, not the owner.
	if field == "Description" || field == "Region" || keyFields[field] || codeFields[key] || pathFields[key] {
		return true
	}
	switch owner {
	case providerType:
		return field == "Settings"
	case reflect.TypeOf(model.DNSServer{}):
		return field == "Upstreams"
	case reflect.TypeOf(model.HostOverride{}):
		return field == "Hostname" || field == "Aliases"
	}
	return false
}

// walk reads every plain string of the draft once, so a name or address that
// no earlier step knew still reaches the scanner. It is the net under the
// explicit steps of Build, and masks more, never less.
func (m *Map) walk(v reflect.Value, field, owner string) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			m.walk(v.Elem(), field, owner)
		}
	case reflect.Struct:
		t := v.Type()
		if skipTypes[t] {
			return
		}
		for i := range t.NumField() {
			f := t.Field(i)
			// Country codes, AS numbers and ports are no names.
			codes := t == aliasType && f.Name == "Entries" && v.FieldByName("Type").String() != string(model.AliasHosts)
			if f.IsExported() && !skipField(t, f.Name) && !codes {
				m.walk(v.Field(i), f.Name, t.Name())
			}
		}
		if t == providerType {
			m.walkSettings(v.Interface().(model.DNSProvider))
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			m.walk(v.Index(i), field, owner)
		}
	case reflect.Map:
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		for _, k := range keys {
			m.walk(v.MapIndex(k), field, owner)
		}
	case reflect.String:
		if v.Type() == stringType {
			m.noteString(v.String(), field, owner)
		}
	}
}

// codeSettings name the provider settings that hold codes, ids or a value
// from a fixed set. secretSettings name the settings this build does not list,
// of any kind, that may hold a credential; a password among them is a word
// secret. Keys are matched in lower case with their separators dropped.
var (
	codeSettings   = []string{"keyid", "region", "zoneid", "algorithm", "mode"}
	secretSettings = []string{"key", "token", "secret", "hmac", "auth", "credential", "licen", "sig", "session", "cert", "pem"}
)

// walkSettings reads a DNS provider's settings less its secrets, codes,
// flags and numbers. A program is read by its file name.
func (m *Map) walkSettings(p model.DNSProvider) {
	kind, known := model.ProviderKindOf(p.Kind)
	keys := make([]string, 0, len(p.Settings))
	for k := range p.Settings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f, listed := kind.Field(k)
		low := strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, strings.ToLower(k))
		v := strings.TrimSpace(p.Settings[k])
		guess := !known || !listed
		skip := f.Secret || named(low, codeSettings) || guess && named(low, secretSettings)
		switch {
		case skip || v == "true" || v == "false" || allDigits(v):
		case guess && named(low, []string{"pass", "pwd"}):
			m.noteSecret(v)
		case strings.Contains(v, "/") && !strings.Contains(v, "://"):
			m.noteString(path.Base(v), "Settings", "DNSProvider")
		default:
			m.noteString(v, "Settings", "DNSProvider")
		}
	}
}

func (m *Map) noteString(s, field, owner string) {
	s = strings.TrimSpace(foldText(s))
	if s == "" {
		return
	}
	// Certificates and keys are not words anyone types.
	if len(s) > 512 || strings.ContainsAny(s, "\n\r") {
		return
	}
	if wordSecrets[field] {
		m.noteSecret(s)
		return
	}
	if m.noteLiteral(s) {
		return
	}
	kind := labelKind(owner, field)
	if strings.Contains(s, "://") {
		user, host := urlParts(s)
		m.noteHost(host, Domain)
		if user != "" {
			m.noteName(user)
		}
		return
	}
	// A command is named by its file, not by the directories it sits in.
	if owner == "Cron" && (field == "Command" || field == "Args" && strings.Contains(s, "/")) {
		s = path.Base(s)
	}
	// A listed top-level label is left out, so a record name such as
	// home.example.org does not make org private; Casa.Quill keeps quill.
	h := stripPort(s)
	if kind == Name {
		m.notePrivate(h)
		if !strings.ContainsAny(h, "@<") && (!strings.Contains(h, ".") || !domainRe.MatchString(asciiName(h))) {
			m.noteName(h)
		}
	}
	if strings.ContainsAny(s, "@<") {
		if m.noteMailbox(s, kind) {
			return
		}
	}
	if kind != Name && !hostShaped(h, kind) {
		m.notePrivate(h)
	}
	m.noteHost(h, kind)
}

// urlParts returns the user name and the host of a URL. Its password, path,
// query and fragment are left: a credential, or the public parts of a list
// anyone may fetch. A user part with no password is a token, not a name.
func urlParts(s string) (user, host string) {
	if u, err := url.Parse(s); err == nil {
		if _, ok := u.User.Password(); ok {
			user = u.User.Username()
		}
		return user, u.Hostname()
	}
	_, rest, _ := strings.Cut(s, "://")
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		if name, _, ok := strings.Cut(rest[:at], ":"); ok {
			user = name
		}
		rest = rest[at+1:]
	}
	return user, strings.Trim(stripPort(rest), "[]")
}

func named(key string, words []string) bool {
	for _, w := range words {
		if strings.Contains(key, w) {
			return true
		}
	}
	return false
}

// hostShaped reports a value noteHost makes an own domain, which notes its
// words itself, less the top-level label.
func hostShaped(h string, kind Kind) bool {
	key := asciiName(strings.TrimPrefix(h, "*."))
	if !domainRe.MatchString(key) {
		return false
	}
	if i := strings.LastIndexByte(key, '.'); i >= 0 {
		return !allDigits(key[i+1:])
	}
	return kind == Domain
}

// noteMailbox reads an address list such as "Jane Doe <jane@example.org>" and
// registers the display names, the local parts and the domains.
func (m *Map) noteMailbox(s string, kind Kind) bool {
	list, err := mail.ParseAddressList(s)
	if err != nil {
		local, host, ok := strings.Cut(s, "@")
		if !ok || strings.Contains(host, "@") || host == "" {
			return false
		}
		if l := strings.TrimSpace(local); !strings.ContainsAny(l, " <>") {
			m.noteName(l)
		}
		m.noteHost(strings.Trim(host, "<> "), kind)
		return true
	}
	for _, a := range list {
		if a.Name != "" {
			m.noteName(a.Name)
		}
		local, host, _ := strings.Cut(a.Address, "@")
		m.noteName(local)
		m.noteHost(host, kind)
	}
	return true
}

func stripPort(s string) string {
	if h, p, err := net.SplitHostPort(s); err == nil && portRe.MatchString(p) {
		return h
	}
	if h, p, ok := strings.Cut(s, "#"); ok && portRe.MatchString(p) {
		return h
	}
	return s
}

// noteLiteral registers an address, a network, a range or a MAC that appears
// somewhere in the draft. Addresses a host already owns stay with the host.
func (m *Map) noteLiteral(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		if m.hostAddr[normAddr(a)] == nil {
			m.addrEntity(a)
		}
		return true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		m.netEntity(normPrefix(p))
		return true
	}
	if lo, hi, ok := parseRange(s); ok {
		m.rangeEntity(lo, hi)
		return true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return m.noteLiteral(ap.Addr().String())
	}
	if h, p, ok := strings.Cut(s, "#"); ok && portRe.MatchString(p) {
		if _, err := netip.ParseAddr(h); err == nil {
			return m.noteLiteral(h)
		}
	}
	if hw, err := net.ParseMAC(s); err == nil && len(hw) == 6 {
		hx, _ := normHex(s)
		if m.hex[hx] == nil {
			e := m.mint(MAC)
			e.name = hexText(hx)
			m.hex[hx] = e
		}
		return true
	}
	return false
}

func (m *Map) noteHost(h string, kind Kind) {
	h = strings.TrimPrefix(strings.TrimSpace(h), "*.")
	if h == "" {
		return
	}
	if m.noteLiteral(h) {
		return
	}
	key := asciiName(h)
	if !domainRe.MatchString(key) {
		return
	}
	switch {
	case strings.Contains(key, "."):
		if last := key[strings.LastIndexByte(key, '.')+1:]; !allDigits(last) {
			m.noteDomain(key)
		}
	case kind == Domain:
		m.noteDomain(key)
	case kind == Name:
		m.noteName(h)
	}
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// noteName makes a name of the owner's matchable unless an entity already
// answers to it, so a zone's own name does not become a second token.
func (m *Map) noteName(s string) {
	words := nameWords(s)
	if len(words) == 0 {
		return
	}
	for _, c := range m.idx[strings.Join(words, " ")] {
		if c.admin {
			return
		}
	}
	for _, id := range m.ids {
		if strings.Join(id.words, " ") == strings.Join(words, " ") {
			return
		}
	}
	m.nameEntity(s)
}

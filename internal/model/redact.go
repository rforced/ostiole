package model

import (
	"encoding/json"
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

// secretParam says whether a query parameter is named like a credential.
// Hiding one that was not costs a viewer little.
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

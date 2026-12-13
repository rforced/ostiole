package model

import (
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// secretName is what a field holding a secret is called. A new field whose
// name matches has to be blanked in Redacted or listed in redactExempt
// with a reason, or TestRedactedBlanksEverySecret fails.
var secretName = regexp.MustCompile(`(?i)(password|passphrase|privatekey|presharedkey|secret|authkey|hmac|keypem|keyid|token|licencekey|apikey|accesskey|secretkey|signingkey|licensekey|credential)$`)

// redactExempt are the matching fields a shared backup may keep, and why.
var redactExempt = []string{
	// The host part of an IPv6 address, which the address itself shows.
	"Interfaces[].IPv6.Token",
}

// urlFields are URL fields whose names do not end in "URL". A URL field
// whose name does not end in "URL" has to be listed here so
// TestRedactedHidesCredentialsInURLs covers it.
var urlFields = []string{
	"Backup.Remote.Endpoint",
	"ACME.Accounts[].Directory",
	"Interfaces[].Tailscale.LoginServer",
	"Services.DHCP.Servers[].BootFile",
}

// providerSecretExempt are non-secret provider fields whose key passes
// secretParam, and why.
var providerSecretExempt = []string{
	// Matches "sig" and names the TSIG hash algorithm, not a key.
	"tsigAlgorithm",
}

func TestRedactedBlanksEverySecret(t *testing.T) {
	cfg := &Config{}
	filled := fillSecrets(t, reflect.ValueOf(cfg).Elem(), "", nil)
	if len(filled) == 0 {
		t.Fatal("no secret-shaped fields found; the walk is broken")
	}
	left := findSecrets(t, reflect.ValueOf(cfg.Redacted()).Elem(), "", nil)
	for _, path := range left {
		if !slices.Contains(redactExempt, path) {
			t.Errorf("Redacted() left %s set; blank it in redact.go or list it in redactExempt", path)
		}
	}
}

// TestRedactedBlanksProviderSecrets covers the one map in the model. It
// is written against ProviderKinds, so a kind added later is checked
// without anybody remembering to.
func TestRedactedBlanksProviderSecrets(t *testing.T) {
	t.Parallel()
	cfg := &Config{}
	for _, kind := range ProviderKinds {
		p := DNSProvider{ID: kind.Kind, Kind: kind.Kind, Settings: map[string]string{}}
		for _, f := range kind.Fields {
			p.Settings[f.Key] = "x"
		}
		if kind.Kind == "cloudflare" {
			p.Settings["unknownKey"] = "x"
		}
		cfg.DNSProviders = append(cfg.DNSProviders, p)
	}
	cfg.DNSProviders = append(cfg.DNSProviders,
		DNSProvider{ID: "unknown", Kind: "not-built-in", Settings: map[string]string{"anything": "x"}})

	for i, p := range cfg.Redacted().DNSProviders {
		kind, known := ProviderKindOf(p.Kind)
		for key, value := range p.Settings {
			f, ok := kind.Field(key)
			switch secret := !known || !ok || f.Secret; {
			case secret && value != "":
				t.Errorf("dnsProviders[%d].settings.%s = %q, want it blanked", i, key, value)
			case !secret && value == "":
				t.Errorf("dnsProviders[%d].settings.%s was blanked; it holds no secret", i, key)
			}
		}
	}
}

func TestProviderFieldsMatchingSecretParamAreSecret(t *testing.T) {
	t.Parallel()
	for _, kind := range ProviderKinds {
		for _, f := range kind.Fields {
			if secretParam(f.Key) && !f.Secret && !slices.Contains(providerSecretExempt, f.Key) {
				t.Errorf("provider %s field %s passes secretParam without Secret: true", kind.Kind, f.Key)
			}
		}
	}
}

// A list's URL may carry the key to a private feed. Every field named
// like a URL and every path in urlFields is walked, so one added later
// is checked too.
func TestRedactedHidesCredentialsInURLs(t *testing.T) {
	t.Parallel()
	const credentialed = "https://alice:hunter2@lists.example.com/{country}.txt?licence_key=abc123&api-token=def456&edition=lite"
	cfg := &Config{Aliases: []Alias{{Name: "feed", Type: AliasHosts, Entries: []string{"192.0.2.1", credentialed}}}}
	filled := walkURLs(reflect.ValueOf(cfg).Elem(), "", nil, credentialed)
	if len(filled) < 12 {
		t.Fatalf("filled %v; the walk is broken", filled)
	}
	for _, path := range urlFields {
		if !slices.Contains(filled, path) {
			t.Fatalf("urlFields entry %s was not filled; filled %v", path, filled)
		}
	}
	redacted := cfg.Redacted()
	for _, path := range walkURLs(reflect.ValueOf(redacted).Elem(), "", nil, "") {
		t.Errorf("Redacted() left a credential in %s", path)
	}
	const wantURL = "https://lists.example.com/{country}.txt?licence_key=&api-token=&edition=lite"
	want := []string{"192.0.2.1", wantURL}
	if got := redacted.Aliases[0].Entries; !slices.Equal(got, want) {
		t.Errorf("alias entries = %q, want %q", got, want)
	}
	for name, got := range map[string]string{
		"Backup.Remote.Endpoint":              redacted.Backup.Remote.Endpoint,
		"ACME.Accounts[0].Directory":          redacted.ACME.Accounts[0].Directory,
		"Interfaces[0].Tailscale.LoginServer": redacted.Interfaces[0].Tailscale.LoginServer,
		"Services.DHCP.Servers[0].BootFile":   redacted.Services.DHCP.Servers[0].BootFile,
	} {
		if got != wantURL {
			t.Errorf("%s = %q, want %q", name, got, wantURL)
		}
	}
	if cfg.Aliases[0].Entries[1] != credentialed {
		t.Error("redacting changed the configuration it copied")
	}
}

func TestRedactedScrubsProxyHealthPath(t *testing.T) {
	t.Parallel()
	cfg := &Config{}
	cfg.Services.Proxy.Pools = []ProxyPool{{
		ID:         "app",
		HealthPath: "/healthz?token=abc&x=1#sig=def",
	}}
	got := cfg.Redacted().Services.Proxy.Pools[0].HealthPath
	const want = "/healthz?token=&x=1#sig="
	if got != want {
		t.Errorf("healthPath = %q, want %q", got, want)
	}
}

func TestRedactURLLeavesAPlainURLAsWritten(t *testing.T) {
	t.Parallel()
	for _, u := range []string{
		"",
		"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}&sourceapp=ostiole",
		"https://www.example.com/ipblocks/{country}-aggregated.zone",
		"http://192.168.1.10:8080/list.txt#top",
		"https://example.com/x?a=1;b=2",
		"not a url",
	} {
		if got := RedactURL(u); got != u {
			t.Errorf("RedactURL(%q) = %q", u, got)
		}
	}
	if got, want := RedactURL("https://token@example.com/a@b?x=1"), "https://example.com/a@b?x=1"; got != want {
		t.Errorf("user part: %q, want %q", got, want)
	}
}

func TestRedactURLScrubsCredentials(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "unreadable query name",
			in:   "https://example.com/x?api_key%ZZ=hunter2",
			want: "https://example.com/x?api_key%ZZ=",
		},
		{
			name: "semicolon separator",
			in:   "https://example.com/x?edition=lite;api_key=abc",
			want: "https://example.com/x?edition=lite;api_key=",
		},
		{
			name: "fragment credential",
			in:   "https://example.com/x#access_token=abc",
			want: "https://example.com/x#access_token=",
		},
		{
			name: "credential parameter names",
			in:   "https://example.com/x?jwt=a&psk=b&bearer=c&hmac=d&cred=e&cookie=f&credential=g",
			want: "https://example.com/x?jwt=&psk=&bearer=&hmac=&cred=&cookie=&credential=",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := RedactURL(tc.in); got != tc.want {
				t.Errorf("RedactURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// walkURLs sets every URL string field to set, or with set empty returns
// the paths of those still holding a credential. A URL field whose name
// does not end in "URL" has to be listed in urlFields.
func walkURLs(v reflect.Value, path string, seen []reflect.Type, set string) []string {
	var out []string
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			if set == "" || slices.Contains(seen, v.Type().Elem()) {
				return nil
			}
			v.Set(reflect.New(v.Type().Elem()))
		}
		return walkURLs(v.Elem(), path, append(seen, v.Type().Elem()), set)
	case reflect.Slice:
		if set != "" && v.Len() == 0 {
			elem := v.Type().Elem()
			switch {
			case elem.Kind() == reflect.Struct:
				v.Set(reflect.Append(v, reflect.New(elem).Elem()))
			case elem.Kind() == reflect.Pointer && elem.Elem().Kind() == reflect.Struct && !slices.Contains(seen, elem.Elem()):
				v.Set(reflect.Append(v, reflect.New(elem.Elem())))
			}
		}
		for i := range v.Len() {
			out = append(out, walkURLs(v.Index(i), path+"[]", seen, set)...)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			p := join(path, f.Name)
			if f.Type.Kind() == reflect.String && (strings.HasSuffix(f.Name, "URL") || slices.Contains(urlFields, p)) {
				switch {
				case set != "":
					v.Field(i).SetString(set)
					out = append(out, p)
				case strings.ContainsAny(v.Field(i).String(), "@") ||
					strings.Contains(v.Field(i).String(), "hunter2") ||
					strings.Contains(v.Field(i).String(), "abc123") ||
					strings.Contains(v.Field(i).String(), "def456"):
					out = append(out, p)
				}
				continue
			}
			out = append(out, walkURLs(v.Field(i), p, seen, set)...)
		}
	}
	return out
}

func TestRedactArgs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "nil input",
			in:   nil,
			want: nil,
		},
		{
			name: "empty arg",
			in:   []string{""},
			want: []string{""},
		},
		{
			name: "host urls drop path query fragment and userinfo",
			in: []string{
				"https://hooks.slack.com/services/T00000000/B00000000/exampleSecretToken01", // gitleaks:allow
				"https://hc-ping.com/550e8400-e29b-41d4-a716-446655440000",
				"https://api.telegram.org/bot123456:exampleSecretToken01/sendMessage", // gitleaks:allow
				"HTTPS://Example.com:443/x",
				"https://alice:hunter2@example.com/x?token=abc#sig=1",
				"http://192.0.2.1:8080/x",
				"http://[2001:db8::1]:8080/x",
				"https://localhost:8443/x",
			},
			want: []string{
				"https://hooks.slack.com",
				"https://hc-ping.com",
				"https://api.telegram.org",
				"https://Example.com:443",
				"https://example.com",
				"http://192.0.2.1:8080",
				"http://[2001:db8::1]:8080",
				"https://localhost:8443",
			},
		},
		{
			name: "non-host schemes and unsafe url authorities keep scheme only",
			in: []string{
				"pover://user@token",
				"pbul://token",
				"tgram://123:abc/chat",
				"https://abc12345678901234xyz.example.com/x",
				"http://[fe80::1%hunter2]/",
				"http://[2001:db8::1]:0/x",
			},
			want: []string{
				"pover://",
				"pbul://",
				"tgram://",
				"https://",
				"http://",
				"http://",
			},
		},
		{
			name: "scheme-less urls blanked",
			in: []string{
				"hooks.slack.com/services/T00000000/B00000000/exampleSecretToken01", // gitleaks:allow
				"hc-ping.com/550e8400-e29b-41d4-a716-446655440000",
				"example.com/hook?token=abc",
			},
			want: []string{"", "", ""},
		},
		{
			name: "scripts and bodies",
			in: []string{
				"sh", "-c", "curl -H 'Authorization: Bearer abc' https://example.com",
				"sh", "-c", "curl -d 'user=alice&pass=hunter2' https://example.com",
				"sh", "-c", `curl -d '{"token":"hunter2"}' https://example.com`,
				"sh", "-c", "curl -b 'session=abc; csrf=def' https://example.com",
				"-d", `{"token":"hunter2"}`,
				"-d", "a=1&token=abc",
				"-b", "session=abc; csrf=def",
			},
			want: []string{
				"sh", "-c", "",
				"sh", "-c", "",
				"sh", "-c", "",
				"sh", "-c", "",
				"-d", "",
				"-d", "a=",
				"-b", "session=",
			},
		},
		{
			name: "standalone headers",
			in: []string{
				"X_Api_Key: abc",
				"Cookie: a=b",
				"Authorization : x",
				"sk_live_1234567890abcdef123456:", // gitleaks:allow
				"AKIAIOSFODNN7EXAMPLE:x",          // gitleaks:allow
				"alice:hunter2",
			},
			want: []string{
				"X_Api_Key:",
				"Cookie:",
				"",
				"",
				"",
				"alice:",
			},
		},
		{
			name: "blanking flags",
			in: []string{
				"-u", "sk_live_1234567890abcdef123456:", // gitleaks:allow
				"--user", "AKIAIOSFODNN7EXAMPLE:x", // gitleaks:allow
				"-U", "alice:hunter2",
				"--proxy-user", "bob:hunter2",
				"--no-auth", "--token", "abc",
				"--verbose", "--token",
			},
			want: []string{
				"-u", "",
				"--user", "",
				"-U", "",
				"--proxy-user", "",
				"--no-auth", "", "",
				"--verbose", "--token",
			},
		},
		{
			name: "credential flags with an inline value",
			in:   []string{"--user=alice.smith:1234", "--proxy-user=correct-horse", "-u=abc", "-U=localhost:8080", "USER=alice"},
			want: []string{"--user=", "--proxy-user=", "-u=", "-U=", "USER=alice"},
		},
		{
			name: "attached header flag does not blank following arg",
			in:   []string{"-HAuthorization: Bearer abc", "https://example.com/x"},
			want: []string{"", "https://example.com"},
		},
		{
			name: "dash and assignment forms",
			in: []string{
				"--data=a=1&token=abc",
				"--token=json",
				"--api-key=https://example.com/x",
				"keep",
				"-pS3cret=x",
				"dXNlcjpwYXNz==",
				"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", // gitleaks:allow
				"wJalrXUtnFEMI/K7MDENG/bPxRfiCYzExample01",     // gitleaks:allow
				"-pS3cr3tP4ss",
				"-fsS",
				"-9xK2mN8pQ4rS6tV0wY2z", // gitleaks:allow
				"--Authorization: Bearer abc",
			},
			want: []string{
				"--data=",
				"--token=",
				"--api-key=",
				"keep",
				"",
				"",
				"",
				"",
				"",
				"",
				"",
				"",
			},
		},
		{
			name: "token-shaped and bad-zone values blanked",
			in: []string{
				"550e8400-e29b-41d4-a716-446655440000",
				"fe80::1%hunter2 is",
			},
			want: []string{"", ""},
		},
		{
			name: "kept shapes",
			in: []string{
				"-",
				"--",
				"-v",
				"-4",
				"-name",
				"192.0.2.1:8080",
				"[2001:db8::1]:53",
				"2001:db8::/32",
				"fe80::1%eth0",
				"backup01.example.com:8443",
				"/var/lib/x/out.json",
				"@/etc/x.json",
				"--format=json",
				"DATABASE_URL=postgres://db.example.com/x",
				"--url=https://hooks.example.com/x",
			},
			want: []string{
				"-",
				"--",
				"-v",
				"-4",
				"-name",
				"192.0.2.1:8080",
				"[2001:db8::1]:53",
				"2001:db8::/32",
				"fe80::1%eth0",
				"backup01.example.com:8443",
				"/var/lib/x/out.json",
				"@/etc/x.json",
				"--format=json",
				"DATABASE_URL=postgres://db.example.com",
				"--url=https://hooks.example.com",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			orig := slices.Clone(tc.in)
			got := redactArgs(tc.in)
			if (got == nil) != (tc.want == nil) {
				t.Fatalf("redactArgs(%#v) nil = %v, want %v", tc.in, got == nil, tc.want == nil)
			}
			if len(got) != len(tc.in) {
				t.Fatalf("len(redactArgs(%q)) = %d, want %d", tc.in, len(got), len(tc.in))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("redactArgs(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if !slices.Equal(tc.in, orig) {
				t.Errorf("redactArgs mutated input: got %q, want %q", tc.in, orig)
			}
		})
	}
}

// Not parallel: runtime.MemStats.TotalAlloc counts the whole process.
func TestRedactArgsLinearWork(t *testing.T) {
	const size = 64 << 10
	const limit = uint64(8 * size)
	deepPath := strings.Repeat("/a", size/2)
	cases := []struct {
		name string
		arg  string
		want string
	}{
		{name: "repeated assignment", arg: strings.Repeat("a=", size/2), want: "a="},
		{name: "deep path", arg: deepPath, want: deepPath},
	}
	for _, tc := range cases {
		in := []string{tc.arg}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		got := redactArgs(in)
		runtime.ReadMemStats(&after)
		if !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s: unexpected output (len=%d)", tc.name, len(got))
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc >= limit {
			t.Errorf("%s: allocated %d bytes, want under %d", tc.name, alloc, limit)
		}
	}
}

func TestRedactedScrubsCronArgs(t *testing.T) {
	t.Parallel()
	origArgs := []string{"-H", "Authorization: Bearer abc", "--token", "def", "https://alice:hunter2@example.com/hook"}
	cfg := &Config{Crons: []Cron{{
		ID:      "notify",
		Kind:    CronCommand,
		Command: "/usr/bin/curl",
		Args:    slices.Clone(origArgs),
	}}}
	got := cfg.Redacted().Crons[0]
	if got.Command != "/usr/bin/curl" {
		t.Errorf("command = %q, want /usr/bin/curl", got.Command)
	}
	want := []string{"-H", "Authorization:", "--token", "", "https://example.com"}
	if !slices.Equal(got.Args, want) {
		t.Errorf("args = %q, want %q", got.Args, want)
	}
	if cfg.Crons[0].Command != "/usr/bin/curl" || !slices.Equal(cfg.Crons[0].Args, origArgs) {
		t.Errorf("original cron changed: command=%q args=%q", cfg.Crons[0].Command, cfg.Crons[0].Args)
	}
}

func TestRedactedDoesNotTouchTheOriginal(t *testing.T) {
	cfg := &Config{Crons: []Cron{{ID: "backup", Passphrase: "hunter2"}}}
	if got := cfg.Redacted().Crons[0].Passphrase; got != "" {
		t.Errorf("redacted passphrase = %q, want empty", got)
	}
	if got := cfg.Crons[0].Passphrase; got != "hunter2" {
		t.Errorf("original passphrase = %q, want it left alone", got)
	}
}

// fillSecrets sets every secret-shaped string in v and returns their
// paths, building whatever pointers and slice elements it has to walk
// through on the way.
func fillSecrets(t *testing.T, v reflect.Value, path string, seen []reflect.Type) []string {
	return walk(t, v, path, seen, true)
}

// findSecrets returns the paths of the secret-shaped strings that are
// still set.
func findSecrets(t *testing.T, v reflect.Value, path string, seen []reflect.Type) []string {
	return walk(t, v, path, seen, false)
}

func walk(t *testing.T, v reflect.Value, path string, seen []reflect.Type, fill bool) []string {
	t.Helper()
	if slices.Contains(seen, v.Type()) {
		return nil
	}
	seen = append(seen, v.Type())
	var out []string
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			if !fill {
				return nil
			}
			v.Set(reflect.New(v.Type().Elem()))
		}
		return walk(t, v.Elem(), path, seen, fill)
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			out = append(out, walk(t, v.Field(i), join(path, f.Name), seen, fill)...)
		}
	case reflect.Slice:
		if v.Len() == 0 {
			if !fill {
				return nil
			}
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		for i := range v.Len() {
			out = append(out, walk(t, v.Index(i), path+"[]", seen, fill)...)
		}
	case reflect.Map:
		// A map's keys are not field names, so the walk cannot tell a
		// secret from anything else. Every one needs a rule; the provider
		// settings have TestRedactedBlanksProviderSecrets.
		if path != "DNSProviders[].Settings" {
			t.Errorf("no redaction rule for the map at %s", path)
		}
	case reflect.String:
		name := strings.TrimSuffix(path[strings.LastIndex(path, ".")+1:], "[]")
		if !secretName.MatchString(name) {
			return nil
		}
		if fill {
			v.SetString("x")
			return []string{path}
		}
		if v.String() != "" {
			return []string{path}
		}
	}
	return out
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

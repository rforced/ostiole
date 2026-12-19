package explain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/propose"
	"ostiole/internal/fwlog"
	"ostiole/internal/logring"
	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/rulecheck"
)

// marker is in every value planted for the secrets tests; the host a list URL
// goes to is the one part that may leave, and holds none.
const marker = "zqmark"

// secretWords are the parts of a field name that mark a secret, wherever they
// sit in it, so APIKey, PasswordHash and PSK count as much as Password. They
// take in the fields that Redacted leaves as they are and that a shared backup
// still has no business sending: a key id, a cron's command and arguments.
var secretWords = []string{"key", "token", "secret", "pass", "pwd", "auth", "sig", "credential", "licen", "session", "hash", "hmac", "psk", "command", "args"}

// fieldName is the last name of a path, without the brackets of a list.
func fieldName(path string) string {
	return strings.TrimRight(path[strings.LastIndex(path, ".")+1:], "[]")
}

func secretNamed(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(secretWords, func(w string) bool { return strings.Contains(name, w) })
}

func urlNamed(name string) bool {
	return strings.HasSuffix(name, "URL") || strings.HasSuffix(name, "URLs")
}

// walked is whether the walks go into a struct's field: an exported one, or
// an embedded unexported struct, whose exported fields are the struct's own.
func walked(f reflect.StructField) bool {
	return f.IsExported() || f.Anonymous && f.Type.Kind() == reflect.Struct
}

const credentialedURL = "https://" + marker + "user:" + marker + "pass@feeds.example.net/" + marker + "path/list.txt?" + marker + "param=1&apikey=" + marker + "key#" + marker + "frag"

// plant puts a marker in every secret-shaped string of cfg and a credentialed
// URL in every field named like one, building the pointers and list elements
// on the way. It returns how many it planted. A map it has no rule for fails
// the test, as redact_test.go does, so a new one is noticed.
func plant(t *testing.T, v reflect.Value, path string, seen []reflect.Type) int {
	t.Helper()
	if slices.Contains(seen, v.Type()) {
		return 0
	}
	seen = append(seen, v.Type())
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return plant(t, v.Elem(), path, seen)
	case reflect.Slice, reflect.Array:
		return plantList(t, v, path, seen)
	case reflect.Map:
		if path != ".DNSProviders[].Settings" {
			t.Errorf("no rule for the map at %s: a secret in it would go unchecked", path)
			return 0
		}
		v.Set(reflect.ValueOf(map[string]string{"apiKey": marker + "-provider"}))
		return 1
	case reflect.Struct:
		n := 0
		for i := range v.NumField() {
			if f := v.Type().Field(i); walked(f) {
				n += plant(t, v.Field(i), path+"."+f.Name, seen)
			}
		}
		return n
	case reflect.String:
		if _, skip := secretNotPlanted[path]; skip {
			return 0
		}
		switch name := fieldName(path); {
		case urlNamed(name):
			v.SetString(credentialedURL)
			return 1
		case secretNamed(name):
			v.SetString(marker + "-" + path)
			return 1
		}
	}
	return 0
}

// plantList plants a list of strings or bytes named like a secret or a URL,
// and walks the elements of any other list.
func plantList(t *testing.T, v reflect.Value, path string, seen []reflect.Type) int {
	t.Helper()
	name := fieldName(path)
	if _, skip := secretNotPlanted[path]; skip {
		return 0
	}
	switch v.Type().Elem().Kind() {
	case reflect.String:
		if !secretNamed(name) && !urlNamed(name) {
			return 0
		}
		text := marker + "-arg-" + path
		if urlNamed(name) {
			text = credentialedURL
		}
		if v.Kind() == reflect.Slice {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		for i := range v.Len() {
			v.Index(i).SetString(text)
		}
		return 1
	case reflect.Uint8:
		if !secretNamed(name) && !urlNamed(name) {
			return 0
		}
		if v.Kind() == reflect.Array {
			reflect.Copy(v, reflect.ValueOf([]byte(marker+"-"+path)))
		} else {
			v.SetBytes([]byte(strconv.Quote(marker + "-" + path)))
		}
		return 1
	}
	if v.Kind() == reflect.Slice && v.Len() == 0 {
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
	}
	n := 0
	for i := range v.Len() {
		n += plant(t, v.Index(i), path+"[]", seen)
	}
	return n
}

var markerRe = regexp.MustCompile(marker + `[A-Za-z0-9_\-\[\].]*`)

// leaks is the markers in text, whatever their case, and the stretches of a
// generated key in it, which cannot hold a marker.
func leaks(text string, fragments ...string) []string {
	out := markerRe.FindAllString(strings.ToLower(text), -1)
	for _, f := range fragments {
		if strings.Contains(text, f) {
			out = append(out, f)
		}
	}
	return out
}

// plantedAddresses are valid addresses beside the markers in the lists that only
// the system rules may send: code that parses an address would drop a marker
// and keep these.
var plantedAddresses = []string{"198.51.100.201", "2001:db8:f001::1", "203.0.113.202", "2001:db8:f002::1"}

// plantedConfig is the fixture with a secret in every field Redacted clears,
// in the ones it leaves, and in every part of a list URL but its host. It is
// not a valid configuration: the walk fills what it finds, and the rules and
// aliases to explain are added after it.
func plantedConfig(t *testing.T) (*model.Config, []propose.Device, int) {
	t.Helper()
	cfg, devs := fixture(t)
	n := plant(t, reflect.ValueOf(cfg).Elem(), "", nil)
	// What only the system rules may send: a source list that lets an address
	// into the web UI, and a line of the proxy's access list.
	cfg.Zones[len(cfg.Zones)-1].AntiLockout = model.AntiLockout{Enabled: true, Sources: []string{marker + "-antilockout", "198.51.100.201", "2001:db8:f001::1"}}
	cfg.Services.Proxy.Access = []model.ProxyAccess{{ID: marker + "-access", Enabled: true, Zone: "wan", Ports: []string{"https"},
		Source: model.Endpoint{Addresses: []string{marker + "-proxy-source", "203.0.113.202/32", "2001:db8:f002::1"}}, Action: model.ActionAccept, Description: marker + "-proxy-description"}}
	cfg.Aliases = append(cfg.Aliases, model.Alias{Name: "feeds", Type: model.AliasHosts, Entries: []string{
		credentialedURL, "192.0.2.77", marker + "host.example.net/" + marker + "schemeless"}})
	cfg.Rules = append(cfg.Rules, model.Rule{ID: "feed-in", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
		Source: model.Endpoint{Alias: "feeds"}, Destination: model.Endpoint{Ports: []string{"443"}}})
	return cfg, devs, n
}

// outgoing is what a kind sends for a fixture with secrets in it.
type outgoing struct {
	// text is the system and the user message.
	text string
	// rows is what a kind that is made from a renderer's rows had before it
	// cut them, so the rows it did not send are checked as well.
	rows      string
	fragments []string
	// want is what shows the text holds the subject and not an empty one.
	want []string
}

// outgoingOf builds, for each kind that is built, what it sends. A kind that
// is built and has no entry fails TestNoMarkerLeavesInAnyOutgoingText.
var outgoingOf = map[Kind]func(*testing.T) outgoing{
	KindDraft: draftOutgoing,
	KindRule:  func(t *testing.T) outgoing { return itemOutgoing(t, KindRule, "feed-in", `"alias":"feeds"`) },
	KindAlias: func(t *testing.T) outgoing {
		return itemOutgoing(t, KindAlias, "feeds", `"listsFrom":["feeds.example.net"]`)
	},
	KindSystem: systemOutgoing,
	KindReview: reviewOutgoing,
	KindLog:    logOutgoing,
}

func itemOutgoing(t *testing.T, kind Kind, target, want string) outgoing {
	t.Helper()
	cfg, devs, planted := plantedConfig(t)
	if planted < 25 {
		t.Fatalf("planted %d markers; the walk is broken", planted)
	}
	ctx, _, _ := propose.Context(cfg, devs)
	s, ok := Item(kind, cfg, propose.View(cfg, devs), target)
	if !ok {
		t.Fatalf("%s %s: not found", kind, target)
	}
	system, user := Prompt(kind, ctx, s.Text, endpoint.ModePrompt)
	return outgoing{text: system + user, fragments: plantedAddresses, want: []string{want, "feeds.example.net", "tablet"}}
}

// descriptionMarker is free text a rule's description legitimately sends; a
// risk's text must never hold it.
const descriptionMarker = "zzdescription"

// draftedAddresses are the valid addresses the draft puts in the lists that
// only the system rules may send, beside the saved side's.
var draftedAddresses = []string{"198.51.100.211", "2001:db8:f001::2", "203.0.113.212", "2001:db8:f002::2"}

// draftOutgoing is the draft's explanation: a saved configuration with a secret
// in every field, a draft with another secret in each, and changes that reach
// every part of the subject, so a comparison of raw values would leak.
func draftOutgoing(t *testing.T) outgoing {
	t.Helper()
	saved, devs, planted := plantedConfig(t)
	if planted < 25 {
		t.Fatalf("planted %d markers; the walk is broken", planted)
	}
	raw, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	var draft model.Config
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(raw), marker, marker+"draft")), &draft); err != nil {
		t.Fatal(err)
	}
	zone := &draft.Zones[len(draft.Zones)-1]
	zone.AntiLockout.Sources = []string{marker + "-antilockout-draft", draftedAddresses[0], draftedAddresses[1]}
	draft.Services.Proxy.Access[0].Source.Addresses = []string{marker + "-proxy-draft", draftedAddresses[2], draftedAddresses[3]}
	draft.Rules = append(draft.Rules, model.Rule{ID: "wan-in", Description: descriptionMarker + " opens the wan", Enabled: true, Zone: "wan",
		Action: model.ActionAccept, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Ports: []string{"8080"}}})
	ctx, _, _ := propose.Context(&draft, devs)
	s, err := Draft(saved, &draft, false)
	if err != nil {
		t.Fatal(err)
	}
	system, user := Prompt(KindDraft, ctx, s.Text, endpoint.ModePrompt)

	var parsed struct {
		Risks []json.RawMessage `json:"risks"`
	}
	if err := json.Unmarshal([]byte(s.Text), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Risks) == 0 {
		t.Fatal("the draft opens the wan and has no risk")
	}
	for _, r := range parsed.Risks {
		if strings.Contains(string(r), descriptionMarker) {
			t.Errorf("a risk holds a description: %s", r)
		}
	}
	return outgoing{text: system + user, fragments: append(slices.Clone(plantedAddresses), draftedAddresses...), want: []string{
		`"field":"list URL"`, `"id":"wan-in"`, descriptionMarker, `"codes":["opens_wan"`, `"sections":{`, "feeds.example.net", "tablet",
	}}
}

func systemOutgoing(t *testing.T) outgoing {
	t.Helper()
	cfg, fragments := secretsConfig(t)
	rows, err := nft.SystemRules(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	all, _ := json.Marshal(rows)
	_, devs := fixture(t)
	ctx, _, _ := propose.Context(cfg, devs)
	s := System(rows, len(ctx) > propose.MaxContext)
	system, user := Prompt(KindSystem, ctx, s.Text, endpoint.ModePrompt)
	return outgoing{text: system + user, rows: string(all), fragments: fragments, want: []string{
		`"setting":"proxy"`, `Reverse proxy access: Office access`, `"setting":"zone"`, `"192.0.2.10, 2001:db8:a::/48"`,
		`"setting":"enforcement"`, `"setting":"wireguard"`, `"setting":"dns"`, "tablet",
	}}
}

func reviewOutgoing(t *testing.T) outgoing {
	t.Helper()
	cfg, fragments := secretsConfig(t)
	cfg.Rules = append(cfg.Rules,
		model.Rule{ID: "rev-allow", Description: descriptionMarker + " allow lan", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny},
		model.Rule{ID: "rev-drop", Description: descriptionMarker + " drop web", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{"198.51.100.80"}, Ports: []string{"443"}}},
		model.Rule{ID: "rev-wan", Description: descriptionMarker + " open wan", Enabled: true, Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Ports: []string{"8081"}}},
	)
	cfg.NAT.PortForwards = append(cfg.NAT.PortForwards, model.PortForward{
		ID: "pf-web", Description: "Web forward", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"8080"}, Target: "192.0.2.20",
	})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the review secrets config is not valid: %v", err)
	}
	rep, err := rulecheck.Review(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("expected findings for the review secrets config")
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Text, descriptionMarker) {
			t.Errorf("a finding's text holds a description: %s", f.Text)
		}
	}
	_, devs := fixture(t)
	ctx, _, _ := propose.Context(cfg, devs)
	s, err := Review(rep, propose.View(cfg, nil), len(ctx) > propose.MaxContext)
	if err != nil {
		t.Fatal(err)
	}
	system, user := Prompt(KindReview, ctx, s.Text, endpoint.ModePrompt)
	return outgoing{text: system + user, fragments: fragments, want: []string{
		`"code":"shadowed"`, `"code":"wan_open"`, `"id":"rev-drop"`, `"id":"rev-allow"`, `"id":"pf-web"`, "feeds.example.net", "tablet",
	}}
}

func logOutgoing(t *testing.T) outgoing {
	t.Helper()
	cfg, fragments := secretsConfig(t)
	cfg.Rules = append(cfg.Rules, model.Rule{
		ID: "log-drop", Description: "Drop feed", Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP,
		Source: model.Endpoint{Alias: "feeds"}, Destination: model.Endpoint{Ports: []string{"443"}},
	})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the log secrets config is not valid: %v", err)
	}
	_, devs := fixture(t)
	entry := fwlog.Entry{
		Stamp:    logring.Stamp{Seq: 42, Time: time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)},
		Prefix:   "ostiole:r:log-drop:drop: " + marker + "-raw-prefix",
		RuleID:   "log-drop",
		Kind:     "rule",
		Action:   "drop",
		InIface:  "eth1",
		OutIface: "eth0",
		Family:   "ipv4",
		Proto:    "tcp",
		Src:      "192.0.2.50",
		Dst:      "198.51.100.80",
		SrcPort:  50000,
		DstPort:  443,
		TCPFlags: "SYN",
		Length:   60,
	}
	ctx, _, _ := propose.Context(cfg, devs)
	s := Log(entry, cfg, propose.View(cfg, devs), nil, len(ctx) > propose.MaxContext)
	system, user := Prompt(KindLog, ctx, s.Text, endpoint.ModePrompt)
	return outgoing{text: system + user, fragments: fragments, want: []string{
		`"ruleId":"log-drop"`, `"matchedRule":`, `"feeds":"unknown"`, `"namedBy":"device"`, "feeds.example.net", "tablet",
	}}
}

// Every outgoing text of every kind that is built holds none of the markers.
func TestNoMarkerLeavesInAnyOutgoingText(t *testing.T) {
	for _, kind := range builtKinds {
		build, ok := outgoingOf[kind]
		if !ok {
			t.Errorf("%s is built and has no secrets check: add it to outgoingOf", kind)
			continue
		}
		o := build(t)
		if got := leaks(o.text+o.rows, o.fragments...); len(got) > 0 {
			t.Errorf("%s: markers in the outgoing text: %v", kind, got)
		}
		for _, want := range o.want {
			if !strings.Contains(o.text, want) {
				t.Errorf("%s: the text does not hold %s; the test is not looking at what the kind sends", kind, want)
			}
		}
	}
}

// secretsJSON is a valid router with a marker in every secret and URL field
// that Redacted lists, and with the parts of the ruleset that write free text:
// the reverse proxy's access entries, anti-lockout sources, DNS enforcement
// and a tunnel peer's network maps. The keys that have to parse are added by
// secretsConfig.
const secretsJSON = `{
 "version": 19,
 "system": {"hostname":"edge","management":{"webPort":8443,"sshPort":22},
   "maxmindLicenceKey":"zqmark_licence_key_zqmark",
   "geoIPv4Url":"https://zqmarkuser:zqmarkgeopass@geo.example.net/zqmarkgeopath/{country}?licence_key=zqmarkgeo#zqmarkgeofrag",
   "geoIPv6Url":"https://zqmarkuser:zqmarkgeo6pass@geo6.example.net/zqmarkgeo6path/{country}?token=zqmarkgeo6#zqmarkgeo6frag",
   "asnUrl":"https://zqmarkuser:zqmarkasnpass@asn.example.net/zqmarkasnpath/AS{asn}?key=zqmarkasn#zqmarkasnfrag",
   "asnNamesUrl":"https://zqmarkuser:zqmarkasnnamespass@asn.example.net/zqmarkasnnamespath/names?resource={asns}&auth=zqmarkasnnames#zqmarkasnnamesfrag",
   "bogonV4Url":"https://zqmarkuser:zqmarkbogon4pass@bogon.example.net/zqmarkbogon4path/v4?secret=zqmarkbogon4#zqmarkbogon4frag",
   "bogonV6Url":"https://zqmarkuser:zqmarkbogon6pass@bogon.example.net/zqmarkbogon6path/v6?sig=zqmarkbogon6#zqmarkbogon6frag"},
 "zones": [
  {"name":"wan","external":true},
  {"name":"lan","antiLockout":{"enabled":true,"sources":["192.0.2.10","2001:db8:a::/48"]}},
  {"name":"guest"}],
 "interfaces": [
  {"name":"eth0","zone":"wan","enabled":true,"ipv4":{"mode":"dhcp"},"ipv6":{"mode":"none"}},
  {"name":"eth1","zone":"lan","enabled":true,"ipv4":{"mode":"static","address":"192.0.2.1/24"},"ipv6":{"mode":"none"}},
  {"name":"eth2","enabled":true,"ipv4":{"mode":"none"},"ipv6":{"mode":"none"}},
  {"name":"ppp0","zone":"wan","enabled":true,"ipv4":{"mode":"ppp"},"ipv6":{"mode":"none"},
    "pppoe":{"parent":"eth2","username":"anna-isp","password":"zqmark-pppoe"}},
  {"name":"ap0","zone":"guest","enabled":true,"ipv4":{"mode":"static","address":"198.51.100.1/25"},"ipv6":{"mode":"none"},
    "wireless":{"radio":"wlp3s0","ssid":"guests","security":"wpa3","passphrase":"zqmark-wireless"}},
  {"name":"ovpn0","zone":"lan","enabled":true,"ipv4":{"mode":"none"},"ipv6":{"mode":"none"},
    "openvpn":{"remotes":[{"host":"vpn.example","port":1194,"proto":"udp"}],
      "caPem":"-----BEGIN CERTIFICATE-----\nTUFERS1VUCBDQQ==\n-----END CERTIFICATE-----\n",
      "certPem":"-----BEGIN CERTIFICATE-----\nTUFERS1VUCBDTElFTlQ=\n-----END CERTIFICATE-----\n",
      "keyPem":"-----BEGIN PRIVATE KEY-----\nzqmarkzqmarkkey=\n-----END PRIVATE KEY-----\n",
      "tlsCryptKeyPem":"-----BEGIN OpenVPN Static key V1-----\nzqmarkzqmarkzqma\n-----END OpenVPN Static key V1-----\n",
      "username":"anna","password":"zqmark-ovpn","routes":["203.0.113.128/26"]}},
  {"name":"ovpn1","zone":"lan","enabled":true,"ipv4":{"mode":"none"},"ipv6":{"mode":"none"},
    "openvpn":{"remotes":[{"host":"vpn2.example","port":1194,"proto":"udp"}],
      "caPem":"-----BEGIN CERTIFICATE-----\nTUFERS1VUCBDQQ==\n-----END CERTIFICATE-----\n",
      "tlsAuthKeyPem":"-----BEGIN OpenVPN Static key V1-----\nzqmarkzqmarkzqma\n-----END OpenVPN Static key V1-----\n","keyDirection":1,
      "routes":["203.0.113.192/26"]}},
  {"name":"wg0","zone":"lan","enabled":true,"ipv4":{"mode":"static","address":"203.0.113.1/25"},"ipv6":{"mode":"none"},
    "wireguard":{"privateKey":"zqmarkzqmarkzqmarkzqmarkzqmarkzqmarkzqmarkA=","listenPort":51820,
      "peers":[{"name":"branch","enabled":true,"publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","presharedKey":"zqmarkzqmarkzqmarkzqmarkzqmarkzqmarkzqmarkA=",
        "allowedIps":["203.0.113.2/32","192.0.2.128/25"],"endpoint":"vpn.example.net:51820","masquerade":true,
        "theirs":[{"network":"192.0.2.128/25","as":"198.51.100.128/25"}]}]}}],
 "wireless": {"country":"US","radios":[{"name":"wlp3s0","enabled":true,"band":"5g","channel":36,"width":80,"standard":"ax"}]},
 "aliases": [{"name":"feeds","type":"hosts","entries":["https://zqmarkuser:zqmarkpass@feeds.example.net/zqmarkpath/list.txt?apikey=zqmarkkey#zqmarkfrag","192.0.2.77"]}],
 "nat": {"outbound":{"mode":"automatic"}},
 "services": {"dns":{"enabled":true,"domain":"lan","upstreams":["192.0.2.53"]},
   "proxy":{"enabled":true,
     "access":[{"id":"office","enabled":true,"zone":"wan","ports":["https"],"source":{"addresses":["203.0.113.0/24"]},"action":"accept","description":"Office access"}],
     "pools":[{"id":"web","upstreams":[{"address":"192.0.2.20:8080"}]}],
     "sites":[{"id":"shop","enabled":true,"hosts":["shop.example.com"],"pool":"web"}]}},
 "blocking": {"enabled":true,"mode":"nxdomain","lists":[{"name":"ads","enabled":true,"url":"https://zqmarkuser:zqmarkblockpass@lists.example.net/zqmarkblockpath/hosts?token=zqmarkblock#zqmarkblockfrag","format":"hosts"}],
   "enforce":{"redirectDns":true,"blockDot":true}},
 "crons": [
  {"id":"run","enabled":true,"schedule":"@daily","kind":"command","command":"/usr/bin/zqmark-cmd","args":["--token=zqmark-arg"]},
  {"id":"save","enabled":true,"schedule":"@daily","kind":"backup","passphrase":"zqmark-cronpass"}],
 "backup": {"remote":{"enabled":true,"endpoint":"https://s3.example.net","bucket":"router-backups","keyId":"zqmark-keyid","secret":"zqmark-secret","passphrase":"zqmark-backuppass"}},
 "notifications": {"enabled":true,"report":{"enabled":true},
   "email":{"enabled":true,"server":"mail.example.net:465","security":"tls","username":"router","password":"zqmark-mail","from":"router@example.com","to":["ops@example.com"]},
   "webhook":{"enabled":true,"format":"json","url":"https://hooks.example.net/services/zqmarkhook","token":"zqmark-hook"}},
 "dnsProviders": [{"id":"cf","kind":"cloudflare","settings":{"token":"zqmark-cftoken","zoneToken":"zqmark-cfzone"}}]
}`

// secretsConfig is secretsJSON with the secrets that have to be real: a CA
// account's key and an uploaded certificate's. The stretches of their text it
// returns are what the leak check looks for in place of a marker.
func secretsConfig(t *testing.T) (*model.Config, []string) {
	t.Helper()
	var cfg model.Config
	dec := json.NewDecoder(strings.NewReader(secretsJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	_, accountKey, f1 := keyPair(t)
	cert, certKey, f2 := keyPair(t)
	cfg.ACME.Accounts = []model.ACMEAccount{{ID: "ca", Directory: "https://acme.example.net/dir", Email: "ops@example.com",
		PrivateKey: accountKey, EABKeyID: marker + "-eabid", EABHMAC: marker + "-eabhmac"}}
	cfg.Certificates = []model.Certificate{
		{ID: "web", Enabled: true, Source: model.SourceUploaded, CertPEM: cert, KeyPEM: certKey},
		{ID: "site", Enabled: true, Source: model.SourceACME, Names: []string{"shop.example.com"}, Account: "ca",
			Challenge: model.ChallengeDNS, Provider: "cf"},
	}
	cfg.Services.Proxy.Sites[0].Certificate = "web"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the configuration with secrets is not valid: %v", err)
	}
	return &cfg, []string{f1, f2}
}

// keyPair is a self-signed certificate and its key, with a stretch of the
// key's text that is its own.
func keyPair(t *testing.T) (certPEM, keyPEM, fragment string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shop.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"shop.example.com"}}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	return certPEM, keyPEM, strings.Split(keyPEM, "\n")[1][12:44]
}

// secretPaths lists the paths of a type that hold a secret or a URL, in the
// form plant writes them: a string, a list of strings or bytes named like a
// secret or a URL, and every map.
func secretPaths(t reflect.Type, path string, seen []reflect.Type) []string {
	if slices.Contains(seen, t) {
		return nil
	}
	seen = append(seen, t)
	name := fieldName(path)
	switch t.Kind() {
	case reflect.Pointer:
		return secretPaths(t.Elem(), path, seen)
	case reflect.Map:
		return []string{path}
	case reflect.Slice, reflect.Array:
		if k := t.Elem().Kind(); k == reflect.String || k == reflect.Uint8 {
			if secretNamed(name) || urlNamed(name) {
				return []string{path}
			}
			return nil
		}
		return secretPaths(t.Elem(), path+"[]", seen)
	case reflect.Struct:
		var out []string
		for i := range t.NumField() {
			if f := t.Field(i); walked(f) {
				out = append(out, secretPaths(f.Type, path+"."+f.Name, seen)...)
			}
		}
		return out
	case reflect.String:
		if secretNamed(name) || urlNamed(name) {
			return []string{path}
		}
	}
	return nil
}

// held records the paths of v that hold a marker or a stretch of a generated
// key.
func held(t *testing.T, v reflect.Value, path string, fragments []string, out map[string]bool) {
	t.Helper()
	marked := func(s string) bool {
		return strings.Contains(s, marker) || slices.ContainsFunc(fragments, func(f string) bool { return strings.Contains(s, f) })
	}
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			held(t, v.Elem(), path, fragments, out)
		}
	case reflect.Map:
		if v.Type().Elem().Kind() != reflect.String {
			t.Errorf("the map at %s holds %s, which this check cannot read", path, v.Type().Elem())
			return
		}
		for _, k := range v.MapKeys() {
			if marked(v.MapIndex(k).String()) {
				out[path] = true
			}
		}
	case reflect.Slice, reflect.Array:
		switch v.Type().Elem().Kind() {
		case reflect.String:
			for i := range v.Len() {
				if marked(v.Index(i).String()) {
					out[path] = true
				}
			}
		case reflect.Uint8:
			text := make([]byte, v.Len())
			for i := range text {
				text[i] = byte(v.Index(i).Uint())
			}
			if marked(string(text)) {
				out[path] = true
			}
		default:
			for i := range v.Len() {
				held(t, v.Index(i), path+"[]", fragments, out)
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Type().Field(i); walked(f) {
				held(t, v.Field(i), path+"."+f.Name, fragments, out)
			}
		}
	case reflect.String:
		if marked(v.String()) {
			out[path] = true
		}
	}
}

// secretNotPlanted are the paths that look like a secret and are none.
var secretNotPlanted = map[string]string{
	".Interfaces[].IPv6.Token":                  "the host part of an IPv6 address, which the address itself shows",
	".Interfaces[].WireGuard.PublicKey":         "a public key, which the peer on the other end is given",
	".Interfaces[].WireGuard.Peers[].PublicKey": "a public key, which the peer on the other end is given",
	".Interfaces[].Bond.TransmitHashPolicy":     "the name of a bonding mode",
	".Certificates[].KeyType":                   "the kind of key a certificate asks for, such as ec256",
}

// A field added to the model that is named like a secret or a URL, and any
// new map, fails here until the system rules' fixture has a marker in it, so
// a rule that came to print it would be caught.
func TestEverySecretShapedFieldOfTheModelHasAMarkerInTheSystemFixture(t *testing.T) {
	paths := secretPaths(reflect.TypeFor[model.Config](), "", nil)
	if len(paths) < 30 {
		t.Fatalf("%d secret-shaped paths; the walk is broken", len(paths))
	}
	cfg, fragments := secretsConfig(t)
	got := map[string]bool{}
	held(t, reflect.ValueOf(cfg).Elem(), "", fragments, got)
	for _, p := range paths {
		if _, skip := secretNotPlanted[p]; !skip && !got[p] {
			t.Errorf("%s has no marker in the fixture: plant one in secretsJSON or secretsConfig, or say in secretNotPlanted why it is no secret", p)
		}
	}
	for p, why := range secretNotPlanted {
		if !slices.Contains(paths, p) {
			t.Errorf("%s (%s) is not a secret-shaped path any more", p, why)
		}
	}
}

// A secret's name is found anywhere in a field name, not only at its end.
func TestASecretIsNamedAnywhereInAFieldName(t *testing.T) {
	for _, name := range []string{"APIKey", "SecretKey", "AccessKey", "SigningKey", "PasswordHash", "Credentials", "PSK", "KeyPEM", "EABHMAC"} {
		if !secretNamed(name) {
			t.Errorf("%s is not taken for a secret", name)
		}
	}
	for _, name := range []string{"Name", "Zone", "Description", "Endpoint", "Enabled"} {
		if secretNamed(name) {
			t.Errorf("%s is taken for a secret", name)
		}
	}
	if !urlNamed("GeoIPv4URL") || !urlNamed("FeedURLs") || urlNamed("Curl") || urlNamed("URLPath") {
		t.Error("URL names are not told apart")
	}
}

// The planted markers are found by the check: one that leaks fails it.
func TestTheMarkerCheckSeesAMarker(t *testing.T) {
	if got := leaks(`{"entries":["https://zqmarkuser:zqmarkpass@feeds.example.net/x"]}`); len(got) != 2 {
		t.Errorf("leaks = %v", got)
	}
	if got := leaks(`{"entries":["https://feeds.example.net"]}`); len(got) != 0 {
		t.Errorf("leaks = %v", got)
	}
	if got := leaks("a stretch of a key: abcdef", "stretch of a key"); len(got) != 1 {
		t.Errorf("leaks = %v", got)
	}
}

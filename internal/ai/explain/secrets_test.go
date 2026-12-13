package explain

import (
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/propose"
	"ostiole/internal/model"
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
	KindRule: func(t *testing.T) outgoing { return itemOutgoing(t, KindRule, "feed-in", `"alias":"feeds"`) },
	KindAlias: func(t *testing.T) outgoing {
		return itemOutgoing(t, KindAlias, "feeds", `"listsFrom":["feeds.example.net"]`)
	},
}

func itemOutgoing(t *testing.T, kind Kind, target, want string) outgoing {
	t.Helper()
	cfg, devs, planted := plantedConfig(t)
	if planted < 25 {
		t.Fatalf("planted %d markers; the walk is broken", planted)
	}
	ctx, _, _ := propose.Context(cfg, devs)
	s, ok := Item(kind, propose.View(cfg, devs), target)
	if !ok {
		t.Fatalf("%s %s: not found", kind, target)
	}
	system, user := Prompt(kind, ctx, s.Text, endpoint.ModePrompt)
	return outgoing{text: system + user, fragments: plantedAddresses, want: []string{want, "feeds.example.net", "tablet"}}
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

// secretNotPlanted are the paths that look like a secret and are none.
var secretNotPlanted = map[string]string{
	".Interfaces[].IPv6.Token":                  "the host part of an IPv6 address, which the address itself shows",
	".Interfaces[].WireGuard.PublicKey":         "a public key, which the peer on the other end is given",
	".Interfaces[].WireGuard.Peers[].PublicKey": "a public key, which the peer on the other end is given",
	".Interfaces[].Bond.TransmitHashPolicy":     "the name of a bonding mode",
	".Certificates[].KeyType":                   "the kind of key a certificate asks for, such as ec256",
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

package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// older writes cfg as the oldest version Migrate reads would have: the
// reverse of every step, which a new step adds to. Steps 15, 17 and 18 have
// none: dropped destination zones, stripped IPv6 zones and broken interface
// parent loops have nothing to come back to.
func older(t *testing.T, cfg *Config) []byte {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	doc["version"] = oldestMigrated
	// 17 turned a zone's antiLockout from a bool into a block. The sources
	// have no place in the old shape.
	if zones, ok := doc["zones"].([]any); ok {
		for _, item := range zones {
			zone := item.(map[string]any)
			if block, ok := zone["antiLockout"].(map[string]any); ok {
				if block["enabled"] == true {
					zone["antiLockout"] = true
				} else {
					delete(zone, "antiLockout")
				}
			}
		}
	}
	// 16 dropped the proxy's routes, which access lines named.
	if proxy := object(doc, "services", "proxy"); proxy != nil {
		proxy["routes"] = []any{map[string]any{"id": "imap", "enabled": true, "protocol": "tcp", "port": json.Number("993"),
			"upstreams": []any{map[string]any{"address": "192.168.1.30:993"}}}}
		access, _ := proxy["access"].([]any)
		for _, item := range access {
			item.(map[string]any)["routes"] = []any{"imap"}
		}
		proxy["access"] = append(access, map[string]any{"id": "mail", "enabled": true, "zone": "wan",
			"routes": []any{"imap"}, "source": map[string]any{}, "action": "accept"})
	}
	// 14 split the exempt alias in two; the one there was matched clients.
	// An alias's one URL was a field of its own, beside a selection.
	if enforce := object(doc, "blocking", "enforce"); enforce != nil {
		if name, ok := enforce["exemptClients"]; ok {
			enforce["exemptAlias"] = name
			delete(enforce, "exemptClients")
		}
	}
	if aliases, ok := doc["aliases"].([]any); ok {
		for _, item := range aliases {
			alias := item.(map[string]any)
			entries, _ := alias["entries"].([]any)
			kept := []any{}
			for _, e := range entries {
				if s, _ := e.(string); IsURLEntry(s) {
					alias["url"] = s
					alias["select"] = []any{"region=us-east-1"}
				} else {
					kept = append(kept, e)
				}
			}
			alias["entries"] = kept
		}
	}
	// 13 put every log's days in memory under logging; each log had its own.
	if logging := object(doc, "system", "logging"); logging != nil {
		if days, ok := logging["days"]; ok {
			delete(logging, "days")
			for _, keys := range [][]string{
				{"system", "management", "firewallLog"}, {"services", "dns", "queryLog"},
				{"services", "proxy", "events"}, {"services", "proxy", "requests"},
				{"traffic", "destinations"}, {"services", "dhcp", "log"}, {"wireless", "log"},
				{"vpn", "wireguardLog"}, {"vpn", "tailscaleLog"},
			} {
				if l := object(doc, keys...); l != nil {
					l["days"] = days
				}
			}
		}
	}
	// 12 dropped four exclusion sets, which a profile could load.
	if proxy := object(doc, "services", "proxy"); proxy != nil {
		profiles, _ := proxy["wafProfiles"].([]any)
		for _, p := range profiles {
			profile := p.(map[string]any)
			apps, _ := profile["applications"].([]any)
			profile["applications"] = append(apps, "drupal")
		}
	}
	// 11 dropped a backup cron's directory, which every one had to name.
	if crons, ok := doc["crons"].([]any); ok {
		for _, c := range crons {
			if cron := c.(map[string]any); cron["kind"] == string(CronBackup) {
				cron["directory"] = "/var/backups/ostiole"
			}
		}
	}
	// 10 made the query log's hours its days.
	if q := object(doc, "services", "dns", "queryLog"); q != nil {
		if days, ok := q["days"].(json.Number); ok {
			n, _ := days.Int64()
			q["hours"] = n * 24
			delete(q, "days")
		}
	}
	// 9 turned the proxy's zones into its access list. Only the lines 8
	// could write go back: each opening HTTP, HTTPS and every route.
	if proxy := object(doc, "services", "proxy"); proxy != nil {
		if access, ok := proxy["access"].([]any); ok {
			zones := []any{}
			for _, a := range access {
				zones = append(zones, a.(map[string]any)["zone"])
			}
			proxy["zones"] = zones
			delete(proxy, "access")
		}
	}
	// 8 moved the DNS providers out of "acme".
	if providers, ok := doc["dnsProviders"]; ok {
		acme := object(doc, "acme")
		if acme == nil {
			acme = map[string]any{}
			doc["acme"] = acme
		}
		acme["providers"] = providers
		delete(doc, "dnsProviders")
	}
	// 7 renamed the DNS resolver "validate" to "recursive".
	if dns := object(doc, "services", "dns"); dns != nil && dns["resolver"] == string(ResolverRecursive) {
		dns["resolver"] = "validate"
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A file an older release wrote reads as the same configuration saved
// today, and validates.
func TestParseConfigBringsAnOlderFileUpToDate(t *testing.T) {
	t.Parallel()
	want := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", Services: true})
	want.Services.DNS.Resolver = ResolverRecursive
	want.DNSProviders = []DNSProvider{{ID: "cf", Kind: "cloudflare", Settings: map[string]string{"token": "t"}}}
	want.System.Management.WebPort = 8443
	want.Services.Proxy = workingProxy()
	want.Services.DNS.QueryLog = QueryLog{Enabled: true, Entries: 5000}
	want.System.Logging.Days = 30
	want.Crons = []Cron{{ID: "nightly", Enabled: true, Schedule: "@daily", Kind: CronBackup, Keep: 3}}
	want.Aliases = append(want.Aliases, Alias{Name: "resolver_exempt", Type: AliasHosts, Entries: []string{"192.168.1.9"}},
		Alias{Name: "drop", Type: AliasHosts, Entries: []string{"198.51.100.7", "https://lists.example.net/drop.txt"}, RefreshHours: 12})
	want.Blocking.Enforce.ExemptClients = "resolver_exempt"
	got, err := ParseConfig(older(t, want))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("migrated = %+v %+v\nwant %+v %+v", got.Services.DNS, got.System.Logging, want.Services.DNS, want.System.Logging)
	}
	if err := got.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}
}

// Nothing it cannot bring up is touched, so the decoder and Validate still
// say what is wrong with it.
func TestMigrateLeavesWhatItCannotBringUp(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		`{"version":` + strconv.Itoa(SchemaVersion) + `,"services":{"dns":{"resolver":"validate"}}}`,
		`{"version":5,"services":{"dns":{"resolver":"validate"}}}`,
		`{"version":` + strconv.Itoa(SchemaVersion+1) + `}`,
		`{"version":"6"}`,
		`{"version":6,`,
		`null`,
		``,
	} {
		if got := Migrate([]byte(raw)); string(got) != raw {
			t.Errorf("Migrate(%s) = %s, want it unchanged", raw, got)
		}
	}
}

// The document goes through a map on the way, which must not round a large
// number or drop a field this version does not know: the API refuses
// those, and it can only refuse what it sees.
func TestMigrateKeepsNumbersAndUnknownFields(t *testing.T) {
	t.Parallel()
	raw := `{"version":6,"services":{"dns":{"cacheSize":9007199254740993,"resolver":"validate"}},"surplus":true}`
	got := string(Migrate([]byte(raw)))
	for _, want := range []string{`9007199254740993`, `"surplus":true`, `"resolver":"recursive"`, `"version":` + strconv.Itoa(SchemaVersion)} {
		if !strings.Contains(got, want) {
			t.Errorf("Migrate = %s, want %s in it", got, want)
		}
	}
}

// The DNS providers leave "acme" and the accounts stay in it.
func TestMigrateMovesTheDNSProviders(t *testing.T) {
	t.Parallel()
	raw := `{"version":7,"acme":{"accounts":[{"id":"le"}],"providers":[{"id":"cf","kind":"cloudflare"}]}}`
	var got map[string]any
	if err := json.Unmarshal(Migrate([]byte(raw)), &got); err != nil {
		t.Fatal(err)
	}
	acme, _ := got["acme"].(map[string]any)
	if _, left := acme["providers"]; left || acme["accounts"] == nil {
		t.Errorf("acme = %v, want the accounts and no providers", acme)
	}
	if providers, _ := got["dnsProviders"].([]any); len(providers) != 1 {
		t.Errorf("dnsProviders = %v, want the one provider", got["dnsProviders"])
	}
}

// Every bump needs its step, or a router that updates past it keeps a file
// the new binary refuses.
func TestEveryVersionHasAStep(t *testing.T) {
	t.Parallel()
	for v := oldestMigrated; v < SchemaVersion; v++ {
		if migrations[v] == nil {
			t.Errorf("no step from version %d to %d: add one to migrations", v, v+1)
		}
	}
}

// Each zone the proxy was open on becomes one line opening both listeners
// from anywhere; the routes it opened as well went in version 16. A zone
// written twice is one line.
func TestMigrateTurnsProxyZonesIntoAccess(t *testing.T) {
	t.Parallel()
	raw := `{"version":8,"services":{"proxy":{"enabled":true,"zones":["wan","lan","wan"],` +
		`"routes":[{"id":"imap"},{"id":"dns"}]}}}`
	cfg, err := ParseConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Services.Proxy
	want := []ProxyAccess{
		{ID: "wan", Enabled: true, Zone: "wan", Action: ActionAccept, Ports: []string{ProxyPortHTTP, ProxyPortHTTPS}},
		{ID: "lan", Enabled: true, Zone: "lan", Action: ActionAccept, Ports: []string{ProxyPortHTTP, ProxyPortHTTPS}},
	}
	if !reflect.DeepEqual(p.Access, want) {
		t.Errorf("access = %+v\nwant %+v", p.Access, want)
	}
	// A proxy open nowhere stays open nowhere.
	cfg, err = ParseConfig([]byte(`{"version":8,"services":{"proxy":{"enabled":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Services.Proxy.Access != nil {
		t.Errorf("access = %+v, want none", cfg.Services.Proxy.Access)
	}
}

// Hours become days rounded up, so the log keeps at least what it did: a
// week of hours is a week, and a day and an hour is two days. Since 13
// those days are every log's in memory, under logging, and none or a week
// writes nothing there.
func TestMigrateTurnsQueryLogHoursIntoDays(t *testing.T) {
	t.Parallel()
	for hours, want := range map[string]int{`168`: 7, `25`: 2, `1`: 1, `0`: 7, `"x"`: 7} {
		raw := `{"version":9,"services":{"dns":{"queryLog":{"enabled":true,"hours":` + hours + `}}}}`
		cfg, err := ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", hours, err)
		}
		if got := cfg.System.Logging.MemoryDays(); got != want || !cfg.Services.DNS.QueryLog.Enabled {
			t.Errorf("%s hours = %d days in memory, query log %+v; want %d days", hours, got, cfg.Services.DNS.QueryLog, want)
		}
	}
	got := string(Migrate([]byte(`{"version":9,"services":{"dns":{"queryLog":{"hours":24}}}}`)))
	if strings.Contains(got, "hours") || strings.Count(got, `"days"`) != 1 || !strings.Contains(got, `"logging":{"days":1}`) {
		t.Errorf("Migrate = %s, want one day under logging and nothing on the query log", got)
	}
}

// A backup cron keeps everything but where it wrote, and a strict decode
// of the result finds nothing it does not know.
func TestMigrateDropsTheBackupDirectory(t *testing.T) {
	t.Parallel()
	raw := `{"version":10,"crons":[{"id":"nightly","enabled":true,"schedule":"@daily","kind":"backup",` +
		`"directory":"/srv/backups","keep":3,"withUsers":true}]}`
	dec := json.NewDecoder(bytes.NewReader(Migrate([]byte(raw))))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	want := []Cron{{ID: "nightly", Enabled: true, Schedule: "@daily", Kind: CronBackup, Keep: 3, WithUsers: true}}
	if !reflect.DeepEqual(cfg.Crons, want) {
		t.Errorf("crons = %+v, want %+v", cfg.Crons, want)
	}
}

// A profile loses the exclusion sets that were dropped and keeps the rest,
// in order; one left with none loads none.
func TestMigrateDropsTheRetiredExclusionSets(t *testing.T) {
	t.Parallel()
	raw := `{"version":11,"services":{"proxy":{"wafProfiles":[` +
		`{"id":"a","applications":["drupal","wordpress","phpmyadmin","nextcloud"]},` +
		`{"id":"b","applications":["cpanel","dokuwiki"]},{"id":"c"}]}}}`
	cfg, err := ParseConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	want := []WAFProfile{{ID: "a", Applications: []string{"wordpress", "nextcloud"}}, {ID: "b"}, {ID: "c"}}
	if !reflect.DeepEqual(cfg.Services.Proxy.Profiles, want) {
		t.Errorf("profiles = %+v, want %+v", cfg.Services.Proxy.Profiles, want)
	}
	if got := string(Migrate([]byte(raw))); strings.Contains(got, `"applications":null`) || strings.Contains(got, `"applications":[]`) {
		t.Errorf("an emptied list was left behind: %s", got)
	}
}

// Every log's days in memory become one under logging, the largest any log
// had; a log keeps nothing of its own. None, or none above a week, writes
// nothing: zero keeps the week.
func TestMigrateGathersTheLogDays(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{`{"version":12,"system":{"logging":{"level":"info"},"management":{"firewallLog":{"entries":1000,"days":3}}},` +
			`"services":{"dns":{"queryLog":{"enabled":true,"days":30}},"proxy":{"requests":{"days":"x"}}},` +
			`"vpn":{"tailscaleLog":{"days":14}}}`, 30},
		{`{"version":12,"services":{"dns":{"queryLog":{"enabled":true}}},"wireless":{"log":{"entries":20}}}`, 0},
		{`{"version":12,"services":{"proxy":{"events":{"days":2}}},"traffic":{"destinations":{"days":7}}}`, 0},
	} {
		got := Migrate([]byte(tc.raw))
		dec := json.NewDecoder(bytes.NewReader(got))
		dec.DisallowUnknownFields()
		var cfg Config
		if err := dec.Decode(&cfg); err != nil {
			t.Errorf("%s: %v", got, err)
			continue
		}
		if cfg.System.Logging.Days != tc.want {
			t.Errorf("%s: days = %d, want %d", got, cfg.System.Logging.Days, tc.want)
		}
		if tc.want == 0 && strings.Contains(string(got), `"logging"`) {
			t.Errorf("%s: nothing to write, but logging was", got)
		}
	}
	cfg, err := ParseConfig([]byte(`{"version":12,"system":{"logging":{"level":"info"},` +
		`"management":{"firewallLog":{"entries":1000,"days":3}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.System.Logging != (Logging{Level: LogInfo, Days: 3}) ||
		cfg.System.Management.FirewallLog != (FirewallLog{Entries: 1000}) {
		t.Errorf("logging %+v, firewall log %+v; want the level kept beside 3 days and the entries kept",
			cfg.System.Logging, cfg.System.Management.FirewallLog)
	}
}

// The one exempt alias there was matched clients, so it becomes the clients
// one, and a strict decode of the result finds nothing it does not know.
func TestMigrateRenamesTheExemptAlias(t *testing.T) {
	t.Parallel()
	raw := `{"version":13,"blocking":{"enforce":{"blockDot":true,"exemptAlias":"resolver_exempt"}}}`
	dec := json.NewDecoder(bytes.NewReader(Migrate([]byte(raw))))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	want := DNSEnforce{BlockDoT: true, ExemptClients: "resolver_exempt"}
	if !reflect.DeepEqual(cfg.Blocking.Enforce, want) {
		t.Errorf("enforce = %+v, want %+v", cfg.Blocking.Enforce, want)
	}
}

// An alias's URL becomes its last entry and a selection goes, so a strict
// decode of the result finds nothing it does not know.
func TestMigrateMovesAliasURLsIntoEntries(t *testing.T) {
	t.Parallel()
	raw := `{"version":13,"aliases":[
		{"name":"drop","type":"hosts","entries":["192.0.2.1"],"url":"https://lists.example.net/drop.txt","refreshHours":12},
		{"name":"cloud","type":"hosts","entries":null,"url":"https://lists.example.net/ranges.json","select":["region=us-east-1"]},
		{"name":"feed","type":"hosts","url":"https://lists.example.net/feed.txt"},
		{"name":"office","type":"hosts","entries":["198.51.100.0/24"],"url":""},
		{"name":"games","type":"ports","entries":["27015"],"url":"https://lists.example.net/ports.txt"}]}`
	dec := json.NewDecoder(bytes.NewReader(Migrate([]byte(raw))))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	want := []Alias{
		{Name: "drop", Type: AliasHosts, Entries: []string{"192.0.2.1", "https://lists.example.net/drop.txt"}, RefreshHours: 12},
		{Name: "cloud", Type: AliasHosts, Entries: []string{"https://lists.example.net/ranges.json"}},
		{Name: "feed", Type: AliasHosts, Entries: []string{"https://lists.example.net/feed.txt"}},
		{Name: "office", Type: AliasHosts, Entries: []string{"198.51.100.0/24"}},
		{Name: "games", Type: AliasPorts, Entries: []string{"27015", "https://lists.example.net/ports.txt"}},
	}
	if !reflect.DeepEqual(cfg.Aliases, want) {
		t.Errorf("aliases = %+v\nwant %+v", cfg.Aliases, want)
	}
}

// A destination zone that sits beside destination addresses, an alias, a
// peer or self goes and the destination stays; beside self the rule is
// disabled too, since it matched nothing. One alone, or with ports, is a
// zone destination already, and a rule without a zone is not touched.
func TestMigrateDropsADestinationZoneBesideADestination(t *testing.T) {
	t.Parallel()
	raw := `{"version":14,"rules":[
		{"id":"addresses","enabled":true,"zone":"lan","destZone":"wan","action":"accept","protocol":"tcp",
			"destination":{"addresses":["203.0.113.0/24"],"ports":["443"],"notAddresses":true}},
		{"id":"alias","enabled":true,"zone":"lan","destZone":"wan","action":"accept","protocol":"any","destination":{"alias":"office"}},
		{"id":"peer","enabled":true,"zone":"lan","destZone":"wan","action":"accept","protocol":"any","destination":{"peer":"wg0/laptop"}},
		{"id":"self","enabled":true,"zone":"lan","destZone":"wan","action":"drop","protocol":"any","destination":{"self":true}},
		{"id":"plain","enabled":true,"zone":"lan","destZone":"guest","action":"accept","protocol":"any","destination":{}},
		{"id":"smtp","enabled":true,"zone":"lan","destZone":"wan","action":"reject","protocol":"tcp","destination":{"ports":["25"]}},
		{"id":"office","enabled":true,"zone":"lan","action":"accept","protocol":"any","destination":{"addresses":["198.51.100.0/24"]}}]}`
	dec := json.NewDecoder(bytes.NewReader(Migrate([]byte(raw))))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	want := []Rule{
		{ID: "addresses", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolTCP,
			Destination: Endpoint{Addresses: []string{"203.0.113.0/24"}, Ports: []string{"443"}, NotAddresses: true}},
		{ID: "alias", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolAny, Destination: Endpoint{Alias: "office"}},
		{ID: "peer", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolAny, Destination: Endpoint{Peer: "wg0/laptop"}},
		{ID: "self", Enabled: false, Zone: "lan", Action: ActionDrop, Protocol: ProtocolAny, Destination: Endpoint{Self: true}},
		{ID: "plain", Enabled: true, Zone: "lan", DestZone: "guest", Action: ActionAccept, Protocol: ProtocolAny},
		{ID: "smtp", Enabled: true, Zone: "lan", DestZone: "wan", Action: ActionReject, Protocol: ProtocolTCP,
			Destination: Endpoint{Ports: []string{"25"}}},
		{ID: "office", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolAny,
			Destination: Endpoint{Addresses: []string{"198.51.100.0/24"}}},
	}
	if !reflect.DeepEqual(cfg.Rules, want) {
		t.Errorf("rules = %+v\nwant %+v", cfg.Rules, want)
	}
}

// The routes go, and each access line's names of them; a line that named
// only routes goes with them.
func TestMigrateDropsTheProxyRoutes(t *testing.T) {
	t.Parallel()
	raw := `{"version":15,"services":{"proxy":{"enabled":true,
		"routes":[{"id":"imap","enabled":true,"protocol":"tcp","port":993,"upstreams":[{"address":"192.168.1.30:993"}]}],
		"access":[
			{"id":"web","enabled":true,"zone":"wan","ports":["https"],"routes":["imap"],"source":{},"action":"accept"},
			{"id":"mail","enabled":true,"zone":"wan","routes":["imap"],"source":{},"action":"accept"},
			{"id":"plain","enabled":true,"zone":"lan","ports":["http"],"source":{},"action":"accept"}]}}}`
	dec := json.NewDecoder(bytes.NewReader(Migrate([]byte(raw))))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	want := []ProxyAccess{
		{ID: "web", Enabled: true, Zone: "wan", Ports: []string{ProxyPortHTTPS}, Action: ActionAccept},
		{ID: "plain", Enabled: true, Zone: "lan", Ports: []string{ProxyPortHTTP}, Action: ActionAccept},
	}
	if !reflect.DeepEqual(cfg.Services.Proxy.Access, want) {
		t.Errorf("access = %+v\nwant %+v", cfg.Services.Proxy.Access, want)
	}
	only := `{"version":15,"services":{"proxy":{"access":[{"id":"mail","enabled":true,"zone":"wan","routes":["imap"],"source":{},"action":"accept"}]}}}`
	if got := string(Migrate([]byte(only))); strings.Contains(got, `"access"`) {
		t.Errorf("an emptied access list was left behind: %s", got)
	}
}

// Each zone's bool becomes a block: on is on for any address, off is no
// key. A zone with no key stays without one.
func TestMigrateTurnsAntiLockoutIntoABlock(t *testing.T) {
	t.Parallel()
	raw := `{"version":16,"zones":[
		{"name":"lan","antiLockout":true},
		{"name":"guest","antiLockout":false},
		{"name":"wan","external":true}]}`
	got := Migrate([]byte(raw))
	dec := json.NewDecoder(bytes.NewReader(got))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	want := []Zone{
		{Name: "lan", AntiLockout: AntiLockout{Enabled: true}},
		{Name: "guest"},
		{Name: "wan", External: true},
	}
	if !reflect.DeepEqual(cfg.Zones, want) {
		t.Errorf("zones = %+v\nwant %+v", cfg.Zones, want)
	}
	if strings.Contains(string(got), `"antiLockout":false`) || strings.Count(string(got), `"antiLockout"`) != 1 {
		t.Errorf("Migrate = %s, want the one block and no key for the zones without", got)
	}
}

// A value that was never a bool is not read as off: the decoder refuses it
// as it refuses any malformed field.
func TestMigrateLeavesAWrongAntiLockoutForTheDecoder(t *testing.T) {
	t.Parallel()
	raw := `{"version":16,"zones":[{"name":"lan","antiLockout":"yes"}]}`
	if got := string(Migrate([]byte(raw))); !strings.Contains(got, `"antiLockout":"yes"`) {
		t.Errorf("Migrate = %s, want the value left alone", got)
	}
	if _, err := ParseConfig([]byte(raw)); err == nil {
		t.Error("a string antiLockout decoded")
	}
}

// The block round-trips: a zone with sources is written and read as it was.
func TestAntiLockoutBlockKeepsItsSources(t *testing.T) {
	t.Parallel()
	var cfg Config
	raw := `{"version":17,"zones":[{"name":"wan","antiLockout":{"enabled":true,"sources":["198.51.100.0/24","2001:db8::1"]}},{"name":"lan"}]}`
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	want := AntiLockout{Enabled: true, Sources: []string{"198.51.100.0/24", "2001:db8::1"}}
	if !reflect.DeepEqual(cfg.Zones[0].AntiLockout, want) {
		t.Errorf("antiLockout = %+v, want %+v", cfg.Zones[0].AntiLockout, want)
	}
	out, err := json.Marshal(cfg.Zones)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(out), "antiLockout") != 1 {
		t.Errorf("zones = %s, want a block on the first zone only", out)
	}
}

// A second pass over what the step wrote, and a pass over a file that is
// already at the current version, change nothing: the same bytes, and the
// same configuration.
func TestMigrateIsIdempotent(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"a version 16 file": `{"version":16,"zones":[
			{"name":"lan","antiLockout":true},
			{"name":"guest","antiLockout":false},
			{"name":"wan","external":true}]}`,
		"a version 16 file that already holds a block": `{"version":16,"zones":[{"name":"wan","antiLockout":{"enabled":true,"sources":["198.51.100.0/24"]}}]}`,
		"a version 17 file with zones": `{"version":17,"system":{"dnsServers":["fe80::1%eth0"]},` +
			`"rules":[{"id":"r1","source":{"addresses":["2001:db8::1%x"]}}],` +
			`"services":{"ntp":{"servers":[{"host":"fe80::1%a"},{"host":"fe80::1%b"}]}}}`,
		"a current version file": `{"version":` + strconv.Itoa(SchemaVersion) + `,"zones":[
			{"name":"lan","antiLockout":{"enabled":true}},
			{"name":"wan","external":true,"antiLockout":{"enabled":true,"sources":["198.51.100.0/24","2001:db8::1"]}}]}`,
	} {
		once := Migrate([]byte(raw))
		twice := Migrate(once)
		if !bytes.Equal(once, twice) {
			t.Errorf("%s: a second pass changed it:\n%s\n%s", name, once, twice)
		}
		a, err := ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, err := ParseConfig(twice)
		if err != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("%s: read as %+v and then %+v (%v)", name, a, b, err)
		}
		if a.Version != SchemaVersion {
			t.Errorf("%s: version = %d, want %d", name, a.Version, SchemaVersion)
		}
		var head struct {
			Version int `json:"version"`
		}
		if err := json.Unmarshal([]byte(raw), &head); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if head.Version == SchemaVersion && !bytes.Equal(once, []byte(raw)) {
			t.Errorf("%s: Migrate rewrote a file that needs no step:\n%s", name, once)
		}
	}
}

// A null is what a zone with no setting reads as, at either version: the
// step leaves it alone and the decoder takes it for the zero block.
func TestMigrateReadsANullAntiLockoutAsOff(t *testing.T) {
	t.Parallel()
	for _, version := range []int{16, SchemaVersion} {
		raw := `{"version":` + strconv.Itoa(version) + `,"zones":[{"name":"lan","antiLockout":null},{"name":"wan","antiLockout":true}]}`
		if version == SchemaVersion {
			raw = `{"version":` + strconv.Itoa(version) + `,"zones":[{"name":"lan","antiLockout":null},{"name":"wan","antiLockout":{"enabled":true}}]}`
		}
		cfg, err := ParseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("version %d: %v", version, err)
		}
		if len(cfg.Zones) != 2 || cfg.Zones[0].AntiLockout.Enabled || cfg.Zones[0].AntiLockout.Sources != nil || !cfg.Zones[1].AntiLockout.Enabled {
			t.Errorf("version %d: zones = %+v, want a null as off and the other as on", version, cfg.Zones)
		}
	}
	raw := `{"version":16,"zones":[{"name":"lan","antiLockout":null}]}`
	if got := string(Migrate([]byte(raw))); !strings.Contains(got, `"antiLockout":null`) {
		t.Errorf("Migrate = %s, want the null left alone", got)
	}
}

func TestMigrateDropsIPZonesAndValidates(t *testing.T) {
	t.Parallel()
	src := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0", Services: true})
	src.Version = 17
	src.System.DNSServers = []string{"fe80::1%eth0"}
	wan, _ := src.Interface("eth0")
	wan.IPv6 = IPv6{Mode: AddrStatic, Address: "2001:db8::2/64", Gateway: "fe80::1%eth0"}
	lan, _ := src.Interface("eth1")
	lan.IPv6 = IPv6{Mode: AddrStatic, Address: "2001:db8:1::1/64"}
	src.Interfaces = append(src.Interfaces, Interface{
		Name: "ovpn0", Zone: "wan", Enabled: true,
		IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
		OpenVPN: &OpenVPN{
			Remotes: []OpenVPNRemote{
				{Host: "fe80::1%eth0\n", Port: 1194, Proto: "udp"},
				{Host: "fe80::1% ", Port: 1194, Proto: "udp"},
				{Host: "2001:db8::7%\n", Port: 1194, Proto: "udp"},
			},
			CAPEM: testPEM("CERTIFICATE"),
		},
	})
	src.Aliases = append(src.Aliases, Alias{Name: "zoned_hosts", Type: AliasHosts, Entries: []string{" 2001:db8::1%x"}})
	src.Rules = append(src.Rules, Rule{
		ID: "zoned-src", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolAny,
		Source: Endpoint{Addresses: []string{"2001:db8::1%x", "fe80::1%x/64"}},
	})
	src.NAT.PortForwards = []PortForward{{
		ID: "pf6", Enabled: true, Zone: "wan", Protocol: ProtocolTCP,
		Ports: []string{"8443"}, Target: "2001:db8:1::10%x",
	}}
	src.Services.DHCP.V6 = []DHCPv6Server{{
		Interface: "eth1", Enabled: true, Mode: RAStateless,
		DNS: []string{"2001:db8:1::53%x"},
	}}
	src.Services.DHCP.StaticLeases = []StaticLease{{
		MAC: "02:00:00:00:00:01", IPv6: "2001:db8:1::20%x",
	}}
	src.Services.DNS.Upstreams = []string{" fe80::1%eth0 ", "fe80::1%x\ny"}
	src.Services.DNS.TLSUpstreams = []TLSUpstream{{Address: "2001:db8::853%x", Hostname: "dns.example.com"}}
	src.Services.DNS.DomainOverrides = []DomainOverride{{
		Domain:  "corp.example.com",
		Servers: []string{"fe80::1%eth0#5353", "fe80::1%eth0 # 5353", "fe80::1%a b#5353"},
	}}
	src.Services.NTP.Servers = []NTPServer{{Host: "fe80::1%a"}, {Host: "fe80::1%b"}}
	src.ACME.Accounts = []ACMEAccount{{ID: "le", Directory: ACMEDirectoryLetsEncryptStaging, PrivateKey: accountKey()}}
	src.Certificates = []Certificate{{
		ID: "addr", Enabled: true, Source: SourceACME,
		Names: []string{"2001:db8::443%x"}, Account: "le",
		Challenge: ChallengeHTTP, Profile: ProfileShortlived,
	}}

	raw, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("migrated config failed Validate: %v", err)
	}

	rule := got.Rules[len(got.Rules)-1]
	if !slices.Equal(rule.Source.Addresses, []string{"2001:db8::1", "fe80::1"}) {
		t.Errorf("rule source = %v", rule.Source.Addresses)
	}
	alias, _ := got.Alias("zoned_hosts")
	if !slices.Equal(alias.Entries, []string{"2001:db8::1"}) {
		t.Errorf("alias entries = %v", alias.Entries)
	}
	if got.NAT.PortForwards[0].Target != "2001:db8:1::10" {
		t.Errorf("port forward target = %q", got.NAT.PortForwards[0].Target)
	}
	gotWAN, _ := got.Interface("eth0")
	if gotWAN.IPv6.Gateway != "fe80::1" {
		t.Errorf("ipv6 gateway = %q", gotWAN.IPv6.Gateway)
	}
	if !slices.Equal(got.Services.DHCP.V6[0].DNS, []string{"2001:db8:1::53"}) {
		t.Errorf("dhcp v6 dns = %v", got.Services.DHCP.V6[0].DNS)
	}
	if got.Services.DHCP.StaticLeases[0].IPv6 != "2001:db8:1::20" {
		t.Errorf("static lease ipv6 = %q", got.Services.DHCP.StaticLeases[0].IPv6)
	}
	if got.Services.DNS.TLSUpstreams[0].Address != "2001:db8::853" {
		t.Errorf("tls upstream = %q", got.Services.DNS.TLSUpstreams[0].Address)
	}
	if !slices.Equal(got.Certificates[0].Names, []string{"2001:db8::443"}) {
		t.Errorf("cert names = %v", got.Certificates[0].Names)
	}
	if !slices.Equal(got.Services.NTP.Servers, []NTPServer{{Host: "fe80::1"}}) {
		t.Errorf("ntp servers = %+v", got.Services.NTP.Servers)
	}
	if !slices.Equal(got.Services.DNS.Upstreams, []string{"fe80::1%eth0", "fe80::1"}) {
		t.Errorf("dns upstreams = %v", got.Services.DNS.Upstreams)
	}
	if !slices.Equal(got.System.DNSServers, []string{"fe80::1%eth0"}) {
		t.Errorf("system dnsServers = %v", got.System.DNSServers)
	}
	if !slices.Equal(got.Services.DNS.DomainOverrides[0].Servers, []string{"fe80::1%eth0#5353", "fe80::1%eth0 # 5353", "fe80::1#5353"}) {
		t.Errorf("domain override servers = %v", got.Services.DNS.DomainOverrides[0].Servers)
	}
	gotOVPN, _ := got.Interface("ovpn0")
	wantRemotes := []string{"fe80::1%eth0", "fe80::1", "2001:db8::7"}
	gotRemotes := make([]string, len(gotOVPN.OpenVPN.Remotes))
	for i, r := range gotOVPN.OpenVPN.Remotes {
		gotRemotes[i] = r.Host
	}
	if !slices.Equal(gotRemotes, wantRemotes) {
		t.Errorf("openvpn remote hosts = %v, want %v", gotRemotes, wantRemotes)
	}
}

func TestMigrateDropIPZonesIsIdempotent(t *testing.T) {
	t.Parallel()
	raw := `{"version":17,` +
		`"system":{"dnsServers":[" fe80::1%eth0 "],"keepRevisions":20},` +
		`"rules":[{"id":"r1","source":{"addresses":["2001:db8::1%x","fe80::1%x/64"]}}],` +
		`"services":{"dns":{"upstreams":[" fe80::1%eth0 ","fe80::1%x\ny"],` +
		`"domainOverrides":[{"domain":"corp.example.com","servers":["fe80::1%eth0#5353","fe80::1%eth0 # 5353","fe80::1%a b#5353"]}]},` +
		`"ntp":{"servers":[{"host":"fe80::1%a"},{"host":"fe80::1%b"}]}},` +
		`"interfaces":[{"name":"ovpn0","openvpn":{"remotes":[{"host":"fe80::1%eth0\n"},{"host":"fe80::1% "}]}}]}`
	decode := func() map[string]any {
		t.Helper()
		var doc map[string]any
		dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	once := decode()
	migrateDropIPZones(once)
	twice := decode()
	migrateDropIPZones(twice)
	migrateDropIPZones(twice)
	if !reflect.DeepEqual(once, twice) {
		t.Errorf("a second run of migrateDropIPZones changed the doc:\nonce:  %#v\ntwice: %#v", once, twice)
	}
}

func TestMigrateLeavesPassthroughSecretsAndNonAddressesAlone(t *testing.T) {
	t.Parallel()
	const (
		secretVal = "cafe::babe%2026!"
		wifiPass  = "fe80::1%123456"
	)
	raw := `{"version":17,` +
		`"services":{"dhcp":{"servers":[{"interface":"eth1","gateway":"2001:db8::1%x"}]},` +
		`"proxy":{"pools":[{"id":"web","upstreams":[{"address":"[fe80::1%x]:80"}]}]}},` +
		`"notifications":{"email":{"server":"fe80::1%x","password":"` + secretVal + `"},` +
		`"webhook":{"token":"` + secretVal + `"}},` +
		`"backup":{"remote":{"secret":"` + secretVal + `","keyId":"` + secretVal + `","passphrase":"` + secretVal + `"}},` +
		`"acme":{"accounts":[{"id":"le","eabKeyId":"` + secretVal + `","eabHmac":"` + secretVal + `"}]},` +
		`"interfaces":[` +
		`{"name":"ap0","wireless":{"passphrase":"` + wifiPass + `"}},` +
		`{"name":"wg0","wireguard":{"privateKey":"` + secretVal + `"}},` +
		`{"name":"ovpn0","openvpn":{"keyPem":"` + secretVal + `"}}],` +
		`"dnsProviders":[{"id":"p1","kind":"rfc2136","settings":{"nameserver":"fe80::1%x","custom":"2001:db8::1%x"}}],` +
		`"crons":[{"id":"c1","args":["fe80::1%x"]}],` +
		`"aliases":[{"name":"office","entries":["2001:db8::1"]}],` +
		`"system":{"keepRevisions":42}}`
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(Migrate([]byte(raw))))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	dhcpServers := object(doc, "services", "dhcp")["servers"].([]any)
	if got := dhcpServers[0].(map[string]any)["gateway"]; got != "2001:db8::1" {
		t.Errorf("dhcp server gateway = %v, want 2001:db8::1", got)
	}
	email := object(doc, "notifications", "email")
	if email["server"] != "fe80::1%x" {
		t.Errorf("email server = %v, want fe80::1%%x", email["server"])
	}
	remote := object(doc, "backup", "remote")
	account := object(doc, "acme")["accounts"].([]any)[0].(map[string]any)
	ifaces := doc["interfaces"].([]any)
	for _, tc := range []struct {
		name string
		got  any
		want string
	}{
		{"email password", email["password"], secretVal},
		{"webhook token", object(doc, "notifications", "webhook")["token"], secretVal},
		{"backup secret", remote["secret"], secretVal},
		{"backup keyId", remote["keyId"], secretVal},
		{"backup passphrase", remote["passphrase"], secretVal},
		{"acme eabKeyId", account["eabKeyId"], secretVal},
		{"acme eabHmac", account["eabHmac"], secretVal},
		{"wireless passphrase", ifaces[0].(map[string]any)["wireless"].(map[string]any)["passphrase"], wifiPass},
		{"wireguard privateKey", ifaces[1].(map[string]any)["wireguard"].(map[string]any)["privateKey"], secretVal},
		{"openvpn keyPem", ifaces[2].(map[string]any)["openvpn"].(map[string]any)["keyPem"], secretVal},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %v, want %q", tc.name, tc.got, tc.want)
		}
	}
	settings := doc["dnsProviders"].([]any)[0].(map[string]any)["settings"].(map[string]any)
	if settings["nameserver"] != "fe80::1%x" || settings["custom"] != "2001:db8::1%x" {
		t.Errorf("provider settings = %v", settings)
	}
	cronArgs := doc["crons"].([]any)[0].(map[string]any)["args"].([]any)
	if cronArgs[0] != "fe80::1%x" {
		t.Errorf("cron args[0] = %v, want fe80::1%%x", cronArgs[0])
	}
	proxyPools := object(doc, "services", "proxy")["pools"].([]any)
	proxyUpstreams := proxyPools[0].(map[string]any)["upstreams"].([]any)
	if got := proxyUpstreams[0].(map[string]any)["address"]; got != "[fe80::1%x]:80" {
		t.Errorf("proxy upstream address = %v, want [fe80::1%%x]:80", got)
	}
	if got := doc["aliases"].([]any)[0].(map[string]any)["name"]; got != "office" {
		t.Errorf("alias name = %v, want office", got)
	}
	if got := object(doc, "system")["keepRevisions"]; got != json.Number("42") {
		t.Errorf("keepRevisions = %#v, want json.Number(42)", got)
	}
}

func v18Config(t *testing.T, extra ...Interface) *Config {
	t.Helper()
	cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.Version = 18
	cfg.Gateways = nil
	cfg.Interfaces = append(cfg.Interfaces, extra...)
	return cfg
}

func migrateStrict(t *testing.T, raw []byte) *Config {
	t.Helper()
	out := Migrate(raw)
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("strict decode after Migrate failed: %v\n%s", err, out)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate after Migrate failed: %v\n%s", err, out)
	}
	return &cfg
}

func TestMigrateBreakInterfaceCycles(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		build     func(t *testing.T) *Config
		wantEdits []InterfaceLoopEdit
		check     func(t *testing.T, cfg *Config)
	}{
		{
			name: "bridge with two members drops looping vlan member",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "br0", Enabled: true, Zone: "lan",
						IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6:   IPv6{Mode: AddrNone},
						Bridge: &Bridge{Members: []string{"eth2", "br0.10"}},
					},
					Interface{
						Name: "br0.10", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "br0", ID: 10},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindBridge, Interface: "br0", Target: "br0.10"}},
			check: func(t *testing.T, cfg *Config) {
				br, _ := cfg.Interface("br0")
				if !slices.Equal(br.Bridge.Members, []string{"eth2"}) {
					t.Errorf("br0 members = %v, want [eth2]", br.Bridge.Members)
				}
				v, _ := cfg.Interface("br0.10")
				if v.VLAN == nil || v.VLAN.Parent != "br0" {
					t.Errorf("br0.10 vlan = %+v, want preserved", v.VLAN)
				}
			},
		},
		{
			name: "bridge with one member deletes vlan block",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "br0", Enabled: true, Zone: "lan",
						IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6:   IPv6{Mode: AddrNone},
						Bridge: &Bridge{Members: []string{"br0.10"}},
					},
					Interface{
						Name: "br0.10", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "br0", ID: 10},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindVLAN, Interface: "br0.10", Target: "br0", VLANID: "10"}},
			check: func(t *testing.T, cfg *Config) {
				br, _ := cfg.Interface("br0")
				if !slices.Equal(br.Bridge.Members, []string{"br0.10"}) {
					t.Errorf("br0 members = %v, want [br0.10]", br.Bridge.Members)
				}
				v, _ := cfg.Interface("br0.10")
				if v.VLAN != nil {
					t.Errorf("br0.10 vlan = %+v, want nil", v.VLAN)
				}
			},
		},
		{
			name: "bridge with one member reversed order",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "br0.10", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "br0", ID: 10},
					},
					Interface{
						Name: "br0", Enabled: true, Zone: "lan",
						IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6:   IPv6{Mode: AddrNone},
						Bridge: &Bridge{Members: []string{"br0.10"}},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindVLAN, Interface: "br0.10", Target: "br0", VLANID: "10"}},
			check: func(t *testing.T, cfg *Config) {
				v, _ := cfg.Interface("br0.10")
				if v.VLAN != nil {
					t.Errorf("br0.10 vlan = %+v, want nil", v.VLAN)
				}
			},
		},
		{
			name: "bridge with two looping vlan members and no physical port",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "br0", Enabled: true, Zone: "lan",
						IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6:   IPv6{Mode: AddrNone},
						Bridge: &Bridge{Members: []string{"br0.10", "br0.20"}},
					},
					Interface{
						Name: "br0.10", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "br0", ID: 10},
					},
					Interface{
						Name: "br0.20", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "br0", ID: 20},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{
				{Kind: KindBridge, Interface: "br0", Target: "br0.10"},
				{Kind: KindVLAN, Interface: "br0.20", Target: "br0", VLANID: "20"},
			},
			check: func(t *testing.T, cfg *Config) {
				br, _ := cfg.Interface("br0")
				if !slices.Equal(br.Bridge.Members, []string{"br0.20"}) {
					t.Errorf("br0 members = %v, want [br0.20]", br.Bridge.Members)
				}
				v20, _ := cfg.Interface("br0.20")
				if v20.VLAN != nil {
					t.Errorf("br0.20 vlan = %+v, want nil", v20.VLAN)
				}
			},
		},
		{
			name: "pure zoned vlan loop breaks highest index",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "vlan10", Enabled: true, Zone: "lan",
						IPv4: IPv4{Mode: AddrStatic, Address: "198.51.100.1/25"},
						IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "vlan20", ID: 10},
					},
					Interface{
						Name: "vlan20", Enabled: true, Zone: "lan",
						IPv4: IPv4{Mode: AddrStatic, Address: "198.51.100.129/25"},
						IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "vlan10", ID: 20},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindVLAN, Interface: "vlan20", Target: "vlan10", VLANID: "20"}},
			check: func(t *testing.T, cfg *Config) {
				v10, _ := cfg.Interface("vlan10")
				v20, _ := cfg.Interface("vlan20")
				if v10.VLAN == nil || v20.VLAN != nil {
					t.Errorf("vlan10=%+v vlan20=%+v", v10.VLAN, v20.VLAN)
				}
			},
		},
		{
			name: "pure vlan loop prefers disabled vlan",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "vlan10", Enabled: false, Zone: "lan",
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "vlan20", ID: 10},
					},
					Interface{
						Name: "vlan20", Enabled: true, Zone: "lan",
						IPv4: IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "vlan10", ID: 20},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindVLAN, Interface: "vlan10", Target: "vlan20", VLANID: "10"}},
			check: func(t *testing.T, cfg *Config) {
				v10, _ := cfg.Interface("vlan10")
				v20, _ := cfg.Interface("vlan20")
				if v10.VLAN != nil || v20.VLAN == nil {
					t.Errorf("vlan10=%+v vlan20=%+v", v10.VLAN, v20.VLAN)
				}
			},
		},
		{
			name: "pure vlan loop prefers zoneless vlan",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "vlan10", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "vlan20", ID: 10},
					},
					Interface{
						Name: "vlan20", Enabled: true, Zone: "lan",
						IPv4: IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "vlan10", ID: 20},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindVLAN, Interface: "vlan10", Target: "vlan20", VLANID: "10"}},
			check: func(t *testing.T, cfg *Config) {
				v10, _ := cfg.Interface("vlan10")
				v20, _ := cfg.Interface("vlan20")
				if v10.VLAN != nil || v20.VLAN == nil {
					t.Errorf("vlan10=%+v vlan20=%+v", v10.VLAN, v20.VLAN)
				}
			},
		},
		{
			name: "bond with one member vlan chain strips enslaved vlan",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "bond0", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						Bond: &Bond{Mode: BondLACP, Members: []string{"bond0.20"}},
					},
					Interface{
						Name: "bond0.20", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "bond0.10", ID: 20},
					},
					Interface{
						Name: "bond0.10", Enabled: true, Zone: "lan",
						IPv4: IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "bond0", ID: 10},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindVLAN, Interface: "bond0.20", Target: "bond0.10", VLANID: "20"}},
			check: func(t *testing.T, cfg *Config) {
				v20, _ := cfg.Interface("bond0.20")
				v10, _ := cfg.Interface("bond0.10")
				if v20.VLAN != nil || v10.VLAN == nil || v10.VLAN.Parent != "bond0" {
					t.Errorf("bond0.20=%+v bond0.10=%+v", v20.VLAN, v10.VLAN)
				}
			},
		},
		{
			name: "bond with two members clears matching primary",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "bond0", Enabled: true, Zone: "lan",
						IPv4: IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6: IPv6{Mode: AddrNone},
						Bond: &Bond{Mode: BondActiveBackup, Members: []string{"eth2", "bond0.10"}, Primary: "bond0.10"},
					},
					Interface{
						Name: "bond0.10", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "bond0", ID: 10},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindBond, Interface: "bond0", Target: "bond0.10", ClearedPrimary: true}},
			check: func(t *testing.T, cfg *Config) {
				b, _ := cfg.Interface("bond0")
				if !slices.Equal(b.Bond.Members, []string{"eth2"}) || b.Bond.Primary != "" {
					t.Errorf("bond0 = %+v", b.Bond)
				}
			},
		},
		{
			name: "bridge bond vlan drops vlan from bond and preserves bond in bridge",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "br0", Enabled: true, Zone: "lan",
						IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6:   IPv6{Mode: AddrNone},
						Bridge: &Bridge{Members: []string{"eth2", "bond0"}},
					},
					Interface{
						Name: "bond0", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						Bond: &Bond{Mode: BondLACP, Members: []string{"eth3", "bond0.10"}},
					},
					Interface{
						Name: "bond0.10", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "br0", ID: 10},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindBond, Interface: "bond0", Target: "bond0.10"}},
			check: func(t *testing.T, cfg *Config) {
				br, _ := cfg.Interface("br0")
				bond, _ := cfg.Interface("bond0")
				if !slices.Equal(br.Bridge.Members, []string{"eth2", "bond0"}) {
					t.Errorf("br0 members = %v, want [eth2 bond0]", br.Bridge.Members)
				}
				if !slices.Equal(bond.Bond.Members, []string{"eth3"}) {
					t.Errorf("bond0 members = %v, want [eth3]", bond.Bond.Members)
				}
			},
		},
		{
			name: "pppoe vlan strips vlan and preserves pppoe credentials",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "ppp0", Enabled: true, Zone: "wan",
						IPv4: IPv4{Mode: AddrPPP}, IPv6: IPv6{Mode: AddrNone},
						PPPoE: &PPPoE{Parent: "ppp0.10", Username: "user@example.com", Password: "secret"},
					},
					Interface{
						Name: "ppp0.10", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "ppp0", ID: 10},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindVLAN, Interface: "ppp0.10", Target: "ppp0", VLANID: "10"}},
			check: func(t *testing.T, cfg *Config) {
				p, _ := cfg.Interface("ppp0")
				v, _ := cfg.Interface("ppp0.10")
				if p.PPPoE == nil || p.PPPoE.Username != "user@example.com" || p.PPPoE.Password != "secret" {
					t.Errorf("ppp0 = %+v", p.PPPoE)
				}
				if v.VLAN != nil {
					t.Errorf("ppp0.10 vlan = %+v, want nil", v.VLAN)
				}
			},
		},
		{
			name: "bridge with two members and unaddressed pppoe drops pppoe member",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "br0", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						Bridge: &Bridge{Members: []string{"eth2", "ppp0"}},
					},
					Interface{
						Name: "ppp0", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						PPPoE: &PPPoE{Parent: "br0", Username: "user@example.com", Password: "secret"},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindBridge, Interface: "br0", Target: "ppp0"}},
			check: func(t *testing.T, cfg *Config) {
				br, _ := cfg.Interface("br0")
				if !slices.Equal(br.Bridge.Members, []string{"eth2"}) {
					t.Errorf("br0 members = %v, want [eth2]", br.Bridge.Members)
				}
			},
		},
		{
			name: "vlan plus pppoe node skipped in tier 2 preserving discovery",
			build: func(t *testing.T) *Config {
				cfg := v18Config(t,
					Interface{
						Name: "vlan20", Enabled: true, Zone: "lan",
						IPv4: IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "x0", ID: 20},
					},
					Interface{
						Name: "x0", Enabled: true, Zone: "lan",
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN:  &VLAN{Parent: "vlan20", ID: 10},
						PPPoE: &PPPoE{Parent: "eth5", Username: "user@example.com", Password: "secret"},
					},
				)
				cfg.Services.Discovery = Discovery{
					Enabled: true,
					Interfaces: []DiscoveryInterface{
						{Interface: "eth1", Asks: true, Answers: true},
						{Interface: "x0", Asks: true, Answers: true},
					},
				}
				return cfg
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindVLAN, Interface: "vlan20", Target: "x0", VLANID: "20"}},
			check: func(t *testing.T, cfg *Config) {
				v, _ := cfg.Interface("vlan20")
				x, _ := cfg.Interface("x0")
				if v.VLAN != nil {
					t.Errorf("vlan20 vlan = %+v, want nil", v.VLAN)
				}
				if x.VLAN == nil || x.Kind() != KindVLAN {
					t.Errorf("x0 kind=%q vlan=%+v, want KindVLAN", x.Kind(), x.VLAN)
				}
			},
		},
		{
			name: "tier 2 enslaved vlan beats disabled zoneless vlan",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "bond0", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						Bond: &Bond{Mode: BondLACP, Members: []string{"bond0.20"}},
					},
					Interface{
						Name: "bond0.20", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "bond0.10", ID: 20},
					},
					Interface{
						Name: "bond0.10", Enabled: false,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "bond0", ID: 10},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindVLAN, Interface: "bond0.20", Target: "bond0.10", VLANID: "20"}},
			check: func(t *testing.T, cfg *Config) {
				v20, _ := cfg.Interface("bond0.20")
				v10, _ := cfg.Interface("bond0.10")
				if v20.VLAN != nil || v10.VLAN == nil || v10.VLAN.Parent != "bond0" {
					t.Errorf("bond0.20=%+v bond0.10=%+v", v20.VLAN, v10.VLAN)
				}
			},
		},
		{
			name: "tier 1 drops member from lower index bridge on shared cycle",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "br0", Enabled: true, Zone: "lan",
						IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/25"},
						IPv6:   IPv6{Mode: AddrNone},
						Bridge: &Bridge{Members: []string{"eth2", "v1"}},
					},
					Interface{
						Name: "v1", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "br1", ID: 10},
					},
					Interface{
						Name: "br1", Enabled: true, Zone: "lan",
						IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.129/25"},
						IPv6:   IPv6{Mode: AddrNone},
						Bridge: &Bridge{Members: []string{"v2", "eth3"}},
					},
					Interface{
						Name: "v2", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "br0", ID: 20},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{{Kind: KindBridge, Interface: "br0", Target: "v1"}},
			check: func(t *testing.T, cfg *Config) {
				br0, _ := cfg.Interface("br0")
				br1, _ := cfg.Interface("br1")
				if !slices.Equal(br0.Bridge.Members, []string{"eth2"}) {
					t.Errorf("br0 members = %v, want [eth2]", br0.Bridge.Members)
				}
				if !slices.Equal(br1.Bridge.Members, []string{"v2", "eth3"}) {
					t.Errorf("br1 members = %v, want [v2 eth3]", br1.Bridge.Members)
				}
			},
		},
		{
			name: "tier 1 drops first looping member in member order",
			build: func(t *testing.T) *Config {
				return v18Config(t,
					Interface{
						Name: "br0", Enabled: true, Zone: "lan",
						IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
						IPv6:   IPv6{Mode: AddrNone},
						Bridge: &Bridge{Members: []string{"br0.20", "br0.10"}},
					},
					Interface{
						Name: "br0.10", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "br0", ID: 10},
					},
					Interface{
						Name: "br0.20", Enabled: true,
						IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
						VLAN: &VLAN{Parent: "br0", ID: 20},
					},
				)
			},
			wantEdits: []InterfaceLoopEdit{
				{Kind: KindBridge, Interface: "br0", Target: "br0.20"},
				{Kind: KindVLAN, Interface: "br0.10", Target: "br0", VLANID: "10"},
			},
			check: func(t *testing.T, cfg *Config) {
				br, _ := cfg.Interface("br0")
				if !slices.Equal(br.Bridge.Members, []string{"br0.10"}) {
					t.Errorf("br0 members = %v, want [br0.10]", br.Bridge.Members)
				}
				v10, _ := cfg.Interface("br0.10")
				v20, _ := cfg.Interface("br0.20")
				if v10.VLAN != nil || v20.VLAN == nil {
					t.Errorf("br0.10=%+v br0.20=%+v", v10.VLAN, v20.VLAN)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, err := json.Marshal(tc.build(t))
			if err != nil {
				t.Fatal(err)
			}
			report := InterfaceLoopEdits(raw)
			if report.Unbreakable != "" || !slices.Equal(report.Edits, tc.wantEdits) {
				t.Fatalf("InterfaceLoopEdits = %+v, want edits %+v", report, tc.wantEdits)
			}
			got := migrateStrict(t, raw)
			if got.Version != SchemaVersion {
				t.Errorf("version = %d, want %d", got.Version, SchemaVersion)
			}
			tc.check(t, got)
		})
	}
}

func TestMigrateBreakInterfaceCyclesUnbreakable(t *testing.T) {
	t.Parallel()
	checkUntouched := func(t *testing.T, raw []byte, wantReason string) {
		t.Helper()
		report := InterfaceLoopEdits(raw)
		if report.Unbreakable != wantReason || len(report.Edits) != 0 {
			t.Fatalf("InterfaceLoopEdits = %+v, want Unbreakable=%q with no edits", report, wantReason)
		}
		var before, after map[string]any
		dec1 := json.NewDecoder(bytes.NewReader(raw))
		dec1.UseNumber()
		if err := dec1.Decode(&before); err != nil {
			t.Fatal(err)
		}
		dec2 := json.NewDecoder(bytes.NewReader(Migrate(raw)))
		dec2.UseNumber()
		if err := dec2.Decode(&after); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(before["interfaces"], after["interfaces"]) {
			t.Errorf("unbreakable doc had interfaces mutated:\nbefore: %#v\nafter:  %#v", before["interfaces"], after["interfaces"])
		}
	}

	t.Run("pppoe only loop", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"version":18,"interfaces":[` +
			`{"name":"ppp0","pppoe":{"parent":"ppp1","username":"u","password":"p"}},` +
			`{"name":"ppp1","pppoe":{"parent":"ppp0","username":"u","password":"p"}}]}`)
		checkUntouched(t, raw, "interface parent loop: ppp0 -> ppp1 -> ppp0")
	})

	t.Run("member only bridge loop", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"version":18,"interfaces":[` +
			`{"name":"br0","bridge":{"members":["eth2","br1"]}},` +
			`{"name":"br1","bridge":{"members":["eth3","br0"]}}]}`)
		checkUntouched(t, raw, "interface parent loop: br0 -> br1 -> br0")
	})

	t.Run("single member bridge holding vlan plus pppoe node", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"version":18,"interfaces":[` +
			`{"name":"br0","bridge":{"members":["x0"]}},` +
			`{"name":"x0","vlan":{"parent":"br0","id":10},"pppoe":{"parent":"br0","username":"u","password":"p"}}]}`)
		checkUntouched(t, raw, "interface parent loop: br0 -> x0 -> br0")
	})

	t.Run("vlan plus bridge multi kind loop", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"version":18,"interfaces":[` +
			`{"name":"x0","vlan":{"parent":"x1","id":10},"bridge":{"members":["eth2"]}},` +
			`{"name":"x1","vlan":{"parent":"x0","id":20},"bridge":{"members":["eth3"]}}]}`)
		checkUntouched(t, raw, "interface parent loop: x0 -> x1 -> x0")
	})

	t.Run("all or nothing leaves breakable loop untouched when another is unbreakable", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"version":18,"interfaces":[` +
			`{"name":"br0","bridge":{"members":["eth2","br0.10"]}},` +
			`{"name":"br0.10","vlan":{"parent":"br0","id":10}},` +
			`{"name":"ppp0","pppoe":{"parent":"ppp1","username":"u","password":"p"}},` +
			`{"name":"ppp1","pppoe":{"parent":"ppp0","username":"u","password":"p"}}]}`)
		checkUntouched(t, raw, "interface parent loop: ppp0 -> ppp1 -> ppp0")
	})

	t.Run("cap exceeded leaves all loops untouched", func(t *testing.T) {
		t.Parallel()
		var parts []string
		for i := range maxInterfaceLoopEdits + 1 {
			a, b := fmt.Sprintf("v%da", i), fmt.Sprintf("v%db", i)
			parts = append(parts,
				fmt.Sprintf(`{"name":%q,"vlan":{"parent":%q,"id":10}}`, a, b),
				fmt.Sprintf(`{"name":%q,"vlan":{"parent":%q,"id":20}}`, b, a),
			)
		}
		raw := []byte(`{"version":18,"interfaces":[` + strings.Join(parts, ",") + `]}`)
		checkUntouched(t, raw, "more than 256 interface parent loops")
	})
}

func TestMigrateBreakInterfaceCyclesValidStacksUntouched(t *testing.T) {
	t.Parallel()
	cfg := v18Config(t,
		Interface{
			Name: "bond0", Enabled: true,
			IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Bond: &Bond{Mode: BondLACP, Members: []string{"eth2", "eth3"}},
		},
		Interface{
			Name: "bond0.10", Enabled: true, Zone: "lan",
			IPv4: IPv4{Mode: AddrStatic, Address: "198.51.100.1/25"},
			IPv6: IPv6{Mode: AddrNone},
			VLAN: &VLAN{Parent: "bond0", ID: 10},
		},
		Interface{
			Name: "eth4.20", Enabled: true,
			IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			VLAN: &VLAN{Parent: "eth4", ID: 20},
		},
		Interface{
			Name: "br0", Enabled: true, Zone: "lan",
			IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.129/25"},
			IPv6:   IPv6{Mode: AddrNone},
			Bridge: &Bridge{Members: []string{"eth4.20"}},
		},
		Interface{
			Name: "eth5.7", Enabled: true,
			IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			VLAN: &VLAN{Parent: "eth5", ID: 7},
		},
		Interface{
			Name: "ppp0", Enabled: true, Zone: "wan",
			IPv4: IPv4{Mode: AddrPPP}, IPv6: IPv6{Mode: AddrNone},
			PPPoE: &PPPoE{Parent: "eth5.7", Username: "user@example.com", Password: "secret"},
		},
	)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if report := InterfaceLoopEdits(raw); report.Unbreakable != "" || len(report.Edits) != 0 {
		t.Fatalf("valid stack reported edits: %+v", report)
	}
	got := migrateStrict(t, raw)
	cfg.Version = SchemaVersion
	if !reflect.DeepEqual(got, cfg) {
		t.Errorf("valid stack was modified by Migrate")
	}
}

func TestMigrateBreakInterfaceCyclesMalformed(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"interfaces non array": `{"version":18,"interfaces":"eth0"}`,
		"non object entry":     `{"version":18,"interfaces":[123,"eth0",null]}`,
		"non string name":      `{"version":18,"interfaces":[{"name":42,"vlan":{"parent":"eth0","id":10}}]}`,
		"non string members":   `{"version":18,"interfaces":[{"name":"br0","bridge":{"members":[1,null,true]}}]}`,
		"non string primary":   `{"version":18,"interfaces":[{"name":"bond0","bond":{"members":["eth2"],"primary":7}}]}`,
		"null kind blocks":     `{"version":18,"interfaces":[{"name":"eth0","vlan":null,"bridge":null,"bond":null,"pppoe":null}]}`,
		"non object kinds":     `{"version":18,"interfaces":[{"name":"eth0","vlan":"bad","bridge":1,"bond":[],"pppoe":true}]}`,
		"non bool enabled":     `{"version":18,"interfaces":[{"name":"eth0","enabled":"yes","zone":99}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if report := InterfaceLoopEdits([]byte(raw)); report.Unbreakable != "" || len(report.Edits) != 0 {
				t.Errorf("unexpected report: %+v", report)
			}
			var before, after map[string]any
			dec1 := json.NewDecoder(bytes.NewReader([]byte(raw)))
			dec1.UseNumber()
			if err := dec1.Decode(&before); err != nil {
				t.Fatal(err)
			}
			dec2 := json.NewDecoder(bytes.NewReader(Migrate([]byte(raw))))
			dec2.UseNumber()
			if err := dec2.Decode(&after); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before["interfaces"], after["interfaces"]) {
				t.Errorf("malformed loop-free doc mutated:\nbefore: %#v\nafter:  %#v", before["interfaces"], after["interfaces"])
			}
		})
	}
}

func TestMigrateBreakInterfaceCyclesIsIdempotent(t *testing.T) {
	t.Parallel()
	raw := `{"version":18,"system":{"keepRevisions":20},"interfaces":[` +
		`{"name":"br0","enabled":true,"bridge":{"members":["eth2","br0.10"]}},` +
		`{"name":"br0.10","enabled":true,"vlan":{"parent":"br0","id":10}},` +
		`{"name":"vlan10","enabled":true,"vlan":{"parent":"vlan20","id":10}},` +
		`{"name":"vlan20","enabled":true,"vlan":{"parent":"vlan10","id":20}}]}`
	decode := func() map[string]any {
		t.Helper()
		var doc map[string]any
		dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	once := decode()
	migrateBreakInterfaceCycles(once)
	twice := decode()
	migrateBreakInterfaceCycles(twice)
	migrateBreakInterfaceCycles(twice)
	if !reflect.DeepEqual(once, twice) {
		t.Errorf("second run changed doc:\nonce:  %#v\ntwice: %#v", once, twice)
	}
}

func TestMigrateLeavesVersion19LoopUntouched(t *testing.T) {
	t.Parallel()
	cfg := v18Config(t,
		Interface{
			Name: "br0", Enabled: true, Zone: "lan",
			IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
			IPv6:   IPv6{Mode: AddrNone},
			Bridge: &Bridge{Members: []string{"eth2", "br0.10"}},
		},
		Interface{
			Name: "br0.10", Enabled: true,
			IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			VLAN: &VLAN{Parent: "br0", ID: 10},
		},
	)
	cfg.Version = 19
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if report := InterfaceLoopEdits(raw); report.Unbreakable != "" || len(report.Edits) != 0 {
		t.Errorf("InterfaceLoopEdits(v19) = %+v, want empty", report)
	}
	if got := Migrate(raw); !bytes.Equal(got, raw) {
		t.Errorf("Migrate modified a version 19 doc:\ngot:  %s\nwant: %s", got, raw)
	}
}

func TestValidateRefusesVersion19InterfaceLoop(t *testing.T) {
	t.Parallel()
	cfg := v18Config(t,
		Interface{
			Name: "br0", Enabled: true, Zone: "lan",
			IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
			IPv6:   IPv6{Mode: AddrNone},
			Bridge: &Bridge{Members: []string{"eth2", "br0.10"}},
		},
		Interface{
			Name: "br0.10", Enabled: true,
			IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			VLAN: &VLAN{Parent: "br0", ID: 10},
		},
	)
	cfg.Version = 19
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	err = parsed.Validate()
	if err == nil || !strings.Contains(err.Error(), "interface parent loop") {
		t.Errorf("Validate(v19 loop) = %v, want interface parent loop error", err)
	}
}

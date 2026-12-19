package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/auth"
	"ostiole/internal/model"
)

func cfg() *model.Config {
	return model.Starter(model.StarterOptions{
		Hostname: "gateway", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0",
	})
}

func at(s string) func() time.Time {
	when, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return func() time.Time { return when }
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	a, err := Create(cfg(), Options{
		Ostiole: "v0.3.0",
		Note:    "before the rule change",
		Users:   []auth.User{{Username: "admin", Hash: "$argon2id$v=19$m=1,t=1,p=1$c2FsdA$aGFzaA"}},
		Now:     at("2026-09-16T10:11:12Z"),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	back, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if back.Config.System.Hostname != "gateway" {
		t.Errorf("hostname = %q", back.Config.System.Hostname)
	}
	if len(back.Users) != 1 || back.Users[0].Username != "admin" {
		t.Errorf("users = %+v", back.Users)
	}
	if back.Note != "before the rule change" || back.Ostiole != "v0.3.0" {
		t.Errorf("metadata lost: %+v", back)
	}
	if got := a.Filename(); got != "gateway-20260916-101112.json" {
		t.Errorf("Filename() = %q", got)
	}
	if !strings.HasSuffix(string(raw), "\n") {
		t.Error("file should end with a newline")
	}
}

func TestCreateTakesTheHostnameFromTheConfig(t *testing.T) {
	t.Parallel()
	a, err := Create(cfg(), Options{Now: at("2026-09-16T10:11:12Z")})
	if err != nil {
		t.Fatal(err)
	}
	if a.Hostname != "gateway" {
		t.Errorf("hostname = %q, want the one from the configuration", a.Hostname)
	}
	if len(a.Users) != 0 {
		t.Error("accounts must not travel unless asked for")
	}
}

// A router with no hostname still gets a sensible filename.
func TestFilenameFallsBack(t *testing.T) {
	t.Parallel()
	a := &Archive{CreatedAt: time.Date(2026, 9, 16, 1, 2, 3, 0, time.UTC)}
	if got := a.Filename(); got != "ostiole-20260916-010203.json" {
		t.Errorf("Filename() = %q", got)
	}
	a.Hostname = "my router/../etc"
	if got := a.Filename(); got != "my-router-.-etc-20260916-010203.json" {
		t.Errorf("Filename() = %q, want the name made safe", got)
	}
}

func TestParseRejectsRubbish(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		in   string
		want error
	}{
		"not json":      {"{", ErrNotABackup},
		"another file":  {`{"kind":"something-else","version":1}`, ErrNotABackup},
		"from a newer":  {`{"kind":"ostiole-backup","version":99}`, ErrUnknownVersion},
		"no config":     {`{"kind":"ostiole-backup","version":1}`, ErrNoConfig},
		"empty config":  {`{"kind":"ostiole-backup","version":1,"config":{}}`, nil},
		"plain config ": {`{"version":1,"zones":[]}`, ErrNotABackup},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(tc.in))
			if err == nil {
				t.Fatal("expected an error")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// A backup carrying a configuration this build would refuse to apply is
// caught at restore, not later at apply.
func TestParseRejectsAnInvalidConfiguration(t *testing.T) {
	t.Parallel()
	broken := cfg()
	broken.Rules[0].Zone = "nowhere"
	a, _ := Create(broken, Options{})
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err == nil || !strings.Contains(err.Error(), "not valid") {
		t.Errorf("err = %v, want the validation to be reported", err)
	}
}

// A backup an older release took restores like one taken today.
func TestParseBringsAnOlderConfigurationUpToDate(t *testing.T) {
	t.Parallel()
	c := cfg()
	c.Services.DNS.Resolver = model.ResolverRecursive
	a, err := Create(c, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"version":`+strconv.Itoa(model.SchemaVersion)), []byte(`"version":6`), 1)
	raw = bytes.Replace(raw, []byte(`"resolver":"recursive"`), []byte(`"resolver":"validate"`), 1)
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Config.Version != model.SchemaVersion || got.Config.Services.DNS.Resolver != model.ResolverRecursive {
		t.Errorf("config version %d, resolver %q; want %d, recursive",
			got.Config.Version, got.Config.Services.DNS.Resolver, model.SchemaVersion)
	}
}

// A backup that kept anti-lockout as a bool restores with the block.
func TestParseTurnsAnAntiLockoutBoolIntoABlock(t *testing.T) {
	t.Parallel()
	c := cfg()
	for i := range c.Zones {
		c.Zones[i].AntiLockout = model.AntiLockout{Enabled: true}
	}
	a, err := Create(c, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"version":`+strconv.Itoa(model.SchemaVersion)), []byte(`"version":16`), 1)
	raw = bytes.ReplaceAll(raw, []byte(`"antiLockout":{"enabled":true}`), []byte(`"antiLockout":true`))
	if !bytes.Contains(raw, []byte(`"antiLockout":true`)) || bytes.Contains(raw, []byte(`"antiLockout":{`)) {
		t.Fatalf("the backup is not at version 16: %s", raw)
	}
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range got.Config.Zones {
		if !z.AntiLockout.Enabled {
			t.Errorf("zone %s lost its anti-lockout", z.Name)
		}
	}
	if got.Config.Version != model.SchemaVersion {
		t.Errorf("version = %d, want %d", got.Config.Version, model.SchemaVersion)
	}
}

// A version 16 backup keeps anti-lockout in every form a zone had it: on,
// off, a null and no key. It restores with the block where there was an on
// and nothing elsewhere, at the current version, and what is saved from it
// reads back the same.
func TestParseReadsEveryAntiLockoutFormOfAVersion16Backup(t *testing.T) {
	t.Parallel()
	c := cfg()
	c.Zones = append(c.Zones, model.Zone{Name: "guest"}, model.Zone{Name: "dmz"})
	a, err := Create(c, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	conf := doc["config"].(map[string]any)
	conf["version"] = 16
	for _, z := range conf["zones"].([]any) {
		zone := z.(map[string]any)
		switch zone["name"] {
		case "lan":
			zone["antiLockout"] = true
		case "wan":
			zone["antiLockout"] = false
		case "guest":
			zone["antiLockout"] = nil
		default:
			delete(zone, "antiLockout")
		}
	}
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}

	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Config.Version != model.SchemaVersion {
		t.Errorf("version = %d, want %d", got.Config.Version, model.SchemaVersion)
	}
	for _, z := range got.Config.Zones {
		if want := z.Name == "lan"; z.AntiLockout.Enabled != want || len(z.AntiLockout.Sources) != 0 {
			t.Errorf("zone %s: anti-lockout = %+v, want enabled=%v", z.Name, z.AntiLockout, want)
		}
	}
	saved, err := Create(got.Config, Options{})
	if err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(again)
	if err != nil || !reflect.DeepEqual(back.Config.Zones, got.Config.Zones) {
		t.Errorf("saved and read again: %+v, %v; want %+v", back, err, got.Config.Zones)
	}
	if n := strings.Count(string(again), `"antiLockout"`); n != 1 {
		t.Errorf("the saved backup names anti-lockout %d times, want the one zone that has it", n)
	}
}

func TestSummaryCounts(t *testing.T) {
	t.Parallel()
	c := cfg()
	c.Gateways = []model.Gateway{{Name: "wan1", Enabled: true, Interface: "eth0", Address: "10.0.0.1"}}
	c.GatewayGroups = []model.GatewayGroup{{Name: "g", Enabled: true, Members: []model.GatewayMember{{Gateway: "wan1"}}}}
	a, err := Create(c, Options{Users: []auth.User{{Username: "admin"}}})
	if err != nil {
		t.Fatal(err)
	}
	s := a.Summary()
	if s.Zones != len(c.Zones) || s.Interfaces != len(c.Interfaces) || s.Rules != len(c.Rules) {
		t.Errorf("summary = %+v", s)
	}
	if s.Gateways != 2 {
		t.Errorf("gateways = %d, want gateways and groups counted together", s.Gateways)
	}
	if s.Users != 1 {
		t.Errorf("users = %d", s.Users)
	}
}

const (
	aiEndpoint = "https://api.example.com/v1"
	aiModel    = "example-org/model-1"
)

func withSection(t *testing.T, raw []byte, key, section string) []byte {
	t.Helper()
	var file map[string]json.RawMessage
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	file[key] = json.RawMessage(section)
	out, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func withAI(t *testing.T, raw []byte, section string) []byte {
	t.Helper()
	return withSection(t, raw, "assistant", section)
}

func TestAISettingsOrNil(t *testing.T) {
	t.Parallel()
	setUp := AISettings{Endpoint: aiEndpoint, Model: aiModel, Mode: endpoint.ModeSchema, Key: "k"}
	for name, tc := range map[string]struct {
		in   *AISettings
		want *AISettings
	}{
		"nil":                {nil, nil},
		"empty":              {&AISettings{}, nil},
		"a model only":       {&AISettings{Model: aiModel}, nil},
		"on, no endpoint":    {&AISettings{Enabled: true, Model: aiModel, Key: "k"}, nil},
		"an endpoint only":   {&AISettings{Endpoint: aiEndpoint}, &AISettings{Endpoint: aiEndpoint}},
		"an endpoint, a key": {&AISettings{Endpoint: aiEndpoint, Key: "k"}, &AISettings{Endpoint: aiEndpoint, Key: "k"}},
		"set up":             {&setUp, &setUp},
		"on":                 {&AISettings{Enabled: true, Endpoint: aiEndpoint, Model: aiModel, Mode: endpoint.ModeObject}, &AISettings{Enabled: true, Endpoint: aiEndpoint, Model: aiModel, Mode: endpoint.ModeObject}},
	} {
		got := tc.in.OrNil()
		if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Errorf("%s: OrNil = %+v, want %+v", name, got, tc.want)
		}
		if got != nil && got == tc.in {
			t.Errorf("%s: OrNil hands back its receiver", name)
		}
	}
}

func TestAISectionRoundTrip(t *testing.T) {
	t.Parallel()
	for _, mode := range endpoint.Modes() {
		ai := &AISettings{Enabled: true, Endpoint: "http://192.0.2.10:8080/llm/v1", Model: aiModel, Mode: mode, Key: "key-one"}
		a, err := Create(cfg(), Options{AI: ai, Now: at("2026-09-16T10:11:12Z")})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		var file map[string]json.RawMessage
		if err := json.Unmarshal(raw, &file); err != nil {
			t.Fatal(err)
		}
		if _, ok := file["assistant"]; !ok || file["ai"] != nil {
			t.Errorf("%s: the section is not under the key assistant: %s", mode, raw)
		}
		back, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if back.AI == nil || *back.AI != *ai || back.AIInvalid {
			t.Fatalf("%s: AI = %+v, invalid %v", mode, back.AI, back.AIInvalid)
		}
		s := back.Summary()
		if s.AI == nil || *s.AI != (AISummary{Enabled: true, Host: "192.0.2.10:8080", Model: aiModel, KeySet: true}) {
			t.Errorf("%s: summary AI = %+v", mode, s.AI)
		}
		if out, _ := json.Marshal(s); bytes.Contains(out, []byte("key-one")) || bytes.Contains(out, []byte("llm")) {
			t.Errorf("%s: the summary holds the key or the path: %s", mode, out)
		}
		// What the caller passed is not shared with the archive.
		ai.Key = "changed"
		if a.AI.Key != "key-one" {
			t.Error("the archive shares the caller's section")
		}
	}
	// Encrypted or not, the section is inside.
	enc, err := Create(cfg(), Options{AI: &AISettings{Endpoint: aiEndpoint, Key: "key-one"}, Passphrase: "correct horse"})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := enc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("key-one")) {
		t.Error("the key is in an encrypted archive in clear")
	}
	plain, err := Decrypt(sealed, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Parse(plain); err != nil || got.AI == nil || got.AI.Key != "key-one" || got.AI.Endpoint != aiEndpoint {
		t.Errorf("after decrypting: %+v, %v", got, err)
	}
}

func TestAISectionLeftOutWhenThereIsNothingToKeep(t *testing.T) {
	t.Parallel()
	plain, err := Create(cfg(), Options{Now: at("2026-10-01T08:00:00Z")})
	if err != nil {
		t.Fatal(err)
	}
	want, err := plain.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for name, opts := range map[string]Options{
		"nil":                {},
		"empty":              {AI: &AISettings{}},
		"a model only":       {AI: &AISettings{Model: aiModel}},
		"a key, no endpoint": {AI: &AISettings{Model: aiModel, Key: "key-one"}},
		"redacted":           {AI: &AISettings{Enabled: true, Endpoint: aiEndpoint, Model: aiModel, Mode: endpoint.ModeSchema, Key: "key-one"}, Redact: true},
	} {
		opts.Now = at("2026-10-01T08:00:00Z")
		a, err := Create(cfg(), opts)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		raw, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(`"assistant"`)) || bytes.Contains(raw, []byte(`"ai"`)) || bytes.Contains(raw, []byte("key-one")) {
			t.Errorf("%s: the archive has an assistant section: %s", name, raw)
		}
		if name != "redacted" && !bytes.Equal(raw, want) {
			t.Errorf("%s: the archive differs from the one written before the section existed", name)
		}
	}
}

func TestParseKeepsAGoodAISection(t *testing.T) {
	t.Parallel()
	a, err := Create(cfg(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := a.Marshal()
	const ep = `"endpoint":"https://api.example.com/v1"`
	for name, tc := range map[string]struct {
		section string
		want    *AISettings
	}{
		"on":               {`{"enabled":true,` + ep + `,"model":"example-org/model-1","mode":"schema-effort","key":"k"}`, &AISettings{Enabled: true, Endpoint: aiEndpoint, Model: aiModel, Mode: endpoint.ModeSchemaEffort, Key: "k"}},
		"on, no key":       {`{"enabled":true,` + ep + `,"model":"m","mode":"prompt"}`, &AISettings{Enabled: true, Endpoint: aiEndpoint, Model: "m", Mode: endpoint.ModePrompt}},
		"off, set up":      {`{` + ep + `,"model":"m","mode":"object","key":"k"}`, &AISettings{Endpoint: aiEndpoint, Model: "m", Mode: endpoint.ModeObject, Key: "k"}},
		"an endpoint only": {`{` + ep + `}`, &AISettings{Endpoint: aiEndpoint}},
		"a key, no model":  {`{` + ep + `,"key":"k"}`, &AISettings{Endpoint: aiEndpoint, Key: "k"}},
		"a model, no mode": {`{` + ep + `,"model":"m"}`, &AISettings{Endpoint: aiEndpoint, Model: "m"}},
		"a port, no path":  {`{"endpoint":"http://192.0.2.10:8080"}`, &AISettings{Endpoint: "http://192.0.2.10:8080"}},
		"an IPv6 host":     {`{"endpoint":"https://[2001:db8::1]:8443/v1"}`, &AISettings{Endpoint: "https://[2001:db8::1]:8443/v1"}},
		"a model with @":   {`{` + ep + `,"model":"example@2026"}`, &AISettings{Endpoint: aiEndpoint, Model: "example@2026"}},
		"a vendor prefix":  {`{` + ep + `,"model":"google/gemma-example"}`, &AISettings{Endpoint: aiEndpoint, Model: "google/gemma-example"}},
		"unknown field":    {`{` + ep + `,"key":"k","later":1}`, &AISettings{Endpoint: aiEndpoint, Key: "k"}},
		"an effort":        {`{` + ep + `,"effort":"high","mode":"schema-completion-effort"}`, &AISettings{Endpoint: aiEndpoint, Effort: endpoint.EffortHigh, Mode: endpoint.ModeSchemaCompletionEffort}},
		"endpoint default": {`{` + ep + `,"effort":"default","mode":"schema-effort"}`, &AISettings{Endpoint: aiEndpoint, Effort: endpoint.EffortDefault, Mode: endpoint.ModeSchemaEffort}},
		"null":             {`null`, nil},
	} {
		got, err := Parse(withAI(t, raw, tc.section))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.AIInvalid || (got.AI == nil) != (tc.want == nil) || got.AI != nil && *got.AI != *tc.want {
			t.Errorf("%s: AI = %+v, invalid %v", name, got.AI, got.AIInvalid)
		}
	}
	got, err := Parse(raw)
	if err != nil || got.AI != nil || got.AIInvalid || got.Summary().AI != nil {
		t.Errorf("an archive without the section: %+v, %v", got, err)
	}
}

// A section that cannot be read is dropped and marked. It must not fail the
// restore of the configuration, which an operator may press.
func TestParseDropsABadAISection(t *testing.T) {
	t.Parallel()
	a, err := Create(cfg(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := a.Marshal()
	const ep = `"endpoint":"https://api.example.com/v1"`
	for name, section := range map[string]string{
		"an array":                        `[]`,
		"a number":                        `5`,
		"a string":                        `"on"`,
		"enabled is a string":             `{"enabled":"yes",` + ep + `}`,
		"endpoint is a number":            `{"endpoint":5}`,
		"key is a number":                 `{` + ep + `,"key":5}`,
		"model is an object":              `{` + ep + `,"model":{}}`,
		"mode is a number":                `{` + ep + `,"mode":1}`,
		"an empty object":                 `{}`,
		"no endpoint, off":                `{"enabled":false}`,
		"no endpoint, a key and model":    `{"model":"m","key":"k"}`,
		"an empty endpoint":               `{"endpoint":"","key":"k"}`,
		"key with a space":                `{` + ep + `,"key":"a b"}`,
		"key too long":                    `{` + ep + `,"key":"` + strings.Repeat("a", 2049) + `"}`,
		"key not ascii":                   `{` + ep + `,"key":"clé"}`,
		"model with a space":              `{` + ep + `,"model":"a b"}`,
		"model too long":                  `{` + ep + `,"model":"` + strings.Repeat("a", 201) + `"}`,
		"an unknown mode":                 `{` + ep + `,"mode":"fast"}`,
		"a mode in capitals":              `{` + ep + `,"mode":"Schema"}`,
		"an unknown effort":               `{` + ep + `,"effort":"max"}`,
		"an empty effort string":          `{` + ep + `,"effort":"none"}`,
		"an effort in capitals":           `{` + ep + `,"effort":"High"}`,
		"default on the completion rung":  `{` + ep + `,"effort":"default","mode":"schema-completion-effort"}`,
		"on without a model":              `{"enabled":true,` + ep + `,"mode":"schema"}`,
		"on without a mode":               `{"enabled":true,` + ep + `,"model":"m"}`,
		"on with only a key":              `{"enabled":true,` + ep + `,"key":"k"}`,
		"not a normal form, scheme":       `{"endpoint":"HTTPS://api.example.com/v1"}`,
		"not a normal form, host":         `{"endpoint":"https://API.example.com/v1"}`,
		"not a normal form, slash":        `{"endpoint":"https://api.example.com/v1/"}`,
		"not a normal form, default port": `{"endpoint":"https://api.example.com:443/v1"}`,
		"not a normal form, pasted":       `{"endpoint":"https://api.example.com/v1/chat/completions"}`,
		"no scheme":                       `{"endpoint":"api.example.com/v1"}`,
		"another scheme":                  `{"endpoint":"ftp://api.example.com/v1"}`,
		"a user name":                     `{"endpoint":"https://alice@api.example.com/v1"}`,
		"a password":                      `{"endpoint":"https://alice:hunter2@api.example.com/v1"}`,
		"a query":                         `{"endpoint":"https://api.example.com/v1?key=abc"}`,
		"a fragment":                      `{"endpoint":"https://api.example.com/v1#x"}`,
		"an escape in the path":           `{"endpoint":"https://api.example.com/%2e%2e/v1"}`,
		"a space":                         `{"endpoint":"https://api.example.com/v 1"}`,
		"a dot segment":                   `{"endpoint":"https://api.example.com/../v1"}`,
		"too long":                        `{"endpoint":"https://api.example.com/` + strings.Repeat("a", 2048) + `"}`,
	} {
		got, err := Parse(withAI(t, raw, section))
		if err != nil {
			t.Errorf("%s: Parse failed: %v", name, err)
			continue
		}
		if got.AI != nil || !got.AIInvalid || got.Config == nil {
			t.Errorf("%s: AI = %+v, invalid %v", name, got.AI, got.AIInvalid)
		}
		if s := got.Summary(); s.AI == nil || *s.AI != (AISummary{Invalid: true}) {
			t.Errorf("%s: summary AI = %+v", name, s.AI)
		}
		if out, err := got.Marshal(); err != nil || bytes.Contains(out, []byte(`"assistant"`)) || bytes.Contains(out, []byte("AIInvalid")) {
			t.Errorf("%s: a dropped section was written back: %v", name, err)
		}
	}
}

// A build before the endpoint was a setting wrote its section under "ai",
// where the live router's build reads whatever it finds as {enabled, model,
// key}. The new section lives under another name, and the old one is not
// read.
func TestParseIgnoresTheOldAISection(t *testing.T) {
	t.Parallel()
	a, err := Create(cfg(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := a.Marshal()
	old := `{"enabled":true,"model":"example-org/model-1","key":"k"}`
	for name, file := range map[string][]byte{
		"only the old key":          withSection(t, raw, "ai", old),
		"a bad old section":         withSection(t, raw, "ai", `[]`),
		"an old and a new section":  withSection(t, withSection(t, raw, "ai", old), "assistant", `{"endpoint":"https://api.example.com/v1"}`),
		"an old and a null section": withSection(t, withSection(t, raw, "ai", old), "assistant", `null`),
	} {
		got, err := Parse(file)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		wantNew := name == "an old and a new section"
		if got.AIInvalid || (got.AI != nil) != wantNew || (got.Summary().AI != nil) != wantNew {
			t.Errorf("%s: AI = %+v, invalid %v", name, got.AI, got.AIInvalid)
		}
		if wantNew && got.AI.Endpoint != aiEndpoint {
			t.Errorf("%s: AI = %+v", name, got.AI)
		}
		if wantNew && got.AI.Key != "" {
			t.Errorf("%s: the old section's key came through", name)
		}
	}
}

func TestAISettingsStringHoldsTheHostAndNoSecret(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		in      AISettings
		want    string
		notWant []string
	}{
		"a path and a key": {
			AISettings{Enabled: true, Endpoint: "https://api.example.com:8443/tenant-42/v1", Model: aiModel, Mode: endpoint.ModeSchema, Key: "key-one"},
			"host:api.example.com:8443", []string{"tenant-42", "key-one", "https://"},
		},
		"no endpoint": {AISettings{Key: "key-one"}, "host: ", []string{"key-one"}},
		"a credential in the endpoint": {
			AISettings{Endpoint: "https://alice:hunter2@api.example.com/v1"},
			"host:invalid", []string{"hunter2", "alice", "api.example.com"},
		},
	} {
		for _, got := range []string{
			tc.in.String(), tc.in.GoString(),
			fmt.Sprintf("%v", tc.in), fmt.Sprintf("%+v", &tc.in), fmt.Sprintf("%#v", tc.in),
		} {
			if !strings.Contains(got, tc.want) {
				t.Errorf("%s: %q lacks %q", name, got, tc.want)
			}
			for _, bad := range tc.notWant {
				if strings.Contains(got, bad) {
					t.Errorf("%s: %q holds %q", name, got, bad)
				}
			}
		}
	}
}

func TestSummaryAIHoldsNoKey(t *testing.T) {
	t.Parallel()
	a, err := Create(cfg(), Options{AI: &AISettings{Endpoint: aiEndpoint, Key: "key-one"}})
	if err != nil {
		t.Fatal(err)
	}
	s := a.Summary()
	if s.AI == nil || s.AI.Enabled || !s.AI.KeySet || s.AI.Model != "" || s.AI.Host != "api.example.com" {
		t.Errorf("summary AI = %+v", s.AI)
	}
	out, _ := json.Marshal(s)
	if bytes.Contains(out, []byte("key-one")) || bytes.Contains(out, []byte("/v1")) {
		t.Errorf("summary = %s", out)
	}
	plain, _ := Create(cfg(), Options{})
	if plain.Summary().AI != nil {
		t.Error("an archive without the section has an AI summary")
	}
}

// The report switch travels with the section, shows in the preview's
// summary, and is not written while it is off, so the archive of a router
// that never set it is the one it always was.
func TestAISectionCarriesTheReportSwitch(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{true, false} {
		ai := &AISettings{Enabled: enabled, Report: true, Endpoint: aiEndpoint, Model: aiModel, Mode: endpoint.ModeSchema, Key: "key-one"}
		a, err := Create(cfg(), Options{AI: ai, Now: at("2026-09-16T10:11:12Z")})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		back, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if back.AI == nil || *back.AI != *ai {
			t.Fatalf("enabled %t: AI = %+v, want %+v", enabled, back.AI, ai)
		}
		want := AISummary{Enabled: enabled, Report: true, Host: "api.example.com", Model: aiModel, KeySet: true}
		if s := back.Summary(); s.AI == nil || *s.AI != want {
			t.Errorf("enabled %t: summary AI = %+v, want %+v", enabled, s.AI, want)
		}
	}

	plain, err := json.Marshal(AISettings{Endpoint: aiEndpoint})
	if err != nil || bytes.Contains(plain, []byte("report")) {
		t.Errorf("an unset switch is written: %s, %v", plain, err)
	}
	if got := (AISettings{Enabled: true, Report: true, Endpoint: aiEndpoint, Key: "key-one"}).String(); !strings.Contains(got, "report:true") || strings.Contains(got, "key-one") {
		t.Errorf("String = %q", got)
	}

	// An archive from before the switch reads with it off.
	old := []byte(`{"enabled":true,"endpoint":"` + aiEndpoint + `","model":"` + aiModel + `","mode":"schema"}`)
	var section AISettings
	if err := json.Unmarshal(old, &section); err != nil || section.Report || section.SendLogs || !section.valid() {
		t.Errorf("an older section reads as %+v, %v", section, err)
	}
}

// The log lines switch travels with the section, shows in the preview's
// summary, and is written only when set, alone or alongside Report.
func TestAISectionCarriesTheSendLogsSwitch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		enabled, rep, lg bool
	}{
		{"logs alone, on", true, false, true},
		{"logs alone, off", false, false, true},
		{"report alone, on", true, true, false},
		{"both switches, on", true, true, true},
	} {
		ai := &AISettings{Enabled: tc.enabled, Report: tc.rep, SendLogs: tc.lg, Endpoint: aiEndpoint, Model: aiModel, Mode: endpoint.ModeSchema, Key: "key-one"}
		a, err := Create(cfg(), Options{AI: ai, Now: at("2026-09-16T10:11:12Z")})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		raw, err := a.Marshal()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		back, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if back.AI == nil || *back.AI != *ai {
			t.Fatalf("%s: AI = %+v, want %+v", tc.name, back.AI, ai)
		}
		want := AISummary{Enabled: tc.enabled, Report: tc.rep, SendLogs: tc.lg, Host: "api.example.com", Model: aiModel, KeySet: true}
		if s := back.Summary(); s.AI == nil || *s.AI != want {
			t.Errorf("%s: summary AI = %+v, want %+v", tc.name, s.AI, want)
		}
	}

	plain, err := json.Marshal(AISettings{Endpoint: aiEndpoint})
	if err != nil || bytes.Contains(plain, []byte("sendLogs")) {
		t.Errorf("an unset switch is written: %s, %v", plain, err)
	}
	if got := (AISettings{Enabled: true, SendLogs: true, Endpoint: aiEndpoint, Key: "key-one"}).String(); !strings.Contains(got, "report:false logs:true") || strings.Contains(got, "key-one") {
		t.Errorf("String = %q", got)
	}
}

var backupSecretName = regexp.MustCompile(`(?i)(password|passphrase|privatekey|presharedkey|secret|authkey|hmac|keypem|keyid|token|licencekey|apikey|accesskey|secretkey|signingkey|licensekey|credential)$`)

var backupRedactExempt = []string{
	"Interfaces[].IPv6.Token",
}

func fillDistinctSecrets(v reflect.Value, path string, seen []reflect.Type, next *int) []string {
	if slices.Contains(seen, v.Type()) {
		return nil
	}
	seen = append(seen, v.Type())
	var out []string
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return fillDistinctSecrets(v.Elem(), path, seen, next)
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			p := f.Name
			if path != "" {
				p = path + "." + f.Name
			}
			out = append(out, fillDistinctSecrets(v.Field(i), p, seen, next)...)
		}
	case reflect.Slice:
		if v.Len() == 0 {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		for i := range v.Len() {
			out = append(out, fillDistinctSecrets(v.Index(i), path+"[]", seen, next)...)
		}
	case reflect.String:
		name := strings.TrimSuffix(path[strings.LastIndex(path, ".")+1:], "[]")
		if !backupSecretName.MatchString(name) || slices.Contains(backupRedactExempt, path) {
			return nil
		}
		*next++
		s := fmt.Sprintf("secret-sentinel-%03d", *next)
		v.SetString(s)
		return []string{s}
	}
	return out
}

func TestCreateRedactedBlankedHoldsNoSentinels(t *testing.T) {
	t.Parallel()
	c := &model.Config{}
	seq := 0
	sentinels := fillDistinctSecrets(reflect.ValueOf(c).Elem(), "", nil, &seq)
	if len(sentinels) == 0 {
		t.Fatal("no secret fields filled")
	}
	c.Interfaces[0].Name = "wg0"
	c.Interfaces[0].WireGuard.Peers[0].Name = "peer1"
	c.ACME.Accounts[0].ID = "le"
	c.Certificates[0].ID = "site"
	c.DNSProviders[0].ID = "cf"
	c.DNSProviders[0].Kind = "cloudflare"
	c.DNSProviders[0].Settings = map[string]string{"token": "secret-sentinel-provider"} // gitleaks:allow
	c.Crons[0].ID = "notify"
	c.Crons[0].Kind = model.CronCommand
	c.Crons[0].Command = "/usr/bin/curl"
	c.Crons[0].Args = []string{"-H", "Authorization: Bearer secret-sentinel-cron", "https://example.com/hook"} // gitleaks:allow
	sentinels = append(sentinels, "secret-sentinel-provider", "secret-sentinel-cron")

	a, err := Create(c, Options{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sentinels {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("sentinel %q appeared in redacted archive", s)
		}
	}
	for _, want := range []string{
		"acme.accounts[le].eabKeyId",
		"crons[notify].args[1]",
		"interfaces[wg0].wireguard.privateKey",
	} {
		if !slices.Contains(a.Blanked, want) {
			t.Errorf("blanked = %q, missing %q", a.Blanked, want)
		}
	}
	cfgRaw, err := json.Marshal(a.Config)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range a.Blanked {
		rest := p
		for {
			_, after, ok := strings.Cut(rest, "[")
			if !ok {
				break
			}
			key, tail, ok := strings.Cut(after, "]")
			if !ok {
				break
			}
			rest = tail
			if _, err := strconv.Atoi(key); err == nil {
				continue
			}
			if !bytes.Contains(cfgRaw, []byte(key)) {
				t.Errorf("path %q key %q does not appear in redacted config", p, key)
			}
		}
	}
}

func TestCreateRedactedDisablesCronsNeedingSecrets(t *testing.T) {
	t.Parallel()
	c := cfg()
	c.Crons = []model.Cron{
		{
			ID:       "notify",
			Enabled:  true,
			Schedule: "@hourly",
			Kind:     model.CronCommand,
			Command:  "/usr/bin/curl",
			Args:     []string{"-H", "Authorization: Bearer hunter2", "https://example.com"},
		},
		{
			ID:       "clean",
			Enabled:  true,
			Schedule: "@hourly",
			Kind:     model.CronCommand,
			Command:  "/usr/bin/true",
			Args:     []string{"-v", "/var/lib/example/out.json"},
		},
		{
			ID:         "nightly",
			Enabled:    true,
			Schedule:   "@daily",
			Kind:       model.CronBackup,
			Passphrase: "correct horse",
		},
		{
			ID:       "plain",
			Enabled:  true,
			Schedule: "@daily",
			Kind:     model.CronBackup,
		},
	}
	a, err := Create(c, Options{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	if a.Config.Crons[0].Enabled {
		t.Error("command cron with scrubbed arg stayed enabled")
	}
	if !slices.Contains(a.Blanked, "crons[notify].enabled") {
		t.Errorf("blanked = %q, want crons[notify].enabled", a.Blanked)
	}
	if !a.Config.Crons[1].Enabled {
		t.Error("command cron without secrets was disabled")
	}
	if a.Config.Crons[2].Enabled {
		t.Error("encrypted backup cron stayed enabled without its passphrase")
	}
	if !slices.Contains(a.Blanked, "crons[nightly].enabled") {
		t.Errorf("blanked = %q, want crons[nightly].enabled", a.Blanked)
	}
	if a.Config.Crons[2].Passphrase != "" {
		t.Errorf("backup cron passphrase = %q, want empty", a.Config.Crons[2].Passphrase)
	}
	if !a.Config.Crons[3].Enabled {
		t.Error("plain backup cron was disabled")
	}
	if !c.Crons[0].Enabled {
		t.Error("Create mutated original cron")
	}
}

func TestCreateRedactedOmitzeroWebhookReportsParent(t *testing.T) {
	t.Parallel()
	c := cfg()
	c.Notifications.Report.Enabled = true
	c.Notifications.Webhook = model.NotifyWebhook{
		URL:   "https://hooks.example.com/services/secret",
		Token: "hunter2",
	}
	a, err := Create(c, Options{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.Blanked, []string{"notifications.webhook"}) {
		t.Errorf("blanked = %q, want [notifications.webhook]", a.Blanked)
	}
}

func TestBlankedRoundTripAndFiltering(t *testing.T) {
	t.Parallel()
	c := cfg()
	c.Notifications.Email.Password = "hunter2"

	full, err := Create(c, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if full.Blanked != nil || full.Summary().Blanked != nil {
		t.Errorf("full backup blanked = %q, want nil", full.Blanked)
	}
	fullRaw, err := full.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(fullRaw, []byte(`"blanked"`)) {
		t.Errorf("full backup wrote blanked: %s", fullRaw)
	}
	gotFull, err := Parse(withSection(t, fullRaw, "blanked", `["notifications.email.password"]`))
	if err != nil {
		t.Fatalf("Parse full with blanked: %v", err)
	}
	if gotFull.Blanked != nil || gotFull.Summary().Blanked != nil {
		t.Errorf("full Parse kept blanked = %q", gotFull.Blanked)
	}

	red, err := Create(c, Options{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	redRaw, err := red.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(redRaw)
	if err != nil {
		t.Fatalf("Parse redacted: %v", err)
	}
	want := []string{"notifications"}
	if !slices.Equal(back.Blanked, want) || !slices.Equal(back.Summary().Blanked, want) {
		t.Errorf("round-trip blanked = %q, summary = %q, want %q", back.Blanked, back.Summary().Blanked, want)
	}

	longOK := strings.Repeat("a", 512)
	longBad := strings.Repeat("b", 513)
	mixed := `["","   ","bad\u001bseq","bad\u202eseq","` + longBad + `","interfaces[wg0].wireguard.privateKey","` + longOK + `"]`
	gotMixed, err := Parse(withSection(t, redRaw, "blanked", mixed))
	if err != nil {
		t.Fatalf("Parse mixed blanked: %v", err)
	}
	wantMixed := []string{"interfaces[wg0].wireguard.privateKey", longOK}
	if !slices.Equal(gotMixed.Blanked, wantMixed) || !slices.Equal(gotMixed.Summary().Blanked, wantMixed) {
		t.Errorf("mixed blanked = %q, want %q", gotMixed.Blanked, wantMixed)
	}

	allBad := `["","bad\u001bseq","bad\u202eseq","` + longBad + `"]`
	gotEmpty, err := Parse(withSection(t, redRaw, "blanked", allBad))
	if err != nil {
		t.Fatalf("Parse all-bad blanked: %v", err)
	}
	if gotEmpty.Blanked != nil || gotEmpty.Summary().Blanked != nil {
		t.Errorf("all-bad blanked = %#v, want nil", gotEmpty.Blanked)
	}

	gotObj, err := Parse(withSection(t, redRaw, "blanked", `{}`))
	if err != nil {
		t.Fatalf("Parse object blanked: %v", err)
	}
	if gotObj.Blanked != nil || gotObj.Summary().Blanked != nil {
		t.Errorf("object blanked = %#v, want nil", gotObj.Blanked)
	}
}

// The effort travels with the section so a restore brings it back, and no
// summary or string names it.
func TestAISectionCarriesTheEffortSilently(t *testing.T) {
	t.Parallel()
	ai := &AISettings{Enabled: true, Endpoint: aiEndpoint, Model: aiModel, Effort: endpoint.EffortMedium, Mode: endpoint.ModeSchema, Key: "key-one"}
	a, err := Create(cfg(), Options{AI: ai})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := a.Marshal()
	back, err := Parse(raw)
	if err != nil || back.AI == nil || *back.AI != *ai || back.AIInvalid {
		t.Fatalf("AI = %+v, invalid %v, err %v", back.AI, back.AIInvalid, err)
	}
	sum, _ := json.Marshal(back.Summary())
	for _, got := range []string{string(sum), back.AI.String(), fmt.Sprintf("%#v", back.AI)} {
		if strings.Contains(got, "medium") || strings.Contains(strings.ToLower(got), "effort") {
			t.Errorf("the effort is in %s", got)
		}
	}
	plain, _ := Create(cfg(), Options{AI: &AISettings{Endpoint: aiEndpoint}})
	if out, _ := plain.Marshal(); bytes.Contains(out, []byte("effort")) {
		t.Errorf("an unset effort is in the archive: %s", out)
	}
}

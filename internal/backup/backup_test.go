package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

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

func withAI(t *testing.T, raw []byte, section string) []byte {
	t.Helper()
	var file map[string]json.RawMessage
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	file["ai"] = json.RawMessage(section)
	out, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAISettingsOrNil(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		in   *AISettings
		want *AISettings
	}{
		"nil":               {nil, nil},
		"empty":             {&AISettings{}, nil},
		"off, a model only": {&AISettings{Model: "example-org/model-1"}, nil},
		"off, a key":        {&AISettings{Model: "example-org/model-1", Key: "k"}, &AISettings{Model: "example-org/model-1", Key: "k"}},
		"on":                {&AISettings{Enabled: true, Key: "k"}, &AISettings{Enabled: true, Key: "k"}},
		"on, no key":        {&AISettings{Enabled: true}, &AISettings{Enabled: true}},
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
	ai := &AISettings{Enabled: true, Model: "example-org/model-1", Key: "key-one"}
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
	if back.AI == nil || *back.AI != *ai || back.AIInvalid {
		t.Fatalf("AI = %+v, invalid %v", back.AI, back.AIInvalid)
	}
	s := back.Summary()
	if s.AI == nil || *s.AI != (AISummary{Enabled: true, Model: "example-org/model-1", KeySet: true}) {
		t.Errorf("summary AI = %+v", s.AI)
	}
	if out, _ := json.Marshal(s); bytes.Contains(out, []byte("key-one")) {
		t.Errorf("the summary holds the key: %s", out)
	}
	// What the caller passed is not shared with the archive.
	ai.Key = "changed"
	if a.AI.Key != "key-one" {
		t.Error("the archive shares the caller's section")
	}
	// Encrypted or not, the section is inside.
	enc, err := Create(cfg(), Options{AI: &AISettings{Key: "key-one"}, Passphrase: "correct horse"})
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
	if got, err := Parse(plain); err != nil || got.AI == nil || got.AI.Key != "key-one" {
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
		"nil":              {},
		"empty":            {AI: &AISettings{}},
		"off with a model": {AI: &AISettings{Model: "example-org/model-1"}},
		"redacted":         {AI: &AISettings{Enabled: true, Model: "example-org/model-1", Key: "key-one"}, Redact: true},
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
		if bytes.Contains(raw, []byte(`"ai"`)) || bytes.Contains(raw, []byte("key-one")) {
			t.Errorf("%s: the archive has an ai section: %s", name, raw)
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
	for name, tc := range map[string]struct {
		section string
		want    *AISettings
	}{
		"on":               {`{"enabled":true,"model":"example-org/model-1","key":"k"}`, &AISettings{Enabled: true, Model: "example-org/model-1", Key: "k"}},
		"off with a key":   {`{"key":"k"}`, &AISettings{Key: "k"}},
		"no model":         {`{"enabled":true,"key":"k"}`, &AISettings{Enabled: true, Key: "k"}},
		"unknown field":    {`{"enabled":true,"key":"k","later":1}`, &AISettings{Enabled: true, Key: "k"}},
		"empty object":     {`{}`, nil},
		"null":             {`null`, nil},
		"off with a model": {`{"model":"example-org/model-1"}`, nil},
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
	for name, section := range map[string]string{
		"an array":              `[]`,
		"a number":              `5`,
		"a string":              `"on"`,
		"enabled is a string":   `{"enabled":"yes"}`,
		"key is a number":       `{"key":5}`,
		"model is an object":    `{"model":{}}`,
		"key with a space":      `{"key":"a b"}`,
		"key too long":          `{"key":"` + strings.Repeat("a", 2049) + `"}`,
		"key not ascii":         `{"key":"clé"}`,
		"forbidden model":       `{"model":"anthropic/claude-example","key":"k"}`,
		"forbidden model, case": `{"model":"Google/Gemma-Example","key":"k"}`,
		"model with a space":    `{"model":"a b","key":"k"}`,
		"on without a key":      `{"enabled":true}`,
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
		if out, err := got.Marshal(); err != nil || bytes.Contains(out, []byte(`"ai"`)) || bytes.Contains(out, []byte("AIInvalid")) {
			t.Errorf("%s: a dropped section was written back: %v", name, err)
		}
	}
}

func TestSummaryAIHoldsNoKey(t *testing.T) {
	t.Parallel()
	a, err := Create(cfg(), Options{AI: &AISettings{Key: "key-one"}})
	if err != nil {
		t.Fatal(err)
	}
	s := a.Summary()
	if s.AI == nil || s.AI.Enabled || !s.AI.KeySet || s.AI.Model != "" {
		t.Errorf("summary AI = %+v", s.AI)
	}
	out, _ := json.Marshal(s)
	if bytes.Contains(out, []byte("key-one")) {
		t.Errorf("summary = %s", out)
	}
	plain, _ := Create(cfg(), Options{})
	if plain.Summary().AI != nil {
		t.Error("an archive without the section has an AI summary")
	}
}

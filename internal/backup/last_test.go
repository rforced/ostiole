package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/auth"
	"ostiole/internal/model"
	"ostiole/internal/store"
)

func account() auth.User {
	return auth.User{
		Username: "admin", Hash: "x",
		TOTP: &auth.TOTP{Secret: "JBSWY3DPEHPK3PXP", LastStep: 58_000_000},
		Passkeys: []auth.Passkey{{
			ID: "cred", PublicKey: "key", RPID: "gateway.example.com", SignCount: 4,
			LastUsed: time.Date(2026, 9, 16, 8, 0, 0, 0, time.UTC),
		}},
	}
}

// The fingerprint looks past what a sign-in moves, but the copy itself is
// built from the same accounts and has to carry them whole.
func TestFingerprintLeavesTheAccountsAsTheyWere(t *testing.T) {
	t.Parallel()
	users := []auth.User{account()}
	before, err := Fingerprint(cfg(), users, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []auth.User{account()}; !reflect.DeepEqual(users, want) {
		t.Fatalf("the accounts came back as %+v, want them untouched", users)
	}

	users[0].TOTP.LastStep++
	users[0].Passkeys[0].SignCount++
	users[0].Passkeys[0].LastUsed = users[0].Passkeys[0].LastUsed.Add(time.Hour)
	after, err := Fingerprint(cfg(), users, nil)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Error("a sign-in changed the fingerprint")
	}

	users[0].Passkeys[0].PublicKey = "another"
	if changed, _ := Fingerprint(cfg(), users, nil); changed == before {
		t.Error("a different passkey left the fingerprint alone")
	}
}

// A restart reads the configuration from disk again. That must not look
// like a change, or every restart would end in an upload.
func TestAConfigurationReadAgainFingerprintsTheSame(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("../nft/testdata/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 10 {
		t.Fatalf("found %d configurations to read, want the renderer's fixtures", len(files))
	}
	seen := map[string]string{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var sums [2]string
		for i := range sums {
			var read model.Config
			if err := json.Unmarshal(raw, &read); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			if sums[i], err = Fingerprint(&read, []auth.User{account()}, nil); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
		}
		if sums[0] != sums[1] {
			t.Errorf("%s fingerprints differently each time it is read", file)
		}
		if other, dup := seen[sums[0]]; dup {
			t.Errorf("%s and %s are different routers with one fingerprint", file, other)
		}
		seen[sums[0]] = file
	}
}

func TestFingerprintNeedsAConfiguration(t *testing.T) {
	t.Parallel()
	if _, err := Fingerprint(nil, nil, nil); err == nil {
		t.Error("no configuration fingerprinted without complaint")
	}
}

// The record outlives the daemon, or every restart would upload a copy
// the bucket already has. It sits beside the configuration and is as
// private.
func TestTheLastCopyIsRememberedAcrossARestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	want := Last{
		Sum: "abc123",
		Key: "ostiole/gateway-20260916-030000.json.age",
		At:  time.Date(2026, 9, 16, 3, 0, 0, 0, time.UTC),
	}
	if _, ok := ReadLast(store.New(dir)); ok {
		t.Fatal("a router that never uploaded remembers a copy")
	}
	if err := want.Write(store.New(dir)); err != nil {
		t.Fatal(err)
	}
	got, ok := ReadLast(store.New(dir))
	if !ok || got != want {
		t.Fatalf("read back %+v, %v, want %+v", got, ok, want)
	}
	info, err := os.Stat(filepath.Join(dir, LastFile))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("the record is %o, want it readable by root alone", mode)
	}

	if err := ClearLast(store.New(dir)); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadLast(store.New(dir)); ok {
		t.Error("a forgotten copy is still remembered")
	}
	if err := ClearLast(store.New(dir)); err != nil {
		t.Errorf("forgetting what is not remembered: %v", err)
	}
}

// A record that cannot be trusted is no record: the next run uploads
// rather than rest on it.
func TestAnUnreadableRecordIsNoRecord(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"not JSON":          "{",
		"empty":             "",
		"no fingerprint":    `{"key":"ostiole/gateway-20260916-030000.json.age","at":"2026-09-16T03:00:00Z"}`,
		"no copy named":     `{"sum":"abc123","at":"2026-09-16T03:00:00Z"}`,
		"no time it was at": `{"sum":"abc123","key":"ostiole/gateway-20260916-030000.json.age"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := store.New(t.TempDir())
			if err := st.WriteState(LastFile, []byte(raw)); err != nil {
				t.Fatal(err)
			}
			if got, ok := ReadLast(st); ok {
				t.Errorf("read %+v out of %q", got, raw)
			}
		})
	}
}

type failingReadState struct{ err error }

func (f failingReadState) ReadState(string) ([]byte, error) { return nil, f.err }
func (failingReadState) WriteState(string, []byte) error    { return nil }
func (failingReadState) RemoveState(string) error           { return nil }

// A delete drops the record when it names the copy, or when the record is
// there and cannot be read to tell.
func TestNamesTellsWhetherTheRecordNamesACopy(t *testing.T) {
	t.Parallel()
	const key = "ostiole/gateway-20260916-030000.json.age"
	const other = "ostiole/gateway-20260915-030000.json.age"

	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		if Names(store.New(t.TempDir()), key) {
			t.Error("a missing record named the copy")
		}
	})
	t.Run("matching", func(t *testing.T) {
		t.Parallel()
		st := store.New(t.TempDir())
		if err := (Last{Sum: "abc123", Key: key, At: time.Date(2026, 9, 16, 3, 0, 0, 0, time.UTC)}).Write(st); err != nil {
			t.Fatal(err)
		}
		if !Names(st, key) {
			t.Error("the record did not name its own copy")
		}
		if Names(st, other) {
			t.Error("the record named another copy")
		}
	})
	for name, raw := range map[string]string{
		"empty":    "",
		"not JSON": "{",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := store.New(t.TempDir())
			if err := st.WriteState(LastFile, []byte(raw)); err != nil {
				t.Fatal(err)
			}
			if Names(st, key) {
				t.Errorf("a %s record named the copy", name)
			}
		})
	}
	t.Run("read error", func(t *testing.T) {
		t.Parallel()
		if !Names(failingReadState{errors.New("input/output error")}, key) {
			t.Error("an unreadable record did not count as naming the copy")
		}
	})
}

// A router without the assistant hashes as it did before the section
// existed, so the update does not upload one more copy.
func TestFingerprintWithoutAISettingsIsWhatItWas(t *testing.T) {
	t.Parallel()
	users := []auth.User{account()}
	steady := account()
	steady.TOTP = &auth.TOTP{Secret: steady.TOTP.Secret}
	steady.Passkeys = []auth.Passkey{{ID: "cred", PublicKey: "key", RPID: "gateway.example.com"}}
	raw, err := json.Marshal(struct {
		Config *model.Config `json:"config"`
		Users  []auth.User   `json:"users"`
	}{cfg(), []auth.User{steady}})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(raw)
	for name, ai := range map[string]*AISettings{
		"nil":               nil,
		"empty":             {},
		"off, a model only": {Model: "example-org/model-1"},
		"off, the default":  {Model: "deepseek-ai/DeepSeek-V4.1-Flash-1017"},
	} {
		got, err := Fingerprint(cfg(), users, ai)
		if err != nil {
			t.Fatal(err)
		}
		if got != hex.EncodeToString(want[:]) {
			t.Errorf("%s: the fingerprint moved", name)
		}
	}
}

// The settings save outside Apply, so the fingerprint is the only thing that
// sends a new, rotated or removed key to the bucket.
func TestFingerprintCoversTheAISettings(t *testing.T) {
	t.Parallel()
	sum := func(ai *AISettings) string {
		t.Helper()
		s, err := Fingerprint(cfg(), nil, ai)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	none := sum(nil)
	base := AISettings{Endpoint: aiEndpoint, Model: aiModel, Mode: endpoint.ModeSchema, Key: "key-one"}
	keyed := sum(&base)
	for name, change := range map[string]func(*AISettings){
		"another key":      func(s *AISettings) { s.Key = "key-two" },
		"the feature on":   func(s *AISettings) { s.Enabled = true },
		"the report on":    func(s *AISettings) { s.Report = true },
		"another model":    func(s *AISettings) { s.Model = "example-org/model-2" },
		"another endpoint": func(s *AISettings) { s.Endpoint = "https://api.example.com/v2" },
		"another host":     func(s *AISettings) { s.Endpoint = "https://llm.example.com/v1" },
		"another mode":     func(s *AISettings) { s.Mode = endpoint.ModePrompt },
		"a removed key":    func(s *AISettings) { s.Key = "" },
	} {
		other := base
		change(&other)
		got := sum(&other)
		if got == none {
			t.Errorf("%s left the fingerprint as it was with no settings", name)
		}
		if got == keyed {
			t.Errorf("%s left the fingerprint as it was with the first settings", name)
		}
	}
	if saved := base; sum(&saved) != keyed {
		t.Error("the same settings fingerprint differently")
	}
	if sum(&AISettings{Endpoint: aiEndpoint}) == none {
		t.Error("an endpoint alone leaves the fingerprint as it was")
	}
	// Without an endpoint there is nothing to keep, key or not.
	if sum(&AISettings{Model: aiModel, Key: "key-one"}) != none {
		t.Error("settings with no endpoint change the fingerprint")
	}
}

func TestFingerprintDoesNotHoldTheKey(t *testing.T) {
	t.Parallel()
	s, err := Fingerprint(cfg(), nil, &AISettings{Enabled: true, Endpoint: aiEndpoint, Key: "key-one"})
	if err != nil || len(s) != 64 || strings.Contains(s, "key") {
		t.Errorf("fingerprint = %q, %v", s, err)
	}
}

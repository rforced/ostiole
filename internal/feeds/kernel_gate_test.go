package feeds

import (
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/testenv"
)

// loadInKernel loads a ruleset and then a fragment into a fresh namespace
// and returns each set's elements as nft lists them.
func loadInKernel(t *testing.T, ruleset, fragment string) map[string]string {
	t.Helper()
	for _, bin := range []string{"nft", "unshare"} {
		if _, err := exec.LookPath(bin); err != nil {
			testenv.Unavailable(t, "%s not installed", bin)
		}
	}
	script := "nft -f - <<'RULESET'\n" + ruleset + "RULESET\n" +
		"nft -f - <<'FRAGMENT'\n" + fragment + "FRAGMENT\n" +
		"nft -j list table inet ostiole\n"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "unshare", "-Urn", "sh", "-c", script).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "uid_map") || strings.Contains(string(out), "Operation not permitted") {
			testenv.Unavailable(t, "unprivileged namespaces are not allowed here: %s", strings.TrimSpace(string(out)))
		}
		t.Fatalf("load failed: %v\n%s\n--- fragment ---\n%s", err, out, fragment)
	}
	var dump struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(out, &dump); err != nil {
		t.Fatalf("parse dump: %v\n%s", err, out)
	}
	sets := map[string]string{}
	for _, item := range dump.Nftables {
		if raw, ok := item["set"]; ok {
			var s struct {
				Name string          `json:"name"`
				Elem json.RawMessage `json:"elem"`
			}
			if err := json.Unmarshal(raw, &s); err == nil {
				sets[s.Name] = string(s.Elem)
			}
		}
	}
	return sets
}

func gatedConfig() *model.Config {
	cfg := config(
		model.Alias{Name: "a", Type: model.AliasHosts, Entries: []string{"http://example.invalid/a"}},
		model.Alias{Name: "b", Type: model.AliasHosts, Entries: []string{"http://example.invalid/b"}},
	)
	for _, name := range []string{"a", "b"} {
		cfg.Rules = append(cfg.Rules, model.Rule{ID: "not-" + name, Enabled: true, Zone: "wan", Action: model.ActionDrop,
			Protocol: model.ProtocolAny, Source: model.Endpoint{Alias: name, NotAddresses: true}})
	}
	return cfg
}

var (
	gateBlock = regexp.MustCompile(`(?m)^\tset alias_[a-z]+_ready \{\n(\t\t.*\n)*\t\}\n`)
	gateMatch = regexp.MustCompile(`meta mark @alias_[a-z]+_ready `)
)

// A table an older release loaded has no gates; the first push makes them.
func TestAFragmentGatesATableWithoutGatesInKernel(t *testing.T) {
	cfg := gatedConfig()
	ruleset, err := nft.RenderWithFeeds(cfg, map[string][]string{"a": {"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	older := gateMatch.ReplaceAllString(gateBlock.ReplaceAllString(ruleset, ""), "")
	if strings.Contains(older, "_ready") {
		t.Fatalf("the gates are still in the older ruleset:\n%s", older)
	}
	sets := loadInKernel(t, older, SetFragment(cfg, map[string][]string{"a": {"198.51.100.0/24"}}))
	if !strings.Contains(sets["alias_a_ready"], "4294967295") {
		t.Errorf("the gate was not made full: %q", sets["alias_a_ready"])
	}
	if _, ok := sets["alias_b_ready"]; ok {
		t.Errorf("an alias the push did not carry gained a gate: %q", sets["alias_b_ready"])
	}
}

// A push carries what the cache knows and nothing else: an alias it does
// not know keeps its list and its gate, and one known to be empty fills its
// gate over an empty list.
func TestAFragmentLeavesAnUnknownListInKernel(t *testing.T) {
	cfg := gatedConfig()
	ruleset, err := nft.RenderWithFeeds(cfg, map[string][]string{"a": {"192.0.2.0/24"}, "b": {"203.0.113.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	sets := loadInKernel(t, ruleset, SetFragment(cfg, map[string][]string{"a": {}}))
	if strings.Contains(sets["alias_a_v4"], "192.0.2.0") {
		t.Errorf("a list known to be empty kept its old entries: %s", sets["alias_a_v4"])
	}
	if !strings.Contains(sets["alias_a_ready"], "4294967295") {
		t.Errorf("a list known to be empty left its gate empty: %q", sets["alias_a_ready"])
	}
	if !strings.Contains(sets["alias_b_v4"], "203.0.113.0") || !strings.Contains(sets["alias_b_ready"], "4294967295") {
		t.Errorf("an alias the push did not carry changed: %q, %q", sets["alias_b_v4"], sets["alias_b_ready"])
	}
}

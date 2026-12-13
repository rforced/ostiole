package rulecheck

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
)

// base is a router with a lan zone that has anti-lockout, an external wan
// zone, an "ops" zone with no anti-lockout and no rules.
func base() *model.Config {
	cfg := router()
	cfg.Rules = nil
	cfg.Zones = append(cfg.Zones, model.Zone{Name: "ops"})
	return cfg
}

// draftOf is a copy of cfg with edit applied.
func draftOf(t *testing.T, cfg *model.Config, edit func(*model.Config)) *model.Config {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var out model.Config
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(&out)
	}
	return &out
}

func rule(id, zone string, action model.Action, proto model.Protocol) model.Rule {
	return model.Rule{ID: id, Enabled: true, Zone: zone, Action: action, Protocol: proto}
}

// adminAccept is an accept that lets anybody reach the SSH and web ports.
func adminAccept(id, zone string) model.Rule {
	r := rule(id, zone, model.ActionAccept, model.ProtocolTCP)
	r.Destination = model.Endpoint{Self: true, Ports: []string{"22", "9443"}}
	return r
}

func ruleNamed(cfg *model.Config, id string) *model.Rule {
	for i := range cfg.Rules {
		if cfg.Rules[i].ID == id {
			return &cfg.Rules[i]
		}
	}
	return nil
}

// summary lists the risks as kind/id:code,code, in the order given.
func summary(risks []Risk) []string {
	out := []string{}
	for _, r := range risks {
		out = append(out, r.Kind+"/"+r.ID+":"+strings.Join(r.Codes, ","))
	}
	return out
}

// codesOf are the codes of one item, nil when it has no risk.
func codesOf(risks []Risk, kind, id string) []string {
	for _, r := range risks {
		if r.Kind == kind && r.ID == id {
			return r.Codes
		}
	}
	return nil
}

func wantCodes(t *testing.T, name string, risks []Risk, kind, id string, want ...string) {
	t.Helper()
	if got := codesOf(risks, kind, id); !slices.Equal(got, want) {
		t.Errorf("%s: %s %s has codes %v, want %v (all: %v)", name, kind, id, got, want, summary(risks))
	}
}

func wantNothing(t *testing.T, name string, risks []Risk) {
	t.Helper()
	if len(risks) != 0 {
		t.Errorf("%s: risks = %v, want none", name, summary(risks))
	}
}

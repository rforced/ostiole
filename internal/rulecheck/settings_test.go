package rulecheck

import (
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
)

// settingsSaved is a router with SSH passwords on and a lan zone whose
// anti-lockout lists two sources.
func settingsSaved() *model.Config {
	cfg := base()
	cfg.System.Management.SSHPasswords = true
	cfg.Zones[1].AntiLockout = model.AntiLockout{Enabled: true, Sources: []string{"192.0.2.0/24", "198.51.100.5"}}
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "eth2", Zone: "lan", Enabled: true,
		IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}})
	return cfg
}

func TestSettingsRaisingMayLockOut(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		edit     func(*model.Config)
		kind, id string
	}{
		{"the web port changed", func(c *model.Config) { c.System.Management.WebPort = 8443 }, KindManagement, "webPort"},
		{"the SSH port changed", func(c *model.Config) { c.System.Management.SSHPort = 2222 }, KindManagement, "sshPort"},
		{"SSH passwords turned off", func(c *model.Config) { c.System.Management.SSHPasswords = false }, KindManagement, "sshPasswords"},
		{"anti-lockout turned off", func(c *model.Config) { c.Zones[1].AntiLockout.Enabled = false }, KindZone, "lan"},
	} {
		saved := settingsSaved()
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		wantCodes(t, tc.name, got, tc.kind, tc.id, CodeMayLockOut)
		if len(got) != 1 {
			t.Errorf("%s: risks = %v, want only that one", tc.name, summary(got))
		}
	}
}

func TestSettingsAZoneThatHadAntiLockoutAndIsGone(t *testing.T) {
	t.Parallel()
	saved := settingsSaved()
	draft := draftOf(t, saved, func(c *model.Config) { c.Zones = []model.Zone{c.Zones[0], c.Zones[2]} })
	wantCodes(t, "a deleted zone", DraftRisks(saved, draft), KindZone, "lan", CodeMayLockOut)
}

func TestSettingsSourcesNarrower(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		sources []string
		raised  bool
	}{
		{"a source removed", []string{"192.0.2.0/24"}, true},
		{"a source replaced", []string{"192.0.2.0/24", "198.51.100.77"}, true},
		{"a source added", []string{"192.0.2.0/24", "198.51.100.5", "203.0.113.0/24"}, false},
		{"the list emptied", nil, false},
		{"a source respelled", []string{"192.0.2.0/24", "198.51.100.5/32"}, false},
		{"a network written with host bits", []string{"192.0.2.9/24", "198.51.100.5"}, false},
		{"the order changed", []string{"198.51.100.5", "192.0.2.0/24"}, false},
		{"an entry that does not parse", []string{"192.0.2.0/24", "not an address"}, true},
	} {
		saved := settingsSaved()
		got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Zones[1].AntiLockout.Sources = tc.sources }))
		if tc.raised {
			wantCodes(t, tc.name, got, KindZone, "lan", CodeMayLockOut)
		} else {
			wantNothing(t, tc.name, got)
		}
	}
}

func TestSettingsSourcesNarrowerFromAnyAndOnlyWhileOn(t *testing.T) {
	t.Parallel()
	saved := settingsSaved()
	saved.Zones[1].AntiLockout.Sources = nil
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Zones[1].AntiLockout.Sources = []string{"192.0.2.0/24"} }))
	wantCodes(t, "any narrowed to a list", got, KindZone, "lan", CodeMayLockOut)

	off := settingsSaved()
	off.Zones[1].AntiLockout.Enabled = false
	wantNothing(t, "a list edited while it is off", DraftRisks(off, draftOf(t, off, func(c *model.Config) { c.Zones[1].AntiLockout.Sources = []string{"203.0.113.0/24"} })))
}

func TestSettingsThatLockNobodyOut(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
	}{
		{"a new certificate", func(c *model.Config) { c.System.Management.Certificate = "internal" }},
		{"SSH passwords turned on", func(c *model.Config) { c.System.Management.SSHPasswords = true }},
		{"anti-lockout turned on", func(c *model.Config) { c.Zones[2].AntiLockout = model.AntiLockout{Enabled: true} }},
		{"a hostname", func(c *model.Config) { c.System.Hostname = "other" }},
	} {
		saved := settingsSaved()
		saved.System.Management.SSHPasswords = tc.name != "SSH passwords turned on"
		wantNothing(t, tc.name, DraftRisks(saved, draftOf(t, saved, tc.edit)))
	}
}

func TestSettingsAnInterfaceJoiningThePrivateBlockedList(t *testing.T) {
	t.Parallel()
	saved := settingsSaved()
	saved.Interfaces[0].BlockPrivate = true
	if got := saved.AntiLockoutPrivateBlocked(); !slices.Equal(got, []string{"eth1"}) {
		t.Fatalf("the saved list = %v", got)
	}
	second := draftOf(t, saved, func(c *model.Config) { c.Interfaces[2].BlockPrivate = true })
	got := DraftRisks(saved, second)
	wantCodes(t, "a second interface", got, KindInterface, "eth2", CodeMayLockOut)
	if len(got) != 1 || got[0].Zone != "lan" {
		t.Errorf("risks = %+v, want eth2 in lan", got)
	}
	wantNothing(t, "an interface that was in already", DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Interfaces[0].Description = "Inside" })))
	wantNothing(t, "an interface that left", DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Interfaces[0].BlockPrivate = false })))
}

func TestSettingsWithNothingSavedRaiseNone(t *testing.T) {
	t.Parallel()
	draft := settingsSaved()
	draft.System.Management.WebPort = 8443
	for _, saved := range []*model.Config{nil, {}} {
		wantNothing(t, "nothing saved", DraftRisks(saved, draft))
	}
}

func TestSettingsAManagementPortToOrFromZero(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		was, now   uint16
		id, phrase string
	}{
		{"the web port to zero", 8443, 0, "webPort", "set to 0"},
		{"the web port from the default to zero", model.DefaultWebPort, 0, "webPort", "set to 0"},
		{"the web port from zero to another", 0, 8443, "webPort", "changed"},
		{"the web port from zero to the default", 0, model.DefaultWebPort, "", ""},
		{"the web port changed", 8443, 9000, "webPort", "changed"},
		{"the SSH port to zero", 2222, 0, "sshPort", "set to 0"},
		{"the SSH port from zero to another", 0, 2222, "sshPort", "changed"},
		{"the SSH port from zero to the default", 0, 22, "", ""},
	} {
		saved := settingsSaved()
		set := func(c *model.Config, v uint16) {
			if strings.HasPrefix(tc.name, "the web") {
				c.System.Management.WebPort = v
			} else {
				c.System.Management.SSHPort = v
			}
		}
		set(saved, tc.was)
		got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { set(c, tc.now) }))
		if tc.id == "" {
			wantNothing(t, tc.name, got)
			continue
		}
		wantCodes(t, tc.name, got, KindManagement, tc.id, CodeMayLockOut)
		if len(got) != 1 || !strings.Contains(got[0].Text, tc.phrase) {
			t.Errorf("%s: %+v, want the sentence to say %q", tc.name, got, tc.phrase)
		}
	}
}

package rulecheck

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
)

const marker = "MARKER-secret-text"

// markedSaved and markedDraft carry the marker in every description and name a
// risk could be tempted to quote, and between them raise every code.
func markedConfigs(t *testing.T) (saved, draft *model.Config) {
	t.Helper()
	saved = base()
	saved.Zones[0].Description = marker
	saved.Zones[1].AntiLockout.Sources = []string{"192.0.2.0/24", "198.51.100.5"}
	for i := range saved.Interfaces {
		saved.Interfaces[i].Description = marker
	}
	saved.System.Management.SSHPasswords = true
	saved.Aliases = []model.Alias{{Name: "friends", Type: model.AliasHosts, Description: marker, Entries: []string{"198.51.100.0/24"}}}
	lostIn := adminAccept("lost-in", "ops")
	lostBlock := rule("lost-block", "wan", model.ActionDrop, model.ProtocolTCP)
	lostBlock.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}
	later := wanAccept("later")
	gone := wanAccept("gone")
	gone.Zone = "lan"
	lanBlock := rule("lan-block-lost", "ops", model.ActionDrop, model.ProtocolUDP)
	lanBlock.Destination = model.Endpoint{Addresses: []string{"192.0.2.81"}}
	lanLater := rule("lan-later", "ops", model.ActionAccept, model.ProtocolUDP)
	lanLater.Destination = model.Endpoint{Addresses: []string{"192.0.2.82"}}
	saved.Rules = []model.Rule{lostIn, lostBlock, later, gone, lanBlock, lanLater}
	for i := range saved.Rules {
		saved.Rules[i].Description = marker
	}

	draft = draftOf(t, saved, func(c *model.Config) {
		c.Rules = []model.Rule{later, lanLater}
		c.Rules[0].Description, c.Rules[1].Description = marker, marker
		open := rule("new-open", "wan", model.ActionAccept, model.ProtocolAny)
		toMe := rule("to-me", "lan", model.ActionAccept, model.ProtocolTCP)
		toMe.Destination = model.Endpoint{Addresses: []string{"192.0.2.1"}}
		lanDrop := rule("new-drop", "lan", model.ActionDrop, model.ProtocolUDP)
		wanDrop := rule("new-wan-drop", "wan", model.ActionDrop, model.ProtocolUDP)
		wanDrop.Destination = model.Endpoint{Addresses: []string{"198.51.100.7"}}
		for _, r := range []model.Rule{open, toMe, lanDrop, wanDrop} {
			r.Description = marker
			c.Rules = append(c.Rules, r)
		}
		c.NAT.PortForwards = []model.PortForward{
			{ID: "f-ssh", Description: marker, Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"22"}, Target: "192.0.2.50"},
		}
		c.NAT.OneToOne = []model.OneToOneNAT{{ID: "m-wan", Description: marker, Enabled: true, Zone: "wan", External: "198.51.100.9", Internal: "192.0.2.51"}}
		c.Services.UPnP.Enabled = true
		c.System.Management.WebPort = 8443
		c.System.Management.SSHPort = 2222
		c.System.Management.SSHPasswords = false
		c.Zones[1].AntiLockout.Sources = []string{"192.0.2.0/24"}
		c.Zones[2].AntiLockout = model.AntiLockout{}
		c.Interfaces[0].BlockPrivate = true
		c.Zones[0].AntiLockout = model.AntiLockout{Enabled: true}
		c.Interfaces[1].Zone = "ops"
	})
	return saved, draft
}

func TestRiskTextHoldsIdsAndNamesOnly(t *testing.T) {
	t.Parallel()
	saved, draft := markedConfigs(t)
	saved.Interfaces[0].BlockPrivate = false
	risks := DraftRisks(saved, draft)

	seen := map[string]bool{}
	for _, r := range risks {
		for _, c := range r.Codes {
			seen[c] = true
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{marker, "192.0.2", "198.51.100", "203.0.113", "2001:db8"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("risk %s/%s holds %q: %s", r.Kind, r.ID, leak, raw)
			}
		}
		if r.Text == "" || !strings.HasSuffix(r.Text, ".") || len(r.Codes) == 0 {
			t.Errorf("risk %s/%s = %+v", r.Kind, r.ID, r)
		}
		if r.ID != "" && r.Kind != KindManagement && !strings.Contains(r.Text, r.ID) {
			t.Errorf("risk %s/%s does not name its item: %q", r.Kind, r.ID, r.Text)
		}
	}
	for _, code := range codeOrder {
		if !seen[code] {
			t.Errorf("no risk carries %s: %v", code, summary(risks))
		}
	}
}

func TestRisksTextHoldsIdsAndNamesOnly(t *testing.T) {
	t.Parallel()
	_, draft := markedConfigs(t)
	for _, r := range Risks(draft) {
		if strings.Contains(r.Text, marker) || strings.Contains(r.Text, "192.0.2") || strings.Contains(r.Text, "198.51.100") {
			t.Errorf("risk %s/%s: %q", r.Kind, r.ID, r.Text)
		}
	}
}

func TestRiskJSONShape(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Rules = []model.Rule{wanAccept("open-web")}
	raw, err := json.Marshal(DraftRisks(base(), saved))
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"kind":"rule","id":"open-web","zone":"wan","codes":["opens_wan"],"text":"Rule open-web lets traffic in from the external zone wan."}]`
	if string(raw) != want {
		t.Errorf("json = %s\nwant   %s", raw, want)
	}
	raw, _ = json.Marshal(DraftRisks(base(), base()))
	if string(raw) != "[]" {
		t.Errorf("no risks = %s, want []", raw)
	}
}

func TestCodesOfOneItemKeepTheirOrderAndTextMerges(t *testing.T) {
	t.Parallel()
	cfg := base()
	r := rule("everything", "wan", model.ActionAccept, model.ProtocolAny)
	r.Destination = model.Endpoint{Self: true}
	cfg.Rules = []model.Rule{r}
	got := Risks(cfg)
	if len(got) != 1 || !slices.Equal(got[0].Codes, []string{CodeOpensWAN, CodeRouterItself}) {
		t.Fatalf("risks = %+v", got)
	}
	if want := "Rule everything lets traffic in from the external zone wan. Rule everything has this router itself as its destination."; got[0].Text != want {
		t.Errorf("text = %q, want %q", got[0].Text, want)
	}
}

func TestAListEmptyOnOneSideAndMissingOnTheOtherIsNoChange(t *testing.T) {
	t.Parallel()
	saved := base()
	saved.Rules = []model.Rule{wanAccept("open-web")}
	saved.NAT.PortForwards = []model.PortForward{{ID: "f", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"8080"}}}
	draft := draftOf(t, saved, func(c *model.Config) {
		c.Rules[0].Source.Ports = []string{}
		c.Rules[0].Destination.Addresses = slices.Clone(c.Rules[0].Destination.Addresses)
	})
	wantNothing(t, "empty lists", DraftRisks(saved, draft))
}

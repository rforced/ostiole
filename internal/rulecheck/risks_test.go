package rulecheck

import (
	"slices"
	"testing"

	"ostiole/internal/model"
)

func TestRisksOfOneConfiguration(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.Aliases = []model.Alias{hostsAlias("trusted", "198.51.100.0/24")}
	web := rule("wan-web", "wan", model.ActionAccept, model.ProtocolTCP)
	web.Destination = model.Endpoint{Addresses: []string{"192.0.2.80"}, Ports: []string{"443"}}
	off := web
	off.ID, off.Enabled = "wan-off", false
	everywhere := rule("lan-all", "lan", model.ActionAccept, model.ProtocolAny)
	out := everywhere
	out.ID, out.DestZone = "lan-out", "wan"
	toRouter := rule("to-router", "lan", model.ActionAccept, model.ProtocolTCP)
	toRouter.Destination = model.Endpoint{Addresses: []string{"192.0.2.1"}}
	blockSSH := rule("lan-block-ssh", "lan", model.ActionDrop, model.ProtocolTCP)
	blockSSH.Destination = model.Endpoint{Self: true, Ports: []string{"22"}}
	blockOther := rule("wan-block-ntp", "wan", model.ActionDrop, model.ProtocolUDP)
	blockOther.Destination = model.Endpoint{Addresses: []string{"198.51.100.7"}, Ports: []string{"123"}}
	blockWeb := rule("wan-block-web", "wan", model.ActionReject, model.ProtocolTCP)
	blockWeb.Destination = model.Endpoint{Self: true, Ports: []string{"9443"}}
	lanBlock := rule("lan-block", "lan", model.ActionDrop, model.ProtocolUDP)
	lanBlock.Destination = model.Endpoint{Addresses: []string{"203.0.113.5"}}
	cfg.Rules = []model.Rule{web, off, everywhere, out, toRouter, blockSSH, blockOther, blockWeb, lanBlock}
	cfg.NAT.PortForwards = []model.PortForward{
		{ID: "f-app", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"8080"}, Target: "192.0.2.50"},
		{ID: "f-ssh", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"22"}, Target: "192.0.2.50"},
		{ID: "f-udp", Enabled: true, Zone: "wan", Protocol: model.ProtocolUDP, Ports: []string{"22"}, Target: "192.0.2.50"},
		{ID: "f-lan", Enabled: true, Zone: "lan", Protocol: model.ProtocolTCP, Ports: []string{"9443"}, Target: "192.0.2.50"},
		{ID: "f-off", Enabled: false, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"8081"}, Target: "192.0.2.50"},
	}
	cfg.NAT.OneToOne = []model.OneToOneNAT{
		{ID: "m-wan", Enabled: true, Zone: "wan", External: "198.51.100.9", Internal: "192.0.2.51"},
		{ID: "m-off", Enabled: false, Zone: "wan", External: "198.51.100.10", Internal: "192.0.2.52"},
	}
	cfg.Services.UPnP.Enabled = true

	want := []string{
		"rule/wan-web:opens_wan",
		"rule/lan-all:any_to_any",
		"rule/to-router:router_itself",
		"rule/lan-block-ssh:may_lock_out,router_itself",
		"rule/wan-block-web:may_lock_out,router_itself",
		"rule/lan-block:may_lock_out",
		"portForward/f-app:opens_wan",
		"portForward/f-ssh:opens_wan,may_lock_out",
		"portForward/f-udp:opens_wan",
		"portForward/f-lan:may_lock_out",
		"oneToOne/m-wan:opens_wan",
		"upnp/:opens_wan",
	}
	if got := summary(Risks(cfg)); !slices.Equal(got, want) {
		t.Errorf("risks:\n got %v\nwant %v", got, want)
	}
	if got := Risks(nil); got == nil || len(got) != 0 {
		t.Errorf("no configuration = %#v, want an empty list", got)
	}
}

func TestRisksTurnedOffByDisabling(t *testing.T) {
	t.Parallel()
	cfg := base()
	r := rule("wan-all", "wan", model.ActionAccept, model.ProtocolAny)
	cfg.Rules = []model.Rule{r}
	cfg.NAT.PortForwards = []model.PortForward{{ID: "f", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"22"}}}
	cfg.NAT.OneToOne = []model.OneToOneNAT{{ID: "m", Enabled: true, Zone: "wan"}}
	cfg.Services.UPnP.Enabled = true
	if got := len(Risks(cfg)); got != 4 {
		t.Fatalf("risks = %d, want 4", got)
	}
	cfg.Rules[0].Enabled = false
	cfg.NAT.PortForwards[0].Enabled = false
	cfg.NAT.OneToOne[0].Enabled = false
	cfg.Services.UPnP.Enabled = false
	wantNothing(t, "everything disabled", Risks(cfg))
}

func TestRisksSeeAnAliasThatReachesTheManagementPorts(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.Aliases = []model.Alias{portsAlias("svc", "8080")}
	r := rule("wan-block", "wan", model.ActionDrop, model.ProtocolTCP)
	r.Destination = model.Endpoint{Self: true, PortAlias: "svc"}
	cfg.Rules = []model.Rule{r}
	wantCodes(t, "an alias of other ports", Risks(cfg), KindRule, "wan-block", CodeRouterItself)
	cfg.Aliases[0].Entries = []string{"8080", "22"}
	wantCodes(t, "an alias that holds the SSH port", Risks(cfg), KindRule, "wan-block", CodeMayLockOut, CodeRouterItself)
}

func TestRisksOfAMappingOfTheRoutersOwnAddress(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.NAT.OneToOne = []model.OneToOneNAT{
		{ID: "m-own", Enabled: true, Zone: "wan", External: "192.0.2.1", Internal: "192.0.2.51"},
		{ID: "m-own6", Enabled: true, Zone: "wan", External: "2001:db8::1", Internal: "2001:db8::51"},
		{ID: "m-other", Enabled: true, Zone: "wan", External: "198.51.100.9", Internal: "192.0.2.52"},
		{ID: "m-off", Enabled: false, Zone: "wan", External: "192.0.2.1", Internal: "192.0.2.53"},
	}
	want := []string{"oneToOne/m-own:opens_wan,may_lock_out", "oneToOne/m-own6:opens_wan,may_lock_out", "oneToOne/m-other:opens_wan"}
	if got := summary(Risks(cfg)); !slices.Equal(got, want) {
		t.Errorf("risks = %v, want %v", got, want)
	}
	cfg.Interfaces[0].Enabled = false
	want = []string{"oneToOne/m-own:opens_wan", "oneToOne/m-own6:opens_wan", "oneToOne/m-other:opens_wan"}
	if got := summary(Risks(cfg)); !slices.Equal(got, want) {
		t.Errorf("an interface that is off: %v, want %v", got, want)
	}
}

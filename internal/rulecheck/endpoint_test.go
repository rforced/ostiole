package rulecheck

import (
	"strconv"
	"testing"

	"ostiole/internal/model"
)

// router is a starter router: web port 9443, SSH port 22, a lan zone with
// anti-lockout and an external wan zone.
func router() *model.Config {
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.Interfaces[0].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8::1/64"}
	return cfg
}

func hostsAlias(name string, entries ...string) model.Alias {
	return model.Alias{Name: name, Type: model.AliasHosts, Entries: entries}
}

func portsAlias(name string, entries ...string) model.Alias {
	return model.Alias{Name: name, Type: model.AliasPorts, Entries: entries}
}

func TestAnyEndpoint(t *testing.T) {
	t.Parallel()
	cfg := router()
	cfg.Aliases = []model.Alias{
		hostsAlias("everything", "0.0.0.0/0"),
		hostsAlias("six", "::/0"),
		hostsAlias("some", "198.51.100.0/24"),
		{Name: "empty", Type: model.AliasHosts},
		{Name: "fetched", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/a.txt"}},
		{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"NL"}},
	}
	for _, tc := range []struct {
		name string
		e    model.Endpoint
		want bool
	}{
		{"nothing set", model.Endpoint{}, true},
		{"a port only", model.Endpoint{Ports: []string{"80"}}, true},
		{"an address", model.Endpoint{Addresses: []string{"198.51.100.7"}}, false},
		{"an IPv4 /0", model.Endpoint{Addresses: []string{"0.0.0.0/0"}}, true},
		{"an IPv6 /0", model.Endpoint{Addresses: []string{"::/0"}}, true},
		{"a /0 among others", model.Endpoint{Addresses: []string{"198.51.100.7", "0.0.0.0/0"}}, true},
		{"a /0 in its alias", model.Endpoint{Alias: "everything"}, true},
		{"an IPv6 /0 in its alias", model.Endpoint{Alias: "six"}, true},
		{"an alias of networks", model.Endpoint{Alias: "some"}, false},
		{"an empty alias", model.Endpoint{Alias: "empty"}, false},
		{"an inverted empty alias", model.Endpoint{Alias: "empty", NotAddresses: true}, true},
		{"an inverted alias with entries", model.Endpoint{Alias: "some", NotAddresses: true}, false},
		{"an inverted fetched alias", model.Endpoint{Alias: "fetched", NotAddresses: true}, false},
		{"an inverted country alias", model.Endpoint{Alias: "countries", NotAddresses: true}, false},
		{"an alias that is not there", model.Endpoint{Alias: "gone"}, false},
		{"an inverted alias that is not there", model.Endpoint{Alias: "gone", NotAddresses: true}, false},
		{"the router", model.Endpoint{Self: true}, false},
		{"a peer", model.Endpoint{Peer: "wg0/laptop"}, false},
	} {
		if got := AnyEndpoint(InConfig(cfg), tc.e); got != tc.want {
			t.Errorf("%s: any = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNamesRouterAndCoversRouter(t *testing.T) {
	t.Parallel()
	cfg := router()
	cfg.Aliases = []model.Alias{
		hostsAlias("gateway", "192.0.2.1"),
		hostsAlias("others", "198.51.100.0/24"),
		{Name: "fetched", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/a.txt"}},
		{Name: "empty", Type: model.AliasHosts},
	}
	for _, tc := range []struct {
		name         string
		e            model.Endpoint
		names, cover bool
	}{
		{"self", model.Endpoint{Self: true}, true, true},
		{"not self", model.Endpoint{Self: true, NotAddresses: true}, false, false},
		{"its address", model.Endpoint{Addresses: []string{"192.0.2.1"}}, true, true},
		{"its IPv6 address", model.Endpoint{Addresses: []string{"2001:db8::1"}}, true, true},
		{"its IPv6 address with a zone", model.Endpoint{Addresses: []string{"2001:db8::1%eth1"}}, true, true},
		{"its network", model.Endpoint{Addresses: []string{"192.0.2.0/24"}}, true, true},
		{"a /0", model.Endpoint{Addresses: []string{"0.0.0.0/0"}}, false, true},
		{"another host", model.Endpoint{Addresses: []string{"198.51.100.7"}}, false, false},
		{"an alias that lists it", model.Endpoint{Alias: "gateway"}, true, true},
		{"an alias that does not", model.Endpoint{Alias: "others"}, false, false},
		{"a fetched alias", model.Endpoint{Alias: "fetched"}, false, true},
		{"everything but others", model.Endpoint{Alias: "others", NotAddresses: true}, false, true},
		{"an empty alias", model.Endpoint{Alias: "empty"}, false, false},
		{"an inverted empty alias", model.Endpoint{Alias: "empty", NotAddresses: true}, false, true},
		{"nothing set", model.Endpoint{}, false, true},
	} {
		alias := InConfig(cfg)
		if got := NamesRouter(cfg, alias, tc.e); got != tc.names {
			t.Errorf("%s: names = %v, want %v", tc.name, got, tc.names)
		}
		if got := CoversRouter(cfg, alias, tc.e); got != tc.cover {
			t.Errorf("%s: covers = %v, want %v", tc.name, got, tc.cover)
		}
	}
}

func TestCoversManagement(t *testing.T) {
	t.Parallel()
	cfg := router()
	cfg.Aliases = []model.Alias{
		portsAlias("mgmt", "22", "8000-9999"),
		portsAlias("web", "80", "443"),
		portsAlias("none"),
		{Name: "fetched", Type: model.AliasPorts, Entries: []string{"https://lists.example.com/p.txt"}},
		{Name: "unset", Type: model.AliasPorts},
	}
	cfg.Aliases[2].Entries = []string{}
	to := func(d model.Endpoint, proto model.Protocol) *model.Rule {
		d.Self = true
		return &model.Rule{Action: model.ActionDrop, Protocol: proto, Destination: d}
	}
	for _, tc := range []struct {
		name string
		r    *model.Rule
		want bool
	}{
		{"no ports", to(model.Endpoint{}, model.ProtocolAny), true},
		{"the web port", to(model.Endpoint{Ports: []string{"9443"}}, model.ProtocolTCP), true},
		{"a range holding the SSH port", to(model.Endpoint{Ports: []string{"20-30"}}, model.ProtocolTCPUDP), true},
		{"other ports", to(model.Endpoint{Ports: []string{"80", "443"}}, model.ProtocolTCP), false},
		{"every port but others", to(model.Endpoint{Ports: []string{"80"}, NotPorts: true}, model.ProtocolTCP), true},
		{"every port but the two", to(model.Endpoint{Ports: []string{"22", "9443"}, NotPorts: true}, model.ProtocolTCP), false},
		{"UDP only", to(model.Endpoint{Ports: []string{"22"}}, model.ProtocolUDP), false},
		{"ICMP", to(model.Endpoint{}, model.ProtocolICMP), false},
		{"a ports alias that holds one", to(model.Endpoint{PortAlias: "mgmt"}, model.ProtocolTCP), true},
		{"a ports alias that holds none", to(model.Endpoint{PortAlias: "web"}, model.ProtocolTCP), false},
		{"an empty ports alias", to(model.Endpoint{PortAlias: "none"}, model.ProtocolTCP), false},
		{"an inverted empty ports alias", to(model.Endpoint{PortAlias: "none", NotPorts: true}, model.ProtocolTCP), true},
		{"a fetched ports alias", to(model.Endpoint{PortAlias: "fetched"}, model.ProtocolTCP), true},
		{"a ports alias with no entries key", to(model.Endpoint{PortAlias: "unset"}, model.ProtocolTCP), true},
		{"a destination zone", &model.Rule{Action: model.ActionDrop, Protocol: model.ProtocolTCP, DestZone: "wan"}, false},
		{"another host", &model.Rule{Action: model.ActionDrop, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Addresses: []string{"198.51.100.7"}, Ports: []string{"22"}}}, false},
		{"an accept is read the same", &model.Rule{Action: model.ActionAccept, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Self: true, Ports: []string{"22"}}}, true},
	} {
		if got := CoversManagement(cfg, InConfig(cfg), tc.r); got != tc.want {
			t.Errorf("%s: covers = %v, want %v", tc.name, got, tc.want)
		}
	}

	cfg.System.Management = model.Management{}
	if !HoldsManagement(cfg, []string{"22"}, false) || !HoldsManagement(cfg, []string{strconv.Itoa(model.DefaultWebPort)}, false) {
		t.Error("a zero port holds its default")
	}
}

func TestCheckRuleKeepsTheOrderAndTheDestZoneRule(t *testing.T) {
	t.Parallel()
	cfg := router()
	wan := &model.Rule{Zone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolAny}
	if got := CheckRule(cfg, InConfig(cfg), wan); got != (RuleHits{OpensWAN: true, AnyToAny: true}) {
		t.Errorf("an open accept on the wan = %+v", got)
	}
	out := &model.Rule{Zone: "lan", DestZone: "wan", Action: model.ActionAccept, Protocol: model.ProtocolAny}
	if got := CheckRule(cfg, InConfig(cfg), out); got != (RuleHits{}) {
		t.Errorf("a rule with a destination zone = %+v", got)
	}
	drop := &model.Rule{Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolTCP, Destination: model.Endpoint{Self: true, Ports: []string{"22"}}}
	if got := CheckRule(cfg, InConfig(cfg), drop); got != (RuleHits{RouterItself: true, MayLockOut: true}) {
		t.Errorf("a drop to the router's SSH port = %+v", got)
	}
	reject := &model.Rule{Zone: "lan", Action: model.ActionReject, Protocol: model.ProtocolUDP, Destination: model.Endpoint{Addresses: []string{"198.51.100.7"}}}
	if got := CheckRule(cfg, InConfig(cfg), reject); got != (RuleHits{MayLockOut: true}) {
		t.Errorf("a reject in an anti-lockout zone = %+v", got)
	}
	if got := CheckRule(cfg, nil, &model.Rule{Zone: "wan", Action: model.ActionAccept, Destination: model.Endpoint{Alias: "gone"}}); got != (RuleHits{OpensWAN: true}) {
		t.Errorf("no alias lookup = %+v", got)
	}
}

func TestCheckForward(t *testing.T) {
	t.Parallel()
	cfg := router()
	for _, tc := range []struct {
		name string
		f    model.PortForward
		want ForwardHits
	}{
		{"a web server", model.PortForward{Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"8080"}}, ForwardHits{OpensWAN: true}},
		{"the SSH port", model.PortForward{Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"22"}}, ForwardHits{OpensWAN: true, MayLockOut: true}},
		{"the SSH port over UDP", model.PortForward{Zone: "wan", Protocol: model.ProtocolUDP, Ports: []string{"22"}}, ForwardHits{OpensWAN: true}},
		{"the web port from the lan", model.PortForward{Zone: "lan", Protocol: model.ProtocolTCP, Ports: []string{"9443"}}, ForwardHits{MayLockOut: true}},
		{"a zone that is not there", model.PortForward{Zone: "gone", Protocol: model.ProtocolTCP, Ports: []string{"80"}}, ForwardHits{}},
	} {
		if got := CheckForward(cfg, &tc.f); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestRouterAddressesAreThoseOfEnabledInterfaces(t *testing.T) {
	t.Parallel()
	cfg := router()
	cfg.Interfaces[0].Enabled = false
	d := model.Endpoint{Addresses: []string{"192.0.2.1"}}
	if NamesRouter(cfg, InConfig(cfg), d) || CoversRouter(cfg, InConfig(cfg), d) {
		t.Error("the address of an interface that is off names the router")
	}
	cfg.Interfaces[0].Enabled = true
	if !NamesRouter(cfg, InConfig(cfg), d) {
		t.Error("the address of an interface that is on does not name the router")
	}
}

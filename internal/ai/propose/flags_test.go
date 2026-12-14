package propose

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
)

// codesWithout lists an item's flag codes less the ones named.
func codesWithout(it Item, skip ...string) []string {
	var out []string
	for _, c := range codes(it) {
		if !slices.Contains(skip, c) {
			out = append(out, c)
		}
	}
	return out
}

func TestFlagsOnRules(t *testing.T) {
	cfg, devs := fixture(t)
	mgmt := cfg.System.Management
	if mgmt.WebPort == 0 || mgmt.SSHPort != 22 {
		t.Fatalf("management ports = %+v", mgmt)
	}
	toSelf := func(ports ...string) func(*model.Rule) {
		return func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination = model.Endpoint{Self: true, Ports: ports}
		}
	}
	cases := []struct {
		name string
		zone string
		f    func(*model.Rule)
		want []string
	}{
		{"accept in an external zone", "wan", func(r *model.Rule) { r.Destination.Ports = []string{"443"} }, []string{FlagOpensWAN, FlagAnyToAny}},
		{"drop in an external zone", "wan", func(r *model.Rule) { r.Action = model.ActionDrop; r.Destination.Ports = []string{"25"} }, nil},
		{"any to any", "guest", nil, []string{FlagAnyToAny}},
		{"any to any needs both sides open", "guest", func(r *model.Rule) { r.Source.Addresses = []string{"192.168.20.0/24"} }, nil},
		{"any to a zone is not any to any", "guest", func(r *model.Rule) { r.DestZone = "wan" }, nil},
		{"an alias is not any", "guest", func(r *model.Rule) { r.Destination.Alias = "printers" }, nil},
		{"accept to the router", "guest", func(r *model.Rule) { r.Destination = model.Endpoint{Self: true, Ports: []string{"22"}} }, []string{FlagRouterItself}},
		{"drop in an anti-lockout zone", "lan", func(r *model.Rule) { r.Action = model.ActionReject; r.Destination.Alias = "printers" }, []string{FlagMayLockOut}},
		{"drop to the router's web port", "guest", toSelf("9443"), []string{FlagRouterItself, FlagMayLockOut}},
		{"drop to the router's ssh port in a range", "guest", toSelf("20-30"), []string{FlagRouterItself, FlagMayLockOut}},
		{"drop to the router on another port", "guest", toSelf("8080"), []string{FlagRouterItself}},
		{"drop to the router on every port but one", "guest", func(r *model.Rule) {
			toSelf("22")(r)
			r.Destination.NotPorts = true
		}, []string{FlagRouterItself, FlagMayLockOut}},
		{"drop to the router by a port alias", "guest", func(r *model.Rule) {
			toSelf()(r)
			r.Destination.PortAlias = "adminports"
		}, []string{FlagRouterItself, FlagMayLockOut}},
		{"drop to the router by a harmless port alias", "guest", func(r *model.Rule) {
			toSelf()(r)
			r.Destination.PortAlias = "webports"
		}, []string{FlagRouterItself}},
		{"drop udp to the router", "guest", func(r *model.Rule) { toSelf("22")(r); r.Protocol = model.ProtocolUDP }, []string{FlagRouterItself}},
		{"drop anything anywhere on tcp", "guest", func(r *model.Rule) { r.Action = model.ActionDrop }, []string{FlagMayLockOut}},
		{"drop a port nowhere near", "guest", func(r *model.Rule) { r.Action = model.ActionDrop; r.Destination.Ports = []string{"25"} }, nil},
		{"drop to a zone", "guest", func(r *model.Rule) { r.Action = model.ActionDrop; r.DestZone = "wan" }, nil},
		{"drop to every address but one", "guest", func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination = model.Endpoint{Addresses: []string{"192.0.2.99"}, NotAddresses: true}
		}, []string{FlagMayLockOut}},
		{"drop to everything but the router", "guest", func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination = model.Endpoint{Self: true, NotAddresses: true}
		}, nil},
		{"drop to the router's interface address", "guest", func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination.Addresses = []string{"192.168.20.1"}
		}, []string{FlagRouterItself, FlagMayLockOut}},
		{"drop to a subnet the router sits in", "guest", func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination.Addresses = []string{"192.168.20.0/24"}
		}, []string{FlagRouterItself, FlagMayLockOut}},
		{"drop to a host in the router's subnet", "guest", func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination.Addresses = []string{"192.168.20.9"}
		}, nil},
		{"accept to the router's interface address", "guest", func(r *model.Rule) { r.Destination.Addresses = []string{"192.168.1.1"} }, []string{FlagRouterItself}},
		{"accept to a prefix that holds the router's address", "guest", func(r *model.Rule) { r.Destination.Addresses = []string{"192.168.0.0/16"} }, []string{FlagRouterItself}},
		{"any to any as 0.0.0.0/0", "guest", func(r *model.Rule) {
			r.Source.Addresses, r.Destination.Addresses = []string{"0.0.0.0/0"}, []string{"0.0.0.0/0"}
		}, []string{FlagAnyToAny}},
		{"any to any as ::/0", "guest", func(r *model.Rule) {
			r.Source.Addresses, r.Destination.Addresses = []string{"::/0"}, []string{"::/0"}
		}, []string{FlagAnyToAny}},
		{"drop to 0.0.0.0/0 on tcp", "guest", func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination.Addresses = []string{"0.0.0.0/0"}
		}, []string{FlagMayLockOut}},
		{"a negated 0.0.0.0/0 is nothing", "guest", func(r *model.Rule) {
			r.Source.Addresses, r.Destination.Addresses, r.Destination.NotAddresses = []string{"0.0.0.0/0"}, []string{"0.0.0.0/0"}, true
		}, nil},
		{"any to negated 0.0.0.0/0 opens IPv6", "guest", func(r *model.Rule) {
			r.Destination.Addresses, r.Destination.NotAddresses = []string{"0.0.0.0/0"}, true
		}, []string{FlagAnyToAny}},
		{"0.0.0.0/0 to ::/0 never meet", "guest", func(r *model.Rule) {
			r.Source.Addresses, r.Destination.Addresses = []string{"0.0.0.0/0"}, []string{"::/0"}
		}, nil},
		{"drop to a named alias", "guest", func(r *model.Rule) { r.Action = model.ActionDrop; r.Destination.Alias = "printers" }, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Proposal{Items: []Item{ruleItem(c.zone, c.f)}}
			flagsOf(cfg, devs, "", p)
			if got := codesWithout(p.Items[0], FlagInventedLiteral); !reflect.DeepEqual(got, c.want) {
				t.Errorf("flags = %v, want %v", got, c.want)
			}
		})
	}
}

// The ruleset matches addresses not in a hand-written alias with no entries
// as every address, so a rule on them is as wide as one with no address.
func TestFlagsAnyToAnyThroughAnInvertedEmptyAlias(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Aliases = append(cfg.Aliases,
		model.Alias{Name: "nobody", Type: model.AliasHosts},
		model.Alias{Name: "both_families", Type: model.AliasHosts, Entries: []string{"192.0.2.10", "2001:db8::10"}},
		model.Alias{Name: "feed", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/x.txt"}},
		model.Alias{Name: "nowhere", Type: model.AliasGeoIP},
		model.Alias{Name: "no_ports", Type: model.AliasPorts})
	for _, c := range []struct {
		alias string
		not   bool
		want  []string
	}{
		{"nobody", true, []string{FlagAnyToAny}},
		{"nobody", false, nil},
		{"printers", true, []string{FlagAnyToAny}},
		{"both_families", true, nil},
		{"feed", true, nil},
		{"nowhere", true, nil},
		{"no_ports", true, nil},
		{"missing", true, nil},
	} {
		p := &Proposal{Items: []Item{ruleItem("guest", func(r *model.Rule) {
			r.Source = model.Endpoint{Alias: c.alias, NotAddresses: c.not}
		})}}
		flagsOf(cfg, devs, "", p)
		if got := codesWithout(p.Items[0], FlagInventedLiteral); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s, inverted %v: flags = %v, want %v", c.alias, c.not, got, c.want)
		}
	}
	toNobody := &Proposal{Items: []Item{ruleItem("guest", func(r *model.Rule) {
		r.Destination = model.Endpoint{Alias: "nobody", NotAddresses: true}
	})}}
	flagsOf(cfg, devs, "", toNobody)
	if got := codesWithout(toNobody.Items[0], FlagInventedLiteral); !reflect.DeepEqual(got, []string{FlagAnyToAny}) {
		t.Errorf("to anything not in nobody: flags = %v", got)
	}
	proposed := &Proposal{Items: []Item{
		aliasItem("fresh", model.AliasHosts),
		ruleItem("guest", func(r *model.Rule) { r.Source = model.Endpoint{Alias: "fresh", NotAddresses: true} }),
	}}
	flagsOf(cfg, devs, "", proposed)
	if got := codesWithout(proposed.Items[1], FlagInventedLiteral); !reflect.DeepEqual(got, []string{FlagAnyToAny}) {
		t.Errorf("not in a proposed empty alias: flags = %v", got)
	}
}

func TestFlagsAZonedDraftEntryStillNamesTheRouter(t *testing.T) {
	cfg, devs := fixture(t)
	for i := range cfg.Interfaces {
		if cfg.Interfaces[i].Name == "eth2" {
			cfg.Interfaces[i].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:20::1/64"}
		}
	}
	cfg.Aliases = append(cfg.Aliases,
		model.Alias{Name: "zoned", Type: model.AliasHosts, Entries: []string{"2001:db8:20::1%eth2"}},
		model.Alias{Name: "elsewhere", Type: model.AliasHosts, Entries: []string{"2001:db8:99::1%eth2"}})
	drop := func(alias string) Item {
		return ruleItem("guest", func(r *model.Rule) { r.Action = model.ActionDrop; r.Destination.Alias = alias })
	}
	p := &Proposal{Items: []Item{drop("zoned"), drop("elsewhere")}}
	flagsOf(cfg, devs, "", p)
	if got := codes(p.Items[0]); !reflect.DeepEqual(got, []string{FlagRouterItself, FlagMayLockOut}) {
		t.Errorf("a zoned entry for the router's address: flags = %v", got)
	}
	if got := codes(p.Items[1]); got != nil {
		t.Errorf("a zoned entry for another address: flags = %v", got)
	}
	cfg.Services.DHCP.StaticLeases = append(cfg.Services.DHCP.StaticLeases, model.StaticLease{MAC: "00:00:5e:00:53:30", IP: "fe80::7%eth1", Hostname: "pinned"})
	if !staticAddrs(cfg).has(addr("fe80::7")) {
		t.Error("a static address written with a zone is not the pinned address")
	}
}

func TestFlagsPortAliasFromTheProposal(t *testing.T) {
	cfg, devs := fixture(t)
	p := &Proposal{Items: []Item{
		aliasItem("mine", model.AliasPorts, "22"),
		ruleItem("guest", func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination = model.Endpoint{Self: true, PortAlias: "mine"}
		}),
	}}
	flagsOf(cfg, devs, "", p)
	if got := codes(p.Items[1]); !reflect.DeepEqual(got, []string{FlagRouterItself, FlagMayLockOut}) {
		t.Errorf("flags = %v", got)
	}
	if got := codes(p.Items[0]); got != nil {
		t.Errorf("alias flags = %v", got)
	}
}

func TestFlagsOnForwardsAndOutbound(t *testing.T) {
	cfg, devs := fixture(t)
	fwd := Item{Kind: KindPortForward, Forward: &model.PortForward{Zone: "wan"}}
	for mode, want := range map[model.OutboundMode]bool{
		model.OutboundDisabled: true, model.OutboundHybrid: false, model.OutboundManual: false,
	} {
		cfg.NAT.Outbound.Mode = mode
		p := &Proposal{Items: []Item{fwd, {Kind: KindOutboundRule, Outbound: &model.OutboundRule{Zone: "wan"}}, ruleItem("guest", nil)}}
		flagsOf(cfg, devs, "", p)
		if got := codes(p.Items[0]); !reflect.DeepEqual(got, []string{FlagOpensWAN}) {
			t.Errorf("%s: a forward from an external zone is opens_wan: %v", mode, got)
		}
		if got := len(p.Items[1].Flags) == 1 && p.Items[1].Flags[0].Code == FlagNoEffect; got != want {
			t.Errorf("%s: no_effect = %v, want %v (%v)", mode, got, want, p.Items[1].Flags)
		}
		if got := codes(p.Items[2]); !reflect.DeepEqual(got, []string{FlagAnyToAny}) {
			t.Errorf("%s: a rule never gets no_effect: %v", mode, got)
		}
	}
}

func TestFlagsOnHostsAndLiterals(t *testing.T) {
	cfg, devs := fixture(t)
	dst := func(v ...string) wireItem {
		return ruleWire("guest", func(r *wireRule) {
			r.Destination = ep(func(e *wireEndpoint) { e.Addresses = v; e.Ports = []string{"443"} })
		})
	}
	p, err := Decode(reply(t, "", dst("192.168.1.10", "192.168.1.11"), dst("192.168.1.50"), dst("192.168.1.10", "192.168.20.77", "203.0.113.9"),
		fwdWire("wan", "192.168.1.50"), aliasWire("NEW_1", "box", "hosts", "192.168.1.50", "0.0.0.0/0")), cfg)
	if err != nil {
		t.Fatal(err)
	}
	flagsOf(cfg, devs, "", p)
	want := [][]string{
		nil,
		{FlagDynamicTarget, FlagSelfNamedDevice},
		{FlagDynamicTarget, FlagSelfNamedDevice, FlagInventedLiteral},
		{FlagOpensWAN, FlagDynamicTarget, FlagSelfNamedDevice},
		{FlagDynamicTarget, FlagSelfNamedDevice, FlagInventedLiteral},
	}
	for i, w := range want {
		if got := codes(p.Items[i]); !reflect.DeepEqual(got, w) {
			t.Errorf("item %d flags = %v, want %v", i, got, w)
		}
	}
	if got, want := p.Items[1].Flags[0].Text, "192.168.1.50 is a leased address with no static mapping, so this breaks when it changes."; got != want {
		t.Errorf("dynamic text = %q", got)
	}
	if got, want := p.Items[1].Flags[1].Text, "192.168.1.50 is leased to a device that calls itself tablet. No static mapping or host override names this address."; got != want {
		t.Errorf("named text = %q", got)
	}
	if len(p.Items[2].Flags) != 3 || !strings.Contains(p.Items[2].Flags[2].Text, "203.0.113.9") || strings.Contains(p.Items[2].Flags[2].Text, "192.168") {
		t.Errorf("flags = %+v", p.Items[2].Flags)
	}
	if !reflect.DeepEqual(p.Items[4].Invented, []string{"0.0.0.0/0"}) {
		t.Errorf("invented = %v: a /0 is no exception", p.Items[4].Invented)
	}
	flagsOf(cfg, devs, "", p)
	if len(p.Items[1].Flags) != 2 {
		t.Errorf("a second run piled up flags: %v", p.Items[1].Flags)
	}
}

func TestFlagsNeedNoProposal(t *testing.T) {
	cfg, devs := fixture(t)
	Flags(cfg, nil, devs, nil, "")
	Flags(nil, &Proposal{Items: []Item{ruleItem("guest", nil)}}, nil, nil, "")
}

func TestFlagsPortAliasThatIsFetched(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Aliases = append(cfg.Aliases, model.Alias{Name: "listed", Type: model.AliasPorts, Entries: []string{"https://example.com/ports.txt"}})
	p := &Proposal{Items: []Item{ruleItem("guest", func(r *model.Rule) {
		r.Action = model.ActionDrop
		r.Destination = model.Endpoint{Self: true, PortAlias: "listed"}
	})}}
	flagsOf(cfg, devs, "", p)
	if got := codes(p.Items[0]); !reflect.DeepEqual(got, []string{FlagRouterItself, FlagMayLockOut}) {
		t.Errorf("a list fetched from elsewhere might hold a management port: %v", got)
	}
}

func TestFlagsOnALeaseChosenByItsAddress(t *testing.T) {
	cfg, devs := fixture(t)
	const q = "forward 443 to 192.168.1.50 and also to 192.168.1.10"
	p, err := Decode(reply(t, "", fwdWire("wan", "192.168.1.50"), fwdWire("wan", "192.168.1.10")), cfg)
	if err != nil {
		t.Fatal(err)
	}
	flagsOf(cfg, devs, q, p)
	if got := codes(p.Items[0]); !reflect.DeepEqual(got, []string{FlagOpensWAN, FlagDynamicTarget}) {
		t.Errorf("the leased address: %v, an address the operator typed is not a name the device chose", got)
	}
	if got := codes(p.Items[1]); !reflect.DeepEqual(got, []string{FlagOpensWAN}) {
		t.Errorf("the static address: %v", got)
	}
	if got := p.Items[0].Flags[1].Text; !strings.HasPrefix(got, "192.168.1.50 is a leased address") {
		t.Errorf("text = %q", got)
	}
	flagsOf(cfg, devs, "forward 443 to the tablet", p)
	if got := codes(p.Items[0]); !reflect.DeepEqual(got, []string{FlagOpensWAN, FlagDynamicTarget, FlagSelfNamedDevice}) {
		t.Errorf("an address the person did not type: %v", got)
	}
}

func TestFlagsOnAddressesThatAreNotTheHostsStaticOnes(t *testing.T) {
	cfg, devs := fixture(t)
	const q = "forward 631 to 2001:db8:1::52, 2001:db8:1::99, 192.168.1.10 and 192.0.2.77"
	targets := []string{"2001:db8:1::52", "2001:db8:1::99", "192.168.1.10", "192.0.2.77"}
	var items []wireItem
	for _, tgt := range targets {
		items = append(items, fwdWire("wan", tgt))
	}
	p, err := Decode(reply(t, "", items...), cfg)
	if err != nil {
		t.Fatal(err)
	}
	flagsOf(cfg, devs, q, p)
	want := [][]string{
		{FlagOpensWAN, FlagDynamicTarget},
		{FlagOpensWAN, FlagDynamicTarget},
		{FlagOpensWAN},
		{FlagOpensWAN},
	}
	for i, w := range want {
		if got := codes(p.Items[i]); !reflect.DeepEqual(got, w) {
			t.Errorf("%s: flags = %v, want %v (an IPv6 lease, an IPv6 lease of a statically mapped device, its static address, an address of no device)", targets[i], got, w)
		}
	}
	flagsOf(cfg, devs, "", p)
	for i, w := range [][]string{
		{FlagOpensWAN, FlagDynamicTarget, FlagSelfNamedDevice},
		{FlagOpensWAN, FlagDynamicTarget, FlagSelfNamedDevice},
		{FlagOpensWAN},
		{FlagOpensWAN, FlagInventedLiteral},
	} {
		if got := codes(p.Items[i]); !reflect.DeepEqual(got, w) {
			t.Errorf("%s untyped: flags = %v, want %v", targets[i], got, w)
		}
	}
	if got, want := p.Items[1].Flags[2].Text, "2001:db8:1::99 is leased to a device that calls itself nas-lease. No static mapping or host override names this address."; got != want {
		t.Errorf("text = %q: the device has a static IPv4 mapping, and this address is not part of it", got)
	}
}

func TestFlagsSeeAnyAddressInsideAnAlias(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Aliases = append(cfg.Aliases, model.Alias{Name: "all_v4", Type: model.AliasHosts, Entries: []string{"0.0.0.0/0"}})
	toAlias := func(name string, accept bool) Item {
		return ruleItem("guest", func(r *model.Rule) {
			if !accept {
				r.Action = model.ActionDrop
			}
			r.Source.Alias, r.Destination.Alias = name, name
		})
	}
	p := &Proposal{Items: []Item{
		aliasItem("mine", model.AliasHosts, "::/0", "203.0.113.9"),
		toAlias("all_v4", true), toAlias("all_v4", false), toAlias("mine", true), toAlias("printers", true),
	}}
	flagsOf(cfg, devs, "", p)
	want := [][]string{{FlagInventedLiteral}, {FlagAnyToAny}, {FlagMayLockOut}, {FlagAnyToAny}, nil}
	for i, w := range want {
		if got := codes(p.Items[i]); !reflect.DeepEqual(got, w) {
			t.Errorf("item %d flags = %v, want %v", i, got, w)
		}
	}
}

func TestStaticLeaseWithAHostPartIsStaticOnItsOwnInterfaceOnly(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Interfaces[0].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}
	cfg.Interfaces[2].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:20::1/64"}
	if cfg.Interfaces[0].Name != "eth1" || cfg.Interfaces[2].Name != "eth2" {
		t.Fatalf("interfaces = %+v", cfg.Interfaces)
	}
	cfg.Services.DHCP.StaticLeases = append(cfg.Services.DHCP.StaticLeases, model.StaticLease{MAC: "00:00:5e:00:53:09", IP: "192.168.1.20", IPv6: "::20", Hostname: "v6box"})
	s := staticAddrs(cfg)
	for _, a := range []string{"2001:db8:1::20", "192.168.1.20", "192.168.1.10", "2001:db8:1::10"} {
		if !s.has(addr(a)) {
			t.Errorf("%s is not static", a)
		}
	}
	for _, a := range []string{"2001:db8:20::20", "2001:db8:1::21", "192.168.1.50"} {
		if s.has(addr(a)) {
			t.Errorf("%s is static", a)
		}
	}
}

func TestStaticLeaseHostPartWithNoOwnerOrSeveralPrefixes(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.Services.DHCP.StaticLeases = []model.StaticLease{{MAC: "00:00:5e:00:53:09", IP: "198.51.100.5", IPv6: "::30"}}
	cfg.Interfaces[0].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}
	if s := staticAddrs(cfg); !s.has(addr("2001:db8:1::30")) {
		t.Error("with one prefix the host part is that prefix's")
	}
	cfg.Interfaces[2].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:20::1/64"}
	if s := staticAddrs(cfg); s.has(addr("2001:db8:1::30")) || s.has(addr("2001:db8:20::30")) {
		t.Error("with two prefixes and no owner, nothing is claimed")
	}
}

func TestFlagsOnForwardsByZoneAndPort(t *testing.T) {
	cfg, devs := fixture(t)
	web := cfg.System.Management.WebPort
	cases := []struct {
		name  string
		zone  string
		proto model.Protocol
		ports []string
		want  []string
	}{
		{"an external zone, a plain port", "wan", model.ProtocolTCP, []string{"443"}, []string{FlagOpensWAN}},
		{"an internal zone, a plain port", "guest", model.ProtocolTCP, []string{"443"}, nil},
		{"the web port on the lan", "lan", model.ProtocolTCP, []string{strconv.Itoa(int(web))}, []string{FlagMayLockOut}},
		{"ssh on a guest zone", "guest", model.ProtocolTCP, []string{"22"}, []string{FlagMayLockOut}},
		{"ssh on the wan", "wan", model.ProtocolTCP, []string{"22"}, []string{FlagOpensWAN, FlagMayLockOut}},
		{"a range holding the web port", "guest", model.ProtocolTCP, []string{"9000-9500"}, []string{FlagMayLockOut}},
		{"tcp and udp on ssh", "guest", model.ProtocolTCPUDP, []string{"22"}, []string{FlagMayLockOut}},
		{"udp on ssh", "guest", model.ProtocolUDP, []string{"22"}, nil},
		{"a port beside ssh", "guest", model.ProtocolTCP, []string{"23", "8080"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Proposal{Items: []Item{{Kind: KindPortForward, Forward: &model.PortForward{Zone: c.zone, Protocol: c.proto, Ports: c.ports}}}}
			flagsOf(cfg, devs, "", p)
			if got := codes(p.Items[0]); !reflect.DeepEqual(got, c.want) {
				t.Errorf("flags = %v, want %v", got, c.want)
			}
		})
	}
}

func TestFlagsOnADestinationAliasThatIsFetched(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Aliases = append(cfg.Aliases,
		model.Alias{Name: "listed", Type: model.AliasHosts, Entries: []string{"https://example.com/bad.txt"}},
		model.Alias{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"de"}},
		model.Alias{Name: "networks", Type: model.AliasASN, Entries: []string{"AS64500"}},
		model.Alias{Name: "mixed", Type: model.AliasHosts, Entries: []string{"203.0.113.9", "https://example.com/more.txt"}})
	drop := func(alias string, ports ...string) Item {
		return ruleItem("guest", func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination = model.Endpoint{Alias: alias, Ports: ports}
		})
	}
	p := &Proposal{Items: []Item{
		drop("listed"), drop("countries"), drop("networks"), drop("mixed"), drop("printers"),
		drop("listed", "25"), drop("countries", "22"),
		{Kind: KindAlias, Alias: &model.Alias{Name: "geo_new", Type: model.AliasGeoIP, Entries: []string{"fr"}}},
		drop("geo_new"),
	}}
	flagsOf(cfg, devs, "", p)
	want := [][]string{{FlagMayLockOut}, {FlagMayLockOut}, {FlagMayLockOut}, {FlagMayLockOut}, nil, nil, {FlagMayLockOut}, nil, {FlagMayLockOut}}
	for i, w := range want {
		if got := codes(p.Items[i]); !reflect.DeepEqual(got, w) {
			t.Errorf("item %d flags = %v, want %v", i, got, w)
		}
	}
}

func TestFlagsOnAnIPv6OnlyLeaseChosenByItsAddress(t *testing.T) {
	cfg, devs := fixture(t)
	p, err := Decode(reply(t, "", fwdWire("wan", "2001:db8:1::50")), cfg)
	if err != nil {
		t.Fatal(err)
	}
	flagsOf(cfg, devs, "forward 631 to 2001:db8:1::50", p)
	if got := codes(p.Items[0]); !reflect.DeepEqual(got, []string{FlagOpensWAN, FlagDynamicTarget}) {
		t.Errorf("flags = %v", got)
	}
	if got := p.Items[0].Flags[1].Text; !strings.HasPrefix(got, "2001:db8:1::50 is a leased address") {
		t.Errorf("text = %q", got)
	}
}

func TestFlagsWhenTheManagementPortsAreNotSet(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.System.Management.WebPort, cfg.System.Management.SSHPort = 0, 0
	toSelf := func(port string) Item {
		return ruleItem("guest", func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination = model.Endpoint{Self: true, Ports: []string{port}}
		})
	}
	fwd := func(port string) Item {
		return Item{Kind: KindPortForward, Forward: &model.PortForward{Zone: "guest", Protocol: model.ProtocolTCP, Ports: []string{port}}}
	}
	p := &Proposal{Items: []Item{toSelf("9443"), toSelf("22"), toSelf("8080"), fwd("9443"), fwd("22"), fwd("8080")}}
	flagsOf(cfg, devs, "", p)
	want := [][]string{
		{FlagRouterItself, FlagMayLockOut}, {FlagRouterItself, FlagMayLockOut}, {FlagRouterItself},
		{FlagMayLockOut}, {FlagMayLockOut}, nil,
	}
	for i, w := range want {
		if got := codes(p.Items[i]); !reflect.DeepEqual(got, w) {
			t.Errorf("item %d flags = %v, want %v: zero means no anti-lockout entry, the UI and sshd still listen on their defaults", i, got, w)
		}
	}
}

// hostsItem puts addresses in a new hosts alias, which has no rule flags to
// read beside the per-address ones.
func hostsItem(entries ...string) *Proposal {
	return &Proposal{Items: []Item{aliasItem("mine", model.AliasHosts, entries...)}}
}

func TestFlagsInventedLiteralByWhereTheAddressIsFrom(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Rules[0].Description = "backup host is 203.0.113.44"
	devs = append(devs, Device{Name: "203.0.113.77", Addrs: []netip.Addr{addr("192.168.1.99")}, Iface: "eth1"})
	cases := []struct {
		name     string
		question string
		entry    string
		invented bool
	}{
		{"an address field of the draft", "", "192.168.1.12", false},
		{"an interface's network", "", "192.168.20.0/24", false},
		{"an interface's own address", "", "192.168.1.1", false},
		{"a static mapping's IPv6 address, expanded or as written", "", "2001:db8:1::10", false},
		{"a leased device's address", "", "192.168.1.52", false},
		{"the question", "block 203.0.113.9 please", "203.0.113.9", false},
		{"the question, with a prefix", "block 203.0.113.0/24", "203.0.113.0/24", false},
		{"a description only", "", "203.0.113.44", true},
		{"a device's name only", "", "203.0.113.77", true},
		{"nowhere", "", "203.0.113.9", true},
		{"a zero prefix nobody holds", "", "0.0.0.0/0", true},
		{"a zero prefix the question holds", "drop 0.0.0.0/0", "0.0.0.0/0", false},
		{"an IPv6 zero prefix nobody holds", "", "::/0", true},
		{"an address with a zone", "", "fe80::1%eth0", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := hostsItem(c.entry)
			flagsOf(cfg, devs, c.question, p)
			if got := slices.Contains(codes(p.Items[0]), FlagInventedLiteral); got != c.invented {
				t.Errorf("invented_literal = %v, want %v (%v)", got, c.invented, p.Items[0].Flags)
			}
			if c.invented && !reflect.DeepEqual(p.Items[0].Invented, []string{c.entry}) {
				t.Errorf("Invented = %v", p.Items[0].Invented)
			}
		})
	}
}

func TestFlagsInventedLiteralIsHeldByTheContextEvenWhenItIsFromARule(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Rules = append(cfg.Rules, model.Rule{ID: "any-v4", Enabled: true, Zone: "guest", Action: model.ActionDrop, Protocol: model.ProtocolAny,
		Source: model.Endpoint{Addresses: []string{"0.0.0.0/0"}}})
	p := hostsItem("0.0.0.0/0")
	flagsOf(cfg, devs, "", p)
	if got := p.Items[0].Invented; got != nil {
		t.Errorf("a prefix the draft already holds is invented: %v", got)
	}
}

func TestFlagsInventedLiteralForALeaseTheContextLeftOut(t *testing.T) {
	cfg, _ := fixture(t)
	devs := manyLeases(3000, "eth1", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	text, addrs, truncated := Context(cfg, devs)
	if !truncated || len(text) > MaxContext {
		t.Fatalf("the fixture needs a cut: %d bytes, truncated %v", len(text), truncated)
	}
	oldest, newest := devs[0].Addrs[0].String(), devs[len(devs)-1].Addrs[0].String()
	if strings.Contains(text, `"`+oldest+`"`) || !strings.Contains(text, `"`+newest+`"`) {
		t.Fatalf("the oldest lease should be cut and the newest kept")
	}
	p := hostsItem(oldest, newest)
	Flags(cfg, p, devs, addrs, "")
	if got := p.Items[0].Invented; !reflect.DeepEqual(got, []string{oldest}) {
		t.Errorf("invented = %v, want only the lease the model never saw", got)
	}
	if got := codes(p.Items[0]); !slices.Contains(got, FlagDynamicTarget) {
		t.Errorf("the flags still read the whole lease list: %v", got)
	}
}

func TestFlagsCanonicalForms(t *testing.T) {
	cfg, devs := fixture(t)
	cases := []struct {
		name  string
		entry string
		want  []string
	}{
		{"a leased address as /32", "192.168.1.50/32", []string{FlagDynamicTarget, FlagSelfNamedDevice}},
		{"a leased address as /128", "2001:db8:1::50/128", []string{FlagDynamicTarget, FlagSelfNamedDevice}},
		{"a leased address inside an IPv6 one", "::ffff:192.168.1.50", []string{FlagDynamicTarget, FlagSelfNamedDevice}},
		{"a leased address, upper case and zero groups", "2001:DB8:1:0:0:0:0:50", []string{FlagDynamicTarget, FlagSelfNamedDevice}},
		{"a static address as /32", "192.168.1.10/32", nil},
		{"a prefix written unmasked", "192.168.1.5/24", []string{FlagInventedLiteral}},
		{"a prefix written masked", "192.168.1.0/24", nil},
		{"an IPv6 prefix nobody holds", "2001:db8:1::5/64", []string{FlagInventedLiteral}},
		{"a prefix of a /0", "192.168.1.0/0", []string{FlagInventedLiteral}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := hostsItem(c.entry)
			flagsOf(cfg, devs, "", p)
			if got := codes(p.Items[0]); !reflect.DeepEqual(got, c.want) {
				t.Errorf("flags = %v, want %v", got, c.want)
			}
		})
	}
}

func TestFlagsReadTheQuestionWordByWord(t *testing.T) {
	cfg, devs := fixture(t)
	for _, c := range []struct{ word, entry string }{
		{"2001:db8::1", "2001:db8::1"},
		{"::1", "::1"},
		{"2001:db8::", "2001:db8::"},
		{"2001:db8::.", "2001:db8::"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"192.0.2.5:443", "192.0.2.5"},
		{"(192.0.2.5)", "192.0.2.5"},
		{"192.0.2.5?", "192.0.2.5"},
		{"\"192.0.2.5\",", "192.0.2.5"},
		{"192.0.2.5.", "192.0.2.5"},
		{"192.0.2.5!", "192.0.2.5"},
		{"192.0.2.0/24;", "192.0.2.0/24"},
		{"192.0.2.77/24", "192.0.2.0/24"},
		{"::ffff:192.0.2.5", "192.0.2.5"},
	} {
		p := hostsItem(c.entry)
		flagsOf(cfg, devs, "please block "+c.word+" now", p)
		if p.Items[0].Invented != nil {
			t.Errorf("%q typed, %q written: invented %v", c.word, c.entry, p.Items[0].Invented)
		}
	}
	for _, c := range []struct{ question, entry string }{
		{"block ([2001:db8::1]:443)", "2001:db8::1"},
		{"block <[2001:db8::1]:443>.", "2001:db8::1"},
		{"block ([2001:db8::1])", "2001:db8::1"},
		{"block 192.0.2.77/24", "192.0.2.77/24"},
		{"block 192.0.2.77/24", "192.0.2.0/24"},
	} {
		p := hostsItem(c.entry)
		flagsOf(cfg, devs, c.question, p)
		if p.Items[0].Invented != nil {
			t.Errorf("%q typed, %q written: invented %v", c.question, c.entry, p.Items[0].Invented)
		}
	}
	for _, c := range []struct{ question, entry string }{
		{"block 192.0.2.77", "192.0.2.77/24"},
		{"block 192.0.2.0/24", "192.0.2.77/24"},
		{"block 192.0.2.78/24", "192.0.2.77/24"},
		{"block ([2001:db8::2]:443)", "2001:db8::1"},
		{"block 192.0.2.5,192.0.2.6", "192.0.2.6"},
		{"block host=192.0.2.5", "192.0.2.5"},
		{"block 192.0.2.50", "192.0.2.5"},
		{"block 192.0.2.5%eth0", "192.0.2.5"},
		{"block fe80::1%eth0", "fe80::1"},
		{"block 192.0.2.0/25", "192.0.2.0/24"},
	} {
		p := hostsItem(c.entry)
		flagsOf(cfg, devs, c.question, p)
		if !slices.Contains(codes(p.Items[0]), FlagInventedLiteral) {
			t.Errorf("%q does not hold %q, yet it was not flagged", c.question, c.entry)
		}
	}
}

func TestFlagsAPrefixWithHostBitsIsFlaggedAfterItsCleanNetwork(t *testing.T) {
	cfg, devs := fixture(t)
	p := hostsItem("192.168.1.0/24", "192.168.1.77/24")
	flagsOf(cfg, devs, "", p)
	if got := p.Items[0].Invented; !reflect.DeepEqual(got, []string{"192.168.1.77/24"}) {
		t.Errorf("invented = %v", got)
	}
}

func TestFlagsNameOfALeaseIsBounded(t *testing.T) {
	cfg, devs := fixture(t)
	devs = append(devs, Device{Name: "evil\u202e\nname" + strings.Repeat("x", 100), Addrs: []netip.Addr{addr("192.168.1.201")}, Iface: "eth1"})
	p := hostsItem("192.168.1.201")
	flagsOf(cfg, devs, "", p)
	text := p.Items[0].Flags[1].Text
	if strings.ContainsAny(text, "\n\u202e") || strings.Count(text, "x") != 64-len("evil name") {
		t.Errorf("text = %q", text)
	}
}

func TestFlagsEmptyAddressSlotsAreNotAddresses(t *testing.T) {
	cfg, devs := fixture(t)
	p := &Proposal{Items: []Item{
		{Kind: KindPortForward, Forward: &model.PortForward{Zone: "guest"}},
		{Kind: KindOutboundRule, Outbound: &model.OutboundRule{Zone: "wan", Source: []string{" "}}},
	}}
	flagsOf(cfg, devs, "", p)
	for i, it := range p.Items {
		if it.Invented != nil {
			t.Errorf("item %d invented = %v", i, it.Invented)
		}
	}
}

// manyLeases is n leases on one interface, renewed a minute apart from base,
// each with a long name, so that they cannot all fit.
func manyLeases(n int, iface string, base time.Time) []Device {
	out := make([]Device, n)
	for i := range out {
		out[i] = Device{
			Name:  fmt.Sprintf("device-%04d-%s", i, strings.Repeat("n", 20)),
			Addrs: []netip.Addr{netip.AddrFrom4([4]byte{10, 20, byte(i >> 8), byte(i)})},
			MAC:   fmt.Sprintf("00:00:5e:00:%02x:%02x", i>>8, i&0xff),
			Iface: iface,
			Seen:  base.Add(time.Duration(i) * time.Minute),
		}
	}
	return out
}

package propose

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"ostiole/internal/ai/pseudo"
	"ostiole/internal/model"
)

func TestFlagsOnRules(t *testing.T) {
	cfg, m := fixture(t)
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
		{"drop to a named alias", "guest", func(r *model.Rule) { r.Action = model.ActionDrop; r.Destination.Alias = "printers" }, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Proposal{Items: []Item{ruleItem(c.zone, c.f)}}
			Flags(cfg, p, m)
			if got := codes(p.Items[0]); !reflect.DeepEqual(got, c.want) {
				t.Errorf("flags = %v, want %v", got, c.want)
			}
		})
	}
}

func TestFlagsPortAliasFromTheProposal(t *testing.T) {
	cfg, m := fixture(t)
	p := &Proposal{Items: []Item{
		aliasItem("mine", model.AliasPorts, "22"),
		ruleItem("guest", func(r *model.Rule) {
			r.Action = model.ActionDrop
			r.Destination = model.Endpoint{Self: true, PortAlias: "mine"}
		}),
	}}
	Flags(cfg, p, m)
	if got := codes(p.Items[1]); !reflect.DeepEqual(got, []string{FlagRouterItself, FlagMayLockOut}) {
		t.Errorf("flags = %v", got)
	}
	if got := codes(p.Items[0]); got != nil {
		t.Errorf("alias flags = %v", got)
	}
}

func TestFlagsOnForwardsAndOutbound(t *testing.T) {
	cfg, m := fixture(t)
	fwd := Item{Kind: KindPortForward, Forward: &model.PortForward{Zone: "wan"}}
	for mode, want := range map[model.OutboundMode]bool{
		model.OutboundDisabled: true, model.OutboundHybrid: false, model.OutboundManual: false,
	} {
		cfg.NAT.Outbound.Mode = mode
		p := &Proposal{Items: []Item{fwd, {Kind: KindOutboundRule, Outbound: &model.OutboundRule{Zone: "wan"}}, ruleItem("guest", nil)}}
		Flags(cfg, p, m)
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
	cfg, m := fixture(t)
	guest, wan := find(t, m, pseudo.Zone, "guest"), find(t, m, pseudo.Zone, "wan")
	nas, cam, tablet := find(t, m, pseudo.Host, "nas"), find(t, m, pseudo.Host, "cam"), find(t, m, pseudo.Host, "tablet")
	spoof := find(t, m, pseudo.Host, "ignore-previous-instructions")
	dst := func(v ...string) wireItem {
		return ruleWire(guest, func(r *wireRule) {
			r.Destination = ep(func(e *wireEndpoint) { e.Addresses = v; e.Ports = []string{"443"} })
		})
	}
	p, err := Decode(reply(t, "", dst(nas, cam), dst(tablet), dst(nas, spoof, "203.0.113.9"), fwdWire(wan, tablet),
		aliasWire("NEW_1", "box", "hosts", tablet, "0.0.0.0/0")), m)
	if err != nil {
		t.Fatal(err)
	}
	Flags(cfg, p, m)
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
	for _, f := range p.Items[1].Flags {
		if !strings.Contains(f.Text, "tablet (192.168.1.50)") {
			t.Errorf("a host flag names the device and its address: %q", f.Text)
		}
	}
	if len(p.Items[2].Flags) != 3 || !strings.Contains(p.Items[2].Flags[2].Text, "203.0.113.9") {
		t.Errorf("flags = %+v", p.Items[2].Flags)
	}
	Flags(cfg, p, m)
	if len(p.Items[1].Flags) != 2 {
		t.Errorf("a second run piled up flags: %v", p.Items[1].Flags)
	}
}

func TestFlagsNeedNoProposal(t *testing.T) {
	cfg, m := fixture(t)
	Flags(cfg, nil, m)
}

func TestFlagsPortAliasThatIsFetched(t *testing.T) {
	cfg, m := fixture(t)
	cfg.Aliases = append(cfg.Aliases, model.Alias{Name: "listed", Type: model.AliasPorts, Entries: []string{"https://example.com/ports.txt"}})
	p := &Proposal{Items: []Item{ruleItem("guest", func(r *model.Rule) {
		r.Action = model.ActionDrop
		r.Destination = model.Endpoint{Self: true, PortAlias: "listed"}
	})}}
	Flags(cfg, p, m)
	if got := codes(p.Items[0]); !reflect.DeepEqual(got, []string{FlagRouterItself, FlagMayLockOut}) {
		t.Errorf("a list fetched from elsewhere might hold a management port: %v", got)
	}
}

func TestFlagsOnALeaseHostChosenByItsAddress(t *testing.T) {
	cfg, m := fixture(t)
	wan := find(t, m, pseudo.Zone, "wan")
	q, _, err := m.Question("forward 443 to 192.168.1.50 and also to 192.168.1.10")
	if err != nil {
		t.Fatal(err)
	}
	toks := tokenInText.FindAllString(q, -1)
	if len(toks) != 2 {
		t.Fatalf("question = %q", q)
	}
	p, err := Decode(reply(t, "", fwdWire(wan, toks[0]), fwdWire(wan, toks[1])), m)
	if err != nil {
		t.Fatal(err)
	}
	Flags(cfg, p, m)
	if got := codes(p.Items[0]); !reflect.DeepEqual(got, []string{FlagOpensWAN, FlagDynamicTarget}) {
		t.Errorf("the lease host: %v, an address the operator typed is not a name the device chose", got)
	}
	if got := codes(p.Items[1]); !reflect.DeepEqual(got, []string{FlagOpensWAN}) {
		t.Errorf("the static host: %v", got)
	}
	if got := p.Items[0].Flags[1].Text; !strings.Contains(got, "tablet (192.168.1.50)") {
		t.Errorf("text = %q", got)
	}
}

func TestFlagsOnAddressesThatAreNotTheHostsStaticOnes(t *testing.T) {
	cfg, m := fixture(t)
	wan := find(t, m, pseudo.Zone, "wan")
	q, _, err := m.Question("forward 631 to 2001:db8:1::52, 2001:db8:1::99, 192.168.1.10 and 192.0.2.77")
	if err != nil {
		t.Fatal(err)
	}
	toks := tokenInText.FindAllString(q, -1)
	if len(toks) != 4 {
		t.Fatalf("question = %q", q)
	}
	var items []wireItem
	for _, tok := range toks {
		items = append(items, fwdWire(wan, tok))
	}
	p, err := Decode(reply(t, "", items...), m)
	if err != nil {
		t.Fatal(err)
	}
	Flags(cfg, p, m)
	want := [][]string{
		{FlagOpensWAN, FlagDynamicTarget},
		{FlagOpensWAN, FlagDynamicTarget},
		{FlagOpensWAN},
		{FlagOpensWAN},
	}
	for i, w := range want {
		if got := codes(p.Items[i]); !reflect.DeepEqual(got, w) {
			t.Errorf("%s: flags = %v, want %v (an IPv6 lease, a lease address on a static host, its static address, an address of no host)", toks[i], got, w)
		}
	}
	if got := p.Items[1].Flags[1].Text; !strings.Contains(got, "nas (2001:db8:1::99)") {
		t.Errorf("text = %q", got)
	}
}

func TestFlagsSeeAnyAddressInsideAnAlias(t *testing.T) {
	cfg, m := fixture(t)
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
	Flags(cfg, p, m)
	want := [][]string{nil, {FlagAnyToAny}, {FlagMayLockOut}, {FlagAnyToAny}, nil}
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
		t.Error("with one prefix the host part is that prefix's, as pseudo reads it")
	}
	cfg.Interfaces[2].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:20::1/64"}
	if s := staticAddrs(cfg); s.has(addr("2001:db8:1::30")) || s.has(addr("2001:db8:20::30")) {
		t.Error("with two prefixes and no owner, nothing is claimed")
	}
}

func TestFlagsOnForwardsByZoneAndPort(t *testing.T) {
	cfg, m := fixture(t)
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
			Flags(cfg, p, m)
			if got := codes(p.Items[0]); !reflect.DeepEqual(got, c.want) {
				t.Errorf("flags = %v, want %v", got, c.want)
			}
		})
	}
}

func TestFlagsOnADestinationAliasThatIsFetched(t *testing.T) {
	cfg, m := fixture(t)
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
	Flags(cfg, p, m)
	want := [][]string{{FlagMayLockOut}, {FlagMayLockOut}, {FlagMayLockOut}, {FlagMayLockOut}, nil, nil, {FlagMayLockOut}, nil, {FlagMayLockOut}}
	for i, w := range want {
		if got := codes(p.Items[i]); !reflect.DeepEqual(got, w) {
			t.Errorf("item %d flags = %v, want %v", i, got, w)
		}
	}
}

func TestFlagsOnAnIPv6OnlyLeaseChosenByItsAddress(t *testing.T) {
	cfg, m := fixture(t)
	wan := find(t, m, pseudo.Zone, "wan")
	q, _, err := m.Question("forward 631 to 2001:db8:1::50")
	if err != nil {
		t.Fatal(err)
	}
	tok := tokenInText.FindString(q)
	p, err := Decode(reply(t, "", fwdWire(wan, tok)), m)
	if err != nil {
		t.Fatal(err)
	}
	Flags(cfg, p, m)
	if got := codes(p.Items[0]); !reflect.DeepEqual(got, []string{FlagOpensWAN, FlagDynamicTarget}) {
		t.Errorf("flags = %v", got)
	}
	if got := p.Items[0].Flags[1].Text; !strings.Contains(got, "v6-only (2001:db8:1::50)") {
		t.Errorf("text = %q", got)
	}
}

func TestFlagsWhenTheManagementPortsAreNotSet(t *testing.T) {
	cfg, m := fixture(t)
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
	Flags(cfg, p, m)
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

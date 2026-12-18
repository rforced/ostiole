package model

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The management hold needs a limit to render, and a limit with no external
// interface to defend fails validation. The limit is the package's default
// copied, so changing the router's never changes the default.
func TestStarterSetsTheFloodLimitForManagementFromTheWAN(t *testing.T) {
	t.Parallel()
	on := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", ManagementFromWAN: true})
	if on.Protection.SynFlood == nil || *on.Protection.SynFlood != DefaultSynFlood {
		t.Fatalf("synFlood = %+v, want the default", on.Protection.SynFlood)
	}
	if on.Protection.SynFlood == &DefaultSynFlood {
		t.Error("the router's limit is the package variable itself")
	}
	on.Protection.SynFlood.Rate = 1
	if DefaultSynFlood.Rate != 30 {
		t.Errorf("DefaultSynFlood.Rate = %d after a change to the copy", DefaultSynFlood.Rate)
	}
	if err := on.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}

	for name, o := range map[string]StarterOptions{
		"no management from the WAN": {LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"},
		"no WAN":                     {LAN: "eth1", LANAddress: "192.168.1.1/24", ManagementFromWAN: true},
		"the seed's call":            {},
	} {
		cfg := Starter(o)
		if cfg.Protection.SynFlood != nil {
			t.Errorf("%s: got a flood limit %+v", name, cfg.Protection.SynFlood)
		}
		if name != "the seed's call" {
			if err := cfg.Validate(); err != nil {
				t.Errorf("%s: validate: %v", name, err)
			}
		}
	}
	// What the install seed asks for: the two zones, nothing else.
	seed := Starter(StarterOptions{})
	if len(seed.Zones) != 2 || len(seed.Interfaces) != 0 || len(seed.Gateways) != 0 || !reflect.DeepEqual(seed.Protection, Protection{}) {
		t.Errorf("Starter with no options = %+v", seed)
	}
}

func TestStarterSingle(t *testing.T) {
	t.Parallel()
	static4 := Interface{
		Name: "eth0", Description: "uplink", Enabled: true, MTU: 1480, Zone: "lan", BlockPrivate: true,
		IPv4: IPv4{Mode: AddrStatic, Address: "192.0.2.10/24"},
		IPv6: IPv6{Mode: AddrSLAAC, Token: "eui64"},
	}
	gw4 := Gateway{Name: "gw_eth0_v4", Enabled: true, Interface: "eth0", Address: "192.0.2.1"}
	only6 := Interface{
		Name: "eth0", Enabled: true,
		IPv4: IPv4{Mode: AddrNone},
		IPv6: IPv6{Mode: AddrStatic, Address: "2001:db8:2::10/64"},
	}
	gw6 := Gateway{Name: "gw_eth0_v6", Enabled: true, Interface: "eth0", Address: "2001:db8:2::1"}
	dynamic := Interface{
		Name: "eth0", Enabled: true,
		IPv4: IPv4{Mode: AddrDHCP},
		IPv6: IPv6{Mode: AddrSLAAC},
	}
	both := Interface{
		Name: "eth0", Enabled: true,
		IPv4: IPv4{Mode: AddrStatic, Address: "192.0.2.10/24"},
		IPv6: IPv6{Mode: AddrStatic, Address: "2001:db8:2::10/64"},
	}
	hetzner := Interface{
		Name: "eth0", Enabled: true,
		IPv4: IPv4{Mode: AddrDHCP},
		IPv6: IPv6{Mode: AddrStatic, Address: "2001:db8:2::10/64"},
	}

	for _, tc := range []struct {
		name     string
		opts     SingleOptions
		dns      []string
		gateways []Gateway
		sources  []string
		web      uint16
	}{
		{
			name: "IPv4 with its gateway", opts: SingleOptions{Hostname: "edge", Interface: static4, Gateways: []Gateway{gw4}},
			dns: Quad9(), gateways: []Gateway{gw4}, web: DefaultWebPort,
		},
		{
			name: "IPv6 only gets Quad9 over IPv6", opts: SingleOptions{Interface: only6, Gateways: []Gateway{gw6}},
			dns: []string{"2620:fe::fe", "2620:fe::9"}, gateways: []Gateway{gw6}, web: DefaultWebPort,
		},
		{
			name: "both dynamic gets the address-less gateway", opts: SingleOptions{Interface: dynamic},
			dns: Quad9(), gateways: []Gateway{{Name: "gw_eth0", Enabled: true, Interface: "eth0"}}, web: DefaultWebPort,
		},
		{
			name: "static IPv4 with no route beside a router-advertised IPv6 one gets Quad9 over IPv6",
			opts: SingleOptions{Interface: static4},
			dns:  Quad9v6(), gateways: []Gateway{{Name: "gw_eth0", Enabled: true, Interface: "eth0"}}, web: DefaultWebPort,
		},
		{
			name: "static IPv4 with no route beside a static IPv6 gateway gets Quad9 over IPv6",
			opts: SingleOptions{Interface: both, Gateways: []Gateway{gw6}},
			dns:  Quad9v6(), gateways: []Gateway{gw6}, web: DefaultWebPort,
		},
		{
			name: "IPv4 by DHCP beside a static IPv6 gateway gets Quad9 over IPv4",
			opts: SingleOptions{Interface: hetzner, Gateways: []Gateway{{Name: "gw_eth0_v6", Enabled: true, Interface: "eth0", Address: "fe80::1"}}},
			dns:  Quad9(), gateways: []Gateway{{Name: "gw_eth0_v6", Enabled: true, Interface: "eth0", Address: "fe80::1"}}, web: DefaultWebPort,
		},
		{
			name: "IPv4 by DHCP with no router beside a routed IPv6 gets Quad9 over IPv6",
			opts: SingleOptions{Interface: dynamic, Routed: &RoutedFamilies{IPv6: true}},
			dns:  Quad9v6(), gateways: []Gateway{{Name: "gw_eth0", Enabled: true, Interface: "eth0"}}, web: DefaultWebPort,
		},
		{
			name: "IPv4 by DHCP beside a static IPv6 gateway the seed found no IPv4 route for gets Quad9 over IPv6",
			opts: SingleOptions{Interface: hetzner, Gateways: []Gateway{gw6}, Routed: &RoutedFamilies{IPv6: true}},
			dns:  Quad9v6(), gateways: []Gateway{gw6}, web: DefaultWebPort,
		},
		{
			name: "a routed IPv4 beside an IPv6 with no router gets Quad9 over IPv4",
			opts: SingleOptions{Interface: dynamic, Routed: &RoutedFamilies{IPv4: true}},
			dns:  Quad9(), gateways: []Gateway{{Name: "gw_eth0", Enabled: true, Interface: "eth0"}}, web: DefaultWebPort,
		},
		{
			name: "sources, servers and a port as given",
			opts: SingleOptions{
				Interface: static4, Gateways: []Gateway{gw4}, WebPort: 8443, SSHPasswords: true,
				DNSServers: []string{"192.0.2.53"}, ManagementSources: []string{"203.0.113.7", "2001:db8:ffff::/48"},
			},
			dns: []string{"192.0.2.53"}, gateways: []Gateway{gw4}, sources: []string{"203.0.113.7", "2001:db8:ffff::/48"}, web: 8443,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := StarterSingle(tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("validate: %v", err)
			}
			if len(cfg.Zones) != 1 || cfg.Zones[0].Name != "wan" || !cfg.Zones[0].External {
				t.Fatalf("zones = %+v, want one external wan", cfg.Zones)
			}
			if got := cfg.Zones[0].AntiLockout; !got.Enabled || !slices.Equal(got.Sources, tc.sources) {
				t.Errorf("anti-lockout = %+v, want enabled with %v", got, tc.sources)
			}
			if len(cfg.Interfaces) != 1 {
				t.Fatalf("interfaces = %+v", cfg.Interfaces)
			}
			in := cfg.Interfaces[0]
			want := tc.opts.Interface
			want.Zone, want.Description, want.Enabled, want.BlockPrivate = "wan", "", true, false
			if !reflect.DeepEqual(in, want) {
				t.Errorf("interface = %+v, want the seed's as %+v", in, want)
			}
			if !slices.Equal(cfg.Gateways, tc.gateways) {
				t.Errorf("gateways = %+v, want %+v", cfg.Gateways, tc.gateways)
			}
			if !slices.Equal(cfg.System.DNSServers, tc.dns) {
				t.Errorf("dnsServers = %v, want %v", cfg.System.DNSServers, tc.dns)
			}
			if cfg.System.Hostname != tc.opts.Hostname || cfg.System.Management.WebPort != tc.web ||
				cfg.System.Management.SSHPort != 22 || cfg.System.Management.SSHPasswords != tc.opts.SSHPasswords {
				t.Errorf("system = %+v", cfg.System)
			}
			if cfg.Protection.SynFlood == nil || *cfg.Protection.SynFlood != DefaultSynFlood || cfg.Protection.SynFlood == &DefaultSynFlood {
				t.Errorf("synFlood = %+v, want a copy of the default", cfg.Protection.SynFlood)
			}
			if len(cfg.Rules) != 0 || cfg.Services.DHCP.Enabled || cfg.Services.DNS.Enabled || cfg.Services.NTP.Serve {
				t.Errorf("rules %d, services %+v: want none", len(cfg.Rules), cfg.Services)
			}
		})
	}
}

// The configuration owns its lists: a change to what the caller passed in
// afterwards does not reach it.
func TestStarterSingleCopiesTheCallersLists(t *testing.T) {
	t.Parallel()
	sources := []string{"203.0.113.7"}
	servers := []string{"192.0.2.53"}
	gateways := []Gateway{{Name: "gw_eth0_v4", Enabled: true, Interface: "eth0", Address: "192.0.2.1"}}
	cfg, err := StarterSingle(SingleOptions{
		Interface: Interface{Name: "eth0", IPv4: IPv4{Mode: AddrStatic, Address: "192.0.2.10/24"}, IPv6: IPv6{Mode: AddrNone}},
		Gateways:  gateways, DNSServers: servers, ManagementSources: sources,
	})
	if err != nil {
		t.Fatal(err)
	}
	sources[0], servers[0], gateways[0].Address = "x", "x", "x"
	if cfg.Zones[0].AntiLockout.Sources[0] != "203.0.113.7" || cfg.System.DNSServers[0] != "192.0.2.53" || cfg.Gateways[0].Address != "192.0.2.1" {
		t.Errorf("the configuration followed a change to the caller's lists: %+v", cfg)
	}
}

func TestStarterSingleRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		in   Interface
		want string
	}{
		{"no name", Interface{IPv4: IPv4{Mode: AddrDHCP}}, "no name"},
		{"no addressing in either family", Interface{Name: "eth0", IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone}}, "no addressing in either family"},
		{"no mode at all", Interface{Name: "eth0"}, "no addressing in either family"},
		// Nothing tells where its traffic goes, and the address-less gateway
		// would be refused by validation.
		{"a static IPv4 address and no gateway", Interface{Name: "eth0", IPv4: IPv4{Mode: AddrStatic, Address: "192.0.2.10/24"}, IPv6: IPv6{Mode: AddrNone}}, "static address and no gateway"},
		{"a static IPv6 address and no gateway", Interface{Name: "eth0", IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrStatic, Address: "2001:db8:2::10/64"}}, "static address and no gateway"},
		{"two static addresses and no gateway", Interface{
			Name: "eth0", IPv4: IPv4{Mode: AddrStatic, Address: "192.0.2.10/24"}, IPv6: IPv6{Mode: AddrStatic, Address: "2001:db8:2::10/64"},
		}, "static address and no gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := StarterSingle(SingleOptions{Interface: tc.in})
			if err == nil || !strings.Contains(err.Error(), tc.want) || cfg != nil {
				t.Errorf("StarterSingle = %v, %v; want an error saying %q", cfg, err, tc.want)
			}
		})
	}
}

func TestQuad9v6(t *testing.T) {
	t.Parallel()
	got := Quad9v6()
	if !slices.Equal(got, []string{"2620:fe::fe", "2620:fe::9"}) {
		t.Errorf("Quad9v6 = %v", got)
	}
	for _, s := range got {
		if _, err := ParseDNSServer(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// The one interface stays first, with the lower links it is made from after.
func TestStarterSingleAddsTheLinksUnderTheInterface(t *testing.T) {
	t.Parallel()
	bond0 := Interface{Name: "bond0", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
		Bond: &Bond{Members: []string{"eth0", "eth1"}, Mode: BondActiveBackup}}
	cfg, err := StarterSingle(SingleOptions{
		Interface:  Interface{Name: "bond0.10", IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrSLAAC}, VLAN: &VLAN{Parent: "bond0", ID: 10}},
		Supporting: []Interface{bond0, bond0},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Interfaces) != 2 || cfg.Interfaces[0].Name != "bond0.10" || cfg.Interfaces[0].Zone != "wan" || cfg.Interfaces[1].Name != "bond0" {
		t.Errorf("interfaces = %+v, want bond0.10 in wan, then bond0 once", cfg.Interfaces)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}
}

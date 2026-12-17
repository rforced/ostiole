package model

import (
	"slices"
	"strings"
	"testing"
)

// Management from the WAN is the wan zone's anti-lockout, not rules of
// its own: it is one switch the operator can find and take back on the
// zone, rather than two rules to hunt down under Firewall.
func TestStarterManagementFromWANIsTheZoneSwitch(t *testing.T) {
	t.Parallel()
	on := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", ManagementFromWAN: true})
	wan, ok := on.Zone("wan")
	if !ok || !wan.AntiLockout.Enabled {
		t.Fatalf("wan zone = %+v, want anti-lockout on", wan)
	}
	for _, r := range on.Rules {
		if strings.Contains(r.ID, "from-wan") {
			t.Errorf("a management rule was written as well: %s", r.ID)
		}
	}
	if err := on.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}
	// The private block comes before anti-lockout, so with both on an
	// operator behind a private upstream could not get back in.
	if in, _ := on.Interface("eth0"); in.BlockPrivate {
		t.Error("management from the WAN came with private sources blocked")
	}

	off := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	if wan, _ := off.Zone("wan"); wan.AntiLockout.Enabled {
		t.Error("the wan zone got anti-lockout without being asked")
	}
	if in, _ := off.Interface("eth0"); !in.BlockPrivate {
		t.Error("a new WAN does not block private sources")
	}
}

// A new router is measured from the start: its WAN gets a gateway that
// learns its next hops, which with one WAN never moves a route.
func TestStarterWatchesTheWAN(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "enp2s0"})
	if len(cfg.Gateways) != 1 {
		t.Fatalf("gateways = %+v", cfg.Gateways)
	}
	if g := cfg.Gateways[0]; g.Name != "gw_enp2s0" || !g.Enabled || g.Interface != "enp2s0" || g.Address != "" || g.Monitor != "" {
		t.Errorf("gateway = %+v", g)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}
	if cfg.CanFailover() {
		t.Error("one WAN fails over")
	}
	if lan := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24"}); len(lan.Gateways) != 0 {
		t.Errorf("a router without a WAN got %+v", lan.Gateways)
	}
}

func TestGatewayNameFor(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"eth0": "gw_eth0", "WAN.10": "gw_wan_10", "1x": "gw_gw", "": "gw_gw"} {
		if got := GatewayNameFor(in); got != want {
			t.Errorf("GatewayNameFor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStartersSSHPort(t *testing.T) {
	t.Parallel()
	in := Interface{
		Name: "eth0",
		IPv4: IPv4{Mode: AddrStatic, Address: "192.0.2.10/24"},
		IPv6: IPv6{Mode: AddrNone},
	}
	gws := []Gateway{{Name: "gw_eth0", Enabled: true, Interface: "eth0", Address: "192.0.2.1"}}
	for _, tc := range []struct {
		name    string
		webPort uint16
		sshPort uint16
		wantSSH uint16
	}{
		{"default", 0, 0, DefaultSSHPort},
		{"custom", 0, 2222, 2222},
		{"same as web port", 9443, 9443, 9443},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0", WebPort: tc.webPort, SSHPort: tc.sshPort})
			if cfg.System.Management.SSHPort != tc.wantSSH {
				t.Errorf("Starter SSHPort = %d, want %d", cfg.System.Management.SSHPort, tc.wantSSH)
			}
			if err := cfg.Validate(); err != nil {
				t.Errorf("Starter Validate: %v", err)
			}
			single, err := StarterSingle(SingleOptions{Interface: in, Gateways: gws, WebPort: tc.webPort, SSHPort: tc.sshPort})
			if err != nil {
				t.Fatalf("StarterSingle: %v", err)
			}
			if single.System.Management.SSHPort != tc.wantSSH {
				t.Errorf("StarterSingle SSHPort = %d, want %d", single.System.Management.SSHPort, tc.wantSSH)
			}
			if err := single.Validate(); err != nil {
				t.Errorf("StarterSingle Validate: %v", err)
			}
		})
	}
}

// A WAN with a static address keeps it, with its gateway, in each family it
// has a default route in, so the first apply does not swap it for a lease it
// will never get. What it learns stays learned.
func TestStarterKeepsAStaticWAN(t *testing.T) {
	t.Parallel()
	gw4 := Gateway{Name: "gw_eth0_v4", Enabled: true, Interface: "eth0", Address: "192.0.2.1"}
	gw6 := Gateway{Name: "gw_eth0_v6", Enabled: true, Interface: "eth0", Address: "2001:db8::1"}
	static := Interface{
		Name: "eth0", MTU: 1492,
		IPv4: IPv4{Mode: AddrStatic, Address: "192.0.2.10/24"},
		IPv6: IPv6{Mode: AddrStatic, Address: "2001:db8::10/64"},
	}
	slaac := static
	slaac.IPv6 = IPv6{Mode: AddrSLAAC, Token: "eui64"}
	private := slaac
	private.IPv4 = IPv4{Mode: AddrStatic, Address: "10.0.0.2/24"}
	unaddressed6 := static
	unaddressed6.IPv6 = IPv6{Mode: AddrNone}
	gwPrivate := Gateway{Name: "gw_eth0_v4", Enabled: true, Interface: "eth0", Address: "10.0.0.1"}
	for _, tc := range []struct {
		name     string
		seed     WANSeed
		v4, v6   AddrMode
		gateways []string
		mtu      int
		blocks   bool
		quad9v6  bool
	}{
		{"static in both, routed in both", WANSeed{static, []Gateway{gw4, gw6}, RoutedFamilies{true, true}}, AddrStatic, AddrStatic, []string{"192.0.2.1", "2001:db8::1"}, 1492, true, false},
		{"static IPv4 and SLAAC", WANSeed{slaac, []Gateway{gw4}, RoutedFamilies{true, true}}, AddrStatic, AddrSLAAC, []string{"192.0.2.1"}, 1492, true, false},
		{"routed in IPv6 only", WANSeed{static, []Gateway{gw6}, RoutedFamilies{IPv6: true}}, AddrDHCP, AddrStatic, []string{"2001:db8::1"}, 1492, true, true},
		{"behind a private upstream", WANSeed{private, []Gateway{gwPrivate}, RoutedFamilies{IPv4: true}}, AddrStatic, AddrSLAAC, []string{"10.0.0.1"}, 1492, false, false},
		{"a bridge with no route", WANSeed{static, nil, RoutedFamilies{}}, AddrDHCP, AddrSLAAC, []string{""}, 0, true, false},
		{"an advertised route and no IPv6 address", WANSeed{unaddressed6, nil, RoutedFamilies{IPv6: true}}, AddrDHCP, AddrSLAAC, []string{""}, 0, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			seed := tc.seed
			cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", WANSeed: &seed, Services: true})
			wan := cfg.Interfaces[1]
			if wan.IPv4.Mode != tc.v4 || wan.IPv6.Mode != tc.v6 || wan.MTU != tc.mtu || wan.Zone != "wan" || wan.BlockPrivate != tc.blocks {
				t.Errorf("wan = %+v, want IPv4 %s, IPv6 %s, MTU %d, blockPrivate %v", wan, tc.v4, tc.v6, tc.mtu, tc.blocks)
			}
			if tc.v4 == AddrStatic && wan.IPv4.Address != seed.Interface.IPv4.Address {
				t.Errorf("IPv4 = %+v", wan.IPv4)
			}
			if tc.v6 == AddrStatic && wan.IPv6.Address != seed.Interface.IPv6.Address {
				t.Errorf("IPv6 = %+v", wan.IPv6)
			}
			if wan.IPv6.Token != "" {
				t.Errorf("IPv6 = %+v, want the RFC 7217 host part rather than the seed's", wan.IPv6)
			}
			var addrs []string
			for _, g := range cfg.Gateways {
				addrs = append(addrs, g.Address)
			}
			if !slices.Equal(addrs, tc.gateways) {
				t.Errorf("gateway addresses = %q, want %q", addrs, tc.gateways)
			}
			if len(cfg.System.DNSServers) != 0 {
				t.Errorf("router's own DNS servers = %v, want the ones it has", cfg.System.DNSServers)
			}
			want := Quad9()
			if tc.quad9v6 {
				want = Quad9v6()
			}
			if !slices.Equal(cfg.Services.DNS.Upstreams, want) {
				t.Errorf("DNS upstreams = %v, want %v, reachable by the WAN's route", cfg.Services.DNS.Upstreams, want)
			}
			if err := cfg.Validate(); err != nil {
				t.Errorf("validate: %v", err)
			}
		})
	}
}

// A seed of another link than the WAN named is not the WAN's.
func TestStarterIgnoresASeedOfAnotherLink(t *testing.T) {
	t.Parallel()
	seed := WANSeed{Interface: Interface{Name: "eth2", IPv4: IPv4{Mode: AddrStatic, Address: "192.0.2.10/24"}}, Routed: RoutedFamilies{IPv4: true}}
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", WANSeed: &seed})
	if wan := cfg.Interfaces[1]; wan.IPv4.Mode != AddrDHCP {
		t.Errorf("wan = %+v, want DHCP", wan)
	}
}

package gateway

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
)

func detectConfig(gateways ...model.Gateway) *model.Config {
	return &model.Config{
		Version:  model.SchemaVersion,
		Zones:    []model.Zone{{Name: "wan", External: true}},
		Gateways: gateways,
	}
}

func TestCoveredBy(t *testing.T) {
	t.Parallel()
	cfg := detectConfig(
		model.Gateway{Name: "wan1", Enabled: true, Interface: "eth0"},
		model.Gateway{Name: "backup", Enabled: true, Interface: "eth1", Address: "198.51.100.1"},
		model.Gateway{Name: "spare", Interface: "eth2"},
		model.Gateway{Name: "old", Interface: "eth3"},
		model.Gateway{Name: "lte", Enabled: true, Interface: "eth3"},
	)
	cases := map[string]struct {
		in             Detected
		want, disabled string
	}{
		"a dynamic gateway covers whatever it learns": {
			Detected{Address: "203.0.113.1", Interface: "eth0", Family: FamilyIPv4}, "wan1", ""},
		"an address that matches": {
			Detected{Address: "198.51.100.1", Interface: "eth1", Family: FamilyIPv4}, "backup", ""},
		"the same address on another interface is another gateway": {
			Detected{Address: "198.51.100.1", Interface: "eth9"}, "", ""},
		"an address the configured one does not claim": {
			Detected{Address: "198.51.100.9", Interface: "eth1"}, "", ""},
		"a disabled gateway covers nothing": {
			Detected{Address: "192.0.2.1", Interface: "eth2"}, "", "spare"},
		"an enabled gateway wins over a disabled one": {
			Detected{Address: "192.0.2.1", Interface: "eth3"}, "lte", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, disabled := coveredBy(cfg, tc.in); got != tc.want || disabled != tc.disabled {
				t.Errorf("coveredBy = %q, %q, want %q, %q", got, disabled, tc.want, tc.disabled)
			}
		})
	}
}

// A gateway that learns its next hop claims a route only in a family its
// interface learns one in: beside a static IPv4 address the IPv4 route is
// the static gateway's, or none's. A tunnel claims none.
func TestCoveredByTheFamiliesAGatewayLearns(t *testing.T) {
	t.Parallel()
	cfg := detectConfig(
		model.Gateway{Name: "learned", Enabled: true, Interface: "eth0"},
		model.Gateway{Name: "vpn", Enabled: true, Interface: "wg0"},
		model.Gateway{Name: "wg_static", Enabled: true, Interface: "wg0", Address: "10.9.0.2"},
		model.Gateway{Name: "ovpn_static", Enabled: true, Interface: "ovpn0", Address: "10.8.0.1"},
		model.Gateway{Name: "ts_static", Enabled: true, Interface: model.TailscaleDevice, Address: "100.64.0.1"},
		model.Gateway{Name: "port_static", Enabled: true, Interface: "eth4", Address: "198.51.100.9"},
		model.Gateway{Name: "off_dhcp", Enabled: true, Interface: "eth1"},
		model.Gateway{Name: "off_static", Enabled: true, Interface: "eth2", Address: "198.51.100.1"},
		model.Gateway{Name: "off_disabled", Enabled: false, Interface: "eth3", Address: "203.0.113.9"},
	)
	cfg.Interfaces = []model.Interface{
		{Name: "eth0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "203.0.113.2/24"}, IPv6: model.IPv6{Mode: model.AddrSLAAC}},
		{Name: "wg0", Enabled: true, WireGuard: &model.WireGuard{}, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "10.9.0.1/24"}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: "ovpn0", Enabled: true, OpenVPN: &model.OpenVPN{}, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: model.TailscaleDevice, Enabled: true, Tailscale: &model.Tailscale{Port: 41641}, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: "br0", Zone: "wan", Enabled: true, Bridge: &model.Bridge{Members: []string{"eth4"}}, IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: "eth4", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: "eth1", Zone: "wan", Enabled: false, IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrSLAAC}},
		{Name: "eth2", Zone: "wan", Enabled: false, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.2/24"}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: "eth3", Zone: "wan", Enabled: false, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "203.0.113.10/24"}, IPv6: model.IPv6{Mode: model.AddrNone}},
	}
	cases := map[string]struct {
		in   Detected
		want string
	}{
		"an advertised IPv6 route":                   {Detected{Address: "fe80::1", Interface: "eth0", Family: FamilyIPv6}, "learned"},
		"an IPv6 route with no family given":         {Detected{Address: "fe80::1", Interface: "eth0"}, "learned"},
		"a static IPv4 route":                        {Detected{Address: "203.0.113.1", Interface: "eth0", Family: FamilyIPv4}, ""},
		"an unaddressed route on a WireGuard tunnel": {Detected{Address: "10.9.0.9", Interface: "wg0"}, ""},
		"an addressed WireGuard gateway claims it":   {Detected{Address: "10.9.0.2", Interface: "wg0", Family: FamilyIPv4}, "wg_static"},
		"an addressed OpenVPN gateway claims none":   {Detected{Address: "10.8.0.1", Interface: "ovpn0", Family: FamilyIPv4}, ""},
		"an addressed Tailscale gateway claims none": {Detected{Address: "100.64.0.1", Interface: model.TailscaleDevice, Family: FamilyIPv4}, ""},
		"an addressed port gateway claims none":      {Detected{Address: "198.51.100.9", Interface: "eth4", Family: FamilyIPv4}, ""},
		"a learned route on a disabled link":         {Detected{Address: "192.0.2.1", Interface: "eth1", Family: FamilyIPv4}, ""},
		"a static route on a disabled interface":     {Detected{Address: "198.51.100.1", Interface: "eth2", Family: FamilyIPv4}, ""},
		"a disabled gateway on a disabled interface": {Detected{Address: "203.0.113.9", Interface: "eth3", Family: FamilyIPv4}, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, disabled := coveredBy(cfg, tc.in); got != tc.want || disabled != "" {
				t.Errorf("coveredBy = %q, %q, want %q, %q", got, disabled, tc.want, "")
			}
		})
	}
}

// Adopting a DHCP route must not pin the address it happens to have: the
// next lease would break it.
func TestSuggestLeavesDynamicAddressesAlone(t *testing.T) {
	t.Parallel()
	cfg := detectConfig()
	dynamic := Suggest(cfg, Detected{Address: "203.0.113.1", Interface: "eth0", Protocol: "dhcp"})
	if dynamic.Address != "" {
		t.Errorf("address = %q, want it left to DHCP", dynamic.Address)
	}
	if dynamic.Name != "gw_eth0" || dynamic.Interface != "eth0" || !dynamic.Enabled {
		t.Errorf("suggestion = %+v", dynamic)
	}

	static := Suggest(cfg, Detected{Address: "203.0.113.1", Interface: "eth0", Protocol: "static"})
	if static.Address != "203.0.113.1" {
		t.Errorf("a static route should keep its address, got %q", static.Address)
	}
	ra := Suggest(cfg, Detected{Address: "fe80::1", Interface: "eth0", Protocol: "ra"})
	if ra.Address != "" {
		t.Errorf("a route from an advertisement should not be pinned, got %q", ra.Address)
	}
	bootEth := Suggest(cfg, Detected{Address: "203.0.113.1", Interface: "eth0", Protocol: "boot"})
	if bootEth.Address != "203.0.113.1" {
		t.Errorf("a boot route with a next hop on ethernet should keep its address, got %q", bootEth.Address)
	}
	pppCfg := detectConfig()
	pppCfg.Interfaces = []model.Interface{
		{Name: "ppp0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrPPP}, IPv6: model.IPv6{Mode: model.AddrPPP}, PPPoE: &model.PPPoE{Parent: "eth0", Username: "u", Password: "p"}},
	}
	for _, d := range []Detected{
		{Address: "", Interface: "ppp0", Family: FamilyIPv4, Protocol: "boot"},
		{Address: "198.51.100.1", Interface: "ppp0", Family: FamilyIPv4, Protocol: "boot"},
	} {
		if got := Suggest(pppCfg, d); got.Address != "" {
			t.Errorf("PPPoE boot route %+v pinned address %q, want empty", d, got.Address)
		}
	}
}

// A gateway is offered for a route only where it would carry it: on a
// configured interface that is on, and, for a dynamic route adopted without
// its address, in a family the interface learns.
func TestFollowable(t *testing.T) {
	t.Parallel()
	cfg := detectConfig()
	cfg.Interfaces = []model.Interface{
		{
			Name: "eth0", Zone: "wan", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.2/24"},
			IPv6: model.IPv6{Mode: model.AddrSLAAC},
		},
		{Name: "eth1", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: "eth2", Zone: "wan", IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrSLAAC}},
		{Name: "ppp0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrPPP}, IPv6: model.IPv6{Mode: model.AddrPPP}, PPPoE: &model.PPPoE{Parent: "eth5", Username: "u", Password: "p"}},
		{Name: "ppp1", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrPPP}, PPPoE: &model.PPPoE{Parent: "eth6", Username: "u", Password: "p"}},
		{Name: "eth5", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: "eth6", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: "br0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrNone}, Bridge: &model.Bridge{Members: []string{"eth3"}}},
		{Name: "eth3", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: "bond0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrNone}, Bond: &model.Bond{Mode: model.BondLACP, Members: []string{"eth4"}}},
		{Name: "eth4", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}},
		{Name: "wg0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "10.66.1.2/32"}, IPv6: model.IPv6{Mode: model.AddrNone}, WireGuard: &model.WireGuard{}},
		{Name: "ovpn0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}, OpenVPN: &model.OpenVPN{}},
		{Name: model.TailscaleDevice, Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}, Tailscale: &model.Tailscale{Port: 41641}},
	}
	for _, tc := range []struct {
		name string
		d    Detected
		want bool
	}{
		{"DHCP on static IPv4", Detected{Address: "192.0.2.1", Interface: "eth0", Protocol: "dhcp", Family: FamilyIPv4}, false},
		{"DHCP on static IPv4, family from the address", Detected{Address: "192.0.2.1", Interface: "eth0", Protocol: "dhcp"}, false},
		{"static on static IPv4", Detected{Address: "192.0.2.1", Interface: "eth0", Protocol: "static", Family: FamilyIPv4}, true},
		{"RA on SLAAC", Detected{Address: "fe80::1", Interface: "eth0", Protocol: "ra", Family: FamilyIPv6}, true},
		{"RA on SLAAC, family from the address", Detected{Address: "fe80::1", Interface: "eth0", Protocol: "ra"}, true},
		{"DHCP on DHCP", Detected{Address: "198.51.100.1", Interface: "eth1", Protocol: "dhcp", Family: FamilyIPv4}, true},
		{"RA on IPv6 off", Detected{Address: "fe80::1", Interface: "eth1", Protocol: "ra", Family: FamilyIPv6}, false},
		{"on a disabled interface", Detected{Address: "198.51.100.1", Interface: "eth2", Protocol: "dhcp", Family: FamilyIPv4}, false},
		{"PPP in both families", Detected{Address: "fe80::1", Interface: "ppp0", Protocol: "ra", Family: FamilyIPv6}, true},
		{"PPP device-only IPv4 boot route", Detected{Address: "", Interface: "ppp0", Protocol: "boot", Family: FamilyIPv4}, true},
		{"PPP addressed IPv4 boot route", Detected{Address: "198.51.100.1", Interface: "ppp0", Protocol: "boot", Family: FamilyIPv4}, true},
		{"PPP device-only IPv4 on IPv6-only session", Detected{Address: "", Interface: "ppp1", Protocol: "boot", Family: FamilyIPv4}, false},
		{"device-only route on static IPv4", Detected{Address: "", Interface: "eth0", Protocol: "boot", Family: FamilyIPv4}, false},
		{"device-only route on WireGuard tunnel", Detected{Address: "", Interface: "wg0", Protocol: "boot", Family: FamilyIPv4}, false},
		{"boot route with next hop on static IPv4", Detected{Address: "192.0.2.1", Interface: "eth0", Protocol: "boot", Family: FamilyIPv4}, true},
		{"DHCP through a WireGuard tunnel", Detected{Address: "198.51.100.9", Interface: "wg0", Protocol: "dhcp", Family: FamilyIPv4}, false},
		{"RA through a WireGuard tunnel", Detected{Address: "fe80::9", Interface: "wg0", Protocol: "ra", Family: FamilyIPv6}, false},
		{"static through a WireGuard tunnel", Detected{Address: "10.66.1.1", Interface: "wg0", Protocol: "static", Family: FamilyIPv4}, false},
		{"static through OpenVPN", Detected{Address: "10.8.0.1", Interface: "ovpn0", Protocol: "static", Family: FamilyIPv4}, false},
		{"kernel route on Tailscale", Detected{Address: "100.64.0.1", Interface: model.TailscaleDevice, Protocol: "kernel", Family: FamilyIPv4}, false},
		{"static on a bridge port", Detected{Address: "198.51.100.1", Interface: "eth3", Protocol: "static", Family: FamilyIPv4}, false},
		{"static on a bond port", Detected{Address: "198.51.100.1", Interface: "eth4", Protocol: "static", Family: FamilyIPv4}, false},
		{"static on a PPPoE parent", Detected{Address: "198.51.100.1", Interface: "eth5", Protocol: "static", Family: FamilyIPv4}, false},
		{"on an interface not configured", Detected{Address: "198.51.100.1", Interface: "eth9", Protocol: "static", Family: FamilyIPv4}, false},
	} {
		if got := Followable(cfg, tc.d); got != tc.want {
			t.Errorf("%s: Followable = %v, want %v", tc.name, got, tc.want)
		}
		if !tc.want {
			continue
		}
		g := Suggest(cfg, tc.d)
		cfg := *cfg
		cfg.Gateways = []model.Gateway{g}
		if enabled, _ := coveredBy(&cfg, tc.d); enabled != g.Name {
			t.Errorf("%s: the suggested gateway does not claim its route", tc.name)
		}
	}
	for _, iface := range []string{"wg0", "ovpn0", model.TailscaleDevice} {
		if Adoptable(cfg, Detected{Address: "198.51.100.1", Interface: iface, Protocol: "static"}) {
			t.Errorf("Adoptable(%s) = true, want false", iface)
		}
	}
	if !Adoptable(cfg, Detected{Address: "198.51.100.1", Interface: "eth3", Protocol: "static"}) {
		t.Error("Adoptable on a configured port = false, want true so freeing it in draft works")
	}
	if Followable(nil, Detected{Address: "192.0.2.1", Interface: "eth0", Protocol: "static"}) {
		t.Error("a route is followable with no configuration")
	}
}

func TestSuggestFindsAFreeName(t *testing.T) {
	t.Parallel()
	cfg := detectConfig(model.Gateway{Name: "gw_eth0", Interface: "eth0"})
	cfg.GatewayGroups = []model.GatewayGroup{{Name: "gw_eth02"}}
	got := Suggest(cfg, Detected{Interface: "eth0", Protocol: "dhcp"})
	if got.Name != "gw_eth03" {
		t.Errorf("name = %q, want one free across gateways and groups", got.Name)
	}
	if nilGot := Suggest(nil, Detected{Interface: "eth0", Protocol: "dhcp"}); nilGot.Name != "gw_eth0" || nilGot.Priority != 0 {
		t.Errorf("Suggest(nil) = %+v", nilGot)
	}
	// Naming continues past 99 and priority clamps at 255.
	many := make([]model.Gateway, 256)
	many[0] = model.Gateway{Name: "gw_eth0", Interface: "eth0"}
	for i := 1; i < len(many); i++ {
		many[i] = model.Gateway{Name: "gw_eth0" + strconv.Itoa(i+1), Interface: "eth0"}
	}
	crowded := Suggest(detectConfig(many...), Detected{Interface: "eth0", Protocol: "dhcp"})
	if crowded.Name != "gw_eth0257" || crowded.Priority != 255 {
		t.Errorf("crowded = %+v, want gw_eth0257 at priority 255", crowded)
	}
	// Interface names with dots and dashes still make a valid name.
	vlan := Suggest(detectConfig(), Detected{Interface: "enp8s0.101", Protocol: "dhcp"})
	if vlan.Name != "gw_enp8s0_101" {
		t.Errorf("name = %q", vlan.Name)
	}
	if err := (&model.Config{
		Version: model.SchemaVersion,
		Zones:   []model.Zone{{Name: "wan"}},
		Interfaces: []model.Interface{{Name: "enp8s0.101", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrNone},
			VLAN: &model.VLAN{Parent: "enp8s0", ID: 101}}},
		Gateways: []model.Gateway{vlan},
		NAT:      model.NAT{Outbound: model.OutboundNAT{Mode: model.OutboundDisabled}},
	}).Validate(); err != nil {
		t.Errorf("the suggested gateway does not validate: %v", err)
	}
}

func TestRouteProtocolNames(t *testing.T) {
	t.Parallel()
	for proto, want := range map[int]string{
		unix.RTPROT_DHCP:   "dhcp",
		unix.RTPROT_RA:     "ra",
		unix.RTPROT_BOOT:   "boot",
		unix.RTPROT_STATIC: "static",
		unix.RTPROT_KERNEL: "kernel",
	} {
		if got := routeProtocol(netlink.Protocol(proto)); got != want {
			t.Errorf("protocol %d = %q, want %q", proto, got, want)
		}
	}
}

// Detect reads the real routing table, so it runs in a namespace where a
// default route can be added without touching the host.
func TestDetectReadsTheKernel(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}

	link := netnstest.Dummy(t, "wan0", "203.0.113.2/24")
	if err := netlink.AddRoute(netlink.Route{
		LinkIndex: link.Index,
		Gw:        net.ParseIP("203.0.113.1"),
		Priority:  100,
	}); err != nil {
		t.Fatalf("default route: %v", err)
	}

	// Nothing configured: the route is reported as unclaimed.
	got, err := Detect(detectConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("detected %+v, want the one default route", got)
	}
	d := got[0]
	if d.Address != "203.0.113.1" || d.Interface != "wan0" || d.Metric != 100 || d.Family != "IPv4" {
		t.Errorf("detected = %+v", d)
	}
	if d.Configured != "" {
		t.Errorf("an unconfigured route was reported as covered by %q", d.Configured)
	}

	// Once a gateway covers it, the page can stop offering it.
	covered, err := Detect(detectConfig(model.Gateway{Name: "wan1", Enabled: true, Interface: "wan0"}))
	if err != nil {
		t.Fatal(err)
	}
	if covered[0].Configured != "wan1" {
		t.Errorf("configured = %q, want wan1", covered[0].Configured)
	}
	// And what it suggests would actually apply.
	s := Suggest(detectConfig(), d)
	if s.Interface != "wan0" || !strings.HasPrefix(s.Name, "gw_") {
		t.Errorf("suggestion = %+v", s)
	}
	if d.Demoted {
		t.Errorf("a route at its own metric was reported as demoted: %+v", d)
	}

	// A route the monitor moved off a dead gateway says so.
	if _, err := NewNetlinkRouter().Demote(Status{Name: "wan1", Interface: "wan0", Address: "203.0.113.1"}, FamilyIPv4); err != nil {
		t.Fatal(err)
	}
	demoted, err := Detect(detectConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(demoted) != 1 || !demoted[0].Demoted || demoted[0].Metric != DemoteMetric+100 {
		t.Errorf("after demoting = %+v, want the one route, demoted", demoted)
	}
}

// A PPPoE session installs a device-only proto boot default route (Gw == nil).
// Detect reports it without skipping it, ignores special routes like blackhole,
// and SuggestAll shares one unpinned gateway across it and an IPv6 RA route.
func TestDetectReadsDeviceOnlyPPPoERoute(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	noDAD(t)
	ppp := netnstest.Dummy(t, "ppp0")
	if err := netlink.AddPeerAddr(ppp.Index, netip.MustParseAddr("198.51.100.10"), netip.MustParsePrefix("198.51.100.1/32")); err != nil {
		t.Fatalf("peer addr: %v", err)
	}
	netnstest.AddAddr(t, ppp.Index, netip.MustParsePrefix("fe80::10/64"))
	if err := netlink.AddRoute(netlink.Route{
		Family:    unix.AF_INET,
		LinkIndex: ppp.Index,
		Priority:  10,
		Protocol:  unix.RTPROT_BOOT,
		Scope:     unix.RT_SCOPE_LINK,
	}); err != nil {
		t.Fatalf("pppoe default route: %v", err)
	}
	if err := netlink.AddRoute(netlink.Route{
		Family:   unix.AF_INET,
		Priority: 5,
		Type:     unix.RTN_BLACKHOLE,
	}); err != nil {
		t.Fatalf("blackhole default route: %v", err)
	}
	addDefault(t, ppp, "fe80::1", 1024, unix.RTPROT_RA)

	cfg := detectConfig()
	cfg.Interfaces = []model.Interface{
		{
			Name: "ppp0", Zone: "wan", Enabled: true,
			IPv4:  model.IPv4{Mode: model.AddrPPP},
			IPv6:  model.IPv6{Mode: model.AddrPPP},
			PPPoE: &model.PPPoE{Parent: "eth0", Username: "u", Password: "p", IPv6: true},
		},
	}

	got, err := Detect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("detected = %+v, want IPv4 device route and IPv6 RA (no blackhole)", got)
	}
	var v4 *Detected
	for i := range got {
		if got[i].Family == FamilyIPv4 {
			v4 = &got[i]
		}
	}
	if v4 == nil || v4.Address != "" || v4.Interface != "ppp0" || v4.Protocol != "boot" || v4.Metric != 10 {
		t.Fatalf("detected IPv4 route = %+v, want empty address on ppp0 proto boot metric 10", v4)
	}

	suggested := SuggestAll(cfg, got)
	if len(suggested) != 2 || suggested[0] == nil || suggested[1] == nil {
		t.Fatalf("SuggestAll = %+v, want both offered", suggested)
	}
	if suggested[0].Name != "gw_ppp0" || suggested[0].Address != "" || suggested[1].Name != "gw_ppp0" {
		t.Errorf("SuggestAll = %+v, %+v, want one shared unpinned gw_ppp0", suggested[0], suggested[1])
	}

	cfg.Gateways = []model.Gateway{*suggested[0]}
	covered, err := Detect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range covered {
		if d.Configured != "gw_ppp0" {
			t.Errorf("detected %+v not covered by gw_ppp0", d)
		}
	}
}

func TestSuggestAllNumbersDistinctRoutesOnOneInterface(t *testing.T) {
	t.Parallel()
	cfg := detectConfig()
	cfg.Interfaces = []model.Interface{
		{
			Name: "eth0", Zone: "wan", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.2/24"},
			IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8::2/64"},
		},
		{
			Name: "eth1", Zone: "wan", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrDHCP},
			IPv6: model.IPv6{Mode: model.AddrSLAAC},
		},
		{
			Name: "eth2", Zone: "wan", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.2/24"},
			IPv6: model.IPv6{Mode: model.AddrSLAAC},
		},
	}

	// Two static routes on eth0 cannot share a gateway: distinct names and priorities.
	staticPair := []Detected{
		{Interface: "eth0", Address: "192.0.2.1", Family: FamilyIPv4, Protocol: "static"},
		{Interface: "eth0", Address: "2001:db8::1", Family: FamilyIPv6, Protocol: "static"},
	}
	got := SuggestAll(cfg, staticPair)
	if len(got) != 2 || got[0] == nil || got[1] == nil {
		t.Fatalf("staticPair = %+v", got)
	}
	if got[0].Name != "gw_eth0" || got[0].Priority != 0 || got[0].Address != "192.0.2.1" {
		t.Errorf("first = %+v", *got[0])
	}
	if got[1].Name != "gw_eth02" || got[1].Priority != 1 || got[1].Address != "2001:db8::1" {
		t.Errorf("second = %+v", *got[1])
	}

	// Dynamic dual-stack on eth1 shares one address-less gateway.
	dynPair := []Detected{
		{Interface: "eth1", Address: "198.51.100.1", Family: FamilyIPv4, Protocol: "dhcp"},
		{Interface: "eth1", Address: "fe80::1", Family: FamilyIPv6, Protocol: "ra"},
	}
	got = SuggestAll(cfg, dynPair)
	if got[0] == nil || got[1] == nil || got[0].Name != "gw_eth1" || got[1].Name != "gw_eth1" || got[1].Priority != 0 {
		t.Errorf("dynPair = %+v, want both sharing gw_eth1 at priority 0", got)
	}

	// Unfollowable DHCP on static eth2 does not consume gw_eth2 ahead of a static + RA pair.
	hybrid := []Detected{
		{Interface: "eth2", Address: "198.51.100.9", Family: FamilyIPv4, Protocol: "dhcp"},
		{Interface: "eth2", Address: "198.51.100.1", Family: FamilyIPv4, Protocol: "static"},
		{Interface: "eth2", Address: "fe80::2", Family: FamilyIPv6, Protocol: "ra"},
	}
	got = SuggestAll(cfg, hybrid)
	if got[1] == nil || got[1].Name != "gw_eth2" || got[1].Priority != 0 {
		t.Errorf("hybrid static = %+v, want gw_eth2 priority 0", got[1])
	}
	if got[2] == nil || got[2].Name != "gw_eth22" || got[2].Priority != 1 || got[2].Address != "" {
		t.Errorf("hybrid ra = %+v, want gw_eth22 priority 1 with empty address", got[2])
	}

	// Nil config returns nil entries; covered/disabled/unadoptable routes get nil without mutating cfg.
	if nilOut := SuggestAll(nil, staticPair); len(nilOut) != 2 || nilOut[0] != nil || nilOut[1] != nil {
		t.Errorf("SuggestAll(nil) = %+v, want [nil nil]", nilOut)
	}
	cfg.Gateways = []model.Gateway{
		{Name: "existing", Enabled: true, Interface: "eth0", Address: "192.0.2.1"},
		{Name: "off", Enabled: false, Interface: "eth0", Address: "2001:db8::1"},
	}
	beforeLen := len(cfg.Gateways)
	skipped := SuggestAll(cfg, []Detected{
		{Interface: "eth0", Address: "192.0.2.1", Family: FamilyIPv4, Protocol: "static"},
		{Interface: "eth0", Address: "2001:db8::1", Family: FamilyIPv6, Protocol: "static"},
		{Interface: "eth9", Address: "198.51.100.9", Family: FamilyIPv4, Protocol: "static"},
		{Interface: "eth1", Address: "198.51.100.1", Family: FamilyIPv4, Protocol: "dhcp"},
	})
	if skipped[0] != nil || skipped[1] != nil || skipped[2] != nil {
		t.Errorf("covered/disabled/unadoptable routes = %+v, want nil", skipped[:3])
	}
	if skipped[3] == nil || skipped[3].Name != "gw_eth1" || skipped[3].Priority != 2 {
		t.Errorf("uncovered eth1 = %+v, want gw_eth1 priority 2", skipped[3])
	}
	if len(cfg.Gateways) != beforeLen {
		t.Errorf("SuggestAll mutated cfg.Gateways: len = %d, want %d", len(cfg.Gateways), beforeLen)
	}
}

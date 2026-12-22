package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"ostiole/internal/sysctl"
)

func TestStarterValidates(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("starter config invalid: %v", err)
	}
	if got := cfg.ZoneInterfaces("lan"); len(got) != 1 || got[0] != "eth1" {
		t.Errorf("ZoneInterfaces(lan) = %v", got)
	}
	// Every router starts in UTC, and says so rather than leaving it to be
	// inferred from an empty field.
	if cfg.System.Timezone != "UTC" {
		t.Errorf("starter timezone = %q, want UTC", cfg.System.Timezone)
	}
}

func TestValidateTimezone(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24"})
	cfg.System.Timezone = "Mars/Olympus"
	err := cfg.Validate()
	if err == nil {
		t.Fatal("want an error for a zone that does not exist")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) || !hasPath(ve, "system.timezone") {
		t.Errorf("issues = %v", err)
	}
	// Empty is the default rather than a mistake.
	cfg.System.Timezone = ""
	if err := cfg.Validate(); err != nil {
		t.Errorf("empty timezone rejected: %v", err)
	}
}

func hasPath(ve *ValidationError, path string) bool {
	for _, i := range ve.Issues {
		if i.Path == path {
			return true
		}
	}
	return false
}

func TestParsePortRange(t *testing.T) {
	t.Parallel()
	good := []struct {
		in   string
		want PortRange
	}{
		{"443", PortRange{443, 443}},
		{" 8000-8100 ", PortRange{8000, 8100}},
		{"1-65535", PortRange{1, 65535}},
	}
	for _, tc := range good {
		got, err := ParsePortRange(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParsePortRange(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"", "0", "65536", "80-70", "a", "80-", "-80", "1-2-3"} {
		if _, err := ParsePortRange(in); err == nil {
			t.Errorf("ParsePortRange(%q) succeeded, want error", in)
		}
	}
}

func TestParseAddress(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"10.0.0.1":          "10.0.0.1/32",
		"10.0.0.7/8":        "10.0.0.0/8",
		"192.0.2.1":         "192.0.2.1/32",
		"2001:db8::1":       "2001:db8::1/128",
		"2001:db8::/32":     "2001:db8::/32",
		"2001:db8::ffff/32": "2001:db8::/32",
	}
	for in, want := range cases {
		got, err := ParseAddress(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseAddress(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "10.0.0.256", "10.0.0.0/33", "host.example", "10.0.0.1/-1"} {
		if _, err := ParseAddress(in); err == nil {
			t.Errorf("ParseAddress(%q) succeeded, want error", in)
		}
	}
	for _, in := range []string{"2001:db8::1%x", "fe80::1%eth0", " fe80::1%x", "fe80::1%x/64"} {
		want := fmt.Sprintf("invalid address %q: write it without the zone after %%", strings.TrimSpace(in))
		if _, err := ParseAddress(in); err == nil || err.Error() != want {
			t.Errorf("ParseAddress(%q) err = %v; want %q", in, err, want)
		}
	}
}

func TestParseIP(t *testing.T) {
	t.Parallel()
	good := []struct {
		in   string
		want string
	}{
		{"192.0.2.1", "192.0.2.1"},
		{" 192.0.2.1 ", "192.0.2.1"},
		{"2001:db8::1", "2001:db8::1"},
	}
	for _, tc := range good {
		got, err := ParseIP(tc.in)
		if err != nil || got.String() != tc.want {
			t.Errorf("ParseIP(%q) = %v, %v; want %s", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"", "2001:db8::/32", " example.com "} {
		want := fmt.Sprintf("invalid IP address %q", strings.TrimSpace(in))
		if _, err := ParseIP(in); err == nil || err.Error() != want {
			t.Errorf("ParseIP(%q) err = %v; want %q", in, err, want)
		}
	}
	for _, in := range []string{"2001:db8::1%x", "fe80::1%eth0", " fe80::1%x", "fe80::1%x/64"} {
		want := fmt.Sprintf("invalid IP address %q: write it without the zone after %%", strings.TrimSpace(in))
		if _, err := ParseIP(in); err == nil || err.Error() != want {
			t.Errorf("ParseIP(%q) err = %v; want %q", in, err, want)
		}
	}
}

func TestParseDialIP(t *testing.T) {
	t.Parallel()
	good := []struct {
		in   string
		want string
	}{
		{"fe80::1%eth0", "fe80::1%eth0"},
		{" fe80::1%eth0 ", "fe80::1%eth0"},
		{"2001:db8::1", "2001:db8::1"},
		{"192.0.2.1", "192.0.2.1"},
	}
	for _, tc := range good {
		got, err := ParseDialIP(tc.in)
		if err != nil || got.String() != tc.want {
			t.Errorf("ParseDialIP(%q) = %v, %v; want %s", tc.in, got, err, tc.want)
		}
	}
	longZone := "fe80::1%" + strings.Repeat("a", 16)
	bad := []struct {
		in   string
		want string
	}{
		{"fe80::1%eth0\nallow all", `invalid IP address "fe80::1%eth0\nallow all": the zone after % must name an interface`},
		{"fe80::1%a b", `invalid IP address "fe80::1%a b": the zone after % must name an interface`},
		{"fe80::1%eth0#5353", `invalid IP address "fe80::1%eth0#5353": the zone after % must name an interface`},
		{longZone, fmt.Sprintf("invalid IP address %q: the zone after %% must name an interface", longZone)},
		{"example.com", `invalid IP address "example.com"`},
	}
	for _, tc := range bad {
		if _, err := ParseDialIP(tc.in); err == nil || err.Error() != tc.want {
			t.Errorf("ParseDialIP(%q) err = %v; want %q", tc.in, err, tc.want)
		}
	}
}

func TestParseDNSServer(t *testing.T) {
	t.Parallel()
	good := []struct {
		in   string
		addr string
		port uint16
	}{
		{"fe80::1%eth0", "fe80::1%eth0", 53},
		{"fe80::1%eth0#5353", "fe80::1%eth0", 5353},
		{"fe80::1%eth0 # 5353", "fe80::1%eth0", 5353},
	}
	for _, tc := range good {
		got, err := ParseDNSServer(tc.in)
		if err != nil || got.Addr().String() != tc.addr || got.Port() != tc.port {
			t.Errorf("ParseDNSServer(%q) = %v, %v; want %s port %d", tc.in, got, err, tc.addr, tc.port)
		}
	}
	if _, err := ParseDNSServer("fe80::1%x\ny#53"); err == nil {
		t.Error("ParseDNSServer accepted a zone with a newline, want error")
	}
}

func TestValidateDialZones(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.System.DNSServers = []string{"fe80::1%eth0\nallow"}
	cfg.Services.DNS = DNSServer{
		Enabled:   true,
		Upstreams: []string{"fe80::1%eth0\nallow"},
		DomainOverrides: []DomainOverride{
			{Domain: "corp.example.com", Servers: []string{"fe80::1%x\ny#53"}},
		},
	}
	var ve *ValidationError
	if !errors.As(cfg.Validate(), &ve) {
		t.Fatal("want validation issues")
	}
	got := map[string]bool{}
	for _, i := range ve.Issues {
		got[i.Path] = true
	}
	for _, p := range []string{
		"system.dnsServers[0]",
		"services.dns.upstreams[0]",
		"services.dns.domainOverrides[0].servers[0]",
	} {
		if !got[p] {
			t.Errorf("missing issue at %s (have %v)", p, ve.Issues)
		}
	}

	cfg.System.DNSServers = []string{"fe80::1%eth0"}
	cfg.Services.DNS.Upstreams = []string{"fe80::1%eth0"}
	cfg.Services.DNS.DomainOverrides[0].Servers = []string{"fe80::1%eth0"}
	if err := cfg.Validate(); err != nil {
		t.Errorf("valid interface zone refused: %v", err)
	}
}

func TestValidateRefusesZonedAddresses(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.NAT.PortForwards = []PortForward{{
		ID:       "pf-zone",
		Enabled:  true,
		Zone:     "wan",
		Protocol: ProtocolTCP,
		Ports:    []string{"443"},
		Target:   "2001:db8::1%x",
	}}
	ruleIdx := len(cfg.Rules)
	cfg.Rules = append(cfg.Rules, Rule{
		ID:       "rule-zone",
		Enabled:  true,
		Zone:     "lan",
		Action:   ActionAccept,
		Protocol: ProtocolTCP,
		Source:   Endpoint{Addresses: []string{"2001:db8::1%x"}},
	})
	var ve *ValidationError
	if !errors.As(cfg.Validate(), &ve) {
		t.Fatal("want validation issues")
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	rulePath := fmt.Sprintf("rules[%d].source.addresses[0]", ruleIdx)
	want := []struct {
		path, msg string
	}{
		{"nat.portForwards[0].target", `invalid IP address "2001:db8::1%x": write it without the zone after %`},
		{rulePath, `invalid address "2001:db8::1%x": write it without the zone after %`},
	}
	if len(ve.Issues) != len(want) {
		t.Errorf("got %d issues, want %d: %v", len(ve.Issues), len(want), ve.Issues)
	}
	for _, tc := range want {
		if got[tc.path] != tc.msg {
			t.Errorf("%s = %q, want %q", tc.path, got[tc.path], tc.msg)
		}
	}
}

func TestValidateCatchesEverything(t *testing.T) {
	t.Parallel()
	cfg := &Config{
		Version: 99,
		System:  System{Hostname: "bad host", DNSServers: []string{"nope"}, KeepRevisions: -1, KeepDriveReadings: -1},
		Zones:   []Zone{{Name: "lan"}, {Name: "lan"}, {Name: "Bad-Zone"}},
		Interfaces: []Interface{
			{Name: "eth0", Zone: "nozone", IPv4: IPv4{Mode: AddrStatic}, IPv6: IPv6{Mode: "magic"}},
			{Name: "eth0", IPv4: IPv4{Mode: AddrDHCP, Address: "1.2.3.4/24", Gateway: "::1"}, IPv6: IPv6{Mode: AddrStatic, Address: "10.0.0.1/24"}},
			{Name: "this-name-is-way-too-long", IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone}, VLAN: &VLAN{Parent: "this-name-is-way-too-long", ID: 5000}, MTU: 10},
		},
		Aliases: []Alias{
			{Name: "hosts", Type: AliasHosts, Entries: []string{"1.2.3.4", "garbage"}},
			{Name: "ports", Type: AliasPorts, Entries: []string{"80", "99999"}},
			{Name: "hosts", Type: "weird"},
		},
		Rules: []Rule{
			{ID: "r1", Zone: "lan", Action: ActionAccept, Protocol: ProtocolAny,
				Source:      Endpoint{Self: true, Ports: []string{"80"}},
				Destination: Endpoint{Addresses: []string{"1.1.1.1"}, Alias: "hosts", Ports: []string{"1"}, PortAlias: "ports"}},
			{ID: "r1", Zone: "missing", DestZone: "missing", Action: "explode", Protocol: "sctp",
				Source: Endpoint{Alias: "ports"}, Destination: Endpoint{PortAlias: "hosts", Self: true, Alias: "hosts"}},
			{ID: "bad id!", Zone: "lan", Action: ActionDrop, Protocol: ProtocolTCP, Destination: Endpoint{Ports: []string{"x"}}},
		},
		NAT: NAT{
			Outbound: OutboundNAT{Mode: "sometimes", Rules: []OutboundRule{{ID: "o1", Zone: "nope", Source: []string{"bad"}}}},
			PortForwards: []PortForward{
				{ID: "pf1", Zone: "nope", Protocol: ProtocolICMP, Target: "not-an-ip", TargetPort: "1-2"},
				{ID: "pf1", Zone: "lan", Protocol: ProtocolTCP, Ports: []string{"bad"}, Target: "10.0.0.1", TargetPort: "x"},
			},
		},
		Routes: []StaticRoute{
			{ID: "rt1", Destination: "10.0.0.0/8", Gateway: "2001:db8::1", Interface: "ghost"},
			{ID: "rt1", Destination: "bad", Gateway: "bad"},
		},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T, want *ValidationError", err)
	}
	wantPaths := []string{
		"version",
		"system.hostname",
		"system.dnsServers[0]",
		"system.keepRevisions",
		"system.keepDriveReadings",
		"zones[1].name",
		"zones[2].name",
		"interfaces[0].zone",
		"interfaces[0].ipv4.address",
		"interfaces[0].ipv6.mode",
		"interfaces[1].name",
		"interfaces[1].ipv4.address",
		"interfaces[1].ipv4.gateway",
		"interfaces[1].ipv6.address",
		"interfaces[2].name",
		"interfaces[2].vlan.parent",
		"interfaces[2].vlan.id",
		"interfaces[2].mtu",
		"aliases[0].entries[1]",
		"aliases[1].entries[1]",
		"aliases[2].name",
		"aliases[2].type",
		"rules[0].source.self",
		"rules[0].source",
		"rules[0].destination",
		"rules[1].id",
		"rules[1].zone",
		"rules[1].destZone",
		"rules[1].action",
		"rules[1].protocol",
		"rules[1].source.alias",
		"rules[1].destination.portAlias",
		"rules[1].destination.self",
		"rules[2].id",
		"rules[2].destination.ports[0]",
		"nat.outbound.mode",
		"nat.outbound.rules[0].zone",
		"nat.outbound.rules[0].source[0]",
		"nat.portForwards[0].zone",
		"nat.portForwards[0].protocol",
		"nat.portForwards[0].ports",
		"nat.portForwards[0].target",
		"nat.portForwards[0].targetPort",
		"nat.portForwards[1].id",
		"nat.portForwards[1].ports[0]",
		"nat.portForwards[1].targetPort",
		"routes[0].gateway",
		"routes[0].interface",
		"routes[1].id",
		"routes[1].destination",
		"routes[1].gateway",
	}
	got := map[string]bool{}
	for _, i := range ve.Issues {
		got[i.Path] = true
	}
	for _, p := range wantPaths {
		if !got[p] {
			t.Errorf("missing issue at %s", p)
		}
	}
	if !strings.Contains(err.Error(), "issue(s)") {
		t.Errorf("Error() = %q", err.Error())
	}
}

func TestValidateRejectsNoZones(t *testing.T) {
	t.Parallel()
	cfg := &Config{Version: SchemaVersion, NAT: NAT{Outbound: OutboundNAT{Mode: OutboundDisabled}}}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "zones: at least one zone") {
		t.Fatalf("err = %v", err)
	}
}

func TestStarterServicesAndDefaultPool(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", Services: true})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("starter with services invalid: %v", err)
	}
	sc := cfg.Services.DHCP.Servers
	if len(sc) != 1 || sc[0].RangeStart != "192.168.1.100" || sc[0].RangeEnd != "192.168.1.199" {
		t.Errorf("server = %+v", sc)
	}
	// DNS forwards to Quad9, unless it is given resolvers of its own.
	dns := cfg.Services.DNS
	if !dns.Enabled || dns.Resolver != "" || !slices.Equal(dns.Upstreams, Quad9()) {
		t.Errorf("dns = %+v, want forwarding to Quad9", dns)
	}
	own := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", Services: true, DNSUpstreams: []string{"192.0.2.53"}})
	if dns := own.Services.DNS; !slices.Equal(dns.Upstreams, []string{"192.0.2.53"}) {
		t.Errorf("dns with upstreams = %+v, want forwarding to them", dns)
	}
	if err := own.Validate(); err != nil {
		t.Errorf("starter with upstreams: %v", err)
	}
	cases := map[string][2]string{
		"10.0.0.1/16":      {"10.0.0.100", "10.0.0.199"},
		"192.168.5.1/26":   {"192.168.5.32", "192.168.5.62"},
		"192.168.5.1/28":   {"192.168.5.8", "192.168.5.14"},
		"192.168.5.150/24": {"", ""}, // the router sits inside the pool
		"192.168.5.1/30":   {"", ""},
		"2001:db8::1/64":   {"", ""},
	}
	for in, want := range cases {
		s, e, ok := DefaultPool(in)
		if ok != (want[0] != "") || s != want[0] || e != want[1] {
			t.Errorf("DefaultPool(%q) = %q, %q, %v; want %v", in, s, e, ok, want)
		}
	}
}

// Switching an interface off is allowed to leave its pool configured: the
// interface comes back and so does the pool. What must not happen is a
// backend serving it meanwhile, so the rule lives in one place and the
// interfaces it leaves out can be named.
func TestActiveDHCPFollowsTheInterface(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", Services: true})
	cfg.Interfaces = append(cfg.Interfaces, Interface{
		Name: "ap0", Zone: "lan", Enabled: false,
		IPv4: IPv4{Mode: AddrStatic, Address: "192.168.2.1/24"},
		IPv6: IPv6{Mode: AddrStatic, Address: "fd00::1/64"},
	})
	cfg.Services.DHCP.Servers = append(cfg.Services.DHCP.Servers, DHCPServer{
		Interface: "ap0", Enabled: true, RangeStart: "192.168.2.100", RangeEnd: "192.168.2.199",
	})
	cfg.Services.DHCP.V6 = []DHCPv6Server{{Interface: "ap0", Enabled: true, Mode: RASLAAC}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a pool on a disabled interface is skipped, not rejected: %v", err)
	}
	if got := cfg.ActiveDHCP(); len(got) != 1 || got[0].Interface != "eth1" {
		t.Errorf("ActiveDHCP = %+v, want only the pool on the enabled interface", got)
	}
	if got := cfg.ActiveDHCPv6(); len(got) != 0 {
		t.Errorf("ActiveDHCPv6 = %+v, want none", got)
	}
	// Both servers name ap0; the dashboard says it once.
	if got := cfg.IdleDHCP(); len(got) != 1 || got[0] != "ap0" {
		t.Errorf("IdleDHCP = %v, want [ap0]", got)
	}
	// With the service off nothing serves anywhere, and there is nothing to
	// point out about one interface in particular.
	cfg.Services.DHCP.Enabled = false
	if got, idle := cfg.ActiveDHCP(), cfg.IdleDHCP(); len(got) != 0 || len(idle) != 0 {
		t.Errorf("with DHCP off: active = %+v, idle = %v", got, idle)
	}
}

func TestValidateServices(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.Services = Services{
		DHCP: DHCPService{Enabled: true,
			Servers: []DHCPServer{
				{Interface: "eth1", Enabled: true, RangeStart: "192.168.2.10", RangeEnd: "192.168.1.5", LeaseTime: "soon", Gateway: "10.0.0.1", DNS: []string{"bad", "2001:db8::53", "192.168.1.53"}, Domain: "-x"},
				{Interface: "eth0", Enabled: true, RangeStart: "1.1.1.1", RangeEnd: "1.1.1.2"},
				{Interface: "ghost", Enabled: true},
			},
			StaticLeases: []StaticLease{{MAC: "nope", IP: "2001:db8::1", Hostname: "bad host"}, {MAC: "AA:bb:cc:dd:ee:ff", IP: "192.168.1.9"}, {MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.1.10"},
				// What dnsmasq reads as an address, ignore and a lease time.
				{MAC: "02:00:00:00:00:01", Hostname: "192.168.1.30"}, {MAC: "02:00:00:00:00:02", Hostname: "ignore"},
				{MAC: "02:00:00:00:00:03", Hostname: "12h"}, {MAC: "02:00:00:00:00:04", Hostname: "Infinite"},
				{MAC: "02:00:00:00:00:05", Hostname: "printer-2"}, {MAC: "02:00:00:00:00:06", Hostname: "12h-clock"}},
		},
		DNS: DNSServer{Enabled: true, Interfaces: []string{"nope"}, Upstreams: []string{"x"}, Domain: "bad domain", HostOverrides: []HostOverride{{Hostname: "a", IP: "1.1.1.1"}, {Hostname: "A", IP: "x"}, {Hostname: "-", IP: "1.1.1.1"}}},
	}
	err := cfg.Validate()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v", err)
	}
	got := map[string]bool{}
	for _, i := range ve.Issues {
		got[i.Path] = true
	}
	for _, p := range []string{
		"services.dhcp.servers[0].rangeStart", "services.dhcp.servers[0].leaseTime", "services.dhcp.servers[0].gateway",
		"services.dhcp.servers[0].dns[0]", "services.dhcp.servers[0].dns[1]", "services.dhcp.servers[0].domain",
		"services.dhcp.servers[1].interface", "services.dhcp.servers[2].interface",
		"services.dhcp.staticLeases[0].mac", "services.dhcp.staticLeases[0].ip", "services.dhcp.staticLeases[0].hostname",
		"services.dhcp.staticLeases[2].mac", "services.dhcp.staticLeases[3].hostname", "services.dhcp.staticLeases[4].hostname",
		"services.dhcp.staticLeases[5].hostname", "services.dhcp.staticLeases[6].hostname",
		"services.dns.interfaces[0]", "services.dns.upstreams[0]", "services.dns.domain",
		"services.dns.hostOverrides[1].hostname", "services.dns.hostOverrides[1].ip", "services.dns.hostOverrides[2].hostname",
	} {
		if !got[p] {
			t.Errorf("missing issue at %s (have %v)", p, ve.Issues)
		}
	}
	for _, p := range []string{"services.dhcp.staticLeases[7].hostname", "services.dhcp.staticLeases[8].hostname"} {
		if got[p] {
			t.Errorf("an ordinary name refused at %s", p)
		}
	}
	if got["services.dhcp.servers[0].dns[2]"] {
		t.Error("an IPv4 DNS server refused")
	}
	cfg.Services.DNS = DNSServer{Enabled: true}
	cfg.Services.DHCP = DHCPService{}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "upstream") {
		t.Errorf("dns without upstreams accepted: %v", err)
	}
}

func TestValidateDomainOverrides(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.Services.DNS = DNSServer{Enabled: true, Upstreams: []string{"1.1.1.1"}, Domain: "lan",
		DomainOverrides: []DomainOverride{
			{Domain: "ts.net", Servers: []string{"100.100.100.100"}},
			{Domain: "TS.net.", Servers: []string{"100.100.100.100"}}, // the same domain, written another way
			{Domain: "lan", Servers: []string{"10.0.0.53"}},           // ours to answer
			{Domain: "corp.example", Servers: []string{"10.0.0.53#0"}},
			{Domain: "no domain at all", Servers: nil},
		}}
	err := cfg.Validate()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v", err)
	}
	got := map[string]bool{}
	for _, i := range ve.Issues {
		got[i.Path] = true
	}
	for _, p := range []string{
		"services.dns.domainOverrides[1].domain",
		"services.dns.domainOverrides[2].domain",
		"services.dns.domainOverrides[3].servers[0]",
		"services.dns.domainOverrides[4].domain",
		"services.dns.domainOverrides[4].servers",
	} {
		if !got[p] {
			t.Errorf("missing issue at %s (have %v)", p, ve.Issues)
		}
	}

	// What a tailnet needs, a resolver on another port, and a delegation of
	// one name under the local domain are all fine.
	cfg.Services.DNS.DomainOverrides = []DomainOverride{
		{Domain: "ts.net", Servers: []string{"100.100.100.100"}},
		{Domain: "corp.example", Servers: []string{"10.0.0.53#5353", "2001:db8::53"}},
		{Domain: "sub.lan", Servers: []string{"10.0.0.53"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("good overrides were refused: %v", err)
	}
}

func TestHostOverrideNames(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		h     HostOverride
		local string
		fqdn  string
		names []string
		isLoc bool
	}{
		{"local domain", HostOverride{Hostname: "server"}, "lan",
			"server.lan", []string{"server.lan", "server"}, true},
		{"local domain with aliases", HostOverride{Hostname: "server", Aliases: []string{"media", "wiki"}}, "lan",
			"server.lan", []string{"server.lan", "server", "media.lan", "media", "wiki.lan", "wiki"}, true},
		{"no local domain", HostOverride{Hostname: "server", Aliases: []string{"media"}}, "",
			"server", []string{"server", "media"}, true},
		{"own domain", HostOverride{Hostname: "potato", Domain: "test", Aliases: []string{"chips"}}, "lan",
			"potato.test", []string{"potato.test", "chips.test"}, false},
		{"own domain, no local one", HostOverride{Hostname: "potato", Domain: "test"}, "",
			"potato.test", []string{"potato.test"}, false},
		// Written out, but the same domain, so it answers bare as well.
		{"own domain equals local", HostOverride{Hostname: "server", Domain: "LAN.", Aliases: []string{"media"}}, "lan",
			"server.lan", []string{"server.lan", "server", "media.lan", "media"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.h.FQDN(tc.local); got != tc.fqdn {
				t.Errorf("FQDN = %q, want %q", got, tc.fqdn)
			}
			if got := tc.h.Names(tc.local); !slices.Equal(got, tc.names) {
				t.Errorf("Names = %v, want %v", got, tc.names)
			}
			if got := tc.h.Local(tc.local); got != tc.isLoc {
				t.Errorf("Local = %v, want %v", got, tc.isLoc)
			}
		})
	}
}

func TestValidateHostOverrides(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.Services.DNS = DNSServer{Enabled: true, Upstreams: []string{"1.1.1.1"}, Domain: "lan",
		HostOverrides: []HostOverride{
			{Hostname: "printer.lan", IP: "192.168.1.5"},                          // the domain has its own field
			{Hostname: "x", Domain: "bad domain", IP: "192.168.1.6"},              //
			{Hostname: "nas", IP: "192.168.1.7", Aliases: []string{"nas"}},        // its own primary
			{Hostname: "vault", IP: "192.168.1.8", Aliases: []string{"PRINTER."}}, // a dot, and another row's name
		}}
	err := cfg.Validate()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v", err)
	}
	got := map[string]bool{}
	for _, i := range ve.Issues {
		got[i.Path] = true
	}
	for _, p := range []string{
		"services.dns.hostOverrides[0].hostname",
		"services.dns.hostOverrides[1].domain",
		"services.dns.hostOverrides[2].aliases[0]",
		"services.dns.hostOverrides[3].aliases[0]",
	} {
		if !got[p] {
			t.Errorf("missing issue at %s (have %v)", p, ve.Issues)
		}
	}

	// The same label in two domains is two names, and an alias only has to
	// be unique in its own domain.
	cfg.Services.DNS.HostOverrides = []HostOverride{
		{Hostname: "potato", IP: "192.168.1.5", Aliases: []string{"chips"}},
		{Hostname: "potato", Domain: "test", IP: "192.168.1.6", Aliases: []string{"chips"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("good overrides were refused: %v", err)
	}
	// ...but the local domain written out is the local domain.
	cfg.Services.DNS.HostOverrides[1].Domain = "lan"
	if err := cfg.Validate(); err == nil {
		t.Error("the same name in the local domain twice was accepted")
	}
}

// A static lease's hostname is answered beside the overrides, so an
// override of the same name at another address would answer both.
func TestValidateOverridesBesideStaticLeases(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		domain   string
		override HostOverride
		lease    StaticLease
		want     string // the path of the issue; empty for none
	}{
		{"the lease's name elsewhere", "lan",
			HostOverride{Hostname: "video", IP: "192.168.1.1"},
			StaticLease{IP: "192.168.1.20", Hostname: "Video"}, "services.dns.hostOverrides[0].hostname"},
		{"an alias", "lan",
			HostOverride{Hostname: "proxy", IP: "192.168.1.1", Aliases: []string{"video"}},
			StaticLease{IP: "192.168.1.20", Hostname: "video"}, "services.dns.hostOverrides[0].aliases[0]"},
		{"the local domain written out", "lan",
			HostOverride{Hostname: "video", Domain: "LAN.", IP: "192.168.1.1"},
			StaticLease{IP: "192.168.1.20", Hostname: "video"}, "services.dns.hostOverrides[0].hostname"},
		{"no local domain", "",
			HostOverride{Hostname: "video", IP: "192.168.1.1"},
			StaticLease{IP: "192.168.1.20", Hostname: "video"}, "services.dns.hostOverrides[0].hostname"},
		{"a lease named in full", "lan",
			HostOverride{Hostname: "tv", Domain: "example", IP: "192.168.1.1"},
			StaticLease{IP: "192.168.1.20", Hostname: "tv.example"}, "services.dns.hostOverrides[0].hostname"},
		{"IPv6 against IPv6", "lan",
			HostOverride{Hostname: "nas", IP: "2001:db8::5"},
			StaticLease{IP: "192.168.1.21", IPv6: "2001:db8::21", Hostname: "nas"}, "services.dns.hostOverrides[0].hostname"},
		{"the same address", "lan",
			HostOverride{Hostname: "nas", IP: "192.168.1.21"},
			StaticLease{IP: "192.168.1.21", Hostname: "nas"}, ""},
		{"another family", "lan",
			HostOverride{Hostname: "nas", IP: "2001:db8::5"},
			StaticLease{IP: "192.168.1.21", Hostname: "nas"}, ""},
		// Its prefix comes from the interface, so nothing says it differs.
		{"an IPv6 host part", "lan",
			HostOverride{Hostname: "nas", IP: "2001:db8::5"},
			StaticLease{IPv6: "::21", Hostname: "nas"}, ""},
		{"another domain", "lan",
			HostOverride{Hostname: "video", Domain: "example", IP: "192.168.1.1"},
			StaticLease{IP: "192.168.1.20", Hostname: "video"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
			tc.lease.MAC = "aa:bb:cc:dd:ee:01"
			cfg.Services.DHCP.StaticLeases = []StaticLease{tc.lease}
			cfg.Services.DNS = DNSServer{Enabled: true, Upstreams: []string{"1.1.1.1"}, Domain: tc.domain,
				HostOverrides: []HostOverride{tc.override}}
			err := cfg.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || len(ve.Issues) != 1 || ve.Issues[0].Path != tc.want {
				t.Fatalf("err = %v, want one issue at %s", err, tc.want)
			}
			if msg := ve.Issues[0].Message; !strings.Contains(msg, "aa:bb:cc:dd:ee:01") || !strings.Contains(msg, "both addresses") {
				t.Errorf("message = %q", msg)
			}
		})
	}
}

func TestValidateDHCPv6(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.Interfaces[0].IPv6 = IPv6{Mode: AddrStatic, Address: "2001:db8::1/64"}
	cfg.Services.DHCP = DHCPService{Enabled: true, V6: []DHCPv6Server{
		{Interface: "eth1", Enabled: true, Mode: RAManaged, RangeStart: "::1ff", RangeEnd: "::100", LeaseTime: "soon", DNS: []string{"192.168.1.1"}, Domain: "-x"},
		{Interface: "eth1", Enabled: true, Mode: RASLAAC, RangeStart: "::100"},
		{Interface: "eth0", Enabled: true, Mode: RASLAAC},
		{Interface: "ghost", Enabled: true, Mode: RASLAAC},
		{Interface: "eth1", Enabled: true, Mode: "wat"},
	}}
	var ve *ValidationError
	if !errors.As(cfg.Validate(), &ve) {
		t.Fatal("want validation issues")
	}
	got := map[string]bool{}
	for _, i := range ve.Issues {
		got[i.Path] = true
	}
	for _, p := range []string{
		"services.dhcp.v6[0].rangeEnd", "services.dhcp.v6[0].leaseTime", "services.dhcp.v6[0].dns[0]",
		"services.dhcp.v6[0].domain", "services.dhcp.v6[1].interface", "services.dhcp.v6[1].mode",
		"services.dhcp.v6[2].interface", "services.dhcp.v6[3].interface", "services.dhcp.v6[4].mode",
	} {
		if !got[p] {
			t.Errorf("missing issue at %s (have %v)", p, ve.Issues)
		}
	}

	// eth0 (in external zone wan) was refused at v6[2]; a single internal
	// server must validate cleanly.
	cfg.Services.DHCP.V6 = []DHCPv6Server{{Interface: "eth1", Enabled: true, Mode: RAManaged, RangeStart: "::100", RangeEnd: "::1ff"}}
	cfg.Services.DNS = DNSServer{Enabled: true, Upstreams: []string{"1.1.1.1"}}
	if err := cfg.Validate(); err != nil {
		t.Errorf("valid IPv6 server rejected: %v", err)
	}
}

func TestValidateRefusesDHCPAndRAOnExternalZones(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	wan, ok := cfg.Interface("eth0")
	if !ok {
		t.Fatal("missing eth0")
	}
	wan.IPv4 = IPv4{Mode: AddrStatic, Address: "198.51.100.2/24"}
	wan.IPv6 = IPv6{Mode: AddrStatic, Address: "2001:db8::2/64"}
	cfg.Services.DHCP = DHCPService{
		Enabled: true,
		Servers: []DHCPServer{
			{Interface: "eth0", Enabled: true, RangeStart: "198.51.100.10", RangeEnd: "198.51.100.20"},
		},
		V6: []DHCPv6Server{
			{Interface: "eth0", Enabled: false, Mode: RAStateless},
		},
	}
	var ve *ValidationError
	if !errors.As(cfg.Validate(), &ve) {
		t.Fatal("want validation issues")
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	if !strings.Contains(got["services.dhcp.servers[0].interface"], "external zone") {
		t.Errorf("DHCPv4 on wan = %q (all %v)", got["services.dhcp.servers[0].interface"], ve.Issues)
	}
	if !strings.Contains(got["services.dhcp.v6[0].interface"], "external zone") {
		t.Errorf("DHCPv6 on wan = %q (all %v)", got["services.dhcp.v6[0].interface"], ve.Issues)
	}
}

func TestAntiLockoutPrivateBlocked(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", ManagementFromWAN: true})
	// Starter turns BlockPrivate off when ManagementFromWAN is set.
	if got := cfg.AntiLockoutPrivateBlocked(); len(got) != 0 {
		t.Fatalf("starter ManagementFromWAN = %v, want empty", got)
	}
	wan, ok := cfg.Interface("eth0")
	if !ok {
		t.Fatal("missing eth0")
	}
	wan.BlockPrivate = true
	if got := cfg.AntiLockoutPrivateBlocked(); !slices.Equal(got, []string{"eth0"}) {
		t.Errorf("with blockPrivate = %v, want [eth0]", got)
	}
	wan.Enabled = false
	if got := cfg.AntiLockoutPrivateBlocked(); len(got) != 0 {
		t.Errorf("disabled interface = %v, want empty", got)
	}
}

func TestValidateStaticLeaseAddresses(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24"})
	cfg.Services.DHCP = DHCPService{Enabled: true, StaticLeases: []StaticLease{
		{MAC: "aa:bb:cc:dd:ee:01"},
		{MAC: "aa:bb:cc:dd:ee:02", IPv6: "::20"},
		{MAC: "aa:bb:cc:dd:ee:03", IPv6: "192.168.1.9"},
		{MAC: "aa:bb:cc:dd:ee:04", IP: "192.168.1.9", IPv6: "2001:db8::9"},
	}}
	var ve *ValidationError
	if !errors.As(cfg.Validate(), &ve) {
		t.Fatal("want validation issues")
	}
	got := map[string]bool{}
	for _, i := range ve.Issues {
		got[i.Path] = true
	}
	if !got["services.dhcp.staticLeases[0].ip"] || !got["services.dhcp.staticLeases[2].ipv6"] {
		t.Errorf("issues = %v", ve.Issues)
	}
	if got["services.dhcp.staticLeases[1].ipv6"] || got["services.dhcp.staticLeases[3].ipv6"] {
		t.Errorf("valid leases rejected: %v", ve.Issues)
	}
}

func TestValidateUPnP(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.Services.UPnP = UPnP{
		Enabled:           true,
		ExternalInterface: "eth1", // the LAN: a port opened there reaches nothing
		Interfaces:        []string{"ghost", "eth1"},
		ACL: []UPnPRule{
			{Action: "maybe", ExternalPorts: "nope", Source: "2001:db8::/32", InternalPorts: "70000"},
			{Action: "allow", ExternalPorts: "1024-65535", Source: "192.168.1.0/24", InternalPorts: "1024-65535"},
		},
	}
	var ve *ValidationError
	if !errors.As(cfg.Validate(), &ve) {
		t.Fatal("want validation issues")
	}
	got := map[string]bool{}
	for _, i := range ve.Issues {
		got[i.Path] = true
	}
	for _, p := range []string{
		"services.upnp.enabled",           // neither protocol switched on
		"services.upnp.externalInterface", // not in an external zone
		"services.upnp.interfaces[0]",     // unknown
		"services.upnp.interfaces[1]",     // is the external interface
		"services.upnp.acl[0].action", "services.upnp.acl[0].externalPorts",
		"services.upnp.acl[0].internalPorts", "services.upnp.acl[0].source",
	} {
		if !got[p] {
			t.Errorf("missing issue at %s (have %v)", p, ve.Issues)
		}
	}
	if got["services.upnp.acl[1].source"] {
		t.Errorf("a valid access list entry was rejected: %v", ve.Issues)
	}

	// The same configuration made right.
	cfg.Services.UPnP = UPnP{
		Enabled: true, IGD: true, PCP: true, ExternalInterface: "eth0",
		Interfaces: []string{"eth1"}, DefaultDeny: true,
		ACL: []UPnPRule{{Action: "allow", ExternalPorts: "1024-65535", Source: "192.168.1.0/24", InternalPorts: "1024-65535"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("valid mapping service rejected: %v", err)
	}

	// A typo in an interface name is caught whether or not the service is
	// switched on, so turning it on later does not fail on something that
	// was written down long before.
	cfg.Services.UPnP = UPnP{ExternalInterface: "ghost"}
	if !errors.As(cfg.Validate(), &ve) {
		t.Error("an unknown external interface passed while the service was off")
	}

	// Off and unwritten is the default, and it has to validate.
	cfg.Services.UPnP = UPnP{}
	if err := cfg.Validate(); err != nil {
		t.Errorf("the default (off) was rejected: %v", err)
	}
}

// proxyStarter is a router with the web UI moved off 443, which is what
// the proxy needs before it can take the port.
func proxyStarter() *Config {
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.System.Management.WebPort = 8443
	return cfg
}

// A worked example: two pools and a site with paths and a WAF profile.
// Nothing in it is wrong.
func workingProxy() Proxy {
	return Proxy{
		Enabled: true,
		Access: []ProxyAccess{{ID: "wan", Enabled: true, Zone: "wan", Action: ActionAccept,
			Ports: []string{ProxyPortHTTP, ProxyPortHTTPS}}},
		HTTP3: true,
		Pools: []ProxyPool{
			{ID: "web", Upstreams: []ProxyUpstream{{Address: "192.168.1.20:8080"}}, Policy: "least_conn",
				HealthPath: "/healthz", HealthSeconds: 30, FailSeconds: 60},
			{ID: "api", Upstreams: []ProxyUpstream{{Address: "api.internal:443"}}, TLS: true,
				TLSServerName: "api.internal", TLSInsecure: true, ProxyProtocol: "v2"},
		},
		Profiles: []WAFProfile{{ID: "strict", Mode: "block", Paranoia: 2, Applications: []string{"wordpress"},
			Exclusions: []WAFExclusion{{Rule: "942100"}, {Rule: "941000-941999", Path: "/wp-admin", Target: "ARGS:content"}}}},
		Sites: []ProxySite{{ID: "shop", Enabled: true, Hosts: []string{"shop.example.com", "*.shop.example.com"},
			Pool: "web", Paths: []ProxyPath{{Prefix: "/api", Pool: "api"}}, HostHeader: "upstream",
			AllowFrom: []string{"192.168.0.0/16"}, WAF: "strict"}},
	}
}

func TestValidateProxyAccepts(t *testing.T) {
	t.Parallel()
	cfg := proxyStarter()
	cfg.Services.Proxy = workingProxy()
	if err := cfg.Validate(); err != nil {
		t.Errorf("a working proxy was rejected: %v", err)
	}

	// Switched on with nothing to serve is what setting it up looks like.
	cfg.Services.Proxy = Proxy{Enabled: true}
	if err := cfg.Validate(); err != nil {
		t.Errorf("an empty proxy was rejected: %v", err)
	}

	// Off and unwritten is the default.
	cfg.Services.Proxy = Proxy{}
	if err := cfg.Validate(); err != nil {
		t.Errorf("the default (off) was rejected: %v", err)
	}
}

func TestValidateProxyPortsBelongToTheProxy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"https is the web UI's", func(c *Config) { c.System.Management.WebPort = 443 }, "services.proxy.httpsPort"},
		{"http is the web UI's", func(c *Config) { c.System.Management.WebPort = 80 }, "services.proxy.httpPort"},
		{"https is SSH's", func(c *Config) { c.Services.Proxy.HTTPSPort = 22 }, "services.proxy.httpsPort"},
		{"both the same", func(c *Config) { c.Services.Proxy.HTTPPort = 443 }, "services.proxy.httpsPort"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := proxyStarter()
			cfg.Services.Proxy = workingProxy()
			tc.edit(cfg)
			if !hasIssue(t, cfg, tc.want) {
				t.Errorf("no issue at %s", tc.want)
			}
		})
	}

	// A stock router has the UI on 443, so the clash is only raised for a
	// proxy that is switched on.
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.Services.Proxy = Proxy{Pools: []ProxyPool{{ID: "web", Upstreams: []ProxyUpstream{{Address: "10.0.0.1:80"}}}}}
	if err := cfg.Validate(); err != nil {
		t.Errorf("a proxy that is off was checked against the web UI's port: %v", err)
	}
}

func TestValidateHTTP3NeedsItsUDPPort(t *testing.T) {
	t.Parallel()
	tunnel := func(port uint16, enabled bool) func(*Config) {
		return func(c *Config) {
			c.Interfaces = append(c.Interfaces, Interface{
				Name: "wg0", Zone: "wan", Enabled: enabled, WireGuard: &WireGuard{ListenPort: port},
			})
		}
	}
	forward := func(zone string, protocol Protocol, ports string, enabled bool) func(*Config) {
		return func(c *Config) {
			c.NAT.PortForwards = []PortForward{{
				ID: "game", Enabled: enabled, Zone: zone, Protocol: protocol,
				Ports: []string{ports}, Target: "192.168.1.10",
			}}
		}
	}
	const path = "services.proxy.http3"
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want bool
	}{
		{"a tunnel listens there", tunnel(443, true), true},
		{"a tunnel listens elsewhere", tunnel(51820, true), false},
		{"the tunnel is off", tunnel(443, false), false},
		{"Tailscale listens there", func(c *Config) {
			c.Services.Proxy.HTTPSPort = 8444
			c.Interfaces = append(c.Interfaces, Interface{
				Name: TailscaleDevice, Zone: "wan", Enabled: true, Tailscale: &Tailscale{Port: 8444},
			})
		}, true},
		{"a forward takes it", forward("wan", ProtocolUDP, "443", true), true},
		{"a forward's range takes it", forward("wan", ProtocolTCPUDP, "400-500", true), true},
		{"a forward takes TCP only", forward("wan", ProtocolTCP, "443", true), false},
		{"a forward where the proxy is closed", forward("lan", ProtocolUDP, "443", true), false},
		{"the forward is off", forward("wan", ProtocolUDP, "443", false), false},
		{"HTTP/3 is off", func(c *Config) {
			c.Services.Proxy.HTTP3 = false
			tunnel(443, true)(c)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := proxyStarter()
			cfg.Services.Proxy = workingProxy()
			tc.edit(cfg)
			if got := hasIssue(t, cfg, path); got != tc.want {
				t.Errorf("issue at %s: %v, want %v", path, got, tc.want)
			}
		})
	}
}

func TestValidateAForwardCannotTakeTheProxysPort(t *testing.T) {
	t.Parallel()
	forward := func(zone string, protocol Protocol, ports string, enabled bool) func(*Config) {
		return func(c *Config) {
			c.NAT.PortForwards = []PortForward{{
				ID: "web", Enabled: enabled, Zone: zone, Protocol: protocol,
				Ports: []string{ports}, Target: "192.168.1.10",
			}}
		}
	}
	const (
		plain  = "services.proxy.httpPort"
		secure = "services.proxy.httpsPort"
	)
	for _, tc := range []struct {
		name string
		edit func(*Config)
		path string
		want bool
	}{
		{"HTTPS is forwarded", forward("wan", ProtocolTCP, "443", true), secure, true},
		{"HTTP is forwarded", forward("wan", ProtocolTCP, "80", true), plain, true},
		{"HTTP is forwarded, not HTTPS", forward("wan", ProtocolTCP, "80", true), secure, false},
		{"a range covers HTTPS", forward("wan", ProtocolTCPUDP, "400-500", true), secure, true},
		{"UDP alone leaves TCP", forward("wan", ProtocolUDP, "443", true), secure, false},
		{"another port", forward("wan", ProtocolTCP, "8443", true), secure, false},
		{"a zone the proxy is closed in", forward("lan", ProtocolTCP, "443", true), secure, false},
		{"the forward is off", forward("wan", ProtocolTCP, "443", false), secure, false},
		{"the access line opens HTTP only", func(c *Config) {
			c.Services.Proxy.Access[0].Ports = []string{ProxyPortHTTP}
			forward("wan", ProtocolTCP, "443", true)(c)
		}, secure, false},
		{"the access line is off", func(c *Config) {
			c.Services.Proxy.Access[0].Enabled = false
			forward("wan", ProtocolTCP, "443", true)(c)
		}, secure, false},
		{"the proxy is off", func(c *Config) {
			c.Services.Proxy.Enabled = false
			forward("wan", ProtocolTCP, "443", true)(c)
		}, secure, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := proxyStarter()
			cfg.Services.Proxy = workingProxy()
			tc.edit(cfg)
			if got := hasIssue(t, cfg, tc.path); got != tc.want {
				t.Errorf("issue at %s: %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestValidateProxyPoolsAndSites(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*Proxy)
		want string
	}{
		{"no upstreams", func(p *Proxy) { p.Pools[0].Upstreams = nil }, "services.proxy.pools[0].upstreams"},
		{"upstream without a port", func(p *Proxy) {
			p.Pools[0].Upstreams[0].Address = "192.168.1.20"
		}, "services.proxy.pools[0].upstreams[0].address"},
		{"upstream port out of range", func(p *Proxy) {
			p.Pools[0].Upstreams[0].Address = "192.168.1.20:70000"
		}, "services.proxy.pools[0].upstreams[0].address"},
		{"unknown policy", func(p *Proxy) { p.Pools[0].Policy = "sticky" }, "services.proxy.pools[0].policy"},
		{"health path without a slash", func(p *Proxy) { p.Pools[0].HealthPath = "healthz" }, "services.proxy.pools[0].healthPath"},
		{"health interval too short", func(p *Proxy) { p.Pools[0].HealthSeconds = 2 }, "services.proxy.pools[0].healthSeconds"},
		{"fail window too long", func(p *Proxy) { p.Pools[0].FailSeconds = 4000 }, "services.proxy.pools[0].failSeconds"},
		{"TLS settings without TLS", func(p *Proxy) { p.Pools[0].TLSInsecure = true }, "services.proxy.pools[0].tlsInsecure"},
		{"CA that is not a certificate", func(p *Proxy) { p.Pools[1].TLSCAPEM = "not pem" }, "services.proxy.pools[1].tlsCaPem"},
		{"unknown PROXY protocol", func(p *Proxy) { p.Pools[1].ProxyProtocol = "v3" }, "services.proxy.pools[1].proxyProtocol"},
		{"duplicate id", func(p *Proxy) { p.Pools[1].ID = "web" }, "services.proxy.pools[1].id"},
		{"id shared with a site", func(p *Proxy) { p.Sites[0].ID = "web" }, "services.proxy.sites[0].id"},
		{"no hosts", func(p *Proxy) { p.Sites[0].Hosts = nil }, "services.proxy.sites[0].hosts"},
		{"host is not a name", func(p *Proxy) { p.Sites[0].Hosts[0] = "shop_example" }, "services.proxy.sites[0].hosts[0]"},
		{"wildcard in the middle", func(p *Proxy) { p.Sites[0].Hosts[0] = "a.*.example.com" }, "services.proxy.sites[0].hosts[0]"},
		{"host is an address", func(p *Proxy) { p.Sites[0].Hosts[0] = "203.0.113.5" }, "services.proxy.sites[0].hosts[0]"},
		{"wildcard over an address", func(p *Proxy) { p.Sites[0].Hosts[1] = "*.0.113.5" }, "services.proxy.sites[0].hosts[1]"},
		{"host served twice", func(p *Proxy) {
			p.Sites = append(p.Sites, ProxySite{ID: "other", Enabled: true, Hosts: []string{"shop.example.com"}, Pool: "web"})
		}, "services.proxy.sites[1].hosts[0]"},
		{"host served twice, in another case", func(p *Proxy) {
			p.Sites = append(p.Sites, ProxySite{ID: "other", Enabled: true, Hosts: []string{"SHOP.example.com"}, Pool: "web"})
		}, "services.proxy.sites[1].hosts[0]"},
		{"unknown pool", func(p *Proxy) { p.Sites[0].Pool = "ghost" }, "services.proxy.sites[0].pool"},
		{"path without a slash", func(p *Proxy) { p.Sites[0].Paths[0].Prefix = "api" }, "services.proxy.sites[0].paths[0].prefix"},
		{"path to an unknown pool", func(p *Proxy) { p.Sites[0].Paths[0].Pool = "ghost" }, "services.proxy.sites[0].paths[0].pool"},
		{"duplicate path", func(p *Proxy) {
			p.Sites[0].Paths = append(p.Sites[0].Paths, ProxyPath{Prefix: "/api", Pool: "web"})
		}, "services.proxy.sites[0].paths[1].prefix"},
		{"unknown certificate", func(p *Proxy) { p.Sites[0].Certificate = "ghost" }, "services.proxy.sites[0].certificate"},
		{"host header", func(p *Proxy) { p.Sites[0].HostHeader = "client" }, "services.proxy.sites[0].hostHeader"},
		{"allow-from with host bits", func(p *Proxy) {
			p.Sites[0].AllowFrom = []string{"192.168.1.5/24"}
		}, "services.proxy.sites[0].allowFrom[0]"},
		{"unknown WAF profile", func(p *Proxy) { p.Sites[0].WAF = "ghost" }, "services.proxy.sites[0].waf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := proxyStarter()
			p := workingProxy()
			tc.edit(&p)
			cfg.Services.Proxy = p
			if !hasIssue(t, cfg, tc.want) {
				t.Errorf("no issue at %s", tc.want)
			}
		})
	}

	// A number is only an address at the end of a name.
	cfg := proxyStarter()
	p := workingProxy()
	p.Sites[0].Hosts = []string{"1.example.com", "*.2.example.com"}
	cfg.Services.Proxy = p
	if err := cfg.Validate(); err != nil {
		t.Errorf("a name with a number in it was refused: %v", err)
	}
}

func TestValidateProxyDisabledCertificate(t *testing.T) {
	t.Parallel()
	cfg := proxyStarter()
	cfg.Certificates = []Certificate{{ID: "shop", Source: SourceUploaded, CertPEM: "", KeyPEM: ""}}
	p := workingProxy()
	p.Sites[0].Certificate = "shop"
	cfg.Services.Proxy = p
	if !hasIssue(t, cfg, "services.proxy.sites[0].certificate") {
		t.Error("a site names a certificate that is switched off")
	}
}

func TestValidateWAFProfiles(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*WAFProfile)
		want string
	}{
		{"unknown mode", func(w *WAFProfile) { w.Mode = "log" }, "services.proxy.wafProfiles[0].mode"},
		{"paranoia too high", func(w *WAFProfile) { w.Paranoia = 5 }, "services.proxy.wafProfiles[0].paranoia"},
		{"threshold too high", func(w *WAFProfile) { w.InboundThreshold = 5000 }, "services.proxy.wafProfiles[0].inboundThreshold"},
		{"unknown application", func(w *WAFProfile) { w.Applications = []string{"joomla"} }, "services.proxy.wafProfiles[0].applications[0]"},
		{"duplicate application", func(w *WAFProfile) {
			w.Applications = []string{"wordpress", "wordpress"}
		}, "services.proxy.wafProfiles[0].applications[1]"},
		{"body limit too big", func(w *WAFProfile) { w.BodyLimitMB = 2048 }, "services.proxy.wafProfiles[0].bodyLimitMB"},
		{"negative cookie cap", func(w *WAFProfile) { w.MaxCookies = -1 }, "services.proxy.wafProfiles[0].maxCookies"},
		{"part cap too high", func(w *WAFProfile) { w.MaxParts = 10001 }, "services.proxy.wafProfiles[0].maxParts"},
		{"nesting past PHP's own limit", func(w *WAFProfile) { w.MaxNameDepth = 65 }, "services.proxy.wafProfiles[0].maxNameDepth"},
		{"name cap too short", func(w *WAFProfile) { w.MaxNameLength = 15 }, "services.proxy.wafProfiles[0].maxNameLength"},
		{"name cap too long", func(w *WAFProfile) { w.MaxNameLength = 8193 }, "services.proxy.wafProfiles[0].maxNameLength"},
		{"unknown crawler action", func(w *WAFProfile) { w.AICrawlers.Search = "deny" }, "services.proxy.wafProfiles[0].aiCrawlers.search"},
		{"detect is not a crawler action", func(w *WAFProfile) { w.AICrawlers.Assistants = "detect" }, "services.proxy.wafProfiles[0].aiCrawlers.assistants"},
		// More would number a path exclusion into the fixed request rules.
		{"too many exclusions", func(w *WAFProfile) {
			w.Exclusions = slices.Repeat([]WAFExclusion{{Rule: "942100", Path: "/a"}}, MaxWAFExclusions+1)
		}, "services.proxy.wafProfiles[0].exclusions"},
		{"rule is not a number", func(w *WAFProfile) { w.Exclusions[0].Rule = "SQLI" }, "services.proxy.wafProfiles[0].exclusions[0].rule"},
		{"range runs backwards", func(w *WAFProfile) { w.Exclusions[0].Rule = "942200-942100" }, "services.proxy.wafProfiles[0].exclusions[0].rule"},
		{"path without a slash", func(w *WAFProfile) { w.Exclusions[1].Path = "wp-admin" }, "services.proxy.wafProfiles[0].exclusions[1].path"},
		{"path with a quote", func(w *WAFProfile) { w.Exclusions[1].Path = `/wp"admin` }, "services.proxy.wafProfiles[0].exclusions[1].path"},
		{"target is not a variable", func(w *WAFProfile) { w.Exclusions[1].Target = "args:content" }, "services.proxy.wafProfiles[0].exclusions[1].target"},
		{"path with a backslash", func(w *WAFProfile) { w.Exclusions[1].Path = `/wp-admin\` }, "services.proxy.wafProfiles[0].exclusions[1].path"},
		{"path with a line break", func(w *WAFProfile) { w.Exclusions[1].Path = "/wp-admin\nSecRuleEngine Off" }, "services.proxy.wafProfiles[0].exclusions[1].path"},
		// A comma would start another action on the rule: this one would
		// switch the engine off for the path while the page shows it on.
		{"target with an action", func(w *WAFProfile) { w.Exclusions[1].Target = "ARGS:x,ctl:ruleEngine=Off" }, "services.proxy.wafProfiles[0].exclusions[1].target"},
		{"target with a second target", func(w *WAFProfile) { w.Exclusions[1].Target = "ARGS:x;REQUEST_URI" }, "services.proxy.wafProfiles[0].exclusions[1].target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := proxyStarter()
			p := workingProxy()
			tc.edit(&p.Profiles[0])
			cfg.Services.Proxy = p
			if !hasIssue(t, cfg, tc.want) {
				t.Errorf("no issue at %s", tc.want)
			}
		})
	}
}

func TestValidateWAFRequestLimitsAtTheirEdges(t *testing.T) {
	t.Parallel()
	for _, w := range []WAFProfile{
		{MaxCookies: 10000, MaxParts: 10000, MaxNameDepth: 64, MaxNameLength: 8192},
		{MaxCookies: 1, MaxParts: 1, MaxNameDepth: 1, MaxNameLength: 16},
	} {
		cfg := proxyStarter()
		p := workingProxy()
		w.ID, w.Exclusions = p.Profiles[0].ID, slices.Repeat([]WAFExclusion{{Rule: "942100", Path: "/a"}}, MaxWAFExclusions)
		p.Profiles[0] = w
		cfg.Services.Proxy = p
		for _, f := range []string{"maxCookies", "maxParts", "maxNameDepth", "maxNameLength", "exclusions"} {
			if hasIssue(t, cfg, "services.proxy.wafProfiles[0]."+f) {
				t.Errorf("%+v: refused %s", w, f)
			}
		}
	}
}

// A pool renamed to a site's name is refused at the site, the second of
// the two the validator meets, so the refusal has to name the pool.
func TestValidateProxyNamesAreShared(t *testing.T) {
	t.Parallel()
	cfg := proxyStarter()
	p := workingProxy()
	p.Pools[0].ID = "shop"
	p.Sites[0].Pool = "shop"
	cfg.Services.Proxy = p
	var ve *ValidationError
	if err := cfg.Validate(); !errors.As(err, &ve) {
		t.Fatalf("no validation error: %v", err)
	}
	for _, issue := range ve.Issues {
		if issue.Path == "services.proxy.sites[0].id" {
			if !strings.Contains(issue.Message, "pool") {
				t.Errorf("the refusal does not name the pool: %q", issue.Message)
			}
			return
		}
	}
	t.Errorf("no issue at the site: %v", ve.Issues)
}

// An http-01 certificate does not need the proxy's sites on the WAN: the
// firewall redirects port 80 from outside to the solver when the proxy is
// inside only.
func TestValidateHTTP01TakesAProxyInsideOrOut(t *testing.T) {
	t.Parallel()
	for _, zone := range []string{"lan", "wan"} {
		cfg := proxyStarter()
		cfg.ACME.Accounts = []ACMEAccount{{ID: "ca", Directory: ACMEDirectoryLetsEncryptStaging}}
		cfg.Certificates = []Certificate{{ID: "router", Enabled: true, Source: SourceACME,
			Names: []string{"router.example.com"}, Account: "ca", Challenge: ChallengeHTTP}}
		p := workingProxy()
		p.Access = openOn(zone)
		cfg.Services.Proxy = p
		if hasIssue(t, cfg, "services.proxy.access") {
			t.Errorf("a proxy on %s was refused beside an http-01 certificate", zone)
		}
	}
}

func TestValidateProxyAccessZone(t *testing.T) {
	t.Parallel()
	cfg := proxyStarter()
	p := workingProxy()
	p.Access = openOn("ghost")
	cfg.Services.Proxy = p
	if !hasIssue(t, cfg, "services.proxy.access[0].zone") {
		t.Error("an unknown zone passed")
	}
}

func TestValidateProxyNeedsAnAccessRule(t *testing.T) {
	t.Parallel()
	cfg := proxyStarter()
	p := workingProxy()
	p.Access = nil
	cfg.Services.Proxy = p
	if !hasIssue(t, cfg, "services.proxy.access") {
		t.Error("a proxy nothing reaches passed")
	}
	if got := p.ProxyZones(cfg); got != nil {
		t.Errorf("ProxyZones = %v, want nothing opened", got)
	}
	// A line that drops, or one switched off, opens nothing either.
	p.Access = openOn("wan")
	p.Access[0].Action = ActionDrop
	cfg.Services.Proxy = p
	if !hasIssue(t, cfg, "services.proxy.access") {
		t.Error("a proxy with only a drop line passed")
	}

	p.Access = nil
	p.Sites[0].Enabled = false
	cfg.Services.Proxy = p
	if hasIssue(t, cfg, "services.proxy.access") {
		t.Error("a proxy with nothing enabled was made to write an access rule")
	}
}

// hasIssue reports whether validating cfg raised an issue at path.
func hasIssue(t *testing.T, cfg *Config, path string) bool {
	t.Helper()
	var ve *ValidationError
	if !errors.As(cfg.Validate(), &ve) {
		return false
	}
	for _, i := range ve.Issues {
		if i.Path == path {
			return true
		}
	}
	t.Logf("issues: %v", ve.Issues)
	return false
}

func TestValidateSchedulesAndOneToOne(t *testing.T) {
	t.Parallel()
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.Schedules = []Schedule{
		{Name: "work", Days: []string{"monday", "caturday"}, Start: "08:00", End: "17:00"},
		{Name: "work", Start: "25:00", End: "17:60"},
		{Name: "same", Start: "09:00", End: "09:00"},
	}
	cfg.Rules = append(cfg.Rules, Rule{
		ID: "scheduled", Enabled: true, Zone: "lan", Action: ActionDrop,
		Protocol: ProtocolAny, Schedule: "ghost",
	})
	cfg.NAT.OneToOne = []OneToOneNAT{
		{ID: "one", Enabled: true, Zone: "lan", External: "203.0.113.5", Internal: "10.0.0.5"},
		{ID: "two", Enabled: true, Zone: "ghost", External: "nope", Internal: "10.0.0.6"},
		{ID: "three", Enabled: true, Zone: "wan", External: "203.0.113.7", Internal: "2001:db8::7"},
	}
	var ve *ValidationError
	if !errors.As(cfg.Validate(), &ve) {
		t.Fatal("want validation issues")
	}
	got := map[string]bool{}
	for _, i := range ve.Issues {
		got[i.Path] = true
	}
	for _, p := range []string{
		"schedules[0].days[1]", "schedules[1].name", "schedules[1].start", "schedules[1].end",
		"schedules[2].end", "rules[1].schedule",
		"nat.oneToOne[0].zone", "nat.oneToOne[1].zone", "nat.oneToOne[1].external",
		"nat.oneToOne[2].internal",
	} {
		if !got[p] {
			t.Errorf("missing issue at %s (have %v)", p, ve.Issues)
		}
	}

	// A sane schedule, a rule using it, and a 1:1 mapping on the WAN.
	cfg.Schedules = []Schedule{{Name: "work", Days: []string{"monday"}, Start: "08:00", End: "17:00"}}
	cfg.Rules[len(cfg.Rules)-1].Schedule = "work"
	cfg.NAT.OneToOne = []OneToOneNAT{{ID: "one", Enabled: true, Zone: "wan", External: "203.0.113.5", Internal: "10.0.0.5"}}
	if err := cfg.Validate(); err != nil {
		t.Errorf("valid schedule and mapping rejected: %v", err)
	}
}

func TestParseClock(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]int{"00:00": 0, "08:30": 510, "23:59": 1439} {
		got, err := ParseClock(in)
		if err != nil || got != want {
			t.Errorf("ParseClock(%q) = %d, %v; want %d", in, got, err, want)
		}
		if back := Clock(want); back != in {
			t.Errorf("Clock(%d) = %q, want %q", want, back, in)
		}
	}
	for _, in := range []string{"", "8", "24:00", "08:60", "-1:00", "aa:bb"} {
		if _, err := ParseClock(in); err == nil {
			t.Errorf("ParseClock(%q) succeeded", in)
		}
	}
	if d, ok := Weekday("  MONDAY "); !ok || d != "Monday" {
		t.Errorf("Weekday = %q, %v", d, ok)
	}
	if _, ok := Weekday("caturday"); ok {
		t.Error("Weekday accepted a nonsense day")
	}
}

func policyConfig() *Config {
	return &Config{
		Version: SchemaVersion,
		Zones:   []Zone{{Name: "lan"}, {Name: "wan", External: true}},
		Interfaces: []Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrNone}},
			{Name: "eth1", Zone: "lan", Enabled: true, IPv4: IPv4{Mode: AddrStatic, Address: "192.168.1.1/24"}, IPv6: IPv6{Mode: AddrNone}},
		},
		Gateways: []Gateway{{Name: "wan1", Enabled: true, Interface: "eth0"}},
		GatewayGroups: []GatewayGroup{
			{Name: "both", Enabled: true, Members: []GatewayMember{{Gateway: "wan1"}}},
		},
		NAT: NAT{Outbound: OutboundNAT{Mode: OutboundAutomatic}},
	}
}

func TestValidateInvertedEndpoints(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	cfg.Aliases = []Alias{
		{Name: "office", Type: AliasHosts, Entries: []string{"203.0.113.0/24"}},
		{Name: "dns_ports", Type: AliasPorts, Entries: []string{"53", "853"}},
	}
	cfg.Rules = []Rule{
		{
			ID: "not-office", Enabled: true, Zone: "wan", Action: ActionDrop, Protocol: ProtocolAny,
			Source: Endpoint{Alias: "office", NotAddresses: true},
		},
		{
			// The rule that forces LAN clients onto this resolver.
			ID: "local-dns", Enabled: true, Zone: "lan", Action: ActionReject, Protocol: ProtocolTCPUDP,
			Destination: Endpoint{Self: true, NotAddresses: true, PortAlias: "dns_ports"},
		},
		{
			ID: "not-ports", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolTCP,
			Destination: Endpoint{Ports: []string{"25"}, NotPorts: true},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("inverted rules rejected: %v", err)
	}

	// An inversion with nothing behind it would quietly match everything.
	cfg.Rules = []Rule{
		{
			ID: "empty-addr", Enabled: true, Zone: "wan", Action: ActionDrop, Protocol: ProtocolAny,
			Source: Endpoint{NotAddresses: true},
		},
		{
			ID: "empty-ports", Enabled: true, Zone: "wan", Action: ActionDrop, Protocol: ProtocolTCP,
			Destination: Endpoint{NotPorts: true},
		},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("an inversion with nothing to invert was accepted")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T, want *ValidationError", err)
	}
	got := map[string]bool{}
	for _, i := range ve.Issues {
		got[i.Path] = true
	}
	for _, p := range []string{"rules[0].source.notAddresses", "rules[1].destination.notPorts"} {
		if !got[p] {
			t.Errorf("missing issue for %s; got %v", p, ve.Issues)
		}
	}
}

// A destination zone stands for every address behind it, so it takes ports
// and nothing else of the destination.
func TestValidateDestinationZone(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	cfg.Aliases = []Alias{{Name: "office", Type: AliasHosts, Entries: []string{"203.0.113.0/24"}}}
	cfg.Rules = []Rule{
		{ID: "to-wan", Enabled: true, Zone: "lan", DestZone: "wan", Action: ActionAccept, Protocol: ProtocolAny},
		{
			ID: "no-smtp", Enabled: true, Zone: "lan", DestZone: "wan", Action: ActionReject, Protocol: ProtocolTCP,
			Destination: Endpoint{Ports: []string{"25"}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a destination zone, alone or with ports, was rejected: %v", err)
	}

	dest := func(id string, e Endpoint) Rule {
		return Rule{ID: id, Enabled: true, Zone: "lan", DestZone: "wan", Action: ActionAccept, Protocol: ProtocolAny, Destination: e}
	}
	cfg.Rules = []Rule{
		dest("addresses", Endpoint{Addresses: []string{"203.0.113.7"}}),
		dest("alias", Endpoint{Alias: "office"}),
		dest("peer", Endpoint{Peer: "wg0/laptop"}),
		dest("self", Endpoint{Self: true}),
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("a destination zone beside a destination was accepted")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T, want *ValidationError", err)
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	for i := range cfg.Rules {
		path := fmt.Sprintf("rules[%d].destZone", i)
		if !strings.Contains(got[path], "cannot be combined with destination addresses") {
			t.Errorf("%s: %q, want the combination refused", path, got[path])
		}
	}
}

func TestValidateAcceptsPolicyRouting(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	cfg.Rules = []Rule{
		{ID: "r1", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolAny, Gateway: "wan1"},
		{ID: "r2", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolAny, Gateway: "both"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("policy routing config rejected: %v", err)
	}
}

func TestValidateCatchesPolicyRoutingMistakes(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	cfg.Rules = []Rule{
		{ID: "unknown", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolAny, Gateway: "ghost"},
		{ID: "dropped", Enabled: true, Zone: "lan", Action: ActionDrop, Protocol: ProtocolAny, Gateway: "wan1"},
		{ID: "destzone", Enabled: true, Zone: "lan", DestZone: "wan", Action: ActionAccept, Protocol: ProtocolAny, Gateway: "wan1"},
	}
	cfg.GatewayGroups = append(cfg.GatewayGroups,
		GatewayGroup{Name: "both", Enabled: true, Members: []GatewayMember{{Gateway: "wan1"}, {Gateway: "wan1"}}},
		GatewayGroup{Name: "wan1", Members: []GatewayMember{{Gateway: "ghost", Tier: 999}}},
		GatewayGroup{Name: "empty", OnDown: "maybe"},
	)
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T, want *ValidationError", err)
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	for _, p := range []string{
		"rules[0].gateway",
		"rules[1].gateway",
		"rules[2].gateway",
		"gatewayGroups[1].name",
		"gatewayGroups[1].members[1].gateway",
		"gatewayGroups[2].name",
		"gatewayGroups[2].members[0].gateway",
		"gatewayGroups[2].members[0].tier",
		"gatewayGroups[3].members",
		"gatewayGroups[3].onDown",
	} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing issue at %s", p)
		}
	}
	if msg := got["rules[1].gateway"]; !strings.Contains(msg, "accept") {
		t.Errorf("drop rule message = %q, want it to mention accept", msg)
	}
}

func tailscaleConfig() *Config {
	cfg := policyConfig()
	cfg.Zones = append(cfg.Zones, Zone{Name: "tailnet"})
	cfg.Interfaces = append(cfg.Interfaces, Interface{
		Name: TailscaleDevice, Zone: "tailnet", Enabled: true,
		IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
		Tailscale: &Tailscale{
			Port:              41641,
			AdvertiseRoutes:   []string{"192.168.1.0/24"},
			AdvertiseExitNode: true,
		},
	})
	return cfg
}

func TestValidateAcceptsATailscaleNode(t *testing.T) {
	t.Parallel()
	cfg := tailscaleConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("tailscale config rejected: %v", err)
	}
	in, ok := cfg.TailscaleInterface()
	if !ok || in.Name != TailscaleDevice || in.Kind() != KindTailscale {
		t.Errorf("TailscaleInterface() = %+v, %v", in, ok)
	}
}

func TestValidateCatchesTailscaleMistakes(t *testing.T) {
	t.Parallel()
	cfg := tailscaleConfig()
	in := &cfg.Interfaces[len(cfg.Interfaces)-1]
	in.Name = "ts0"
	in.IPv4 = IPv4{Mode: AddrStatic, Address: "10.0.0.1/24"}
	in.MTU = 1280
	in.Tailscale.Port = 80
	in.Tailscale.Hostname = "Not A Label"
	in.Tailscale.LoginServer = "http://control.example"
	in.Tailscale.AdvertiseRoutes = []string{
		"192.168.1.1/24", "100.64.0.0/10", "fd7a:115c:a1e0::/48", "nonsense",
	}
	cfg.Interfaces = append(cfg.Interfaces, Interface{
		Name: "tailscale1", Zone: "tailnet", Enabled: true,
		IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone}, Tailscale: &Tailscale{},
	})

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T, want *ValidationError", err)
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	for _, p := range []string{
		"interfaces[2].name",
		"interfaces[2].ipv4.mode",
		"interfaces[2].mtu",
		"interfaces[2].tailscale.port",
		"interfaces[2].tailscale.hostname",
		"interfaces[2].tailscale.loginServer",
		"interfaces[2].tailscale.advertiseRoutes[0]",
		"interfaces[2].tailscale.advertiseRoutes[1]",
		"interfaces[2].tailscale.advertiseRoutes[2]",
		"interfaces[2].tailscale.advertiseRoutes[3]",
		"interfaces[3].tailscale",
	} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing issue at %s; got %v", p, ve.Issues)
		}
	}
	if msg := got["interfaces[2].tailscale.advertiseRoutes[0]"]; !strings.Contains(msg, "192.168.1.0/24") {
		t.Errorf("host-bits message = %q, want the masked prefix", msg)
	}
}

// wirelessConfig has one radio serving two networks: one bridged into the
// LAN and one with an address of its own in a guest zone.
func wirelessConfig() *Config {
	cfg := policyConfig()
	cfg.Zones = append(cfg.Zones, Zone{Name: "guest"})
	cfg.Interfaces[1] = Interface{Name: "eth1", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone}}
	cfg.Interfaces = append(cfg.Interfaces,
		Interface{
			Name: "br-lan", Zone: "lan", Enabled: true,
			IPv4:   IPv4{Mode: AddrStatic, Address: "192.168.1.1/24"},
			IPv6:   IPv6{Mode: AddrNone},
			Bridge: &Bridge{Members: []string{"eth1", "ap0"}},
		},
		Interface{
			Name: "ap0", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Wireless: &WirelessNetwork{
				Radio: "wlp3s0", SSID: "ostiole-lan", Security: SecurityMixed, Passphrase: "correct horse battery",
			},
		},
		Interface{
			Name: "ap1", Zone: "guest", Enabled: true,
			IPv4: IPv4{Mode: AddrStatic, Address: "10.99.0.1/24"},
			IPv6: IPv6{Mode: AddrNone},
			Wireless: &WirelessNetwork{
				Radio: "wlp3s0", SSID: "ostiole-guest", Security: SecurityWPA3,
				Passphrase: "guests get their own", Isolate: true,
			},
		},
	)
	cfg.Wireless = Wireless{
		Country: "US",
		Radios: []Radio{
			{Name: "wlp3s0", Enabled: true, Band: Band5G, Channel: 36, Width: 80, Standard: StandardAX},
		},
	}
	return cfg
}

func TestValidateAcceptsWirelessNetworks(t *testing.T) {
	t.Parallel()
	cfg := wirelessConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("wireless config rejected: %v", err)
	}
	if k := cfg.Interfaces[3].Kind(); k != KindWireless {
		t.Errorf("Kind() = %q, want %q", k, KindWireless)
	}
	nets := cfg.NetworksOn("wlp3s0")
	if len(nets) != 2 || nets[0].Name != "ap0" || nets[1].Name != "ap1" {
		t.Errorf("NetworksOn = %+v, want ap0 then ap1", nets)
	}
	if got := cfg.ActiveRadios(); len(got) != 1 || !cfg.WirelessEnabled() {
		t.Errorf("ActiveRadios = %+v", got)
	}
	cfg.Interfaces[3].Enabled = false
	cfg.Interfaces[4].Enabled = false
	if cfg.WirelessEnabled() {
		t.Error("a radio with no network is still active")
	}
}

func TestValidateWantsACountryBeforeTransmitting(t *testing.T) {
	t.Parallel()
	cfg := wirelessConfig()
	cfg.Wireless.Country = ""
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	if !strings.Contains(err.Error(), "wireless.country") {
		t.Errorf("error = %v, want the country", err)
	}
}

func TestValidateCatchesWirelessMistakes(t *testing.T) {
	t.Parallel()
	cfg := wirelessConfig()
	cfg.Wireless.Country = "usa"
	cfg.Wireless.Radios = append(cfg.Wireless.Radios,
		Radio{Name: "wlp3s0", Enabled: true, Band: Band5G, Width: 80, Standard: StandardAX},
		Radio{Name: "eth0", Enabled: true, Band: Band2G, Width: 20, Standard: StandardAC},
		Radio{Name: "wlp4s0", Enabled: true, Band: Band5G, Channel: 52, Width: 160, Standard: StandardAX, Power: 40},
		Radio{Name: "wlp5s0", Enabled: true, Band: Band2G, Channel: 20, Width: 160, Standard: StandardN},
		Radio{Name: "wlp6s0", Enabled: true, Band: "7g", Width: 20, Standard: StandardN},
		Radio{Name: "wlp7s0", Enabled: true, Band: Band6G, Channel: 5, Width: 80, Standard: StandardAC},
	)
	cfg.Interfaces[3].Wireless.SSID = strings.Repeat("x", 33)
	cfg.Interfaces[3].Wireless.Passphrase = "short"
	cfg.Interfaces[3].Wireless.MaxClients = 5000
	cfg.Interfaces[4].Wireless.Security = "wep"
	cfg.Interfaces = append(cfg.Interfaces,
		Interface{
			Name: "ap2", Zone: "guest", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Wireless: &WirelessNetwork{
				Radio: "nosuch", SSID: "orphan", Security: SecurityOpen, Passphrase: "not here",
			},
		},
		Interface{
			Name: "wlp4s0", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Wireless: &WirelessNetwork{Radio: "wlp4s0", SSID: "on the anchor", Security: SecurityOpen},
		},
		Interface{
			Name: "ap3", Zone: "guest", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Wireless: &WirelessNetwork{
				Radio: "wlp7s0", SSID: "six\x01ghz", Security: SecurityMixed, Passphrase: "correct horse battery",
			},
		},
	)

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T, want *ValidationError", err)
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	for _, p := range []string{
		"wireless.country",
		"wireless.radios[1].name",
		"wireless.radios[2].name",
		"wireless.radios[2].standard",
		"wireless.radios[3].name",
		"wireless.radios[3].channel",
		"wireless.radios[3].width",
		"wireless.radios[3].power",
		"wireless.radios[4].channel",
		"wireless.radios[4].width",
		"wireless.radios[5].band",
		"wireless.radios[6].standard",
		"interfaces[3].wireless.ssid",
		"interfaces[3].wireless.passphrase",
		"interfaces[3].wireless.maxClients",
		"interfaces[4].wireless.security",
		"interfaces[5].wireless.radio",
		"interfaces[5].wireless.passphrase",
		"interfaces[6].name",
		"interfaces[7].wireless.ssid",
		"interfaces[7].wireless.security",
	} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing issue at %s; got %v", p, ve.Issues)
		}
	}
	if msg := got["wireless.radios[3].channel"]; !strings.Contains(msg, "radar") {
		t.Errorf("channel 52 message = %q, want it to mention radar", msg)
	}
	if msg := got["wireless.radios[3].width"]; !strings.Contains(msg, "radar") {
		t.Errorf("160 MHz message = %q, want it to mention radar", msg)
	}
}

func TestPolicyTargetsAreStableAndSkipDisabled(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	cfg.Gateways = append(cfg.Gateways, Gateway{Name: "alpha", Enabled: true, Interface: "eth0"},
		Gateway{Name: "zulu", Interface: "eth0"})

	targets := cfg.PolicyTargets()
	var names []string
	for _, tg := range targets {
		names = append(names, tg.Name)
	}
	if strings.Join(names, ",") != "alpha,both,wan1" {
		t.Fatalf("targets = %v, want the enabled ones sorted by name", names)
	}
	for i, tg := range targets {
		if want := uint32(i+1) << PolicyMarkShift; tg.Mark != want {
			t.Errorf("%s mark = 0x%x, want 0x%x", tg.Name, tg.Mark, want)
		}
		if want := PolicyTableBase + i + 1; tg.Table != want {
			t.Errorf("%s table = %d, want %d", tg.Name, tg.Table, want)
		}
		if tg.Mark&uint32(PolicyMarkMask) != tg.Mark {
			t.Errorf("%s mark 0x%x escapes the mask", tg.Name, tg.Mark)
		}
	}
	if tg, ok := cfg.PolicyTarget("both"); !ok || !tg.Group {
		t.Errorf("PolicyTarget(both) = %+v, %v; want a group", tg, ok)
	}
	if _, ok := cfg.PolicyTarget("zulu"); ok {
		t.Error("a disabled gateway must not get a mark")
	}
}

func TestBlockingTargetsAreTheGroupsSetToBlock(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	cfg.Interfaces = append(cfg.Interfaces,
		Interface{Name: "eth2", Zone: "wan", Enabled: true, IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrNone}})
	cfg.Gateways = append(cfg.Gateways,
		Gateway{Name: "wan2", Enabled: true, Interface: "eth2"},
		Gateway{Name: "wan3", Interface: "eth2"},
		Gateway{Name: "wan1b", Enabled: true, Interface: "eth0"})
	cfg.GatewayGroups = []GatewayGroup{
		{Name: "both", Enabled: true, Members: []GatewayMember{{Gateway: "wan1"}}},
		{Name: "sealed", Enabled: true, OnDown: OnDownBlock, Members: []GatewayMember{
			{Gateway: "wan1"}, {Gateway: "wan1b", Tier: 1}, {Gateway: "wan3"}, {Gateway: "gone"},
		}},
		{Name: "parked", OnDown: OnDownBlock, Members: []GatewayMember{{Gateway: "wan2"}}},
	}

	got := cfg.BlockingTargets()
	if len(got) != 1 || got[0].Name != "sealed" {
		t.Fatalf("targets = %+v, want only the enabled group set to block", got)
	}
	want, _ := cfg.PolicyTarget("sealed")
	if got[0].Mark != want.Mark {
		t.Errorf("mark = 0x%x, want the group's 0x%x", got[0].Mark, want.Mark)
	}
	// wan1 and wan1b share eth0; wan3 is disabled and gone does not exist.
	if !slices.Equal(got[0].Interfaces, []string{"eth0"}) {
		t.Errorf("interfaces = %v, want [eth0]", got[0].Interfaces)
	}
}

func TestPolicyTargetsSkipTheReservedNumbers(t *testing.T) {
	t.Parallel()
	cfg := &Config{Version: SchemaVersion}
	for i := range 10 {
		cfg.Gateways = append(cfg.Gateways, Gateway{
			Name: fmt.Sprintf("gw%02d", i), Enabled: true, Interface: "eth0",
		})
	}

	want := []int{1, 2, 3, 5, 6, 7, 9, 10, 11, 12}
	for i, tg := range cfg.PolicyTargets() {
		if got := int(tg.Mark >> PolicyMarkShift); got != want[i] {
			t.Errorf("%s number = %d, want %d", tg.Name, got, want[i])
		}
		if tg.Table != PolicyTableBase+want[i] {
			t.Errorf("%s table = %d, want %d", tg.Name, tg.Table, PolicyTableBase+want[i])
		}
	}
}

// Every enabled interface in an external zone is a line, numbered by name
// into bits of its own and a table past the policy targets'. A router with
// one line has nothing to choose between and gets none.
func TestReplyLinesNumberTheExternalInterfaces(t *testing.T) {
	t.Parallel()
	cfg := &Config{
		Version: SchemaVersion,
		Zones:   []Zone{{Name: "wan", External: true}, {Name: "backup", External: true}, {Name: "lan"}},
		Interfaces: []Interface{
			{Name: "wan0", Zone: "wan", Enabled: true},
			{Name: "lan0", Zone: "lan", Enabled: true},
		},
	}
	if got := cfg.ReplyLines(); got != nil {
		t.Errorf("one line gives %+v, want none", got)
	}
	cfg.Interfaces = append(cfg.Interfaces,
		Interface{Name: "lte0", Zone: "backup", Enabled: true},
		Interface{Name: "dsl0", Zone: "wan"},
		Interface{Name: "cable0", Zone: "wan", Enabled: true},
	)
	want := []ReplyLine{
		{Interface: "cable0", Index: 1, Mark: 0x08000000, Table: 2425},
		{Interface: "lte0", Index: 2, Mark: 0x10000000, Table: 2426},
		{Interface: "wan0", Index: 3, Mark: 0x18000000, Table: 2427},
	}
	if got := cfg.ReplyLines(); !slices.Equal(got, want) {
		t.Errorf("lines = %+v, want %+v", got, want)
	}
	// The last line's table is the last one the policy tables' range held
	// before lines had any, and its mark still fits their bits.
	if last := ReplyTableBase + MaxReplyLines; last != PolicyTableBase+255 {
		t.Errorf("the last line's table is %d, want %d", last, PolicyTableBase+255)
	}
	if uint32(MaxReplyLines)<<ReplyMarkShift != ReplyMarkMask {
		t.Errorf("the last line's mark leaves its bits")
	}
}

// Each line needs a mark of its own, and there are 31.
func TestValidateRefusesMoreLinesThanMarks(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	for i := range MaxReplyLines - 1 {
		cfg.Interfaces = append(cfg.Interfaces, Interface{
			Name: fmt.Sprintf("wan%d", i), Zone: "wan", Enabled: true, IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrNone},
		})
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("31 lines refused: %v", err)
	}
	cfg.Interfaces = append(cfg.Interfaces, Interface{
		Name: "wan99", Zone: "wan", Enabled: true, IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrNone},
	})
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "at most 31 interfaces can be enabled in external zones") {
		t.Errorf("32 lines: %v", err)
	}
}

func aggregateConfig() *Config {
	return &Config{
		Version: SchemaVersion,
		Zones:   []Zone{{Name: "lan"}},
		Interfaces: []Interface{
			{Name: "br0", Zone: "lan", Enabled: true,
				IPv4: IPv4{Mode: AddrStatic, Address: "192.168.1.1/24"}, IPv6: IPv6{Mode: AddrNone},
				Bridge: &Bridge{Members: []string{"eth2", "eth3"}}},
			{Name: "bond0", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
				Bond: &Bond{Members: []string{"eth0", "eth1"}, Mode: BondActiveBackup, Primary: "eth0", MIIMonitorMS: 100}},
		},
		NAT: NAT{Outbound: OutboundNAT{Mode: OutboundDisabled}},
	}
}

func TestValidateAcceptsBridgesAndBonds(t *testing.T) {
	t.Parallel()
	cfg := aggregateConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("bridge and bond rejected: %v", err)
	}
	br, _ := cfg.Interface("br0")
	if br.Kind() != KindBridge {
		t.Errorf("br0 kind = %q", br.Kind())
	}
	if got := cfg.MasterOf(); got["eth2"] != "br0" || got["eth0"] != "bond0" {
		t.Errorf("MasterOf = %v", got)
	}
}

// A seeded bridge or bond keeps the hardware address it had, so its lease
// and its SLAAC address survive a reboot.
func TestValidateTakesAHardwareAddressOnABridgeOrBond(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		iface, mac string
		bad        bool
	}{
		{"br0", "02:00:5e:00:53:01", false},
		{"bond0", "02:00:5e:00:53:02", false},
		{"br0", "01:00:5e:00:53:01", true},
		{"bond0", "00:00:00:00:00:00", true},
		{"bond0", "not a mac", true},
		{"lan0.10", "02:00:5e:00:53:03", true},
	} {
		cfg := aggregateConfig()
		cfg.Interfaces = append(cfg.Interfaces, Interface{Name: "lan0.10", Enabled: true,
			IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone}, VLAN: &VLAN{Parent: "eth4", ID: 10}})
		for i := range cfg.Interfaces {
			if cfg.Interfaces[i].Name == c.iface {
				cfg.Interfaces[i].MACAddress = c.mac
			}
		}
		err := cfg.Validate()
		if c.bad && (err == nil || !strings.Contains(err.Error(), "macAddress")) || !c.bad && err != nil {
			t.Errorf("%s with %q: %v", c.iface, c.mac, err)
		}
	}
}

func TestIPv6Out(t *testing.T) {
	t.Parallel()
	zones := []Zone{{Name: "wan", External: true}, {Name: "lan"}}
	lan := Interface{Name: "lan0", Zone: "lan", Enabled: true, IPv6: IPv6{Mode: AddrStatic, Address: "fd00::1/64"}}
	wan := func(mode AddrMode, enabled bool) Interface {
		return Interface{Name: "wan0", Zone: "wan", Enabled: enabled, IPv6: IPv6{Mode: mode}}
	}
	for name, c := range map[string]struct {
		ifaces []Interface
		want   bool
	}{
		"wan with SLAAC":             {[]Interface{wan(AddrSLAAC, true), lan}, true},
		"wan with IPv6 off":          {[]Interface{wan(AddrNone, true), lan}, false},
		"wan off, the other without": {[]Interface{wan(AddrSLAAC, false), {Name: "wan1", Zone: "wan", Enabled: true, IPv6: IPv6{Mode: AddrNone}}}, false},
		"a tailnet facing it":        {[]Interface{wan(AddrNone, true), {Name: "ts0", Zone: "wan", Enabled: true, Tailscale: &Tailscale{}, IPv6: IPv6{Mode: AddrNone}}}, true},
		"nothing facing it":          {[]Interface{lan}, true},
	} {
		cfg := &Config{Zones: zones, Interfaces: c.ifaces}
		if got := cfg.IPv6Out(); got != c.want {
			t.Errorf("%s: IPv6Out = %v, want %v", name, got, c.want)
		}
	}
}

// A port with no zone of its own is read from the side of what it
// carries, listed or not, so a bridge's members face its hosts and the
// link a WAN session or VLAN runs over faces the internet. The page reads
// the same cases (web/src/lib/__tests__/faces-internet.json).
func TestFacesInternet(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../web/src/lib/__tests__/faces-internet.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Config        Config          `json:"config"`
		FacesInternet map[string]bool `json:"facesInternet"`
		HostSide      []string        `json:"hostSide"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	want := slices.Sorted(slices.Values(cases.HostSide))
	for name, wantFace := range cases.FacesInternet {
		if got := cases.Config.FacesInternet(name); got != wantFace {
			t.Errorf("FacesInternet(%q) = %v, want %v", name, got, wantFace)
		}
		wantHost := slices.Contains(want, name)
		if got := cases.Config.HostSide(name); got != wantHost {
			t.Errorf("HostSide(%q) = %v, want %v", name, got, wantHost)
		}
	}
	got := slices.Sorted(maps.Keys(cases.Config.HostSideLinks()))
	if !slices.Equal(got, want) {
		t.Errorf("HostSideLinks = %v, want %v", got, want)
	}
}

// A bond inside a bridge is the normal way to build a resilient LAN, so
// that combination must keep working.
func TestValidateAllowsABondInsideABridge(t *testing.T) {
	t.Parallel()
	cfg := aggregateConfig()
	cfg.Interfaces[0].Bridge.Members = []string{"bond0", "eth2"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("bond inside a bridge rejected: %v", err)
	}
}

func TestValidateCatchesAggregationMistakes(t *testing.T) {
	t.Parallel()
	cfg := aggregateConfig()
	cfg.Interfaces = append(cfg.Interfaces,
		// A port cannot have a zone or an address of its own.
		Interface{Name: "eth2", Zone: "lan", Enabled: true,
			IPv4: IPv4{Mode: AddrStatic, Address: "10.0.0.1/24"}, IPv6: IPv6{Mode: AddrNone}},
		// Two masters cannot claim the same port.
		Interface{Name: "br1", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Bridge: &Bridge{Members: []string{"eth3", "eth3", "br1", "br0"}}},
		// A bond needs members, a known mode, and sane knobs.
		Interface{Name: "bond9", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Bond: &Bond{Mode: "round-robin-ish", MIIMonitorMS: 99999,
				TransmitHashPolicy: "layer9", LACPRate: "medium", Primary: "eth7"}},
		// One interface, two kinds.
		Interface{Name: "muddle", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Bridge: &Bridge{Members: []string{"eth8"}}, VLAN: &VLAN{Parent: "eth9", ID: 5}},
	)
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T", err)
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	for _, p := range []string{
		"interfaces[2].zone",
		"interfaces[2].ipv4.mode",
		"interfaces[3].bridge.members[1]",
		"interfaces[3].bridge.members[2]",
		"interfaces[3].bridge.members[3]",
		"interfaces[4].bond.members",
		"interfaces[4].bond.mode",
		"interfaces[4].bond.miiMonitorMs",
		"interfaces[4].bond.transmitHashPolicy",
		"interfaces[4].bond.lacpRate",
		"interfaces[4].bond.primary",
		"interfaces[5].kind",
	} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing issue at %s (got %v)", p, keysOf(got))
		}
	}
	if msg := got["interfaces[3].bridge.members[3]"]; !strings.Contains(msg, "bridge") {
		t.Errorf("nesting a bridge = %q", msg)
	}
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func delegationConfig() *Config {
	return &Config{
		Version: SchemaVersion,
		Zones:   []Zone{{Name: "wan", External: true}, {Name: "lan"}},
		Interfaces: []Interface{
			{Name: "wan0", Zone: "wan", Enabled: true,
				IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrDHCP, PrefixHint: "::/56"}},
			{Name: "lan0", Zone: "lan", Enabled: true,
				IPv4: IPv4{Mode: AddrStatic, Address: "192.168.1.1/24"},
				IPv6: IPv6{Mode: AddrDelegated, DelegatedFrom: "wan0", SubnetID: 1}},
		},
		NAT: NAT{Outbound: OutboundNAT{Mode: OutboundAutomatic}},
	}
}

func TestValidateAcceptsPrefixDelegation(t *testing.T) {
	t.Parallel()
	if err := delegationConfig().Validate(); err != nil {
		t.Fatalf("prefix delegation rejected: %v", err)
	}
}

func TestValidateCatchesDelegationMistakes(t *testing.T) {
	t.Parallel()
	cfg := delegationConfig()
	// Two interfaces cannot take the same piece of one prefix, and subnet
	// 500 does not exist in a /56.
	cfg.Interfaces = append(cfg.Interfaces,
		Interface{Name: "lan1", Enabled: true, IPv4: IPv4{Mode: AddrNone},
			IPv6: IPv6{Mode: AddrDelegated, DelegatedFrom: "wan0", SubnetID: 1}},
		Interface{Name: "lan2", Enabled: true, IPv4: IPv4{Mode: AddrNone},
			IPv6: IPv6{Mode: AddrDelegated, DelegatedFrom: "wan0", SubnetID: 500}},
		// Nothing upstream is asking for a prefix.
		Interface{Name: "lan3", Enabled: true, IPv4: IPv4{Mode: AddrNone},
			IPv6: IPv6{Mode: AddrDelegated, DelegatedFrom: "lan0"}},
		Interface{Name: "lan4", Enabled: true, IPv4: IPv4{Mode: AddrNone},
			IPv6: IPv6{Mode: AddrDelegated}},
		// A hint on an interface that is not asking anyone for anything.
		Interface{Name: "lan5", Enabled: true, IPv4: IPv4{Mode: AddrNone},
			IPv6: IPv6{Mode: AddrStatic, Address: "2001:db8::1/64", PrefixHint: "::/56"}},
		// A hint that is not a prefix at all.
		Interface{Name: "lan6", Enabled: true, IPv4: IPv4{Mode: AddrNone},
			IPv6: IPv6{Mode: AddrDHCP, PrefixHint: "10.0.0.0/8"}},
		// Delegation settings on an interface that is not delegated.
		Interface{Name: "lan7", Enabled: true, IPv4: IPv4{Mode: AddrNone},
			IPv6: IPv6{Mode: AddrSLAAC, DelegatedFrom: "wan0"}},
	)
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T", err)
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	for _, p := range []string{
		"interfaces[2].ipv6.subnetId",
		"interfaces[3].ipv6.subnetId",
		"interfaces[4].ipv6.delegatedFrom",
		"interfaces[5].ipv6.delegatedFrom",
		"interfaces[6].ipv6.prefixHint",
		"interfaces[7].ipv6.prefixHint",
		"interfaces[8].ipv6.delegatedFrom",
	} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing issue at %s (got %v)", p, keysOf(got))
		}
	}
	if msg := got["interfaces[3].ipv6.subnetId"]; !strings.Contains(msg, "256") {
		t.Errorf("subnet out of range = %q, want the count of subnets a /56 has", msg)
	}
}

// dhcpOptionsConfig is a router with a pool and a managed IPv6 server on
// lan0 and a DHCP WAN, with none of the new options set.
func dhcpOptionsConfig() *Config {
	cfg := Starter(StarterOptions{LAN: "lan0", LANAddress: "192.168.1.1/24", WAN: "wan0", Services: true})
	cfg.Interfaces[0].IPv6 = IPv6{Mode: AddrStatic, Address: "2001:db8::1/64"}
	cfg.Services.DHCP.V6 = []DHCPv6Server{{Interface: "lan0", Enabled: true, Mode: RAManaged, RangeStart: "::100", RangeEnd: "::1ff"}}
	return cfg
}

func TestValidateAcceptsDHCPOptions(t *testing.T) {
	t.Parallel()
	cfg := dhcpOptionsConfig()
	pool, v6 := &cfg.Services.DHCP.Servers[0], &cfg.Services.DHCP.V6[0]
	pool.SearchDomains = []string{"lab.example", "corp.example."}
	pool.NTP = []string{"192.0.2.123", "192.0.2.124"}
	// The boot server is not on the pool's network.
	pool.BootServer, pool.BootFile = "192.0.2.69", "boot/grub/x86_64-efi/core.efi"
	v6.SearchDomains = []string{"lab.example"}
	v6.NTP = []string{"2001:db8::123"}
	cfg.Interfaces[1].IPv4.VendorClass = "acme 1.2"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("options rejected: %v", err)
	}

	// A boot server needs no file.
	pool.BootFile = ""
	if err := cfg.Validate(); err != nil {
		t.Errorf("a boot server alone rejected: %v", err)
	}

	// The most each may hold: 255 bytes of search domains once written
	// out, 128 of boot file, 255 of vendor class.
	label := strings.Repeat("a", 63)
	full := []string{label + ".com", label + ".net", label + ".org", strings.Repeat("b", 46)}
	pool.SearchDomains, v6.SearchDomains = full, full
	pool.BootFile = strings.Repeat("f", 128)
	cfg.Interfaces[1].IPv4.VendorClass = strings.Repeat("v", 255)
	if err := cfg.Validate(); err != nil {
		t.Errorf("the longest values rejected: %v", err)
	}
}

func TestValidateCatchesDHCPOptionMistakes(t *testing.T) {
	t.Parallel()
	pool := func(c *Config) *DHCPServer { return &c.Services.DHCP.Servers[0] }
	v6 := func(c *Config) *DHCPv6Server { return &c.Services.DHCP.V6[0] }
	wan := func(c *Config) *IPv4 { return &c.Interfaces[1].IPv4 }
	boot := func(file string) func(*Config) {
		return func(c *Config) { pool(c).BootServer, pool(c).BootFile = "192.0.2.69", file }
	}
	// One byte more than the 255 an option holds, written out in full.
	label := strings.Repeat("a", 63)
	over := []string{label + ".com", label + ".net", label + ".org", strings.Repeat("b", 47)}
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string // the path of the one issue
		msg  string // part of what it says
	}{
		{"a search domain with a space in it", func(c *Config) { pool(c).SearchDomains = []string{"lab.example", "not a domain"} },
			"services.dhcp.servers[0].searchDomains[1]", "not a valid domain"},
		{"a search domain with a space around it", func(c *Config) { pool(c).SearchDomains = []string{" lab.example"} },
			"services.dhcp.servers[0].searchDomains[0]", "not a valid domain"},
		{"a search domain of only dots", func(c *Config) { pool(c).SearchDomains = []string{"lab.example", "."} },
			"services.dhcp.servers[0].searchDomains[1]", "not a valid domain"},
		{"a search domain longer than a name may be", func(c *Config) { pool(c).SearchDomains = []string{strings.Repeat("a.", 127) + "a"} },
			"services.dhcp.servers[0].searchDomains[0]", "not a valid domain"},
		{"search domains that do not fit an option", func(c *Config) { pool(c).SearchDomains = over },
			"services.dhcp.servers[0].searchDomains", "255 bytes"},
		{"a time server that is a name", func(c *Config) { pool(c).NTP = []string{"192.0.2.123", "pool.example"} },
			"services.dhcp.servers[0].ntp[1]", "invalid IP address"},
		{"an IPv6 time server", func(c *Config) { pool(c).NTP = []string{"2001:db8::123"} },
			"services.dhcp.servers[0].ntp[0]", "not an IPv4 address"},
		{"a boot server that is a name", func(c *Config) { pool(c).BootServer = "tftp.example" },
			"services.dhcp.servers[0].bootServer", "invalid IP address"},
		{"an IPv6 boot server", func(c *Config) { pool(c).BootServer = "2001:db8::69" },
			"services.dhcp.servers[0].bootServer", "not an IPv4 address"},
		{"a boot file without a boot server", func(c *Config) { pool(c).BootFile = "pxelinux.0" },
			"services.dhcp.servers[0].bootFile", "needs a boot server"},
		{"a comma in the boot file", boot("a,b"), "services.dhcp.servers[0].bootFile", "commas, quotes or spaces"},
		{"a double quote in the boot file", boot(`a"b`), "services.dhcp.servers[0].bootFile", "commas, quotes or spaces"},
		{"a single quote in the boot file", boot("a'b"), "services.dhcp.servers[0].bootFile", "commas, quotes or spaces"},
		{"a space in the boot file", boot("boot dir/pxelinux.0"), "services.dhcp.servers[0].bootFile", "commas, quotes or spaces"},
		{"a tab in the boot file", boot("a\tb"), "services.dhcp.servers[0].bootFile", "commas, quotes or spaces"},
		{"a new line in the boot file", boot("a\nb"), "services.dhcp.servers[0].bootFile", "commas, quotes or spaces"},
		{"a no-break space in the boot file", boot("a b"), "services.dhcp.servers[0].bootFile", "commas, quotes or spaces"},
		{"a delete character in the boot file", boot("a\x7fb"), "services.dhcp.servers[0].bootFile", "commas, quotes or spaces"},
		{"a boot file longer than the header holds", boot(strings.Repeat("f", 129)), "services.dhcp.servers[0].bootFile", "128 bytes"},

		{"an IPv6 search domain with a space in it", func(c *Config) { v6(c).SearchDomains = []string{"not a domain"} },
			"services.dhcp.v6[0].searchDomains[0]", "not a valid domain"},
		{"IPv6 search domains that do not fit an option", func(c *Config) { v6(c).SearchDomains = over },
			"services.dhcp.v6[0].searchDomains", "255 bytes"},
		{"an IPv4 time server on IPv6", func(c *Config) { v6(c).NTP = []string{"192.0.2.123"} },
			"services.dhcp.v6[0].ntp[0]", "not an IPv6 address"},
		{"a time server on IPv6 that is a name", func(c *Config) { v6(c).NTP = []string{"pool.example"} },
			"services.dhcp.v6[0].ntp[0]", "invalid IP address"},

		{"a vendor class on a static interface", func(c *Config) { c.Interfaces[0].IPv4.VendorClass = "acme" },
			"interfaces[0].ipv4.vendorClass", "belongs on a DHCP interface"},
		{"a vendor class with a control character", func(c *Config) { wan(c).VendorClass = "acme\x00" },
			"interfaces[1].ipv4.vendorClass", "not printable ASCII"},
		{"a vendor class beyond ASCII", func(c *Config) { wan(c).VendorClass = "café" },
			"interfaces[1].ipv4.vendorClass", "not printable ASCII"},
		{"a vendor class with a backslash", func(c *Config) { wan(c).VendorClass = `acme\\` },
			"interfaces[1].ipv4.vendorClass", "quotes or backslashes"},
		{"a vendor class longer than an option holds", func(c *Config) { wan(c).VendorClass = strings.Repeat("v", 256) },
			"interfaces[1].ipv4.vendorClass", "255 characters"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := dhcpOptionsConfig()
			tc.edit(cfg)
			err := cfg.Validate()
			var ve *ValidationError
			if !errors.As(err, &ve) || len(ve.Issues) != 1 || ve.Issues[0].Path != tc.want {
				t.Fatalf("err = %v, want one issue at %s", err, tc.want)
			}
			if msg := ve.Issues[0].Message; !strings.Contains(msg, tc.msg) {
				t.Errorf("message = %q, want it to hold %q", msg, tc.msg)
			}
		})
	}
}

func TestUpdateDefaults(t *testing.T) {
	t.Parallel()
	// A configuration written before updates existed has to come out
	// checking nightly and patching itself weekly, not doing nothing.
	var u Updates
	if got := u.SystemMode(); got != UpdateSecurity {
		t.Errorf("SystemMode = %q, want %q", got, UpdateSecurity)
	}
	if got := u.OstioleMode(); got != UpdateSecurity {
		t.Errorf("OstioleMode = %q, want %q", got, UpdateSecurity)
	}
	if got := u.SystemCheckSchedule(); got != DefaultUpdateCheckSchedule {
		t.Errorf("SystemCheckSchedule = %q, want %q", got, DefaultUpdateCheckSchedule)
	}
	if got := u.OstioleCheckSchedule(); got != DefaultUpdateCheckSchedule {
		t.Errorf("OstioleCheckSchedule = %q, want %q", got, DefaultUpdateCheckSchedule)
	}
	if got := u.SystemInstallSchedule(); got != DefaultUpdateSchedule {
		t.Errorf("SystemInstallSchedule = %q, want %q", got, DefaultUpdateSchedule)
	}
	if got := u.OstioleInstallSchedule(); got != DefaultUpdateSchedule {
		t.Errorf("OstioleInstallSchedule = %q, want %q", got, DefaultUpdateSchedule)
	}
	// The two defaults are different minutes on purpose: a check and an
	// install that collide leave one of them reporting a busy router.
	check, install := strings.Fields(DefaultUpdateCheckSchedule), strings.Fields(DefaultUpdateSchedule)
	if check[0] == install[0] && check[1] == install[1] {
		t.Error("the check and the install would land in the same minute")
	}
	if got := u.OstioleChannel(); got != ChannelStable {
		t.Errorf("OstioleChannel = %q, want %q", got, ChannelStable)
	}
	u.System.Mode = UpdateManual
	u.System.CheckSchedule = "@daily"
	u.System.InstallSchedule = "@weekly"
	if got := u.SystemMode(); got != UpdateManual {
		t.Errorf("SystemMode = %q, want %q", got, UpdateManual)
	}
	if got := u.SystemCheckSchedule(); got != "@daily" {
		t.Errorf("SystemCheckSchedule = %q, want @daily", got)
	}
	if got := u.SystemInstallSchedule(); got != "@weekly" {
		t.Errorf("SystemInstallSchedule = %q, want @weekly", got)
	}
}

func TestDerivedCronsFollowTheSettings(t *testing.T) {
	t.Parallel()
	cfg := &Config{Updates: Updates{
		System:  PackageUpdates{CheckSchedule: "30 3 * * *"},
		Ostiole: SelfUpdates{Mode: UpdateManual},
	}}
	derived := cfg.DerivedCrons()
	if len(derived) != 7 {
		t.Fatalf("derived %d crons, want 7", len(derived))
	}
	byID := map[string]Cron{}
	for _, c := range derived {
		byID[c.ID] = c
	}
	for _, want := range []struct {
		id       string
		kind     CronKind
		schedule string
		enabled  bool
	}{
		{CronIDSystemUpdateCheck, CronSystemUpdateCheck, "30 3 * * *", true},
		{CronIDSystemUpdate, CronSystemUpdate, DefaultUpdateSchedule, true},
		// Ostiole is on manual: it still asks what is out, and installs
		// none of it.
		{CronIDOstioleUpdateCheck, CronOstioleUpdateCheck, DefaultUpdateCheckSchedule, true},
		{CronIDOstioleUpdate, CronOstioleUpdate, DefaultUpdateSchedule, false},
		// The remote backup is off until the bucket is configured, and
		// keeps its default schedule either way.
		{CronIDRemoteBackup, CronRemoteBackup, DefaultRemoteBackupSchedule, false},
		// Nothing asks a CA for anything until a certificate is written
		// out, and the minute is this router's own.
		{CronIDCertificates, CronCertificates, cfg.CertificateSchedule(), false},
		// The daily report is off until it and a target are on.
		{CronIDStatusReport, CronStatusReport, "0 7 * * *", false},
	} {
		c, ok := byID[want.id]
		if !ok {
			t.Fatalf("%s is not derived from the settings", want.id)
		}
		if c.Kind != want.kind || c.Schedule != want.schedule || c.Enabled != want.enabled {
			t.Errorf("%s = %+v, want kind %q, schedule %q, enabled %v",
				want.id, c, want.kind, want.schedule, want.enabled)
		}
		found, ok := cfg.Cron(want.id)
		if !ok {
			t.Fatalf("Cron(%q) not found; run-it-now would not work", want.id)
		}
		if found.Kind != want.kind {
			t.Errorf("Cron(%q) = %+v", want.id, found)
		}
	}

	// Disabled means nothing happens on its own: the check goes too.
	off := &Config{Updates: Updates{
		System:  PackageUpdates{Mode: UpdateDisabled},
		Ostiole: SelfUpdates{Mode: UpdateDisabled},
	}}
	for _, c := range off.DerivedCrons() {
		if c.Enabled {
			t.Errorf("%s is enabled on a disabled update mode", c.ID)
		}
	}
}

// Arch has no security channel, so the CLI makes its default manual: the
// install cron goes, the check stays, and a mode that is set still wins.
// Not parallel: it changes the default every other test reads.
func TestDefaultSystemModeFollowsTheRouter(t *testing.T) {
	was := DefaultSystemMode
	t.Cleanup(func() { DefaultSystemMode = was })
	DefaultSystemMode = UpdateManual

	cfg := &Config{}
	if got := cfg.Updates.SystemMode(); got != UpdateManual {
		t.Errorf("SystemMode = %q, want manual", got)
	}
	for _, c := range cfg.DerivedCrons() {
		switch c.ID {
		case CronIDSystemUpdate:
			if c.Enabled {
				t.Error("the install cron runs on a router whose default is manual")
			}
		case CronIDSystemUpdateCheck:
			if !c.Enabled {
				t.Error("the check stopped with the installs")
			}
		}
	}
	cfg.Updates.System.Mode = UpdateAll
	if got := cfg.Updates.SystemMode(); got != UpdateAll {
		t.Errorf("SystemMode = %q, want the configured all", got)
	}
	// Ostiole's own releases have a security channel on every router.
	if got := cfg.Updates.OstioleMode(); got != UpdateSecurity {
		t.Errorf("OstioleMode = %q, want security", got)
	}
}

func TestValidateCrons(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	cfg.Services.WoL.Devices = []WoLDevice{{ID: "nas", Interface: "eth1", MAC: "aa:bb:cc:00:00:01"}}
	// Every kind the UI offers has to be accepted here, or a cron that
	// can be created cannot be applied.
	for _, kind := range CronKinds {
		c := Cron{ID: "c1", Enabled: true, Schedule: "@daily", Kind: kind}
		switch kind {
		case CronRestartService:
			c.Service = "dnsmasq"
		case CronWake:
			c.Device = "nas"
		case CronCommand:
			c.Command = "/usr/bin/true"
		}
		cfg.Crons = []Cron{c}
		if err := cfg.Validate(); err != nil {
			t.Errorf("%s rejected: %v", kind, err)
		}
	}

	cfg.Crons = []Cron{
		{ID: "c1", Schedule: "every other tuesday", Kind: "invented"},
		{ID: "c1", Schedule: "@daily", Kind: CronBackup, Keep: -1, TimeoutSeconds: -1},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T", err)
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	for _, p := range []string{
		"crons[0].schedule",
		"crons[0].kind",
		"crons[1].id",
		"crons[1].keep",
		"crons[1].timeoutSeconds",
	} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing issue at %s (got %v)", p, keysOf(got))
		}
	}
	// The refusal names the kinds that do exist.
	if msg := got["crons[0].kind"]; !strings.Contains(msg, string(CronRefreshBlocklists)) {
		t.Errorf("unknown kind message = %q, want the known kinds listed", msg)
	}
}

// The status report is scheduled from the notification settings, so nobody
// writes one out by hand.
func TestValidateRefusesAStatusReportCron(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	cfg.Crons = []Cron{{ID: "daily", Enabled: true, Schedule: "@daily", Kind: CronStatusReport}}
	err := cfg.Validate()
	var ve *ValidationError
	if !errors.As(err, &ve) || !hasPath(ve, "crons[0].kind") {
		t.Fatalf("error = %v, want a refusal at crons[0].kind", err)
	}
	if slices.Contains(CronKinds, CronStatusReport) {
		t.Error("the UI offers the status report as a cron kind")
	}
}

func TestValidateUpdates(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	cfg.Updates = Updates{
		System: PackageUpdates{
			Mode:            "sometimes",
			CheckSchedule:   "every other tuesday",
			InstallSchedule: "@fortnightly",
			Exclude:         []string{"kernel", "--assume-yes", "kernel*", "gcc-c++"},
		},
		Ostiole: SelfUpdates{Channel: "nightly"},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T", err)
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	for _, p := range []string{
		"updates.system.mode",
		"updates.system.checkSchedule",
		"updates.system.installSchedule",
		"updates.system.exclude[1]",
		"updates.ostiole.channel",
	} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing issue at %s (got %v)", p, keysOf(got))
		}
	}
	// A glob is a legitimate entry — "kernel*" is how a router holds back
	// every kernel package — and so is a name with a plus in it.
	for _, p := range []string{"updates.system.exclude[2]", "updates.system.exclude[3]"} {
		if msg, ok := got[p]; ok {
			t.Errorf("%s rejected: %s", p, msg)
		}
	}
	// The empty settings are the defaults, not a mistake.
	cfg.Updates = Updates{}
	if err := cfg.Validate(); err != nil {
		t.Errorf("empty update settings rejected: %v", err)
	}
}

// shapingConfig is a router with a line and a network behind it, ready to
// be given speeds.
func shapingConfig() *Config {
	return &Config{
		Version: SchemaVersion,
		Zones:   []Zone{{Name: "lan"}, {Name: "wan", External: true}},
		Interfaces: []Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrNone}},
			{Name: "eth1", Zone: "lan", Enabled: true, IPv4: IPv4{Mode: AddrStatic, Address: "192.168.1.1/24"}, IPv6: IPv6{Mode: AddrNone}},
		},
		NAT: NAT{Outbound: OutboundNAT{Mode: OutboundAutomatic}},
	}
}

func TestValidateAcceptsShaping(t *testing.T) {
	t.Parallel()
	cfg := shapingConfig()
	cfg.Interfaces[0].Shaping = &Shaping{Download: 200_000_000, Upload: 20_000_000, Link: LinkPPPoEPTM}
	cfg.Interfaces[1].Shaping = &Shaping{Download: 50_000_000}
	cfg.Rules = []Rule{
		{ID: "voip", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolUDP, Priority: TierRealtime},
		// A rule may pick a gateway and a priority at once: they write
		// different bits of the same mark.
		{ID: "both", Enabled: true, Zone: "lan", DestZone: "wan", Action: ActionAccept, Protocol: ProtocolAny, Priority: TierBulk},
	}
	cfg.NAT.PortForwards = []PortForward{
		{ID: "pf", Enabled: true, Zone: "wan", Protocol: ProtocolTCP, Ports: []string{"443"},
			Target: "192.168.1.10", Priority: TierHigh},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("shaping config rejected: %v", err)
	}
	if got, want := len(cfg.ShapedInterfaces()), 2; got != want {
		t.Errorf("%d shaped interfaces, want %d", got, want)
	}
	if !cfg.ShapesTraffic() {
		t.Error("rules set a priority, yet nothing is said to be classified")
	}
}

// An interface that is shaped but turned off carries no traffic, and a
// priority on a rule that is turned off classifies nothing.
func TestShapingIgnoresWhatIsTurnedOff(t *testing.T) {
	t.Parallel()
	cfg := shapingConfig()
	cfg.Interfaces[0].Enabled = false
	cfg.Interfaces[0].Shaping = &Shaping{Download: 200_000_000}
	cfg.Rules = []Rule{{ID: "off", Zone: "lan", Action: ActionAccept, Protocol: ProtocolAny, Priority: TierHigh}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config rejected: %v", err)
	}
	if got := cfg.ShapedInterfaces(); len(got) != 0 {
		t.Errorf("a disabled interface is shaped: %v", got)
	}
	if cfg.ShapesTraffic() {
		t.Error("a disabled rule was taken to classify traffic")
	}
}

func TestValidateCatchesShapingMistakes(t *testing.T) {
	t.Parallel()
	cfg := shapingConfig()
	cfg.Zones = append(cfg.Zones, Zone{Name: "dmz"})
	cfg.Interfaces = append(cfg.Interfaces,
		// Speeds nobody can shape to, and a line type that does not exist.
		Interface{Name: "eth2", Zone: "dmz", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Shaping: &Shaping{Download: 10, Upload: MaxRate + 1, Link: "carrier-pigeon"}},
		// Neither direction given: the interface is listed as shaped and
		// nothing is shaped.
		Interface{Name: "eth3", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Shaping: &Shaping{}},
		// A bridge member carries its master's traffic, not its own.
		Interface{Name: "br0", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Bridge: &Bridge{Members: []string{"eth4"}}},
		Interface{Name: "eth4", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Shaping: &Shaping{Download: 1_000_000}},
		// Two names too long to fit in a device name that happen to be cut
		// and hashed to the same one.
		Interface{Name: "enp0s3aaaah9", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Shaping: &Shaping{Download: 1_000_000}},
		Interface{Name: "enp0s3aaac3f", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
			Shaping: &Shaping{Download: 1_000_000}},
	)
	cfg.Rules = []Rule{
		{ID: "dropped", Enabled: true, Zone: "lan", Action: ActionDrop, Protocol: ProtocolAny, Priority: TierHigh},
		{ID: "unknown", Enabled: true, Zone: "lan", Action: ActionAccept, Protocol: ProtocolAny, Priority: "urgent"},
	}
	cfg.NAT.PortForwards = []PortForward{
		{ID: "pf", Enabled: true, Zone: "wan", Protocol: ProtocolTCP, Ports: []string{"443"},
			Target: "192.168.1.10", Priority: "urgent"},
	}

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T, want *ValidationError", err)
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	for _, p := range []string{
		"interfaces[2].shaping.download",
		"interfaces[2].shaping.upload",
		"interfaces[2].shaping.link",
		"interfaces[3].shaping",
		"interfaces[5].shaping",
		"interfaces[7].shaping",
		"rules[0].priority",
		"rules[1].priority",
		"nat.portForwards[0].priority",
	} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing issue at %s (have %v)", p, got)
		}
	}
	if msg := got["rules[0].priority"]; !strings.Contains(msg, "accept") {
		t.Errorf("drop rule message = %q, want it to mention accept", msg)
	}
	if msg := got["interfaces[5].shaping"]; !strings.Contains(msg, "br0") {
		t.Errorf("member message = %q, want it to name the master", msg)
	}
	if msg := got["interfaces[7].shaping"]; !strings.Contains(msg, "same helper device") {
		t.Errorf("collision message = %q", msg)
	}
}

// The marks are what the firewall writes and the queue reads, so the four
// tiers have to come out as one, two, three and four in the tier bits and
// nothing else may touch the byte policy routing keeps beside them.
func TestTierMarks(t *testing.T) {
	t.Parallel()
	for i, tier := range Tiers {
		mark, ok := tier.Mark()
		if !ok {
			t.Fatalf("%s has no mark", tier)
		}
		if want := uint32(i+1) << ShapeMarkShift; mark != want {
			t.Errorf("%s mark = 0x%08x, want 0x%08x", tier, mark, want)
		}
		if mark&^uint32(ShapeMarkMask) != 0 {
			t.Errorf("%s mark 0x%08x reaches outside its own bits", tier, mark)
		}
		if mark&PolicyMarkMask != 0 {
			t.Errorf("%s mark 0x%08x overlaps policy routing", tier, mark)
		}
	}
	if _, ok := Tier("").Mark(); ok {
		t.Error("the empty tier was given a mark; unclassified traffic is the queue's own business")
	}
	if !Tier("").Valid() || Tier("urgent").Valid() {
		t.Error("Valid does not agree with the four tiers and the empty one")
	}
}

// Helper device names have to fit in the kernel's fifteen characters and
// stay the same across runs, or an apply would leave the last one behind.
func TestIFBNames(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"eth0":        "ifb-eth0",
		"enp1s0":      "ifb-enp1s0",
		"eleven-char": "ifb-eleven-char",
	} {
		if got := IFBName(name); got != want {
			t.Errorf("IFBName(%q) = %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"enp0s31f6.4000", "a-very-long-interface-name", "wg0.vlan.1234"} {
		got := IFBName(name)
		if len(got) != 15 {
			t.Errorf("IFBName(%q) = %q, which is %d characters", name, got, len(got))
		}
		if got != IFBName(name) {
			t.Errorf("IFBName(%q) is not stable", name)
		}
	}
	// Two long names that differ only at the end must not share a helper.
	if IFBName("enp0s31f6.4000") == IFBName("enp0s31f6.4001") {
		t.Error("two long names that differ only at the end collide")
	}
}

func TestValidateAcceptsBusyHosts(t *testing.T) {
	t.Parallel()
	cfg := shapingConfig()
	cfg.Interfaces[1].Shaping = &Shaping{Download: 50_000_000}
	cfg.Zones[0].Busy = &BusyHosts{Connections: DefaultBusyConnections, Priority: TierBulk}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("busy host config rejected: %v", err)
	}
	if got := cfg.BusyZones(); len(got) != 1 || got[0].Name != "lan" {
		t.Errorf("busy zones = %v", got)
	}
	// Holding a busy host back classifies traffic no rule mentions, so the
	// ruleset still needs the rules that carry a tier between packets.
	if !cfg.ShapesTraffic() {
		t.Error("a zone that holds back a busy host does not count as classifying traffic")
	}
}

func TestValidateCatchesBusyHostMistakes(t *testing.T) {
	t.Parallel()
	cfg := shapingConfig()
	cfg.Zones[0].Busy = &BusyHosts{Connections: 2}                                      // too few, no tier
	cfg.Zones[1].Busy = &BusyHosts{Connections: MaxBusyConnections + 1, Priority: "sl"} // and facing the internet

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation errors")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error type %T, want *ValidationError", err)
	}
	got := map[string]string{}
	for _, i := range ve.Issues {
		got[i.Path] = i.Message
	}
	for _, p := range []string{
		"zones[0].busy.connections",
		"zones[0].busy.priority",
		"zones[1].busy.connections",
		"zones[1].busy.priority",
		"zones[1].busy",
	} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing issue at %s (have %v)", p, got)
		}
	}
	// The tally is per source address, so it only means anything where the
	// sources are a known set of hosts.
	if msg := got["zones[1].busy"]; !strings.Contains(msg, "internet") {
		t.Errorf("external zone message = %q", msg)
	}
}

// Two interfaces on one network hand half the clients the wrong gateway;
// a phone on the wireless one found that out.
func TestValidateRejectsTwoInterfacesOnOneNetwork(t *testing.T) {
	t.Parallel()
	cfg := wirelessConfig()
	for i := range cfg.Interfaces {
		if cfg.Interfaces[i].Name == "ap1" {
			cfg.Interfaces[i].IPv4.Address = "192.168.1.5/24"
		}
	}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), `on the same network as "br-lan"`) {
		t.Fatalf("err = %v", err)
	}
	for i := range cfg.Interfaces {
		if cfg.Interfaces[i].Name == "ap1" {
			cfg.Interfaces[i].Enabled = false
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled interface still counted: %v", err)
	}
}

// The connection ceiling is an override, so zero has to stay valid: it
// means the kernel's own memory-sized limit, not a router that tracks
// nothing. The floor is a lockout bound rather than a memory one.
func TestValidateConntrackMax(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		max  int
		want bool
	}{
		{0, true},
		{sysctl.MinConntrackMax, true},
		{sysctl.MaxConntrackMax, true},
		{sysctl.MinConntrackMax - 1, false},
		{sysctl.MaxConntrackMax + 1, false},
		{-1, false},
	} {
		cfg := &Config{Version: SchemaVersion, System: System{ConntrackMax: tc.max}}
		err := cfg.Validate()
		got := true
		if ve, ok := errors.AsType[*ValidationError](err); ok {
			for _, issue := range ve.Issues {
				if issue.Path == "system.conntrackMax" {
					got = false
				}
			}
		}
		if got != tc.want {
			t.Errorf("ConntrackMax %d accepted = %v, want %v", tc.max, got, tc.want)
		}
	}
}

// The idle time of an established connection is held between RFC 5382's
// floor, under which TCP's own keepalives no longer keep a connection, and
// thirty days. Zero stays valid: it is the default, a day.
func TestValidateConntrackTCPEstablished(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		seconds int
		want    bool
	}{
		{0, true},
		{sysctl.DefaultTCPEstablished, true},
		{sysctl.MinTCPEstablished, true},
		{sysctl.MaxTCPEstablished, true},
		{sysctl.MinTCPEstablished - 1, false},
		{sysctl.MaxTCPEstablished + 1, false},
		{-1, false},
	} {
		cfg := &Config{Version: SchemaVersion, System: System{ConntrackTCPEstablished: tc.seconds}}
		got := true
		if ve, ok := errors.AsType[*ValidationError](cfg.Validate()); ok {
			for _, issue := range ve.Issues {
				if issue.Path == "system.conntrackTcpEstablished" {
					got = false
				}
			}
		}
		if got != tc.want {
			t.Errorf("ConntrackTCPEstablished %d accepted = %v, want %v", tc.seconds, got, tc.want)
		}
	}
}

// Loopback stays managed by the kernel and cannot be declared as a router
// interface, whatever features are configured on it.
func TestValidateRejectsLoopbackInterface(t *testing.T) {
	t.Parallel()
	cfg := &Config{
		Version: SchemaVersion,
		Zones:   []Zone{{Name: "lan"}},
		Interfaces: []Interface{{
			Name: "lo", Zone: "lan", Enabled: true,
			IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
		}},
		NAT: NAT{Outbound: OutboundNAT{Mode: OutboundAutomatic}},
	}
	ve, ok := errors.AsType[*ValidationError](cfg.Validate())
	if !ok {
		t.Fatal("interface named lo was accepted")
	}
	found := false
	for _, issue := range ve.Issues {
		if issue.Path == "interfaces[0].name" {
			found = true
		}
	}
	if !found {
		t.Errorf("issues = %v, want interfaces[0].name", ve.Issues)
	}
}

func TestGatewayThresholds(t *testing.T) {
	t.Parallel()
	off, big, neg := 0, MaxSlowAboveMS+1, -1
	g := Gateway{Name: "wan", Enabled: true, Interface: "eth0"}
	if g.SlowAbove() != DefaultSlowAboveMS || g.LossyAbove() != DefaultLossyAbovePercent {
		t.Errorf("unset = %d, %d", g.SlowAbove(), g.LossyAbove())
	}
	g.SlowAboveMS, g.LossyAbovePercent = &off, &off
	if g.SlowAbove() != 0 || g.LossyAbove() != 0 {
		t.Errorf("zero = %d, %d", g.SlowAbove(), g.LossyAbove())
	}
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.Gateways[0].SlowAboveMS, cfg.Gateways[0].LossyAbovePercent = &big, &neg
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "gateways[0].slowAboveMs") || !strings.Contains(err.Error(), "gateways[0].lossyAbovePercent") {
		t.Errorf("validate = %v", err)
	}
}

func TestGatewayProbeInterval(t *testing.T) {
	t.Parallel()
	g := Gateway{Name: "wan", Enabled: true, Interface: "eth0"}
	if g.ProbeInterval() != 30*time.Second {
		t.Errorf("default = %v", g.ProbeInterval())
	}
	g.ProbeEverySeconds = 5
	if g.ProbeInterval() != 5*time.Second {
		t.Errorf("five = %v", g.ProbeInterval())
	}
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	for _, bad := range []int{4, 301, -1} {
		cfg.Gateways[0].ProbeEverySeconds = bad
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "gateways[0].probeEverySeconds") {
			t.Errorf("%d: validate = %v", bad, err)
		}
	}
	for _, ok := range []int{5, 300} {
		cfg.Gateways[0].ProbeEverySeconds = ok
		if err := cfg.Validate(); err != nil {
			t.Errorf("%d: %v", ok, err)
		}
	}
}

func TestGatewayStateProbes(t *testing.T) {
	t.Parallel()
	g := Gateway{Name: "wan", Enabled: true, Interface: "eth0"}
	if g.DownAfter() != 3 || g.UpAfter() != 2 {
		t.Errorf("defaults = %d, %d", g.DownAfter(), g.UpAfter())
	}
	g.DownAfterProbes, g.UpAfterProbes = 1, 5
	if g.DownAfter() != 1 || g.UpAfter() != 5 {
		t.Errorf("set = %d, %d", g.DownAfter(), g.UpAfter())
	}
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.Gateways[0].DownAfterProbes, cfg.Gateways[0].UpAfterProbes = 21, -1
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "gateways[0].downAfterProbes") || !strings.Contains(err.Error(), "gateways[0].upAfterProbes") {
		t.Errorf("validate = %v", err)
	}
	cfg.Gateways[0].DownAfterProbes, cfg.Gateways[0].UpAfterProbes = 20, 1
	if err := cfg.Validate(); err != nil {
		t.Errorf("in bounds: %v", err)
	}
}

// A hosts alias lists addresses, networks and the URLs it fetches; no
// other kind fetches from a URL, and a URL is fetched once.
func TestAliasURLLines(t *testing.T) {
	t.Parallel()
	drop := Alias{Name: "drop", Type: AliasHosts, Entries: []string{
		"192.0.2.1", "https://lists.example.net/drop.txt", "198.51.100.0/24", "http://lists.example.net/ranges.json",
	}}
	if got := drop.URLs(); !slices.Equal(got, []string{"https://lists.example.net/drop.txt", "http://lists.example.net/ranges.json"}) {
		t.Errorf("URLs = %q", got)
	}
	if got := drop.Written(); !slices.Equal(got, []string{"192.0.2.1", "198.51.100.0/24"}) {
		t.Errorf("Written = %q", got)
	}
	if !drop.Fetched() {
		t.Error("an alias with URL lines is not fetched")
	}
	written := Alias{Name: "office", Type: AliasHosts, Entries: []string{"192.0.2.1"}}
	if written.Fetched() || written.URLs() != nil || !slices.Equal(written.Written(), written.Entries) {
		t.Errorf("an alias without URL lines: fetched %v, URLs %q, written %q", written.Fetched(), written.URLs(), written.Written())
	}
	c := starterForBlocking()
	c.Aliases = []Alias{drop, {Name: "games", Type: AliasPorts, Entries: []string{"27015", "https://lists.example.net/ports.txt"}}}
	if got := issues(t, c); len(got) != 0 {
		t.Fatalf("URL lines in a hosts or ports alias were refused: %v", got)
	}

	for name, tc := range map[string]struct {
		alias Alias
		want  string
	}{
		"space": {Alias{Name: "x", Type: AliasHosts, Entries: []string{"https://lists.example.net/drop.txt 192.0.2.1"}},
			`aliases[0].entries[0]: "https://lists.example.net/drop.txt 192.0.2.1" must be an http or https URL`},
		"geoip": {Alias{Name: "x", Type: AliasGeoIP, Entries: []string{"de", "https://lists.example.net/de.zone"}},
			"aliases[0].entries[1]: a country alias holds country codes, not URLs"},
		"not http": {Alias{Name: "x", Type: AliasHosts, Entries: []string{"ftp://lists.example.net/drop.txt"}},
			`aliases[0].entries[0]: "ftp://lists.example.net/drop.txt" must be an http or https URL`},
		"no host": {Alias{Name: "x", Type: AliasHosts, Entries: []string{"https:///drop.txt"}},
			`aliases[0].entries[0]: "https:///drop.txt" must be an http or https URL`},
		"twice": {Alias{Name: "x", Type: AliasHosts, Entries: []string{
			"https://lists.example.net/drop.txt?key=k1", "192.0.2.1", "https://lists.example.net/drop.txt?key=k1"}},
			"aliases[0].entries[2]: https://lists.example.net/drop.txt?key= is listed twice"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := starterForBlocking()
			c.Aliases = []Alias{tc.alias}
			if got := issues(t, c); len(got) != 1 || got[0] != tc.want {
				t.Errorf("issues = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestInterfaceParentLoops(t *testing.T) {
	t.Parallel()
	base := func() *Config {
		c := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
		c.Gateways = nil
		return c
	}

	for name, tc := range map[string]struct {
		extra []Interface
		want  string
	}{
		"bridge holding own vlan": {
			extra: []Interface{
				{
					Name: "br0", Enabled: true, Zone: "lan",
					IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
					IPv6:   IPv6{Mode: AddrNone},
					Bridge: &Bridge{Members: []string{"br0.10"}},
				},
				{
					Name: "br0.10", Enabled: true,
					IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
					VLAN: &VLAN{Parent: "br0", ID: 10},
				},
			},
			want: "interfaces[2].bridge.members[0]: interface parent loop: br0 -> br0.10 -> br0",
		},
		"bridge holding own vlan reversed": {
			extra: []Interface{
				{
					Name: "br0.10", Enabled: true,
					IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
					VLAN: &VLAN{Parent: "br0", ID: 10},
				},
				{
					Name: "br0", Enabled: true, Zone: "lan",
					IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
					IPv6:   IPv6{Mode: AddrNone},
					Bridge: &Bridge{Members: []string{"br0.10"}},
				},
			},
			want: "interfaces[2].vlan.parent: interface parent loop: br0.10 -> br0 -> br0.10",
		},
		"two vlans parenting each other": {
			extra: []Interface{
				{
					Name: "vlan10", Enabled: true,
					IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
					VLAN: &VLAN{Parent: "vlan20", ID: 10},
				},
				{
					Name: "vlan20", Enabled: true,
					IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
					VLAN: &VLAN{Parent: "vlan10", ID: 20},
				},
			},
			want: "interfaces[2].vlan.parent: interface parent loop: vlan10 -> vlan20 -> vlan10",
		},
		"longer loop through bond and vlans": {
			extra: []Interface{
				{
					Name: "bond0", Enabled: true,
					IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
					Bond: &Bond{Mode: BondLACP, Members: []string{"bond0.20"}},
				},
				{
					Name: "bond0.20", Enabled: true,
					IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
					VLAN: &VLAN{Parent: "bond0.10", ID: 20},
				},
				{
					Name: "bond0.10", Enabled: true,
					IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
					VLAN: &VLAN{Parent: "bond0", ID: 10},
				},
			},
			want: "interfaces[2].bond.members[0]: interface parent loop: bond0 -> bond0.20 -> bond0.10 -> bond0",
		},
		"pppoe in a loop": {
			extra: []Interface{
				{
					Name: "ppp0", Enabled: true, Zone: "wan",
					IPv4: IPv4{Mode: AddrPPP}, IPv6: IPv6{Mode: AddrNone},
					PPPoE: &PPPoE{Parent: "ppp0.10", Username: "user@example.com", Password: "secret"},
				},
				{
					Name: "ppp0.10", Enabled: true,
					IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
					VLAN: &VLAN{Parent: "ppp0", ID: 10},
				},
			},
			want: "interfaces[2].pppoe.parent: interface parent loop: ppp0 -> ppp0.10 -> ppp0",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := base()
			c.Interfaces = append(c.Interfaces, tc.extra...)
			if got := issues(t, c); len(got) != 1 || got[0] != tc.want {
				t.Errorf("issues = %q, want [%q]", got, tc.want)
			}
		})
	}

	t.Run("valid stack passes", func(t *testing.T) {
		t.Parallel()
		c := base()
		c.Interfaces = append(c.Interfaces,
			Interface{
				Name: "bond0", Enabled: true,
				IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
				Bond: &Bond{Mode: BondLACP, Members: []string{"eth2", "eth3"}},
			},
			Interface{
				Name: "bond0.10", Enabled: true, Zone: "lan",
				IPv4: IPv4{Mode: AddrStatic, Address: "198.51.100.1/25"},
				IPv6: IPv6{Mode: AddrNone},
				VLAN: &VLAN{Parent: "bond0", ID: 10},
			},
			Interface{
				Name: "eth4.20", Enabled: true,
				IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
				VLAN: &VLAN{Parent: "eth4", ID: 20},
			},
			Interface{
				Name: "br0", Enabled: true, Zone: "lan",
				IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.129/25"},
				IPv6:   IPv6{Mode: AddrNone},
				Bridge: &Bridge{Members: []string{"eth4.20"}},
			},
		)
		if got := issues(t, c); len(got) != 0 {
			t.Errorf("valid stack was refused: %v", got)
		}
	})

	t.Run("valid pppoe on vlan passes", func(t *testing.T) {
		t.Parallel()
		c := base()
		c.Interfaces = append(c.Interfaces,
			Interface{
				Name: "eth5.7", Enabled: true,
				IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
				VLAN: &VLAN{Parent: "eth5", ID: 7},
			},
			Interface{
				Name: "ppp0", Enabled: true, Zone: "wan",
				IPv4: IPv4{Mode: AddrPPP}, IPv6: IPv6{Mode: AddrNone},
				PPPoE: &PPPoE{Parent: "eth5.7", Username: "user@example.com", Password: "secret"},
			},
		)
		if got := issues(t, c); len(got) != 0 {
			t.Errorf("valid PPPoE on VLAN was refused: %v", got)
		}
	})

	t.Run("figure eight reports two cycles", func(t *testing.T) {
		t.Parallel()
		c := base()
		c.Interfaces = append(c.Interfaces,
			Interface{
				Name: "br0", Enabled: true, Zone: "lan",
				IPv4:   IPv4{Mode: AddrStatic, Address: "198.51.100.1/24"},
				IPv6:   IPv6{Mode: AddrNone},
				Bridge: &Bridge{Members: []string{"br0.10", "br0.20"}},
			},
			Interface{
				Name: "br0.10", Enabled: true,
				IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
				VLAN: &VLAN{Parent: "br0", ID: 10},
			},
			Interface{
				Name: "br0.20", Enabled: true,
				IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone},
				VLAN: &VLAN{Parent: "br0", ID: 20},
			},
		)
		want := []string{
			"interfaces[2].bridge.members[0]: interface parent loop: br0 -> br0.10 -> br0",
			"interfaces[2].bridge.members[1]: interface parent loop: br0 -> br0.20 -> br0",
		}
		if got := issues(t, c); !slices.Equal(got, want) {
			t.Errorf("issues = %q, want %q", got, want)
		}
	})
}

func TestFormatIP(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in, want string
	}{
		{" 192.0.2.1\n", "192.0.2.1"},
		{" 2001:0db8:0000::0001\n", "2001:db8::1"},
		{"", ""},
		{" \t\n", ""},
		{" fe80::1%eth0\n", "fe80::1%eth0"},
		{" not-an-ip ", "not-an-ip"},
	} {
		if got := FormatIP(tc.in); got != tc.want {
			t.Errorf("FormatIP(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Failover moves a default route to another gateway in its family, so an
// IPv4 and an IPv6 gateway on one link are not two ways out, and a backup
// in one family covers only that family.
func TestFailoverIsJudgedPerFamily(t *testing.T) {
	t.Parallel()
	iface := func(name string, v4 AddrMode, v6 AddrMode) Interface {
		return Interface{Name: name, Zone: "wan", Enabled: true, IPv4: IPv4{Mode: v4}, IPv6: IPv6{Mode: v6}}
	}
	gw := func(name, link, addr string) Gateway {
		return Gateway{Name: name, Enabled: true, Interface: link, Address: addr}
	}
	type fams struct{ v4, v6 bool }
	for _, c := range []struct {
		name     string
		ifaces   []Interface
		gateways []Gateway
		failover fams
		each     map[string]fams
	}{
		{"one dual-stack static link",
			[]Interface{iface("eth0", AddrStatic, AddrStatic)},
			[]Gateway{gw("v4", "eth0", "192.0.2.1"), gw("v6", "eth0", "2001:db8::1")},
			fams{}, map[string]fams{"v4": {}, "v6": {}}},
		{"two IPv4 gateways",
			[]Interface{iface("eth0", AddrStatic, AddrNone), iface("eth1", AddrStatic, AddrNone)},
			[]Gateway{gw("a", "eth0", "192.0.2.1"), gw("b", "eth1", "198.51.100.1")},
			fams{v4: true}, map[string]fams{"a": {v4: true}, "b": {v4: true}}},
		{"two link-local IPv6 gateways",
			[]Interface{iface("eth0", AddrNone, AddrStatic), iface("eth1", AddrNone, AddrStatic)},
			[]Gateway{gw("a", "eth0", "fe80::1"), gw("b", "eth1", "fe80::2")},
			fams{v6: true}, map[string]fams{"a": {v6: true}}},
		{"one link that learns both", []Interface{iface("eth0", AddrDHCP, AddrSLAAC)}, []Gateway{gw("a", "eth0", "")}, fams{}, nil},
		{"one DHCPv6 link", []Interface{iface("eth0", AddrDHCP, AddrDHCP)}, []Gateway{gw("a", "eth0", "")}, fams{}, nil},
		{"one dialled link", []Interface{iface("ppp0", AddrPPP, AddrPPP)}, []Gateway{gw("a", "ppp0", "")}, fams{}, nil},
		{"a static IPv4 address beside SLAAC",
			[]Interface{iface("eth0", AddrStatic, AddrSLAAC)},
			[]Gateway{gw("v4", "eth0", "192.0.2.1"), gw("learned", "eth0", "")},
			fams{}, map[string]fams{"learned": {}}},
		{"a dual-stack primary and an IPv4 backup",
			[]Interface{iface("eth0", AddrDHCP, AddrSLAAC), iface("eth1", AddrDHCP, AddrNone)},
			[]Gateway{gw("primary", "eth0", ""), gw("backup", "eth1", "")},
			fams{v4: true}, map[string]fams{"primary": {v4: true}, "backup": {v4: true}}},
		{"a disabled second gateway",
			[]Interface{iface("eth0", AddrStatic, AddrNone), iface("eth1", AddrStatic, AddrNone)},
			[]Gateway{gw("a", "eth0", "192.0.2.1"), {Name: "b", Interface: "eth1", Address: "198.51.100.1"}},
			fams{}, map[string]fams{"a": {}}},
		{"a second gateway on a disabled interface",
			[]Interface{
				iface("eth0", AddrDHCP, AddrSLAAC),
				{Name: "eth1", Zone: "wan", Enabled: false, IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrSLAAC}},
				{Name: "eth2", Zone: "wan", Enabled: false, IPv4: IPv4{Mode: AddrStatic, Address: "198.51.100.2/24"}, IPv6: IPv6{Mode: AddrNone}},
			},
			[]Gateway{gw("primary", "eth0", ""), gw("backup_dhcp", "eth1", ""), gw("backup_static", "eth2", "198.51.100.1")},
			fams{}, map[string]fams{"primary": {}, "backup_dhcp": {}, "backup_static": {}}},
		{"addresses written loosely",
			[]Interface{iface("eth0", AddrDHCP, AddrNone), iface("eth1", AddrStatic, AddrNone), iface("eth2", AddrStatic, AddrNone)},
			[]Gateway{gw("blank", "eth0", "   "), gw("padded", "eth1", " 192.0.2.1\n"), gw("bad", "eth2", "not-an-ip")},
			fams{v4: true}, map[string]fams{"blank": {v4: true}, "padded": {v4: true}, "bad": {}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			cfg := &Config{Interfaces: c.ifaces, Gateways: c.gateways}
			if v4, v6 := cfg.FailoverFamilies(); (fams{v4, v6}) != c.failover {
				t.Errorf("FailoverFamilies = %v, %v, want %+v", v4, v6, c.failover)
			}
			if got := cfg.CanFailover(); got != (c.failover.v4 || c.failover.v6) {
				t.Errorf("CanFailover = %v", got)
			}
			for _, g := range cfg.Gateways {
				want, ok := c.each[g.Name]
				if !ok {
					continue
				}
				if v4, v6 := cfg.GatewayCanFailover(g); (fams{v4, v6}) != want {
					t.Errorf("GatewayCanFailover(%s) = %v, %v, want %+v", g.Name, v4, v6, want)
				}
			}
		})
	}
	learned := Gateway{Name: "learned", Interface: "eth0"}
	hybrid := &Config{Interfaces: []Interface{iface("eth0", AddrStatic, AddrSLAAC)}}
	if v4, v6 := hybrid.DefaultRouteFamilies(learned); v4 || !v6 {
		t.Errorf("an address-less gateway beside a static IPv4 address serves %v, %v, want IPv6 alone", v4, v6)
	}
	var none *Config
	if v4, v6 := none.DefaultRouteFamilies(learned); v4 || v6 || none.CanFailover() {
		t.Error("a nil configuration claims a route")
	}
	if v4, v6 := none.GatewayCanFailover(learned); v4 || v6 {
		t.Error("a nil configuration fails over")
	}
}

// A tunnel never carries the main table's default route, so it is no backup.
func TestATunnelGatewayIsNoBackup(t *testing.T) {
	t.Parallel()
	cfg := &Config{
		Interfaces: []Interface{
			{Name: "eth0", Enabled: true, IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrSLAAC}},
			{Name: "ts0", Enabled: true, Tailscale: &Tailscale{}, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone}},
		},
		Gateways: []Gateway{
			{Name: "wan", Enabled: true, Interface: "eth0"},
			{Name: "exit", Enabled: true, Interface: "ts0", ExitNode: "node"},
		},
	}
	if v4, v6 := cfg.DefaultRouteFamilies(cfg.Gateways[1]); v4 || v6 || cfg.CanFailover() {
		t.Errorf("the exit node serves %v, %v and CanFailover = %v", v4, v6, cfg.CanFailover())
	}
}

func TestValidateRefusesGatewaysOnPorts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		setup  func(*Config)
		iface  string
		master string
	}{
		{
			name: "bridge port",
			setup: func(c *Config) {
				c.Interfaces = append(c.Interfaces,
					Interface{Name: "br0", Zone: "wan", Enabled: true, IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrNone}, Bridge: &Bridge{Members: []string{"eth2"}}},
					Interface{Name: "eth2", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone}},
				)
			},
			iface: "eth2", master: "br0",
		},
		{
			name: "unlisted bridge port",
			setup: func(c *Config) {
				c.Interfaces = append(c.Interfaces,
					Interface{Name: "br0", Zone: "wan", Enabled: true, IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrNone}, Bridge: &Bridge{Members: []string{"eth2"}}},
				)
			},
			iface: "eth2", master: "br0",
		},
		{
			name: "bond port",
			setup: func(c *Config) {
				c.Interfaces = append(c.Interfaces,
					Interface{Name: "bond0", Zone: "wan", Enabled: true, IPv4: IPv4{Mode: AddrDHCP}, IPv6: IPv6{Mode: AddrNone}, Bond: &Bond{Mode: BondLACP, Members: []string{"eth2"}}},
					Interface{Name: "eth2", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone}},
				)
			},
			iface: "eth2", master: "bond0",
		},
		{
			name: "PPPoE parent",
			setup: func(c *Config) {
				c.Interfaces = append(c.Interfaces,
					Interface{Name: "ppp0", Zone: "wan", Enabled: true, IPv4: IPv4{Mode: AddrPPP}, IPv6: IPv6{Mode: AddrNone}, PPPoE: &PPPoE{Parent: "eth2", Username: "u", Password: "p"}},
					Interface{Name: "eth2", Enabled: true, IPv4: IPv4{Mode: AddrNone}, IPv6: IPv6{Mode: AddrNone}},
				)
			},
			iface: "eth2", master: "ppp0",
		},
	} {
		for _, addr := range []string{"", "198.51.100.1"} {
			t.Run(tc.name+"/"+addr, func(t *testing.T) {
				t.Parallel()
				cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
				tc.setup(cfg)
				gw := Gateway{Name: "portgw", Enabled: true, Interface: tc.iface, Address: addr}
				cfg.Gateways = append(cfg.Gateways, gw)
				if master, ok := cfg.PortMaster(tc.iface); !ok || master != tc.master {
					t.Fatalf("PortMaster(%s) = %q, %v; want %q, true", tc.iface, master, ok, tc.master)
				}
				if v4, v6 := cfg.DefaultRouteFamilies(gw); v4 || v6 {
					t.Errorf("DefaultRouteFamilies on port = (%v, %v), want (false, false)", v4, v6)
				}
				err := cfg.Validate()
				if err == nil {
					t.Fatal("gateway on port validated, want error")
				}
				var verr *ValidationError
				if !errors.As(err, &verr) || len(verr.Issues) != 1 || verr.Issues[0].Path != "gateways[1].interface" || !strings.Contains(verr.Issues[0].Message, tc.master) {
					t.Errorf("errors = %v, want single gateways[1].interface naming %s", err, tc.master)
				}
			})
		}
	}
}

func TestZoneRefusesAndDropSilently(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		z    Zone
		want bool
	}{
		{Zone{Name: "lan"}, true},
		{Zone{Name: "guest", DropSilently: true}, false},
		{Zone{Name: "wan", External: true}, false},
		{Zone{Name: "wan", External: true, DropSilently: true}, false},
	} {
		if got := tc.z.Refuses(); got != tc.want {
			t.Errorf("%+v.Refuses() = %v, want %v", tc.z, got, tc.want)
		}
	}

	cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	cfg.Zones[0].DropSilently = true
	if !cfg.Zones[0].External {
		t.Fatal("Zones[0] is not external")
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("external zone with DropSilently failed Validate: %v", err)
	}

	// A stored configuration without dropSilently round-trips unchanged.
	cfg.Zones[0].DropSilently = false
	first, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(first), "dropSilently") {
		t.Fatalf("unexpected dropSilently in %s", first)
	}
	var loaded Config
	if err := json.Unmarshal(first, &loaded); err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(&loaded)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(first) {
		t.Errorf("round-trip changed stored config:\n got %s\nwant %s", again, first)
	}
}

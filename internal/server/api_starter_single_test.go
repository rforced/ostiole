package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

// seedStub answers for the link the starter asks about, and counts the asks.
type seedStub struct {
	in     model.Interface
	gws    []model.Gateway
	routed model.RoutedFamilies
	err    error
	asked  []string
	// wan and wanErr answer for the WAN of a starter with a lan, and
	// wanAsked collects the asks.
	wan      *model.WANSeed
	wanErr   error
	wanAsked []string
	// lan and lanErr answer for the LAN's shape, and lanAsked collects the
	// asks.
	lan      *model.LANSeed
	lanErr   error
	lanAsked []string
	// supporting are the lower links the single seed's link is made from.
	supporting []model.Interface
}

func (s *seedStub) seedWAN(name string) (*model.WANSeed, error) {
	s.wanAsked = append(s.wanAsked, name)
	return s.wan, s.wanErr
}

func (s *seedStub) seedLAN(name string) (*model.LANSeed, error) {
	s.lanAsked = append(s.lanAsked, name)
	return s.lan, s.lanErr
}

func (s *seedStub) seed(name string) (SingleSeed, error) {
	s.asked = append(s.asked, name)
	if s.err != nil {
		return SingleSeed{}, s.err
	}
	in := s.in
	return SingleSeed{Interface: &in, Supporting: s.supporting, Gateways: s.gws, Routed: s.routed}, nil
}

// staticLink is a link as a cloud server has it: a static IPv4 address with
// its gateway, and IPv6 by router advertisement.
func staticLink() *seedStub {
	return &seedStub{
		in: model.Interface{
			Name: "eth0", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.10/24"},
			IPv6: model.IPv6{Mode: model.AddrSLAAC, Token: "eui64"},
		},
		gws:    []model.Gateway{{Name: "gw_eth0_v4", Enabled: true, Interface: "eth0", Address: "192.0.2.1"}},
		routed: model.RoutedFamilies{IPv4: true},
	}
}

func starterServer(t *testing.T, stub *seedStub) *httptest.Server {
	t.Helper()
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, a := build(Deps{Engine: eng, Auth: as})
	a.seed, a.seedWAN, a.seedLAN = stub.seed, stub.seedWAN, stub.seedLAN
	srv := httptest.NewServer(h)
	jar, _ := cookiejar.New(nil)
	srv.Client().Jar = jar
	t.Cleanup(srv.Close)
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", setupBody(t, dir)); resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, raw)
	}
	return srv
}

func starterConfig(t *testing.T, srv *httptest.Server, req starterRequest) model.Config {
	t.Helper()
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/config/starter", req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("starter %+v: %d %s", req, resp.StatusCode, raw)
	}
	var cfg model.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("starter reply %s: %v", raw, err)
	}
	return cfg
}

func TestStarterSingleKeepsTheLinkAsItIs(t *testing.T) {
	t.Parallel()
	stub := staticLink()
	srv := starterServer(t, stub)
	cfg := starterConfig(t, srv, starterRequest{Hostname: "edge", WAN: "eth0", ManagementFromWAN: true, Services: true})

	if !slices.Equal(stub.asked, []string{"eth0"}) {
		t.Errorf("the seed was asked about %v, want eth0", stub.asked)
	}
	if len(cfg.Zones) != 1 || cfg.Zones[0].Name != "wan" || !cfg.Zones[0].External || !cfg.Zones[0].AntiLockout.Enabled || len(cfg.Zones[0].AntiLockout.Sources) != 0 {
		t.Errorf("zones = %+v, want one external wan with anti-lockout open to any address", cfg.Zones)
	}
	if len(cfg.Interfaces) != 1 {
		t.Fatalf("interfaces = %+v, want the one link", cfg.Interfaces)
	}
	in := cfg.Interfaces[0]
	if in.Name != "eth0" || in.Zone != "wan" || in.Description != "" || in.IPv4.Address != "192.0.2.10/24" || in.IPv6.Token != "eui64" || in.BlockPrivate {
		t.Errorf("interface = %+v, want the seed's, in wan, with private sources let through", in)
	}
	if !slices.Equal(cfg.Gateways, stub.gws) {
		t.Errorf("gateways = %+v, want the seed's %+v", cfg.Gateways, stub.gws)
	}
	if len(cfg.Rules) != 0 || cfg.Services.DHCP.Enabled || cfg.Services.DNS.Enabled {
		t.Errorf("rules %d, dhcp %v, dns %v: services is ignored without a lan", len(cfg.Rules), cfg.Services.DHCP.Enabled, cfg.Services.DNS.Enabled)
	}
	if !slices.Equal(cfg.System.DNSServers, []string{"9.9.9.9", "149.112.112.112"}) {
		t.Errorf("dnsServers = %v, want Quad9 over IPv4", cfg.System.DNSServers)
	}
	if cfg.Protection.SynFlood == nil {
		t.Error("no connection flood limit, so the management hold would not render")
	}
	if want := srv.Listener.Addr().(*net.TCPAddr).Port; int(cfg.System.Management.WebPort) != want || cfg.System.Hostname != "edge" {
		t.Errorf("webPort %d hostname %q, want the UI's own port %d and edge", cfg.System.Management.WebPort, cfg.System.Hostname, want)
	}
}

func TestStarterSingleOnAnIPv6OnlyLink(t *testing.T) {
	t.Parallel()
	stub := &seedStub{
		in: model.Interface{
			Name: "eth0", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrNone},
			IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:2::10/64"},
		},
		gws:    []model.Gateway{{Name: "gw_eth0_v6", Enabled: true, Interface: "eth0", Address: "2001:db8:2::1"}},
		routed: model.RoutedFamilies{IPv6: true},
	}
	cfg := starterConfig(t, starterServer(t, stub), starterRequest{WAN: "eth0", ManagementFromWAN: true})
	if !slices.Equal(cfg.System.DNSServers, []string{"2620:fe::fe", "2620:fe::9"}) {
		t.Errorf("dnsServers = %v, want Quad9 over IPv6", cfg.System.DNSServers)
	}
}

// The router's own lookups go out by a family the link has a default route
// in: an IPv4 address with no route beside a router-advertised IPv6 one
// cannot reach Quad9 over IPv4.
func TestStarterSingleSendsLookupsOutByTheRoutedFamily(t *testing.T) {
	t.Parallel()
	stub := staticLink()
	stub.gws = nil
	stub.routed = model.RoutedFamilies{IPv6: true}
	cfg := starterConfig(t, starterServer(t, stub), starterRequest{WAN: "eth0", ManagementFromWAN: true})
	if !slices.Equal(cfg.System.DNSServers, []string{"2620:fe::fe", "2620:fe::9"}) {
		t.Errorf("dnsServers = %v, want Quad9 over IPv6", cfg.System.DNSServers)
	}
	if len(cfg.Gateways) != 1 || cfg.Gateways[0].Address != "" {
		t.Errorf("gateways = %+v, want the one the router advertisement gives", cfg.Gateways)
	}
}

// A DHCP lease can come without a router. The seed saw no IPv4 default route
// then, whatever the mode learns, and the lookups go out by IPv6.
func TestStarterSingleFollowsTheRoutesTheSeedSawOverTheMode(t *testing.T) {
	t.Parallel()
	stub := &seedStub{
		in: model.Interface{
			Name: "eth0", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrDHCP},
			IPv6: model.IPv6{Mode: model.AddrSLAAC},
		},
		routed: model.RoutedFamilies{IPv6: true},
	}
	cfg := starterConfig(t, starterServer(t, stub), starterRequest{WAN: "eth0", ManagementFromWAN: true})
	if !slices.Equal(cfg.System.DNSServers, model.Quad9v6()) {
		t.Errorf("dnsServers = %v, want Quad9 over IPv6", cfg.System.DNSServers)
	}
}

// A static address the seed found no gateway for has none to be reached by,
// and the configuration that follows would not validate.
func TestStarterSingleRefusesAStaticLinkWithNoGateway(t *testing.T) {
	t.Parallel()
	stub := staticLink()
	stub.gws = nil
	stub.in.IPv6 = model.IPv6{Mode: model.AddrNone}
	resp, raw := do(t, starterServer(t, stub), http.MethodPost, "/api/v1/config/starter", starterRequest{WAN: "eth0", ManagementFromWAN: true})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "eth0 has a static address and no gateway") {
		t.Errorf("%d %s, want 400 naming the link and the missing gateway", resp.StatusCode, raw)
	}
}

func TestStarterSingleTakesTheCallersListsAndServers(t *testing.T) {
	t.Parallel()
	cfg := starterConfig(t, starterServer(t, staticLink()), starterRequest{
		WAN: "eth0", ManagementFromWAN: true,
		DNSServers:        []string{"192.0.2.53"},
		ManagementSources: []string{"203.0.113.7", "2001:db8:ffff::/48"},
	})
	if !slices.Equal(cfg.System.DNSServers, []string{"192.0.2.53"}) {
		t.Errorf("dnsServers = %v", cfg.System.DNSServers)
	}
	if got := cfg.Zones[0].AntiLockout; !got.Enabled || !slices.Equal(got.Sources, []string{"203.0.113.7", "2001:db8:ffff::/48"}) {
		t.Errorf("anti-lockout = %+v, want the list as given", got)
	}
}

func TestStarterSingleRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		req  starterRequest
		seed error
		want int
		text string
	}{
		{"no wan", starterRequest{ManagementFromWAN: true}, nil, http.StatusBadRequest, "wan is required"},
		{"management from the wan off", starterRequest{WAN: "eth0"}, nil, http.StatusBadRequest, "managementFromWan"},
		{"a lan address without a lan", starterRequest{WAN: "eth0", ManagementFromWAN: true, LANAddress: "192.0.2.1/24"}, nil, http.StatusBadRequest, "lanAddress"},
		{"a link with no global address", starterRequest{WAN: "eth0", ManagementFromWAN: true}, &install.UnseededError{Reason: "eth0 carries no global address"}, http.StatusBadRequest, "eth0 carries no global address"},
		{"a link with no default route", starterRequest{WAN: "eth0", ManagementFromWAN: true}, &install.RefusedError{Reason: "eth0 has no default route"}, http.StatusBadRequest, "eth0 has no default route"},
		{"a link that is not there", starterRequest{WAN: "eth9", ManagementFromWAN: true}, &install.UnseededError{Reason: "no interface named eth9"}, http.StatusBadRequest, "eth9"},
		{"a kernel read failure", starterRequest{WAN: "eth0", ManagementFromWAN: true}, errors.New("list links: permission denied"), http.StatusInternalServerError, "list links"},
		{"an everywhere source", starterRequest{WAN: "eth0", ManagementFromWAN: true, ManagementSources: []string{"0.0.0.0/0"}}, nil, http.StatusUnprocessableEntity, "antiLockout"},
		{"a mapped source", starterRequest{WAN: "eth0", ManagementFromWAN: true, ManagementSources: []string{"::ffff:198.51.100.7"}}, nil, http.StatusUnprocessableEntity, "antiLockout"},
		{"a resolver that is no address", starterRequest{WAN: "eth0", ManagementFromWAN: true, DNSServers: []string{"resolver.example.com"}}, nil, http.StatusUnprocessableEntity, "dnsServers"},
		{"servers with a lan", starterRequest{LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0", DNSServers: []string{"192.0.2.53"}}, nil, http.StatusBadRequest, "dnsServers"},
		{"sources with a lan", starterRequest{LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0", ManagementSources: []string{"203.0.113.7"}}, nil, http.StatusBadRequest, "managementSources"},
		{"a lan without its address", starterRequest{LAN: "eth1", WAN: "eth0"}, nil, http.StatusBadRequest, "lanAddress"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stub := staticLink()
			stub.err = tc.seed
			resp, raw := do(t, starterServer(t, stub), http.MethodPost, "/api/v1/config/starter", tc.req)
			if resp.StatusCode != tc.want || !strings.Contains(string(raw), tc.text) {
				t.Errorf("%d %s, want %d naming %q", resp.StatusCode, raw, tc.want, tc.text)
			}
		})
	}
}

// A router with a lan whose WAN the seed does not describe starts it on DHCP,
// never asks the single-link seed, and holds the management ports to the
// flood limit only with management from the WAN.
func TestStarterWithALanStartsAnUnseededWANOnDHCP(t *testing.T) {
	t.Parallel()
	stub := staticLink()
	srv := starterServer(t, stub)
	closed := starterConfig(t, srv, starterRequest{LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	open := starterConfig(t, srv, starterRequest{LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0", ManagementFromWAN: true})
	if len(stub.asked) != 0 {
		t.Errorf("the single-link seed was asked about %v for a router with a lan", stub.asked)
	}
	for name, cfg := range map[string]model.Config{"closed": closed, "open": open} {
		if len(cfg.Zones) != 2 || len(cfg.Interfaces) != 2 || cfg.Interfaces[1].IPv4.Mode != model.AddrDHCP {
			t.Errorf("%s: zones %d interfaces %+v, want lan and wan as the starter makes them", name, len(cfg.Zones), cfg.Interfaces)
		}
	}
	if closed.Protection.SynFlood != nil || open.Protection.SynFlood == nil {
		t.Errorf("flood limit: closed %v, open %v, want none and one", closed.Protection.SynFlood, open.Protection.SynFlood)
	}
}

func TestSeedSingleNeedsADefaultRoute(t *testing.T) {
	t.Parallel()
	addressed := func(v4, v6 model.AddrMode) *model.Interface {
		return &model.Interface{Name: "eth0", Enabled: true, IPv4: model.IPv4{Mode: v4}, IPv6: model.IPv6{Mode: v6}}
	}
	// The seed says in which families the link has a default route, from its
	// one reading of the routes.
	seeding := func(in *model.Interface, found model.RoutedFamilies) func(string) (install.SeededLink, error) {
		return func(string) (install.SeededLink, error) {
			return install.SeededLink{Interface: in, Routed: found}, nil
		}
	}
	v4, v6, both := model.RoutedFamilies{IPv4: true}, model.RoutedFamilies{IPv6: true}, model.RoutedFamilies{IPv4: true, IPv6: true}
	for _, tc := range []struct {
		name   string
		in     *model.Interface
		found  model.RoutedFamilies
		ok     bool
		routed model.RoutedFamilies
		text   string
	}{
		{"an IPv4 default route", addressed(model.AddrDHCP, model.AddrSLAAC), v4, true, v4, ""},
		{"an IPv6 default route", addressed(model.AddrDHCP, model.AddrSLAAC), v6, true, v6, ""},
		{"both", addressed(model.AddrDHCP, model.AddrSLAAC), both, true, both, ""},
		{"no default route", addressed(model.AddrDHCP, model.AddrSLAAC), model.RoutedFamilies{}, false, model.RoutedFamilies{}, "has no default route"},
		{"a route in the one family the link is addressed in", addressed(model.AddrStatic, model.AddrNone), v4, true, v4, ""},
		// A link-local router advertisement route beside a static IPv4 address
		// that has none: the seed ignores link-local IPv6.
		{"a route only in the family the link has no address in", addressed(model.AddrStatic, model.AddrNone), v6, false, model.RoutedFamilies{}, "only in an address family it has no address in"},
		{"the same the other way round", addressed(model.AddrNone, model.AddrSLAAC), v4, false, model.RoutedFamilies{}, "only in an address family it has no address in"},
		{"a route in one of two families the link is addressed in", addressed(model.AddrStatic, model.AddrSLAAC), v6, true, v6, ""},
		{"a route in a family the link has no address in beside one it has", addressed(model.AddrStatic, model.AddrNone), both, true, v4, ""},
		// A lease that came with no router is not a way out.
		{"an IPv6 route and a DHCP lease with no router", addressed(model.AddrDHCP, model.AddrSLAAC), v6, true, v6, ""},
	} {
		got, err := seedSingle("eth0", seeding(tc.in, tc.found))
		if tc.ok != (err == nil) || (err != nil && (!strings.Contains(err.Error(), "eth0") || !strings.Contains(err.Error(), tc.text))) || (err == nil && got.Interface != tc.in) {
			t.Errorf("%s: %v, want ok=%v and an error that names the link and says %q", tc.name, err, tc.ok, tc.text)
		}
		if err != nil {
			var refused *install.RefusedError
			if !errors.As(err, &refused) {
				t.Errorf("%s: error %T, want *install.RefusedError", tc.name, err)
			}
		}
		if got.Routed != tc.routed {
			t.Errorf("%s: routed %+v, want %+v", tc.name, got.Routed, tc.routed)
		}
	}
	want := errors.New("no interface named eth9")
	failing := func(string) (install.SeededLink, error) { return install.SeededLink{}, want }
	if _, err := seedSingle("eth9", failing); !errors.Is(err, want) {
		t.Errorf("seed error = %v, want it passed on", err)
	}
}

func TestStarterWithALanKeepsAStaticWAN(t *testing.T) {
	t.Parallel()
	link := staticLink()
	stub := &seedStub{wan: &model.WANSeed{Interface: link.in, Gateways: link.gws, Routed: link.routed}}
	cfg := starterConfig(t, starterServer(t, stub), starterRequest{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	if !slices.Equal(stub.wanAsked, []string{"eth0"}) || len(stub.asked) != 0 {
		t.Errorf("the WAN seed was asked about %v and the single seed about %v, want eth0 and none", stub.wanAsked, stub.asked)
	}
	if len(cfg.Interfaces) != 2 {
		t.Fatalf("interfaces = %+v", cfg.Interfaces)
	}
	if wan := cfg.Interfaces[1]; wan.IPv4.Mode != model.AddrStatic || wan.IPv4.Address != "192.0.2.10/24" || wan.IPv6.Mode != model.AddrSLAAC {
		t.Errorf("wan = %+v, want the address it has now and SLAAC", wan)
	}
	if len(cfg.Gateways) != 1 || cfg.Gateways[0].Address != "192.0.2.1" {
		t.Errorf("gateways = %+v", cfg.Gateways)
	}

	refused := &seedStub{wanErr: &install.RefusedError{Reason: "eth0 has a static IPv4 address and a default route with no gateway"}}
	resp, raw := do(t, starterServer(t, refused), http.MethodPost, "/api/v1/config/starter", starterRequest{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "no gateway") {
		t.Errorf("a WAN the seed cannot keep: %d %s, want 400 naming it", resp.StatusCode, raw)
	}

	readErr := &seedStub{wanErr: errors.New("list links: netlink failed")}
	resp, raw = do(t, starterServer(t, readErr), http.MethodPost, "/api/v1/config/starter", starterRequest{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(string(raw), "list links") {
		t.Errorf("a WAN netlink read failure: %d %s, want 500", resp.StatusCode, raw)
	}

	none := &seedStub{}
	starterConfig(t, starterServer(t, none), starterRequest{LAN: "eth1", LANAddress: "192.168.1.1/24"})
	if len(none.wanAsked) != 0 {
		t.Errorf("a starter without a WAN read %v", none.wanAsked)
	}
}

// A WAN the seed does not describe, or a plain link with no address, starts
// on DHCP and SLAAC; a VLAN, bridge or bond keeps its shape even with no
// address; any other refusal stands.
func TestSeedWAN(t *testing.T) {
	t.Parallel()
	unseeded := func(string) (install.SeededLink, error) {
		return install.SeededLink{}, fmt.Errorf("reading eth0: %w", &install.UnseededError{Reason: "eth0 is a tun link"})
	}
	if got, err := seedWAN("eth0", unseeded); got != nil || err != nil {
		t.Errorf("an unseeded link = %+v, %v; want nil, nil", got, err)
	}
	none := model.Interface{Name: "eth0", IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}}
	plain := func(string) (install.SeededLink, error) { return install.SeededLink{Interface: &none}, nil }
	if got, err := seedWAN("eth0", plain); got != nil || err != nil {
		t.Errorf("a plain link with no address = %+v, %v; want nil, nil", got, err)
	}
	vlan := none
	vlan.Name, vlan.VLAN = "bond0.10", &model.VLAN{Parent: "bond0", ID: 10}
	bond0 := model.Interface{Name: "bond0", Bond: &model.Bond{Members: []string{"eth0"}, Mode: model.BondLACP}}
	shaped := func(string) (install.SeededLink, error) {
		return install.SeededLink{Interface: &vlan, Supporting: []model.Interface{bond0}}, nil
	}
	if got, err := seedWAN("bond0.10", shaped); err != nil || got == nil || got.Interface.VLAN == nil || len(got.Supporting) != 1 {
		t.Errorf("a VLAN with no address = %+v, %v; want it seeded with bond0 under it", got, err)
	}
	refused := func(string) (install.SeededLink, error) {
		return install.SeededLink{}, &install.RefusedError{Reason: "no gateway"}
	}
	var refusedErr *install.RefusedError
	if _, err := seedWAN("eth0", refused); !errors.As(err, &refusedErr) {
		t.Errorf("a refusal = %v, want *install.RefusedError", err)
	}
	readErr := errors.New("list links: netlink failed")
	failing := func(string) (install.SeededLink, error) { return install.SeededLink{}, readErr }
	if _, err := seedWAN("eth0", failing); !errors.Is(err, readErr) || errors.As(err, &refusedErr) {
		t.Errorf("a read failure = %v, want it unwrapped", err)
	}
}

// A LAN that is a VLAN, bridge or bond keeps its shape; a plain link, or one
// the seed does not describe, needs none; a shape the model cannot say stands.
func TestSeedLAN(t *testing.T) {
	t.Parallel()
	br0 := &model.Interface{Name: "br0", Bridge: &model.Bridge{Members: []string{"eth1"}}}
	readErr := errors.New("list links: netlink failed")
	for _, c := range []struct {
		name    string
		in      *model.Interface
		err     error
		want    bool
		refused bool
		read    bool
	}{
		{"a bridge", br0, nil, true, false, false},
		{"a plain link", &model.Interface{Name: "eth1", MTU: 9000}, nil, false, false, false},
		{"a link the seed skips", nil, &install.UnseededError{Reason: "docker0 is a bridge with no host ports"}, false, false, false},
		{"a shape it cannot say", nil, &install.RefusedError{Reason: "br0 has VLAN filtering on"}, false, true, false},
		{"a kernel read failure", nil, readErr, false, false, true},
	} {
		got, err := seedLAN("x", func(string) (*model.Interface, []model.Interface, error) { return c.in, nil, c.err })
		var refusedErr *install.RefusedError
		if (got != nil) != c.want || errors.As(err, &refusedErr) != c.refused || errors.Is(err, readErr) != c.read || (!c.refused && !c.read && err != nil) {
			t.Errorf("%s: %+v, %v", c.name, got, err)
		}
	}
}

// A LAN or WAN that is a VLAN, bridge or bond is built as one, with the lower
// links under it, and a LAN whose shape the seed refuses is a bad request.
func TestStarterWithALanKeepsVirtualLinks(t *testing.T) {
	t.Parallel()
	none := func(in model.Interface) model.Interface {
		in.Enabled, in.IPv4, in.IPv6 = true, model.IPv4{Mode: model.AddrNone}, model.IPv6{Mode: model.AddrNone}
		return in
	}
	br0 := none(model.Interface{Name: "br0", Bridge: &model.Bridge{Members: []string{"eth1"}}, MACAddress: "02:00:5e:00:53:01"})
	bond0 := none(model.Interface{Name: "bond0", Bond: &model.Bond{Members: []string{"eth2"}, Mode: model.BondActiveBackup}})
	stub := &seedStub{
		lan: &model.LANSeed{Interface: br0},
		wan: &model.WANSeed{Interface: none(model.Interface{Name: "bond0.10", VLAN: &model.VLAN{Parent: "bond0", ID: 10}}),
			Supporting: []model.Interface{bond0}},
	}
	cfg := starterConfig(t, starterServer(t, stub), starterRequest{LAN: "br0", LANAddress: "192.168.1.1/24", WAN: "bond0.10", Services: true})
	if !slices.Equal(stub.lanAsked, []string{"br0"}) {
		t.Errorf("the LAN seed was asked about %v, want br0", stub.lanAsked)
	}
	var names []string
	for _, in := range cfg.Interfaces {
		names = append(names, in.Name)
	}
	if !slices.Equal(names, []string{"br0", "bond0.10", "bond0"}) {
		t.Fatalf("interfaces = %v", names)
	}
	if lan := cfg.Interfaces[0]; lan.Bridge == nil || lan.MACAddress != br0.MACAddress || lan.IPv4.Address != "192.168.1.1/24" {
		t.Errorf("lan = %+v, want the bridge with the LAN address", lan)
	}
	if wan := cfg.Interfaces[1]; wan.VLAN == nil || wan.IPv4.Mode != model.AddrDHCP || wan.Zone != "wan" {
		t.Errorf("wan = %+v, want the VLAN on DHCP", wan)
	}
	if _, err := nft.Render(&cfg); err != nil {
		t.Errorf("the ruleset of a starter with a link under its WAN: %v", err)
	}

	refused := &seedStub{lanErr: &install.RefusedError{Reason: "br0 has VLAN filtering on"}}
	resp, raw := do(t, starterServer(t, refused), http.MethodPost, "/api/v1/config/starter", starterRequest{LAN: "br0", LANAddress: "192.168.1.1/24"})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "VLAN filtering") {
		t.Errorf("a LAN the seed cannot keep: %d %s, want 400 naming it", resp.StatusCode, raw)
	}

	readErr := &seedStub{lanErr: errors.New("list links: netlink failed")}
	resp, raw = do(t, starterServer(t, readErr), http.MethodPost, "/api/v1/config/starter", starterRequest{LAN: "br0", LANAddress: "192.168.1.1/24"})
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(string(raw), "list links") {
		t.Errorf("a LAN netlink read failure: %d %s, want 500", resp.StatusCode, raw)
	}
}

// A single interface made of lower virtual links brings them along.
func TestStarterSingleKeepsTheLinksUnderTheInterface(t *testing.T) {
	t.Parallel()
	stub := staticLink()
	stub.in.Name, stub.in.VLAN = "bond0.10", &model.VLAN{Parent: "bond0", ID: 10}
	stub.gws[0].Interface, stub.gws[0].Name = "bond0.10", "gw_bond0_10_v4"
	stub.supporting = []model.Interface{{Name: "bond0", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone},
		Bond: &model.Bond{Members: []string{"eth0"}, Mode: model.BondActiveBackup}}}
	cfg := starterConfig(t, starterServer(t, stub), starterRequest{WAN: "bond0.10", ManagementFromWAN: true})
	if len(cfg.Interfaces) != 2 || cfg.Interfaces[0].Name != "bond0.10" || cfg.Interfaces[1].Name != "bond0" || cfg.Interfaces[1].Zone != "" {
		t.Errorf("interfaces = %+v, want bond0.10 then bond0 with no zone", cfg.Interfaces)
	}
	if _, err := nft.Render(&cfg); err != nil {
		t.Errorf("render: %v", err)
	}
}

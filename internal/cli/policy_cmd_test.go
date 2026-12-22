package cli

import (
	"log/slog"
	"net"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
	"ostiole/internal/policy"
)

// `ostiole policy --clear` removes both Ostiole's current ip rules and
// anything left from the older 21000/22000 bands, while leaving Tailscale's
// 5210-5270 rules untouched.
func TestPolicyClearRemovesOstioleRulesAndLeavesTailscales(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	netnstest.Dummy(t, "wan0", "203.0.113.2/24")
	cfg := &model.Config{
		Version:  model.SchemaVersion,
		Gateways: []model.Gateway{{Name: "primary", Enabled: true, Interface: "wan0", Address: "203.0.113.1"}},
	}
	hops := map[string]policy.Hop{
		"primary": {Gateway: "primary", Address: "203.0.113.1", Interface: "wan0", Online: true, OnlineV4: true},
	}
	if err := policy.NewInstaller(slog.New(slog.DiscardHandler)).Sync(policy.Plan(cfg, hops)); err != nil {
		t.Fatalf("sync: %v", err)
	}

	// Seed an older Ostiole rule and Tailscale's own rules.
	old := netlink.NewRule()
	old.Family, old.Priority, old.Mark, old.Mask, old.Table = unix.AF_INET, 22002, 0x10000, model.PolicyMarkMask, 2201
	ts := netlink.NewRule()
	ts.Family, ts.Priority, ts.Table = unix.AF_INET, 5270, 52
	for _, r := range []netlink.Rule{old, ts} {
		if err := netlink.AddRule(r); err != nil {
			t.Fatalf("seed %+v: %v", r, err)
		}
	}

	cmd := newPolicyCmd(&globals{})
	cmd.SetArgs([]string{"--clear"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("policy --clear: %v", err)
	}

	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.Rules(fam)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if r.Priority == policy.TailnetPriority || r.Priority == policy.MainPriority ||
				(r.Priority >= policy.TranslatePriorityBase && r.Priority < policy.MainPriority) ||
				(r.Priority >= 21000 && r.Priority < 22600) {
				t.Errorf("family %d: policy --clear left rule %+v", fam, r)
			}
		}
		if fam == unix.AF_INET && !slices.Contains(rules, ts) {
			t.Errorf("policy --clear disturbed Tailscale rule %+v", ts)
		}
	}
}

func TestPolicyHopsAndNextHopIncludeLearnedIPv6(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	wan0 := netnstest.Dummy(t, "wan0", "192.0.2.2/24", "2001:db8:1::2/64")
	wan1 := netnstest.Dummy(t, "wan1", "2001:db8:2::2/64")
	wan2 := netnstest.Dummy(t, "wan2", "198.51.100.2/24", "2001:db8:3::2/64")
	for _, r := range []netlink.Route{
		{LinkIndex: wan0.Index, Gw: net.ParseIP("192.0.2.1"), Priority: 10, Protocol: unix.RTPROT_DHCP},
		{LinkIndex: wan0.Index, Gw: net.ParseIP("fe80::1"), Priority: 10, Protocol: unix.RTPROT_RA},
		{LinkIndex: wan1.Index, Gw: net.ParseIP("fe80::2"), Priority: 20, Protocol: unix.RTPROT_RA},
		{LinkIndex: wan2.Index, Gw: net.ParseIP("198.51.100.1"), Priority: 30, Protocol: unix.RTPROT_DHCP},
		{LinkIndex: wan2.Index, Gw: net.ParseIP("fe80::3"), Priority: 30, Protocol: unix.RTPROT_RA},
	} {
		if err := netlink.AddRoute(r); err != nil {
			t.Fatalf("add default route %+v: %v", r, err)
		}
	}

	cfg := &model.Config{
		Version: model.SchemaVersion,
		Interfaces: []model.Interface{
			{Name: "wan0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrSLAAC}},
			{Name: "wan1", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrSLAAC}},
			{Name: "wan2", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrDHCP}, IPv6: model.IPv6{Mode: model.AddrNone}},
			{Name: "wan3", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:4::2/64"}},
		},
		Gateways: []model.Gateway{
			{Name: "dual", Enabled: true, Interface: "wan0", Priority: 0},
			{Name: "v6only", Enabled: true, Interface: "wan1", Priority: 1},
			{Name: "v4only", Enabled: true, Interface: "wan2", Priority: 2},
			{Name: "static6", Enabled: true, Interface: "wan3", Address: "2001:db8:4::1", Priority: 3},
		},
	}

	hops := policyHops(t.Context(), cfg)
	if h := hops["dual"]; h.Address != "192.0.2.1" || h.Address6 != "fe80::1" {
		t.Fatalf("dual hop = %+v, want 192.0.2.1 and fe80::1", h)
	}
	if h := hops["v6only"]; h.Address != "" || h.Address6 != "fe80::2" {
		t.Fatalf("v6only hop = %+v, want fe80::2 alone", h)
	}
	if h := hops["v4only"]; h.Address != "198.51.100.1" || h.Address6 != "" {
		t.Fatalf("v4only hop = %+v, want 198.51.100.1 alone (IPv6 unserved)", h)
	}
	if h := hops["static6"]; h.Address != "2001:db8:4::1" || h.Address6 != "" || h.OnlineV4 || !h.OnlineV6 {
		t.Fatalf("static6 hop = %+v, want typed IPv6 in Address with OnlineV6", h)
	}

	byName := map[string]policy.Target{}
	for _, pt := range policy.Plan(cfg, hops) {
		byName[pt.Name] = pt
	}
	if got, want := policyNextHop(byName["dual"]), "192.0.2.1 dev wan0, fe80::1 dev wan0"; got != want {
		t.Errorf("dual policyNextHop = %q, want %q", got, want)
	}
	if got, want := policyNextHop(byName["v6only"]), "fe80::2 dev wan1"; got != want {
		t.Errorf("v6only policyNextHop = %q, want %q", got, want)
	}
	if got, want := policyNextHop(byName["v4only"]), "198.51.100.1 dev wan2"; got != want {
		t.Errorf("v4only policyNextHop = %q, want %q", got, want)
	}
	if got, want := policyNextHop(byName["static6"]), "2001:db8:4::1 dev wan3"; got != want {
		t.Errorf("static6 policyNextHop = %q, want %q", got, want)
	}
}

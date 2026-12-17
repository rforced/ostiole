package network

import (
	"strings"
	"testing"
)

// The kernel refuses a default route through a gateway outside the network
// of the interface's address unless it is marked on-link, which a provider's
// /32 or /128 with a gateway next to it needs. A link-local IPv6 gateway is
// always on the link.
func TestRenderMarksAGatewayOutsideItsNetworkOnLink(t *testing.T) {
	t.Parallel()
	files, err := (&Networkd{}).Render(loadConfig(t, "testdata/onlink-gateway.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		iface   string
		onLink  int
		in      []string
		missing []string
	}{
		// The interface's own gateway moves into a [Route] section.
		// A static route through the same gateway carries it too.
		{"eth0", 2, []string{"\n[Route]\nGateway=203.0.113.1\nGatewayOnLink=yes\n", "Destination=198.18.64.0/24\nGateway=203.0.113.1\nGatewayOnLink=yes\n"}, nil},
		// A gateway entry carries the line; the IPv6 one beside it does not.
		{"eth1", 1, []string{"Gateway=198.51.100.1\nMetric=10\nGatewayOnLink=yes\n", "Gateway=fe80::1\nMetric=10\n"}, nil},
		// On the network, or a link-local IPv6 gateway: written as before.
		{"eth2", 0, []string{"\nGateway=192.0.2.1\nGateway=fe80::1\n", "Gateway=fe80::2\n"}, nil},
		{"eth3", 0, []string{"Gateway=198.18.0.1\nMetric=10\n", "Destination=198.18.65.0/24\nGateway=198.18.0.7\n"}, nil},
		// An IPv6 gateway outside the /128 or the /64, as its own or an entry.
		{"eth5", 1, []string{"\n[Route]\nGateway=2001:db8:5::1\nGatewayOnLink=yes\n"}, []string{"\nGateway=2001:db8:5::1\n\n"}},
		{"eth7", 0, []string{"\nGateway=2001:db8:8::1\n"}, nil},
		{"eth6", 1, []string{"Destination=::/0\nGateway=2001:db8:7::1\nMetric=10\nGatewayOnLink=yes\n"}, nil},
	} {
		unit := files["00-ostiole-"+c.iface+".network"]
		if got := strings.Count(unit, "GatewayOnLink=yes"); got != c.onLink {
			t.Errorf("%s: %d on-link routes, want %d:\n%s", c.iface, got, c.onLink, unit)
		}
		for _, s := range c.in {
			if !strings.Contains(unit, s) {
				t.Errorf("%s: no %q in\n%s", c.iface, s, unit)
			}
		}
		for _, s := range c.missing {
			if strings.Contains(unit, s) {
				t.Errorf("%s: unexpected %q in\n%s", c.iface, s, unit)
			}
		}
	}
	for _, iface := range []string{"eth0", "eth5"} {
		if unit := files["00-ostiole-"+iface+".network"]; strings.Contains(strings.SplitN(unit, "[Route]", 2)[0], "Gateway=") {
			t.Errorf("%s keeps its gateway under [Network]:\n%s", iface, unit)
		}
	}
}

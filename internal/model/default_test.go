package model

import (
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

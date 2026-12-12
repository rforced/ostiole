package pseudo

import (
	"fmt"
	"net/netip"

	"ostiole/internal/model"
)

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// fixture is a small router with invented names and documentation ranges. A
// Description holds free text that must never be sent.
func fixture() (*model.Config, []Device) {
	cfg := &model.Config{
		Version: model.SchemaVersion,
		System:  model.System{Hostname: "router"},
		Zones: []model.Zone{
			{Name: "lan", Description: "Hearth of Anna", AntiLockout: model.AntiLockout{Enabled: true}},
			{Name: "guest", Description: "Friends of Anna"},
			{Name: "wan", External: true},
			{Name: "wifi", Description: "Radio net"},
		},
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "203.0.113.10/28"},
				IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:ffff::2/64"}},
			{Name: "eth1", Zone: "lan", Enabled: true, MACAddress: "00:00:5e:00:53:f0",
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.1.1/24"},
				IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}},
			{Name: "eth1.20", Zone: "guest", Enabled: true, VLAN: &model.VLAN{Parent: "eth1", ID: 20},
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.20.1/24"}},
			{Name: "wg0", Zone: "lan", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"},
				WireGuard: &model.WireGuard{Peers: []model.WireGuardPeer{
					{Name: "anna-phone", Enabled: true, AllowedIPs: []string{"198.51.100.2/32"}, Endpoint: "vpn.example.com:51820"},
				}}},
			{Name: "ovpn0", Zone: "lan", Enabled: true, OpenVPN: &model.OpenVPN{
				Remotes: []model.OpenVPNRemote{{Host: "vpn2.example.com", Port: 1194}}}},
			{Name: "eth2", Zone: "lan", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.40.1/23"}},
			{Name: "wlan0", Zone: "wifi", Enabled: true,
				Wireless: &model.WirelessNetwork{SSID: "Casa Atlas"},
				IPv4:     model.IPv4{Mode: model.AddrStatic, Address: "192.168.30.1/24"}},
		},
		Aliases: []model.Alias{
			{Name: "printers", Type: model.AliasHosts, Description: "Anna's inkjets",
				Entries: []string{"192.168.1.12", "192.168.30.0/24", "198.51.100.7", "192.168.30.10-192.168.30.20"}},
			{Name: "webports", Type: model.AliasPorts, Entries: []string{"80", "443", "8000-8100"}},
			{Name: "blocklist", Type: model.AliasHosts, Entries: []string{"https://lists.example.org/bad.txt", "203.0.113.77", "2001:db8:dead::/48"}},
			{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"de", "fr"}},
		},
		Schedules: []model.Schedule{{Name: "evenings", Description: "after supper", Days: []string{"monday", "friday"}, Start: "18:00", End: "22:00"}},
		Gateways:  []model.Gateway{{Name: "primary-uplink", Enabled: true, Interface: "eth0", Address: "203.0.113.1"}},
		Routes:    []model.StaticRoute{{ID: "to-branch", Destination: "192.0.2.0/24", Gateway: "192.168.1.250", Enabled: true}},
		Rules: []model.Rule{
			{ID: "allow-lan", Description: "Allow LAN to any", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolAny},
			{ID: "nas-web", Description: "Anna's box", Enabled: true, Zone: "guest", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
				Source:      model.Endpoint{Addresses: []string{"192.168.20.0/24"}},
				Destination: model.Endpoint{Addresses: []string{"192.168.1.10"}, Ports: []string{"443"}}, Schedule: "evenings"},
			{ID: "wifi-print", Enabled: true, Zone: "wifi", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
				Destination: model.Endpoint{Alias: "printers", PortAlias: "webports"}, Gateway: "primary-uplink"},
			{ID: "guest-out", Enabled: false, Zone: "guest", DestZone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolUDP,
				Destination: model.Endpoint{Addresses: []string{"203.0.113.0/28", "2001:db8:abcd::5"}, NotAddresses: true}},
		},
		NAT: model.NAT{
			Outbound: model.OutboundNAT{Mode: model.OutboundHybrid, Rules: []model.OutboundRule{
				{ID: "onat-lan", Enabled: true, Zone: "wan", Source: []string{"192.168.1.0/24"}, Address: "203.0.113.11"}}},
			PortForwards: []model.PortForward{
				{ID: "fwd-nas", Description: "Anna's box out", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP,
					Ports: []string{"443"}, Target: "192.168.1.10", TargetPort: "8443"}},
		},
		Services: model.Services{
			DHCP: model.DHCPService{
				Enabled: true,
				Servers: []model.DHCPServer{{Interface: "eth1", Enabled: true, RangeStart: "192.168.1.100", RangeEnd: "192.168.1.199",
					Domain: "lan.example.org", Gateway: "192.168.1.1", DNS: []string{"192.168.1.1"}}},
				StaticLeases: []model.StaticLease{
					{MAC: "00:00:5e:00:53:01", IP: "192.168.1.10", IPv6: "::10", Hostname: "nas", Description: "Anna's tin of secrets"},
					{MAC: "00:00:5e:00:53:02", IP: "192.168.1.11", Description: "the sealed thermostat closet"},
					{MAC: "00:00:5e:00:53:03", IP: "192.168.1.12", IPv6: "2001:db8:1::12", Hostname: "inkjet-printer"},
				},
			},
			DNS: model.DNSServer{
				Enabled: true, Domain: "lan",
				Upstreams: []string{"198.51.100.9", "dns.upstream.test"},
				HostOverrides: []model.HostOverride{
					{Hostname: "files", Domain: "lan.example.org", IP: "192.168.1.20", Aliases: []string{"cloudbox"}, Description: "the files"},
				},
				DomainOverrides: []model.DomainOverride{{Domain: "corp.example.net", Servers: []string{"192.168.1.53"}}},
			},
			NTP:   model.NTP{Servers: []model.NTPServer{{Host: "ntp.upstream.test"}}},
			DDNS:  model.DDNS{Records: []model.DDNSRecord{{ID: "ddns1", Name: "home.example.org", Interface: "eth0"}}},
			Proxy: model.Proxy{Sites: []model.ProxySite{{ID: "site1", Hosts: []string{"cloud.example.org"}}}},
		},
		Certificates:  []model.Certificate{{ID: "cert1", Names: []string{"cloud.example.org", "*.shared.example.info"}}},
		Notifications: model.Notifications{Email: model.NotifyEmail{From: "Anna Quill <anna.quill@notify.example.com>"}},
		Backup:        model.Backup{Remote: model.RemoteBackup{Endpoint: "https://s3.example.com"}},
	}
	devs := []Device{
		{Name: "atlas-nas", Addrs: addrs("192.168.1.10"), MAC: "00:00:5e:00:53:01", Source: Lease},
		{Name: "kids-tablet", Addrs: addrs("192.168.1.50"), MAC: "00:00:5e:00:53:06", Source: Lease},
		{Name: "DESKTOP-9QX4", Addrs: addrs("192.168.1.51", "2001:db8:1::51"), MAC: "00:00:5e:00:53:07", Source: Lease},
		{Name: "wifi", Addrs: addrs("192.168.1.52"), MAC: "00:00:5e:00:53:08", Source: Lease},
		{Name: "duid-ll-box", Addrs: addrs("192.168.1.60"), DUID: "00:03:00:01:00:00:5e:00:53:04", Source: Lease},
		{Name: "duid-llt-box", Addrs: addrs("192.168.1.61"), DUID: "00:01:00:01:2b:6c:7d:8e:00:00:5e:00:53:05", Source: Lease},
		{Name: "atlas-nas", Addrs: addrs("192.168.20.77"), MAC: "00:00:5e:00:53:20", Source: Lease},
	}
	for i := range 500 {
		devs = append(devs, Device{
			Name:   fmt.Sprintf("bulk-%04d", i+1),
			Addrs:  addrs(fmt.Sprintf("192.168.%d.%d", 40+i/250, 2+i%250)),
			MAC:    fmt.Sprintf("00:00:5e:01:%02x:%02x", i/256, i%256),
			Source: Lease,
		})
	}
	return cfg, devs
}

package pseudo

import (
	"fmt"
	"net/netip"

	"ostiole/internal/model"
)

// overQuestions are ordinary questions a home asks. On the default config
// none of their words may be withheld; on the home config only the words of a
// name the home holds.
var overQuestions = []string{
	"allow the guest wifi to reach the printer on 631",
	"block iot from the internet",
	"forward 443 to the nas",
	"allow dns from guest to the router",
	"block guest from reaching lan",
	"allow ssh from lan to the router",
	"allow streaming devices to reach the internet on 443",
	"open port 8080 to the nas from wan",
	"block the iphone after 22:00",
	"allow anna-phone to reach the nas on port 445",
	"block the living room tv from the internet",
	"let the chromecast reach the iot network",
	"block google dns for guests",
	"block amazon devices from the lan",
	"allow home assistant to reach iot",
	"allow the macbook air to reach the printer",
	"block the guest network from the main network",
	"allow ping from lan to the iot devices",
	"block all traffic from guest to iot except dns",
	"let my phone reach the nas on 445",
	"allow the pro to reach the switch",
	"block this ip 192.0.2.5",
	"allow lan to reach the plex server on 32400",
	"block the echo from the internet",
	"allow the kids tablet only in the evening",
	"show me the rules for guest",
	"block xbox live ports",
	"allow mdns between lan and iot",
	"allow the doorbell to reach the internet",
	"block the room",
	"block traffic from russia and china",
	"block gaming monday to friday after 21:00",
	"block tiktok and youtube for the kids",
	"block all VPNs",
	"block email from the iot network",
	"don't let the kids reach youtube",
	"the guests can't reach the printer, allow it",
	"block the MAC 00:00:5e:00:53:01",
	"allow the printer to reach the internet only on 443 and 80",
	"block outbound smtp from the lan except the mail server",
	"limit the guests to web browsing",
	"allow wireguard on udp 51820 from the wan",
	"drop all incoming traffic on the wan except ssh",
	"block netflix on weekdays until 6pm",
	"isn't the iot zone blocked from the lan already?",
	"let's open 25565 for minecraft",
	"redirect all dns queries to the router",
	"block ipv6 for the guest network",
	"allow gaming 18:00-22:00 on weekdays",
	"block ads and trackers",
	"block inbound traffic from tor exit nodes",
	"stop the thermostat talking to the cloud",
	"block the kids' ipads",
	"block the baby monitor",
	"allow teams and zoom calls",
	"rate limit bittorrent",
	"block the fridge",
	"block youtube.com",
	"allow github.com",
	"block reddit.com",
	"block paypal.com",
	"block outbound traffic to netflix.com for the kids",
}

func starterConfig() *model.Config {
	return model.Starter(model.StarterOptions{Hostname: "router", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", Services: true})
}

// homeConfig is a plain home: zones lan, guest and iot, three static hosts,
// one alias and twenty leases with the names devices give themselves.
func homeConfig() (*model.Config, []Device) {
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway", LAN: "enp1s0", LANAddress: "192.168.1.1/24", WAN: "enp2s0", Services: true})
	cfg.Zones = append(cfg.Zones, model.Zone{Name: "guest"}, model.Zone{Name: "iot"})
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{Name: "enp1s0.20", Zone: "guest", Enabled: true, VLAN: &model.VLAN{Parent: "enp1s0", ID: 20},
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.20.1/24"}},
		model.Interface{Name: "enp1s0.30", Zone: "iot", Enabled: true, VLAN: &model.VLAN{Parent: "enp1s0", ID: 30},
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.30.1/24"}},
	)
	cfg.Services.DHCP.StaticLeases = []model.StaticLease{
		{MAC: "00:00:5e:00:53:01", IP: "192.168.1.10", Hostname: "nas"},
		{MAC: "00:00:5e:00:53:02", IP: "192.168.30.10", Hostname: "living-room-tv"},
		{MAC: "00:00:5e:00:53:03", IP: "192.168.1.12", Hostname: "printer"},
	}
	cfg.Aliases = []model.Alias{
		{Name: "streaming", Type: model.AliasHosts, Entries: []string{"192.168.30.10"}},
		{Name: "webports", Type: model.AliasPorts, Entries: []string{"80", "443"}},
	}
	var devs []Device
	for i, n := range []string{"anna-phone", "Johns-MacBook-Pro", "Galaxy-S23", "HP-LaserJet-Pro", "Google-Home-Mini", "Chromecast",
		"Living-Room", "HomePod", "DESKTOP-7Q2K", "ESP_3A4B5C", "Echo-Show", "Ring-Doorbell", "Nintendo-Switch",
		"PS5", "Roku-Ultra", "amazon-5a3b", "Brother-MFC", "homeassistant", "Pixel-7", "Kitchen-Echo"} {
		devs = append(devs, Device{Name: n, Addrs: []netip.Addr{netip.MustParseAddr(fmt.Sprintf("192.168.1.%d", 100+i))},
			MAC: fmt.Sprintf("00:00:5e:00:54:%02x", i), Source: Lease, Iface: "enp1s0"})
	}
	return cfg, devs
}

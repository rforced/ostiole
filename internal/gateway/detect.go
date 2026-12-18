package gateway

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"sort"

	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
)

// Detected is a default route the kernel already has. Most routers get one
// from DHCP before anyone configures anything, and it is the one carrying
// the traffic, so it belongs on the gateways page whether or not Ostiole
// put it there.
type Detected struct {
	// Address is the next hop.
	Address   string `json:"address"`
	Interface string `json:"interface"`
	Family    string `json:"family"`
	// Metric is the route's metric, which is how the kernel chooses
	// between several.
	Metric int `json:"metric"`
	// Protocol says where the route came from: dhcp, ra, static, boot, kernel.
	Protocol string `json:"protocol"`
	// Configured names the gateway in the configuration that covers this
	// route, empty when nothing does. Disabled names a gateway that would
	// cover it if it were on.
	Configured string `json:"configured,omitempty"`
	Disabled   string `json:"disabled,omitempty"`
	// Demoted is a route the monitor moved below every other because its
	// gateway stopped answering. Metric is still the kernel's.
	Demoted bool `json:"demoted,omitempty"`
}

// Detect lists the default routes the kernel has, marking the ones a
// configured gateway already covers so the UI can offer the rest.
func Detect(cfg *model.Config) ([]Detected, error) {
	links, err := netlink.Links()
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	names := map[int]string{}
	for _, l := range links {
		names[l.Index] = l.Name
	}

	out := []Detected{}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		routes, err := netlink.Routes(family, netlink.RouteFilter{})
		if err != nil {
			continue
		}
		for i := range routes {
			route := routes[i]
			if !isUnicastDefault(route) {
				continue
			}
			iface := names[route.LinkIndex]
			if iface == "" && route.LinkIndex > 0 {
				if l, err := net.InterfaceByIndex(route.LinkIndex); err == nil {
					iface = l.Name
				}
			}
			if iface == "" && route.Gw == nil {
				continue
			}
			addr := ""
			if route.Gw != nil {
				addr = route.Gw.String()
			}
			d := Detected{
				Address:   addr,
				Interface: iface,
				Family:    "IPv4",
				Metric:    route.Priority,
				Protocol:  routeProtocol(route.Protocol),
				Demoted:   route.Priority >= DemoteMetric,
			}
			if family == unix.AF_INET6 {
				d.Family = "IPv6"
			}
			d.Configured, d.Disabled = coveredBy(cfg, d)
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Metric != out[j].Metric {
			return out[i].Metric < out[j].Metric
		}
		return out[i].Interface < out[j].Interface
	})
	return out, nil
}

// coveredBy finds the enabled gateway that owns a detected route: one on
// the same interface, with either the same address or none of its own
// (which means "whatever the network gives us" in each family it learns a
// route in); failing that, a disabled one that would.
func coveredBy(cfg *model.Config, d Detected) (enabled, disabled string) {
	if cfg == nil {
		return "", ""
	}
	family := cmp.Or(d.Family, familyOf(d.Address))
	for _, g := range cfg.Gateways {
		g.Address = model.FormatIP(g.Address)
		if g.Interface != d.Interface || (g.Address != "" && g.Address != d.Address) {
			continue
		}
		v4, v6 := cfg.DefaultRouteFamilies(g)
		if (family != FamilyIPv4 || !v4) && (family != FamilyIPv6 || !v6) {
			continue
		}
		if g.Enabled {
			return g.Name, ""
		}
		if disabled == "" {
			disabled = g.Name
		}
	}
	return "", disabled
}

// routeProtocol names where a route came from, in the words people use
// rather than the kernel's numbers.
func routeProtocol(p netlink.Protocol) string {
	return p.String()
}

// Suggest turns a detected route into the gateway it would become, so the
// UI can offer to adopt it with one click. Priorities follow the metric
// order of what is already configured.
func Suggest(cfg *model.Config, d Detected) model.Gateway {
	priority := 0
	if cfg != nil {
		priority = min(len(cfg.Gateways), 255)
	}
	g := model.Gateway{
		Name:      suggestName(cfg, d.Interface),
		Enabled:   true,
		Interface: d.Interface,
		Priority:  priority,
	}
	// A route from DHCP, a router advertisement, or a PPPoE session will
	// change, and a device-only route has no next hop to pin.
	if !dynamic(cfg, d) {
		g.Address = d.Address
	}
	return g
}

// SuggestAll builds the suggested gateway for each uncovered, adoptable
// detected route (nil where none is offered). Multiple followable routes on
// the same interface that cannot share one gateway get distinct names and
// priorities in order; a dynamic pair that one gateway covers shares it.
func SuggestAll(cfg *model.Config, detected []Detected) []*model.Gateway {
	out := make([]*model.Gateway, len(detected))
	if cfg == nil {
		return out
	}
	planned := *cfg
	planned.Gateways = slices.Clone(cfg.Gateways)
	for i, d := range detected {
		if d.Configured != "" || d.Disabled != "" || !Adoptable(cfg, d) {
			continue
		}
		if enabled, disabled := coveredBy(cfg, d); enabled != "" || disabled != "" {
			continue
		}
		if name, _ := coveredBy(&planned, d); name != "" {
			if existing, ok := planned.Gateway(name); ok {
				g := *existing
				out[i] = &g
				continue
			}
		}
		g := Suggest(&planned, d)
		out[i] = &g
		if Followable(cfg, d) {
			planned.Gateways = append(planned.Gateways, g)
		}
	}
	return out
}

// Followable reports whether the gateway Suggest makes of d would carry d:
// its interface is configured, on, not a tunnel, Tailscale, or a port of a
// bridge, bond, or PPPoE session, and a dynamic route, adopted without its
// address, is in a family the interface learns routes in.
func Followable(cfg *model.Config, d Detected) bool {
	if !Adoptable(cfg, d) {
		return false
	}
	if in, _ := cfg.Interface(d.Interface); !in.Enabled {
		return false
	}
	if _, enslaved := cfg.PortMaster(d.Interface); enslaved {
		return false
	}
	if !dynamic(cfg, d) {
		return true
	}
	v4, v6 := cfg.DefaultRouteFamilies(model.Gateway{Interface: d.Interface})
	family := cmp.Or(d.Family, familyOf(d.Address))
	return family == FamilyIPv4 && v4 || family == FamilyIPv6 && v6
}

// Adoptable reports whether a detected route on d's interface could ever be
// adopted as an ordinary gateway. Tunnels and Tailscale take tunnel or exit
// node gateways instead; whether a remaining interface would follow d under
// a draft is Followable's and the UI's to work out.
func Adoptable(cfg *model.Config, d Detected) bool {
	if cfg == nil {
		return false
	}
	in, ok := cfg.Interface(d.Interface)
	return ok && !in.Tunnel() && in.Tailscale == nil
}

func dynamic(cfg *model.Config, d Detected) bool {
	if d.Protocol == "dhcp" || d.Protocol == "ra" || d.Address == "" {
		return true
	}
	if d.Protocol == "boot" && cfg != nil {
		if in, ok := cfg.Interface(d.Interface); ok && in.PPPoE != nil {
			return true
		}
	}
	return false
}

// suggestName picks a name that is free among gateways and gateway groups,
// based on the interface.
func suggestName(cfg *model.Config, iface string) string {
	base := model.GatewayNameFor(iface)
	if !gatewayNameTaken(cfg, base) {
		return base
	}
	for i := 2; ; i++ {
		name := fmt.Sprintf("%s%d", base, i)
		if !gatewayNameTaken(cfg, name) {
			return name
		}
	}
}

func gatewayNameTaken(cfg *model.Config, name string) bool {
	if cfg == nil {
		return false
	}
	if _, taken := cfg.Gateway(name); taken {
		return true
	}
	_, taken := cfg.GatewayGroup(name)
	return taken
}

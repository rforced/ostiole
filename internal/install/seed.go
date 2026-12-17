package install

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"ostiole/internal/model"
	"ostiole/internal/network"
)

// A router is handed to systemd-networkd at install time, before anybody
// has configured anything, so the configuration networkd is given is read
// off the router itself: whatever addresses it has now, it keeps. An
// address the kernel marks permanent was put there by a file and becomes
// a static address; one without that flag came from a lease or a router
// advertisement and becomes DHCP or SLAAC, so the switch renews it rather
// than pinning somebody else's lease.

// seedSkip are the link kinds a handover has no business rendering:
// whatever made them keeps their addresses, and networkd would strip
// what it found. A tun device is a daemon's, such as Tailscale's or
// OpenVPN's. Everything else is fair game, including the veth devices a
// container has instead of an interface.
var seedSkip = map[string]bool{"loopback": true, "wireguard": true, "ppp": true, "tun": true}

// SeedNetwork builds a configuration from the router's live addressing,
// one interface per link that carries a global address. It is never
// stored: it exists to be rendered into networkd units so the first apply
// replaces it. It is an error when a link has a static address and a default
// route with no gateway.
func SeedNetwork() (*model.Config, error) {
	links, err := network.Discover()
	if err != nil {
		return nil, err
	}
	v4gw, v6gw, err := network.DefaultRoutes()
	if err != nil {
		return nil, err
	}
	return seedConfig(links, v4gw, v6gw)
}

func seedConfig(links []network.Link, v4gw, v6gw map[string]netip.Addr) (*model.Config, error) {
	cfg := model.Starter(model.StarterOptions{})
	for _, l := range links {
		if seedSkipped(l) != "" {
			continue
		}
		in, gws, err := seedRouted(l, v4gw, v6gw)
		if err != nil {
			return nil, err
		}
		if in == nil {
			continue
		}
		cfg.Interfaces = append(cfg.Interfaces, *in)
		cfg.Gateways = append(cfg.Gateways, gws...)
	}
	if len(cfg.Interfaces) == 0 {
		return nil, errors.New("no interface on this router carries a global address")
	}
	return cfg, nil
}

// seedSkipped says why a link is left out of a seed, or is "" when it is
// seeded.
func seedSkipped(l network.Link) string {
	switch {
	case l.Master != "":
		return "a port of " + l.Master + ", which carries the addresses"
	case seedSkip[l.Kind]:
		return "a " + l.Kind + " link, which keeps its own addresses"
	}
	return ""
}

// UnseededError is SeedInterface's refusal of a link it does not describe:
// one that does not exist, is a kind a seed skips, or carries no global
// address.
type UnseededError struct{ Reason string }

// Error names the link and why it was not seeded.
func (e *UnseededError) Error() string { return e.Reason }

// SeedInterface describes one link by its live addresses, in the form
// SeedNetwork gives each interface, with the gateways its default routes
// make, and says in which families it has a default route, from the same
// reading of the routes. It is an error when the link does not exist, is one
// SeedNetwork skips, carries no global address, or has a static address and a
// default route with no gateway.
func SeedInterface(name string) (*model.Interface, []model.Gateway, model.RoutedFamilies, error) {
	links, err := network.Discover()
	if err != nil {
		return nil, nil, model.RoutedFamilies{}, err
	}
	v4gw, v6gw, err := network.DefaultRoutes()
	if err != nil {
		return nil, nil, model.RoutedFamilies{}, err
	}
	return seedLink(links, v4gw, v6gw, name)
}

func seedLink(links []network.Link, v4gw, v6gw map[string]netip.Addr, name string) (*model.Interface, []model.Gateway, model.RoutedFamilies, error) {
	for _, l := range links {
		if l.Name != name {
			continue
		}
		if why := seedSkipped(l); why != "" {
			return nil, nil, model.RoutedFamilies{}, &UnseededError{fmt.Sprintf("%s is %s", name, why)}
		}
		in, gws, err := seedRouted(l, v4gw, v6gw)
		if err != nil {
			return nil, nil, model.RoutedFamilies{}, err
		}
		if in == nil {
			return nil, nil, model.RoutedFamilies{}, &UnseededError{name + " carries no global address"}
		}
		// A default route with no gateway is on-link and has a key with the
		// zero Addr, which seedInterface turns into no gateway.
		_, routed4 := v4gw[name]
		_, routed6 := v6gw[name]
		return in, gws, model.RoutedFamilies{IPv4: routed4, IPv6: routed6}, nil
	}
	return nil, nil, model.RoutedFamilies{}, &UnseededError{"no interface named " + name}
}

// seedRouted is seedInterface with the routes of the router, and refuses a
// link the seed cannot give its default route back. A static address takes
// its default route from a gateway, and the model has no default route
// through a device alone, so a configuration seeded from a link whose default
// route names no gateway would lose that route when networkd takes over.
func seedRouted(l network.Link, v4gw, v6gw map[string]netip.Addr) (*model.Interface, []model.Gateway, error) {
	in, gws := seedInterface(l, v4gw[l.Name], v6gw[l.Name])
	if in == nil {
		return nil, nil, nil
	}
	for _, f := range []struct {
		family string
		mode   model.AddrMode
		routes map[string]netip.Addr
	}{
		{"IPv4", in.IPv4.Mode, v4gw},
		{"IPv6", in.IPv6.Mode, v6gw},
	} {
		if gw, routed := f.routes[l.Name]; routed && !gw.IsValid() && f.mode == model.AddrStatic {
			return nil, nil, fmt.Errorf("%s has a static %s address and a default route with no gateway, which a seeded configuration cannot keep", l.Name, f.family)
		}
	}
	return in, gws, nil
}

// seedInterface describes one link the way it is addressed now, with a
// gateway for each family that has a default route and a static address
// to hang it on. It returns nil for a link with no global address.
func seedInterface(l network.Link, gw4, gw6 netip.Addr) (*model.Interface, []model.Gateway) {
	dynamic := map[string]bool{}
	for _, a := range l.DynamicAddresses {
		dynamic[a] = true
	}
	transient := map[string]bool{}
	for _, a := range l.TransientAddresses {
		transient[a] = true
	}
	// static6 are the IPv6 addresses a file put there. live6 are the ones a
	// router advertisement did and are still in use, and slaac64 those of
	// them that could be kept by a token. A dynamic address that is deprecated
	// or failed DAD is left over: it neither makes the interface SLAAC nor
	// counts against a static address beside it.
	var v4, static6, live6, slaac64, leftover6 []string
	anyDynamic4 := false
	for _, a := range l.Addresses {
		p, err := netip.ParsePrefix(a)
		if err != nil || !p.Addr().IsGlobalUnicast() {
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, a)
			anyDynamic4 = anyDynamic4 || dynamic[a]
		} else {
			switch {
			case !dynamic[a]:
				static6 = append(static6, a)
			case transient[a]:
				leftover6 = append(leftover6, a)
			default:
				live6 = append(live6, a)
				if p.Bits() == 64 {
					slaac64 = append(slaac64, a)
				}
			}
		}
	}
	if len(v4) == 0 && len(static6) == 0 && len(live6) == 0 && len(leftover6) == 0 {
		return nil, nil
	}
	in := &model.Interface{
		Name:        l.Name,
		Description: "Seeded from this router's addresses at install",
		Enabled:     true,
		IPv4:        model.IPv4{Mode: model.AddrNone},
		IPv6:        model.IPv6{Mode: model.AddrNone},
	}
	// A link with an MTU of its own keeps it: networkd would otherwise put
	// it back to the driver's default on the first reconfigure.
	if l.MTU != 0 && l.MTU != 1500 {
		in.MTU = l.MTU
	}
	var gws []model.Gateway
	switch {
	case anyDynamic4:
		in.IPv4.Mode = model.AddrDHCP
	case len(v4) > 0:
		in.IPv4.Mode, in.IPv4.Address = model.AddrStatic, routedAddress(v4, gw4)
		if gw4.IsValid() {
			gws = append(gws, model.Gateway{
				Name: gatewayName(l.Name, "v4"), Enabled: true, Interface: l.Name, Address: gw4.String(),
			})
		}
	}
	switch {
	case len(live6) > 0:
		in.IPv6.Mode = model.AddrSLAAC
		// networkd completes an advertised prefix with a suffix of its own
		// choosing unless told which one the host has now, and a handover
		// that changes the address is one the revert check refuses.
		in.IPv6.Token = sharedToken(slaac64, l.MAC)
	case len(static6) > 0:
		in.IPv6.Mode, in.IPv6.Address = model.AddrStatic, routedAddress6(static6, gw6)
		if gw6.IsValid() {
			gws = append(gws, model.Gateway{
				Name: gatewayName(l.Name, "v6"), Enabled: true, Interface: l.Name, Address: gw6.String(),
			})
		}
	case len(leftover6) > 0:
		in.IPv6.Mode = model.AddrSLAAC
	}
	return in, gws
}

// routedAddress is the address of a static interface the default gateway
// is reached through. With none, as on a /32 whose gateway is on-link, the
// first stands.
func routedAddress(addrs []string, gw netip.Addr) string {
	if gw.IsValid() {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a); err == nil && p.Contains(gw) {
				return a
			}
		}
	}
	return addrs[0]
}

// routedAddress6 is routedAddress for IPv6, whose gateway is often link-local
// and so inside no address's prefix. Then a global address stands before a
// unique-local one, which routes nowhere beyond the site.
func routedAddress6(addrs []string, gw netip.Addr) string {
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a); err == nil && gw.IsValid() && p.Contains(gw) {
			return a
		}
	}
	ula := netip.MustParsePrefix("fc00::/7")
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a); err == nil && !ula.Contains(p.Addr()) {
			return a
		}
	}
	return addrs[0]
}

// sharedToken is the token the addresses agree on: the one suffix they all
// carry, as with a global and a unique-local address of one host. It is
// empty when they differ or there are none.
func sharedToken(addrs []string, mac string) string {
	token := ""
	for i, a := range addrs {
		t := suffixToken(a, mac)
		if t == "" || (i > 0 && t != token) {
			return ""
		}
		token = t
	}
	return token
}

// suffixToken is the token that keeps the host part of a SLAAC address:
// "eui64" when it is the modified EUI-64 of the hardware address, else the
// suffix as a literal. It is empty for an address with an all-zero suffix.
func suffixToken(addr, mac string) string {
	p, err := netip.ParsePrefix(addr)
	if err != nil {
		return ""
	}
	b := p.Addr().As16()
	if hw, err := net.ParseMAC(mac); err == nil && len(hw) == 6 {
		eui := [8]byte{hw[0] ^ 0x02, hw[1], hw[2], 0xff, 0xfe, hw[3], hw[4], hw[5]}
		if [8]byte(b[8:]) == eui {
			return "eui64"
		}
	}
	var suffix [16]byte
	copy(suffix[8:], b[8:])
	if suffix == [16]byte{} {
		return ""
	}
	return netip.AddrFrom16(suffix).String()
}

// gatewayName turns an interface name into one a configuration accepts:
// lower-case letters, digits and underscores, starting with a letter.
func gatewayName(iface, suffix string) string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		}
		return '_'
	}, iface)
	return "gw_" + clean + "_" + suffix
}

package install

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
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
// OpenVPN's, and an overlay tunnel is a container network's.
var seedSkip = map[string]bool{
	"loopback": true, "wireguard": true, "ppp": true, "tun": true, "ovpn": true,
	"vxlan": true, "geneve": true, "gretap": true, "ip6gretap": true,
}

// daemonPortKinds are the bridge ports a hypervisor, container runtime or
// overlay network adds and removes as its guests and peers come and go.
// The kernel reports a tap device as a tun.
var daemonPortKinds = map[string]bool{
	"veth": true, "tun": true, "tap": true, "vxlan": true, "geneve": true, "gretap": true, "ip6gretap": true,
}

// plainKinds, vlanParentKinds, bridgePortKinds and bondPortKinds are the
// kinds a seed can make again on their own, under a VLAN, in a bridge and in
// a bond: a link networkd finds, or one the seed writes a .netdev for. Any
// other kind, a team or a macvlan, would be gone after a reboot and the link
// on it with it. A dummy stands in for a card where there is none, and a veth
// for a container's interface.
var (
	plainKinds      = map[string]bool{"ethernet": true, "dummy": true, "veth": true}
	vlanParentKinds = map[string]bool{"ethernet": true, "dummy": true, "veth": true, "vlan": true, "bridge": true, "bond": true}
	bridgePortKinds = map[string]bool{"ethernet": true, "dummy": true, "vlan": true, "bond": true}
	bondPortKinds   = map[string]bool{"ethernet": true, "dummy": true, "vlan": true}
)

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
	byName := linksByName(links)
	cfg := model.Starter(model.StarterOptions{})
	var roots []network.Link
	for _, l := range links {
		if seedSkipped(l, byName, links) != "" {
			continue
		}
		in, gws, err := seedRouted(l, v4gw, v6gw)
		if err != nil {
			return nil, err
		}
		if in == nil {
			continue
		}
		if err := seedShape(l, in, byName, links); err != nil {
			return nil, err
		}
		roots = append(roots, l)
		cfg.Interfaces = append(cfg.Interfaces, *in)
		cfg.Gateways = append(cfg.Gateways, gws...)
	}
	if len(cfg.Interfaces) == 0 {
		return nil, refused("no interface on this router carries a global address")
	}
	seeded := map[string]bool{}
	for _, in := range cfg.Interfaces {
		seeded[in.Name] = true
	}
	for _, l := range roots {
		more, err := collectSupporting(l, byName, links, seeded, map[string]bool{l.Name: true})
		if err != nil {
			return nil, err
		}
		cfg.Interfaces = append(cfg.Interfaces, more...)
	}
	return cfg, nil
}

func linksByName(links []network.Link) map[string]network.Link {
	byName := make(map[string]network.Link, len(links))
	for _, l := range links {
		byName[l.Name] = l
	}
	return byName
}

// seedSkipped says why a link is left out of a seed, or is "" when it is
// seeded.
func seedSkipped(l network.Link, byName map[string]network.Link, links []network.Link) string {
	switch {
	case l.Master != "":
		return "a port of " + l.Master + ", which carries the addresses"
	case seedSkip[l.Kind]:
		return "a " + l.Kind + " link, which keeps its own addresses"
	case l.Wireless:
		return "a radio, which Ostiole attaches through its wireless networks"
	case l.Kind == "bridge" && len(bridgeHostPorts(l.Name, links)) == 0:
		return "a bridge with no host ports, which a container or VM runtime keeps"
	case l.Kind == "vlan":
		return skippedAncestor(l, byName, links)
	}
	return ""
}

// skippedAncestor says why a VLAN stacked on a link a seed leaves alone is
// left alone too: its unit would claim the daemon's link as its parent.
func skippedAncestor(l network.Link, byName map[string]network.Link, links []network.Link) string {
	seen := map[string]bool{l.Name: true}
	for name := l.Parent; !seen[name]; {
		seen[name] = true
		parent, ok := byName[name]
		switch {
		case !ok:
			return "a VLAN on a link outside this network namespace"
		case seedSkip[parent.Kind]:
			return "a VLAN on " + name + ", a " + parent.Kind + " link, which keeps its own addresses"
		case parent.Kind == "bridge" && len(bridgeHostPorts(name, links)) == 0:
			return "a VLAN on " + name + ", a bridge with no host ports, which a container or VM runtime keeps"
		case parent.Master != "" && daemonPortKinds[parent.Kind]:
			return "a VLAN on " + name + ", a port of " + parent.Master + " that a container or VM runtime keeps"
		case parent.Wireless:
			return "a VLAN on " + name + ", a radio, which Ostiole attaches through its wireless networks"
		case parent.Kind != "vlan":
			return ""
		}
		name = parent.Parent
	}
	return ""
}

// bridgeHostPorts are a bridge's ports that belong to the host: neither a
// guest's link nor a radio, which Ostiole attaches through its own wireless
// networks.
func bridgeHostPorts(bridge string, links []network.Link) []network.Link {
	var ports []network.Link
	for _, l := range links {
		if l.Master == bridge && !daemonPortKinds[l.Kind] && !l.Wireless {
			ports = append(ports, l)
		}
	}
	return ports
}

// seedShape gives a VLAN, bridge or bond the shape networkd needs to make
// it again, and refuses one whose shape the model cannot say: networkd would
// make something else after a reboot, and a box that comes back without its
// uplink is one nobody can reach.
func seedShape(l network.Link, in *model.Interface, byName map[string]network.Link, links []network.Link) error {
	switch l.Kind {
	case "vlan":
		parent, ok := byName[l.Parent]
		switch {
		case !ok:
			return refused("%s is a VLAN on a link outside this network namespace", l.Name)
		case stackedOnItself(l, byName):
			return refused("%s is a VLAN stacked on itself", l.Name)
		case seedSkip[parent.Kind]:
			return refused("%s is a VLAN on %s, a %s link Ostiole does not manage", l.Name, l.Parent, parent.Kind)
		case parent.Wireless:
			return refused("%s is a VLAN on %s, a radio, which Ostiole attaches through its wireless networks", l.Name, l.Parent)
		case !vlanParentKinds[parent.Kind]:
			return refused("%s is a VLAN on %s, a %s link, which Ostiole cannot make again after a reboot", l.Name, l.Parent, parent.Kind)
		case parent.Kind == "bridge" && len(bridgeHostPorts(parent.Name, links)) == 0:
			return refused("%s is a VLAN on %s, a bridge with no host ports", l.Name, l.Parent)
		case l.VLANID < 1 || l.VLANID > 4094:
			return refused("%s has VLAN id %d, outside 1 to 4094", l.Name, l.VLANID)
		case l.VLANProtocol == "802.1ad":
			return refused("%s is an 802.1ad VLAN, which Ostiole cannot seed: it makes 802.1Q VLANs only", l.Name)
		case parent.Master != "":
			return refused("%s is a VLAN on %s, a port of %s, which Ostiole does not take over", l.Name, l.Parent, parent.Master)
		}
		in.VLAN = &model.VLAN{Parent: l.Parent, ID: uint16(l.VLANID)}
	case "bridge":
		if l.BridgeVLANFiltering {
			return refused("%s has VLAN filtering on, which Ostiole cannot seed without the bridge's per-port VLANs", l.Name)
		}
		ports := bridgeHostPorts(l.Name, links)
		if len(ports) == 0 {
			return refused("%s is a bridge with no host ports", l.Name)
		}
		names, err := portNames(l.Name, ports, bridgePortKinds)
		if err != nil {
			return err
		}
		in.Bridge = &model.Bridge{Members: names}
		in.MACAddress = pinnedMAC(l.MAC)
	case "bond":
		var ports []network.Link
		for _, p := range links {
			if p.Master != l.Name {
				continue
			}
			if p.Wireless {
				return refused("%s is a port of %s, and a wireless link cannot be one", p.Name, l.Name)
			}
			ports = append(ports, p)
		}
		if len(ports) == 0 {
			return refused("%s is a bond with no ports", l.Name)
		}
		names, err := portNames(l.Name, ports, bondPortKinds)
		if err != nil {
			return err
		}
		switch {
		case l.BondMode == "":
			return refused("%s: its bond mode could not be read from the kernel", l.Name)
		case !slices.Contains(model.BondModes, model.BondMode(l.BondMode)):
			return refused("%s has bond mode %s, which Ostiole does not offer", l.Name, l.BondMode)
		case l.BondMIIMonitorMS < 0 || l.BondMIIMonitorMS > 10000:
			return refused("%s checks its ports every %d ms, outside 0 to 10000", l.Name, l.BondMIIMonitorMS)
		}
		in.Bond = &model.Bond{Members: names, Mode: model.BondMode(l.BondMode), MIIMonitorMS: l.BondMIIMonitorMS}
		in.MACAddress = pinnedMAC(l.MAC)
	default:
		if !plainKinds[l.Kind] {
			return refused("%s is a %s link, which Ostiole cannot make again after a reboot", l.Name, l.Kind)
		}
	}
	return nil
}

// portNames names a bridge's or bond's ports, refusing one of a kind it
// cannot hold or make again.
func portNames(master string, ports []network.Link, kinds map[string]bool) ([]string, error) {
	names := make([]string, 0, len(ports))
	for _, p := range ports {
		if !kinds[p.Kind] {
			return nil, refused("%s, a port of %s, is a link of kind %s, which Ostiole cannot keep there", p.Name, master, p.Kind)
		}
		names = append(names, p.Name)
	}
	return names, nil
}

// stackedOnItself reports whether a VLAN's parents lead back to it.
func stackedOnItself(l network.Link, byName map[string]network.Link) bool {
	seen := map[string]bool{}
	for cur := l; cur.Kind == "vlan"; {
		if seen[cur.Name] {
			return true
		}
		seen[cur.Name] = true
		next, ok := byName[cur.Parent]
		if !ok {
			return false
		}
		cur = next
	}
	return false
}

// pinnedMAC is the hardware address a bridge or bond keeps, so networkd does
// not choose another when it makes the link again and the leases and SLAAC
// addresses it had stay its own. It is empty for one validation would refuse.
func pinnedMAC(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 || hw[0]&1 == 1 || slices.Max(hw) == 0 {
		return ""
	}
	return hw.String()
}

// collectSupporting describes the virtual links under one a seed keeps: a
// VLAN's parent, a bridge's or bond's ports. networkd makes only the devices
// it has a unit for, so a bond under a bridge or a VLAN in one needs an
// interface of its own, unaddressed. A physical link needs none: networkd
// writes it a unit as a port or a VLAN's parent. done holds the links
// already described; path holds the ones on the way down, to stop a loop.
func collectSupporting(root network.Link, byName map[string]network.Link, links []network.Link, done, path map[string]bool) ([]model.Interface, error) {
	var lower []string
	switch root.Kind {
	case "vlan":
		lower = []string{root.Parent}
	case "bridge":
		for _, p := range bridgeHostPorts(root.Name, links) {
			lower = append(lower, p.Name)
		}
	case "bond":
		for _, p := range links {
			if p.Master == root.Name {
				lower = append(lower, p.Name)
			}
		}
	}
	var out []model.Interface
	for _, name := range lower {
		l, ok := byName[name]
		if !ok || (l.Kind != "vlan" && l.Kind != "bridge" && l.Kind != "bond") {
			continue
		}
		if path[name] {
			return nil, refused("%s is stacked on itself", name)
		}
		if done[name] {
			continue
		}
		in := model.Interface{
			Name:    name,
			Enabled: true,
			IPv4:    model.IPv4{Mode: model.AddrNone},
			IPv6:    model.IPv6{Mode: model.AddrNone},
		}
		if l.MTU != 0 && l.MTU != 1500 {
			in.MTU = l.MTU
		}
		if err := seedShape(l, &in, byName, links); err != nil {
			return nil, err
		}
		done[name] = true
		out = append(out, in)
		path[name] = true
		more, err := collectSupporting(l, byName, links, done, path)
		delete(path, name)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return out, nil
}

// UnseededError is a seed's refusal of a link it does not describe: one
// that does not exist, is a kind a seed skips, or carries no global address
// where one is required.
type UnseededError struct{ Reason string }

// Error names the link and why it was not seeded.
func (e *UnseededError) Error() string { return e.Reason }

// RefusedError is a seed's refusal of a link whose shape or addressing
// cannot be kept in a configuration.
type RefusedError struct{ Reason string }

// Error names the link and why it was refused.
func (e *RefusedError) Error() string { return e.Reason }

func refused(format string, args ...any) error {
	return &RefusedError{Reason: fmt.Sprintf(format, args...)}
}

// SeededLink is one live link as a model.Interface, with the lower virtual
// links networkd needs to make it, the gateways its default routes make, and
// the families it has a default route in.
type SeededLink struct {
	Interface  *model.Interface
	Supporting []model.Interface
	Gateways   []model.Gateway
	Routed     model.RoutedFamilies
}

// SeedLink describes one link by its live addresses and shape, in the form
// SeedNetwork gives each interface. It is an error when the link does not
// exist, is one SeedNetwork skips, has a shape the model cannot say, or has
// a static address and a default route with no gateway; and, when
// requireAddress is set, when it carries no global address. Without one it
// is unaddressed.
func SeedLink(name string, requireAddress bool) (SeededLink, error) {
	links, err := network.Discover()
	if err != nil {
		return SeededLink{}, err
	}
	v4gw, v6gw, err := network.DefaultRoutes()
	if err != nil {
		return SeededLink{}, err
	}
	return seedLink(links, v4gw, v6gw, name, requireAddress)
}

// SeedLinkShape describes one link's shape alone: what it is stacked on or
// made of, its hardware address and its MTU, with the lower virtual links
// networkd needs to make it. Its addresses and routes are not read.
func SeedLinkShape(name string) (*model.Interface, []model.Interface, error) {
	links, err := network.Discover()
	if err != nil {
		return nil, nil, err
	}
	return seedLinkShape(links, name)
}

func seedLink(links []network.Link, v4gw, v6gw map[string]netip.Addr, name string, requireAddress bool) (SeededLink, error) {
	l, byName, err := seedTarget(links, name)
	if err != nil {
		return SeededLink{}, err
	}
	in, gws, err := seedRouted(l, v4gw, v6gw)
	if err != nil {
		return SeededLink{}, err
	}
	if in == nil {
		if requireAddress {
			return SeededLink{}, &UnseededError{name + " carries no global address"}
		}
		in = unaddressed(l)
	}
	supporting, err := shaped(l, in, byName, links)
	if err != nil {
		return SeededLink{}, err
	}
	// A default route with no gateway is on-link and has a key with the
	// zero Addr, which seedInterface turns into no gateway.
	_, routed4 := v4gw[name]
	_, routed6 := v6gw[name]
	return SeededLink{Interface: in, Supporting: supporting, Gateways: gws, Routed: model.RoutedFamilies{IPv4: routed4, IPv6: routed6}}, nil
}

func seedLinkShape(links []network.Link, name string) (*model.Interface, []model.Interface, error) {
	l, byName, err := seedTarget(links, name)
	if err != nil {
		return nil, nil, err
	}
	in := unaddressed(l)
	supporting, err := shaped(l, in, byName, links)
	if err != nil {
		return nil, nil, err
	}
	return in, supporting, nil
}

// seedTarget finds the link a seed of one link describes.
func seedTarget(links []network.Link, name string) (network.Link, map[string]network.Link, error) {
	byName := linksByName(links)
	l, ok := byName[name]
	if !ok {
		return network.Link{}, nil, &UnseededError{"no interface named " + name}
	}
	if why := seedSkipped(l, byName, links); why != "" {
		return network.Link{}, nil, &UnseededError{fmt.Sprintf("%s is %s", name, why)}
	}
	return l, byName, nil
}

// unaddressed is a link with no addresses, keeping its own MTU.
func unaddressed(l network.Link) *model.Interface {
	in := &model.Interface{
		Name:    l.Name,
		Enabled: true,
		IPv4:    model.IPv4{Mode: model.AddrNone},
		IPv6:    model.IPv6{Mode: model.AddrNone},
	}
	if l.MTU != 0 && l.MTU != 1500 {
		in.MTU = l.MTU
	}
	return in
}

// shaped gives a link its shape and describes the virtual links under it.
func shaped(l network.Link, in *model.Interface, byName map[string]network.Link, links []network.Link) ([]model.Interface, error) {
	if err := seedShape(l, in, byName, links); err != nil {
		return nil, err
	}
	return collectSupporting(l, byName, links, map[string]bool{l.Name: true}, map[string]bool{l.Name: true})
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
			return nil, nil, refused("%s has a static %s address and a default route with no gateway, which a seeded configuration cannot keep", l.Name, f.family)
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

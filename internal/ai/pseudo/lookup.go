package pseudo

import (
	"net/netip"
	"strings"
)

// Standin returns the stand-in of a configured name of kind k: a Zone, Iface,
// GW or Domain. Any other kind, or a name the map does not hold, is a miss.
func (m *Map) Standin(k Kind, name string) (string, bool) {
	if m == nil {
		return "", false
	}
	var e *entity
	switch k {
	case Zone:
		e = m.zones[name]
	case Iface:
		e = m.ifaces[name]
	case GW:
		e = m.gws[name]
	case Domain:
		e = m.domains[asciiName(strings.TrimPrefix(strings.TrimSpace(name), "*."))]
	}
	return m.minted(e)
}

// HostStandin returns the HOST stand-in of the device that has this MAC, this
// DUID or one of these addresses, tried in that order. A DUID that holds a MAC
// finds the device with that MAC. The map keeps no configuration, so a MAC
// seen on another link than the host's is not told apart as Build does.
func (m *Map) HostStandin(mac, duid string, addrs ...netip.Addr) (string, bool) {
	if m == nil {
		return "", false
	}
	if h, ok := normHex(mac); ok {
		if tok, ok := m.mintedHost(m.hex[h]); ok {
			return tok, true
		}
	}
	if h, ok := normHex(duid); ok {
		for _, k := range []string{h, duidMAC(h)} {
			if tok, ok := m.mintedHost(m.hex[k]); k != "" && ok {
				return tok, true
			}
		}
	}
	for _, a := range addrs {
		if tok, ok := m.mintedHost(m.hostAddr[normAddr(a)]); ok {
			return tok, true
		}
	}
	return "", false
}

func (m *Map) mintedHost(e *entity) (string, bool) {
	if e == nil || e.kind != Host {
		return "", false
	}
	return m.minted(e)
}

// minted is e's token when the map holds it; an entity past the token limit
// has none.
func (m *Map) minted(e *entity) (string, bool) {
	if e == nil || m.byTok[e.tok] != e {
		return "", false
	}
	return e.tok, true
}

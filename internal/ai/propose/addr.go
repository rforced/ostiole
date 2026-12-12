package propose

import (
	"net/netip"
	"strings"
)

// AddrSet is the addresses and networks in the address fields of a context,
// in the one canonical form the flags compare.
type AddrSet map[netip.Prefix]bool

// Has reports whether s, written as an address or a prefix in any form that
// reads the same, is in the set.
func (s AddrSet) Has(text string) bool {
	p, ok := canon(text)
	return ok && s[p]
}

// canon reads text as an address or a prefix. An IPv4 address inside an IPv6
// one is unmapped, a /32 or /128 is the bare address, any other prefix is
// masked to its network, and an address with a zone is no address.
func canon(text string) (netip.Prefix, bool) {
	text = strings.TrimSpace(text)
	if p, err := netip.ParsePrefix(text); err == nil {
		return canonPrefix(p), true
	}
	a, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, false
	}
	return canonAddr(a)
}

func canonAddr(a netip.Addr) (netip.Prefix, bool) {
	if !a.IsValid() || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

func canonPrefix(p netip.Prefix) netip.Prefix {
	a, bits := p.Addr(), p.Bits()
	if a.Is4In6() && bits >= 96 {
		a, bits = a.Unmap(), bits-96
	}
	return netip.PrefixFrom(a, bits).Masked()
}

// addrText is the written form of an address or a prefix that reads as one,
// and nothing else. An address with a zone is no address.
func addrText(text string) (string, bool) {
	text = strings.TrimSpace(text)
	if p, err := netip.ParsePrefix(text); err == nil {
		return p.String(), true
	}
	if a, err := netip.ParseAddr(text); err == nil && a.Zone() == "" {
		return a.String(), true
	}
	return "", false
}

const (
	quoteMarks = "\"'`‘’“”"
	stopMarks  = ".,;?!"
	brackets   = "()[]{}<>"
	// outerBrackets are the brackets a word may wear around an address that
	// keeps its own square brackets, as in ([2001:db8::1]:443).
	outerBrackets = "(){}<>"
)

// questionAddrs reads the addresses and networks the person typed, word by
// word. A word loses the punctuation around it, then is tried as a prefix, as
// an address and only then as an address with a port. A colon is never cut
// by hand, so 2001:db8::1 stays whole.
func questionAddrs(question string) AddrSet {
	set, _ := questionLiterals(question)
	return set
}

// questionLiterals is questionAddrs, and also the prefixes as written, with
// their host bits.
func questionLiterals(question string) (AddrSet, map[netip.Prefix]bool) {
	out, written := AddrSet{}, map[netip.Prefix]bool{}
	for _, word := range strings.Fields(question) {
		bare := strings.Trim(word, quoteMarks+stopMarks+brackets)
		// Square brackets stay for the one form that needs them, [2001:db8::1]:443.
		kept := strings.Trim(word, quoteMarks+stopMarks+outerBrackets)
		for _, w := range []string{bare, kept} {
			if c, wp, ok := wordAddr(w); ok {
				out[c] = true
				if wp.IsValid() {
					written[wp] = true
				}
				break
			}
		}
	}
	return out, written
}

// wordAddr reads a word as a prefix, an address or an address with a port. It
// gives the canonical form, and the prefix as written when it was one.
func wordAddr(w string) (canonical, written netip.Prefix, ok bool) {
	if p, err := netip.ParsePrefix(w); err == nil {
		return canonPrefix(p), p, true
	}
	if a, err := netip.ParseAddr(w); err == nil {
		canonical, ok = canonAddr(a)
		return canonical, netip.Prefix{}, ok
	}
	if ap, err := netip.ParseAddrPort(w); err == nil {
		canonical, ok = canonAddr(ap.Addr())
		return canonical, netip.Prefix{}, ok
	}
	return netip.Prefix{}, netip.Prefix{}, false
}

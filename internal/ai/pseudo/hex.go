package pseudo

import "strings"

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// normHex lower-cases a MAC or DUID and drops its separators. It reports false
// unless the rest is an even run of at least 12 hex digits.
func normHex(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case isHex(c):
			b.WriteByte(c | 0x20)
		case c == ':' || c == '-' || c == '.':
		default:
			return "", false
		}
	}
	h := b.String()
	if len(h) < 12 || len(h)%2 != 0 {
		return "", false
	}
	return h, true
}

// hexText writes hex digits as colon-separated octets.
func hexText(h string) string {
	var b strings.Builder
	for i := 0; i+1 < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

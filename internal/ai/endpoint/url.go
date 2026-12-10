// Package endpoint is a client for any OpenAI-compatible chat endpoint: the
// base URL's normal form, one chat call, the model list and a probe for the
// reply format the endpoint accepts. It imports only the standard library and
// never dials by a rule of its own: the caller's http.Client decides where a
// connection may go. It reads no environment, keeps nothing between calls and
// logs nothing.
package endpoint

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

const (
	maxURLLen  = 2048
	chatSuffix = "/chat/completions"
)

// ParseError says why an address is not a usable endpoint. Why is a short
// sentence that never repeats the input.
type ParseError struct{ Why string }

func (e *ParseError) Error() string { return "ai endpoint: " + e.Why }

func refuse(why string) (string, error) { return "", &ParseError{Why: why} }

// Parse returns the normal form of an endpoint's base URL, or refuses it. The
// normal form is what is stored, shown and compared, so two spellings of one
// address are one value: scheme and host in lower case, no default port, no
// trailing slash and no pasted /chat/completions. Nothing is added, so no /v1
// is guessed. Parse(Parse(x)) equals Parse(x).
func Parse(raw string) (string, error) {
	if raw == "" || len(raw) > maxURLLen {
		return refuse("the address is empty or longer than 2048 characters")
	}
	for i := range len(raw) {
		if raw[i] <= ' ' || raw[i] > '~' {
			return refuse("the address holds a space or a character that is not printable ASCII")
		}
	}
	if strings.ContainsAny(raw, "?#") {
		return refuse("the address cannot hold a query or a fragment")
	}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return refuse("the address must start with http:// or https://")
	}
	scheme = strings.ToLower(scheme)
	if scheme != "http" && scheme != "https" {
		return refuse("the address must start with http:// or https://")
	}
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	host, err := parseAuthority(scheme, authority)
	if err != nil {
		return "", err
	}
	path, err = parsePath(path)
	if err != nil {
		return "", err
	}
	return scheme + "://" + host + path, nil
}

func parseAuthority(scheme, authority string) (string, error) {
	switch {
	case strings.Contains(authority, "@"):
		return "", &ParseError{"the address cannot hold a user name or password, since the key goes in the key field"}
	case strings.Contains(authority, "%"):
		return "", &ParseError{"the host cannot hold a % escape or an IPv6 zone"}
	case authority == "":
		return "", &ParseError{"the address has no host"}
	}
	var host, port string
	if authority[0] == '[' {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return "", &ParseError{"the IPv6 address is missing its closing bracket"}
		}
		ip, err := netip.ParseAddr(authority[1:end])
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", &ParseError{"the bracketed host is not an IPv6 address"}
		}
		host = "[" + ip.String() + "]"
		after := authority[end+1:]
		switch {
		case after == "":
		case after[0] == ':':
			port = after[1:]
			if port == "" {
				return "", &ParseError{"the port is empty"}
			}
		default:
			return "", &ParseError{"the IPv6 address is followed by something other than a port"}
		}
	} else {
		name, p, hasPort := strings.Cut(authority, ":")
		if strings.Contains(p, ":") {
			return "", &ParseError{"an IPv6 address must be in brackets"}
		}
		if hasPort {
			if p == "" {
				return "", &ParseError{"the port is empty"}
			}
			port = p
		}
		h, err := parseHostName(name)
		if err != nil {
			return "", err
		}
		host = h
	}
	if port == "" {
		return host, nil
	}
	n, ok := parsePort(port)
	if !ok {
		return "", &ParseError{"the port must be a number from 1 to 65535"}
	}
	if scheme == "http" && n == 80 || scheme == "https" && n == 443 {
		return host, nil
	}
	return host + ":" + strconv.Itoa(n), nil
}

func parsePort(s string) (int, bool) {
	if len(s) > 5 {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 1 && n <= 65535
}

func parseHostName(name string) (string, error) {
	name = strings.ToLower(name)
	if ip, err := netip.ParseAddr(name); err == nil {
		return ip.String(), nil
	}
	name = strings.TrimSuffix(name, ".")
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return "", &ParseError{"the host name has an empty or over-long part"}
		}
		for i := range len(l) {
			c := l[i]
			if c != '-' && (c < '0' || c > '9') && (c < 'a' || c > 'z') {
				return "", &ParseError{"the host name may hold only letters, digits, hyphens and dots"}
			}
		}
	}
	if last := labels[len(labels)-1]; strings.HasPrefix(last, "0x") || allDigits(last) {
		return "", &ParseError{"the host looks like a mis-written IP address"}
	}
	return name, nil
}

func allDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func parsePath(path string) (string, error) {
	for i := range len(path) {
		c := path[i]
		if c != '/' && c != '.' && c != '_' && c != '~' && c != '-' &&
			(c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return "", &ParseError{"the path may hold only letters, digits and . _ ~ - between slashes"}
		}
	}
	path = strings.TrimRight(path, "/")
	if path == "" {
		return "", nil
	}
	for seg := range strings.SplitSeq(path[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", &ParseError{"the path has an empty segment or a . or .. segment"}
		}
	}
	if strings.HasSuffix(path, chatSuffix) {
		path = strings.TrimRight(strings.TrimSuffix(path, chatSuffix), "/")
		if strings.HasSuffix(path, chatSuffix) {
			return "", &ParseError{"the path ends in /chat/completions more than once"}
		}
	}
	return path, nil
}

// Host returns the host, with its port when it is not the scheme's default,
// of an endpoint in normal form. It is what a log line or a page may show;
// the path can hold a tenant id.
func Host(base string) string {
	_, rest, ok := strings.Cut(base, "://")
	if !ok {
		return ""
	}
	host, _, _ := strings.Cut(rest, "/")
	return host
}

// ErrModelShape is a model name of the wrong shape.
var ErrModelShape = errors.New("ai endpoint: the model name must be 1 to 200 letters, digits or . _ / : + - @")

const maxModelLen = 200

// CheckModel checks only the shape of a model name: 1 to 200 bytes of
// letters, digits and ._/:+-@. It cannot tell whether the endpoint has it.
func CheckModel(id string) error {
	if id == "" || len(id) > maxModelLen {
		return ErrModelShape
	}
	for i := range len(id) {
		c := id[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("._/:+-@", rune(c)) {
			return ErrModelShape
		}
	}
	return nil
}

package report

import (
	"cmp"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// plainHost is a host name with no dot, scheme, slash, bracket or percent sign.
var plainHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]{0,62}[A-Za-z0-9])?$`)

// nameShapes are the characters each other kind of label may hold: the
// shapes the configuration's validation gives gateway, zone, list, interface,
// certificate and cron names, a proxy site's id or host name, and a kernel
// drive name. A site comes from the proxy's journal and a drive from smartctl,
// so what neither shape allows is not trusted either.
var nameShapes = map[nameKind]*regexp.Regexp{
	nGateway: regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`),
	nZone:    regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`),
	nList:    regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`),
	nIface:   regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`),
	nCert:    regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`),
	nCron:    regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$`),
	nSite:    regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$`),
	nDrive:   regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`),
}

// bogonList is what a report calls the list of reserved addresses.
const bogonList = "bogon list"

// masker holds the labels the prose of a reply may name, folded to lower case
// ASCII and longest first. Masking is what lets a name with a digit in it pass
// the figure rules, so a label that could carry a figure, a link or markup
// past them is not in it.
type masker []string

// newMasker keeps the labels of ls that prose may name:
//   - an IP address with no zone, of any kind: Go reads whatever follows a
//     percent sign as an IPv6 zone, so a zoned label could hold a link;
//   - a MAC address of six octets in the colon or hyphen form, of any kind
//     but a client, which is only ever an IP address;
//   - never a label with no ASCII letter, a single character, or one whose
//     every run of letters is a number word or a roman numeral, in any case;
//   - a device's label that is no address, only as a plain host name; any
//     other kind's label, only in the shape of its kind (nameShapes).
func newMasker(ls []labelKind) masker {
	seen := map[string]bool{}
	var m masker
	for _, l := range ls {
		f := foldASCII(l.text)
		if !seen[f] && maskable(l) {
			seen[f] = true
			m = append(m, f)
		}
	}
	slices.SortFunc(m, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	return m
}

func maskable(l labelKind) bool {
	if a, err := netip.ParseAddr(l.text); err == nil {
		return a.Zone() == ""
	}
	if l.kind == nClient {
		return false
	}
	if hw, err := net.ParseMAC(l.text); err == nil && len(hw) == 6 && !strings.Contains(l.text, ".") {
		return true
	}
	runs := letterRuns(l.text)
	if utf8.RuneCountInString(l.text) < 2 || !slices.ContainsFunc(runs, func(w string) bool { return !figureWord(w) }) {
		return false
	}
	switch shape := nameShapes[l.kind]; {
	case l.kind == nDevice:
		return plainHost.MatchString(l.text)
	case l.kind == nList && l.text == bogonList:
		return true
	case shape != nil:
		return shape.MatchString(l.text)
	}
	return false
}

// figureWord is a run of ASCII letters that reads as a number whatever its
// case, a lone numeral letter included.
func figureWord(w string) bool {
	up := strings.ToUpper(w)
	return numberWord(strings.ToLower(w)) || romanNumeral(up) || len(w) == 1 && strings.ContainsAny(up, "IVXLCDM")
}

// foldASCII lower-cases ASCII letters only, so byte offsets stay as they were.
func foldASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// spans finds the labels in s in one pass, left to right, the longest label
// first at each position. A label counts only between boundaries, by
// proseBoundary, or at an end of s. It does not start or end beside the same
// character it starts or ends with (so two IPv6 addresses run together are no
// labels), and two labels never touch. The result is never scanned again.
func (m masker) spans(s string) [][2]int {
	low := foldASCII(s)
	var out [][2]int
	prevEnd := -1
	for i := 0; i < len(low); {
		n := 0
		if (i == 0 || proseBoundary(low[i-1])) && i != prevEnd {
			for _, l := range m {
				end := i + len(l)
				if end > len(low) || low[i:end] != l {
					continue
				}
				if end < len(low) && (!proseBoundary(low[end]) || low[end] == l[len(l)-1]) || i > 0 && low[i-1] == l[0] {
					continue
				}
				n = len(l)
				break
			}
		}
		if n == 0 {
			i++
			continue
		}
		out = append(out, [2]int{i, i + n})
		prevEnd = i + n
		i += n
	}
	return out
}

// mask puts a single letter in place of each label of s.
func (m masker) mask(s string) string {
	var b strings.Builder
	at := 0
	for _, sp := range m.spans(s) {
		b.WriteString(s[at:sp[0]])
		b.WriteByte('x')
		at = sp[1]
	}
	b.WriteString(s[at:])
	return b.String()
}

package pseudo

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A token is a run of a clear segment between spaces and commas, less the
// sentence marks at its ends. Numbers and odd characters are judged per
// token, before any word in it: a token that holds a digit leaves only as a
// whole known shape, so no run of digits can be split into numbers that each
// look harmless.

const edgeMarks = `.;:!?()"'`

var (
	pairRe    = regexp.MustCompile(`^[0-9]{1,5}(?:[-:./][0-9]{1,5})?$`)
	hhmmRe    = regexp.MustCompile(`^([0-9]{1,2}):([0-9]{2})(?::([0-9]{2}))?$`)
	unitRe    = regexp.MustCompile(`^(?:[0-9]{1,5}(?:\.[0-9]{1,3})?|[0-9]{1,5}-[0-9]{1,5})(?:ms|s|secs?|mins?|h|hrs?|d|k|m|g|p|[kmgt]b|[kmg]bit|[kmg]?bps|[kmg]?hz|gbe)$`)
	bitsRe    = regexp.MustCompile(`^/([0-9]{1,3})$`)
	percentRe = regexp.MustCompile(`^[0-9]{1,3}%$`)
	ampmRe    = regexp.MustCompile(`^([0-9]{1,2})(?::([0-9]{2}))?(am|pm)?(?:-([0-9]{1,2})(?::([0-9]{2}))?(am|pm))?$`)
	ordinalRe = regexp.MustCompile(`^[0-9]{1,3}(?:st|nd|rd|th)$`)
	suffixRe  = regexp.MustCompile(`^(?:\]?:([0-9]{1,5})(?:-([0-9]{1,5}))?)?(?:/(?:(?i:tcp|udp)|([0-9]{1,3})))?`)
)

// wholeTokens go out as typed though the token rule would withhold them.
var wholeTokens = set("tcp+udp", "e.g", "i.e", "a.m", "p.m")

// clock reports H:MM, or H:MM:SS when seconds is set, on a clock. The end of a
// range may be 24:00.
func clock(s string, seconds, end bool) bool {
	m := hhmmRe.FindStringSubmatch(s)
	if m == nil || (m[3] != "") != seconds {
		return false
	}
	h, _ := strconv.Atoi(m[1])
	mi, _ := strconv.Atoi(m[2])
	sec, _ := strconv.Atoi("0" + m[3])
	return h <= 23 && mi <= 59 && sec <= 59 || end && h == 24 && mi == 0
}

// clearShape reports a token of numbers that may leave: one number of at most
// five digits, two joined by one -, :, . or /, a prefix length such as /24, a
// time of day with seconds, or two times of day of hours and minutes joined by
// one -.
func clearShape(s string) bool {
	if pairRe.MatchString(s) || clock(s, true, false) {
		return true
	}
	if m := bitsRe.FindStringSubmatch(s); m != nil {
		bits, _ := strconv.Atoi(m[1])
		return bits <= 128
	}
	a, b, ok := strings.Cut(s, "-")
	return ok && clock(a, false, false) && clock(b, false, true)
}

// unitShape reports a number with a unit after it, two numbers in all
// (2.4ghz, 10-100mbps), a time with am or pm (9:30pm, 9am-5pm, 8-10pm), or an
// ordinal (1st).
func unitShape(s string) bool {
	if unitRe.MatchString(s) || ordinalRe.MatchString(s) {
		return true
	}
	m := ampmRe.FindStringSubmatch(s)
	if m == nil || m[3] == "" && m[6] == "" {
		return false
	}
	for _, g := range [][2]string{{m[1], m[2]}, {m[4], m[5]}} {
		if g[0] == "" {
			continue
		}
		h, _ := strconv.Atoi(g[0])
		mi, _ := strconv.Atoi("0" + g[1])
		if h < 1 || h > 12 || mi > 59 {
			return false
		}
	}
	return true
}

// compound reports a token of words and one number joined by / or :, such as
// 443/tcp or ipv4/ipv6: every piece is a word without digits, a safe word, or
// the one plain number. Its words are judged after.
func compound(s string) bool {
	numbers := 0
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == ':' }) {
		switch {
		case allDigits(p) && len(p) <= 5:
			numbers++
		case strings.ContainsAny(p, "0123456789") && !safeWord(bareWord(p)):
			return false
		}
	}
	return numbers <= 1 && strings.Trim(s, "/:") == s && !strings.Contains(s, "//") && !strings.Contains(s, "::") &&
		!strings.Contains(s, ":/") && !strings.Contains(s, "/:")
}

// pieces splits s at the marks a token may hold.
func pieces(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(`.:/-'`, r) })
}

// hexRun reports two or more pieces in a row made of hex characters only,
// joined by marks: a run such as de:ad:be, cafe-bad or be'ad.
func hexRun(s string) bool {
	n := 0
	for _, p := range pieces(s) {
		if allHex(skeleton(p)) {
			n++
			if n >= 2 {
				return true
			}
		} else {
			n = 0
		}
	}
	return false
}

// spelled reports two or more single letters joined by marks: a.b, j.a.m.e.s.
func spelled(s string) bool {
	n := 0
	for _, p := range pieces(s) {
		if oneLetter(p) {
			n++
		}
	}
	return n >= 2
}

// oneLetter reports a single letter, marks on it left aside.
func oneLetter(w string) bool {
	w = skeleton(w)
	r, size := utf8.DecodeRuneInString(w)
	return size > 0 && size == len(w) && unicode.IsLetter(r)
}

// numberLike reports a character outside ASCII that reads as a digit or a
// letter but is none: a circled, parenthesised or dingbat numeral, an
// enclosed letter, a regional indicator. Folding leaves them as they are.
func numberLike(r rune) bool {
	return r >= utf8.RuneSelf && (unicode.IsNumber(r) || r >= 0x2460 && r <= 0x24ff || r >= 0x2776 && r <= 0x2793 ||
		r >= 0x1f100 && r <= 0x1f1ff)
}

// tokenVerdict judges one token: whether it is withheld whole, and whether it
// leaves whole with no word in it judged. A token with a safe word that holds
// a digit, such as ipv6, has its words judged, since a name may hold it too.
func tokenVerdict(s string) (mask, whole bool) {
	letter, digit, mark, odd, wide := false, false, false, false, false
	for _, r := range s {
		switch {
		case numberLike(r):
			return true, false
		case unicode.IsLetter(r):
			letter = true
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsMark(r):
			mark = true
		case !strings.ContainsRune(`'-./:`, r):
			odd = true
		}
		wide = wide || r >= utf8.RuneSelf
	}
	low := strings.ToLower(s)
	switch {
	case percentRe.MatchString(s):
		return false, true
	case !letter && !digit:
		return false, false
	case wholeTokens[low] || contractions[low]:
		return false, true
	case odd || digit && (mark || wide) || spelled(s):
		return true, false
	case !digit:
		return hexRun(low), false
	}
	low = strings.TrimSuffix(low, "'s")
	switch {
	case clearShape(low) || unitShape(low):
		return false, true
	case safeWord(bareWord(low)):
		return false, false
	}
	return hexRun(low) || !compound(low), false
}

// tokenCovers returns the stretches of t to withhold, those that leave whole,
// and the tokens with a number that leave only if each of their words does. A
// token that touches a stand-in keeps the marks on that side, so a number
// glued to it is withheld; a suffix such as :443 that portAfter keeps leaves
// whole.
func (m *Map) tokenCovers(t, prev, next string) (covers, whole, bound []cover) {
	start := 0
	if prev != "" {
		if n := m.portAfter(t, prev, next); n > 0 {
			whole = append(whole, cover{0, n})
			start = n
		}
	}
	for i := start; i < len(t); {
		r, n := utf8.DecodeRuneInString(t[i:])
		if isSep(r) {
			i += n
			continue
		}
		j := i
		for j < len(t) {
			r, n := utf8.DecodeRuneInString(t[j:])
			if isSep(r) {
				break
			}
			j += n
		}
		s, e := i, j
		if prev == "" || i > 0 {
			for s < e && strings.IndexByte(edgeMarks, t[s]) >= 0 {
				s++
			}
		}
		if next == "" || j < len(t) {
			for e > s && strings.IndexByte(edgeMarks, t[e-1]) >= 0 {
				e--
			}
		}
		if s < e {
			before, after := prev != "" && s == 0, next != "" && e == len(t)
			// A letter glued to a stand-in, or a token with a digit in it, is
			// part of what it stands for.
			glued := before && isWordRune(firstRune(t[s:e])) || after && isWordRune(lastRune(t[s:e])) ||
				(before || after) && strings.ContainsAny(t[s:e], "0123456789")
			switch mask, keep := tokenVerdict(t[s:e]); {
			case mask || glued || hexTouch(t[s:e], before, after):
				covers = append(covers, cover{s, e})
			case keep:
				whole = append(whole, cover{s, e})
			case strings.ContainsAny(t[s:e], "0123456789"):
				bound = append(bound, cover{s, e})
			}
		}
		i = j
	}
	return covers, whole, bound
}

// hexTouch reports a token that hex glues to a stand-in with :, -, . or ',
// as the add of add:00-00-5e-00-53-01: it may be a group the scanner left out.
func hexTouch(s string, before, after bool) bool {
	split := func(r rune) bool { return strings.ContainsRune(":-.'", r) }
	f := strings.FieldsFunc(s, split)
	if len(f) == 0 {
		return false
	}
	return before && split(rune(s[0])) && allHex(f[0]) || after && split(rune(s[len(s)-1])) && allHex(f[len(f)-1])
}

// portAfter returns the length of the suffix that may stay glued to an ADDR_n,
// HOST_n or DOMAIN_n: a port or a port range, then a protocol, as in
// nas:8000-8100/tcp, or a prefix length of the address's family right after
// an address. Only closing and sentence marks may follow it before a space,
// a comma or the end of the text.
func (m *Map) portAfter(t, prev, next string) int {
	k, _ := ParseToken(prev)
	sm := suffixRe.FindStringSubmatchIndex(t)
	n := sm[1]
	if k&(Addr|Host|Domain) == 0 || n == 0 {
		return 0
	}
	if sm[6] >= 0 {
		e := m.byTok[prev]
		bits, _ := strconv.Atoi(t[sm[6]:sm[7]])
		if k != Addr || sm[2] >= 0 || e == nil || !e.addr.IsValid() || bits > e.addr.BitLen() {
			return 0
		}
	}
	for g := 2; g <= 4; g += 2 {
		if sm[g] >= 0 {
			if v, _ := strconv.Atoi(t[sm[g]:sm[g+1]]); v > 65535 {
				return 0
			}
		}
	}
	rest := t[n:]
	marks := 0
	for marks < len(rest) && strings.IndexByte(")]}.;!?", rest[marks]) >= 0 {
		marks++
	}
	switch {
	case marks == len(rest):
		if next == "" {
			return n
		}
	case rest[marks] == ',' || unicode.IsSpace(firstRune(rest[marks:])):
		return n
	}
	return 0
}

// unkeepInTokens drops the kept mark of a domain whose token, the run between
// spaces and commas around it, the token rule withholds: digit groups on its
// two sides are judged together, not one side at a time.
func unkeepInTokens(segs []seg) {
	for i := range segs {
		if !segs[i].kept {
			continue
		}
		var b strings.Builder
		lo, hi := i, i
		for lo > 0 && !segs[lo-1].masked && !strings.ContainsFunc(segs[lo-1].text, isSep) {
			lo--
		}
		for hi+1 < len(segs) && !segs[hi+1].masked && !strings.ContainsFunc(segs[hi+1].text, isSep) {
			hi++
		}
		if lo > 0 && !segs[lo-1].masked {
			t := segs[lo-1].text
			b.WriteString(t[strings.LastIndexFunc(t, isSep)+1:])
		}
		for k := lo; k <= hi; k++ {
			b.WriteString(segs[k].text)
		}
		if hi+1 < len(segs) && !segs[hi+1].masked {
			t := segs[hi+1].text
			b.WriteString(t[:strings.IndexFunc(t, isSep)])
		}
		// A wildcard before a domain is the pattern's own.
		if mask, _ := tokenVerdict(strings.TrimPrefix(strings.Trim(b.String(), edgeMarks), "*.")); mask {
			for k := lo; k <= hi; k++ {
				segs[k].kept = false
			}
		}
	}
}

func isSep(r rune) bool { return unicode.IsSpace(r) || r == ',' }

package pseudo

import (
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var idnaProfile = idna.New(idna.MapForLookup(), idna.StrictDomainName(false))

// foldText applies NFKC, so fullwidth forms and decomposed accents meet the
// spelling the config holds. It then maps what NFKC keeps: dashes and the
// minus sign to a hyphen, the ideographic full stop and Arabic decimal
// separator to a dot, the ratio sign to a colon, typographic quotes to ASCII
// ones, and digits of other scripts to ASCII digits. Invisible format
// characters are dropped, so a zero-width space cannot cut a name in two.
func foldText(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == 0x3002:
			return '.'
		case r == 0x2236:
			return ':'
		case r == 0x066b:
			return '.'
		case r == 0x2018 || r == 0x2019 || r == 0x02bc || r == 0x201a || r == 0x201b || r == 0x2039 || r == 0x203a:
			return '\''
		case r == 0x201c || r == 0x201d || r == 0x201e || r == 0x201f || r == 0x00ab || r == 0x00bb:
			return '"'
		case unicode.Is(unicode.Cf, r):
			return -1
		case r == 0x2212 || unicode.Is(unicode.Pd, r):
			return '-'
		case r >= utf8.RuneSelf && unicode.IsDigit(r):
			start := r
			for unicode.IsDigit(start - 1) {
				start--
			}
			return '0' + (r-start)%10
		}
		return r
	}, norm.NFKC.String(s))
}

// asciiName lower-cases a name, drops a root dot and maps Unicode labels to
// their ASCII form. A name the mapping refuses is only lower-cased.
func asciiName(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(foldText(s)), "."))
	for _, r := range s {
		if r > unicode.MaxASCII {
			if a, err := idnaProfile.ToASCII(s); err == nil {
				return strings.ToLower(a)
			}
			break
		}
	}
	return s
}

func isWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) }

// nameWords splits a name into case-folded words; every other character is a separator.
func nameWords(s string) []string {
	words := strings.FieldsFunc(foldText(s), func(r rune) bool { return !isWordRune(r) })
	for i, w := range words {
		words[i] = foldWord(w)
	}
	return words
}

// foldWord folds the case of a word the way names and questions are compared.
func foldWord(w string) string {
	for i := 0; i < len(w); i++ {
		if w[i] >= utf8.RuneSelf {
			return cases.Fold().String(w)
		}
	}
	return strings.ToLower(w)
}

// skeleton is a folded word without its accents, so a name and a question
// that differ only in marks still meet.
func skeleton(w string) string {
	w = foldWord(w)
	for i := 0; i < len(w); i++ {
		if w[i] >= utf8.RuneSelf {
			return strings.Map(func(r rune) rune {
				if unicode.Is(unicode.Mn, r) {
					return -1
				}
				return r
			}, norm.NFD.String(w))
		}
	}
	return w
}

// kindWordsOf returns the closed-list words a name holds, split on
// separators and on lower-to-upper case changes.
func kindWordsOf(name string) []string {
	var parts []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			parts = append(parts, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	var prev rune
	for _, r := range foldText(name) {
		switch {
		case !isWordRune(r):
			flush()
		case unicode.IsUpper(r) && unicode.IsLower(prev):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
		prev = r
	}
	flush()
	var out []string
	seen := map[string]bool{}
	for _, p := range parts {
		if kindWords[p] && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// ancestors lists the ancestors of an ASCII name that have at least two
// labels and are not a listed public suffix.
func ancestors(name string) []string {
	var out []string
	rest := name
	for {
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			return out
		}
		rest = rest[i+1:]
		if strings.Contains(rest, ".") && !publicSuffixes[rest] {
			out = append(out, rest)
		}
	}
}

func isPrivateAddr(a netip.Addr) bool { return !publicAddr(a) }

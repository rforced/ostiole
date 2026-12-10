package pseudo

import (
	"embed"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

//go:embed wordlist/english.txt wordlist/deny.txt
var wordFiles embed.FS

var (
	englishWords = loadWords("wordlist/english.txt")
	deniedWords  = loadWords("wordlist/deny.txt")
)

func loadWords(name string) map[string]bool {
	b, err := wordFiles.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return set(strings.Fields(string(b))...)
}

// MaskedWord is a word of the question that was withheld from the model, as
// the user typed it first, and the stand-in sent in its place.
type MaskedWord struct{ Word, StandIn string }

// AddPrivate notes words that name someone here but are not in the draft, such
// as account names. Each is cut like a name and masked wherever a question
// holds it. It mints no stand-in. Call it after Build and before Question.
func (m *Map) AddPrivate(words ...string) {
	for _, w := range words {
		m.notePrivate(w)
	}
}

// Withheld reports whether token stands for a word of the question that was
// withheld from the model.
func (m *Map) Withheld(token string) bool {
	e := m.byTok[token]
	return e != nil && e.held
}

// Masked lists the withheld words in question order, one per stand-in. The
// words never leave the box.
func (m *Map) Masked() []MaskedWord {
	out := make([]MaskedWord, 0, len(m.held))
	for _, e := range m.held {
		out = append(out, MaskedWord{Word: e.name, StandIn: e.tok})
	}
	return out
}

// safeWord reports a word that may leave the box: it is on one of the lists.
func safeWord(w string) bool {
	return functionWords[w] || firewallWords[w] || kindWords[w] || productWords[w] || vendorWords[w] ||
		netWords[w] || countryWords[w] || englishWords[w]
}

func contraction(w string) bool {
	w = strings.ToLower(w)
	return contractions[w] || bareContractions[w]
}

// sureContraction reports a contraction that is never private: one written
// with its apostrophe, or one of the few that are no word without it.
func sureContraction(w string) bool {
	w = strings.ToLower(w)
	return contractions[w] || sureContractions[w]
}

// cut splits text into the parts a word or a name is compared by: at every
// character that is not a letter, a digit or a mark, at a change from lower to
// upper case, before the last capital of a run followed by a lower-case
// letter, and between letters and digits. Parts of one chunk that spell a
// product word together are joined again, so MacBook is one part and Sam-Sung
// is two.
func cut(text string) []string {
	var out []string
	for _, chunk := range strings.FieldsFunc(foldText(text), func(r rune) bool { return !isWordRune(r) }) {
		var parts []string
		rs := []rune(chunk)
		start, p := 0, rs[0]
		for i := 1; i < len(rs); i++ {
			c := rs[i]
			if unicode.IsMark(c) {
				continue
			}
			split := unicode.IsDigit(p) != unicode.IsDigit(c) && !unicode.IsMark(p) ||
				unicode.IsLower(p) && unicode.IsUpper(c) ||
				unicode.IsUpper(p) && unicode.IsUpper(c) && i+1 < len(rs) && unicode.IsLower(rs[i+1]) &&
					(rs[i+1] != 's' || i+2 < len(rs))
			if split {
				parts = append(parts, skeleton(string(rs[start:i])))
				start = i
			}
			p = c
		}
		parts = append(parts, skeleton(string(rs[start:])))
		for i := 0; i < len(parts); {
			n := 1
			for l := min(4, len(parts)-i); l >= 2; l-- {
				if productWords[strings.Join(parts[i:i+l], "")] {
					n = l
					break
				}
			}
			out = append(out, strings.Join(parts[i:i+n], ""))
			i += n
		}
	}
	return out
}

// strip returns w and every word it can be an inflection of: the forms
// scripts/gen-ai-words.sh adds to a base word, undone, and a possessive.
func strip(w string) []string {
	out := []string{w}
	add := func(s string) {
		if s != "" {
			out = append(out, s)
		}
	}
	if s, ok := strings.CutSuffix(w, "'s"); ok {
		add(s)
	}
	for _, suf := range []string{"s", "es", "ed", "d", "ing"} {
		s, ok := strings.CutSuffix(w, suf)
		if !ok {
			continue
		}
		add(s)
		if suf == "ed" || suf == "ing" {
			add(s + "e")
			if n := len(s); n >= 2 && s[n-1] == s[n-2] {
				add(s[:n-1])
			}
		}
	}
	for _, suf := range []string{"ies", "ied"} {
		if s, ok := strings.CutSuffix(w, suf); ok {
			add(s + "y")
		}
	}
	return out
}

func bareWord(w string) string { return skeleton(strings.NewReplacer("-", "", "'", "").Replace(w)) }

// privateIn reports whether a word holds a private word: whole, in a part, or
// with an ending undone. The exempt lists never count.
func (m *Map) privateIn(word string, parts []string) bool {
	for _, c := range append([]string{bareWord(word)}, parts...) {
		if plainWord(c) {
			continue
		}
		for _, s := range strip(c) {
			if m.private[s] {
				return true
			}
		}
	}
	return false
}

// allowed reports whether a word is on a safe list as it stands, or every one
// of its parts is, or is a number of at most five digits, with two numbers at
// most in the word.
func allowed(word string, parts []string) bool {
	if safeWord(bareWord(word)) {
		return true
	}
	if len(parts) == 0 {
		return false
	}
	numbers := 0
	for _, p := range parts {
		switch {
		case allDigits(p):
			numbers++
			if len(p) > 5 || numbers > 2 {
				return false
			}
		case utf8.RuneCountInString(p) == 1 || !safeWord(p):
			return false
		}
	}
	return true
}

// hexChunk reports a piece between hyphens and apostrophes made of hex digits
// only, with both a digit and a letter in it: a part of a MAC or a DUID.
func hexChunk(word string) bool {
	for _, c := range strings.FieldsFunc(word, func(r rune) bool { return r == '-' || r == '\'' }) {
		if allHex(c) && strings.ContainsAny(c, "0123456789") && strings.ContainsAny(strings.ToLower(c), "abcdef") {
			return true
		}
	}
	return false
}

func isJoiner(c byte) bool { return strings.IndexByte(".:-/_'", c) >= 0 }

func isGroup(s string) bool { return allDigits(s) || allHex(s) }

// joinGap reports text between two groups that joins them into one run: it is
// not empty and holds no letter, digit, space or comma.
func joinGap(g string) bool {
	for _, r := range g {
		if isWordRune(r) || unicode.IsSpace(r) || r == ',' {
			return false
		}
	}
	return g != ""
}

type cover struct{ s, e int }

// allowPass keeps in clear only the words that are safe and not private, and
// withholds every other word as an unlinked NAME_k. It never refuses, and
// puts a space between two stand-ins that touch.
func (m *Map) allowPass(segs []seg) []seg {
	unkeepInTokens(segs)
	for i := range segs {
		s := &segs[i]
		if s.kept && (i > 0 && segs[i-1].masked && isWordRune(firstRune(s.text)) ||
			i+1 < len(segs) && segs[i+1].masked && isWordRune(lastRune(s.text))) {
			s.kept = false
		}
	}
	var merged []seg
	for _, s := range segs {
		if n := len(merged); n > 0 && !s.masked && !s.kept && !merged[n-1].masked && !merged[n-1].kept {
			merged[n-1].text += s.text
			continue
		}
		merged = append(merged, s)
	}
	var out []seg
	for i, s := range merged {
		if s.masked && i > 0 && merged[i-1].masked {
			out = append(out, seg{text: " "})
		}
		if s.masked || s.kept {
			out = append(out, s)
			continue
		}
		var prev, next string
		if i > 0 && merged[i-1].masked {
			prev = merged[i-1].text
		}
		if i+1 < len(merged) && merged[i+1].masked {
			next = merged[i+1].text
		}
		text := m.allowText(s.text, prev, next)
		// A word withheld next to a kept domain is set apart from it.
		if len(text) > 0 && i > 0 && merged[i-1].kept && text[0].masked && isWordRune(lastRune(merged[i-1].text)) {
			out = append(out, seg{text: " "})
		}
		out = append(out, text...)
		if len(text) > 0 && i+1 < len(merged) && merged[i+1].kept && text[len(text)-1].masked && isWordRune(firstRune(merged[i+1].text)) {
			out = append(out, seg{text: " "})
		}
	}
	return out
}

func (m *Map) allowText(t, prev, next string) []seg {
	covers, whole, bound := m.tokenCovers(t, prev, next)
	taken := make([]bool, len(t))
	for _, c := range append(whole, covers...) {
		for k := c.s; k < c.e; k++ {
			taken[k] = true
		}
	}
	isWord := func(k int) (bool, int) {
		r, n := utf8.DecodeRuneInString(t[k:])
		return !taken[k] && (isWordRune(r) || r == '\'' || r == '-'), n
	}
	for k := 0; k < len(t); {
		ok, n := isWord(k)
		if !ok {
			k += n
			continue
		}
		e := k
		for e < len(t) {
			ok, n := isWord(e)
			if !ok {
				break
			}
			e += n
		}
		cs, ce := k, e
		for cs < ce && (t[cs] == '\'' || t[cs] == '-') {
			cs++
		}
		for ce > cs && (t[ce-1] == '\'' || t[ce-1] == '-') {
			ce--
		}
		k = e
		if cs == ce {
			continue
		}
		if s, e, mask := m.judgeWord(t, cs, ce, prev != "", next != ""); mask {
			c := cover{s: s, e: e}
			for _, b := range bound {
				if c.s < b.e && b.s < c.e {
					c = cover{s: min(c.s, b.s), e: max(c.e, b.e)}
				}
			}
			covers = append(covers, c)
		}
	}
	return m.renderCovers(t, covers, prev != "", next != "")
}

// judgeWord decides one word t[s:e], with no apostrophe or hyphen at its ends.
// It returns the stretch to withhold, which is the stem of a possessive.
func (m *Map) judgeWord(t string, s, e int, afterTok, beforeTok bool) (int, int, bool) {
	if s == 0 && afterTok || e == len(t) && beforeTok {
		return s, e, true
	}
	word := t[s:e]
	chunks := strings.FieldsFunc(word, func(r rune) bool { return r == '-' || r == '\'' })
	if afterTok && joinGap(t[:s]) && digitWord(chunks[0]) || beforeTok && joinGap(t[e:]) && digitWord(chunks[len(chunks)-1]) {
		return s, e, true
	}
	if sureContraction(word) {
		return 0, 0, false
	}
	if n := len(word); n > 2 && strings.EqualFold(word[n-2:], "'s") {
		e -= 2
		word = word[:n-2]
	}
	if r, n := utf8.DecodeRuneInString(word); n == len(word) || oneLetter(word) {
		if r >= utf8.RuneSelf || !unicode.IsLetter(r) {
			return s, e, r >= utf8.RuneSelf || !unicode.IsDigit(r)
		}
		// The s of a stand-in's possessive, as in HOST_1's.
		if s == 1 && afterTok && t[0] == '\'' && (word == "s" || word == "S") && !joinedAt(t, s, e, false, beforeTok) {
			return s, e, false
		}
		return s, e, joinedAt(t, s, e, afterTok, beforeTok)
	}
	if hexChunk(word) {
		return s, e, true
	}
	parts := cut(word)
	if m.privateIn(word, parts) {
		return s, e, true
	}
	return s, e, !contraction(word) && !allowed(word, parts)
}

// digitWord reports a word with a digit in it that is no group of digits or
// hex: glued to a stand-in by a joiner, it may be the end of an address.
func digitWord(w string) bool { return !isGroup(w) && strings.ContainsAny(w, "0123456789") }

// joinedAt reports a joiner that ties t[s:e] to more text or to a stand-in
// on either side.
func joinedAt(t string, s, e int, afterTok, beforeTok bool) bool {
	before := s >= 1 && isJoiner(t[s-1]) && (s == 1 && afterTok || s >= 2 && !unicode.IsSpace(lastRune(t[:s-1])))
	after := e < len(t) && isJoiner(t[e]) && (e+1 == len(t) && beforeTok || e+1 < len(t) && !unicode.IsSpace(firstRune(t[e+1:])))
	return before || after
}

// renderCovers writes t with its covers withheld as NAME_k. A stand-in never
// touches another, a letter or a digit: a space goes between.
func (m *Map) renderCovers(t string, covers []cover, afterTok, beforeTok bool) []seg {
	sortCovers(covers)
	var out []seg
	at, lastTok, spaced := 0, -1, false
	for _, c := range covers {
		if c.s < at {
			continue
		}
		if c.s > at {
			out = append(out, seg{text: t[at:c.s]})
		}
		if c.s == 0 && afterTok || c.s == lastTok && !spaced || c.s > 0 && c.s != lastTok && isWordRune(lastRune(t[:c.s])) {
			out = append(out, seg{text: " "})
		}
		out = append(out, seg{text: m.withhold(t[c.s:c.e]), masked: true})
		lastTok = c.e
		spaced = c.e == len(t) && beforeTok || c.e < len(t) && isWordRune(firstRune(t[c.e:]))
		if spaced {
			out = append(out, seg{text: " "})
		}
		at = c.e
	}
	if at < len(t) {
		out = append(out, seg{text: t[at:]})
	}
	return out
}

func sortCovers(cs []cover) {
	for i := 1; i < len(cs); i++ {
		for j := i; j > 0 && cs[j].s < cs[j-1].s; j-- {
			cs[j], cs[j-1] = cs[j-1], cs[j]
		}
	}
}

// withhold returns the NAME_k of a typed word, the same one for every
// spelling that folds to the same skeleton.
func (m *Map) withhold(typed string) string {
	key := skeleton(typed)
	e := m.withheld[key]
	if e == nil {
		e = m.mint(Name)
		e.name, e.held = typed, true
		if !m.overflow {
			m.withheld[key] = e
			m.held = append(m.held, e)
		}
	}
	e.touched = true
	return e.tok
}

var longNumber = regexp.MustCompile(`[0-9]{6}`)

// keepDomain reports a dotted name the question may send whole: ASCII labels,
// a listed public suffix, a label of two or more characters before it, at
// most six labels, numbers in one label at most, and no label before the
// suffix that is or holds a private word or a denied one. A private word of
// four letters or more counts anywhere in a label, a shorter one as a part or
// at the start of a label that is no safe word: bob masks bobsmith, but net
// does not mask netflix and ed does not mask reddit. A
// suffix with a capital after a label without one reads as a missing space,
// as in jeremy.Co, and is no domain.
func (m *Map) keepDomain(cand string) bool {
	labels := strings.Split(strings.ToLower(cand), ".")
	n := len(labels)
	if n < 2 || n > 6 {
		return false
	}
	for _, l := range labels {
		if l == "" || strings.HasPrefix(l, "xn--") {
			return false
		}
		for i := 0; i < len(l); i++ {
			if !isASCIIAlnum(l[i]) && l[i] != '-' {
				return false
			}
		}
	}
	suffix := 1
	switch {
	case publicSuffixes[labels[n-2]+"."+labels[n-1]]:
		suffix = 2
	case !topLevel[labels[n-1]]:
		return false
	}
	long := false
	for _, l := range labels[:n-suffix] {
		long = long || len(l) >= 2
	}
	typed := strings.Split(cand, ".")
	if upper := func(l string) bool { return strings.ToLower(l) != l }; !long || upper(typed[n-suffix]) && !upper(typed[n-suffix-1]) {
		return false
	}
	if numbered(labels) || hexRun(strings.ToLower(cand)) || hexChunk(strings.ReplaceAll(cand, ".", "-")) || longNumber.MatchString(cand) {
		return false
	}
	for i, l := range labels[:n-suffix] {
		parts := cut(typed[i])
		bare := strings.ReplaceAll(l, "-", "")
		if m.privateIn(l, parts) || deniedWords[bare] {
			return false
		}
		for _, p := range parts {
			if deniedWords[p] {
				return false
			}
		}
		for p := range m.private {
			if len(p) >= 4 && strings.Contains(bare, p) || strings.HasPrefix(bare, p) && !safeWord(bare) {
				return false
			}
		}
	}
	return true
}

var digitRun = regexp.MustCompile(`[0-9]+`)

// numbered reports digits in more than one label, or more than one number in a
// label: the shape of an address or a MAC, not of a name such as 9gag.
func numbered(labels []string) bool {
	with := 0
	for _, l := range labels {
		switch len(digitRun.FindAllString(l, 2)) {
		case 0:
		case 1:
			with++
		default:
			return true
		}
	}
	return with > 1
}

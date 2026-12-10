package pseudo

import (
	"net/netip"
	"sort"
	"strings"
)

const hexSeparators = ":-_ "

type group struct{ s, e int }

// octet is one octet of a chain: the bytes it covers, its two hex digits, the
// group it came from, and whether it is only the end of a longer group.
type octet struct {
	s, e int
	v    string
	g    int
	part bool
}

func (m *Map) hasDUID(hx string) bool {
	e := m.hex[hx]
	return e != nil && len(hx) > 12
}

func glued(text string, pos int, before bool) bool {
	var r rune
	if before {
		if pos == 0 {
			return false
		}
		r = lastRune(text[:pos])
	} else {
		if pos >= len(text) {
			return false
		}
		r = firstRune(text[pos:])
	}
	return isWordRune(r)
}

// hexPass masks MACs and DUIDs: octets joined by colons, dashes, underscores,
// spaces or a mix of them, four- and six-digit groups, dotted triplets, and
// bare hex words. The ones the config knows are found in any of those forms,
// even glued to a word. Others need the shape of an address: a run of octets
// joined by colons, dashes or underscores, a run of two-digit octets joined by
// spaces that has both a letter and a digit in it, or three four-digit or two
// six-digit groups with a letter in them, so times, dates and port lists stay
// text.
func (m *Map) hexPass(text string) ([]repl, error) {
	var rs []repl
	for _, r := range runs(text, func(c byte) bool { return isHex(c) || strings.IndexByte(":.-_ ", c) >= 0 }) {
		s, e := r[0], r[1]
		for s < e && strings.IndexByte(".:-_ ", text[s]) >= 0 {
			s++
		}
		for e > s && strings.IndexByte(".:-_ ", text[e-1]) >= 0 {
			e--
		}
		if s < e {
			rs = append(rs, m.hexRun(text, s, e)...)
		}
	}
	return rs, nil
}

func isOctet(s string) bool {
	if len(s) < 1 || len(s) > 2 {
		return false
	}
	return allHex(s)
}

func octetItem(text string, g group, gi int) (octet, bool) {
	w := text[g.s:g.e]
	if !isOctet(w) {
		return octet{}, false
	}
	return octet{g.s, g.e, padOctets([]string{w}), gi, false}, true
}

// edgeItem reads the two digits at the near end of a longer hex group as an
// octet, for a chain that starts or ends inside a word: the 00 of "mac00-00-...".
func edgeItem(text string, g group, gi int, first bool) (octet, bool) {
	w := text[g.s:g.e]
	if len(w) < 3 || !allHex(w) {
		return octet{}, false
	}
	if first {
		return octet{g.e - 2, g.e, strings.ToLower(w[len(w)-2:]), gi, true}, true
	}
	return octet{g.s, g.s + 2, strings.ToLower(w[:2]), gi, true}, true
}

// splitGroups cuts text[s:e] at single separators; join[i] is the one between
// group i-1 and group i, or 0 when the gap is wider.
func splitGroups(text string, s, e int, seps string) ([]group, []byte) {
	var gs []group
	var join []byte
	prev := -1
	for i := s; i < e; {
		if strings.IndexByte(seps, text[i]) >= 0 {
			i++
			continue
		}
		j := i
		for j < e && strings.IndexByte(seps, text[j]) < 0 {
			j++
		}
		var jn byte
		if len(gs) > 0 && i-prev == 1 {
			jn = text[prev]
		}
		gs = append(gs, group{i, j})
		join = append(join, jn)
		prev, i = j, j
	}
	return gs, join
}

// hexRun masks the known values of a run first, then reads only the bytes
// they left for values the config does not know.
func (m *Map) hexRun(text string, s, e int) []repl {
	known := m.knownChains(text, s, e)
	sort.Slice(known, func(i, j int) bool { return known[i].start < known[j].start })
	rs := known
	at := s
	for _, r := range append(known, repl{start: e, end: e}) {
		if r.start > at {
			rs = append(rs, m.unknownRun(text, at, r.start)...)
		}
		at = max(at, r.end)
	}
	return rs
}

func (m *Map) unknownRun(text string, s, e int) []repl {
	for s < e && strings.IndexByte(".:-_ ", text[s]) >= 0 {
		s++
	}
	for e > s && strings.IndexByte(".:-_ ", text[e-1]) >= 0 {
		e--
	}
	if s >= e {
		return nil
	}
	gs, join := splitGroups(text, s, e, hexSeparators)
	used := make([]bool, len(gs))
	rs := m.unknownChains(text, gs, join, used, false)
	rs = append(rs, m.unknownChains(text, gs, join, used, true)...)
	rs = append(rs, m.wideGroups(text, gs, join, used)...)
	for i, g := range gs {
		if !used[i] {
			rs = append(rs, m.dotted(text, g)...)
		}
	}
	return rs
}

// wideGroups reads a MAC written as three groups of four digits joined by
// dashes, underscores or spaces, or two groups of six joined by a dash, a
// colon, an underscore or a space. A longer run of such groups is one value,
// and its first and last group may run on into a word ("mac0000-5e00-5399",
// where the hex letters of mac join the first group).
// It needs a letter, and spaced groups a digit too, so a date such as
// 2026-1209-1530 or a list of ports stays text.
func (m *Map) wideGroups(text string, gs []group, join []byte, used []bool) []repl {
	var rs []repl
	for _, f := range []struct {
		min, width int
		seps       string
	}{{3, 4, "-_ "}, {2, 6, "-:_ "}} {
		width := func(i int) int { return gs[i].e - gs[i].s }
		hexAt := func(i int) bool { return !used[i] && allHex(text[gs[i].s:gs[i].e]) }
		for i := 0; i+f.min <= len(gs); i++ {
			sep := join[i+1]
			if !hexAt(i) || width(i) < f.width || width(i) > f.width && !glued(text, gs[i].s, true) ||
				sep == 0 || strings.IndexByte(f.seps, sep) < 0 {
				continue
			}
			j := i + 1
			for j < len(gs) && join[j] == sep && hexAt(j) && width(j) == f.width {
				j++
			}
			st, en := gs[i].s+width(i)-f.width, gs[j-1].e
			if j < len(gs) && join[j] == sep && hexAt(j) && width(j) > f.width && glued(text, gs[j].e, false) {
				en = gs[j].s + f.width
				j++
			}
			var hx strings.Builder
			for k := i; k < j; k++ {
				hx.WriteString(strings.ToLower(text[max(gs[k].s, st):min(gs[k].e, en)]))
			}
			w := hx.String()
			if j-i < f.min || !strings.ContainsAny(w, "abcdef") || sep == ' ' && !strings.ContainsAny(w, "0123456789") {
				continue
			}
			for k := i; k < j; k++ {
				used[k] = true
			}
			rs = append(rs, repl{st, en, m.hexToken(w)})
			i = j - 1
		}
	}
	return rs
}

func overlaps(rs []repl, s, e int) bool {
	for _, r := range rs {
		if s < r.end && r.start < e {
			return true
		}
	}
	return false
}

// knownChains finds the MACs and DUIDs of the config in any grouping: octets,
// four-digit or six-digit groups, joined by single separators of any kind, with
// a group of three or more digits allowed to run on into a word
// ("mac0000-5e00-5301", "0000-5e00-5301ab").
func (m *Map) knownChains(text string, s, e int) []repl {
	gs, join := splitGroups(text, s, e, hexSeparators+".")
	var rs []repl
	for lo := 0; lo < len(gs); {
		hi := lo + 1
		for hi < len(gs) && join[hi] != 0 {
			hi++
		}
		rs = append(rs, m.knownRun(text, gs[lo:hi])...)
		lo = hi
	}
	return rs
}

func (m *Map) knownRun(text string, gs []group) []repl {
	var c []byte
	var from, to []int
	starts := map[int]bool{}
	ends := map[int]bool{}
	for _, g := range gs {
		w := text[g.s:g.e]
		starts[len(c)] = true
		if len(w) == 1 {
			c = append(c, '0')
			from, to = append(from, g.s), append(to, g.s)
		}
		for k := 0; k < len(w); k++ {
			c = append(c, w[k]|0x20)
			from, to = append(from, g.s+k), append(to, g.s+k+1)
		}
		ends[len(c)] = true
	}
	if len(c) < 12 {
		return nil
	}
	// A long group may be a word the value starts or ends in.
	o := 0
	for _, g := range gs {
		n := g.e - g.s
		if n == 1 {
			o++
		}
		if n >= 3 {
			for k := o; k <= o+n; k++ {
				starts[k], ends[k] = true, true
			}
		}
		o += n
	}
	type hit struct {
		o  int
		hx string
	}
	var hits []hit
	cs := string(c)
	for hx := range m.hex {
		if len(hx) < 12 || len(hx) > len(cs) {
			continue
		}
		for off := 0; off+len(hx) <= len(cs); off++ {
			k := strings.Index(cs[off:], hx)
			if k < 0 {
				break
			}
			off += k
			if starts[off] && ends[off+len(hx)] {
				hits = append(hits, hit{off, hx})
			}
		}
	}
	sort.Slice(hits, func(a, b int) bool {
		if len(hits[a].hx) != len(hits[b].hx) {
			return len(hits[a].hx) > len(hits[b].hx)
		}
		if hits[a].o != hits[b].o {
			return hits[a].o < hits[b].o
		}
		return hits[a].hx < hits[b].hx
	})
	var rs []repl
	for _, h := range hits {
		st, en := from[h.o], to[h.o+len(h.hx)-1]
		if !overlaps(rs, st, en) {
			rs = append(rs, repl{st, en, m.hexToken(h.hx)})
		}
	}
	return rs
}

// unknownChains finds addresses the config does not know: octets joined by
// colons, dashes or underscores, or, when spaced, joined by single spaces.
func (m *Map) unknownChains(text string, gs []group, join []byte, used []bool, spaced bool) []repl {
	var rs []repl
	ok := func(i int) bool { return !used[i] && isOctet(text[gs[i].s:gs[i].e]) }
	linked := func(i int) bool {
		if spaced {
			return join[i] == ' '
		}
		return join[i] != 0 && join[i] != ' '
	}
	for lo := 0; lo < len(gs); {
		if !ok(lo) {
			lo++
			continue
		}
		hi := lo + 1
		for hi < len(gs) && ok(hi) && linked(hi) {
			hi++
		}
		rs = append(rs, m.readChain(text, gs, join, lo, hi, used, spaced)...)
		lo = hi
	}
	return rs
}

// colonBefore and colonAfter tell that a colon chain has more hex groups or
// colons beyond its edge colon: part of an IPv6 address.
func colonBefore(text string, pos int) bool {
	return pos >= 2 && text[pos-1] == ':' && (isHex(text[pos-2]) || text[pos-2] == ':')
}

func colonAfter(text string, end int) bool {
	return end+1 < len(text) && text[end] == ':' && (isHex(text[end+1]) || text[end+1] == ':')
}

func (m *Map) readChain(text string, gs []group, join []byte, lo, hi int, used []bool, spaced bool) []repl {
	n := hi - lo
	if n < 5 || spaced && n < 6 {
		return nil
	}
	its := make([]octet, 0, n+1)
	for i := lo; i < hi; i++ {
		it, _ := octetItem(text, gs[i], i)
		its = append(its, it)
	}
	if !spaced {
		colons := true
		for i := lo + 1; i < hi; i++ {
			colons = colons && join[i] == ':'
		}
		if colons {
			a := text[its[0].s:its[n-1].e]
			if colonBefore(text, its[0].s) || colonAfter(text, its[n-1].e) {
				return nil
			}
			if _, err := netip.ParseAddr(a); err == nil {
				return nil
			}
		}
		its = extendChain(text, gs, join, lo, hi, used, its)
	}
	if spaced {
		// A word of letters beside the run, such as the de of "puertos de 20 21
		// 22 23 25 53", is no part of an address.
		for len(its) > 0 && !strings.ContainsAny(its[0].v, "0123456789") {
			its = its[1:]
		}
		for len(its) > 0 && !strings.ContainsAny(its[len(its)-1].v, "0123456789") {
			its = its[:len(its)-1]
		}
		if len(its) < 6 {
			return nil
		}
	}
	from, to := 0, len(its)
	if glued(text, its[0].s, true) {
		from++
	}
	if glued(text, its[len(its)-1].e, false) {
		to--
	}
	wins := [][2]int{{from, to}}
	// A glued octet of two digits may still belong to the address: "xx00-00-...".
	// One digit is more likely the end of a word, as the e of "the".
	if (from == 0 || its[0].e-its[0].s == 2) && (to == len(its) || its[len(its)-1].e-its[len(its)-1].s == 2) {
		wins = append(wins, [2]int{0, len(its)})
	}
	for _, w := range wins {
		var rs []repl
		for _, sg := range chainSegments(its, w[0], w[1], spaced) {
			part := its[sg[0]:sg[1]]
			if !plausible(text, part, spaced) {
				continue
			}
			var hx strings.Builder
			for _, it := range part {
				hx.WriteString(it.v)
				used[it.g] = used[it.g] || !it.part
			}
			rs = append(rs, repl{part[0].s, part[len(part)-1].e, m.hexToken(hx.String())})
		}
		if len(rs) > 0 {
			return rs
		}
	}
	return nil
}

// extendChain adds the digits a word holds next to a chain of five or more
// octets joined by dashes or underscores, as the 00 of "mac00-00-5e-00-53-99". It needs a letter
// in the result, so a timestamp such as 2026-12-09-08-30-15 stays text.
func extendChain(text string, gs []group, join []byte, lo, hi int, used []bool, its []octet) []octet {
	letters := func(l []octet, g group) bool {
		for _, it := range l {
			if strings.ContainsAny(it.v, "abcdef") {
				return true
			}
		}
		return strings.ContainsAny(text[g.s:g.e], "abcdefABCDEF")
	}
	if lo > 0 && !used[lo-1] && (join[lo] == '-' || join[lo] == '_') {
		if it, ok := edgeItem(text, gs[lo-1], lo-1, true); ok && letters(its, gs[lo-1]) {
			return append([]octet{it}, its...)
		}
	}
	if hi < len(gs) && !used[hi] && (join[hi] == '-' || join[hi] == '_') {
		if it, ok := edgeItem(text, gs[hi], hi, false); ok && letters(its, gs[hi]) {
			return append(its, it)
		}
	}
	return its
}

// chainSegments picks the parts of its[from:to] that can be an address: the
// whole window when it holds exactly six octets, or more with a letter or a
// two-digit octet in them, else each maximal run of at least six two-digit
// octets. A run of short digits such as 1-2-3-4-5-6-7 stays text.
func chainSegments(its []octet, from, to int, spaced bool) [][2]int {
	if !spaced && (to-from == 6 || to-from > 6 && (hexLetter(its[from:to]) || twoDigits(its[from:to]))) {
		return [][2]int{{from, to}}
	}
	var out [][2]int
	for i := from; i < to; {
		if its[i].e-its[i].s != 2 {
			i++
			continue
		}
		j := i
		for j < to && its[j].e-its[j].s == 2 {
			j++
		}
		if j-i >= 6 {
			out = append(out, [2]int{i, j})
		}
		i = j
	}
	return out
}

// plausible keeps times and counts as text: a run joined by spaces needs a
// letter and a digit, one joined by more than one kind of separator a letter.
func plausible(text string, its []octet, spaced bool) bool {
	letter, digit := false, false
	for _, it := range its {
		for i := 0; i < len(it.v); i++ {
			if it.v[i] >= 'a' {
				letter = true
			} else {
				digit = true
			}
		}
	}
	if spaced {
		return letter && digit
	}
	for i := 1; i < len(its); i++ {
		if text[its[i-1].e] != text[its[0].e] && !letter {
			return false
		}
	}
	return true
}

func twoDigits(its []octet) bool {
	for _, it := range its {
		if it.e-it.s == 2 {
			return true
		}
	}
	return false
}

func hexLetter(its []octet) bool {
	for _, it := range its {
		if strings.ContainsAny(it.v, "abcdef") {
			return true
		}
	}
	return false
}

func padOctets(groups []string) string {
	var b strings.Builder
	for _, g := range groups {
		if len(g) == 1 {
			b.WriteByte('0')
		}
		b.WriteString(strings.ToLower(g))
	}
	return b.String()
}

// dotted reads a group with dots in it: the aabb.ccdd.eeff form, wherever three
// four-digit pieces sit together, and bare hex words between the dots. The first
// or last piece may be the end or start of a longer word: "mac0000.5e00.5399".
func (m *Map) dotted(text string, g group) []repl {
	var ps []group
	start := g.s
	for i := g.s; i <= g.e; i++ {
		if i == g.e || text[i] == '.' {
			if i > start {
				ps = append(ps, group{start, i})
			}
			start = i + 1
		}
	}
	var rs []repl
	taken := make([]bool, len(ps))
	for i := 0; i+3 <= len(ps); i++ {
		var hx string
		var st, en int
		ok := true
		for k := i; k < i+3 && ok; k++ {
			s, e := ps[k].s, ps[k].e
			ok = !taken[k] && allHex(text[s:e]) && (k == i || s-ps[k-1].e == 1)
			if ok && k == i && e-s > 4 {
				s = e - 4
			}
			if ok && k == i+2 && e-s > 4 {
				e = s + 4
			}
			ok = ok && e-s == 4
			if k == i {
				st = s
			}
			en = e
			hx += strings.ToLower(text[s:e])
		}
		if ok {
			for k := i; k < i+3; k++ {
				taken[k] = true
			}
			rs = append(rs, repl{st, en, m.hexToken(hx)})
		}
	}
	for i, p := range ps {
		if !taken[i] {
			rs = append(rs, m.bare(text, p.s, p.e)...)
		}
	}
	return rs
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			return false
		}
	}
	return true
}

// bare reads a word of hex digits: 12 digits are a MAC, 14 or more an even DUID
// with a letter in it or a DUID the config knows. A known MAC or DUID is also
// found inside a longer word.
func (m *Map) bare(text string, s, e int) []repl {
	w := strings.ToLower(text[s:e])
	if len(w) < 12 || !allHex(w) {
		return nil
	}
	left := glued(text, s, true)
	if left && s >= 2 && (text[s-1] == 'x' || text[s-1] == 'X') && text[s-2] == '0' && !glued(text, s-2, true) {
		left = false
	}
	if !left && !glued(text, e, false) {
		switch {
		case len(w) == 12:
			return []repl{{s, e, m.hexToken(w)}}
		case len(w) >= 14 && len(w)%2 == 0 && (strings.ContainsAny(w, "abcdef") || m.hasDUID(w)):
			return []repl{{s, e, m.hexToken(w)}}
		}
	}
	best, bestAt := "", -1
	for hx := range m.hex {
		i := strings.Index(w, hx)
		if i < 0 {
			continue
		}
		if bestAt < 0 || i < bestAt || i == bestAt && len(hx) > len(best) {
			best, bestAt = hx, i
		}
	}
	if bestAt < 0 {
		return nil
	}
	return []repl{{s + bestAt, s + bestAt + len(best), m.hexToken(best)}}
}

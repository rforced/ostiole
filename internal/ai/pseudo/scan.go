package pseudo

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	reservedFullRe = regexp.MustCompile(`(ZONE|IFACE|NET|HOST|ADDR|MAC|DUID|ALIAS|DOMAIN|NAME|SCHED|GW|PEER|RULE|FWD|ONAT|NEW)_[0-9]+`)
	v4RunRe        = regexp.MustCompile(`[0-9]+(?:\.[0-9]+)+`)
	v4FullRe       = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){3}`)
	v4UnderRe      = regexp.MustCompile(`[0-9]+(?:_[0-9]+){3}`)
	v4WildRe       = regexp.MustCompile(`(?:[0-9]+|\*|[xX])(?:\.(?:[0-9]+|\*|[xX]))+`)
	domainRunRe    = regexp.MustCompile(`[\p{L}\p{N}\p{M}_-]+(?:\.[\p{L}\p{N}\p{M}_-]+)+`)
)

// seg is a stretch of the question: clear text, a stand-in, or a public
// domain kept whole.
type seg struct {
	text   string
	masked bool
	kept   bool
}

// repl replaces text[start:end] with tok, or keeps it whole when tok is empty.
type repl struct {
	start, end int
	tok        string
}

// Question scans the user's question and returns it with stand-ins. Call it
// before Context. A word goes out in clear only when it is on a safe list and
// no part of a name here; any other word is withheld as a NAME_k.
func (m *Map) Question(q string) (text string, ambiguous []string, err error) {
	if m.overflow {
		return "", nil, m.overflowError()
	}
	q = foldText(q)
	if tok := reservedFullRe.FindString(q); tok != "" {
		return "", nil, refuse("The question contains %s, a reserved stand-in name. Reword it.", tok)
	}
	segs := []seg{{text: q}}
	for _, pass := range []func(string) ([]repl, error){m.hexPass, m.v6Pass, m.v4Pass, m.domainPass} {
		if segs, err = eachText(segs, pass); err != nil {
			return "", nil, err
		}
	}
	amb := map[string]bool{}
	if segs, err = eachText(segs, func(t string) ([]repl, error) { return m.namePass(t, amb) }); err != nil {
		return "", nil, err
	}
	segs = m.allowPass(segs)
	var b strings.Builder
	for _, s := range segs {
		b.WriteString(s.text)
	}
	for a := range amb {
		ambiguous = append(ambiguous, a)
	}
	sort.Strings(ambiguous)
	if m.overflow {
		return "", nil, m.overflowError()
	}
	return b.String(), ambiguous, nil
}

func eachText(segs []seg, pass func(string) ([]repl, error)) ([]seg, error) {
	var out []seg
	for _, s := range segs {
		if s.masked || s.kept {
			out = append(out, s)
			continue
		}
		rs, err := pass(s.text)
		if err != nil {
			return nil, err
		}
		sort.Slice(rs, func(i, j int) bool { return rs[i].start < rs[j].start })
		at := 0
		for _, r := range rs {
			if r.start < at {
				continue
			}
			if r.start > at {
				out = append(out, seg{text: s.text[at:r.start]})
			}
			if r.tok == "" {
				out = append(out, seg{text: s.text[r.start:r.end], kept: true})
			} else {
				out = append(out, seg{text: r.tok, masked: true})
			}
			at = r.end
		}
		if at < len(s.text) {
			out = append(out, seg{text: s.text[at:]})
		}
	}
	return out, nil
}

func unreadable(s string) error {
	return refuse("%s looks like an address Ostiole cannot read. Write it in full, like 192.168.1.0/24, or leave it out.", s)
}

func runs(text string, in func(byte) bool) [][2]int {
	var out [][2]int
	for i := 0; i < len(text); {
		if !in(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && in(text[j]) {
			j++
		}
		out = append(out, [2]int{i, j})
		i = j
	}
	return out
}

func lastRune(s string) rune {
	r, _ := utf8.DecodeLastRuneInString(s)
	return r
}

func firstRune(s string) rune {
	r, _ := utf8.DecodeRuneInString(s)
	return r
}

func (m *Map) hexToken(hx string) string {
	e := m.hex[hx]
	if e == nil {
		k := MAC
		if len(hx) > 12 {
			k = DUID
		}
		e = m.mint(k)
		e.name = hexText(hx)
		m.hex[hx] = e
	}
	e.touched = true
	return e.tok
}

func parseV6(c string) (netip.Prefix, netip.Addr, bool) {
	if p, err := netip.ParsePrefix(c); err == nil {
		return p, netip.Addr{}, true
	}
	if a, err := netip.ParseAddr(c); err == nil {
		return netip.Prefix{}, a, true
	}
	return netip.Prefix{}, netip.Addr{}, false
}

func (m *Map) v6Pass(text string) ([]repl, error) {
	var rs []repl
	for _, r := range runs(text, func(c byte) bool { return isHex(c) || c == ':' || c == '.' || c == '/' }) {
		s, e := r[0], r[1]
		// Hex glued to a word belongs to the word: the a of anna:2001:db8::1.
		if glued(text, s, true) {
			for s < e && isHex(text[s]) {
				s++
			}
		}
		if glued(text, e, false) {
			for e > s && isHex(text[e-1]) {
				e--
			}
		}
		if strings.Count(text[s:e], ":") < 2 {
			continue
		}
		if rep, ok := m.v6Try(text, s, e); ok {
			// A digit given to the word may have been the address's own, and
			// so may letters the address ends at.
			if strings.ContainsAny(text[r[0]:s]+text[e:r[1]], "0123456789") || e < r[1] && rep.end == e {
				return nil, unreadable(wordAround(text, r[0], r[1]))
			}
			if short := shortV6RangeEnd(text[rep.end:]); short != "" {
				return nil, unreadable(text[rep.start:rep.end] + short)
			}
			rs = append(rs, rep)
			continue
		}
		core := strings.Trim(text[s:e], ".:/")
		bad := strings.Contains(core, "::") || strings.Count(core, ":") >= 5
		for _, g := range strings.Split(core, ":") {
			bad = bad || len(g) >= 3
		}
		if bad {
			return nil, unreadable(strings.Trim(text[s:e], "/."))
		}
	}
	return rs, nil
}

// shortV6RangeEnd returns the text of a range end cut short after an IPv6
// address, as in "2001:db8::10-20", or an empty string.
func shortV6RangeEnd(rest string) string {
	t := strings.TrimLeft(rest, " ")
	if !strings.HasPrefix(t, "-") {
		return ""
	}
	u := strings.TrimLeft(t[1:], " ")
	n := 0
	for n < len(u) && isHex(u[n]) {
		n++
	}
	if n == 0 || n > 4 || n < len(u) && (u[n] == ':' || u[n] == '.' || isWordRune(firstRune(u[n:]))) {
		return ""
	}
	// Set apart by spaces, a word of hex letters is prose: "- a printer".
	if (len(t) != len(rest) || len(u) != len(t)-1) && !strings.ContainsAny(u[:n], "0123456789") {
		return ""
	}
	return rest[:len(rest)-len(u)] + u[:n]
}

func (m *Map) v6Try(text string, s, e int) (repl, bool) {
	starts := []int{s}
	t := s
	for t < e && (text[t] == '.' || text[t] == '/' || text[t] == ':' && (t+1 >= e || text[t+1] != ':')) {
		t++
	}
	if t != s {
		starts = append(starts, t)
	}
	for _, st := range starts {
		for en := e; en > st; en-- {
			if en < e && strings.IndexByte(".:/", text[en]) < 0 {
				break
			}
			if p, a, ok := parseV6(text[st:en]); ok {
				if p.IsValid() {
					return repl{st, en, m.literalNet(p).tok}, true
				}
				return repl{st, en, m.literalAddr(a).tok}, true
			}
		}
	}
	return repl{}, false
}

func (m *Map) literalNet(p netip.Prefix) *entity {
	e := m.netEntity(normPrefix(p))
	e.touched = true
	return e
}

func (m *Map) literalAddr(a netip.Addr) *entity {
	a = normAddr(a)
	e := m.addrs[a]
	if e == nil {
		e = m.addrEntity(a)
		e.of = m.hostAddr[a]
	}
	e.touched = true
	return e
}

func (m *Map) literalRange(lo, hi netip.Addr) *entity {
	e := m.rangeEntity(lo, hi)
	e.touched = true
	return e
}

func (m *Map) v4Pass(text string) ([]repl, error) {
	if w := wildcardV4(text); w != "" {
		return nil, unreadable(w)
	}
	var rs []repl
	for _, r := range v4UnderRe.FindAllStringIndex(text, -1) {
		s, e := r[0], r[1]
		if s > 0 && (isDigit(text[s-1]) || text[s-1] == '_') || e < len(text) && (isDigit(text[e]) || text[e] == '_') {
			continue
		}
		a, err := netip.ParseAddr(strings.ReplaceAll(text[s:e], "_", "."))
		if err != nil {
			continue
		}
		if k := prefixLen(text[e:]); k > 0 {
			p, err := netip.ParsePrefix(a.String() + text[e:e+k])
			if err != nil || trailsAddress(text[e+k:]) {
				return nil, unreadable(text[s : e+k])
			}
			rs = append(rs, repl{s, e + k, m.literalNet(p).tok})
			continue
		}
		rs = append(rs, repl{s, e, m.literalAddr(a).tok})
	}
	last := 0
	for _, r := range v4RunRe.FindAllStringIndex(text, -1) {
		s, e := r[0], r[1]
		if s < last {
			continue
		}
		cand := text[s:e]
		n := strings.Count(cand, ".") + 1
		if n < 3 {
			continue
		}
		a, err := netip.ParseAddr(cand)
		if n != 4 || err != nil {
			return nil, unreadable(cand)
		}
		rest := text[e:]
		switch {
		case len(rest) > 1 && rest[0] == '/' && isDigit(rest[1]):
			k := 1
			for k < len(rest) && isDigit(rest[k]) {
				k++
			}
			full := cand + rest[:k]
			p, err := netip.ParsePrefix(full)
			if err != nil {
				return nil, unreadable(full)
			}
			if trailsAddress(rest[k:]) {
				return nil, unreadable(full)
			}
			rs = append(rs, repl{s, e + k, m.literalNet(p).tok})
			last = e + k
		case len(rest) > 1 && rest[0] == '-' && v4FullRe.MatchString(rest[1:]):
			second := v4FullRe.FindString(rest[1:])
			hi, err := netip.ParseAddr(second)
			end := e + 1 + len(second)
			if err != nil || trailsAddress(text[end:]) {
				return nil, unreadable(text[s:end])
			}
			rs = append(rs, repl{s, end, m.literalRange(a, hi).tok})
			last = end
		case len(rest) > 1 && rest[0] == '-' && isDigit(rest[1]):
			return nil, unreadable(cand + "-" + digitsOf(rest[1:]))
		default:
			if short := spacedShortRange(rest); short != "" {
				return nil, unreadable(cand + short)
			}
			rs = append(rs, repl{s, e, m.literalAddr(a).tok})
			last = e
		}
	}
	return rs, nil
}

// prefixLen returns the length of a /bits at the start of rest, or 0.
func prefixLen(rest string) int {
	if len(rest) < 2 || rest[0] != '/' || !isDigit(rest[1]) {
		return 0
	}
	k := 1
	for k < len(rest) && isDigit(rest[k]) {
		k++
	}
	return k
}

// spacedShortRange returns the text of a range end cut short and set apart by
// spaces, as in "192.168.1.10 - 20".
func spacedShortRange(rest string) string {
	t := strings.TrimLeft(rest, " ")
	if !strings.HasPrefix(t, "-") {
		return ""
	}
	u := strings.TrimLeft(t[1:], " ")
	if len(t) == len(rest) && len(u) == len(t)-1 || u == "" || !isDigit(u[0]) || v4FullRe.MatchString(u) {
		return ""
	}
	return rest[:len(rest)-len(u)] + digitsOf(u)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func digitsOf(s string) string {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return s[:i]
}

// wordAround widens text[s:e] to the letters and digits glued to it.
func wordAround(text string, s, e int) string {
	for s > 0 && isAlnum(text[s-1]) {
		s--
	}
	for e < len(text) && isAlnum(text[e]) {
		e++
	}
	return strings.Trim(text[s:e], "/.")
}

func isAlnum(c byte) bool {
	return isDigit(c) || c|0x20 >= 'a' && c|0x20 <= 'z'
}

// trailsAddress reports whether text goes on like an address that was cut
// short: a length, another group, a wildcard or another range end.
func trailsAddress(rest string) bool {
	if len(rest) < 2 {
		return false
	}
	switch rest[0] {
	case '/', '-':
		return isDigit(rest[1])
	case '.':
		return isDigit(rest[1]) || rest[1] == '*' || rest[1] == 'x' || rest[1] == 'X'
	}
	return false
}

// wildcardV4 finds a dotted-decimal pattern with a wildcard group, such as
// 192.168.*.* or 203.0.x.x, and returns it.
func wildcardV4(text string) string {
	for _, r := range v4WildRe.FindAllStringIndex(text, -1) {
		s, e := r[0], r[1]
		if glued(text, s, true) || glued(text, e, false) {
			continue
		}
		digits, stars, xs := 0, 0, 0
		for _, g := range strings.Split(text[s:e], ".") {
			switch g {
			case "*":
				stars++
			case "x", "X":
				xs++
			default:
				digits++
			}
		}
		if stars > 0 && digits > 0 || xs > 0 && (digits >= 2 || digits >= 1 && digits+xs >= 4) {
			return text[s:e]
		}
	}
	return ""
}

func (m *Map) domainPass(text string) ([]repl, error) {
	var rs []repl
	for _, r := range domainRunRe.FindAllStringIndex(text, -1) {
		s, e := r[0], r[1]
		for s < e && text[s] == '-' {
			s++
		}
		for e > s && text[e-1] == '-' {
			e--
		}
		cand := text[s:e]
		if !strings.Contains(cand, ".") {
			continue
		}
		key := asciiName(cand)
		suffix := key
		var dom *entity
		for {
			if dom = m.domains[suffix]; dom != nil {
				break
			}
			i := strings.IndexByte(suffix, '.')
			if i < 0 {
				break
			}
			suffix = suffix[i+1:]
		}
		if dom == nil {
			if !joinedBefore(text, s, cand) && m.keepDomain(cand) {
				rs = append(rs, repl{start: s, end: e})
			}
			continue
		}
		tok := dom
		if prefix := strings.TrimSuffix(key[:len(key)-len(suffix)], "."); prefix != "" {
			if tok = m.hostByLabel(prefix, suffix); tok == nil {
				tok = m.nameUnder(key, strings.ToLower(cand), dom)
			}
		}
		tok.touched = true
		rs = append(rs, repl{s, e, tok.tok})
	}
	return rs, nil
}

// joinedBefore reports a candidate whose first label holds a digit and that
// marks other than a space or a comma tie to a word before it, as the 50.com
// of 1..50.com: the end of a longer run, not a domain.
func joinedBefore(text string, s int, cand string) bool {
	k := s
	for k > 0 {
		r, n := utf8.DecodeLastRuneInString(text[:k])
		if isWordRune(r) || unicode.IsSpace(r) || r == ',' {
			break
		}
		k -= n
	}
	first, _, _ := strings.Cut(cand, ".")
	return k < s && k > 0 && isWordRune(lastRune(text[:k])) && strings.ContainsAny(first, "0123456789")
}

func (m *Map) hostByLabel(label, domain string) *entity {
	var best *entity
	for _, h := range m.hostLabel[label] {
		if !h.domains[domain] {
			continue
		}
		if best == nil || (h.admin != "") && best.admin == "" || (h.admin != "") == (best.admin != "") && h.n < best.n {
			best = h
		}
	}
	return best
}

func (m *Map) nameUnder(key, shown string, dom *entity) *entity {
	if e := m.names[key]; e != nil {
		return e
	}
	e := m.mint(Name)
	e.name, e.under = shown, dom
	m.names[key] = e
	return e
}

const separators = " \t-_.'’:/"

func (m *Map) namePass(text string, amb map[string]bool) ([]repl, error) {
	type word struct {
		start, end int
		fold       string
	}
	var ws []word
	inContraction := contractionSpans(text)
	start := -1
	flush := func(end int) {
		if start >= 0 {
			ws = append(ws, word{start, end, foldWord(text[start:end])})
			start = -1
		}
	}
	for i, r := range text {
		if isWordRune(r) && !inContraction[i] {
			if start < 0 {
				start = i
			}
		} else {
			flush(i)
		}
	}
	flush(len(text))
	if len(ws) == 0 || m.maxWords == 0 {
		return nil, nil
	}
	gapOK := make([]bool, len(ws))
	for i := 0; i+1 < len(ws); i++ {
		gapOK[i] = strings.Trim(text[ws[i].end:ws[i+1].start], separators) == ""
	}
	type span struct {
		i, l     int
		best     *nameEntry
		tie      bool
		drop     bool
		rlo, rhi int
		// stretch is the typed text of the overlapping admin names this span
		// was cut from, when it was.
		stretch string
	}
	key := func(i, l int) string {
		parts := make([]string, l)
		for j := range parts {
			parts[j] = ws[i+j].fold
		}
		return strings.Join(parts, " ")
	}
	joined := func(i, l int) bool {
		for j := i; j < i+l-1; j++ {
			if !gapOK[j] {
				return false
			}
		}
		return true
	}
	typed := func(lo, hi int) string { return text[ws[lo].start:ws[hi-1].end] }
	gapsAre := func(i, l int, want []string) bool {
		if len(want) != l-1 {
			return false
		}
		for j := range want {
			if text[ws[i+j].end:ws[i+j+1].start] != want[j] {
				return false
			}
		}
		return true
	}

	// Admin names are matched first, longest first. A client's name only fills
	// the words no admin name took, so it never splits one.
	byStart := make([][]span, len(ws))
	for i := range ws {
		for l := min(m.maxWords, len(ws)-i); l >= 1; l-- {
			if !joined(i, l) {
				continue
			}
			var adm []*nameEntry
			for _, c := range m.idx[key(i, l)] {
				if c.admin {
					adm = append(adm, c)
				}
			}
			if len(adm) > 0 {
				best, tie := pick(adm)
				byStart[i] = append(byStart[i], span{i: i, l: l, best: best, tie: tie, rlo: i, rhi: i + l})
			}
		}
	}
	var admin []span
	owner := make([]int, len(ws))
	for i := range owner {
		owner[i] = -1
	}
	for i := 0; i < len(ws); {
		if len(byStart[i]) == 0 {
			i++
			continue
		}
		sp := byStart[i][0]
		for j := i; j < i+sp.l; j++ {
			owner[j] = len(admin)
		}
		admin = append(admin, sp)
		i += sp.l
	}
	// An admin name that only overlaps one taken is ambiguous: its words that
	// no taken name covers are masked as it, and the whole stretch is flagged.
	var rest []span
	for i := range byStart {
		for _, sp := range byStart[i] {
			if owner[sp.i] < 0 || admin[owner[sp.i]].i != sp.i || admin[owner[sp.i]].l != sp.l {
				rest = append(rest, sp)
			}
		}
	}
	sort.SliceStable(rest, func(a, b int) bool { return rest[a].l > rest[b].l })
	for _, sp := range rest {
		hit := map[int]bool{}
		for j := sp.i; j < sp.i+sp.l; j++ {
			if o := owner[j]; o >= 0 {
				hit[o] = true
			}
		}
		inside := false
		for o := range hit {
			inside = inside || admin[o].i <= sp.i && sp.i+sp.l <= admin[o].i+admin[o].l
		}
		if inside {
			continue
		}
		lo, hi := sp.i, sp.i+sp.l
		for o := range hit {
			lo, hi = min(lo, admin[o].rlo), max(hi, admin[o].rhi)
		}
		var fresh []int
		for j := sp.i; j < sp.i+sp.l; {
			if owner[j] >= 0 {
				j++
				continue
			}
			k := j
			for k < sp.i+sp.l && owner[k] < 0 {
				k++
			}
			r := sp
			r.i, r.l = j, k-j
			for x := j; x < k; x++ {
				owner[x] = len(admin)
			}
			fresh = append(fresh, len(admin))
			admin = append(admin, r)
			j = k
		}
		for o := range hit {
			admin[o].rlo, admin[o].rhi, admin[o].stretch = lo, hi, typed(lo, hi)
		}
		for _, o := range fresh {
			admin[o].rlo, admin[o].rhi, admin[o].stretch = lo, hi, typed(lo, hi)
		}
	}

	var lease []span
	for i := 0; i < len(ws); {
		took := false
		for l := min(m.maxWords, len(ws)-i); l >= 1 && !took; l-- {
			if !joined(i, l) {
				continue
			}
			cands := m.idx[key(i, l)]
			if len(cands) == 0 || pickedAdmin(cands) {
				continue
			}
			// A client's name that holds admin names whole is that device only
			// when it is typed the way the client wrote it, with its own
			// separators, and the name has a word that is not an admin's. One
			// that only overlaps an admin name, or sits inside it, never wins.
			swallowed, ok := map[int]bool{}, true
			for j := i; j < i+l && ok; j++ {
				if o := owner[j]; o >= 0 {
					a := admin[o]
					ok = a.rlo >= i && a.rhi <= i+l && a.l < l
					swallowed[o] = true
				}
			}
			if !ok {
				continue
			}
			if len(swallowed) > 0 {
				var own []*nameEntry
				for _, c := range cands {
					if gapsAre(i, l, c.gaps) {
						own = append(own, c)
					}
				}
				if len(own) == 0 {
					var free []string
					for j := i; j < i+l; j++ {
						if f := ws[j].fold; owner[j] < 0 && !functionWords[f] && !firewallWords[f] && (len(f) != 1 || f[0] >= utf8.RuneSelf) {
							free = append(free, text[ws[j].start:ws[j].end])
						}
					}
					best, _ := pick(cands)
					return nil, apart(typed(i, i+l), best.label, free)
				}
				cands = own
			}
			best, tie := pick(cands)
			same := true
			for o := range swallowed {
				admin[o].drop = true
				same = same && admin[o].best.ent == best.ent
			}
			if len(swallowed) > 0 && !same {
				m.deviceOver[typed(i, i+l)] = true
			}
			lease = append(lease, span{i: i, l: l, best: best, tie: tie})
			i += l
			took = true
		}
		if !took {
			i++
		}
	}
	var rs []repl
	for _, sp := range append(admin, lease...) {
		if sp.drop {
			continue
		}
		sp.best.ent.touched = true
		if sp.tie {
			amb[typed(sp.i, sp.i+sp.l)] = true
		}
		if sp.stretch != "" {
			amb[sp.stretch] = true
		}
		rs = append(rs, repl{ws[sp.i].start, ws[sp.i+sp.l-1].end, sp.best.ent.tok})
	}
	return rs, nil
}

var contractionRe = regexp.MustCompile(`\pL+'\pL+`)

// contractionSpans marks the bytes of the contractions in text, which no name
// is matched inside: a client Don does not take the don of don't.
func contractionSpans(text string) []bool {
	in := make([]bool, len(text))
	for _, r := range contractionRe.FindAllStringIndex(text, -1) {
		if contractions[strings.ToLower(text[r[0]:r[1]])] {
			for k := r[0]; k < r[1]; k++ {
				in[k] = true
			}
		}
	}
	return in
}

// apart refuses a client's name that holds admin names but is typed with
// other separators than its own: sent as it stands, its own words would go
// out in clear and the admin names would stand where the device was meant.
func apart(typed, name string, free []string) error {
	if len(free) == 0 {
		free = []string{typed}
	}
	return refuse("%s looks like the device %s. Write %s for the device, or leave out %s.",
		typed, name, name, strings.Join(free, " and "))
}

// pickedAdmin reports whether any candidate of a name was set by an admin.
func pickedAdmin(cands []*nameEntry) bool {
	for _, c := range cands {
		if c.admin {
			return true
		}
	}
	return false
}

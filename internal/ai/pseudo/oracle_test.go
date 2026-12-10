package pseudo

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"

	"ostiole/internal/model"
)

// The oracle is a reference for what may leave the box, written apart from
// the code it checks: its own splitter, exact matches against the list data,
// its own token and domain rules, and the private words it reads from the
// fixture itself. It uses no helper of the package.

var (
	oToken    = regexp.MustCompile(`(ZONE|IFACE|NET|HOST|ADDR|MAC|DUID|ALIAS|DOMAIN|NAME|SCHED|GW|PEER|RULE|FWD|ONAT)_[0-9]+`)
	oWord     = regexp.MustCompile(`[A-Za-z0-9'-]+`)
	oDomain   = regexp.MustCompile(`[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`)
	oLong     = regexp.MustCompile(`[0-9]{6,}`)
	oTime     = regexp.MustCompile(`^([0-9]{1,2}):([0-9]{2})(?::([0-9]{2}))?$`)
	oPair     = regexp.MustCompile(`^[0-9]{1,5}(?:[-:./][0-9]{1,5})?$`)
	oBits     = regexp.MustCompile(`^/([0-9]{1,3})$`)
	oPercent  = regexp.MustCompile(`^[0-9]{1,3}%$`)
	oUnit     = regexp.MustCompile(`^(?:[0-9]{1,5}(?:\.[0-9]{1,3})?|[0-9]{1,5}-[0-9]{1,5})([a-z]+)$`)
	oOrdinal  = regexp.MustCompile(`^[0-9]{1,3}([a-z]+)$`)
	oHour     = regexp.MustCompile(`^([0-9]{1,2})(?::([0-9]{2}))?(am|pm)?$`)
	oAttach   = regexp.MustCompile(`^(?:\]?:([0-9]{1,5})(?:-([0-9]{1,5}))?)?(?:/(?:([A-Za-z]+)|([0-9]{1,3})))?`)
	oPiece    = regexp.MustCompile(`[A-Z]+[a-z]*|[a-z]+|[0-9]+`)
	oNamePart = regexp.MustCompile(`\p{Lu}+\p{Ll}*|\p{Ll}+|\p{N}+`)
)

var (
	oUnits = oSet(`ms s sec secs min mins h hr hrs d k m g p kb mb gb tb kbit mbit gbit bps kbps mbps gbps hz khz mhz ghz gbe`)
	oWhole = oSet(`tcp+udp e.g i.e a.m p.m`)
)

var (
	oTLD = oSet(`com net org edu gov mil int info biz io dev app cloud site tech xyz tv cc co ai eu uk de fr nl es pt se dk fi
		pl cz ch ie ca au nz jp cn kr br mx ru ua tr za gr hu ro`)
	oSuffix2 = oSet(`co.uk org.uk me.uk ac.uk gov.uk ltd.uk plc.uk net.uk com.au net.au org.au edu.au gov.au id.au co.nz
		net.nz org.nz co.jp ne.jp or.jp com.br net.br org.br co.za co.in com.cn com.mx com.tr co.kr com.sg com.hk com.tw`)
)

func oSet(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

func oSafe(w string) bool {
	return functionWords[w] || firewallWords[w] || kindWords[w] || productWords[w] || vendorWords[w] ||
		netWords[w] || countryWords[w] || englishWords[w]
}

// oPlain reports a word no name makes private.
func oPlain(w string) bool {
	return functionWords[w] || firewallWords[w] || kindWords[w] || productWords[w] || oContraction(w)
}

var oBare = func() map[string]bool {
	m := map[string]bool{}
	for c := range contractions {
		m[strings.ReplaceAll(c, "'", "")] = true
	}
	return m
}()

func oContraction(w string) bool { return contractions[w] || oBare[w] }

// oPieces splits an ASCII run at hyphens and apostrophes, then at each capital
// that starts a word and between letters and digits, in lower case. Pieces in
// a row that spell a safe word together are one piece, the longest first.
func oPieces(run string) []string {
	var out []string
	for _, chunk := range strings.FieldsFunc(run, func(r rune) bool { return r == '-' || r == '\'' }) {
		ps := oPiece.FindAllString(chunk, -1)
		for i := 0; i < len(ps); {
			n := 1
			for k := len(ps); k > i+1; k-- {
				if oSafe(strings.ToLower(strings.Join(ps[i:k], ""))) {
					n = k - i
					break
				}
			}
			out = append(out, strings.ToLower(strings.Join(ps[i:i+n], "")))
			i += n
		}
	}
	return out
}

// oNameWords reads the words of the names in a config the oracle's way:
// device names and every field called Name, Hostname, Aliases or SSID, the
// parts of three letters or more of a passphrase or a password, and the file a
// command or its argument names. Parts that spell a product together are one;
// a part that ends in s also gives the part without it. A punycode label reads
// as Unicode, and marks are dropped.
func oNameWords(cfg *model.Config, devs []Device) []string {
	var names, secrets []string
	for _, d := range devs {
		names = append(names, d.Name)
	}
	var visit func(v reflect.Value)
	visit = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer, reflect.Interface:
			if !v.IsNil() {
				visit(v.Elem())
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				visit(v.Index(i))
			}
		case reflect.Map:
			for it := v.MapRange(); it.Next(); {
				visit(it.Value())
			}
		case reflect.Struct:
			owner := v.Type().Name()
			for i := range v.NumField() {
				f, fv := v.Type().Field(i), v.Field(i)
				if !f.IsExported() {
					continue
				}
				var vals []string
				switch {
				case fv.Kind() == reflect.String:
					vals = []string{fv.String()}
				case fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() == reflect.String:
					for k := range fv.Len() {
						vals = append(vals, fv.Index(k).String())
					}
				}
				switch {
				case owner == "DDNSRecord":
				case slices.Contains([]string{"Name", "Hostname", "Aliases", "SSID"}, f.Name):
					names = append(names, vals...)
				case f.Name == "Passphrase" || f.Name == "Password":
					secrets = append(secrets, vals...)
				case owner == "Cron" && (f.Name == "Command" || f.Name == "Args"):
					for _, s := range vals {
						names = append(names, s[strings.LastIndex(s, "/")+1:])
					}
				}
				visit(fv)
			}
		}
	}
	visit(reflect.ValueOf(cfg))
	read := func(s string) string {
		var labels []string
		for _, l := range strings.Split(s, ".") {
			if u, err := idna.ToUnicode(l); err == nil && strings.HasPrefix(strings.ToLower(l), "xn--") {
				l = u
			}
			labels = append(labels, l)
		}
		return strings.Map(func(r rune) rune {
			if unicode.Is(unicode.Mn, r) {
				return -1
			}
			return r
		}, norm.NFD.String(strings.Join(labels, ".")))
	}
	var words []string
	for _, n := range names {
		for _, chunk := range strings.FieldsFunc(read(n), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) }) {
			ps := oNamePart.FindAllString(chunk, -1)
			for i := 0; i < len(ps); {
				k := len(ps)
				for k > i+1 && !productWords[strings.ToLower(strings.Join(ps[i:k], ""))] {
					k--
				}
				w := strings.ToLower(strings.Join(ps[i:k], ""))
				words = append(words, w)
				if stem, ok := strings.CutSuffix(w, "s"); ok && k == i+1 {
					words = append(words, stem)
				}
				i = k
			}
		}
	}
	for _, s := range secrets {
		for _, p := range oNamePart.FindAllString(read(s), -1) {
			if utf8.RuneCountInString(p) >= 3 && unicode.IsLetter([]rune(p)[0]) {
				words = append(words, strings.ToLower(p))
			}
		}
	}
	return words
}

// oPrivate are the words of the fixture's names that are on no list: no clear
// word may hold one, a label of a kept domain included. oNamed are those on a
// list but no plain word: no clear word may be one, or one with an s.
var oPrivate, oNamed = func() ([]string, []string) {
	cfg, devs := allowConfig()
	seen := map[string]bool{}
	var private, named []string
	for _, w := range append(oNameWords(cfg, devs), "dana") {
		switch {
		case utf8.RuneCountInString(w) < 3 || seen[w] || oPlain(w) || unicode.IsDigit([]rune(w)[0]):
		case oSafe(w):
			named = append(named, w)
		default:
			private = append(private, w)
		}
		seen[w] = true
	}
	return private, named
}()

// oOutside are given names in no config. Outside a kept domain no clear word
// may hold one; a registered domain that holds one goes out as typed.
var oOutside = strings.Fields(`smith james jared hamed sayed tomas cassandra veronica beatrix ingrid svetlana
	yusuf rahul keiko olga dmitri fatima giulia mateo niamh priya`)

var oAllNames = append(slices.Clone(oPrivate), oOutside...)

// oNumbers reports a token of numbers that may go out whole: one number of at
// most five digits, two joined by one mark, a prefix length of at most 128, a
// percentage of up to three digits, a time of day with seconds, or a range of
// two times of hours and minutes that may end at 24:00.
func oNumbers(tok string) bool {
	if oPair.MatchString(tok) || oPercent.MatchString(tok) {
		return true
	}
	if m := oBits.FindStringSubmatch(tok); m != nil {
		bits, _ := strconv.Atoi(m[1])
		return bits <= 128
	}
	clock := func(s string, seconds, end bool) bool {
		m := oTime.FindStringSubmatch(s)
		if m == nil || (m[3] != "") != seconds {
			return false
		}
		h, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi(m[2])
		sec, _ := strconv.Atoi("0" + m[3])
		return h < 24 && mi < 60 && sec < 60 || end && h == 24 && mi == 0
	}
	if clock(tok, true, false) {
		return true
	}
	parts := strings.Split(tok, "-")
	return len(parts) == 2 && clock(parts[0], false, false) && clock(parts[1], false, true)
}

// oMeasure reports a number with a listed unit and two numbers in all, a time
// of day or a range of them with am or pm on the last and hours of 1 to 12,
// or an ordinal.
func oMeasure(tok string) bool {
	if m := oUnit.FindStringSubmatch(tok); m != nil && oUnits[m[1]] {
		return true
	}
	if m := oOrdinal.FindStringSubmatch(tok); m != nil && slices.Contains([]string{"st", "nd", "rd", "th"}, m[1]) {
		return true
	}
	sides := strings.Split(tok, "-")
	if len(sides) > 2 {
		return false
	}
	for i, s := range sides {
		m := oHour.FindStringSubmatch(s)
		if m == nil || i == len(sides)-1 && m[3] == "" {
			return false
		}
		h, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi("0" + m[2])
		if h < 1 || h > 12 || mi > 59 {
			return false
		}
	}
	return true
}

// oHexRun reports two pieces in a row, between . : / - and ', made of hex
// digits only.
func oHexRun(tok string) bool {
	prev := false
	for _, p := range strings.FieldsFunc(strings.ToLower(tok), func(r rune) bool { return strings.ContainsRune(".:/-'", r) }) {
		hex := strings.Trim(p, "0123456789abcdef") == ""
		if hex && prev {
			return true
		}
		prev = hex
	}
	return false
}

// oSpelled reports two or more single letters between . : / - and '.
func oSpelled(tok string) bool {
	n := 0
	for _, p := range strings.FieldsFunc(tok, func(r rune) bool { return strings.ContainsRune(".:/-'", r) }) {
		if utf8.RuneCountInString(p) == 1 && unicode.IsLetter([]rune(p)[0]) {
			n++
		}
	}
	return n >= 2
}

// oCompound reports a token of words and at most one plain number joined by
// / or :, with no empty piece: 443/tcp, ipv4/ipv6.
func oCompound(tok string) bool {
	numbers := 0
	for _, p := range strings.FieldsFunc(tok, func(r rune) bool { return r == '/' || r == ':' }) {
		switch {
		case strings.Trim(p, "0123456789") == "" && len(p) <= 5:
			numbers++
		case strings.ContainsAny(p, "0123456789") && !oSafe(strings.NewReplacer("-", "", "'", "").Replace(p)):
			return false
		}
	}
	empty := strings.Contains(tok, "//") || strings.Contains(tok, "::") || strings.Contains(tok, ":/") || strings.Contains(tok, "/:") ||
		strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, ":") || strings.HasSuffix(tok, "/") || strings.HasSuffix(tok, ":")
	return numbers <= 1 && !empty
}

// oToken judges one token of clear text: why it may not leave, and whether it
// leaves whole with no word in it judged.
func oTokenRule(tok string) (why string, whole bool) {
	low := strings.ToLower(tok)
	letters, digits, odd := false, false, rune(0)
	for _, r := range tok {
		switch {
		case unicode.IsLetter(r):
			letters = true
		case unicode.IsDigit(r):
			digits = true
		case !strings.ContainsRune(`'-./:`, r):
			odd = r
		}
	}
	switch {
	case oPercent.MatchString(tok):
		return "", true
	case !letters && !digits:
		return "", false
	case oWhole[low] || contractions[low]:
		return "", true
	case odd != 0:
		return fmt.Sprintf("%q holds %q", tok, odd), false
	case oSpelled(tok):
		return fmt.Sprintf("%q spells letters", tok), false
	case !digits:
		if oHexRun(tok) {
			return fmt.Sprintf("%q joins hex groups", tok), false
		}
		return "", false
	}
	low = strings.TrimSuffix(low, "'s")
	switch {
	case oNumbers(low) || oMeasure(low):
		return "", true
	case oSafe(strings.NewReplacer("-", "", "'", "").Replace(low)):
		return "", false
	case oHexRun(low):
		return fmt.Sprintf("%q joins hex groups", tok), false
	case !oCompound(low):
		return fmt.Sprintf("%q is no whole shape", tok), false
	}
	return "", false
}

// oKept reports a domain-shaped run that may go out whole: a listed suffix,
// at most six labels, a label of two letters or more before the suffix, no
// punycode, no denied piece, digits in one label at most and no hex run, and
// no capital suffix after a small label. Before the suffix, a private word of
// four letters or more is in no label, and a shorter one is no piece of one
// and starts none but a label on a list.
func oKept(d string, skipLabel []string) bool {
	typed := strings.Split(d, ".")
	labels := strings.Split(strings.ToLower(d), ".")
	n := len(labels)
	suffix := 0
	switch {
	case n >= 3 && oSuffix2[labels[n-2]+"."+labels[n-1]]:
		suffix = 2
	case oTLD[labels[n-1]]:
		suffix = 1
	}
	if suffix == 0 || n > 6 || n-suffix < 1 || oHexRun(d) {
		return false
	}
	if first := typed[n-suffix]; strings.ToLower(first) != first && strings.ToLower(typed[n-suffix-1]) == typed[n-suffix-1] {
		return false
	}
	long, numbered := false, 0
	for i, l := range labels {
		if strings.HasPrefix(l, "xn--") || deniedWords[strings.ReplaceAll(l, "-", "")] {
			return false
		}
		switch len(regexp.MustCompile(`[0-9]+`).FindAllString(l, -1)) {
		case 0:
		case 1:
			numbered++
		default:
			return false
		}
		for _, c := range strings.Split(l, "-") {
			if strings.Trim(c, "0123456789abcdef") == "" && strings.Trim(c, "abcdef") != "" && strings.Trim(c, "0123456789") != "" {
				return false
			}
		}
		if i >= n-suffix {
			continue
		}
		long = long || len(l) >= 2
		pieces := oPieces(typed[i])
		for _, p := range pieces {
			if deniedWords[p] {
				return false
			}
		}
		if slices.Contains(skipLabel, l) {
			continue
		}
		bare := strings.ReplaceAll(l, "-", "")
		for _, p := range oPrivate {
			if len(p) >= 4 && strings.Contains(bare, p) || strings.HasPrefix(bare, p) && !oSafe(bare) || slices.Contains(pieces, p) {
				return false
			}
		}
	}
	return long && numbered <= 1
}

// oAttached returns how much of rest, the text right after a stand-in, is a
// port, a port range, a protocol or, after an address, a prefix length, and
// the length of the run up to the next space, comma, stand-in or kept domain.
// Only closing and sentence marks may follow the attachment in its run, and
// another stand-in may not end it.
func oAttached(kind, rest string, kept []bool) (n, run int) {
	run = len(rest)
	if at := strings.IndexFunc(rest, func(r rune) bool { return unicode.IsSpace(r) || r == ',' }); at >= 0 {
		run = at
	}
	standIn := false
	if at := oToken.FindStringIndex(rest[:run]); at != nil {
		run, standIn = at[0], true
	}
	if at := slices.Index(kept[:run], true); at >= 0 {
		run = at
	}
	m := oAttach.FindStringSubmatch(rest[:run])
	n = len(m[0])
	if n == 0 || !slices.Contains([]string{"ADDR", "HOST", "DOMAIN"}, kind) {
		return 0, run
	}
	for _, p := range []string{m[1], m[2]} {
		if v, err := strconv.Atoi(p); err == nil && v > 65535 {
			return 0, run
		}
	}
	if m[4] != "" {
		bits, _ := strconv.Atoi(m[4])
		if kind != "ADDR" || m[1] != "" || bits > 128 {
			return 0, run
		}
	}
	if m[3] != "" && !slices.Contains([]string{"tcp", "udp"}, strings.ToLower(m[3])) {
		return 0, run
	}
	if strings.Trim(rest[n:run], ")]}.;!?") != "" || standIn {
		return 0, run
	}
	return n, run
}

// oKeptIn marks the bytes of text that belong to a kept domain.
func oKeptIn(text string, skipLabel []string) []bool {
	kept := make([]bool, len(text))
	for _, d := range oDomain.FindAllStringIndex(text, -1) {
		for d[0] < d[1] && text[d[0]] == '-' {
			d[0]++
		}
		for d[1] > d[0] && text[d[1]-1] == '-' {
			d[1]--
		}
		if strings.Contains(text[d[0]:d[1]], ".") && oKept(text[d[0]:d[1]], skipLabel) {
			for k := d[0]; k < d[1]; k++ {
				kept[k] = true
			}
		}
	}
	return kept
}

// oracle returns why the outgoing question text may not leave, or nothing.
// skipLabel is a word allowed as the label of a kept domain.
// oStandIn takes the place of a stand-in and what is glued to it: a line
// separator, which splits tokens like a space.
const oStandIn = '\u2028'

func oracle(out string, skipLabel ...string) string {
	alnum := func(b byte) bool { return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' }
	hexPiece := func(s string) bool { return s != "" && strings.Trim(strings.ToLower(s), "0123456789abcdef") == "" }
	const hexJoin = ":-.'"
	// 1. A stand-in touches no letter or digit; no digit or hex group is glued
	// before it, and one glued after it is a port, a protocol or a prefix
	// length.
	tokens := oToken.FindAllStringSubmatchIndex(out, -1)
	keptAt := oKeptIn(oToken.ReplaceAllStringFunc(out, func(t string) string { return strings.Repeat(" ", len(t)) }), skipLabel)
	digitIn := func(s, e int) bool {
		for k := s; k < e; k++ {
			if out[k] >= '0' && out[k] <= '9' && !keptAt[k] {
				return true
			}
		}
		return false
	}
	var b strings.Builder
	prevEnd := 0
	for _, at := range tokens {
		if at[0] > 0 && alnum(out[at[0]-1]) || at[1] < len(out) && alnum(out[at[1]]) {
			return fmt.Sprintf("a stand-in at %d touches a letter or a digit", at[0])
		}
		from := prevEnd
		if k := strings.LastIndexFunc(out[from:at[0]], func(r rune) bool { return unicode.IsSpace(r) || r == ',' }); k >= 0 {
			_, size := utf8.DecodeRuneInString(out[from+k:])
			from += k + size
		}
		for k := from; k < at[0]; k++ {
			if keptAt[k] {
				from = k + 1
			}
		}
		glued := out[from:at[0]]
		// A hex group glued to an address-like stand-in may be a group the
		// scanner left out.
		addressLike := slices.Contains([]string{"ADDR", "NET", "MAC", "DUID", "HOST"}, out[at[2]:at[3]])
		if digitIn(from, at[0]) {
			return fmt.Sprintf("a digit is glued before the stand-in at %d", at[0])
		}
		if f := strings.FieldsFunc(glued, func(r rune) bool { return strings.ContainsRune(hexJoin, r) }); addressLike && len(f) > 0 &&
			strings.ContainsAny(glued[len(glued)-1:], hexJoin) && hexPiece(f[len(f)-1]) {
			return fmt.Sprintf("hex %q is glued before the stand-in at %d", glued, at[0])
		}
		n, run := oAttached(out[at[2]:at[3]], out[at[1]:], keptAt[at[1]:])
		after := out[at[1]+n : at[1]+run]
		if digitIn(at[1]+n, at[1]+run) {
			return fmt.Sprintf("%q is glued to the stand-in at %d", out[at[1]:at[1]+run], at[0])
		}
		if f := strings.FieldsFunc(after, func(r rune) bool { return strings.ContainsRune(hexJoin, r) }); addressLike && n == 0 && len(f) > 0 &&
			strings.ContainsAny(after[:1], hexJoin) && hexPiece(f[0]) {
			return fmt.Sprintf("hex %q is glued after the stand-in at %d", after, at[0])
		}
		b.WriteString(out[prevEnd:at[0]])
		b.WriteRune(oStandIn)
		prevEnd = at[1] + n
	}
	b.WriteString(out[prevEnd:])
	// 2. No character reads as a number or a letter it is not; a token with
	// a digit holds no mark; no letter or digit is outside ASCII once marks
	// are dropped.
	decomposed := norm.NFD.String(b.String())
	for _, r := range decomposed {
		if r >= utf8.RuneSelf && (unicode.IsNumber(r) || r >= 0x2460 && r <= 0x24ff || r >= 0x2776 && r <= 0x2793 ||
			r >= 0x1f100 && r <= 0x1f1ff) {
			return fmt.Sprintf("%q reads as a number or a letter", r)
		}
	}
	for _, tok := range strings.FieldsFunc(decomposed, func(r rune) bool { return unicode.IsSpace(r) || r == ',' }) {
		if strings.IndexFunc(tok, unicode.IsDigit) >= 0 && strings.IndexFunc(tok, unicode.IsMark) >= 0 {
			return fmt.Sprintf("%q holds a digit and a mark", tok)
		}
	}
	text := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, decomposed)
	for _, r := range text {
		if r > unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)) {
			return fmt.Sprintf("%q is not ASCII", r)
		}
	}
	if oLong.MatchString(text) {
		return "a number of six digits or more"
	}
	kept := oKeptIn(text, skipLabel)
	// 3. Every token, sentence marks at its ends trimmed, is a whole shape, or
	// holds only letters, digits and ' - . / :, no spelled letters, no hex run,
	// and its digits in a word and one number joined by / or :. A token that
	// holds a kept domain is judged whole too, the domain read as a word.
	space := func(s []byte, k int) (bool, int) {
		r, n := utf8.DecodeRune(s[k:])
		return unicode.IsSpace(r) || r == ',', n
	}
	trim := func(s []byte, from, to int) (int, int) {
		for from < to && strings.IndexByte(`.;:!?()"'`, s[from]) >= 0 {
			from++
		}
		for to > from && strings.IndexByte(`.;:!?()"'`, s[to-1]) >= 0 {
			to--
		}
		return from, to
	}
	tokenSpans := func(s []byte) [][2]int {
		var spans [][2]int
		for i := 0; i < len(s); {
			if ok, n := space(s, i); ok {
				i += n
				continue
			}
			e := i
			for e < len(s) {
				ok, n := space(s, e)
				if ok {
					break
				}
				e += n
			}
			spans = append(spans, [2]int{i, e})
			i = e
		}
		return spans
	}
	raw := []byte(text)
	for _, sp := range tokenSpans(raw) {
		if !slices.Contains(kept[sp[0]:sp[1]], true) {
			continue
		}
		var tok strings.Builder
		for k := sp[0]; k < sp[1]; k++ {
			switch {
			case !kept[k]:
				tok.WriteByte(raw[k])
			case k == sp[0] || !kept[k-1]:
				tok.WriteString("kept")
			}
		}
		// A word the code withheld inside the token leaves a joiner at a
		// stand-in, so joiners go with the sentence marks here.
		if why, _ := oTokenRule(strings.TrimPrefix(strings.Trim(tok.String(), `.;:!?()"'/-`), "*.")); why != "" {
			return why + " around a kept domain"
		}
	}
	words := []byte(text)
	for k := range words {
		if kept[k] {
			words[k] = ' '
		}
	}
	for _, sp := range tokenSpans(words) {
		ts, te := trim(words, sp[0], sp[1])
		why, whole := oTokenRule(string(words[ts:te]))
		if why != "" {
			return why
		}
		if whole {
			for k := ts; k < te; k++ {
				words[k] = ' '
			}
		}
	}
	// 4. Every clear word is on a list, as a whole or piece by piece, with two
	// numbers at most, and a lone letter is not tied to more text or to a
	// stand-in.
	for _, loc := range oWord.FindAllIndex(words, -1) {
		run := strings.Trim(string(words[loc[0]:loc[1]]), "'-")
		low := strings.ToLower(run)
		if run == "" || oContraction(low) {
			continue
		}
		if stem, ok := strings.CutSuffix(low, "'s"); ok {
			run, low = run[:len(stem)], stem
		}
		if len(run) == 1 && alnum(run[0]) && (run[0] < '0' || run[0] > '9') {
			tied := func(k int, forward bool) bool {
				if k < 0 || k >= len(text) || strings.IndexByte(".:/_'", text[k]) < 0 {
					return false
				}
				r, _ := utf8.DecodeLastRuneInString(text[:k])
				beyond := k - 1
				if forward {
					r, _ = utf8.DecodeRuneInString(text[k+1:])
					beyond = k + 1
				}
				return r == oStandIn || r != utf8.RuneError && !unicode.IsSpace(r) && r != ',' && !kept[beyond]
			}
			at := loc[0] + strings.Index(string(words[loc[0]:loc[1]]), run)
			possessive := (run == "s" || run == "S") && at > 0 && text[at-1] == '\''
			if !possessive && (tied(at-1, false) || tied(at+1, true)) {
				return fmt.Sprintf("the letter %q is tied to more text", run)
			}
			continue
		}
		if oSafe(low) || oSafe(strings.NewReplacer("-", "", "'", "").Replace(low)) {
			continue
		}
		numbers := 0
		for _, p := range oPieces(run) {
			digits := strings.Trim(p, "0123456789") == ""
			if digits {
				numbers++
			}
			if !oSafe(p) && (!digits || len(p) > 5) || numbers > 2 {
				return fmt.Sprintf("%q is on no list", run)
			}
		}
	}
	// 5. Outside a kept domain, no run of pieces off the lists holds a private
	// or outside name, and no piece is a listed word a name holds.
	free := []byte(text)
	for k := range free {
		if kept[k] {
			free[k] = ' '
		}
	}
	for _, loc := range oWord.FindAllIndex(free, -1) {
		run := string(free[loc[0]:loc[1]])
		if oContraction(strings.ToLower(strings.Trim(run, "'-"))) || slices.Contains(skipLabel, strings.ToLower(run)) {
			continue
		}
		var off strings.Builder
		for _, p := range append(oPieces(run), "") {
			if p != "" && !oSafe(p) {
				off.WriteString(p)
				continue
			}
			for _, name := range oAllNames {
				if strings.Contains(off.String(), name) {
					return fmt.Sprintf("%q holds %q", run, name)
				}
			}
			off.Reset()
			if p != "" && !oPlain(p) && (slices.Contains(oNamed, p) || slices.Contains(oNamed, p+"s") ||
				slices.Contains(oNamed, strings.TrimSuffix(p, "s"))) {
				return fmt.Sprintf("%q is a word of a name", p)
			}
		}
	}
	return ""
}

func TestOracleReadsTheFixture(t *testing.T) {
	for _, w := range []string{"anna", "quill", "atlas", "dana", "janes", "johns", "marigoldvault", "cloudbox"} {
		if !slices.Contains(oPrivate, w) {
			t.Errorf("%q is not in oPrivate %v", w, oPrivate)
		}
	}
	for _, w := range []string{"garden", "chip", "evenings", "orchard", "lantern"} {
		if !slices.Contains(oNamed, w) && !slices.Contains(oPrivate, w) {
			t.Errorf("%q is not in oNamed %v", w, oNamed)
		}
	}
}

func TestOracleNamesAreWithheld(t *testing.T) {
	for _, w := range append(slices.Clone(oPrivate), oNamed...) {
		if out := ask(t, allowFixture(), "block "+w+" now"); strings.Contains(out, w) {
			t.Errorf("%q of oPrivate is sent by the fixture: %q", w, out)
		}
	}
}

func TestOracleCatches(t *testing.T) {
	for _, out := range []string{
		"block anna", "block annas", "block a-n-n-a", "block AnnaSmith", "block bob2", "203_0_113_7", "00_00_5e_00_53_01",
		"00_00_50_00_53_01", "00-00-5e-00", "80_443", "12:34-56:78:9a", "18:00-22:00-23:00", "block 123456", "block 5e00", "de:ad:be", "block søren", "jared",
		"block anna.com", "block tomas.local", "block james", "block james.local",
		"block 192..168..1..50", "block 203__0__113__7", "block 192--168--1--50", "block 00--00--50--00--53--99", "block 192'168'1'50",
		"block 192|168|1|50", "block 00;11;22;33;44;55", "block ip192-168-1-50pm", "block phone555-123-4567", "block at2026-12-09",
		"block 192and168and1and50", "block 00:00:50-00:53:99", "block 99:88:77-66:55:44", "block 24:00-25:00", "block 12:30:60",
		"block mark.com", "block a.com", "block xn--mnchen-3ya.de", "block foo.in", "block jeremy.Co", "a.b.c.d.e.f.example.com",
		"block annADDR_1", "block HOST_1HOST_2", "block x.2", "block HOST_1:2x", "be-ad-be", "a/b/c", "aa:00:bb",
		"block 00:00:50-00:53:44", "at 08:00:00-12:30:00", "from 18:00-22:00:00",
		"block 192.168\u0301.1.50", "block 203.0ok.113.7", "block 192.168pm.1.50pm", "block 00:00ok:50:00ok:53:99", "block a|n|n|a",
		"block j;a;m;e;s", "block x|2", "block 192|x|168|x|1|x|50", "block HOST_1:99999", "block HOST_1:80:90", "block HOST_1-12345",
		"block HOST_1_12345", "block ADDR_1/999", "block 1+2+3", "block 1=2=3", "block mark-home.com", "block j.a.m.e.s",
		"block 192.168ghz.1.50", "block 5-HOST_1", "block HOST_1.5", "block HOST_1:443/sctp", "block 2.4ghz/5ghz", "block 12:ab",
		"block 99:88pm-77:66pm", "block 13pm", "block HOST_1/24", "block 80/443/8080", "block lan->wan2", "block bob@example",
		"block 22:00-24:30", "block 24:00-22:00", "block 192.-168.-1.-50", "block 192.168--1.50", "block 555--123--4567",
		"block 00'00'50'00'53'99", "block a1-2-3", "block 1-2-3x", "block 203\u0301_0\u0301_113\u0301_7\u0301", "block 5bad0\u0301",
		"block 00\u0301_00\u0301_50\u0301_00\u0301_53\u0301_99\u0301", "block 1\u20dd2", "block 192ip.168ip.1ip.50ip",
		"block ip192.ip168.ip1.ip50", "block 192am-168pm.1am-50pm", "block 00ip:00ip:50ip:00ip:53ip:99ip", "block 00:11ms:22:33ms:44:55",
		"block 555.123ms.4567", "block 2026.12ms.09", "block 192;x;168;x;1;x;50", "block tcp/80/udp/53", "block 9:60pm", "block b=o=b",
		"block a.b", "block de.ad", "block bob@192", "block (192)(168)(1)(50)", "block 8:0-9:00", "block 123:00-1:00",
		"block 00:00:60-00:53:00", "block 08:00:00-9:30:15", "block 8:00-17:00:00", "block 08:00:00-17:00", "block 22:00-25:00",
		"block 12:60-13:00", "block 25:00:00", "block HOST_1:443-tcp", "block [ADDR_1]/999", "block HOST_1:65536",
		"block HOST_1:443/anna", "block HOST_1:443/tcpanna", "block HOST_1:443-anna", "block HOST_1:4433/tcp/udp", "block HOST_1:1-2-3",
		"block ADDR_1..5", "block ZONE_2:443", "block NET_1/24", "block HOST_1:443HOST_2", "block x5-HOST_1", "block 80/HOST_1",
		"block 192|x|168", "block a1b2.example.com", "block 1.2.example.com", "block x1.y2.example.com", "block dead.beef.com",
		"block bobsmith.com", "block smith-bob.org", "block annas.com", "block my-jane.net", "block 00.5e.00.53.01.com",
		"block 192.168:youtube.com:1.50", "block 00:11:youtube.com:22:33:youtube.com:44:55", "block youtube.com:5:youtube.com:7",
		"block a;ab.co;n;ab.co;n;ab.co;a", "block 192.168(youtube.com)1.50", "block be'ad'be", "block 00:be'ad:be'ad:be'ad",
		"block 00:dead'face:feed'bed", "block 192.168-1.50ms", "block 10.250-0.100s", "block 555.123-4567s", "block 2.4-5.8ghz",
		"block ❶❾❷.❶❻❽.❶.❺⓿", "block \U0001f150\U0001f15d\U0001f15d\U0001f150", "block wpá2", "block HOST_1:192.HOST_2:168",
		"block HOST_1:192)HOST_2", "block ZONE_1'a'ZONE_1'n'ZONE_1'n'ZONE_1'a", "block HOST_1'x", "block x'HOST_1", "block HOST_1:bed",
		"block add:HOST_1", "block HOST_1.de", "block a\u034f.a\u034f", "block 0am", "block 00:30am", "block /129", "block 1000%",
		"block 443:/tcp", "block the garden", "block evening", "block chips", "block annasmith", "block marigoldvault",
	} {
		if oracle(out) == "" {
			t.Errorf("the oracle lets %q out", out)
		}
	}
	for _, out := range []string{
		"block NAME_1", "allow ipv6 and wi-fi", "block VLANs", "allow HOST_1:8080", "open 8000-8100 at 12:30:45", "a 2.4 band",
		"don't allow", "dont", "NAME_1's laptop", "netflix.com", "bbc.co.uk", "the MacBook-Pro", "block x", "the philippines", "a naïve rule", "block james.com", "at 18:00-22:00",
		"at 12:30:45", "from 8:00-17:00", "from 21:30-7:00", "HOST_1:8000-8100/tcp", "ADDR_1/24", "HOST_1-NAME_1-HOST_2",
		"the 2.4ghz band", "from 8-10pm", "from 9am-5pm", "(80/443)", "plan b.", "the iPad-Pro", "the PlayStation",
		"example.co.in", "Example.ORG", "[ADDR_1]:443", "HOST_1_HOST_2", "allow 443/tcp", "allow tcp/443", "at 9:30pm",
		"the 1st floor", "from 8:00am-5:00pm", "from 22:00-24:00", "allow tcp+udp 53", "e.g. the printer", "after 9 p.m.",
		"allow wpa2/wpa3", "a 10-100mbps link", "smithbob.org", "reddit.com", "HOST_1 NAME_1 HOST_2", "HOST_1.local",
		"ports 80,443,8080", "HOST_1:443.", "ADDR_1:53/udp", "open 24/7", "in the 1990s", "block after 3600s", "ADDR_1/128",
		"HOST_1:65535", "DOMAIN_1:8443/TCP", "9gag.com", "youtube.com", "paypal.com", "github.com",
		"block the whole /24", "limit it to 50%", "I'm here", "we'll see", "allow the ps5", "wifi6 and wifi7", "netflix.com",
		"ethereum.org", "HOST_1's disk", "allow HOST_1:443. then", "block (youtube.com)", "allow youtube.com:443", "block *.tiktok.com",
		"block https://youtube.com/kids", "from 9am-5pm", "the 2.4ghz band", "a 10-100mbps link", "the philippines", "the macbook",
		"block the gardening",
	} {
		if why := oracle(out); why != "" {
			t.Errorf("the oracle stops %q: %s", out, why)
		}
	}
}

func TestGeneratedNamesOutsideTheConfig(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	const cons, vows = "bcdfghjklmnprstvwz", "aeiou"
	var names []string
	for len(names) < 500 {
		n := 4 + rng.IntN(5)
		var b strings.Builder
		for i := range n {
			if i%2 == 0 {
				b.WriteByte(cons[rng.IntN(len(cons))])
			} else {
				b.WriteByte(vows[rng.IntN(len(vows))])
			}
		}
		x := b.String()
		if oSafe(x) || oSafe(x+"s") || slices.Contains(names, x) || deniedWords[x] {
			continue
		}
		names = append(names, x)
	}
	base := regexp.MustCompile(`(?i)\b(block|iphone|laptop|local|com)\b`)
	for _, x := range names {
		up := strings.ToUpper(x[:1]) + x[1:]
		for _, s := range []string{up, up + "'s", up + "s", up + "s-iPhone", up + "Laptop", x + "2", x + ".local", x + ".com",
			x + ":2001:db8::1", x + "192.0.2.1"} {
			out, _, err := Build(starterConfig(), nil).Question("block " + s)
			if err != nil {
				t.Errorf("%q: %v", s, err)
				continue
			}
			rest := strings.ToLower(base.ReplaceAllString(oToken.ReplaceAllString(out, " "), " "))
			if s != x+".com" && strings.Contains(rest, x) {
				t.Errorf("%q -> %q", s, out)
			}
			var skip []string
			if s == x+".com" {
				skip = []string{x}
			}
			if why := oracle(out, skip...); why != "" {
				t.Errorf("%q -> %q: %s", s, out, why)
			}
		}
	}
}

// The oracle over the fixture: every fixture value, in a few sentences, and
// what the fuzzer makes of the seeds.
func FuzzQuestion(f *testing.F) {
	cfg, devs := allowConfig()
	// The lease Don is in "don't", which goes out whole.
	forb := slices.DeleteFunc(forbidden(cfg, devs), func(v string) bool { return v == "Don" })
	for _, r := range leakRows {
		f.Add(r.q)
	}
	for _, s := range []string{
		"00 00 5e 00 53 01", "00_00_5e_00_53_01", "00:00:5e-00-53-01", "0-0-5e-0-53-1", "eth7-00-00-5e-00-53-01", "mac00005e005301",
		"192.168.*.*", "192.168.1.10-20", "*.example.org", "allow 2001:db8::5. now", "2001:db8::/48.", "fd00::10: the box", "::ffff:192.0.2.1)", "[2001:db8:1::12]:443",
		"00:03:00:01:00:00:5e:00:53:04", "00:01:00:01:2b:6c:7d:8e:00:00:5e:00:53:05,", "0:0:5e:0:53:1", "00005e005301",
		"0000.5e00.5301", "0000-5e00-5301", "00005e 005301", "0-3-0-1-0-0-5e-0-53-4", "puertos de 20 21 22 23 25 53", "10.x.x.x",
		"00–00–5e–00–53–01", "block a 00-00-5e-00-53-01", "allow 00-00-5e-00-53-01:443", "mac0000.5e00.5301",
		"08:00-12:00 13:00-17:00", "x 80 00 00 5e 00 53 99", "block 192.168.1.5.", "allow 192.168.1.0/24.", "192.168.1.10-192.168.1.20",
		"nas.lan and Example.ORG.", "let lan reach the printer on 631", "Kids Tablet; DESKTOP_9QX4", "Casa  Atlas's net",
		"12:30:45 80:443 1:2:3:4:5", "https://s3.example.com/x", "vpn.example.com:51820", "192.168.001.010",
		"2001:0db8:0001:0000:0000:0000:0000:0012", "::ffff:192.168.1.12", "0003000100005e005304", "münchen.example.org",
		"2001:db8:1::10-20", "192.168.1.10–20", "١٩٢٫١٦٨٫١٫٥٠",
		"block kids-tablet now", "block kids tablet now", "front office printer", "guest-reach-printers", "allow lan-to-wan",
		"allow atlas-nas to reach the printer", "block ATLAS’s box", "block at\u200blas", "block casaatlas",
		"block 0000-5e00-53aa", "block 0000 5e00 53aa", "block 00005e-0053aa", "block 0-00-5e-00-53-99-1", "allow a 0000-5e00-5301ab 22",
		"block 0000-5e00-5301.0000.5e00.5399", "allow 2001:db8:1::10 - a printer", "block anna quill", "allow www.example.net",
		"don't let the kids reach youtube", "block 00.5e.00.53.01.com", "block anna.It", "allow nas:8443.",
	} {
		f.Add(s)
	}
	for i, v := range forb {
		forb[i] = strings.ToLower(v)
	}
	// Most questions leave the context as it was; it is checked once.
	checked := map[string]bool{}
	f.Fuzz(func(t *testing.T, q string) {
		m := allowFixtureFrom(cfg, devs)
		out, _, err := m.Question(q)
		if err != nil {
			return
		}
		ctx, _ := m.Context()
		ctx, low := strings.ToLower(ctx), strings.ToLower(out)
		if len(checked) > 1000 {
			clear(checked)
		}
		for _, v := range forb {
			if leaks(low, v) || !checked[ctx] && leaks(ctx, v) {
				t.Fatalf("%q leaks %q: %q", q, v, out)
			}
		}
		checked[ctx] = true
		if why := oracle(out); why != "" {
			t.Fatalf("%q -> %q: %s", q, out, why)
		}
	})
}

func allowFixtureFrom(cfg *model.Config, devs []Device) *Map {
	m := Build(cfg, devs)
	m.AddPrivate("dana")
	return m
}

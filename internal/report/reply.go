package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// The limits on the model's fields, in characters.
const (
	maxHeadline = 120
	maxWhy      = 200
	maxSummary  = 800
	maxPicks    = 5
)

type wireReply struct {
	Headline string `json:"headline"`
	Picks    []struct {
		Item string `json:"item"`
		Why  string `json:"why"`
	} `json:"picks"`
	Summary string `json:"summary"`
}

// Decode reads a reply against the report's frozen digest. Each prose field
// is checked on its own and a field that fails is dropped: a pick keeps its
// item and loses its sentence, a headline falls back to the code's title, a
// summary paragraph goes. A pick of an item the digest did not hold, or a
// repeated one, is dropped. With nothing valid left the error's reason is
// "bad_reply"; a reply cut short is "truncated_reply". Nothing is looked up in
// any pseudonymiser: names go in later, from the report's own table.
func Decode(reply []byte, r *Report) (*Summary, error) {
	st := r.st
	st.mu.Lock()
	table, ids, built := st.table, st.ids, st.built && st.err == nil
	st.mu.Unlock()
	if !built {
		return nil, &Error{Code: ReasonBadReply}
	}
	var w wireReply
	dec := json.NewDecoder(bytes.NewReader(reply))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, &Error{Code: ReasonTruncated}
		}
		return nil, &Error{Code: ReasonBadReply}
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, &Error{Code: ReasonBadReply}
	}
	raw := rawSummary{}
	if checkProse(w.Headline, maxHeadline, table) {
		raw.headline = strings.TrimSpace(w.Headline)
	}
	if checkProse(w.Summary, maxSummary, table) {
		raw.text = strings.TrimSpace(w.Summary)
	}
	seen := map[string]bool{}
	for _, p := range w.Picks {
		if len(raw.picks) == maxPicks {
			break
		}
		if !ids[p.Item] || seen[p.Item] {
			continue
		}
		seen[p.Item] = true
		pick := Pick{Item: p.Item}
		if checkProse(p.Why, maxWhy, table) {
			pick.Why = strings.TrimSpace(p.Why)
		}
		raw.picks = append(raw.picks, pick)
	}
	if raw.headline == "" && raw.text == "" && len(raw.picks) == 0 {
		return nil, &Error{Code: ReasonBadReply}
	}
	return &Summary{State: SummaryOK, raw: raw}, nil
}

// Merge puts a summary in the report: the prose with its names put in for the
// full view, and the attention list in the model's order. A failed summary
// leaves the list as code made it.
func (r *Report) Merge(s *Summary) {
	cp := *s
	if s.State == SummaryOK {
		st := r.st
		st.mu.Lock()
		table := st.table
		st.mu.Unlock()
		cp.Headline = substitute(s.raw.headline, vFull, table)
		cp.Text = substitute(s.raw.text, vFull, table)
		cp.Picks = make([]Pick, len(s.raw.picks))
		for i, p := range s.raw.picks {
			cp.Picks[i] = Pick{Item: p.Item, Why: substitute(p.Why, vFull, table)}
		}
	}
	r.Summary = &cp
	r.Attention = r.attentionFor(&cp)
}

// attentionFor lists the valid picks in the model's order, then every warn
// item it left out, in code's order.
func (r *Report) attentionFor(s *Summary) []string {
	out := []string{}
	have := map[string]bool{}
	if s.State == SummaryOK {
		for _, p := range s.raw.picks {
			out = append(out, p.Item)
			have[p.Item] = true
		}
	}
	for _, id := range defaultAttention(r.Sections) {
		if !have[id] {
			out = append(out, id)
		}
	}
	return out
}

// checkProse applies the rules for one prose field of the reply, with the
// stand-ins of the report's table masked out first. An empty field is fine.
func checkProse(s string, limit int, table map[string]entry) bool {
	if s == "" {
		return true
	}
	if utf8.RuneCountInString(s) > limit {
		return false
	}
	spans, ok := standinSpans(s)
	if !ok {
		return false
	}
	var masked strings.Builder
	at := 0
	for _, sp := range spans {
		if _, known := table[s[sp[0]:sp[1]]]; !known {
			return false
		}
		masked.WriteString(s[at:sp[0]])
		masked.WriteByte('x')
		at = sp[1]
	}
	masked.WriteString(s[at:])
	return plainProse(masked.String())
}

// plainProse applies rules 1 to 3 to text whose stand-ins are masked.
func plainProse(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == ' ':
		case c == ',', c == ';', c == ':', c == '(', c == ')', c == '\'', c == '-':
		case c == '.':
			if i+1 < len(s) && s[i+1] != ' ' {
				return false
			}
		default:
			return false
		}
	}
	for _, f := range strings.Fields(s) {
		if strings.Contains(strings.TrimRight(f, "."), ".") {
			return false
		}
	}
	for _, w := range letterRuns(s) {
		low := strings.ToLower(w)
		if strings.HasPrefix(low, "www") || numberWord(low) || romanNumeral(w) {
			return false
		}
	}
	return true
}

func letterRuns(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') })
}

// The number words, by how they take endings. A bare cardinal is refused with
// "fold" (tenfold), but not with an "s" or a "d": ones, tens and tend are
// ordinary words. A big root takes "s", "fold", "th" and "ths" (hundreds,
// thousandths). A root that ends in "e" takes "s" and "d" (doubles, halved)
// and its "ing" form (doubling, halving). The ordinals are listed whole.
var (
	cardinals = []string{
		"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
		"thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty",
		"thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
	}
	bigRoots   = []string{"hundred", "thousand", "million", "billion", "trillion", "dozen"}
	eRoots     = []string{"halve", "single", "double", "triple", "quadruple"}
	otherRoots = []string{"half", "quarter", "pair", "couple"}
	ordinals   = []string{
		"first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth", "tenth", "eleventh",
		"twelfth", "thirteenth", "fourteenth", "fifteenth", "sixteenth", "seventeenth", "eighteenth", "nineteenth",
		"twentieth", "thirtieth", "fortieth", "fiftieth", "sixtieth", "seventieth", "eightieth", "ninetieth",
	}
	// otherNumberWords are the forms the rules above do not make.
	otherNumberWords = []string{"once", "twice", "thrice", "zeros", "zeroes", "zeroed", "zeroing", "paired"}
)

var numberSet = func() map[string]bool {
	m := map[string]bool{}
	add := func(root string, endings ...string) {
		for _, e := range endings {
			m[root+e] = true
		}
	}
	for _, w := range cardinals {
		add(w, "", "fold")
	}
	for _, w := range bigRoots {
		add(w, "", "s", "fold", "th", "ths")
	}
	for _, w := range eRoots {
		add(w, "", "s", "d", "fold")
	}
	for _, w := range []string{"halve", "double", "triple", "quadruple"} {
		m[strings.TrimSuffix(w, "e")+"ing"] = true
	}
	for _, w := range otherRoots {
		add(w, "", "s")
	}
	for i, w := range ordinals {
		add(w, "")
		// "seconds" is a unit of time and "firsts" is not worth a rule.
		if i > 1 {
			add(w, "s")
		}
		if i < 10 {
			add(w, "ly")
		}
	}
	for _, w := range otherNumberWords {
		m[w] = true
	}
	return m
}()

// numberWord reports whether a lower-case word is a number word.
func numberWord(w string) bool { return numberSet[w] }

var romanRe = regexp.MustCompile(`^M{0,3}(CM|CD|D?C{0,3})(XC|XL|L?X{0,3})(IX|IV|V?I{0,3})$`)

// acronyms are upper-case words that read as roman numerals and are not meant
// as numbers.
var acronyms = map[string]bool{"CLI": true, "ID": true, "VM": true, "XML": true}

func romanNumeral(w string) bool {
	if len(w) < 2 || w != strings.ToUpper(w) || acronyms[w] {
		return false
	}
	return romanRe.MatchString(w)
}

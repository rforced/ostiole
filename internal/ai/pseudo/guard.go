package pseudo

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxJoined caps how many parts of a name are also read glued together.
const maxJoined = 6

// plainWord reports a word that gives nothing away on its own: a function,
// firewall, kind or product word, a contraction, a number, or one ASCII
// letter. Such a word is never private, whatever names hold it.
func plainWord(w string) bool {
	if functionWords[w] || firewallWords[w] || kindWords[w] || productWords[w] || sureContraction(w) || allDigits(w) {
		return true
	}
	return len(w) == 1 && w[0] < 0x80
}

// plural reports p as stem with a plural or possessive s, es or ies. A stem
// of three letters comes only from these: shed and seed are no forms of she
// and see.
func plural(p, stem string) bool {
	return p == stem+"s" || p == stem+"es" || strings.HasSuffix(p, "ies") && p == strings.TrimSuffix(stem, "y")+"ies"
}

// notePrivate records the parts of a name the owner or a client chose, and
// their runs written without separators, as words a question may only send
// withheld. A part is also noted with the generator's endings undone, for the
// possessive Annas-iPhone and a device called gardening, and a punycode label
// as it reads. The top-level label of a domain, or a listed public suffix, is
// shared with the world and left out.
func (m *Map) notePrivate(text string) {
	labels := strings.Split(strings.TrimRight(strings.TrimSpace(foldText(text)), "."), ".")
	n := len(labels)
	last := strings.ToLower(labels[n-1])
	switch {
	case n >= 3 && publicSuffixes[strings.ToLower(labels[n-2])+"."+last]:
		labels = labels[:n-2]
	case n >= 2 && topLevel[last]:
		labels = labels[:n-1]
	}
	texts := []string{strings.Join(labels, ".")}
	for _, l := range labels {
		if strings.HasPrefix(strings.ToLower(l), "xn--") {
			if u, err := idnaProfile.ToUnicode(l); err == nil && !strings.EqualFold(u, l) {
				texts = append(texts, u)
			}
		}
	}
	for _, t := range texts {
		m.noteParts(cut(t))
	}
}

// noteSecret records the words of a password or a passphrase: its parts of
// three or more letters, and their runs. Shorter parts are mostly noise from
// the random characters around them, and common enough to mask real words.
func (m *Map) noteSecret(text string) {
	var run []string
	for _, p := range append(cut(text), "") {
		if utf8.RuneCountInString(p) >= 3 && strings.IndexFunc(p, func(r rune) bool { return !unicode.IsLetter(r) }) < 0 {
			run = append(run, p)
			continue
		}
		m.noteParts(run)
		run = nil
	}
}

func (m *Map) noteParts(parts []string) {
	for i, p := range parts {
		var joined strings.Builder
		for j := i; j < len(parts) && j < i+maxJoined; j++ {
			joined.WriteString(parts[j])
			if w := joined.String(); !plainWord(w) {
				m.private[w] = true
			}
		}
		if plainWord(p) {
			continue
		}
		for _, stem := range strip(p)[1:] {
			if len(stem) >= 4 || len(stem) == 3 && plural(p, stem) {
				if !plainWord(stem) {
					m.private[stem] = true
				}
			}
		}
	}
}

package report

import (
	"regexp"
	"strings"
	"sync"
)

var (
	ipv4Shape  = regexp.MustCompile(`(^|[^0-9.])[0-9]{1,3}(\.[0-9]{1,3}){3}([^0-9.]|$)`)
	ipv6Shape  = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,}`)
	macShape   = regexp.MustCompile(`(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}|([0-9a-f]{4}\.){2}[0-9a-f]{4}`)
	longHex    = regexp.MustCompile(`(?i)[0-9a-f]{12,}`)
	itemIDRe   = regexp.MustCompile(`^[a-z]+\.[0-9]+$`)
	intRe      = regexp.MustCompile(`^[0-9]+$`)
	decimalRe  = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	clockRe    = regexp.MustCompile(`^[0-9]{2}:[0-9]{2}$`)
	dateRe     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	vocabWord  = regexp.MustCompile(`^[a-z][a-z-]*$`)
	vocabOnce  sync.Once
	vocabWords map[string]bool
	enumWords  map[string]bool
)

// digestVocab is the set of words the template table can emit in a digest:
// its literals, nouns and conditional texts, and the words the argument
// renderers add.
func digestVocab() map[string]bool {
	vocabOnce.Do(func() {
		vocabWords = map[string]bool{}
		add := func(w string) {
			if w = strings.Trim(w, ",: "); w != "" {
				vocabWords[w] = true
			}
		}
		for _, t := range templates {
			t.words(add)
		}
		for _, w := range argWords {
			add(w)
		}
		for _, w := range []string{"hours", "days"} {
			add(w)
		}
		enumWords = map[string]bool{string(LevelWarn): true, string(LevelInfo): true, string(LevelOK): true}
		for _, l := range enumLists {
			for w := range l.words {
				enumWords[w] = true
			}
		}
	})
	return vocabWords
}

func sectionKnown(id string) bool {
	_, ok := sectionTitles[id]
	return ok
}

// checkDigest is the outgoing guard. It reads the text and never compares
// against a real value: first, no address, MAC or DUID shape; then every
// token must be a word of the template vocabulary, an enum word, an item id,
// a section id with a colon, a number, a clock time, a date or a stand-in of
// this report's table.
func checkDigest(text string, table map[string]entry) error {
	if ipv4Shape.MatchString(text) || ipv6Shape.MatchString(text) || macShape.MatchString(text) || longHex.MatchString(text) {
		return &Error{Code: ReasonGuard}
	}
	vocab := digestVocab()
	clean := strings.NewReplacer("[", " ", "]", " ", ",", " ").Replace(text)
	for _, tok := range strings.Fields(clean) {
		switch {
		case vocab[tok], enumWords[tok], itemIDRe.MatchString(tok):
		case intRe.MatchString(tok), decimalRe.MatchString(tok), clockRe.MatchString(tok), dateRe.MatchString(tok):
		case strings.HasSuffix(tok, ":") && (sectionKnown(tok[:len(tok)-1]) || tok == "window:"):
		default:
			if _, ok := table[tok]; !ok {
				return &Error{Code: ReasonGuard}
			}
		}
	}
	return nil
}

// words are the words a digest text of the template can emit, whatever the
// arguments: its literals, nouns and conditional texts.
func (t *tmpl) words(add func(string)) {
	if t.inDigest {
		segWords(t.digest, add)
	}
}

func segWords(segs []seg, add func(string)) {
	for _, sg := range segs {
		switch sg.op {
		case opLit:
			for _, w := range strings.Fields(strings.ReplaceAll(sg.lit, ",", " ")) {
				add(w)
			}
		case opNoun:
			for _, w := range strings.Fields(sg.one + " " + sg.many) {
				add(w)
			}
		case opIf, opNot:
			segWords(sg.body, add)
		}
	}
}

// rendered is the argument kinds a text shows, conditionals' bodies included.
func (t *tmpl) rendered(segs []seg, add func(argKind)) {
	for _, sg := range segs {
		if sg.op == opVal || sg.op == opNoun {
			add(t.args[sg.slot])
		}
		t.rendered(sg.body, add)
	}
}

// argWords are words the argument renderers add to the digest.
var argWords = []string{"under", "min", "h", "d", "B", "KB", "MB", "GB", "TB", "yesterday", "today", "other"}

// enumLists is every closed list, for the guard.
var enumLists = []wordList{warnKinds, verdicts}

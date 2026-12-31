package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// corazaMatches runs the rules on the arguments and returns what matched.
func corazaMatches(t *testing.T, directives string, args ...string) []types.MatchedRule {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\n" + directives))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	for i, arg := range args {
		tx.AddGetRequestArgument(strconv.Itoa(i), arg)
	}
	tx.ProcessRequestHeaders()
	return tx.MatchedRules()
}

// Coraza rewrites (?i) itself, so that U+017F and U+212A are no s and k. The
// folded letters must not join a class's own members: put after a closing
// literal -, they made it a range, and (?i)[^Z-] no longer took "a". And [[:]
// is a whole class, not a name left open.
// scripts/coraza/rx-fold-class-members.patch.
func TestCorazaFoldsClassesAsGoDoes(t *testing.T) {
	var classes []string
	members := []string{"", "Z", "a-z", "0", "s", "K-M", `\x5a`, `\]`, "+", "-", "^", `\d`, "[:lower:]", "[:]", "Z-a"}
	for _, first := range []string{"[", "[^", "[]", "[^]", "[-", "[^-"} {
		for _, a := range members {
			for _, b := range members {
				for _, last := range []string{"]", "-]"} {
					class := first + a + b + last
					if _, err := regexp.Compile(class); err == nil {
						classes = append(classes, class)
					}
				}
			}
		}
	}
	classes = append(classes, `[a-z0-9.+-]`, `[^\\-]`, `[z\--]`, `[^\x{5a}-]`, `[[:upper:]-]`, `[!-Z-]`, `[[:]?x`, `[Z[:]?x`)

	var chars []string
	for r := range rune(256) {
		chars = append(chars, string(r))
	}
	var rules strings.Builder
	var patterns []string
	for i, class := range classes {
		pattern := []string{"(?i)^%s$", "^(?i:%s)$", "^(?s-i:(?i)%s)$", "(?i)^(?:qq|%s)$"}[i%4]
		pattern = fmt.Sprintf(pattern, class)
		patterns = append(patterns, pattern)
		fmt.Fprintf(&rules, "SecRule ARGS_GET \"@rx %s\" \"id:%d,phase:1,pass,log\"\n", pattern, i+1)
	}
	got := make([]map[string]bool, len(patterns))
	for _, mr := range corazaMatches(t, rules.String(), chars...) {
		keys := map[string]bool{}
		for _, md := range mr.MatchedDatas() {
			keys[md.Key()] = true
		}
		got[mr.Rule().ID()-1] = keys
	}
	failed := 0
	for i, pattern := range patterns {
		re := regexp.MustCompile(pattern)
		for n, char := range chars {
			if want := re.MatchString(char); got[i][strconv.Itoa(n)] != want {
				t.Errorf("%s on %q: matched %v, want %v", pattern, char, !want, want)
				failed++
				break
			}
		}
		if failed == 20 {
			t.Fatal("and maybe more")
		}
	}

	for _, mr := range corazaMatches(t, `SecRule ARGS_GET "@rx (?i)^[a-z0-]$" "id:1,phase:1,pass,log"`, "\u017f", "\u212a") {
		t.Errorf("(?i) folds outside ASCII: %q", mr.MatchedDatas()[0].Value())
	}
}

// A pattern with a byte escape such as \x80 is matched byte by byte. A
// backslash or \Q in front makes the same letters plain text, and the pattern
// has to stay with the matcher that reads characters.
// scripts/coraza/rx-byte-escape-literal.patch.
func TestCorazaTellsAByteEscapeFromText(t *testing.T) {
	cases := []struct {
		pattern, value string
		want           bool
	}{
		{`^\\x80.$`, `\x80é`, true},
		{`^\\x80\p{L}$`, `\x80é`, true},
		{`^\\x{80}\p{L}$`, `\x{80}é`, false}, // {80} repeats the x
		{`^\\200\p{L}$`, `\200é`, true},
		{`^\\\\x80\p{L}$`, `\\x80é`, true},
		{`^\Q\x80\E\p{L}$`, `\x80é`, true},
		{`^\Q\\E\Qx80\E\p{L}$`, `\x80é`, true},
		{`^\\Q\p{L}$`, `\Qé`, true},
		{`^\\x80$`, "\x80", false},

		{`^\x80.$`, "\x80\xc3", true},
		{`^\\\x80.$`, "\\\x80\xc3", true},
		{`^\\\\\x80.$`, "\\\\\x80\xc3", true},
		{`^\\Q\x80.$`, "\\Q\x80\xc3", true},
		{`^\Qa\E\x80.$`, "a\x80\xc3", true},
		{`^\Q\\E\x80.$`, "\\\x80\xc3", true},
		{`^\.\200$`, ".\x80", true},
		{`^\x80.$`, "\u0080x", false},
	}
	for _, c := range cases {
		rule := fmt.Sprintf(`SecRule ARGS_GET "@rx %s" "id:1,phase:1,pass,log"`, c.pattern)
		if got := len(corazaMatches(t, rule, c.value)) > 0; got != c.want {
			t.Errorf("%s on %q: matched %v, want %v", c.pattern, c.value, got, c.want)
		}
	}
}

// With SecRxPreFilter on, Coraza compares ^literal$ without the regexp and
// stores TX:0 alone, so a pattern with a group is not one for it.
// scripts/coraza/rx-exact-match-groups.patch.
func TestCorazaPreFilterKeepsTheGroups(t *testing.T) {
	patterns := []string{
		`(^Upload$)`, `((^Upload$))`, `(?P<name>^Upload$)`, `(?i)(^Upload$)`, `(?i:(^upload$))`, `(\AUpload\z)`,
		`^(Upload)$`, `(^)Upload$`, `^Upload($)`, `^Upload$`, `(?i)^UPLOAD$`, `(^Up)(load$)`, `(Up|Down)(load)?`, `^(?:(Up)|(Down))load`,
	}
	values := []string{"Upload", "UPLOAD", "Upload\n", "a\nUpload", "Up", "Download", "\u00dcpload", ""}
	run := func(preFilter string) []string {
		rules := "SecRxPreFilter " + preFilter + "\n"
		for i, p := range patterns {
			for n := range values {
				rules += fmt.Sprintf("SecRule ARGS_GET:%d \"@rx %s\" \"id:%d,phase:1,pass,capture,log,logdata:'0=%%{TX.0} 1=%%{TX.1} 2=%%{TX.2} 3=%%{TX.3}'\"\n", n, p, 1+i*len(values)+n)
			}
		}
		out := make([]string, len(patterns)*len(values))
		for _, mr := range corazaMatches(t, rules, values...) {
			out[mr.Rule().ID()-1] = mr.MatchedDatas()[0].Data()
		}
		return out
	}
	on, off := run("On"), run("Off")
	if off[0] != "0=Upload 1=Upload 2= 3=" {
		t.Fatalf("%s sets %q", patterns[0], off[0])
	}
	for i := range on {
		if on[i] != off[i] {
			t.Errorf("%s on %q: %q with the pre-filter, %q without", patterns[i/len(values)], values[i%len(values)], on[i], off[i])
		}
	}
}

// Coraza rewrites \s and \S to hold the vertical tab, in a class and outside
// one by different text, so it has to see where a class ends: [[:] is a whole
// one. scripts/coraza/rx-space-class-colon.patch.
func TestCorazaReadsSpacesAfterAnyClass(t *testing.T) {
	var patterns, values []string
	for _, class := range []string{"[[:]", "[^[:]", "[a[:]", "[[:b]", "[][:]", "[^][:]", "[]]", "[^]]", "[[]", "[[:alpha:]]", "[[:alpha:][:]", "[[:alpha:]:]", `[\][:]`, `[[:\]]`, `[\s[:]`, `[[:\s]`, `[^\S[:]`, "[a-]", "[:]"} {
		for _, tail := range []string{`\s+x`, `\S`, `[\s]x`, `[^\s]`, `[\S]`, `[\s-]x`} {
			patterns = append(patterns, "^"+class+tail+"$", "(?i)^"+class+tail+"$")
		}
	}
	for _, first := range []string{":", "[", "]", "a", "B", " ", "-", "b"} {
		for _, rest := range []string{" x", " \t\nx", "x", "X", " ", "-x", " X", ":", "]", ""} {
			values = append(values, first+rest)
		}
	}
	var rules strings.Builder
	for i, pattern := range patterns {
		fmt.Fprintf(&rules, "SecRule ARGS_GET \"@rx %s\" \"id:%d,phase:1,pass,log\"\n", pattern, i+1)
	}
	got := map[string]bool{}
	for _, mr := range corazaMatches(t, rules.String(), values...) {
		for _, md := range mr.MatchedDatas() {
			got[fmt.Sprint(mr.Rule().ID()-1, " ", md.Key())] = true
		}
	}
	for i, pattern := range patterns {
		re := regexp.MustCompile(pattern)
		for n, value := range values {
			if want := re.MatchString(value); got[fmt.Sprint(i, " ", n)] != want {
				t.Errorf("%s on %q: matched %v, want %v", pattern, value, !want, want)
			}
		}
	}

	rules.Reset()
	for i, pattern := range []string{`^\s$`, `^[\s]$`, `^[[:]?\s$`, `^[^\S]$`} {
		fmt.Fprintf(&rules, "SecRule ARGS_GET \"@rx %s\" \"id:%d,phase:1,pass,log\"\n", pattern, i+1)
	}
	if n := len(corazaMatches(t, rules.String(), "\v")); n != 4 {
		t.Errorf("%d of 4 patterns take the vertical tab as a space", n)
	}
}

// Empty character classes must load without panicking in countsMultibyte, and
// negated classes that exclude non-ASCII runes must not retry bytewise and
// match the excluded character. scripts/coraza/rx-bytes-class-bounds.patch.
func TestCorazaCountsMultibyteEmptyAndNonASCIIClasses(t *testing.T) {
	for _, pat := range []string{`[^\s\S]`, `[^\w\W]`, `[^\d\D]`, `[^\x00-\x{10ffff}]`} {
		rule := fmt.Sprintf(`SecRule ARGS_GET "@rx %s" "id:1,phase:1,pass,log"`, pat)
		if got := corazaMatches(t, rule, "", "a", "é", "\xff"); len(got) != 0 {
			t.Errorf("%s matched %d inputs, want 0", pat, len(got))
		}
	}
	cases := []struct {
		pattern, value string
		want           bool
	}{
		{`[^\x{00e9}]`, "é", false},
		{`^[^\x{00e9}]{2}$`, "é", false},
		{`[^\p{L}]`, "é", false},
		{`[^\x{00e9}]`, "a", true},
		{`[^a-z]{4}`, "éé", true},
		{`[^\x00-\x7f]{2}`, "é", true},
	}
	for _, c := range cases {
		rule := fmt.Sprintf(`SecRule ARGS_GET "@rx %s" "id:1,phase:1,pass,log"`, c.pattern)
		if got := len(corazaMatches(t, rule, c.value)) > 0; got != c.want {
			t.Errorf("%s on %q: matched %v, want %v", c.pattern, c.value, got, c.want)
		}
	}
}

// (?i)\Q...\E must preserve raw non-UTF-8 bytes so an invalid-UTF-8 pattern is
// rejected just as it is without (?i), instead of silently rewriting raw bytes
// to U+FFFD. scripts/coraza/rx-fold-quote-bytes.patch.
func TestCorazaFoldsQuotedRawBytes(t *testing.T) {
	if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(
		"SecRuleEngine On\nSecRule ARGS_GET \"@rx (?i)^\\Qabc\xff\\E$\" \"id:1,phase:1,pass,log\"\n",
	)); err == nil || !strings.Contains(err.Error(), "invalid UTF-8") {
		t.Errorf("(?i)\\Q<invalid utf-8>\\E compile err = %v, want invalid UTF-8", err)
	}
	cases := []struct {
		pattern, value string
		want           bool
	}{
		{"(?i)^\\Qcafé\\E$", "CAFé", true},
		{"(?i)^\\Qcafé\\E$", "café", true},
		{"(?i)^\\Qa+b.c\\E$", "A+B.C", true},
		{"(?i)^\\Qa+b.c\\E$", "AxB.C", false},
	}
	for _, c := range cases {
		rule := fmt.Sprintf(`SecRule ARGS_GET "@rx %s" "id:1,phase:1,pass,log"`, c.pattern)
		if got := len(corazaMatches(t, rule, c.value)) > 0; got != c.want {
			t.Errorf("%s on %q: matched %v, want %v", c.pattern, c.value, got, c.want)
		}
	}
}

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

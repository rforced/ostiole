package rulecheck

import (
	"fmt"
	"strings"

	"ostiole/internal/model"
)

// aliasWeakened reports whether an edit to an alias a block names makes the
// block hold less back. A block on a plain alias holds back what the alias
// lists, so it holds less when an entry is gone, the alias is left empty (the
// renderer skips the rule) or turns into a list fetched from a URL, or its type
// changes. A block on an inverted alias holds back all but what the alias lists,
// so it holds less when an entry is added. Adding to a plain list blocks more.
func aliasWeakened(saved, draft *model.Config, name string, inverted bool) bool {
	was, _ := saved.Alias(name)
	now, _ := draft.Alias(name)
	if was == nil || now == nil {
		return was != now
	}
	if was.Type != now.Type || now.Fetched() && !was.Fetched() {
		return true
	}
	if inverted {
		return entriesMissing(now, was)
	}
	return entriesMissing(was, now)
}

// entriesMissing reports whether an entry of from is not in to, comparing
// addresses, port ranges, country codes and AS numbers by their canonical form.
// A URL entry counts once for each time it is written: validation refuses a
// URL twice, so two that are one string here differ only in a credential the
// redaction blanked, and one of them removed must still show. Any other entry
// is a set member, as a duplicate removed loses nothing.
func entriesMissing(from, to *model.Alias) bool {
	have := map[string]int{}
	for _, e := range to.Entries {
		have[canonEntry(to.Type, e)]++
	}
	for _, e := range from.Entries {
		key := canonEntry(from.Type, e)
		if have[key] == 0 {
			return true
		}
		if model.IsURLEntry(e) {
			have[key]--
		}
	}
	return false
}

func canonEntry(t model.AliasType, e string) string {
	switch t {
	case model.AliasHosts:
		if p, err := model.ParseAddress(e); err == nil {
			return p.String()
		}
	case model.AliasPorts:
		if pr, err := model.ParsePortRange(e); err == nil {
			return fmt.Sprintf("%d-%d", pr.Lo, pr.Hi)
		}
	case model.AliasGeoIP:
		return strings.ToLower(strings.TrimSpace(e))
	case model.AliasASN:
		if n, err := model.ParseASN(e); err == nil {
			return model.FormatASN(n)
		}
	}
	return e
}

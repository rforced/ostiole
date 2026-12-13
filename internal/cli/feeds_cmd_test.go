package cli

import (
	"testing"

	"ostiole/internal/feeds"
)

func TestTheAliasesTableSaysWhatTheFirewallHolds(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		s             feeds.Status
		entries, note string
	}{
		{feeds.Status{Entries: 3}, "not fetched", ""},
		{feeds.Status{Known: true, Entries: 3, Stale: true}, "3", "stale"},
		{feeds.Status{Known: true, LastError: "timed out", NotLoaded: true}, "0", "not in the firewall"},
		{feeds.Status{Known: true, LoadError: "Error: refused", NotLoaded: true, LastError: "timed out"}, "0", "not updated in the firewall: Error: refused"},
	} {
		if got := entriesOf(c.s); got != c.entries {
			t.Errorf("%+v: entries %q, want %q", c.s, got, c.entries)
		}
		if got := noteOf(c.s); got != c.note {
			t.Errorf("%+v: note %q, want %q", c.s, got, c.note)
		}
	}
}

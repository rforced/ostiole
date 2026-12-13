package cli

import (
	"slices"
	"testing"
	"time"

	"ostiole/internal/feeds"
	"ostiole/internal/model"
)

// The engine renders from the cache the refresher saves into, so an apply
// after a fetch carries the list rather than the one the process started
// with, or none.
func TestTheEngineSeesWhatTheRefresherSaved(t *testing.T) {
	g := &globals{configDir: t.TempDir(), netBackend: "none"}
	first, second := g.feeds(), g.feeds()
	if first != second {
		t.Fatal("two caches in one process")
	}
	eng, err := g.engine()
	if err != nil {
		t.Fatal(err)
	}
	a := model.Alias{Name: "ip_us", Type: model.AliasHosts, Entries: []string{"https://example.invalid/us.txt"}}
	cfg := &model.Config{Aliases: []model.Alias{a}}
	save := func(entries ...string) {
		t.Helper()
		if err := g.feeds().Save(a, []feeds.Part{{Source: a.Entries[0], Entries: len(entries)}}, entries, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	save("192.0.2.0/24")
	if got := eng.FeedEntries(cfg)["ip_us"]; !slices.Equal(got, []string{"192.0.2.0/24"}) {
		t.Errorf("a new alias: the engine renders %v", got)
	}
	save("198.51.100.0/24")
	if got := eng.FeedEntries(cfg)["ip_us"]; !slices.Equal(got, []string{"198.51.100.0/24"}) {
		t.Errorf("a changed list: the engine renders %v", got)
	}
}

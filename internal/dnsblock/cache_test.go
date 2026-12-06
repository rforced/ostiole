package dnsblock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
)

// What no list can be read from goes when the cache loads and when it
// prunes: metadata that does not parse, and names with no metadata
// beside them. A list, names a save is still writing, and the record of
// the last merge stay.
func TestCacheDropsFilesThatDoNotParse(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c := NewCache(dir)
	if err := c.Save(Meta{Name: "ads", FetchedAt: time.Now()}, []string{"ads.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveMerged(Result{Domains: 1}); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string, age time.Duration) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
		return path
	}
	gone := func(paths ...string) {
		t.Helper()
		for _, path := range paths {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s stayed: %v", filepath.Base(path), err)
			}
		}
	}
	kept := []string{c.namesPath("ads"), c.metaPath("ads"), filepath.Join(dir, mergedName),
		write("saving.txt", "saving.example.com\n", 0)}
	stayed := func() {
		t.Helper()
		for _, path := range kept {
			if _, err := os.Stat(path); err != nil {
				t.Errorf("%s went: %v", filepath.Base(path), err)
			}
		}
	}

	broken := []string{
		write("trackers.json", "{not json", time.Hour),
		write("trackers.txt", "tracker.example.net\n", time.Hour),
		write("unnamed.json", "{}", time.Hour),
		write("orphan.txt", "orphan.example.org\n", time.Hour),
	}
	reopened := NewCache(dir)
	gone(broken...)
	stayed()
	if _, ok := reopened.Meta("ads"); !ok {
		t.Error("the list did not load")
	}
	if _, ok := reopened.Merged(); !ok {
		t.Error("the merge's record did not load")
	}

	late := write("late.txt", "late.example.com\n", time.Hour)
	reopened.Prune(&model.Config{Blocking: model.Blocking{Lists: []model.BlockList{{Name: "ads"}}}})
	gone(late)
	stayed()
}

// The applied options survive a restart's sweep, stand in for the
// configuration's, and go once forgotten.
func TestCacheKeepsTheAppliedOptions(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig()
	cfg.Blocking.Lists = append(cfg.Blocking.Lists, model.BlockList{Name: "ai", Enabled: true, AIServices: []string{"poe"}})
	names := func(o Options) []string {
		d, _ := o.AIDomains("ai")
		return d
	}
	if got := names(NewCache(dir).Options(cfg)); !slices.Equal(got, []string{"poe.com"}) {
		t.Errorf("before an apply: %v", got)
	}
	applied := OptionsFor(cfg)
	applied.AILists = []AIList{{Name: "ai", Domains: []string{"old.example"}}}
	if err := NewCache(dir).SaveApplied(&applied); err != nil {
		t.Fatal(err)
	}
	c := NewCache(dir)
	if got := names(c.Options(cfg)); !slices.Equal(got, []string{"old.example"}) {
		t.Errorf("after an apply: %v", got)
	}
	if err := c.SaveApplied(nil); err != nil {
		t.Fatal(err)
	}
	if got := names(c.Options(cfg)); !slices.Equal(got, []string{"poe.com"}) {
		t.Errorf("once forgotten: %v", got)
	}
	var nilCache *Cache
	if got := nilCache.Options(cfg); !got.Enabled {
		t.Errorf("no cache: %+v", got)
	}
}

// A refresh installs under what was applied, so an AI services table a
// release changed waits for the apply.
func TestPushRendersUnderTheAppliedOptions(t *testing.T) {
	cfg := testConfig()
	cfg.Blocking.Lists = []model.BlockList{{Name: "ai", Enabled: true, AIServices: []string{"chatgpt"}}}
	applied := OptionsFor(cfg)
	applied.AILists = []AIList{{Name: "ai", Domains: []string{"old.example"}}}
	loader := &recordingLoader{}
	r := &Refresher{Cache: NewCache(t.TempDir()), Loader: loader}
	if err := r.Cache.SaveApplied(&applied); err != nil {
		t.Fatal(err)
	}
	r.Push(context.Background(), cfg)
	if !strings.Contains(loader.last, "local=/old.example/") || strings.Contains(loader.last, "chatgpt.com") {
		t.Errorf("installed:\n%s", loader.last)
	}
}

// A damaged record, or one that says the DNS server is off, is no record:
// the configuration stands in, and the file waits for the next apply, a
// start and a prune included.
func TestCacheIgnoresADamagedRecord(t *testing.T) {
	for _, raw := range []string{"null", "{}", `{"enabled":false}`, "{not json"} {
		dir := t.TempDir()
		c := NewCache(dir)
		path := filepath.Join(dir, appliedName)
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := c.Options(testConfig()); !got.Enabled || !got.UseLists {
			t.Errorf("%s: %+v", raw, got)
		}
		NewCache(dir).Prune(testConfig())
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	var nilCache *Cache
	if err := nilCache.SaveApplied(&Options{Enabled: true}); err != nil {
		t.Errorf("no cache: %v", err)
	}
}

// An AI list is counted from the table and never reads as stale or
// unfetched.
func TestStatusesDescribeAnAIList(t *testing.T) {
	cfg := testConfig()
	cfg.Blocking.Lists = []model.BlockList{{Name: "ai", Enabled: true, AIServices: []string{"poe", "gone", "chatgpt"}}}
	c := NewCache(t.TempDir())
	got := c.Statuses(cfg)
	if len(got) != 1 {
		t.Fatalf("statuses %+v", got)
	}
	st := got[0]
	if st.Domains != 6 || !slices.Equal(st.Services, []string{"Poe", "ChatGPT"}) || st.Stale || st.FetchedAt != nil || st.URL != "" || st.Format != "" {
		t.Errorf("status %+v", st)
	}
	if n := c.Total(cfg); n != 6 {
		t.Errorf("total %d, want 6", n)
	}
}

// A list of AI services that takes a fetched list's name leaves nothing of
// the old one to read.
func TestPruneDropsWhatAnAIListsNameLeftBehind(t *testing.T) {
	dir := t.TempDir()
	c := NewCache(dir)
	if err := c.Save(Meta{Name: "ai", FetchedAt: time.Now()}, []string{"old.example.com"}); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.Blocking.Lists = []model.BlockList{{Name: "ai", Enabled: true, AIServices: []string{"poe"}}}
	c.Prune(cfg)
	if _, ok := c.Meta("ai"); ok {
		t.Error("the old list's metadata stayed")
	}
	if _, err := os.Stat(c.namesPath("ai")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old list's names stayed: %v", err)
	}
}

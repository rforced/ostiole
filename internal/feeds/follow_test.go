package feeds

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"ostiole/internal/model"
)

func urlAlias(name string, urls ...string) model.Alias {
	return model.Alias{Name: name, Type: model.AliasHosts, Entries: urls}
}

// saveLists saves an alias with what each of its URLs held.
func saveLists(t *testing.T, c *Cache, a model.Alias, lists map[string][]string) {
	t.Helper()
	var parts []Part
	var all [][]string
	for _, u := range a.URLs() {
		parts = append(parts, Part{Source: u, Entries: len(lists[u])})
		all = append(all, lists[u])
	}
	if err := c.save(a, parts, merge(all), lists, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// A list another process wrote replaces the one this cache held, and the
// error from this cache's own last try goes with it.
func TestTheCacheReadsAListAnotherProcessWrote(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a := urlAlias("drop", "http://example.invalid/drop")
	cfg := config(a)
	daemon := NewCache(dir)
	saveLists(t, daemon, a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
	daemon.recordError(a.Name, errors.New("timed out"), time.Now(), Sources(cfg, a), 0)
	if daemon.TookOutside() {
		t.Error("the cache's own save reads as another process's")
	}

	cli := NewCache(dir)
	if cli.TookOutside() {
		t.Error("the first load reads as another process's write")
	}
	saveLists(t, cli, a, map[string][]string{a.Entries[0]: {"198.51.100.0/24"}})
	if got := daemon.For(cfg)["drop"]; !slices.Equal(got, []string{"198.51.100.0/24"}) {
		t.Errorf("For = %v, want the other process's list", got)
	}
	if st := daemon.Statuses(cfg)[0]; st.LastError != "" {
		t.Errorf("the old error stayed: %q", st.LastError)
	}
	if !daemon.TookOutside() {
		t.Error("TookOutside did not say so")
	}
	if daemon.TookOutside() {
		t.Error("TookOutside said so twice")
	}
}

func TestTheCacheDropsAListAnotherProcessRemoved(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a, b := urlAlias("a", "http://example.invalid/a"), urlAlias("b", "http://example.invalid/b")
	cfg := config(a, b)
	daemon := NewCache(dir)
	saveLists(t, daemon, a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
	saveLists(t, daemon, b, map[string][]string{b.Entries[0]: {"198.51.100.0/24"}})

	NewCache(dir).Forget("a")
	got := daemon.For(cfg)
	if _, ok := got["a"]; ok || len(got["b"]) != 1 {
		t.Errorf("after a removal: %v", got)
	}
	if daemon.TookOutside() {
		t.Error("a removal asks for a push")
	}

	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if got := daemon.For(cfg); len(got) != 0 {
		t.Errorf("after the folder went: %v", got)
	}
}

// A file that does not parse keeps the list the cache last read from it,
// and stays where it is: only the first load removes such a file.
func TestAFileThatDoesNotParseKeepsTheLastList(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a := urlAlias("drop", "http://example.invalid/drop")
	cfg := config(a)
	daemon := NewCache(dir)
	saveLists(t, daemon, a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
	path := filepath.Join(dir, "drop.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got := daemon.For(cfg)["drop"]; !slices.Equal(got, []string{"192.0.2.0/24"}) {
			t.Errorf("For = %v, want the last good list", got)
		}
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the file was removed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	daemon.mu.Lock()
	kept := daemon.files["drop.json"]
	daemon.mu.Unlock()
	if kept.stamp != stampOf(info) || kept.alias != "drop" {
		t.Errorf("tracked %+v; a file that does not parse is read again at every look", kept)
	}
	if NewCache(dir); !errors.Is(statErr(path), os.ErrNotExist) {
		t.Error("the first load of a new cache kept a file that does not parse")
	}
}

func statErr(path string) error {
	_, err := os.Stat(path)
	return err
}

// Saves from one cache while another reads end with the reader holding the
// last save. Run with -race.
func TestSavesRacingReads(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a := urlAlias("drop", "http://example.invalid/drop")
	cfg := config(a)
	reader, writer := NewCache(dir), NewCache(dir)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 50 {
			saveLists(t, writer, a, map[string][]string{a.Entries[0]: {"192.0.2." + itoa(i)}})
		}
	})
	wg.Go(func() {
		for range 200 {
			_ = reader.For(cfg)
		}
	})
	wg.Wait()
	if got := reader.For(cfg)["drop"]; !slices.Equal(got, []string{"192.0.2.49"}) {
		t.Errorf("For = %v, want the last save", got)
	}
}

func itoa(i int) string { return string(rune('0'+i/10)) + string(rune('0'+i%10)) }

func TestKnownIsOnePredicate(t *testing.T) {
	t.Parallel()
	u1, u2, u3 := "http://example.invalid/1", "http://example.invalid/2", "http://example.invalid/3"
	for name, tc := range map[string]struct {
		saved   model.Alias
		lists   map[string][]string
		now     model.Alias
		known   bool
		entries []string
	}{
		"no record":         {now: urlAlias("x", u1)},
		"every part moved":  {saved: urlAlias("x", u1), lists: map[string][]string{u1: {"192.0.2.0/24"}}, now: urlAlias("x", u2)},
		"one of two kept":   {saved: urlAlias("x", u1, u2), lists: map[string][]string{u1: {"192.0.2.0/24"}, u2: {"198.51.100.0/24"}}, now: urlAlias("x", u1, u3), known: true, entries: []string{"192.0.2.0/24"}},
		"fetched and empty": {saved: urlAlias("x", u1), lists: map[string][]string{u1: {}}, now: urlAlias("x", u1), known: true, entries: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := NewCache(t.TempDir())
			if tc.saved.Name != "" {
				saveLists(t, c, tc.saved, tc.lists)
			}
			cfg := config(tc.now)
			if got := c.Known(cfg, tc.now); got != tc.known {
				t.Errorf("Known = %v", got)
			}
			got, in := c.For(cfg)["x"]
			if in != tc.known || (tc.known && !slices.Equal(got, tc.entries)) {
				t.Errorf("For = %v, %v; want %v, %v", got, in, tc.entries, tc.known)
			}
			// The status counts what was fetched, as the list it opens does.
			st := c.Statuses(cfg)[0]
			want := 0
			if tc.known {
				want = len(merge(mapValues(tc.lists)))
			}
			if st.Known != tc.known || st.Entries != want {
				t.Errorf("status known %v entries %d, want %v %d", st.Known, st.Entries, tc.known, want)
			}
		})
	}

	t.Run("an older file without lists", func(t *testing.T) {
		t.Parallel()
		c := NewCache(t.TempDir())
		if err := c.Save(urlAlias("x", u1), []Part{{Source: u1, Entries: 1}}, []string{"192.0.2.0/24"}, time.Now()); err != nil {
			t.Fatal(err)
		}
		cfg := config(urlAlias("x", u2))
		if !c.Known(cfg, cfg.Aliases[0]) || len(c.For(cfg)["x"]) != 1 {
			t.Error("a record without lists is not known")
		}
	})
}

func mapValues(m map[string][]string) [][]string {
	out := make([][]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

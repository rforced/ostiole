package feeds

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// stamp tells one version of a cache file from another without reading it.
type stamp struct {
	size int64
	mod  time.Time
	ino  uint64
}

func stampOf(info fs.FileInfo) stamp {
	s := stamp{size: info.Size(), mod: info.ModTime()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		s.ino = st.Ino
	}
	return s
}

// tracked is the stamp of a file and the alias it held when last read.
type tracked struct {
	stamp
	alias string
}

// sync brings the cache in line with its directory: a file another process
// wrote is read again, one it removed is dropped. The cache's own saves
// record their stamp and read nothing back. Holding c.mu.
func (c *Cache) sync() { c.syncFiles(false) }

// syncFiles is sync; first is the load NewCache makes, which removes a file
// that does not parse, since Prune would never learn of it.
func (c *Cache) syncFiles(first bool) {
	entries, err := os.ReadDir(c.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		for name, t := range c.files {
			c.drop(t.alias)
			delete(c.files, name)
		}
		return
	}
	if err != nil {
		return
	}
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.HasSuffix(name, ".json") {
			continue
		}
		seen[name] = true
		info, err := e.Info()
		if err != nil {
			continue
		}
		if t, ok := c.files[name]; ok && t.stamp == stampOf(info) {
			continue
		}
		c.read(name, first)
	}
	// A list another process removed is dropped, and pushes nothing: the
	// sets keep what they hold, as for any list the cache does not know.
	for name, t := range c.files {
		if !seen[name] {
			c.drop(t.alias)
			delete(c.files, name)
		}
	}
}

// read loads one file, its stamp and its bytes from one open descriptor so
// both belong to the same inode. A file that does not parse keeps the last
// good record and is not read again until it changes. Holding c.mu.
func (c *Cache) read(name string, first bool) {
	path := filepath.Join(c.Dir, name)
	fh, err := os.Open(path)
	if err != nil {
		return
	}
	defer fh.Close()
	info, err := fh.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	s := stampOf(info)
	if t, ok := c.files[name]; ok && t.stamp == s {
		return
	}
	raw, err := io.ReadAll(fh)
	if err != nil {
		return
	}
	prev := c.files[name].alias
	f, err := parseCached(raw)
	if err != nil {
		if first && os.Remove(path) == nil {
			slog.Info("removed a cached feed that does not parse", "file", path)
			return
		}
		c.files[name] = tracked{stamp: s, alias: prev}
		return
	}
	if prev != "" && prev != f.Alias {
		c.drop(prev)
	}
	c.files[name] = tracked{stamp: s, alias: f.Alias}
	c.loaded[f.Alias] = f
	delete(c.errs, f.Alias)
	delete(c.order, f.Alias)
	delete(c.narrowed, f.Alias)
	if !first {
		c.outside = true
	}
}

// drop forgets what the cache holds for an alias. Holding c.mu.
func (c *Cache) drop(alias string) {
	if alias == "" {
		return
	}
	delete(c.loaded, alias)
	delete(c.errs, alias)
	delete(c.order, alias)
	delete(c.narrowed, alias)
	delete(c.pushes.errs, alias)
	delete(c.pushes.missing, alias)
}

// TookOutside reports, once, that the cache picked up a list another
// process wrote since it last said so.
func (c *Cache) TookOutside() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sync()
	took := c.outside
	c.outside = false
	return took
}

// parseCached reads one cache file.
func parseCached(raw []byte) (cached, error) {
	var st stored
	err := json.Unmarshal(raw, &st)
	f := st.cached
	switch {
	case err != nil:
		return cached{}, err
	case f.Alias == "":
		return cached{}, errors.New("no alias named")
	case f.Lists != nil:
		lists := make([][]string, 0, len(f.Parts))
		for _, p := range f.Parts {
			lists = append(lists, f.Lists[p.Source])
		}
		f.Entries = merge(lists)
	case len(st.Entries) > 0:
		// Written before lists were merged, perhaps.
		if err := json.Unmarshal(st.Entries, &f.Entries); err != nil {
			return cached{}, err
		}
		f.Entries = merge([][]string{f.Entries})
	}
	// A file written before default routes were refused may hold one.
	f.Entries = slices.DeleteFunc(f.Entries, defaultRoute)
	for source, list := range f.Lists {
		f.Lists[source] = slices.DeleteFunc(list, defaultRoute)
	}
	return f, nil
}

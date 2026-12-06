package dnsblock

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"ostiole/internal/atomicfile"
	"ostiole/internal/model"
)

// Cache keeps what each list last gave us: the names in one plain text file
// per list, sorted so the merge can stream them, and a little metadata
// beside it. A router that boots without a working line blocks what it blocked
// yesterday.
type Cache struct {
	Dir string

	mu     sync.RWMutex
	meta   map[string]Meta
	errs   map[string]cacheError
	merged *Result
}

// Meta is what is known about one cached list.
type Meta struct {
	Name      string           `json:"name"`
	URL       string           `json:"url,omitempty"`
	Format    model.ListFormat `json:"format,omitempty"`
	FetchedAt time.Time        `json:"fetchedAt"`
	Domains   int              `json:"domains"`
	// Skipped is how many lines held nothing usable. A list that is mostly
	// skipped is a list being read the wrong way.
	Skipped int `json:"skipped,omitempty"`
	// Sum identifies the contents, so a refresh that changed nothing does
	// not restart dnsmasq.
	Sum string `json:"sum,omitempty"`
}

type cacheError struct {
	message string
	when    time.Time
}

// Status is what the UI shows about one list.
type Status struct {
	Name        string           `json:"name"`
	URL         string           `json:"url,omitempty"`
	Format      model.ListFormat `json:"format,omitempty"`
	Enabled     bool             `json:"enabled"`
	Domains     int              `json:"domains"`
	Skipped     int              `json:"skipped,omitempty"`
	FetchedAt   *time.Time       `json:"fetchedAt,omitempty"`
	LastError   string           `json:"lastError,omitempty"`
	LastTriedAt *time.Time       `json:"lastTriedAt,omitempty"`
	// Services names an AI list's services. Its names come with the
	// release, so it is never fetched and never stale.
	Services []string `json:"services,omitempty"`
	// Stale is true when the cache is older than twice the refresh period,
	// which usually means the router cannot reach the publisher.
	Stale bool `json:"stale"`
}

// NewCache returns a cache over dir, reading whatever metadata is there.
func NewCache(dir string) *Cache {
	c := &Cache{Dir: dir, meta: map[string]Meta{}, errs: map[string]cacheError{}}
	c.loadAll()
	return c
}

func (c *Cache) loadAll() {
	c.sweep()
	entries, err := os.ReadDir(c.Dir)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(c.Dir, e.Name()))
		if err != nil {
			continue
		}
		var m Meta
		if err := json.Unmarshal(raw, &m); err != nil || m.Name == "" {
			continue
		}
		c.meta[m.Name] = m
	}
	if raw, err := os.ReadFile(filepath.Join(c.Dir, mergedName)); err == nil {
		var res Result
		if json.Unmarshal(raw, &res) == nil {
			c.merged = &res
		}
	}
}

func (c *Cache) namesPath(name string) string { return filepath.Join(c.Dir, safeName(name)+".txt") }
func (c *Cache) metaPath(name string) string  { return filepath.Join(c.Dir, safeName(name)+".json") }

// Save records the names a list gave us. They are sorted by reversed labels
// and reduced: a list that names both example.com and ads.example.com keeps
// only example.com, because blocking is by subtree.
func (c *Cache) Save(m Meta, domains []string) error {
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	reduced := Reduce(domains)
	m.Domains = len(reduced)

	f, err := atomicfile.Create(c.namesPath(m.Name), 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	sum := sha256.New()
	w := bufio.NewWriterSize(io.MultiWriter(f, sum), 64<<10)
	for _, d := range reduced {
		if _, err := w.WriteString(d); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if err := f.Commit(); err != nil {
		return err
	}
	m.Sum = hex.EncodeToString(sum.Sum(nil))

	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(c.metaPath(m.Name), raw, 0o600); err != nil {
		return err
	}
	c.mu.Lock()
	c.meta[m.Name] = m
	delete(c.errs, m.Name)
	c.mu.Unlock()
	return nil
}

// Reduce sorts names so a parent comes before everything under it, drops the
// ones a parent already covers, and drops duplicates.
//
// It works in place and leaves the slice it was given rearranged: a second
// copy of two and a half million names is a hundred megabytes that an
// appliance would rather keep. Callers must not use the input afterwards.
func Reduce(domains []string) []string {
	for i, d := range domains {
		domains[i] = ReverseLabels(d)
	}
	sort.Strings(domains)
	// Compacting into the same backing array is safe: the write index
	// never overtakes the read index.
	out := domains[:0]
	last := ""
	for _, k := range domains {
		if last != "" && covers(last, k) {
			continue
		}
		last = k
		out = append(out, k)
	}
	for i, k := range out {
		out[i] = ReverseLabels(k)
	}
	return slices.Clip(out)
}

// mergedName holds what the last successful merge came to. The UI needs
// that number to say whether the ceiling is in the way, and re-rendering a
// few million names to find out would cost a second of CPU every time the
// page is opened.
const mergedName = "merged-result.json"

// SaveMerged records the result of the merge that was just installed.
func (c *Cache) SaveMerged(res Result) error {
	res.At = time.Now().UTC().Truncate(time.Second)
	raw, err := json.Marshal(res)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(filepath.Join(c.Dir, mergedName), raw, 0o600); err != nil {
		return err
	}
	c.mu.Lock()
	c.merged = &res
	c.mu.Unlock()
	return nil
}

// appliedName holds the options the last apply installed. A refresh, a
// lookup and the query log work from them, not from what this release
// would render, which waits for an apply (ADR-0038): a release that changes
// the AI services table changes nothing until then.
const appliedName = "applied-options.json"

// SaveApplied records the options an apply installed, or forgets them when
// o is nil, which is the DNS server being switched off.
func (c *Cache) SaveApplied(o *Options) error {
	if c == nil {
		return nil
	}
	path := filepath.Join(c.Dir, appliedName)
	if o == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, raw, 0o600)
}

// Options are the options in force: the last apply's, or cfg's before
// there was one. The file is read each time, since the CLI and the daemon
// each hold a cache of their own over the same directory.
func (c *Cache) Options(cfg *model.Config) Options {
	if o, ok := c.applied(); ok {
		return o
	}
	return OptionsFor(cfg)
}

// applied reads the record. One that says the DNS server is off is no
// record: switching it off removes the file, so only damage leaves that.
// A damaged record is left for the next apply to replace, not removed:
// a read that failed for a moment would otherwise lose a good one.
func (c *Cache) applied() (Options, bool) {
	if c == nil {
		return Options{}, false
	}
	raw, err := os.ReadFile(filepath.Join(c.Dir, appliedName))
	if err != nil {
		return Options{}, false
	}
	var o Options
	if json.Unmarshal(raw, &o) != nil || !o.Enabled {
		return Options{}, false
	}
	return o, true
}

// Merged returns what the last installed merge came to.
func (c *Cache) Merged() (Result, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.merged == nil {
		return Result{}, false
	}
	return *c.merged, true
}

// Open reads the names of one list, in reversed-label order.
func (c *Cache) Open(name string) (io.ReadCloser, error) {
	return os.Open(c.namesPath(name))
}

// Meta returns what is known about a cached list.
func (c *Cache) Meta(name string) (Meta, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m, ok := c.meta[name]
	return m, ok
}

// Forget drops a list that no longer exists, so its names do not sit on
// disk holding a list nobody asked for.
func (c *Cache) Forget(name string) {
	c.mu.Lock()
	delete(c.meta, name)
	delete(c.errs, name)
	c.mu.Unlock()
	_ = os.Remove(c.namesPath(name))
	_ = os.Remove(c.metaPath(name))
}

// Prune removes cached lists the configuration no longer has, and the
// files no list can be read from.
func (c *Cache) Prune(cfg *model.Config) {
	keep := map[string]bool{}
	for _, l := range cfg.Blocking.Lists {
		// An AI list's names come from the options; whatever a list of the
		// same name left in the cache is nobody's now.
		keep[l.Name] = len(l.AIServices) == 0
	}
	c.mu.RLock()
	var gone []string
	for name := range c.meta {
		if !keep[name] {
			gone = append(gone, name)
		}
	}
	c.mu.RUnlock()
	for _, name := range gone {
		c.Forget(name)
	}
	c.sweep()
}

// sweep removes metadata that does not parse and names with no parseable
// metadata beside them: nothing reads either, and Prune knows only the
// lists that load. Save writes the names first, so names younger than a
// minute may be a save still running and stay.
func (c *Cache) sweep() {
	entries, err := os.ReadDir(c.Dir)
	if err != nil {
		return
	}
	described := map[string]bool{}
	var removed []string
	for _, e := range entries {
		base, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || e.IsDir() || e.Name() == mergedName || e.Name() == appliedName {
			continue
		}
		path := filepath.Join(c.Dir, e.Name())
		raw, err := os.ReadFile(path)
		var m Meta
		switch {
		case err != nil:
			described[base] = true // unread is not unparseable
		case json.Unmarshal(raw, &m) == nil && m.Name != "":
			described[base] = true
		case os.Remove(path) == nil:
			removed = append(removed, path)
		}
	}
	for _, e := range entries {
		base, ok := strings.CutSuffix(e.Name(), ".txt")
		if !ok || e.IsDir() || described[base] {
			continue
		}
		if info, err := e.Info(); err != nil || time.Since(info.ModTime()) < time.Minute {
			continue
		}
		if path := filepath.Join(c.Dir, e.Name()); os.Remove(path) == nil {
			removed = append(removed, path)
		}
	}
	if len(removed) > 0 {
		slog.Info("removed cached blocklist files that do not parse", "files", removed)
	}
}

func (c *Cache) recordError(name string, err error, when time.Time) {
	c.mu.Lock()
	c.errs[name] = cacheError{message: err.Error(), when: when}
	c.mu.Unlock()
}

// FetchedAt reports when a list was last fetched successfully.
func (c *Cache) FetchedAt(name string) (time.Time, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m, ok := c.meta[name]
	return m.FetchedAt, ok
}

// Statuses describes every list in the configuration.
func (c *Cache) Statuses(cfg *model.Config) []Status {
	out := []Status{}
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.Now()
	for _, l := range cfg.Blocking.Lists {
		if len(l.AIServices) > 0 {
			st := Status{Name: l.Name, Enabled: l.Enabled, Domains: len(model.AIServiceDomains(l.AIServices))}
			for _, id := range l.AIServices {
				if s, ok := model.AIServiceByID(id); ok {
					st.Services = append(st.Services, s.Name)
				}
			}
			out = append(out, st)
			continue
		}
		st := Status{Name: l.Name, URL: l.URL, Format: l.FormatOrAuto(), Enabled: l.Enabled}
		if m, ok := c.meta[l.Name]; ok {
			st.Domains = m.Domains
			st.Skipped = m.Skipped
			if !m.FetchedAt.IsZero() {
				at := m.FetchedAt
				st.FetchedAt = &at
			}
			st.Format = m.Format
			st.Stale = l.URL != "" && now.Sub(m.FetchedAt) > 2*RefreshPeriod(l)
		} else {
			st.Stale = l.URL != ""
		}
		if e, ok := c.errs[l.Name]; ok {
			st.LastError = e.message
			when := e.when
			st.LastTriedAt = &when
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Total is how many names all the enabled lists come to once merged. It is
// the number the UI shows and the number the ceiling applies to.
func (c *Cache) Total(cfg *model.Config) int {
	n := 0
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, l := range cfg.Blocking.EnabledLists() {
		if len(l.AIServices) > 0 {
			n += len(model.AIServiceDomains(l.AIServices))
			continue
		}
		n += c.meta[l.Name].Domains
	}
	return n
}

// RefreshPeriod is how often a list should be fetched.
func RefreshPeriod(l model.BlockList) time.Duration {
	const (
		minRefresh     = time.Hour
		defaultRefresh = 24 * time.Hour
	)
	if l.RefreshHours <= 0 {
		return defaultRefresh
	}
	d := time.Duration(l.RefreshHours) * time.Hour
	if d < minRefresh {
		return minRefresh
	}
	return d
}

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		}
		return '_'
	}, s)
}

// ErrNoSource is returned for a list that has nothing to fetch.
var ErrNoSource = errors.New("this list has no URL to fetch")

package feeds

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ostiole/internal/fetch"
	"ostiole/internal/model"
	"ostiole/internal/retry"
	"ostiole/internal/version"
)

const (
	sourceRegistries = "registries"
	sourceMaxMind    = "maxmind"

	// What a range costs in a table, which is what the caps count.
	v4Bytes = 12
	v6Bytes = 34
	// rangeStep is the room a slice under construction starts with.
	rangeStep = 4 << 10
)

type v4Range struct {
	from, to uint32
	cc       [2]byte
}

type v6Range struct {
	from, to [16]byte
	cc       [2]byte
}

// countryTable is what a lookup reads. It is never changed once stored.
type countryTable struct {
	v4      []v4Range
	v6      []v6Range
	source  string
	fetched time.Time
}

// CountriesStatus is what the UI shows of the country table.
type CountriesStatus struct {
	// Source is "registries" or "maxmind": what the table is built from, or
	// will be.
	Source string `json:"source,omitempty"`
	// FetchedAt is when the table's oldest part was fetched; absent while
	// none is held.
	FetchedAt time.Time `json:"fetchedAt,omitzero"`
	Ranges    int       `json:"ranges"`
	LastError string    `json:"lastError,omitempty"`
}

// Countries is the table that says which country an address is in. It is
// built from the regional registries' address tables, or from MaxMind's
// when a licence key is set, and it fetches them once a month in a loop of
// its own, so a slow registry never holds up an alias.
type Countries struct {
	// URL is where a registry's file is; nil is the registries' own. For
	// tests.
	URL func(name string) string

	dir  string
	f    *Fetcher
	wake chan struct{}

	table atomic.Pointer[countryTable]

	// smu guards status and the storing of table, so reading them never
	// waits for a download.
	smu    sync.Mutex
	status CountriesStatus

	// mu is held by a pass from start to end.
	mu       sync.Mutex
	loaded   bool
	regs     map[string]*registry
	source   string
	mm       maxMindTried
	askErr   string
	buildErr string
	builds   int

	registryCap, maxMindCap int64
	maxDownload             int64
	timeout                 time.Duration
	// shuffle puts the registries in the order a pass asks them.
	shuffle func([]string)
}

// maxMindTried is what the pass remembers of the zip it last read.
type maxMindTried struct {
	key     string
	mtime   time.Time
	sum     [sha256.Size]byte
	fails   int
	retryAt time.Time
}

// NewCountries returns a table kept in dir, fetching through f, which is the
// refresher's own so that both go through one MaxMind download.
func NewCountries(dir string, f *Fetcher) *Countries {
	if f == nil {
		f = NewFetcher(nil)
	}
	c := &Countries{
		dir:         dir,
		f:           f,
		wake:        make(chan struct{}, 1),
		registryCap: model.CountryRegistryBytes / 2,
		maxMindCap:  model.CountryMaxMindBytes / 2,
		maxDownload: registryDownload,
		timeout:     registryTimeout,
		shuffle: func(names []string) {
			rand.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] }) //nolint:gosec // only the order of five fetches
		},
	}
	c.reset()
	return c
}

func (c *Countries) reset() {
	c.loaded = false
	c.regs = make(map[string]*registry, len(registries))
	for _, r := range registries {
		c.regs[r.name] = &registry{name: r.name}
	}
	c.source, c.mm, c.askErr, c.buildErr = "", maxMindTried{}, "", ""
}

// Lookup is the lower-case ISO code of the country addr is in, or "" when
// the table does not know.
func (c *Countries) Lookup(addr netip.Addr) string {
	if c == nil {
		return ""
	}
	return c.table.Load().lookup(addr)
}

func (t *countryTable) lookup(addr netip.Addr) string {
	if t == nil {
		return ""
	}
	addr = addr.Unmap()
	var cc [2]byte
	switch {
	case addr.Is4():
		a := addr.As4()
		u := binary.BigEndian.Uint32(a[:])
		i, ok := slices.BinarySearchFunc(t.v4, u, func(r v4Range, u uint32) int {
			switch {
			case r.to < u:
				return -1
			case r.from > u:
				return 1
			}
			return 0
		})
		if !ok {
			return ""
		}
		cc = t.v4[i].cc
	case addr.Is6():
		a := addr.As16()
		i, ok := slices.BinarySearchFunc(t.v6, a, func(r v6Range, a [16]byte) int {
			switch {
			case bytes.Compare(r.to[:], a[:]) < 0:
				return -1
			case bytes.Compare(r.from[:], a[:]) > 0:
				return 1
			}
			return 0
		})
		if !ok {
			return ""
		}
		cc = t.v6[i].cc
	default:
		return ""
	}
	return string(cc[:])
}

// CountriesView is one table and its status, read together.
type CountriesView struct {
	Status CountriesStatus
	table  *countryTable
}

// Lookup is Countries.Lookup on the table the view was taken of.
func (v CountriesView) Lookup(addr netip.Addr) string { return v.table.lookup(addr) }

// View reads the table and its status in one step, so a reader never sees
// one of them from before a switch-off and the other from after.
func (c *Countries) View() CountriesView {
	if c == nil {
		return CountriesView{}
	}
	c.smu.Lock()
	v := CountriesView{Status: c.status, table: c.table.Load()}
	c.smu.Unlock()
	if t := v.table; t != nil {
		v.Status.Source, v.Status.FetchedAt, v.Status.Ranges = t.source, t.fetched, len(t.v4)+len(t.v6)
	}
	return v
}

// Status says what the table is built from and how old it is.
func (c *Countries) Status() CountriesStatus { return c.View().Status }

// setTable replaces the table. Under smu, as View reads it.
func (c *Countries) setTable(t *countryTable) {
	c.smu.Lock()
	c.table.Store(t)
	c.smu.Unlock()
}

// Wake asks Run for a pass now. Two Wakes before the pass ask for one.
func (c *Countries) Wake() {
	if c == nil {
		return
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Run keeps the table until ctx ends: a pass, then a wait for DefaultTick, a
// Wake or the end of ctx. Only this goroutine fetches.
func (c *Countries) Run(ctx context.Context, source func() *model.Config) {
	t := time.NewTicker(DefaultTick)
	defer t.Stop()
	for {
		c.pass(ctx, source())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.wake:
		}
	}
}

func (c *Countries) log() *slog.Logger {
	if c.f != nil && c.f.Log != nil {
		return c.f.Log
	}
	return slog.Default()
}

// pass brings the table up to date with cfg. Two never overlap.
func (c *Countries) pass(ctx context.Context, cfg *model.Config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cfg == nil {
		return
	}
	if !cfg.Traffic.CountriesOn() {
		c.off()
		return
	}
	if !c.loaded {
		c.load()
		c.loaded = true
	}
	if key := cfg.System.MaxMindLicenceKey; key != "" {
		c.passMaxMind(ctx, cfg, key)
		return
	}
	c.passRegistries(ctx)
}

// off drops the table and what was kept for it.
func (c *Countries) off() {
	// The table and its status go together, before the disk is touched.
	c.smu.Lock()
	c.table.Store(nil)
	c.status = CountriesStatus{}
	c.smu.Unlock()
	c.reset()
	if entries, err := os.ReadDir(c.dir); err == nil {
		for _, e := range entries {
			n := e.Name()
			if strings.HasPrefix(n, "registry-") && (strings.HasSuffix(n, ".txt") || strings.HasSuffix(n, ".tried")) {
				_ = os.Remove(filepath.Join(c.dir, n))
			}
		}
	}
}

// load reads what the registries' files say of themselves, and the
// failures kept for them. A file that does not read is ignored and its
// registry is due at once.
func (c *Countries) load() {
	now := time.Now()
	for _, r := range registries {
		reg := c.regs[r.name]
		at, _, err := readCache(c.cachePath(r.name), r.name, nil)
		switch {
		case err == nil:
			reg.held, reg.fetched = true, at
			if at.After(now) {
				reg.fetched = now
			}
		case !errors.Is(err, os.ErrNotExist):
			c.log().Info("ignoring a registry's cached table that does not read", "registry", r.name, "err", err)
		}
		c.readTried(r.name, reg, now)
	}
}

// publish makes what the pass found visible to Status.
func (c *Countries) publish() {
	var parts []string
	for _, e := range []string{c.askErr, c.buildErr} {
		if e != "" {
			parts = append(parts, e)
		}
	}
	if c.source == sourceRegistries {
		for _, r := range registries {
			if e := c.regs[r.name].err; e != "" {
				parts = append(parts, r.name+": "+e)
			}
		}
	}
	c.smu.Lock()
	c.status = CountriesStatus{Source: c.source, LastError: strings.Join(parts, "; ")}
	c.smu.Unlock()
}

// into moves the pass to source, forgetting what belonged to the other.
func (c *Countries) into(source string) {
	if c.source != source {
		c.source, c.mm, c.askErr, c.buildErr = source, maxMindTried{}, "", ""
	}
}

func (c *Countries) passRegistries(ctx context.Context) {
	c.into(sourceRegistries)
	if t := c.table.Load(); t == nil || t.source != sourceRegistries {
		c.rebuild()
	}
	c.publish()
	names := make([]string, len(registries))
	for i, r := range registries {
		names[i] = r.name
	}
	c.shuffle(names)
	for _, name := range names {
		if ctx.Err() != nil {
			return
		}
		if c.regs[name].due(time.Now()) {
			c.fetchRegistry(ctx, name)
			c.publish()
		}
	}
}

// rebuild builds the table from the registries held.
func (c *Countries) rebuild() {
	c.builds++
	t, err := c.buildRegistries("", nil, time.Time{})
	switch {
	case errors.Is(err, errNoRegistry):
	case err != nil:
		c.buildErr = err.Error()
	default:
		c.buildErr = ""
		c.setTable(t)
	}
}

var errNoRegistry = errors.New("no registry is held")

// buildRegistries builds a table from the registries held. fresh, when it
// names one, stands for that registry with the rows fb read at at, in place
// of its file.
func (c *Countries) buildRegistries(fresh string, fb *builder, at time.Time) (*countryTable, error) {
	for {
		b := newBuilder(c.registryCap)
		var oldest time.Time
		var bad *registry
		for _, r := range registries {
			reg := c.regs[r.name]
			fetched := reg.fetched
			var err error
			switch {
			case r.name == fresh:
				fetched, err = at, b.absorb(fb)
			case reg.mem != nil:
				err = b.absorb(reg.mem)
			case reg.held:
				_, _, err = readCache(c.cachePath(r.name), r.name, b.add)
			default:
				continue
			}
			var over *overCap
			if errors.As(err, &over) {
				return nil, err
			}
			if err != nil {
				c.log().Warn("a registry's cached table no longer reads", "registry", r.name, "err", err)
				reg.held, reg.err, bad = false, "its cached table no longer reads", reg
				break
			}
			if oldest.IsZero() || fetched.Before(oldest) {
				oldest = fetched
			}
		}
		switch {
		case bad != nil:
		case oldest.IsZero():
			return nil, errNoRegistry
		default:
			return b.finish(sourceRegistries, oldest), nil
		}
	}
}

func (c *Countries) fetchRegistry(ctx context.Context, name string) {
	reg := c.regs[name]
	started, err := c.download(ctx, name, reg)
	if err == nil || ctx.Err() != nil {
		return
	}
	reg.err = err.Error()
	reg.fails++
	reg.failedAt, reg.started = time.Now(), started
	c.writeTried(name, reg)
	c.log().Warn("could not fetch a registry's address table", "registry", name, "err", err)
}

func (c *Countries) urlFor(name string) string {
	if c.URL != nil {
		return c.URL(name)
	}
	for _, r := range registries {
		if r.name == name {
			return r.url
		}
	}
	return ""
}

// download fetches one registry's file and, when it holds, replaces the
// file kept and the table. It says whether the body had begun to arrive
// when it failed.
func (c *Countries) download(ctx context.Context, name string, reg *registry) (started bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	resp, err := c.get(ctx, c.urlFor(name))
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body := &countedReader{r: io.LimitReader(resp.Body, c.maxDownload+1)}
	out := newCacheOut(c.cachePath(name), c.dir, name)
	defer out.discard()
	fb := newBuilder(c.registryCap)
	err = parseRegistry(name, body, func(k kept, country, family, start, value string) error {
		out.add(country, family, start, value)
		return fb.add(k)
	})
	if body.n > c.maxDownload {
		return true, fmt.Errorf("larger than %d bytes", c.maxDownload)
	}
	if err != nil {
		return true, err
	}
	at := time.Now().UTC().Truncate(time.Second)
	c.builds++
	fb.v4, fb.v6 = mergeV4(fb.v4), mergeV6(fb.v6)
	t, err := c.buildRegistries(name, fb, at)
	if err != nil {
		return true, err
	}
	reg.mem = nil
	if err := out.commit(at); err != nil {
		c.log().Warn("could not keep a registry's address table; it serves from memory until a restart", "registry", name, "err", err)
		reg.mem = fb.shrink()
	}
	reg.held, reg.fetched, reg.err, reg.fails = true, at, "", 0
	_ = os.Remove(c.triedPath(name))
	c.buildErr = ""
	c.setTable(t)
	return true, nil
}

// get asks for url, again while the registry errs or does not answer, and
// hands back the response once its status is good.
func (c *Countries) get(ctx context.Context, url string) (*http.Response, error) {
	var resp *http.Response
	err := retry.Do(ctx, c.f.RetryWait, retry.Transient, func() error {
		r, err := c.f.Getter.Get(ctx, url, version.Agent, c.reach())
		if err != nil {
			return err
		}
		if r.StatusCode != http.StatusOK {
			_ = r.Body.Close()
			return retry.StatusError(r.StatusCode)
		}
		resp = r
		return nil
	})
	return resp, err
}

// reach is where a registry's file may be asked for: the internet's public
// addresses, unless a test has put its own server in the registry's place.
func (c *Countries) reach() fetch.Reach {
	if c.URL != nil {
		return fetch.Named
	}
	return fetch.Internet
}

// countedReader counts what it reads.
type countedReader struct {
	r io.Reader
	n int64
}

func (r *countedReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += int64(n)
	return n, err
}

// passMaxMind keeps the table in step with MaxMind's zip. With a GeoIP alias
// the aliases' own refreshes keep the zip current and the table follows;
// without one the zip is asked for when there is none, and every 30 days.
func (c *Countries) passMaxMind(ctx context.Context, cfg *model.Config, key string) {
	c.into(sourceMaxMind)
	if c.mm.key != key {
		// A corrected key is not held to the wait a refused one earned.
		c.mm.key, c.mm.fails, c.mm.retryAt, c.askErr = key, 0, time.Time{}, ""
	}
	now := time.Now()
	st, statErr := os.Stat(filepath.Join(c.dir, maxMindFile))
	wanted := statErr != nil || (!aliasesUseMaxMind(cfg) && now.Sub(st.ModTime()) >= registryPeriod+jitter(sourceMaxMind, st.ModTime()))
	if !wanted {
		// Whatever stopped the last ask has been seen to: a kept zip that
		// an alias refresh brought, or one that is not due.
		c.askErr, c.mm.fails, c.mm.retryAt = "", 0, time.Time{}
	}
	ask := wanted && !now.Before(c.mm.retryAt)
	if !ask && (statErr != nil || st.ModTime().Equal(c.mm.mtime)) {
		c.publish()
		return
	}
	db, mtime, fresh, err := c.f.countryZip(ctx, key, c.dir, ask)
	if err != nil {
		if ctx.Err() != nil {
			c.publish()
			return
		}
		c.askFailed(err)
		// A refresh that failed leaves the copy kept, which serves meanwhile.
		if !ask || statErr != nil || st.ModTime().Equal(c.mm.mtime) {
			c.publish()
			return
		}
		if db, mtime, fresh, err = c.f.countryZip(ctx, key, c.dir, false); err != nil {
			c.publish()
			return
		}
	} else if ask {
		c.askErr, c.mm.fails, c.mm.retryAt = "", 0, time.Time{}
	}
	c.mm.mtime = mtime
	sum := sha256.Sum256(db)
	if sum == c.mm.sum {
		if t := c.table.Load(); t != nil && t.source == sourceMaxMind && !t.fetched.Equal(mtime) {
			moved := *t
			moved.fetched = mtime
			c.setTable(&moved)
		}
		c.publish()
		return
	}
	c.mm.sum = sum
	t, err := c.buildMaxMind(db, mtime)
	var over *overCap
	if err != nil && !fresh && !errors.As(err, &over) && ctx.Err() == nil && !time.Now().Before(c.mm.retryAt) {
		// A kept copy that does not read may be damaged here, and is
		// downloaded again once, as the aliases do.
		c.f.dropCountryZip(c.dir, mtime)
		db, mtime, _, err2 := c.f.countryZip(ctx, key, c.dir, true)
		if err2 != nil {
			c.askFailed(err2)
		} else {
			c.askErr, c.mm.fails, c.mm.retryAt = "", 0, time.Time{}
			c.mm.mtime, c.mm.sum = mtime, sha256.Sum256(db)
			t, err = c.buildMaxMind(db, mtime)
		}
	}
	if err != nil {
		c.buildErr = err.Error()
		c.log().Warn("could not build the country table from MaxMind's database", "err", err)
		c.publish()
		return
	}
	c.buildErr = ""
	c.setTable(t)
	c.publish()
}

// askFailed notes a failed look at MaxMind, which is not asked again for an
// hour, doubling to a day.
func (c *Countries) askFailed(err error) {
	c.mm.fails++
	c.mm.retryAt = time.Now().Add(min(time.Hour<<min(c.mm.fails-1, 10), 24*time.Hour))
	c.askErr = err.Error()
	c.log().Warn("could not fetch MaxMind's country database for the country table", "err", err)
}

func (c *Countries) buildMaxMind(db []byte, mtime time.Time) (*countryTable, error) {
	c.builds++
	b := newBuilder(c.maxMindCap)
	if err := countryRanges(db, b); err != nil {
		return nil, fmt.Errorf("MaxMind's table: %w", err)
	}
	return b.finish(sourceMaxMind, mtime), nil
}

// overCap is a table that would pass its cap.
type overCap struct{ limit int64 }

func (e *overCap) Error() string {
	return fmt.Sprintf("the country table would pass %d bytes", e.limit)
}

// builder collects ranges under a cap in bytes. A range that continues the
// one before it with the same country extends it; when the cap is reached
// the ranges are sorted and merged once more, and a build that frees less
// than a quarter stops.
type builder struct {
	v4    []v4Range
	v6    []v6Range
	limit int64
}

func newBuilder(limit int64) *builder { return &builder{limit: limit} }

func (b *builder) size() int64 {
	return int64(len(b.v4))*v4Bytes + int64(len(b.v6))*v6Bytes
}

func (b *builder) add(k kept) error {
	if k.v6 {
		return b.add6(k.r6)
	}
	return b.add4(k.r4)
}

func (b *builder) add4(r v4Range) error {
	if n := len(b.v4); n > 0 {
		if l := &b.v4[n-1]; l.cc == r.cc && l.to < math.MaxUint32 && l.to+1 == r.from {
			l.to = r.to
			return nil
		}
	}
	if err := b.room(v4Bytes); err != nil {
		return err
	}
	b.v4 = append(grown(b.v4, b.most(v4Bytes, int64(len(b.v6))*v6Bytes)), r)
	return nil
}

func (b *builder) add6(r v6Range) error {
	if n := len(b.v6); n > 0 {
		if l := &b.v6[n-1]; l.cc == r.cc && l.to != maxAddr && next6(l.to) == r.from {
			l.to = r.to
			return nil
		}
	}
	if err := b.room(v6Bytes); err != nil {
		return err
	}
	b.v6 = append(grown(b.v6, b.most(v6Bytes, int64(len(b.v4))*v4Bytes)), r)
	return nil
}

// absorb adds the ranges of other, which may be nil.
func (b *builder) absorb(other *builder) error {
	if other == nil {
		return nil
	}
	for _, r := range other.v4 {
		if err := b.add4(r); err != nil {
			return err
		}
	}
	for _, r := range other.v6 {
		if err := b.add6(r); err != nil {
			return err
		}
	}
	return nil
}

// room makes space for n more bytes, or says the cap is reached.
func (b *builder) room(n int64) error {
	if b.size()+n <= b.limit {
		return nil
	}
	before := b.size()
	b.v4, b.v6 = mergeV4(b.v4), mergeV6(b.v6)
	after := b.size()
	if (before-after)*4 < before || after+n > b.limit {
		return &overCap{b.limit}
	}
	return nil
}

// finish merges the ranges into a table that holds no room it does not use.
func (b *builder) finish(source string, fetched time.Time) *countryTable {
	b.v4, b.v6 = mergeV4(b.v4), mergeV6(b.v6)
	return &countryTable{v4: exact(b.v4), v6: exact(b.v6), source: source, fetched: fetched}
}

// shrink merges the ranges in place and returns the builder holding them in
// slices of their own size.
func (b *builder) shrink() *builder {
	return &builder{v4: exact(mergeV4(b.v4)), v6: exact(mergeV6(b.v6)), limit: b.limit}
}

// most is how many ranges of size n the cap lets a slice hold beside other
// bytes of the other family.
func (b *builder) most(n, other int64) int {
	return int(max(b.limit-other, 0) / n)
}

// exact is s in a slice with no room to spare.
func exact[T any](s []T) []T {
	out := make([]T, len(s))
	copy(out, s)
	return out
}

// grown has room for one more element, growing by half again at a time but
// never past most, so a slice never reserves what the cap would refuse.
func grown[T any](s []T, most int) []T {
	if len(s) < cap(s) {
		return s
	}
	n := max(min(max(cap(s)+cap(s)/2, rangeStep), most), len(s)+1)
	out := make([]T, len(s), n)
	copy(out, s)
	return out
}

var maxAddr = [16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// next6 is a plus one, for an a that is not the last address.
func next6(a [16]byte) [16]byte {
	for i := 15; i >= 0; i-- {
		a[i]++
		if a[i] != 0 {
			break
		}
	}
	return a
}

// mergeV4 sorts the ranges in place and joins neighbours of one country. A
// range that starts inside the one before is cut to start after it, or
// dropped when it ends inside it too.
func mergeV4(s []v4Range) []v4Range {
	slices.SortFunc(s, func(a, b v4Range) int {
		return cmp.Or(cmp.Compare(a.from, b.from), cmp.Compare(a.to, b.to), bytes.Compare(a.cc[:], b.cc[:]))
	})
	out := s[:0]
	for _, r := range s {
		if n := len(out); n > 0 {
			l := &out[n-1]
			if r.from <= l.to {
				switch {
				case r.to <= l.to:
					continue
				case r.cc == l.cc:
					l.to = r.to
					continue
				}
				r.from = l.to + 1
			} else if r.cc == l.cc && l.to+1 == r.from {
				l.to = r.to
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

func mergeV6(s []v6Range) []v6Range {
	slices.SortFunc(s, func(a, b v6Range) int {
		return cmp.Or(bytes.Compare(a.from[:], b.from[:]), bytes.Compare(a.to[:], b.to[:]), bytes.Compare(a.cc[:], b.cc[:]))
	})
	out := s[:0]
	for _, r := range s {
		if n := len(out); n > 0 {
			l := &out[n-1]
			if bytes.Compare(r.from[:], l.to[:]) <= 0 {
				switch {
				case bytes.Compare(r.to[:], l.to[:]) <= 0:
					continue
				case r.cc == l.cc:
					l.to = r.to
					continue
				}
				r.from = next6(l.to)
			} else if r.cc == l.cc && next6(l.to) == r.from {
				l.to = r.to
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// prefix6 is the first and last address of p.
func prefix6(p netip.Prefix) (from, to [16]byte) {
	p = p.Masked()
	from = p.Addr().As16()
	to = from
	bits := p.Bits()
	for i := bits / 8; i < 16; i++ {
		if i == bits/8 {
			to[i] |= 0xff >> (bits % 8)
		} else {
			to[i] = 0xff
		}
	}
	return from, to
}

// prefix4 is the first and last address of p, an IPv4 prefix.
func prefix4(p netip.Prefix) (from, to uint32) {
	p = p.Masked()
	a := p.Addr().As4()
	from = binary.BigEndian.Uint32(a[:])
	return from, from | ^uint32(0)>>p.Bits()
}

package feeds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/model"
)

var maxMindLookups = map[string]string{
	"192.0.2.5": "us", "192.0.2.200": "us", "198.51.100.7": "us", "203.0.113.9": "ca",
	"2001:db8::1": "us", "2001:db8:8000::1": "ca",
}

func setZipTime(t *testing.T, dir string, at time.Time) {
	t.Helper()
	if err := os.Chtimes(filepath.Join(dir, maxMindFile), at, at); err != nil {
		t.Fatal(err)
	}
}

// With a licence key the table comes from the zip, and no registry is asked.
func TestCountriesFromMaxMind(t *testing.T) {
	t.Parallel()
	m := newMaxMind(t, geoLite(t))
	s := newRegistryServer(t)
	dir := t.TempDir()
	f := m.fetcher()
	c := NewCountries(dir, f)
	c.URL = s.url
	cfg := countriesOn(testLicence)
	c.pass(context.Background(), cfg)
	lookups(t, c, maxMindLookups)
	st := c.Status()
	if st.Source != "maxmind" || st.Ranges != 5 || st.LastError != "" || time.Since(st.FetchedAt) > time.Minute || st.FetchedAt.IsZero() {
		t.Errorf("status = %+v", st)
	}
	if s.total() != 0 {
		t.Errorf("%d registry requests with a key", s.total())
	}
	if m.sums.Load() != 1 || m.downloads.Load() != 1 {
		t.Errorf("sums %d, downloads %d", m.sums.Load(), m.downloads.Load())
	}
	c.pass(context.Background(), cfg)
	if c.builds != 1 || m.requests.Load() != 2 {
		t.Errorf("a second pass built %d times and asked %d", c.builds, m.requests.Load())
	}
}

// MaxMind failing asks no registry, and the table is what it was.
func TestAFailingMaxMindAsksNoRegistry(t *testing.T) {
	t.Parallel()
	m := newMaxMind(t, geoLite(t))
	s := newRegistryServer(t)
	dir := t.TempDir()
	c := NewCountries(dir, m.fetcher())
	c.URL = s.url
	c.pass(context.Background(), countriesOn("Wrong0123456789abcdef_mmk"))
	st := c.Status()
	if st.LastError != "MaxMind refused the licence key" || st.Source != "maxmind" || st.Ranges != 0 {
		t.Errorf("status = %+v", st)
	}
	if s.total() != 0 {
		t.Errorf("%d registry requests", s.total())
	}
	c.pass(context.Background(), countriesOn("Wrong0123456789abcdef_mmk"))
	if m.requests.Load() != 1 {
		t.Errorf("a refused key was asked %d times, want once until its wait is over", m.requests.Load())
	}
}

// A key set or removed moves the table to the other source, and the old one
// serves until the new one is built. The registries' files stay.
func TestSwitchingSources(t *testing.T) {
	t.Parallel()
	m := newMaxMind(t, geoLite(t))
	s := newRegistryServer(t)
	dir := t.TempDir()
	c := NewCountries(dir, m.fetcher())
	c.URL = s.url
	ctx := context.Background()

	c.pass(ctx, countriesOn(""))
	if c.Status().Source != "registries" || s.total() != 5 {
		t.Fatalf("status = %+v, %d requests", c.Status(), s.total())
	}
	lookups(t, c, map[string]string{"192.0.2.5": "us", "203.0.113.9": "za"})

	c.pass(ctx, countriesOn(testLicence))
	if c.Status().Source != "maxmind" || s.total() != 5 {
		t.Fatalf("with a key: %+v, %d requests", c.Status(), s.total())
	}
	lookups(t, c, map[string]string{"203.0.113.9": "ca"})
	if files, _ := filepath.Glob(filepath.Join(dir, "registry-*.txt")); len(files) != 5 {
		t.Errorf("the registries' files with a key: %v", files)
	}

	c.pass(ctx, countriesOn(""))
	if c.Status().Source != "registries" || s.total() != 5 {
		t.Errorf("key removed: %+v, %d requests", c.Status(), s.total())
	}
	lookups(t, c, map[string]string{"192.0.2.5": "us", "203.0.113.9": "za"})
	c.pass(ctx, countriesOn(testLicence))
	if c.Status().Source != "maxmind" {
		t.Errorf("key set again: %+v", c.Status())
	}
	lookups(t, c, map[string]string{"203.0.113.9": "ca"})
}

// An alias refresh that downloads a new zip rebuilds the table; one whose
// checksum is unchanged moves the mtime and does not.
func TestTheTableFollowsTheAliasRefreshes(t *testing.T) {
	t.Parallel()
	m := newMaxMind(t, geoLite(t))
	dir := t.TempDir()
	f := m.fetcher()
	c := NewCountries(dir, f)
	cfg := countriesOn(testLicence, model.Alias{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"us"}})
	r := &Refresher{Cache: NewCache(dir), Fetcher: f, Source: func() *model.Config { return cfg }, Log: discardLog(), Countries: c}
	ctx := context.Background()

	if _, err := r.RefreshOne(ctx, "countries"); err != nil {
		t.Fatal(err)
	}
	<-c.wake
	c.pass(ctx, cfg)
	lookups(t, c, maxMindLookups)
	if c.builds != 1 || m.downloads.Load() != 1 {
		t.Fatalf("builds %d, downloads %d", c.builds, m.downloads.Load())
	}

	aged := time.Now().Add(-2 * maxMindRecheck)
	setZipTime(t, dir, aged)
	if _, err := r.RefreshOne(ctx, "countries"); err != nil {
		t.Fatal(err)
	}
	<-c.wake
	c.pass(ctx, cfg)
	if c.builds != 1 || m.downloads.Load() != 1 || m.sums.Load() != 2 {
		t.Errorf("an unchanged checksum: builds %d, downloads %d, sums %d", c.builds, m.downloads.Load(), m.sums.Load())
	}
	if at := c.Status().FetchedAt; time.Since(at) > time.Minute {
		t.Errorf("fetchedAt = %v, want when MaxMind last answered", at)
	}

	files := geoLiteFiles()
	files["GeoLite2-Country-Blocks-IPv4.csv"] = strings.Replace(files["GeoLite2-Country-Blocks-IPv4.csv"], "192.0.2.0/25,6252001,6252001", "192.0.2.0/25,6251999,6251999", 1)
	m.serve(zipOf(t, files))
	setZipTime(t, dir, aged)
	if _, err := r.RefreshOne(ctx, "countries"); err != nil {
		t.Fatal(err)
	}
	if len(c.wake) != 1 {
		t.Error("the refresh did not wake the table")
	}
	c.pass(ctx, cfg)
	if c.builds != 2 || m.downloads.Load() != 2 {
		t.Errorf("a new zip: builds %d, downloads %d", c.builds, m.downloads.Load())
	}
	lookups(t, c, map[string]string{"192.0.2.5": "ca", "192.0.2.200": "us"})
}

// A zip that does not build is tried once and not at every pass, keeps the
// last table and says why; it is tried again when it changes. A table over
// its cap is refused whole, naming the size.
func TestAZipThatDoesNotBuildIsTriedOnce(t *testing.T) {
	t.Parallel()
	m := newMaxMind(t, geoLite(t))
	dir := t.TempDir()
	c := NewCountries(dir, m.fetcher())
	cfg := countriesOn(testLicence)
	ctx := context.Background()
	c.pass(ctx, cfg)
	lookups(t, c, maxMindLookups)

	install := func(db []byte, mtime time.Time) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, maxMindFile), db, 0o600); err != nil {
			t.Fatal(err)
		}
		setZipTime(t, dir, mtime)
	}
	now := time.Now()
	m.serve(zipOf(t, map[string]string{"README.txt": "nothing here"}))
	setZipTime(t, dir, now.Add(-31*24*time.Hour))
	c.pass(ctx, cfg)
	c.pass(ctx, cfg)
	if c.builds != 2 || m.downloads.Load() != 2 {
		t.Errorf("builds %d, downloads %d, want the broken zip fetched and tried once", c.builds, m.downloads.Load())
	}
	if st := c.Status(); !strings.Contains(st.LastError, "MaxMind's table: the MaxMind download has no file ending") || st.Ranges != 5 {
		t.Errorf("status = %+v", st)
	}
	lookups(t, c, maxMindLookups)

	c.maxMindCap = 100
	install(geoLite(t), now.Add(-2*time.Hour))
	c.pass(ctx, cfg)
	if st := c.Status(); !strings.Contains(st.LastError, "would pass 100 bytes") {
		t.Errorf("lastError = %q", st.LastError)
	}
	lookups(t, c, maxMindLookups)

	c.maxMindCap = model.CountryMaxMindBytes / 2
	files := geoLiteFiles()
	files["GeoLite2-Country-Blocks-IPv4.csv"] = strings.Replace(files["GeoLite2-Country-Blocks-IPv4.csv"],
		"203.0.113.0/24,,6251999,,0,0,\n", "203.0.113.0/25,,6251999,,0,0,\n203.0.113.128/25,6252001,6252001,,0,0,\n", 1)
	install(zipOf(t, files), now.Add(-3*time.Hour))
	c.pass(ctx, cfg)
	if st := c.Status(); st.LastError != "" || st.Ranges != 6 {
		t.Errorf("a changed zip: %+v", st)
	}
	lookups(t, c, map[string]string{"203.0.113.9": "ca", "203.0.113.200": "us"})
}

// With no GeoIP alias the zip is asked for 30 days after MaxMind last
// answered. With one, and a kept zip, the pass asks MaxMind nothing.
func TestTheMaxMindTimer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	m := newMaxMind(t, geoLite(t))
	dir := t.TempDir()
	c := NewCountries(dir, m.fetcher())
	cfg := countriesOn(testLicence)
	c.pass(ctx, cfg)
	if m.sums.Load() != 1 {
		t.Fatalf("sums = %d", m.sums.Load())
	}
	setZipTime(t, dir, time.Now().Add(-29*24*time.Hour))
	c.pass(ctx, cfg)
	if m.sums.Load() != 1 {
		t.Errorf("asked at 29 days: sums = %d", m.sums.Load())
	}
	setZipTime(t, dir, time.Now().Add(-31*24*time.Hour))
	c.pass(ctx, cfg)
	if m.sums.Load() != 2 || m.downloads.Load() != 1 {
		t.Errorf("at 31 days: sums %d, downloads %d, want the checksum looked at", m.sums.Load(), m.downloads.Load())
	}
	if time.Since(c.Status().FetchedAt) > time.Minute {
		t.Errorf("fetchedAt = %v after MaxMind answered", c.Status().FetchedAt)
	}
	lookups(t, c, maxMindLookups)

	m = newMaxMind(t, geoLite(t))
	dir = t.TempDir()
	f := m.fetcher()
	c = NewCountries(dir, f)
	cfg = countriesOn(testLicence, model.Alias{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"us"}})
	r := &Refresher{Cache: NewCache(dir), Fetcher: f, Source: func() *model.Config { return cfg }, Log: discardLog()}
	if _, err := r.RefreshOne(ctx, "countries"); err != nil {
		t.Fatal(err)
	}
	setZipTime(t, dir, time.Now().Add(-90*24*time.Hour))
	c.pass(ctx, cfg)
	if m.requests.Load() != 2 {
		t.Errorf("a pass with an alias asked MaxMind: %d requests, want the alias's two", m.requests.Load())
	}
	lookups(t, c, maxMindLookups)
}

// An alias refresh and a country pass at once download the zip once, and a
// pass right after a failed alias fetch asks nothing.
func TestAliasesAndTheTableShareTheDownload(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newMaxMind(t, geoLite(t))
	dir := t.TempDir()
	f := m.fetcher()
	c := NewCountries(dir, f)
	cfg := countriesOn(testLicence, model.Alias{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"us"}})
	r := &Refresher{Cache: NewCache(dir), Fetcher: f, Source: func() *model.Config { return cfg }, Log: discardLog()}
	var wg sync.WaitGroup
	wg.Go(func() { c.pass(ctx, cfg) })
	wg.Go(func() {
		if _, err := r.RefreshOne(ctx, "countries"); err != nil {
			t.Error(err)
		}
	})
	wg.Wait()
	if m.downloads.Load() != 1 || m.sums.Load() != 1 {
		t.Errorf("downloads %d, sums %d, want one each", m.downloads.Load(), m.sums.Load())
	}
	lookups(t, c, maxMindLookups)

	m = newMaxMind(t, geoLite(t))
	dir = t.TempDir()
	f = m.fetcher()
	c = NewCountries(dir, f)
	cfg = countriesOn("Wrong0123456789abcdef_mmk", model.Alias{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"us"}})
	r = &Refresher{Cache: NewCache(dir), Fetcher: f, Source: func() *model.Config { return cfg }, Log: discardLog()}
	if _, err := r.RefreshOne(ctx, "countries"); err == nil {
		t.Fatal("a refused key fetched")
	}
	c.pass(ctx, cfg)
	if m.requests.Load() != 1 {
		t.Errorf("a pass after a failed alias made %d requests in all", m.requests.Load())
	}
	if st := c.Status(); st.LastError != "MaxMind refused the licence key" {
		t.Errorf("status = %+v", st)
	}
}

// The zip stays while a GeoIP alias or the country table needs it.
func TestPruneKeepsTheZipForTheCountryTable(t *testing.T) {
	t.Parallel()
	path := func(dir string) string { return filepath.Join(dir, maxMindFile) }
	for name, c := range map[string]struct {
		cfg  func() *model.Config
		keep bool
	}{
		"countries on, a key, no alias": {func() *model.Config { return countriesOn(testLicence) }, true},
		"an alias with a key":           {func() *model.Config { return maxMindConfig(testLicence, "us") }, true},
		"countries on, no key":          {func() *model.Config { return countriesOn("") }, false},
		"countries off, a key": {func() *model.Config {
			cfg := countriesOn(testLicence)
			cfg.Traffic.Destinations.Countries = false
			return cfg
		}, false},
		"destinations off, a key": {func() *model.Config {
			cfg := countriesOn(testLicence)
			cfg.Traffic.Destinations.Enabled = false
			return cfg
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.WriteFile(path(dir), []byte("zip"), 0o600); err != nil {
				t.Fatal(err)
			}
			NewCache(dir).Prune(c.cfg())
			if got := exists(path(dir)); got != c.keep {
				t.Errorf("kept = %v, want %v", got, c.keep)
			}
		})
	}
}

// A corrected key is asked at once, not after the wait the refused one
// earned; the refused one is not asked again meanwhile.
func TestACorrectedKeyIsNotHeldToTheBackoff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newMaxMind(t, geoLite(t))
	c := NewCountries(t.TempDir(), m.fetcher())
	wrong := countriesOn("Wrong0123456789abcdef_mmk")
	c.pass(ctx, wrong)
	c.pass(ctx, wrong)
	if m.requests.Load() != 1 {
		t.Fatalf("a refused key was asked %d times", m.requests.Load())
	}
	c.pass(ctx, countriesOn(testLicence))
	lookups(t, c, maxMindLookups)
	if st := c.Status(); st.LastError != "" || st.Source != "maxmind" {
		t.Errorf("status = %+v", st)
	}
}

// The error of an ask that failed goes once a zip is there that needs no
// ask, as when the aliases' refresh brings it after boot without a line. One
// that still stands keeps its error and its wait.
func TestTheAskErrorGoesWhenNoAskIsNeeded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newMaxMind(t, geoLite(t))
	dir := t.TempDir()
	f := m.fetcher()
	good := f.MaxMindURL
	f.MaxMindURL = "http://127.0.0.1:1/app/geoip_download?edition_id=GeoLite2-Country-CSV"
	c := NewCountries(dir, f)
	cfg := countriesOn(testLicence, model.Alias{Name: "countries", Type: model.AliasGeoIP, Entries: []string{"us"}})
	r := &Refresher{Cache: NewCache(dir), Fetcher: f, Source: func() *model.Config { return cfg }, Log: discardLog(), Countries: c}
	c.pass(ctx, cfg)
	if st := c.Status(); !strings.HasPrefix(st.LastError, "MaxMind: ") || st.Ranges != 0 {
		t.Fatalf("status = %+v", st)
	}
	f.MaxMindURL = good
	f.maxMindState.mu.Lock()
	f.maxMindState.err = nil
	f.maxMindState.mu.Unlock()
	if _, err := r.RefreshOne(ctx, "countries"); err != nil {
		t.Fatal(err)
	}
	c.pass(ctx, cfg)
	if st := c.Status(); st.LastError != "" || st.Ranges != 5 {
		t.Errorf("after the alias brought the zip: %+v", st)
	}

	var asked atomic.Int32
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	defer down.Close()
	f.MaxMindURL = down.URL + "/app/geoip_download?edition_id=GeoLite2-Country-CSV"
	plain := countriesOn(testLicence)
	setZipTime(t, dir, time.Now().Add(-31*24*time.Hour))
	for range 3 {
		c.pass(ctx, plain)
	}
	if st := c.Status(); st.LastError != "MaxMind refused the licence key" || asked.Load() != 1 {
		t.Errorf("a zip past its month: %+v, asked %d times", st, asked.Load())
	}
}

// A kept zip past its month serves while MaxMind cannot be reached, and its
// failed refresh is not asked again at every pass.
func TestAKeptZipServesWhileMaxMindIsDown(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, maxMindFile), geoLite(t), 0o600); err != nil {
		t.Fatal(err)
	}
	setZipTime(t, dir, time.Now().Add(-31*24*time.Hour))
	var asked atomic.Int32
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	defer down.Close()
	f := testFetcher()
	f.MaxMindURL = down.URL + "/app/geoip_download?edition_id=GeoLite2-Country-CSV"
	c := NewCountries(dir, f)
	cfg := countriesOn(testLicence)
	c.pass(ctx, cfg)
	lookups(t, c, maxMindLookups)
	c.pass(ctx, cfg)
	c.pass(ctx, cfg)
	if st := c.Status(); st.LastError != "MaxMind refused the licence key" || st.Ranges != 5 || asked.Load() != 1 || c.builds != 1 {
		t.Errorf("status = %+v, asked %d times, built %d", st, asked.Load(), c.builds)
	}
}

// A kept zip that does not read is downloaded again once, as the aliases do.
// One MaxMind sends that does not read is tried once and not downloaded again.
func TestADamagedKeptZipIsDownloadedAgain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newMaxMind(t, geoLite(t))
	dir := t.TempDir()
	c := NewCountries(dir, m.fetcher())
	cfg := countriesOn(testLicence)
	c.pass(ctx, cfg)
	if m.downloads.Load() != 1 {
		t.Fatalf("downloads = %d", m.downloads.Load())
	}

	damage := func(ago time.Duration) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, maxMindFile), []byte("not a zip"), 0o600); err != nil {
			t.Fatal(err)
		}
		setZipTime(t, dir, time.Now().Add(-ago))
	}
	damage(time.Hour)
	c.pass(ctx, cfg)
	if st := c.Status(); st.LastError != "" || st.Ranges != 5 || m.downloads.Load() != 2 {
		t.Errorf("a damaged copy: %+v, downloads %d", st, m.downloads.Load())
	}
	lookups(t, c, maxMindLookups)

	m.serve(zipOf(t, map[string]string{"README.txt": "nothing here"}))
	damage(2 * time.Hour)
	for range 3 {
		c.pass(ctx, cfg)
	}
	if st := c.Status(); !strings.Contains(st.LastError, "MaxMind's table: the MaxMind download has no file ending") || st.Ranges != 5 || m.downloads.Load() != 3 {
		t.Errorf("a broken download: %+v, downloads %d", st, m.downloads.Load())
	}
	lookups(t, c, maxMindLookups)
}

// Deleting the zip waits for a download or a read of it to finish.
func TestPruneWaitsForTheZipLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	zip := filepath.Join(dir, maxMindFile)
	if err := os.WriteFile(zip, []byte("zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := testFetcher()
	cfg := countriesOn("")
	r := &Refresher{Cache: NewCache(dir), Fetcher: f, Source: func() *model.Config { return cfg }, Log: discardLog()}

	f.maxMindState.mu.Lock()
	done := make(chan struct{})
	go func() {
		r.Tick(context.Background(), false)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("Prune did not wait for the lock")
	case <-time.After(50 * time.Millisecond):
	}
	if !exists(zip) {
		t.Error("the zip was deleted under the lock")
	}
	f.maxMindState.mu.Unlock()
	<-done
	if exists(zip) {
		t.Error("the zip was kept")
	}
}

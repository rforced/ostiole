package feeds

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/fetch"
	"ostiole/internal/model"
)

// fixtureRows is what each registry holds: its own corner of the
// documentation ranges, with rows that are left out of the table.
var fixtureRows = map[string][]string{
	"arin": {
		"US|ipv4|192.0.2.0|64|allocated",
		"US|ipv4|203.0.113.128|64|reserved",
		"|ipv4|203.0.113.192|64|available",
		"US|ipv6|2001:db8::|36|allocated",
		"|ipv6|2001:db8:f000::|36|available",
	},
	"ripencc": {
		"DE|ipv4|192.0.2.64|64|allocated",
		"DE|ipv6|2001:db8:1000::|36|assigned",
	},
	"apnic": {
		"JP|ipv4|198.51.100.0|100|allocated",
		"|ipv4|198.51.100.100|28|assigned",
		"JP|ipv6|2001:db8:2000::|36|allocated",
	},
	"lacnic": {
		"BR|ipv4|198.51.100.128|64|allocated",
		"BR|ipv6|2001:db8:3000::|36|allocated",
	},
	"afrinic": {
		"ZA|ipv4|203.0.113.0|64|allocated",
		"ZA|ipv6|2001:db8:4000::|36|allocated",
	},
}

func fixtureBodies() map[string]string {
	out := map[string]string{}
	for name, rows := range fixtureRows {
		out[name] = registryBody(name, rows...)
	}
	return out
}

type registryServer struct {
	*httptest.Server
	mu     sync.Mutex
	bodies map[string]string
	status map[string]int
	hold   map[string]chan struct{}
	hits   map[string]int
	order  []string
}

func newRegistryServer(t *testing.T) *registryServer {
	t.Helper()
	s := &registryServer{bodies: fixtureBodies(), status: map[string]int{}, hold: map[string]chan struct{}{}, hits: map[string]int{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		s.mu.Lock()
		s.hits[name]++
		s.order = append(s.order, name)
		body, status, hold := s.bodies[name], s.status[name], s.hold[name]
		s.mu.Unlock()
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
				return
			}
		}
		if status != 0 {
			http.Error(w, "unavailable", status)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *registryServer) url(name string) string { return s.URL + "/" + name }

func (s *registryServer) set(name, body string) {
	s.mu.Lock()
	s.bodies[name] = body
	s.mu.Unlock()
}

func (s *registryServer) fail(name string, status int) {
	s.mu.Lock()
	s.status[name] = status
	s.mu.Unlock()
}

func (s *registryServer) holdOn(name string) chan struct{} {
	ch := make(chan struct{})
	s.mu.Lock()
	s.hold[name] = ch
	s.mu.Unlock()
	return ch
}

func (s *registryServer) hitsOf(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[name]
}

func (s *registryServer) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, h := range s.hits {
		n += h
	}
	return n
}

func newCountries(dir string, s *registryServer) *Countries {
	f := testFetcher()
	f.Log = slog.New(slog.DiscardHandler)
	c := NewCountries(dir, f)
	if s != nil {
		c.URL = s.url
	}
	return c
}

func countriesOn(key string, aliases ...model.Alias) *model.Config {
	cfg := config(aliases...)
	cfg.System.MaxMindLicenceKey = key
	cfg.Traffic = model.Traffic{Devices: true, Destinations: model.TrafficDestinations{Enabled: true, Countries: true}}
	return cfg
}

func lookups(t *testing.T, c *Countries, want map[string]string) {
	t.Helper()
	for addr, cc := range want {
		if got := c.Lookup(netip.MustParseAddr(addr)); got != cc {
			t.Errorf("Lookup(%s) = %q, want %q", addr, got, cc)
		}
	}
}

// The five registries' rows, at each range's first and last address and one
// past it, in both families.
var fixtureLookups = map[string]string{
	"192.0.2.0": "us", "192.0.2.63": "us", "192.0.2.64": "de", "192.0.2.127": "de", "192.0.2.128": "",
	"192.0.2.255": "", "192.0.1.255": "",
	"198.51.100.0": "jp", "198.51.100.99": "jp", "198.51.100.100": "", "198.51.100.127": "",
	"198.51.100.128": "br", "198.51.100.191": "br", "198.51.100.192": "",
	"203.0.113.0": "za", "203.0.113.63": "za", "203.0.113.64": "", "203.0.113.128": "", "203.0.113.192": "",
	"::ffff:192.0.2.5": "us",
	"2001:db8::":       "us", "2001:db8:fff:ffff:ffff:ffff:ffff:ffff": "us",
	"2001:db8:1000::": "de", "2001:db8:1fff:ffff:ffff:ffff:ffff:ffff": "de",
	"2001:db8:2000::": "jp", "2001:db8:3000::": "br", "2001:db8:4000::": "za",
	"2001:db8:5000::": "", "2001:db8:f000::": "", "2001:db8:ffff::1": "", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff": "",
	"::": "", "8.8.8.8": "",
}

func TestCountriesFromTheRegistries(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	dir := t.TempDir()
	c := newCountries(dir, s)
	if c.Lookup(netip.MustParseAddr("192.0.2.1")) != "" {
		t.Error("an answer before any table")
	}
	c.pass(context.Background(), countriesOn(""))
	lookups(t, c, fixtureLookups)
	st := c.Status()
	if st.Source != "registries" || st.Ranges != 10 || st.LastError != "" || time.Since(st.FetchedAt) > time.Minute || st.FetchedAt.IsZero() {
		t.Errorf("status = %+v", st)
	}
	for _, r := range registries {
		if s.hitsOf(r.name) != 1 {
			t.Errorf("%s was asked %d times", r.name, s.hitsOf(r.name))
		}
		if st, err := os.Stat(filepath.Join(dir, "registry-"+r.name+".txt")); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("the %s file: %v, %v", r.name, st, err)
		}
	}
	var nilCountries *Countries
	if nilCountries.Lookup(netip.MustParseAddr("192.0.2.1")) != "" || nilCountries.Status().Ranges != 0 {
		t.Error("a nil table answered")
	}
	nilCountries.Wake()
}

func v4r(from, to uint32, cc string) v4Range { return v4Range{from, to, [2]byte{cc[0], cc[1]}} }

func v6r(from, to, cc string) v6Range {
	return v6Range{netip.MustParseAddr(from).As16(), netip.MustParseAddr(to).As16(), [2]byte{cc[0], cc[1]}}
}

// Rows that continue each other join, a range starting inside another is
// cut or dropped, and the order the rows came in changes nothing.
func TestBuilderOverlapsAndOrder(t *testing.T) {
	t.Parallel()
	in4 := []v4Range{
		v4r(5, 9, "us"), v4r(10, 20, "us"), v4r(21, 30, "us"), v4r(25, 40, "de"), v4r(35, 38, "us"),
		v4r(50, 60, "ca"), v4r(55, 70, "ca"), v4r(0xfffffffa, 0xffffffff, "us"), v4r(0xffffffff, 0xffffffff, "de"),
	}
	want4 := []v4Range{v4r(5, 30, "us"), v4r(31, 40, "de"), v4r(50, 70, "ca"), v4r(0xfffffffa, 0xffffffff, "us")}
	in6 := []v6Range{
		v6r("2001:db8::5", "2001:db8::9", "us"), v6r("2001:db8::a", "2001:db8::14", "us"), v6r("2001:db8::15", "2001:db8::1e", "us"),
		v6r("2001:db8::19", "2001:db8::28", "de"), v6r("2001:db8::23", "2001:db8::26", "us"),
		v6r("2001:db8::32", "2001:db8::3c", "ca"), v6r("2001:db8::37", "2001:db8::46", "ca"),
		v6r("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffa", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "us"),
		v6r("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "de"),
	}
	want6 := []v6Range{
		v6r("2001:db8::5", "2001:db8::1e", "us"), v6r("2001:db8::1f", "2001:db8::28", "de"), v6r("2001:db8::32", "2001:db8::46", "ca"),
		v6r("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffa", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "us"),
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 20 {
		rng.Shuffle(len(in4), func(i, j int) { in4[i], in4[j] = in4[j], in4[i] })
		rng.Shuffle(len(in6), func(i, j int) { in6[i], in6[j] = in6[j], in6[i] })
		b := newBuilder(1 << 20)
		for _, r := range in4 {
			if err := b.add4(r); err != nil {
				t.Fatal(err)
			}
		}
		for _, r := range in6 {
			if err := b.add6(r); err != nil {
				t.Fatal(err)
			}
		}
		got := b.finish("registries", time.Time{})
		if !reflect.DeepEqual(got.v4, want4) || !reflect.DeepEqual(got.v6, want6) {
			t.Fatalf("v4 = %v, want %v\nv6 = %v, want %v", got.v4, want4, got.v6, want6)
		}
	}
}

// Two ranges that are the same but for their country come out the same
// whichever arrived first.
func TestBuilderTiesAreBrokenByCountry(t *testing.T) {
	t.Parallel()
	for _, order := range [][]string{{"us", "de"}, {"de", "us"}} {
		b := newBuilder(1 << 20)
		for _, cc := range order {
			if err := b.add4(v4r(10, 20, cc)); err != nil {
				t.Fatal(err)
			}
			if err := b.add6(v6r("2001:db8::", "2001:db8::ff", cc)); err != nil {
				t.Fatal(err)
			}
		}
		got := b.finish("registries", time.Time{})
		if len(got.v4) != 1 || string(got.v4[0].cc[:]) != "de" || len(got.v6) != 1 || string(got.v6[0].cc[:]) != "de" {
			t.Errorf("arrived %v: v4 %v, v6 %v", order, got.v4, got.v6)
		}
	}
}

// A builder at its cap merges what it holds once more; if that frees less
// than a quarter it stops, and its slices grow by a fixed step.
func TestBuilderCap(t *testing.T) {
	t.Parallel()
	b := newBuilder(10 * v4Bytes)
	for i := range 10 {
		if err := b.add4(v4r(uint32(i*10), uint32(i*10+5), "us")); err != nil {
			t.Fatal(err)
		}
	}
	if cap(b.v4) != 10 {
		t.Errorf("cap = %d, want no more than the cap holds", cap(b.v4))
	}
	err := b.add4(v4r(1000, 1005, "us"))
	if err == nil || !strings.Contains(err.Error(), strconv.Itoa(10*v4Bytes)) {
		t.Errorf("a full builder of distinct ranges: err = %v, want one naming its size", err)
	}

	clamped := newBuilder(100)
	if err := clamped.add6(v6r("2001:db8::", "2001:db8::1", "us")); err != nil {
		t.Fatal(err)
	}
	if err := clamped.add4(v4r(1, 2, "us")); err != nil || cap(clamped.v4) != 5 {
		t.Errorf("a family beside the other's bytes: cap %d, err %v, want the 5 that fit", cap(clamped.v4), err)
	}

	big := newBuilder(1 << 30)
	for i := range 3*rangeStep + 7 {
		if err := big.add4(v4r(uint32(i*4), uint32(i*4+1), "us")); err != nil {
			t.Fatal(err)
		}
		if err := big.add6(v6r("2001:db8::", "2001:db8::1", "us")); err != nil {
			t.Fatal(err)
		}
	}
	if cap(big.v4) >= 2*len(big.v4) {
		t.Errorf("v4 grew to %d for %d ranges, want less than twice", cap(big.v4), len(big.v4))
	}
	if tbl := big.finish("registries", time.Time{}); cap(tbl.v4) != len(tbl.v4) || cap(tbl.v6) != len(tbl.v6) {
		t.Errorf("a table keeps room: v4 %d of %d, v6 %d of %d", len(tbl.v4), cap(tbl.v4), len(tbl.v6), cap(tbl.v6))
	}

	b = newBuilder(10 * v4Bytes)
	for range 10 {
		if err := b.add4(v4r(1, 5, "us")); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.add4(v4r(50, 55, "us")); err != nil || len(b.v4) != 2 {
		t.Errorf("a full builder of repeats: err = %v, ranges %v", err, b.v4)
	}
}

func TestPrefixRanges(t *testing.T) {
	t.Parallel()
	for p, want := range map[string][2]uint32{
		"0.0.0.0/0": {0, 0xffffffff}, "10.0.0.0/8": {0x0a000000, 0x0affffff}, "192.0.2.77/32": {0xc000024d, 0xc000024d}, "192.0.2.0/25": {0xc0000200, 0xc000027f},
	} {
		if from, to := prefix4(netip.MustParsePrefix(p)); from != want[0] || to != want[1] {
			t.Errorf("%s = %x-%x, want %x-%x", p, from, to, want[0], want[1])
		}
	}
	for p, want := range map[string][2]string{
		"::/0":               {"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		"2001:db8::1/128":    {"2001:db8::1", "2001:db8::1"},
		"2001:db8:8000::/33": {"2001:db8:8000::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"},
		"2001:db8:1200::/40": {"2001:db8:1200::", "2001:db8:12ff:ffff:ffff:ffff:ffff:ffff"},
		"2001:db8:1234::/48": {"2001:db8:1234::", "2001:db8:1234:ffff:ffff:ffff:ffff:ffff"},
	} {
		from, to := prefix6(netip.MustParsePrefix(p))
		if from != netip.MustParseAddr(want[0]).As16() || to != netip.MustParseAddr(want[1]).As16() {
			t.Errorf("%s = %x-%x, want %s-%s", p, from, to, want[0], want[1])
		}
	}
}

func ageCache(t *testing.T, dir, name string, ago time.Duration) {
	t.Helper()
	p := filepath.Join(dir, "registry-"+name+".txt")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	head, rest, _ := strings.Cut(string(raw), "\n")
	f := strings.Split(head, "|")
	f[3] = strconv.FormatInt(time.Now().Add(-ago).Unix(), 10)
	if err := os.WriteFile(p, []byte(strings.Join(f, "|")+"\n"+rest), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeTried(t *testing.T, dir, name string, ago time.Duration, fails int, started bool) {
	t.Helper()
	s := 0
	if started {
		s = 1
	}
	line := fmt.Sprintf("ostiole-registry-tried|1|%s|%d|%d|%d\n", name, time.Now().Add(-ago).Unix(), fails, s)
	if err := os.WriteFile(filepath.Join(dir, "registry-"+name+".tried"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// forceDue makes a registry due again, as a month passing would.
func forceDue(c *Countries, name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.regs[name]
	r.fetched, r.fails = time.Now().Add(-2*registryPeriod), 0
}

// A file that is refused leaves the last one in place, the table as it
// was, and a failure that names the registry.
func TestRegistryRefusalsLeaveTheLastFile(t *testing.T) {
	t.Parallel()
	good := []string{"US|ipv4|192.0.2.0|64|allocated", "US|ipv6|2001:db8::|36|allocated"}
	with := func(rows ...string) string { return registryBody("arin", append(good[:2:2], rows...)...) }
	good4 := "US|ipv4|192.0.2.64|64|allocated"
	cases := []struct {
		name string
		body string
		want string
	}{
		{"summary", strings.Replace(registryBody("arin", good...), "|ipv4|*|1|summary", "|ipv4|*|2|summary", 1), "summary says 2"},
		{"registry", registryBody("ripencc", good...), "does not name arin"},
		{"one letter", with("U|ipv4|192.0.2.64|64|allocated"), "not two letters"},
		{"three letters", with("USA|ipv4|192.0.2.64|64|allocated"), "not two letters"},
		{"count zero", with("US|ipv4|192.0.2.64|0|allocated"), "does not fit"},
		{"count past the end", with("US|ipv4|255.255.255.0|512|allocated"), "does not fit"},
		{"ipv6 bits", with("US|ipv6|2001:db8:1::1|64|allocated"), "bits set"},
		{"ipv6 mapped", with("US|ipv6|::ffff:192.0.2.0|120|allocated"), "not a plain IPv6"},
		{"over the limit", with(good4), "larger than 200 bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newRegistryServer(t)
			dir := t.TempDir()
			c := newCountries(dir, s)
			cfg := countriesOn("")
			c.pass(context.Background(), cfg)
			path := filepath.Join(dir, "registry-arin.txt")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			s.set("arin", tc.body)
			if tc.name == "over the limit" {
				c.maxDownload = 200
			}
			forceDue(c, "arin")
			hits := s.hitsOf("arin")
			c.pass(context.Background(), cfg)
			if s.hitsOf("arin") != hits+1 {
				t.Fatalf("the refusing registry was asked %d times", s.hitsOf("arin")-hits)
			}
			if after, _ := os.ReadFile(path); string(after) != string(before) {
				t.Error("the last file was replaced")
			}
			if st := c.Status(); !strings.Contains(st.LastError, "arin: ") || !strings.Contains(st.LastError, tc.want) {
				t.Errorf("lastError = %q, want arin and %q", st.LastError, tc.want)
			}
			lookups(t, c, map[string]string{"192.0.2.0": "us", "192.0.2.64": "de", "2001:db8:1000::": "de", "198.51.100.0": "jp"})
			if raw, _ := os.ReadFile(filepath.Join(dir, "registry-arin.tried")); !strings.HasSuffix(string(raw), "|1|1\n") {
				t.Errorf("tried = %q, want one failure with the body started", raw)
			}
		})
	}
}

// A table over its cap is refused whole: the last one still answers and the
// error names the size.
func TestCountriesOverTheCap(t *testing.T) {
	t.Parallel()
	many := func(n int) []string {
		rows := []string{"US|ipv6|2001:db8::|36|allocated"}
		for i := range n {
			rows = append(rows, fmt.Sprintf("%s|ipv4|192.0.2.%d|1|allocated", []string{"US", "CA"}[i%2], 2*i))
		}
		return rows
	}
	for name, n := range map[string]int{"alone": 60, "with the others": 25} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newRegistryServer(t)
			dir := t.TempDir()
			c := newCountries(dir, s)
			cfg := countriesOn("")
			c.pass(context.Background(), cfg)
			before, _ := os.ReadFile(filepath.Join(dir, "registry-arin.txt"))
			c.registryCap = 400
			s.set("arin", registryBody("arin", many(n)...))
			forceDue(c, "arin")
			c.pass(context.Background(), cfg)
			if st := c.Status(); !strings.Contains(st.LastError, "arin: the country table would pass 400 bytes") {
				t.Errorf("lastError = %q", st.LastError)
			}
			if after, _ := os.ReadFile(filepath.Join(dir, "registry-arin.txt")); string(after) != string(before) {
				t.Error("the last file was replaced")
			}
			lookups(t, c, fixtureLookups)
		})
	}
}

// A restart reads the table from disk, asks nobody and keeps when each part
// was fetched.
func TestCountriesSurviveARestart(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	dir := t.TempDir()
	cfg := countriesOn("")
	first := newCountries(dir, s)
	first.pass(context.Background(), cfg)
	ageCache(t, dir, "lacnic", 3*24*time.Hour)

	again := newCountries(dir, s)
	again.pass(context.Background(), cfg)
	if s.total() != 5 {
		t.Errorf("a restart asked %d times in all, want the first five", s.total())
	}
	lookups(t, again, fixtureLookups)
	if age := time.Since(again.Status().FetchedAt); age < 3*24*time.Hour-time.Minute || age > 3*24*time.Hour+time.Minute {
		t.Errorf("fetchedAt is %v old, want the oldest part's 3 days", age)
	}
}

// A cache file whose count line is wrong is ignored, and that registry
// alone is fetched.
func TestACacheThatDoesNotCountIsIgnored(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	dir := t.TempDir()
	cfg := countriesOn("")
	newCountries(dir, s).pass(context.Background(), cfg)
	path := filepath.Join(dir, "registry-lacnic.txt")
	raw, _ := os.ReadFile(path)
	head, rest, _ := strings.Cut(string(raw), "\n")
	f := strings.Split(head, "|")
	f[4] = "0000000009"
	if err := os.WriteFile(path, []byte(strings.Join(f, "|")+"\n"+rest), 0o600); err != nil {
		t.Fatal(err)
	}
	again := newCountries(dir, s)
	again.pass(context.Background(), cfg)
	for _, r := range registries {
		want := 1
		if r.name == "lacnic" {
			want = 2
		}
		if s.hitsOf(r.name) != want {
			t.Errorf("%s was asked %d times, want %d", r.name, s.hitsOf(r.name), want)
		}
	}
	lookups(t, again, fixtureLookups)
}

// One registry down leaves the other four updated, and an error that names
// it.
func TestOneRegistryFailing(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	s.fail("apnic", http.StatusServiceUnavailable)
	dir := t.TempDir()
	c := newCountries(dir, s)
	c.pass(context.Background(), countriesOn(""))
	want := map[string]string{}
	for addr, cc := range fixtureLookups {
		want[addr] = cc
	}
	want["198.51.100.0"], want["198.51.100.99"], want["2001:db8:2000::"] = "", "", ""
	lookups(t, c, want)
	st := c.Status()
	if !strings.Contains(st.LastError, "apnic: HTTP 503") || strings.Contains(st.LastError, "arin") || st.Ranges != 8 {
		t.Errorf("status = %+v", st)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "registry-apnic.tried")); !strings.HasSuffix(string(raw), "|1|0\n") {
		t.Errorf("tried = %q, want one failure before any body", raw)
	}
	if exists(filepath.Join(dir, "registry-apnic.txt")) {
		t.Error("a file for a registry that never answered")
	}
	if s.hitsOf("apnic") != 3 || s.hitsOf("arin") != 1 {
		t.Errorf("apnic asked %d times, arin %d", s.hitsOf("apnic"), s.hitsOf("arin"))
	}
}

// A registry is asked again 30 days after its file was fetched, not before.
func TestARegistryIsDueAfterThirtyDays(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	dir := t.TempDir()
	cfg := countriesOn("")
	newCountries(dir, s).pass(context.Background(), cfg)
	ageCache(t, dir, "arin", registryPeriod-24*time.Hour)
	ageCache(t, dir, "apnic", registryPeriod+24*time.Hour)
	newCountries(dir, s).pass(context.Background(), cfg)
	for _, r := range registries {
		want := 1
		if r.name == "apnic" {
			want = 2
		}
		if s.hitsOf(r.name) != want {
			t.Errorf("%s was asked %d times, want %d", r.name, s.hitsOf(r.name), want)
		}
	}
}

// A registry that failed waits out its backoff, which a restart does not
// shorten: an hour doubling to a day before any body, a day doubling to the
// period after one.
func TestFailureBackoffAcrossRestarts(t *testing.T) {
	t.Parallel()
	h := time.Hour
	for _, c := range []struct {
		fails   int
		started bool
		ago     time.Duration
		asked   bool
	}{
		{1, false, 59 * time.Minute, false}, {1, false, 61 * time.Minute, true},
		{3, false, 3*h + 59*time.Minute, false}, {3, false, 4*h + time.Minute, true},
		{9, false, 23 * h, false}, {9, false, 25 * h, true},
		{1, true, 23 * h, false}, {1, true, 25 * h, true},
		{2, true, 47 * h, false}, {2, true, 49 * h, true},
		{9, true, 29 * 24 * h, false}, {9, true, 31 * 24 * h, true},
	} {
		t.Run(fmt.Sprintf("%d failures, started %v, %v ago", c.fails, c.started, c.ago), func(t *testing.T) {
			t.Parallel()
			s := newRegistryServer(t)
			dir := t.TempDir()
			cfg := countriesOn("")
			newCountries(dir, s).pass(context.Background(), cfg)
			ageCache(t, dir, "apnic", 40*24*time.Hour)
			writeTried(t, dir, "apnic", c.ago, c.fails, c.started)
			newCountries(dir, s).pass(context.Background(), cfg)
			if got := s.hitsOf("apnic") == 2; got != c.asked {
				t.Errorf("asked = %v, want %v", got, c.asked)
			}
		})
	}
}

// A failure is written to disk, so a restart does not ask again at once, and
// a good fetch deletes it.
func TestAFailureIsKeptAcrossARestart(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	s.fail("apnic", http.StatusNotFound)
	dir := t.TempDir()
	cfg := countriesOn("")
	newCountries(dir, s).pass(context.Background(), cfg)
	if s.hitsOf("apnic") != 1 {
		t.Fatalf("apnic asked %d times, a 404 is not asked again", s.hitsOf("apnic"))
	}
	again := newCountries(dir, s)
	again.pass(context.Background(), cfg)
	if s.hitsOf("apnic") != 1 || s.total() != 5 {
		t.Errorf("a restart asked again: apnic %d, all %d", s.hitsOf("apnic"), s.total())
	}
	if st := again.Status(); !strings.Contains(st.LastError, "apnic: the last download failed, 1 in a row") {
		t.Errorf("lastError = %q", st.LastError)
	}

	s.fail("apnic", 0)
	writeTried(t, dir, "apnic", 2*time.Hour, 1, false)
	fresh := newCountries(dir, s)
	fresh.pass(context.Background(), cfg)
	if s.hitsOf("apnic") != 2 || exists(filepath.Join(dir, "registry-apnic.tried")) {
		t.Errorf("apnic asked %d times; its failure is kept: %v", s.hitsOf("apnic"), exists(filepath.Join(dir, "registry-apnic.tried")))
	}
	if st := fresh.Status(); st.LastError != "" || st.Ranges != 10 {
		t.Errorf("status = %+v", st)
	}
}

// With the switch off nothing is requested, and switching it off deletes the
// files, the failures kept for them included.
func TestSwitchingCountriesOff(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	s.fail("lacnic", http.StatusNotFound)
	dir := t.TempDir()
	c := newCountries(dir, s)
	c.pass(context.Background(), config())
	if s.total() != 0 {
		t.Fatalf("%d requests with the switch off", s.total())
	}
	cfg := countriesOn("")
	c.pass(context.Background(), cfg)
	files, _ := filepath.Glob(filepath.Join(dir, "registry-*"))
	if len(files) != 5 || !exists(filepath.Join(dir, "registry-lacnic.tried")) {
		t.Fatalf("files = %v", files)
	}

	// Recording off, or destinations off, is off too.
	off := countriesOn("")
	off.Traffic.Destinations.Enabled = false
	c.pass(context.Background(), off)
	if files, _ := filepath.Glob(filepath.Join(dir, "registry-*")); len(files) != 0 {
		t.Errorf("left behind: %v", files)
	}
	if c.Lookup(netip.MustParseAddr("192.0.2.1")) != "" || c.Status() != (CountriesStatus{}) {
		t.Errorf("a table after the switch went off: %+v", c.Status())
	}

	c.pass(context.Background(), cfg)
	if c.Status().Ranges == 0 || s.hitsOf("arin") != 2 {
		t.Errorf("switched on again: %+v, arin %d", c.Status(), s.hitsOf("arin"))
	}
}

// Parts of other things in the feeds directory are left alone.
func TestSwitchingOffKeepsTheAliasCache(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, n := range []string{"drop.json", maxMindFile} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	newCountries(dir, nil).pass(context.Background(), config())
	for _, n := range []string{"drop.json", maxMindFile} {
		if !exists(filepath.Join(dir, n)) {
			t.Errorf("%s was removed", n)
		}
	}
}

// Two passes at once fetch each registry once.
func TestTwoPassesFetchEachRegistryOnce(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	c := newCountries(t.TempDir(), s)
	cfg := countriesOn("")
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { c.pass(context.Background(), cfg) })
	}
	wg.Wait()
	for _, r := range registries {
		if s.hitsOf(r.name) != 1 {
			t.Errorf("%s was asked %d times", r.name, s.hitsOf(r.name))
		}
	}
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// An alias refresh completes while a registry server holds its answer: the
// table has a goroutine of its own and shares no lock with the aliases.
func TestAliasRefreshDoesNotWaitForARegistry(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	release := s.holdOn("arin")
	list := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.0.2.0/24\n"))
	}))
	defer list.Close()
	dir := t.TempDir()
	c := newCountries(dir, s)
	cfg := countriesOn("", model.Alias{Name: "drop", Type: model.AliasHosts, Entries: []string{list.URL}})
	r := &Refresher{Cache: NewCache(dir), Fetcher: c.f, Source: func() *model.Config { return cfg }, Log: discardLog(), Countries: c}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.pass(ctx, cfg)
		close(done)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for s.hitsOf("arin") == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.hitsOf("arin") == 0 {
		t.Fatal("the registry was never asked")
	}
	refreshed := make(chan error, 1)
	go func() {
		n, err := r.RefreshOne(ctx, "drop")
		if err == nil && n != 1 {
			err = fmt.Errorf("%d entries", n)
		}
		refreshed <- err
	}()
	select {
	case err := <-refreshed:
		if err != nil {
			t.Errorf("RefreshOne: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the alias waited for the registry")
	}
	close(release)
	cancel()
	<-done
}

// The refresher only wakes the table: no tick fetches it, forced or not, and
// one without a table works as it did.
func TestRefresherNeverFetchesTheTable(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	dir := t.TempDir()
	c := newCountries(dir, s)
	list := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.0.2.0/24\n"))
	}))
	defer list.Close()
	cfg := countriesOn("", model.Alias{Name: "drop", Type: model.AliasHosts, Entries: []string{list.URL}})
	r := &Refresher{Cache: NewCache(dir), Fetcher: c.f, Source: func() *model.Config { return cfg }, Log: discardLog(), Countries: c}
	ctx := context.Background()

	r.Tick(ctx, true)
	if len(c.wake) != 1 {
		t.Error("a tick did not wake the table")
	}
	<-c.wake
	if n, err := r.RefreshOne(ctx, "drop"); err != nil || n != 1 {
		t.Fatalf("RefreshOne = %d, %v", n, err)
	}
	if len(c.wake) != 1 {
		t.Error("RefreshOne did not wake the table")
	}
	<-c.wake
	r.Wake()
	if len(c.wake) != 1 {
		t.Error("Wake did not wake the table")
	}
	if s.total() != 0 {
		t.Errorf("%d registry requests from the refresher", s.total())
	}

	plain := &Refresher{Cache: NewCache(t.TempDir()), Fetcher: testFetcher(), Source: func() *model.Config { return cfg }, Log: discardLog()}
	plain.Tick(ctx, true)
	plain.Wake()
	if n, err := plain.RefreshOne(ctx, "drop"); err != nil || n != 1 {
		t.Errorf("a refresher with no table: %d, %v", n, err)
	}
}

// Refresher.Run starts no country loop: the table is woken and nothing more.
func TestRefresherRunStartsNoCountryLoop(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	c := newCountries(t.TempDir(), s)
	cfg := countriesOn("")
	r := &Refresher{Cache: NewCache(t.TempDir()), Fetcher: c.f, Source: func() *model.Config { return cfg }, Log: discardLog(), Countries: c, Interval: 5 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for len(c.wake) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if len(c.wake) != 1 || s.total() != 0 {
		t.Errorf("woken %d, %d registry requests", len(c.wake), s.total())
	}
}

// Run loads, fetches, waits for a Wake and ends with its context.
func TestCountriesRun(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	dir := t.TempDir()
	c := newCountries(dir, s)
	var mu sync.Mutex
	cfg := config()
	source := func() *model.Config {
		mu.Lock()
		defer mu.Unlock()
		return cfg
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx, source)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	if s.total() != 0 {
		t.Fatalf("%d requests with the switch off", s.total())
	}
	mu.Lock()
	cfg = countriesOn("")
	mu.Unlock()
	c.Wake()
	deadline := time.Now().Add(10 * time.Second)
	for c.Status().Ranges != 10 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if c.Status().Ranges != 10 {
		t.Errorf("status = %+v", c.Status())
	}
	cancel()
	<-done
}

// A file that cannot be written leaves the table in memory and is fetched
// again after a restart, not at every pass.
func TestACacheThatCannotBeWritten(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	dir := filepath.Join(t.TempDir(), "feeds")
	if err := os.WriteFile(dir, []byte("a file where the directory should be"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newCountries(dir, s)
	cfg := countriesOn("")
	c.pass(context.Background(), cfg)
	lookups(t, c, fixtureLookups)
	if mem := c.regs["arin"].mem; mem == nil || cap(mem.v4) != len(mem.v4) || cap(mem.v6) != len(mem.v6) || len(mem.v4) == 0 {
		t.Errorf("what is held for a file that was not written: %+v", mem)
	}
	c.pass(context.Background(), cfg)
	if s.total() != 5 {
		t.Errorf("%d requests, want five", s.total())
	}
	forceDue(c, "arin")
	c.pass(context.Background(), cfg)
	lookups(t, c, fixtureLookups)
}

// A view is one table and the status of that table, and a later switch-off
// leaves it as it was taken.
func TestAViewIsOneTableAndItsStatus(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	c := newCountries(t.TempDir(), s)
	cfg := countriesOn("")
	c.pass(context.Background(), cfg)
	v := c.View()
	if v.Status != c.Status() || v.Status.Ranges != 10 || v.Lookup(netip.MustParseAddr("192.0.2.5")) != "us" {
		t.Fatalf("view = %+v", v.Status)
	}
	off := countriesOn("")
	off.Traffic.Devices = false
	c.pass(context.Background(), off)
	if v.Status.Ranges != 10 || v.Lookup(netip.MustParseAddr("192.0.2.5")) != "us" {
		t.Errorf("a view taken before the switch-off changed: %+v", v.Status)
	}
	if now := c.View(); now.Status != (CountriesStatus{}) || now.Lookup(netip.MustParseAddr("192.0.2.5")) != "" {
		t.Errorf("a view after it: %+v", now.Status)
	}
	var none *Countries
	if v := none.View(); v.Status != (CountriesStatus{}) || v.Lookup(netip.MustParseAddr("192.0.2.5")) != "" {
		t.Errorf("a nil table's view: %+v", v.Status)
	}
	var zero CountriesView
	if zero.Lookup(netip.MustParseAddr("192.0.2.5")) != "" {
		t.Error("a zero view answered")
	}
}

// Readers racing switches on and off always get a table that matches its
// status.
func TestViewsRaceWithSwitches(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	c := newCountries(t.TempDir(), s)
	on, off := countriesOn(""), config()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				v := c.View()
				if got := v.Lookup(netip.MustParseAddr("192.0.2.5")); got != "" && v.Status.Ranges == 0 {
					t.Errorf("an answer %q from a view with no ranges", got)
					return
				}
				if v.Status.Ranges > 0 && v.Status.Source == "" {
					t.Errorf("ranges without a source: %+v", v.Status)
					return
				}
			}
		})
	}
	for range 5 {
		c.pass(context.Background(), on)
		c.pass(context.Background(), off)
	}
	close(stop)
	wg.Wait()
}

func (s *registryServer) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.order)
}

// A registry is asked a day's spread after its month, worked out from its
// own fetch time: the same on every read, different between fetches.
func TestRegistryJitter(t *testing.T) {
	t.Parallel()
	base := time.Unix(1796000000, 0)
	seen := map[time.Duration]bool{}
	for i := range 200 {
		at := base.Add(time.Duration(i) * time.Second)
		j := jitter("arin", at)
		if j < 0 || j >= 24*time.Hour || j != jitter("arin", at) || j%time.Second != 0 {
			t.Fatalf("jitter = %v", j)
		}
		seen[j] = true
	}
	if len(seen) < 100 {
		t.Errorf("200 fetch times gave %d distinct jitters", len(seen))
	}
	if jitter("arin", base) == jitter("apnic", base) && jitter("arin", base.Add(time.Second)) == jitter("apnic", base.Add(time.Second)) {
		t.Error("two registries fetched together share a jitter")
	}

	r := &registry{name: "arin", held: true, fetched: base}
	month := base.Add(registryPeriod + jitter("arin", base))
	for _, c := range []struct {
		at  time.Time
		due bool
	}{{month.Add(-time.Minute), false}, {month.Add(time.Minute), true}} {
		if got := r.due(c.at); got != c.due {
			t.Errorf("due at %v = %v, want %v", c.at.Sub(month), got, c.due)
		}
	}
}

// A pass asks the registries in the order shuffle gives, a different one now
// and then.
func TestRegistriesAreAskedInAShuffledOrder(t *testing.T) {
	t.Parallel()
	s := newRegistryServer(t)
	c := newCountries(t.TempDir(), s)
	c.shuffle = func(names []string) { slices.Reverse(names) }
	c.pass(context.Background(), countriesOn(""))
	if got := strings.Join(s.asked(), " "); got != "afrinic lacnic apnic ripencc arin" {
		t.Errorf("asked %s", got)
	}

	orders := map[string]bool{}
	for range 12 {
		s := newRegistryServer(t)
		c := newCountries(t.TempDir(), s)
		c.pass(context.Background(), countriesOn(""))
		got := s.asked()
		if len(got) != 5 {
			t.Fatalf("asked %v", got)
		}
		orders[strings.Join(got, " ")] = true
	}
	if len(orders) < 2 {
		t.Errorf("twelve passes asked in one order: %v", orders)
	}
}

// The real registries are reached over the internet's public addresses
// only; a test's server in their place is read as a list inside the network.
func TestRegistriesAreReachedOnThePublicInternet(t *testing.T) {
	t.Parallel()
	c := NewCountries(t.TempDir(), testFetcher())
	if c.reach() != fetch.Internet {
		t.Error("the registries' own hosts are reached from anywhere")
	}
	c.URL = func(string) string { return "" }
	if c.reach() != fetch.Named {
		t.Error("a test's server is not read as named")
	}
	for _, r := range registries {
		if !strings.HasPrefix(r.url, "https://") {
			t.Errorf("%s is asked over %s", r.name, r.url)
		}
	}
}

// A table made with no fetcher builds its own rather than failing.
func TestCountriesWithNoFetcher(t *testing.T) {
	t.Parallel()
	c := NewCountries(t.TempDir(), nil)
	c.pass(context.Background(), config())
	if c.Status().Ranges != 0 || c.f == nil {
		t.Errorf("status = %+v", c.Status())
	}
	c.log().Debug("a log with no fetcher of its own")
}

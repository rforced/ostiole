package feeds

import (
	"bufio"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ostiole/internal/atomicfile"
)

// registries are the regional internet registries, in the order their files
// are fetched. name is how each file's header names it.
var registries = []struct{ name, url string }{
	{"arin", "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"},
	{"ripencc", "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"},
	{"apnic", "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest"},
	{"lacnic", "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest"},
	{"afrinic", "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest"},
}

const (
	// registryPeriod is how long a registry's file is kept before it is
	// fetched again: allocations move slowly.
	registryPeriod = 30 * 24 * time.Hour
	// registryDownload bounds one file; the largest was 18 MB in 2026-12.
	registryDownload = 64 << 20
	registryTimeout  = 5 * time.Minute
	// registryLine bounds one line of a file.
	registryLine = 4 << 10

	cacheMagic = "ostiole-registry"
	triedMagic = "ostiole-registry-tried"
)

// kept is a record worth keeping, as a range.
type kept struct {
	v6 bool
	r4 v4Range
	r6 v6Range
}

// lowerCode reads a country code: two ASCII letters, kept in lower case.
func lowerCode(s string) ([2]byte, bool) {
	var cc [2]byte
	if len(s) != 2 {
		return cc, false
	}
	for i := range cc {
		c := s[i] | 0x20
		if c < 'a' || c > 'z' {
			return cc, false
		}
		cc[i] = c
	}
	return cc, true
}

// parseKept checks one kept record, from a download or from the cache.
func parseKept(country, family, start, value string) (kept, error) {
	var k kept
	cc, ok := lowerCode(country)
	if !ok {
		return k, fmt.Errorf("the country %q is not two letters", country)
	}
	addr, err := netip.ParseAddr(start)
	if err != nil {
		return k, fmt.Errorf("%q is not an address", start)
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return k, fmt.Errorf("%q is not a number", value)
	}
	switch family {
	case "ipv4":
		if !addr.Is4() {
			return k, fmt.Errorf("%q is not an IPv4 address", start)
		}
		a := addr.As4()
		first := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
		if n < 1 || n > 1<<32 || uint64(first)+n-1 > math.MaxUint32 {
			return k, fmt.Errorf("the count %d from %s does not fit the address space", n, start)
		}
		k.r4 = v4Range{from: first, to: first + uint32(n-1), cc: cc}
	case "ipv6":
		if !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return k, fmt.Errorf("%q is not a plain IPv6 address", start)
		}
		if n < 1 || n > 128 {
			return k, fmt.Errorf("the length %d is not from 1 to 128", n)
		}
		p := netip.PrefixFrom(addr, int(n))
		if p.Masked().Addr() != addr {
			return k, fmt.Errorf("%s has bits set past its length %d", start, n)
		}
		from, to := prefix6(p)
		k.v6, k.r6 = true, v6Range{from: from, to: to, cc: cc}
	default:
		return k, fmt.Errorf("%q is not a family", family)
	}
	return k, nil
}

// familyIndex is 0 for ipv4, 1 for ipv6 and -1 for any other record type.
func familyIndex(typ string) int {
	switch typ {
	case "ipv4":
		return 0
	case "ipv6":
		return 1
	}
	return -1
}

// parseRegistry reads one delegation file and hands each kept record to
// keep. The file is whole or refused: the header names the registry, and
// the ipv4 and ipv6 record lines, counted before any filter, equal the
// summary's.
func parseRegistry(name string, r io.Reader, keep func(k kept, country, family, start, value string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1024), registryLine)
	var header bool
	var sum, got, rows [2]int
	var seen [2]bool
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || text[0] == '#' {
			continue
		}
		f := strings.Split(text, "|")
		if !header {
			if len(f) < 4 || !strings.EqualFold(f[1], name) {
				return fmt.Errorf("line %d: the header does not name %s", line, name)
			}
			header = true
			continue
		}
		if len(f) < 3 {
			continue
		}
		fam := familyIndex(f[2])
		if fam < 0 {
			continue
		}
		if len(f) >= 6 && f[5] == "summary" {
			n, err := strconv.Atoi(f[4])
			if err != nil || n < 0 {
				return fmt.Errorf("line %d: the summary count %q is not a number", line, f[4])
			}
			if seen[fam] {
				return fmt.Errorf("line %d: a second %s summary", line, f[2])
			}
			sum[fam], seen[fam] = n, true
			continue
		}
		if len(f) < 7 {
			return fmt.Errorf("line %d: a %s record has %d fields, not 7 or more", line, f[2], len(f))
		}
		got[fam]++
		if (f[6] != "allocated" && f[6] != "assigned") || f[1] == "" {
			continue
		}
		k, err := parseKept(f[1], f[2], f[3], f[4])
		if err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		rows[fam]++
		if err := keep(k, f[1], f[2], f[3], f[4]); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return fmt.Errorf("a line is longer than %d bytes", registryLine)
		}
		return fmt.Errorf("the download stopped: %w", err)
	}
	if !header {
		return errors.New("the file has no header")
	}
	for i, fam := range []string{"ipv4", "ipv6"} {
		switch {
		case !seen[i]:
			return fmt.Errorf("the file has no %s summary", fam)
		case got[i] != sum[i]:
			return fmt.Errorf("the file holds %d %s records, its summary says %d", got[i], fam, sum[i])
		case rows[i] == 0:
			return fmt.Errorf("the file has no %s records with a country", fam)
		}
	}
	return nil
}

func (c *Countries) cachePath(name string) string {
	return filepath.Join(c.dir, "registry-"+name+".txt")
}

func (c *Countries) triedPath(name string) string {
	return filepath.Join(c.dir, "registry-"+name+".tried")
}

// readCache reads a registry's cache file, naming its fetch time and rows.
// Each row goes to add when add is not nil. A file that does not read, name
// the registry or count its rows is an error.
func readCache(path, name string, add func(kept) error) (time.Time, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return time.Time{}, 0, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > registryDownload {
		return time.Time{}, 0, fmt.Errorf("the file is larger than %d bytes", registryDownload)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1024), registryLine)
	if !sc.Scan() {
		return time.Time{}, 0, errors.New("the file is empty")
	}
	h := strings.Split(sc.Text(), "|")
	if len(h) != 5 || h[0] != cacheMagic || h[1] != "1" || h[2] != name {
		return time.Time{}, 0, errors.New("the first line does not read")
	}
	at, err1 := strconv.ParseInt(h[3], 10, 64)
	want, err2 := strconv.Atoi(h[4])
	if err1 != nil || err2 != nil || at <= 0 || want < 0 {
		return time.Time{}, 0, errors.New("the first line does not read")
	}
	n := 0
	for sc.Scan() {
		n++
		p := strings.Split(sc.Text(), "|")
		if len(p) != 4 {
			return time.Time{}, 0, fmt.Errorf("line %d does not read", n+1)
		}
		k, err := parseKept(p[0], p[1], p[2], p[3])
		if err != nil {
			return time.Time{}, 0, fmt.Errorf("line %d: %w", n+1, err)
		}
		if add != nil {
			if err := add(k); err != nil {
				return time.Time{}, 0, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return time.Time{}, 0, err
	}
	if n != want {
		return time.Time{}, 0, fmt.Errorf("the first line counts %d rows, the file has %d", want, n)
	}
	return time.Unix(at, 0).UTC(), n, nil
}

// cacheOut writes a registry's cache file beside the one it replaces. A
// write that fails stays failed: the download goes on, and the table is
// built from memory.
type cacheOut struct {
	f       *atomicfile.File
	w       *bufio.Writer
	name    string
	n       int
	headLen int
	err     error
}

func newCacheOut(path, dir, name string) *cacheOut {
	o := &cacheOut{name: name}
	if o.err = os.MkdirAll(dir, 0o700); o.err != nil {
		return o
	}
	if o.f, o.err = atomicfile.Create(path, 0o600); o.err != nil {
		return o
	}
	o.w = bufio.NewWriterSize(o.f, 64<<10)
	var head strings.Builder
	if o.err = o.header(time.Now(), 0, &head); o.err == nil {
		o.headLen = head.Len()
		_, o.err = o.w.WriteString(head.String())
	}
	return o
}

func (o *cacheOut) header(at time.Time, rows int, w io.Writer) error {
	_, err := fmt.Fprintf(w, "%s|1|%s|%010d|%010d\n", cacheMagic, o.name, at.Unix(), rows)
	return err
}

func (o *cacheOut) add(country, family, start, value string) {
	if o.err != nil {
		return
	}
	o.n++
	_, o.err = o.w.WriteString(strings.ToLower(country) + "|" + family + "|" + start + "|" + value + "\n")
}

// commit puts the file in place, with its fetch time and row count in the
// first line, which was written at a fixed width.
func (o *cacheOut) commit(at time.Time) error {
	if o.err != nil {
		return o.err
	}
	if err := o.w.Flush(); err != nil {
		return err
	}
	var head strings.Builder
	if err := o.header(at, o.n, &head); err != nil {
		return err
	}
	if head.Len() != o.headLen {
		return errors.New("the first line would not fit where it was left")
	}
	if _, err := o.f.WriteAt([]byte(head.String()), 0); err != nil {
		return err
	}
	return o.f.Commit()
}

// discard drops the file unless commit put it in place.
func (o *cacheOut) discard() {
	if o.f != nil {
		_ = o.f.Close()
	}
}

// jitter spreads the monthly fetches of different routers over a day. It is
// worked out from the fetch itself, so a restart reads the same one.
func jitter(name string, fetched time.Time) time.Duration {
	h := fnv.New64a()
	_, _ = fmt.Fprintf(h, "%s|%d", name, fetched.Unix())
	return time.Duration(h.Sum64()%86400) * time.Second
}

// registry is what the table knows of one registry's file.
type registry struct {
	name    string
	held    bool
	fetched time.Time
	// fails counts the failures in a row; failedAt is the last, and started
	// whether its body had begun to arrive.
	fails    int
	failedAt time.Time
	started  bool
	err      string
	// mem holds the rows of a file that could not be written to disk.
	mem *builder
}

// wait is how long after its last failure the registry is left alone. Before
// any body arrived it is an hour, doubling to a day. After it started, a day,
// doubling to the period.
func (r *registry) wait() time.Duration {
	if r.fails == 0 {
		return 0
	}
	n := min(r.fails-1, 10)
	if r.started {
		return min(24*time.Hour<<n, registryPeriod)
	}
	return min(time.Hour<<n, 24*time.Hour)
}

func (r *registry) due(now time.Time) bool {
	if r.fails > 0 && now.Before(r.failedAt.Add(r.wait())) {
		return false
	}
	return !r.held || now.Sub(r.fetched) >= registryPeriod+jitter(r.name, r.fetched)
}

func (c *Countries) writeTried(name string, r *registry) {
	started := 0
	if r.started {
		started = 1
	}
	line := fmt.Sprintf("%s|1|%s|%d|%d|%d\n", triedMagic, name, r.failedAt.Unix(), r.fails, started)
	if err := os.MkdirAll(c.dir, 0o700); err == nil {
		err = atomicfile.Write(c.triedPath(name), []byte(line), 0o600)
		if err != nil {
			c.log().Debug("could not keep a registry's failure", "registry", name, "err", err)
		}
	}
}

// readTried reads the failure kept for a registry, if it reads.
func (c *Countries) readTried(name string, r *registry, now time.Time) {
	raw, err := os.ReadFile(c.triedPath(name))
	if err != nil {
		return
	}
	p := strings.Split(strings.TrimSpace(string(raw)), "|")
	if len(p) != 6 || p[0] != triedMagic || p[1] != "1" || p[2] != name {
		return
	}
	when, err1 := strconv.ParseInt(p[3], 10, 64)
	fails, err2 := strconv.Atoi(p[4])
	if err1 != nil || err2 != nil || fails < 1 || (p[5] != "0" && p[5] != "1") {
		return
	}
	r.failedAt = time.Unix(when, 0)
	if r.failedAt.After(now) {
		r.failedAt = now
	}
	r.fails, r.started = fails, p[5] == "1"
	r.err = fmt.Sprintf("the last download failed, %d in a row", fails)
}

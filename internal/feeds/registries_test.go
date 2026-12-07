package feeds

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// registryBody is a delegation file in the registries' format. A row is
// country|type|start|value|status, and the summary counts every ipv4 and
// ipv6 row, kept or not.
func registryBody(name string, rows ...string) string {
	var n4, n6 int
	var recs strings.Builder
	for i, r := range rows {
		f := strings.Split(r, "|")
		switch f[1] {
		case "ipv4":
			n4++
		case "ipv6":
			n6++
		}
		fmt.Fprintf(&recs, "%s|%s|%s|%s|%s|20200101|%s|id%d\n", name, f[0], f[1], f[2], f[3], f[4], i)
	}
	return fmt.Sprintf("# a fixture\n\n2|%s|20261206|%d|19700101|20261205|+0000\n%s|*|asn|*|1|summary\n%s|*|ipv4|*|%d|summary\n%s|*|ipv6|*|%d|summary\n%s|US|asn|64496|1|20200101|allocated|asn0\n%s",
		name, len(rows), name, name, n4, name, n6, name, recs.String())
}

const (
	goodV4 = "US|ipv4|192.0.2.0|64|allocated"
	goodV6 = "US|ipv6|2001:db8::|36|allocated"
)

func parseAll(name, body string) ([]kept, error) {
	var out []kept
	err := parseRegistry(name, strings.NewReader(body), func(k kept, _, _, _, _ string) error {
		out = append(out, k)
		return nil
	})
	return out, err
}

func TestParseRegistryKeepsAllocatedAndAssigned(t *testing.T) {
	t.Parallel()
	body := registryBody("apnic",
		"JP|ipv4|198.51.100.0|100|allocated",
		"CN|ipv4|198.51.100.128|64|assigned",
		"JP|ipv4|198.51.100.192|32|reserved",
		"JP|ipv4|203.0.113.0|64|available",
		"|ipv4|203.0.113.64|16|assigned",
		"JP|ipv6|2001:db8::|36|allocated",
		"|ipv6|2001:db8:f000::|36|available")
	got, err := parseAll("apnic", body)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("kept %d records, want 3: %+v", len(got), got)
	}
	// An IPv4 count need not be a power of two.
	if r := got[0].r4; r.from != 0xC6336400 || r.to != 0xC6336400+99 || string(r.cc[:]) != "jp" {
		t.Errorf("first range = %+v", r)
	}
	if r := got[2].r6; !got[2].v6 || r.from != netip.MustParseAddr("2001:db8::").As16() || r.to != netip.MustParseAddr("2001:db8:fff:ffff:ffff:ffff:ffff:ffff").As16() {
		t.Errorf("v6 range = %+v", r)
	}
}

func TestParseRegistryRefusals(t *testing.T) {
	t.Parallel()
	good := registryBody("arin", goodV4, goodV6)
	if _, err := parseAll("arin", good); err != nil {
		t.Fatalf("the good file: %v", err)
	}
	cases := []struct {
		name string
		body string
		want string
	}{
		{"ipv4 summary short", strings.Replace(good, "|ipv4|*|1|summary", "|ipv4|*|2|summary", 1), "ipv4 records, its summary says 2"},
		{"ipv6 summary long", strings.Replace(good, "|ipv6|*|1|summary", "|ipv6|*|0|summary", 1), "ipv6 records, its summary says 0"},
		{"a record the summary does not count", good + "arin|US|ipv4|192.0.2.64|64|20200101|available|x\n", "ipv4 records, its summary says 1"},
		{"a second summary", good + "arin|*|ipv4|*|1|summary\n", "second ipv4 summary"},
		{"no ipv6 summary", strings.Replace(good, "arin|*|ipv6|*|1|summary\n", "", 1), "no ipv6 summary"},
		{"summary that is not a number", strings.Replace(good, "|ipv4|*|1|summary", "|ipv4|*|many|summary", 1), "not a number"},
		{"another registry's header", registryBody("ripencc", goodV4, goodV6), "does not name arin"},
		{"no header", "# nothing\n", "no header"},
		{"one letter", registryBody("arin", "U|ipv4|192.0.2.0|64|allocated", goodV6), "not two letters"},
		{"three letters", registryBody("arin", "USA|ipv4|192.0.2.0|64|allocated", goodV6), "not two letters"},
		{"digits", registryBody("arin", "U1|ipv4|192.0.2.0|64|allocated", goodV6), "not two letters"},
		{"ipv4 count zero", registryBody("arin", "US|ipv4|192.0.2.0|0|allocated", goodV6), "does not fit"},
		{"ipv4 count past the end", registryBody("arin", "US|ipv4|203.0.113.0|4294967296|allocated", goodV6), "does not fit"},
		{"ipv4 count past 2^32", registryBody("arin", "US|ipv4|203.0.113.0|4294967297|allocated", goodV6), "does not fit"},
		{"ipv4 start that is not ipv4", registryBody("arin", "US|ipv4|2001:db8::|64|allocated", goodV6), "not an IPv4"},
		{"ipv6 bits past the length", registryBody("arin", goodV4, "US|ipv6|2001:db8::1|64|allocated"), "bits set past its length"},
		{"ipv6 mapped", registryBody("arin", goodV4, "US|ipv6|::ffff:192.0.2.0|120|allocated"), "not a plain IPv6"},
		{"ipv6 length zero", registryBody("arin", goodV4, "US|ipv6|2001:db8::|0|allocated"), "from 1 to 128"},
		{"ipv6 length past 128", registryBody("arin", goodV4, "US|ipv6|2001:db8::|129|allocated"), "from 1 to 128"},
		{"ipv6 zone", registryBody("arin", goodV4, "US|ipv6|2001:db8::%eth0|36|allocated"), "not a plain IPv6"},
		{"a record with too few fields", good + "arin|US|ipv4|192.0.2.64|64|20200101\n", "fields"},
		{"a family with no kept record", registryBody("arin", goodV4, "US|ipv6|2001:db8::|36|reserved"), "no ipv6 records with a country"},
		{"a line over the limit", good + "# " + strings.Repeat("x", registryLine) + "\n", "longer than"},
	}
	for _, c := range cases {
		if _, err := parseAll("arin", c.body); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one with %q", c.name, err, c.want)
		}
	}
}

func TestRegistryWait(t *testing.T) {
	t.Parallel()
	h := time.Hour
	for _, c := range []struct {
		fails   int
		started bool
		want    time.Duration
	}{
		{0, false, 0},
		{1, false, h}, {2, false, 2 * h}, {3, false, 4 * h}, {5, false, 16 * h}, {6, false, 24 * h}, {40, false, 24 * h},
		{1, true, 24 * h}, {2, true, 48 * h}, {3, true, 96 * h}, {5, true, 16 * 24 * h}, {6, true, registryPeriod}, {40, true, registryPeriod},
	} {
		r := &registry{fails: c.fails, started: c.started}
		if got := r.wait(); got != c.want {
			t.Errorf("%d failures, body started %v: wait %v, want %v", c.fails, c.started, got, c.want)
		}
	}
	// A file refused every time: downloads on days 0, 1, 3, 7 and 15, then
	// one a month.
	r := &registry{started: true}
	var day time.Duration
	var days []int
	for day < 40*24*h {
		days = append(days, int(day/(24*h)))
		r.fails++
		day += r.wait()
	}
	if fmt.Sprint(days) != "[0 1 3 7 15 31]" {
		t.Errorf("a file refused every time is asked on days %v", days)
	}
}

func TestReadCacheRefusals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "registry-arin.txt")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	rows := "us|ipv4|192.0.2.0|64\nus|ipv6|2001:db8::|36\n"
	at, n, err := readCache(write("ostiole-registry|1|arin|1796000000|2\n"+rows), "arin", nil)
	if err != nil || n != 2 || at.Unix() != 1796000000 {
		t.Fatalf("a good file: %v, %d, %v", at, n, err)
	}
	for name, body := range map[string]string{
		"a time of zero":   "ostiole-registry|1|arin|0|2\n" + rows,
		"a negative time":  "ostiole-registry|1|arin|-62135596800|2\n" + rows,
		"empty":            "",
		"the wrong count":  "ostiole-registry|1|arin|1796000000|3\n" + rows,
		"too short":        "ostiole-registry|1|arin|1796000000|1\n" + rows,
		"another registry": "ostiole-registry|1|ripencc|1796000000|2\n" + rows,
		"another version":  "ostiole-registry|2|arin|1796000000|2\n" + rows,
		"no magic":         "registry|1|arin|1796000000|2\n" + rows,
		"a bad time":       "ostiole-registry|1|arin|soon|2\n" + rows,
		"a bad row":        "ostiole-registry|1|arin|1796000000|2\nus|ipv4|192.0.2.0|0\n" + rows,
		"a three letter":   "ostiole-registry|1|arin|1796000000|2\nusa|ipv4|192.0.2.0|64\n" + rows,
		"a short row":      "ostiole-registry|1|arin|1796000000|2\nus|ipv4|192.0.2.0\n" + rows,
	} {
		if _, _, err := readCache(write(body), "arin", nil); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// A file larger than a download could be is not read, and a first line that
// would not fit where it was left is not written over the rows.
func TestCacheFilesAreBounded(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	big := filepath.Join(dir, "registry-arin.txt")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(registryDownload + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, _, err := readCache(big, "arin", nil); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a file past the limit: err = %v", err)
	}

	path := filepath.Join(dir, "registry-ripencc.txt")
	out := newCacheOut(path, dir, "ripencc")
	out.add("DE", "ipv4", "192.0.2.0", "64")
	if err := out.commit(time.Unix(10_000_000_000, 0)); err == nil {
		t.Error("a first line of another width was written")
	}
	out.discard()
	if exists(path) {
		t.Error("the file was put in place")
	}

	out = newCacheOut(path, dir, "ripencc")
	out.add("DE", "ipv4", "192.0.2.0", "64")
	if err := out.commit(time.Unix(1796000000, 0)); err != nil {
		t.Fatal(err)
	}
	if at, n, err := readCache(path, "ripencc", nil); err != nil || n != 1 || at.Unix() != 1796000000 {
		t.Errorf("a good file: %v, %d, %v", at, n, err)
	}
}

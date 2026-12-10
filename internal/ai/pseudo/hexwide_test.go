package pseudo

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestUnknownWideGroupsAndShortOctets(t *testing.T) {
	type c struct{ in, want string }
	for _, l := range []c{
		{"block 0000-5e00-53aa", "block {MAC}"},
		{"block 0000 5e00 53aa now", "block {MAC} now"},
		{"block 0000_5e00_53aa", "block {MAC}"},
		{"block 00005e-0053aa", "block {MAC}"},
		{"block 00005E:005399", "block {MAC}"},
		{"ref 0000-5e00-5399 and 5301", "ref {MAC} and 5301"},
		{"block dead 0000 5e00 53aa", "block {DUID}"},
		{"block 0000-5e00-53aa-ffff", "block {DUID}"},
		{"block 0-00-5e-00-53-99-1", "block {DUID}"},
		{"allow 00:03:00:01:00:00:5e:0:53:99", "allow {DUID}"},
		{"allow 0-3-0-1-0-0-5e-0-53-99", "allow {DUID}"},
		{"x 1:2:3:4:5:6:7:9:a", "x {DUID}"},
	} {
		m := fixtureMap()
		got := ask(t, m, l.in)
		want := strings.NewReplacer("{MAC}", "MAC_"+strconv.Itoa(m.count[MAC]), "{DUID}", "DUID_"+strconv.Itoa(m.count[DUID])).Replace(l.want)
		if got != want || m.count[MAC]+m.count[DUID] == 0 {
			t.Errorf("%q -> %q, want %q", l.in, got, want)
		}
	}
	for _, in := range []string{
		"dates 2026-1209-1530", "ports 8080 4430 2200", "range 1000-2000-3000", "days 1-2-3-4-5-6-7", "ids 123456-654321",
		"dead beef cafe", "add 1234 5678 9012", "at 12:30:45 open", "stamp 2026-12-09-08-30-15", "x 00030001 00005e00 y",
	} {
		if got := ask(t, fixtureMap(), in); hexToken(got) {
			t.Errorf("%q is read as a MAC or DUID: %q", in, got)
		}
	}
}

func TestKnownValueGluedInsideARun(t *testing.T) {
	for in, want := range map[string]string{
		"allow a 0000-5e00-5301ab 22":               "allow a {NAS} {NAME} 22",
		"allow a 00-03-00-01-00-00-5e-0-53-04a 22":  "allow a {LL} {NAME} 22",
		"block 00005e005301ab":                      "block {NAS} {NAME}",
		"block 0000-5e00-5301.0000.5e00.5399":       "block {NAS}.{MAC}",
		"block x 0000-5e00-5301 0000-5e00-5399 now": "block x {NAS} {MAC} now",
	} {
		m := fixtureMap()
		got := ask(t, m, in)
		w := strings.NewReplacer("{NAS}", tokenFor(t, m, Host, "nas"), "{LL}", tokenFor(t, m, Host, "duid-ll-box"),
			"{MAC}", "MAC_"+strconv.Itoa(m.count[MAC])).Replace(want)
		if !like(got, w) {
			t.Errorf("%q -> %q, want %q", in, got, w)
		}
		ctx, _ := m.Context()
		if n := strings.Count(ctx, "MAC_"); strings.Contains(want, "{MAC}") && n != 1 || !strings.Contains(want, "{MAC}") && n != 0 {
			t.Errorf("%q: %d MAC lines, want one per MAC typed:\n%s", in, n, ctx)
		}
	}
}

func TestHexWordAfterASpacedDashIsProse(t *testing.T) {
	m := fixtureMap()
	for _, q := range []string{"allow 2001:db8:1::10 - a printer", "block 2001:db8:1::10 - bad gear", "allow 2001:db8:1::10 - ab cd"} {
		got := ask(t, m, q)
		if !regexp.MustCompile(`^(allow|block) ADDR_[0-9]+ - [a-zA-Z_0-9 ]+$`).MatchString(got) {
			t.Errorf("%q -> %q", q, got)
		}
	}
	for _, q := range []string{"allow 2001:db8:1::10-20", "allow 2001:db8:1::10 - 20", "allow 2001:db8:1::10-ff", "allow 2001:db8:1::10 - 1f"} {
		refused(t, fixtureMap(), q)
	}
}

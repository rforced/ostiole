package pseudo

import (
	"errors"
	"net/mail"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"ostiole/internal/model"
)

var (
	portLike = regexp.MustCompile(`^[0-9]+(-[0-9]+)?$`)
	clockRe  = regexp.MustCompile(`^[0-9]{2}:[0-9]{2}$`)
	macish   = regexp.MustCompile(`^(?:[0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5,}|[0-9a-fA-F]{12,}|[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})$`)
)

// sentByDesign are values that go out as typed on purpose: ports, schedule
// times and days, and the closed word lists.
func sentByDesign(v string) bool {
	l := strings.ToLower(v)
	return portLike.MatchString(v) || clockRe.MatchString(v) || weekdays[l] || kindWords[l] || functionWords[l]
}

// collect reads every plain string of a value by reflection. Descriptions and
// the public services (DNS upstream and NTP server names) are not
// returned.
func collect(v reflect.Value, path string, out *[]string) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			collect(v.Elem(), path, out)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if f.Name == "Description" || f.Name == "Upstreams" || v.Type() == reflect.TypeOf(model.NTPServer{}) {
				continue
			}
			if a, ok := v.Interface().(model.Alias); ok && f.Name == "Entries" && a.Type != model.AliasHosts {
				continue // country codes and AS numbers are the asker's words
			}
			collect(v.Field(i), path+"."+f.Name, out)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			collect(v.Index(i), path, out)
		}
	case reflect.String:
		if v.Type() == reflect.TypeOf("") && v.String() != "" && !sentByDesign(v.String()) {
			*out = append(*out, v.String())
		}
	}
}

// derived adds what an owner could type for a value: the host of a URL or of
// host:port, every spelling of an address, MAC or DUID.
func derived(v string) []string {
	out := []string{v}
	if u, err := url.Parse(v); err == nil && u.Host != "" {
		out = append(out, u.Hostname())
	}
	if h, _, ok := strings.Cut(v, ":"); ok && strings.Contains(h, ".") && !strings.Contains(v, "::") {
		if _, err := netip.ParseAddr(v); err != nil {
			out = append(out, h)
		}
	}
	if a, err := netip.ParseAddr(v); err == nil {
		out = append(out, a.StringExpanded(), strings.ToUpper(a.String()))
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		out = append(out, p.Addr().String(), p.Addr().StringExpanded())
	}
	if hx, ok := normHex(v); ok && macish.MatchString(v) {
		out = append(out, hexForms(hx)...)
	}
	if l, err := mail.ParseAddressList(v); err == nil && strings.ContainsAny(v, "@<") {
		for _, a := range l {
			local, host, _ := strings.Cut(a.Address, "@")
			out = append(out, a.Address, a.Name, local, host)
		}
	}
	d := strings.TrimPrefix(v, "*.")
	if d != v {
		out = append(out, d)
	}
	if k := asciiName(d); domainRe.MatchString(k) && strings.Contains(k, ".") && !allDigits(k[strings.LastIndexByte(k, '.')+1:]) {
		out = append(out, ancestors(k)...)
	}
	return out
}

func hexForms(hx string) []string {
	colon := hexText(hx)
	forms := []string{
		colon, strings.ToUpper(colon), strings.ReplaceAll(colon, ":", "-"), hx, strings.ToUpper(hx),
		strings.ReplaceAll(colon, ":", " "), strings.ReplaceAll(colon, ":", "_"), "0x" + hx,
	}
	if len(colon) > 8 {
		forms = append(forms, colon[:8]+"-"+colon[9:])
	}
	if len(hx) == 12 {
		forms = append(forms, hx[0:4]+"."+hx[4:8]+"."+hx[8:12])
		for _, sep := range []string{"-", "_", " ", ":"} {
			forms = append(forms, hx[0:4]+sep+hx[4:8]+sep+hx[8:12], hx[0:6]+sep+hx[6:12])
		}
		forms = append(forms, strings.ToUpper(hx[0:6])+"-"+hx[6:12])
	}
	forms = append(forms, strings.ReplaceAll(colon, ":", "\u2013"), strings.ReplaceAll(colon, ":", "\u2011"))
	var short []string
	for i := 0; i+1 < len(hx); i += 2 {
		short = append(short, strings.TrimPrefix(hx[i:i+2], "0"))
		if short[len(short)-1] == "" {
			short[len(short)-1] = "0"
		}
	}
	return append(forms, strings.Join(short, ":"), strings.Join(short, "-"), strings.Join(short, " "), strings.Join(short, "_"))
}

func forbidden(cfg *model.Config, devs []Device) []string {
	var raw []string
	collect(reflect.ValueOf(cfg), "", &raw)
	for _, d := range devs {
		raw = append(raw, d.Name, d.MAC, d.DUID)
		for _, a := range d.Addrs {
			raw = append(raw, a.String())
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range raw {
		for _, v := range derived(r) {
			if v != "" && !seen[v] && !sentByDesign(v) {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

func alnum(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

// leaks reports whether text holds v as a whole word, ignoring case.
func leaks(text, v string) bool {
	text, v = strings.ToLower(text), strings.ToLower(v)
	for from := 0; ; {
		i := strings.Index(text[from:], v)
		if i < 0 {
			return false
		}
		s, e := from+i, from+i+len(v)
		before, after := rune(0), rune(0)
		if s > 0 {
			before = rune(text[s-1])
		}
		if e < len(text) {
			after = rune(text[e])
		}
		if !alnum(before) && !alnum(after) {
			return true
		}
		from = s + 1
	}
}

func TestFixtureHasWhatTheLeakTestNeeds(t *testing.T) {
	cfg, devs := fixture()
	f := forbidden(cfg, devs)
	if len(f) < 500 {
		t.Errorf("only %d forbidden values", len(f))
	}
	for _, want := range []string{
		"lan.example.org", "cloud.example.org", "corp.example.net", "vpn.example.com", "vpn2.example.com", "home.example.org",
		"https://s3.example.com", "s3.example.com", "atlas-nas", "inkjet-printer", "kids-tablet", "Casa Atlas", "anna-phone",
		"203.0.113.10/28", "2001:db8:ffff::2/64", "192.168.1.10", "00:00:5e:00:53:01", "00005e005301", "0:0:5e:0:53:1",
		"00:03:00:01:00:00:5e:00:53:04", "evenings", "primary-uplink", "bulk-0500", "allow-lan",
	} {
		if !slices.Contains(f, want) {
			t.Errorf("%q is not among the %d forbidden values", want, len(f))
		}
	}
	if slices.Contains(f, "dns.upstream.test") || slices.Contains(f, "ntp.upstream.test") || slices.Contains(f, "Anna's tin of secrets") {
		t.Error("allowlisted values are in the list")
	}
}

func TestNoFixtureValueLeaves(t *testing.T) {
	cfg, devs := fixture()
	devs = devs[:40]
	for _, v := range forbidden(cfg, devs) {
		m := Build(cfg, devs)
		ctx, _ := m.Context()
		if leaks(ctx, v) {
			t.Errorf("the context alone holds %q", v)
			continue
		}
		qs := []string{
			"allow " + v + " to reach the printer",
			"ALLOW " + strings.ToUpper(v) + ", then block it.",
			"(" + v + ")",
		}
		if macish.MatchString(v) {
			qs = append(qs, "block a "+v, v+" a", "port 80 "+v+" 22", "mac"+v, "add:"+v+":443", "e "+v+" 1 day")
		}
		for _, q := range qs {
			m := Build(cfg, devs)
			out, _, err := m.Question(q)
			if err != nil {
				// An address-shaped run it cannot read is refused, never sent.
				var r *Refusal
				if !errors.As(err, &r) {
					t.Errorf("%q: %v", q, err)
				}
				continue
			}
			ctx, _ := m.Context()
			if leaks(out, v) || leaks(ctx, v) {
				t.Errorf("%q leaks %q:\n%s\n%s", q, v, out, ctx)
			}
			if why := oracle(out); why != "" {
				t.Errorf("%q -> %q: %s", q, out, why)
			}
		}
	}
}

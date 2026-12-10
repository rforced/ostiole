package pseudo

import (
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"ostiole/internal/model"
)

func guardFixture() (*model.Config, []Device) {
	cfg := &model.Config{
		Zones:   []model.Zone{{Name: "lan"}, {Name: "guest"}},
		Aliases: []model.Alias{{Name: "smith_vault", Type: model.AliasHosts}},
		Interfaces: []model.Interface{{Name: "wlan0", Zone: "lan", Enabled: true,
			Wireless: &model.WirelessNetwork{SSID: "Casa Quill"}}},
		Services: model.Services{
			DHCP: model.DHCPService{StaticLeases: []model.StaticLease{staticLease("00:00:5e:00:53:10", "laptop", "192.168.1.10")}},
			DNS:  model.DNSServer{Domain: "lan.quill.example"},
		},
	}
	devs := []Device{
		{Name: "jane-laptop", MAC: "00:00:5e:00:53:20", Source: Lease},
		{Name: "José-phone", MAC: "00:00:5e:00:53:21", Source: Lease},
	}
	return cfg, devs
}

func TestPrivateWordsAreWithheld(t *testing.T) {
	cfg, devs := guardFixture()
	for q, word := range map[string]string{
		"block jane":                     "jane",
		"block JANE now":                 "jane",
		"block \uff4a\uff41\uff4e\uff45": "jane",
		"block j\u00e1ne":                "jane",
		"block ja\u0301ne":               "jane",
		"block ja\u200bne":               "jane",
		"block janelaptop":               "jane",
		"block janes phone":              "jane",
		"block jane's phone":             "jane",
		"block jane\u2019s phone":        "jane",
		"block jose":                     "jose",
		"block JOS\u00c9":                "jose",
		"allow smith":                    "smith",
		"allow vault to lan":             "vault",
		"block the vaults":               "vault",
		"allow quill":                    "quill",
		"allow casa":                     "casa",
		"allow casaquill":                "quill",
		"block www.quill.org":            "quill",
		"block quill-net":                "quill",
	} {
		m := Build(cfg, devs)
		out := ask(t, m, q)
		low := strings.ToLower(standIn.ReplaceAllString(out, " "))
		if strings.Contains(low, word) || strings.Contains(low, "j\u00e1") || len(m.Masked()) == 0 {
			t.Errorf("%q -> %q", q, out)
		}
	}
}

func TestPlainWordsAndWholeNames(t *testing.T) {
	cfg, devs := guardFixture()
	for _, q := range []string{
		"block tablet", "allow ssh from lan to guest", "allow port 8080", "block x after 22:00",
		"block the phone", "allow ssh to the laptop", "allow jane-laptop", "allow smith vault", "allow Casa Quill",
		"allow lan.quill.example", "block José-phone",
	} {
		m := Build(cfg, devs)
		if out := ask(t, m, q); len(m.Masked()) > 0 {
			t.Errorf("%q -> %q withholds %v", q, out, m.Masked())
		}
	}
}

// privateWords reads the words of the names in values, apart from what the
// owner may type freely: plain words, a domain's top-level label, and the
// addresses, MACs and URL paths the passes before the names handle.
func privateWords(values []string) map[string]bool {
	out := map[string]bool{}
	for _, v := range values {
		if strings.Contains(v, "://") {
			u, err := url.Parse(v)
			if err != nil {
				continue
			}
			v = u.Hostname()
			if u.User != nil {
				v += " " + u.User.Username()
			}
		}
		if _, err := netip.ParseAddr(v); err == nil {
			continue
		}
		if _, err := netip.ParsePrefix(v); err == nil {
			continue
		}
		if _, _, ok := parseRange(v); ok || macish.MatchString(v) {
			continue
		}
		if hexLiteral(v) {
			continue
		}
		f := foldText(v)
		start := -1
		for i, r := range f + " " {
			if isWordRune(r) {
				if start < 0 {
					start = i
				}
				continue
			}
			if start < 0 {
				continue
			}
			w := skeleton(f[start:i])
			tld := start > 0 && f[start-1] == '.' && (i == len(f) || f[i] != '.')
			if !tld && !plainWord(w) {
				out[w] = true
			}
			start = -1
		}
	}
	return out
}

// hexLiteral reports a MAC or DUID in any spelling: hex words only, one with a digit.
func hexLiteral(v string) bool {
	digit := false
	for _, w := range strings.FieldsFunc(foldText(v), func(r rune) bool { return !isWordRune(r) }) {
		w = strings.TrimPrefix(strings.ToLower(w), "0x")
		if !allHex(w) {
			return false
		}
		digit = digit || strings.ContainsAny(w, "0123456789")
	}
	return digit
}

func TestPrivateWordsOfTheFixture(t *testing.T) {
	cfg, devs := fixture()
	p := privateWords(forbidden(cfg, devs[:40]))
	for _, w := range []string{"atlas", "casa", "anna", "quill", "example", "evenings", "inkjet", "9qx4", "bulk", "print", "branch"} {
		if !p[w] {
			t.Errorf("%q is not a private word", w)
		}
	}
	for _, w := range []string{"com", "org", "net", "info", "lan", "tablet", "allow", "the", "443", "bad", "txt", "upstream"} {
		if p[w] {
			t.Errorf("%q is a private word", w)
		}
	}
	m := Build(cfg, devs[:40])
	for w := range p {
		if !m.private[w] {
			t.Errorf("the map does not hold %q as private", w)
		}
	}
}

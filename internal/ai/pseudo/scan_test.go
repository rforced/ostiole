package pseudo

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"ostiole/internal/model"
)

func fixtureMap() *Map {
	cfg, devs := fixture()
	return Build(cfg, devs[:20])
}

func ask(t *testing.T, m *Map, q string) string {
	t.Helper()
	out, _, err := m.Question(q)
	if err != nil {
		t.Fatalf("Question(%q): %v", q, err)
	}
	return out
}

func refused(t *testing.T, m *Map, q string) {
	t.Helper()
	out, _, err := m.Question(q)
	var r *Refusal
	if !errors.As(err, &r) || out != "" {
		t.Fatalf("Question(%q) = %q, %v; want a refusal", q, out, err)
	}
}

// tokenFor finds the token of the first entity of a kind whose real name or
// address is s.
func tokenFor(t *testing.T, m *Map, k Kind, s string) string {
	t.Helper()
	for _, e := range m.ents {
		if e.kind == k && (e.display() == s || e.name == s || e.admin == s) {
			return e.tok
		}
	}
	t.Fatalf("no %s for %q", kindNames[k], s)
	return ""
}

// like reports whether got is want, where {NAME}, {MAC} and {DUID} stand for
// any stand-in of that kind.
func like(got, want string) bool {
	re := strings.NewReplacer(`\{NAME\}`, `NAME_[0-9]+`, `\{MAC\}`, `MAC_[0-9]+`, `\{DUID\}`, `DUID_[0-9]+`).Replace(regexp.QuoteMeta(want))
	return regexp.MustCompile("^" + re + "$").MatchString(got)
}

// hexToken reports a MAC or DUID stand-in in text.
func hexToken(text string) bool {
	return strings.Contains(text, "MAC_") || strings.Contains(text, "DUID_")
}

func TestKnownMACForms(t *testing.T) {
	m := fixtureMap()
	host := tokenFor(t, m, Host, "nas")
	for _, form := range []string{
		"00:00:5e:00:53:01", "00:00:5E:00:53:01", "00-00-5e-00-53-01", "0000.5e00.5301",
		"00005e005301", "0:0:5e:0:53:1", "00005E005301",
	} {
		for _, wrap := range []string{"%s", "from %s.", "(%s)", "%s, ok"} {
			q := strings.Replace(wrap, "%s", form, 1)
			got := ask(t, m, q)
			want := strings.Replace(wrap, "%s", host, 1)
			if got != want {
				t.Errorf("%q -> %q, want %q", q, got, want)
			}
		}
	}
}

func TestUnknownMACForms(t *testing.T) {
	for _, q := range []string{"2:0:5e:0:53:9", "00:00:5e:00:53:99", "deadbeefcafe", "0000.5e00.5399", "00-00-5e-00-53-99"} {
		m := fixtureMap()
		got := ask(t, m, "allow "+q+" now")
		tok := "MAC_" + strconv.Itoa(m.count[MAC])
		if got != "allow "+tok+" now" || tok == "MAC_1" {
			t.Errorf("%q -> %q", q, got)
		}
		v, err := m.Resolve(tok, MAC)
		if err != nil || v.Kind != MAC {
			t.Errorf("Resolve: %v %v", v, err)
		}
	}
}

func TestDUIDs(t *testing.T) {
	m := fixtureMap()
	ll := tokenFor(t, m, Host, "duid-ll-box")
	llt := tokenFor(t, m, Host, "duid-llt-box")
	got := ask(t, m, "block 00:03:00:01:00:00:5e:00:53:04 and 00:01:00:01:2b:6c:7d:8e:00:00:5e:00:53:05.")
	if want := "block " + ll + " and " + llt + "."; got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if got := ask(t, m, "x 0003000100005e005304 y"); got != "x "+ll+" y" {
		t.Errorf("bare known DUID: %q", got)
	}
	if got := ask(t, m, "x 00030001 00005e00 y"); hexToken(got) || strings.Contains(got, "00030001") {
		t.Errorf("a split hex string is no MAC and is withheld: %q", got)
	}
	m = fixtureMap()
	got = ask(t, m, "block aa:bb:cc:dd:ee:ff:00:11:22 and 0123456789abcdef0123456789abcdef")
	if got != "block DUID_1 and DUID_2" {
		t.Errorf("unknown DUIDs: %q", got)
	}
	if strings.Contains(got, "MAC_") {
		t.Errorf("a DUID is never split into MACs: %q", got)
	}
}

func TestNotHexCandidates(t *testing.T) {
	m := fixtureMap()
	for _, q := range []string{
		"at 12:30:45 open", "ports 80:443 only", "the 1:2:3:4:5 range", "a facade and a decade",
		"on 2026-12-09 do", "ten 1234567 digits", "code 0123456789abc end", "12:30",
	} {
		if got := ask(t, m, q); hexToken(got) {
			t.Errorf("%q is read as a MAC or DUID: %q", q, got)
		}
	}
	for _, q := range []string{"1:2:3:4:5:6:7", "2001:db8:::5", "2001::db8::5", "12:30:45.5"} {
		refused(t, m, q)
	}
	if got := ask(t, m, "x 1:2:3:4:5:6:7:9:a"); got != "x DUID_1" {
		t.Errorf("short octets with a letter are a DUID: %q", got)
	}
}

func TestIPv6Forms(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"allow 2001:db8::5 now", "allow ADDR_%d now"},
		{"allow 2001:db8::5.", "allow ADDR_%d."},
		{"allow 2001:db8::5, then", "allow ADDR_%d, then"},
		{"allow (2001:db8::5)", "allow (ADDR_%d)"},
		{"allow 2001:db8::5:", "allow ADDR_%d:"},
		{"fd00::10: the server", "ADDR_%d: the server"},
		{"2001:db8:1234::/48.", "NET_%d."},
		{"net 2001:db8:1234::/48, ok", "net NET_%d, ok"},
		{"net 2001:db8:1234::/48)", "net NET_%d)"},
		{"[2001:db8::7]:443", "[ADDR_%d]:443"},
		{"::ffff:192.0.2.1", "ADDR_%d"},
		{"::ffff:192.0.2.1.", "ADDR_%d."},
		{"::ffff:203.0.113.200/120,", "NET_%d,"},
		{"::ffff:192.0.2.1)", "ADDR_%d)"},
		{"2001:db8::5:", "ADDR_%d:"},
	} {
		m := fixtureMap()
		got := ask(t, m, c.in)
		k := Addr
		if strings.Contains(c.want, "NET_") {
			k = Net
		}
		n := m.count[k]
		if want := strings.Replace(c.want, "%d", strconv.Itoa(n), 1); got != want {
			t.Errorf("%q -> %q, want %q", c.in, got, want)
		}
		if strings.Contains(got, "db8") || strings.Contains(got, "ffff") || strings.Contains(got, "fd00") {
			t.Errorf("%q leaks: %q", c.in, got)
		}
	}
}

func TestIPv4Forms(t *testing.T) {
	m := fixtureMap()
	net := tokenFor(t, m, Net, "192.168.1.0/24")
	for _, c := range []struct{ in, want string }{
		{"block 192.168.1.5.", "block ADDR_%d."},
		{"allow 192.168.1.0/24.", "allow " + net + "."},
		{"192.168.1.5:8080", "ADDR_%d:8080"},
		{"192.0.2.5-192.0.2.9", "ADDR_%d"},
		{"to 192.0.2.77", "to ADDR_%d"},
		{"(192.0.2.77)", "(ADDR_%d)"},
	} {
		m := fixtureMap()
		got := ask(t, m, c.in)
		want := strings.Replace(c.want, "%d", strconv.Itoa(m.count[Addr]), 1)
		if got != want {
			t.Errorf("%q -> %q, want %q", c.in, got, want)
		}
	}
	for _, q := range []string{"192.168.001.010", "the 192.168.1 network", "10.0.0.*", "300.1.1.1", "1.2.3.4.5", "10.0.0.0/33", "version 1.2.3", "on 2026.12.09"} {
		refused(t, m, q)
	}
	_, _, err := m.Question("the 192.168.1 network")
	if err == nil || err.Error() != "192.168.1 looks like an address Ostiole cannot read. Write it in full, like 192.168.1.0/24, or leave it out." {
		t.Errorf("refusal text: %v", err)
	}
	if got := ask(t, m, "a 1.5 rate at 12.30"); got != "a 1.5 rate at 12.30" {
		t.Errorf("two-group numbers are text: %q", got)
	}
}

func TestKnownNetAndRange(t *testing.T) {
	m := fixtureMap()
	net := tokenFor(t, m, Net, "192.168.1.0/24")
	if got := ask(t, m, "from 192.168.1.0/24 to 192.168.20.0/24"); got != "from "+net+" to "+tokenFor(t, m, Net, "192.168.20.0/24") {
		t.Errorf("known nets: %q", got)
	}
	got := ask(t, m, "10.9.8.0/24 and 192.168.1.64/26")
	if !strings.HasPrefix(got, "NET_") {
		t.Errorf("unknown nets: %q", got)
	}
	ctx, _ := m.Context()
	if !strings.Contains(ctx, "is in "+net) {
		t.Errorf("a net inside a known net has a relation line:\n%s", ctx)
	}
}

func TestHostAddressResolvesToThatAddress(t *testing.T) {
	m := fixtureMap()
	host := tokenFor(t, m, Host, "inkjet-printer")
	got := ask(t, m, "allow 192.168.1.12 to the "+"2001:db8:1::12")
	var a4, a6 string
	for _, w := range strings.Fields(got) {
		if strings.HasPrefix(w, "ADDR_") {
			if a4 == "" {
				a4 = w
			} else {
				a6 = w
			}
		}
	}
	if a4 == "" || a6 == "" {
		t.Fatalf("got %q", got)
	}
	v, err := m.Resolve(a4, Address)
	if err != nil || len(v.Addrs) != 1 || v.Addrs[0].String() != "192.168.1.12" {
		t.Errorf("Resolve(%s) = %+v, %v", a4, v, err)
	}
	h, err := m.Resolve(host, Host)
	if err != nil || len(h.Addrs) != 2 {
		t.Errorf("host addresses = %+v, %v", h, err)
	}
	ctx, _ := m.Context()
	if !strings.Contains(ctx, a4+" is "+host+"'s address") {
		t.Errorf("relation missing:\n%s", ctx)
	}
}

func TestOwnDomains(t *testing.T) {
	m := fixtureMap()
	for _, q := range []string{"Example.ORG", "example.org.", "corp.example.net", "x.corp.example.net", "www.EXAMPLE.org", "vpn.example.com:51820", "https://s3.example.com/path"} {
		got := ask(t, m, "allow "+q+" now")
		if strings.Contains(strings.ToLower(got), "example") {
			t.Errorf("%q leaks: %q", q, got)
		}
	}
	if got := ask(t, m, "example.org."); !strings.HasSuffix(got, ".") || !strings.HasPrefix(got, "DOMAIN_") {
		t.Errorf("root dot: %q", got)
	}
	for _, q := range []string{"allow www.wikipedia.org now", "use dns.upstream.test", "ntp.upstream.test"} {
		if got := ask(t, m, q); got != q {
			t.Errorf("%q changed to %q", q, got)
		}
	}
	// A public name that shares a label with the owner's domain would send that label.
	if got := ask(t, m, "use dns.upstream.example"); strings.Contains(got, "example") {
		t.Errorf("a label of an own domain is sent: %q", got)
	}
}

func TestAncestorsAndPublicSuffix(t *testing.T) {
	cfg := &model.Config{
		Services: model.Services{
			DNS:   model.DNSServer{Domain: "lan.example.org"},
			Proxy: model.Proxy{Sites: []model.ProxySite{{Hosts: []string{"cloud.example.org", "shop.example.co.uk"}}}},
		},
	}
	m := Build(cfg, nil)
	if got := ask(t, m, "visit example.org"); got != "visit "+m.domains["example.org"].tok {
		t.Errorf("the registered domain is masked: %q", got)
	}
	if m.domains["co.uk"] != nil {
		t.Error("co.uk is a public suffix")
	}
	if got := ask(t, m, "visit co.uk and example.co.uk"); !like(got, "visit {NAME}.uk and "+m.domains["example.co.uk"].tok) {
		t.Errorf("co.uk is read as words, example.co.uk is masked: %q", got)
	}
}

func TestIDNAndCase(t *testing.T) {
	cfg := &model.Config{Services: model.Services{DNS: model.DNSServer{Domain: "xn--mnchen-3ya.example.org"}}}
	m := Build(cfg, nil)
	for _, q := range []string{"münchen.example.org", "MÜNCHEN.Example.ORG", "xn--mnchen-3ya.example.org"} {
		if got := ask(t, m, q); !strings.HasPrefix(got, "DOMAIN_") {
			t.Errorf("%q -> %q", q, got)
		}
	}
	cfg = &model.Config{Services: model.Services{DNS: model.DNSServer{Domain: "Müller.Example.org"}}}
	m = Build(cfg, nil)
	if got := ask(t, m, "xn--mller-kva.example.org"); !strings.HasPrefix(got, "DOMAIN_") {
		t.Errorf("unicode own name, punycode question: %q", got)
	}
}

func TestSubdomainNames(t *testing.T) {
	m := fixtureMap()
	got := ask(t, m, "reach unknown.lan.example.org and files.lan.example.org and nas.lan and foo.lan")
	f := tokenFor(t, m, Host, "files")
	n := tokenFor(t, m, Host, "nas")
	if !strings.Contains(got, f+" and "+n+" and NAME_") {
		t.Errorf("hosts under own domains: %q", got)
	}
	ctx, _ := m.Context()
	if !strings.Contains(ctx, "is a name under DOMAIN_") {
		t.Errorf("no NAME relation:\n%s", ctx)
	}
}

func TestStopLists(t *testing.T) {
	cfg := &model.Config{
		Zones: []model.Zone{{Name: "to"}, {Name: "wifi"}, {Name: "a"}},
	}
	devs := []Device{{Name: "wifi", MAC: "00:00:5e:00:53:44", Source: Lease}, {Name: "block", MAC: "00:00:5e:00:53:45", Source: Lease}, {Name: "x", Source: Lease}}
	m := Build(cfg, devs)
	if got := ask(t, m, "allow a lan to reach the wifi net"); strings.Contains(got, "ZONE_1") || strings.Contains(got, "ZONE_3") || !strings.Contains(got, "ZONE_2") {
		t.Errorf("function words are never matched, an admin zone named wifi is: %q", got)
	}
	cfg.Zones = nil
	m = Build(cfg, devs)
	if got := ask(t, m, "block the wifi and the block"); got != "block the wifi and the block" {
		t.Errorf("a lease named wifi or block is a firewall word: %q", got)
	}
	if got := ask(t, m, "x port 22"); got != tokenFor(t, m, Host, "x")+" port 22" {
		t.Errorf("a one-letter lease name is matched: %q", got)
	}
}

func TestFoldingAndLongest(t *testing.T) {
	cfg := &model.Config{
		Zones: []model.Zone{{Name: "kids"}},
		Services: model.Services{DHCP: model.DHCPService{StaticLeases: []model.StaticLease{
			{MAC: "00:00:5e:00:53:10", Hostname: "kids-tablet"},
			{MAC: "00:00:5e:00:53:11", Hostname: "Anna's Phone"},
		}}},
	}
	m := Build(cfg, nil)
	tab := tokenFor(t, m, Host, "kids-tablet")
	for _, q := range []string{"Kids Tablet", "kids_tablet", "KIDS-TABLET", "kids.tablet", "kids  tablet"} {
		if got := ask(t, m, "go "+q+" go"); got != "go "+tab+" go" {
			t.Errorf("%q -> %q", q, got)
		}
	}
	if got := ask(t, m, "the kids net and kids-tabletx and kidsnet and tabletx"); got != "the ZONE_1 net and ZONE_1-NAME_1 and NAME_2 and NAME_1" {
		t.Errorf("word boundaries: %q", got)
	}
	ph := tokenFor(t, m, Host, "Anna's Phone")
	for _, q := range []string{"anna's phone", "Annas Phone", "anna s phone", "ANNA’S PHONE"} {
		if got := ask(t, m, q); got != ph {
			t.Errorf("%q -> %q", q, got)
		}
	}
}

func TestClashes(t *testing.T) {
	cfg := &model.Config{
		Zones:      []model.Zone{{Name: "lan"}, {Name: "same"}},
		Interfaces: []model.Interface{{Name: "same"}},
		Aliases:    []model.Alias{{Name: "same", Type: model.AliasHosts}, {Name: "gadget", Type: model.AliasHosts}},
		Services:   model.Services{DHCP: model.DHCPService{StaticLeases: []model.StaticLease{{MAC: "00:00:5e:00:53:10", Hostname: "gadget"}}}},
	}
	devs := []Device{
		{Name: "lan", MAC: "00:00:5e:00:53:20", Source: Lease},
		{Name: "dupe", MAC: "00:00:5e:00:53:21", Source: Lease},
		{Name: "dupe", MAC: "00:00:5e:00:53:22", Source: Lease},
	}
	m := Build(cfg, devs)
	if got := ask(t, m, "lan"); got != "ZONE_1" {
		t.Errorf("an admin zone beats a lease name: %q", got)
	}
	if got := ask(t, m, "same"); got != "ZONE_2" {
		t.Errorf("zone beats interface and alias: %q", got)
	}
	if got := ask(t, m, "gadget"); got != "ALIAS_2" {
		t.Errorf("alias beats host: %q", got)
	}
	out, amb, err := m.Question("dupe and dupe")
	if err != nil || out != "HOST_3 and HOST_3" || len(amb) != 1 || amb[0] != "dupe" {
		t.Errorf("tie: %q %v %v", out, amb, err)
	}
	ctx, _ := m.Context()
	if !strings.Contains(ctx, "ZONE_2 and IFACE_1 share one name") || !strings.Contains(ctx, "ZONE_2 and ALIAS_1 share one name") {
		t.Errorf("clash lines:\n%s", ctx)
	}
}

func TestTokenShapedQuestionsRefused(t *testing.T) {
	m := fixtureMap()
	for _, q := range []string{"allow ZONE_1 now", "ZONE_12", "xHOST_3", "ALIAS_1_5", "NEW_1 please", "reach MAC_77"} {
		refused(t, m, q)
	}
	_, _, err := m.Question("allow ZONE_1 now")
	if err == nil || err.Error() != "The question contains ZONE_1, a reserved stand-in name. Reword it." {
		t.Errorf("message: %v", err)
	}
	cfg := &model.Config{Aliases: []model.Alias{{Name: "host_3", Type: model.AliasHosts}}}
	m = Build(cfg, nil)
	if got := ask(t, m, "use host_3 and Host_3"); got != "use ALIAS_1 and ALIAS_1" {
		t.Errorf("a lower-case alias named like a token is a name: %q", got)
	}
}

func TestResolveAndText(t *testing.T) {
	m := fixtureMap()
	ask(t, m, "allow 192.168.1.5 and 00:00:5e:00:53:99 and 10.1.2.0/24 and foo.lan")
	for _, e := range m.ents {
		if e.kind&(Rule|Fwd|ONat) != 0 && e.name == "" {
			continue
		}
		v, err := m.Resolve(e.tok, e.kind)
		if err != nil || v.Token != e.tok || v.Kind != e.kind {
			t.Errorf("Resolve(%s) = %+v, %v", e.tok, v, err)
		}
		if _, err := m.Resolve(e.tok, ^e.kind&(Rule<<1-1)); err == nil {
			t.Errorf("Resolve(%s) accepted a wrong kind", e.tok)
		}
		got, err := m.Text("see " + e.tok + " now")
		if err != nil || got != "see "+e.display()+" now" {
			t.Errorf("Text(%s) = %q, %v", e.tok, got, err)
		}
	}
	for _, tok := range []string{"ZONE_99", "HOST_3/24", "HOST_3 ", "zone_1", "NEW_1", "", "ZONE_1x"} {
		if _, err := m.Resolve(tok, 0); !errors.Is(err, ErrUnknownStandin) {
			t.Errorf("Resolve(%q): %v", tok, err)
		}
	}
	if _, err := m.Resolve("HOST_1", Zone|Iface); !errors.Is(err, ErrUnknownStandin) {
		t.Errorf("wrong kind: %v", err)
	}
	if v, err := m.Resolve("HOST_1", Address); err != nil || len(v.Addrs) == 0 {
		t.Errorf("an address slot takes a host: %+v %v", v, err)
	}
	if got, err := m.Text("NEW_1 and ZONE_1 and NEW_2"); err != nil || got != "NEW_1 and lan and NEW_2" {
		t.Errorf("Text: %q %v", got, err)
	}
	if _, err := m.Text("ZONE_1 and ZONE_99"); !errors.Is(err, ErrUnknownStandin) {
		t.Errorf("unknown token in free text: %v", err)
	}
	if k, ok := ParseToken("ZONE_1"); !ok || k != Zone {
		t.Error("ParseToken")
	}
	for _, s := range []string{"ZONE_1 ", "ZONE_0", "ZONE_01", "ZONE_10000", "HOST_3/24", "NEW_1", "x"} {
		if _, ok := ParseToken(s); ok {
			t.Errorf("ParseToken(%q)", s)
		}
	}
}

func TestResolveValues(t *testing.T) {
	m := fixtureMap()
	z, _ := m.Resolve(tokenFor(t, m, Zone, "guest"), Zone)
	if z.Name != "guest" {
		t.Errorf("zone: %+v", z)
	}
	r, _ := m.Resolve(tokenFor(t, m, Rule, "nas-web"), Rule)
	if r.Name != "nas-web" || r.Zone != "guest" {
		t.Errorf("rule: %+v", r)
	}
	n, _ := m.Resolve(tokenFor(t, m, Net, "192.168.1.0/24"), Net)
	if n.Prefix.String() != "192.168.1.0/24" {
		t.Errorf("net: %+v", n)
	}
	lease := tokenFor(t, m, Host, "kids-tablet")
	v, _ := m.Resolve(lease, Host)
	if !v.Lease || len(v.Addrs) != 1 || v.Addrs[0].String() != "192.168.1.50" || !m.LeaseNamed(lease) {
		t.Errorf("lease host: %+v", v)
	}
	two := tokenFor(t, m, Host, "DESKTOP-9QX4")
	if v, _ := m.Resolve(two, Host); len(v.Addrs) != 1 || v.Addrs[0].String() != "192.168.1.51" {
		t.Errorf("a lease-only host gives its leased IPv4 only: %+v", v)
	}
	nas := tokenFor(t, m, Host, "nas")
	if m.LeaseNamed(nas) || m.LeaseNamed("ZONE_1") || m.LeaseNamed("HOST_9999") {
		t.Error("an admin-named host is not lease named")
	}
	if v, _ := m.Resolve(nas, Host); len(v.Addrs) != 2 || v.Lease {
		t.Errorf("static host: %+v", v)
	}
	rg := "192.168.30.10-192.168.30.20"
	ra, _ := m.Resolve(tokenFor(t, m, Addr, rg), Addr)
	if ra.Literal != rg || len(ra.Addrs) != 0 {
		t.Errorf("range: %+v", ra)
	}
}

func TestPunctuationAfterAddresses(t *testing.T) {
	forms := map[string]Kind{"2001:db8::5": Addr, "2001:db8:1234::/48": Net, "::ffff:192.0.2.1": Addr, "192.0.2.77": Addr, "192.0.2.0/25": Net}
	for lit, k := range forms {
		for _, p := range []string{".", ":", ",", ")", ";", "!", "?"} {
			if p == ":" && !strings.Contains(lit, ":") {
				continue
			}
			m := fixtureMap()
			got := ask(t, m, "x "+lit+p+" y")
			want := "x " + kindNames[k] + "_" + strconv.Itoa(m.count[k]) + p + " y"
			if got != want {
				t.Errorf("%q -> %q, want %q", lit+p, got, want)
			}
		}
	}
}

func TestRoundTrip(t *testing.T) {
	m := fixtureMap()
	for q, want := range map[string]string{
		"allow Kids Tablet and 192.168.1.5.":                          "allow kids-tablet and 192.168.1.5.",
		"from 00-00-5E-00-53-99 to NAS.LAN":                           "from 00:00:5e:00:53:99 to nas",
		"net 2001:0db8:0:0:0:0:0:5, via Example.ORG":                  "net 2001:db8::5, via example.org",
		"block 00:03:00:01:00:00:5e:00:53:04 for foo.lan.example.org": "block duid-ll-box for foo.lan.example.org",
		"use the wifi zone on 8080":                                   "use the wifi zone on 8080",
	} {
		out := ask(t, m, q)
		back, err := m.Text(out)
		if err != nil || back != want {
			t.Errorf("%q -> %q -> %q, %v; want %q", q, out, back, err, want)
		}
	}
}

func TestSelfNamedDevice(t *testing.T) {
	cfg, _ := fixture()
	devs := []Device{
		{Name: "nas", Addrs: addrs("192.168.20.99"), MAC: "00:00:5e:00:53:77", Source: Lease},
		{Name: "unsure", Addrs: addrs("192.168.20.98"), MAC: "00:00:5e:00:53:76"},
	}
	m := Build(cfg, devs)
	admin := tokenFor(t, m, Host, "nas")
	if got := ask(t, m, "forward 443 to the nas"); got != "forward 443 to the "+admin {
		t.Errorf("an admin name beats a client's: %q", got)
	}
	if m.LeaseNamed(admin) {
		t.Error("the admin's host is not lease named")
	}
	var impostor, unsure string
	for _, e := range m.ents {
		if e.kind == Host && e.lease == "nas" && e.admin == "" {
			impostor = e.tok
		}
		if e.kind == Host && e.lease == "unsure" {
			unsure = e.tok
		}
	}
	if impostor == "" || !m.LeaseNamed(impostor) || unsure == "" || !m.LeaseNamed(unsure) {
		t.Errorf("a client's name is flagged: %q %q", impostor, unsure)
	}
	ctx, _ := m.Context()
	if strings.Contains(ctx, impostor+" (lease, kind") {
		t.Errorf("a lease name gives no kind word:\n%s", ctx)
	}
}

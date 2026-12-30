package propose

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/model"
)

// parsedContext is the context read back, with the fields the tests look at.
type parsedContext struct {
	Zones []struct {
		Name         string   `json:"name"`
		DropSilently bool     `json:"dropSilently"`
		Description  string   `json:"description"`
		Interfaces   []string `json:"interfaces"`
		Unparsed     int      `json:"unparsed"`
	} `json:"zones"`
	Interfaces []struct {
		Name      string   `json:"name"`
		Type      string   `json:"type"`
		Addresses []string `json:"addresses"`
		Unparsed  int      `json:"unparsed"`
	} `json:"interfaces"`
	Aliases []struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Entries     []string `json:"entries"`
		ListsFrom   []string `json:"listsFrom"`
		Unparsed    int      `json:"unparsed"`
	} `json:"aliases"`
	Schedules []struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Days        []string `json:"days"`
		Start       string   `json:"start"`
		End         string   `json:"end"`
		Unparsed    int      `json:"unparsed"`
	} `json:"schedules"`
	Gateways []struct {
		Name      string `json:"name"`
		Interface string `json:"interface"`
		Address   string `json:"address"`
		Unparsed  int    `json:"unparsed"`
	} `json:"gateways"`
	GatewayGroups []struct {
		Name    string   `json:"name"`
		Members []string `json:"members"`
	} `json:"gatewayGroups"`
	Peers []struct {
		ID               string   `json:"id"`
		AllowedAddresses []string `json:"allowedAddresses"`
		Unparsed         int      `json:"unparsed"`
	} `json:"wireguardPeers"`
	Rules []struct {
		ID          string `json:"id"`
		Description string `json:"description"`
		Zone        string `json:"zone"`
		Schedule    string `json:"schedule"`
		Gateway     string `json:"gateway"`
		Action      string `json:"action"`
		Protocol    string `json:"protocol"`
		Priority    string `json:"priority"`
		Limit       struct {
			Rate int    `json:"rate"`
			Unit string `json:"unit"`
		} `json:"limit"`
		Source      parsedEndpoint `json:"source"`
		Destination parsedEndpoint `json:"destination"`
		Unparsed    int            `json:"unparsed"`
	} `json:"rules"`
	PortForwards []struct {
		ID          string   `json:"id"`
		Description string   `json:"description"`
		Protocol    string   `json:"protocol"`
		Ports       []string `json:"ports"`
		Target      string   `json:"target"`
		TargetPort  string   `json:"targetPort"`
		Unparsed    int      `json:"unparsed"`
	} `json:"portForwards"`
	Outbound struct {
		Mode     string `json:"mode"`
		Unparsed int    `json:"unparsed"`
		Rules    []struct {
			ID          string   `json:"id"`
			Description string   `json:"description"`
			Source      []string `json:"source"`
			Destination []string `json:"destination"`
			Address     string   `json:"address"`
			Unparsed    int      `json:"unparsed"`
		} `json:"rules"`
	} `json:"outboundNat"`
	OneToOne []struct {
		ID          string `json:"id"`
		Description string `json:"description"`
		External    string `json:"external"`
		Internal    string `json:"internal"`
		Unparsed    int    `json:"unparsed"`
	} `json:"oneToOneNat"`
	Management struct {
		WebPort uint16 `json:"webPort"`
		SSHPort uint16 `json:"sshPort"`
	} `json:"management"`
	Devices []parsedDevice `json:"devices"`
	LeftOut map[string]int `json:"left out"`
}

type parsedEndpoint struct {
	Addresses []string `json:"addresses"`
	Alias     string   `json:"alias"`
	Peer      string   `json:"peer"`
	Ports     []string `json:"ports"`
}

type parsedDevice struct {
	Name      string   `json:"name"`
	NamedBy   string   `json:"namedBy"`
	Source    string   `json:"source"`
	Addresses []string `json:"addresses"`
	MAC       string   `json:"mac"`
	Interface string   `json:"interface"`
	Unparsed  int      `json:"unparsed"`
}

func parse(t *testing.T, text string) parsedContext {
	t.Helper()
	var p parsedContext
	if err := json.Unmarshal([]byte(text), &p); err != nil {
		t.Fatalf("the context is not JSON: %v", err)
	}
	return p
}

func (p parsedContext) leases() []parsedDevice {
	var out []parsedDevice
	for _, d := range p.Devices {
		if d.Source == sourceLease {
			out = append(out, d)
		}
	}
	return out
}

func (p parsedContext) device(address string) (parsedDevice, bool) {
	for _, d := range p.Devices {
		if slices.Contains(d.Addresses, address) {
			return d, true
		}
	}
	return parsedDevice{}, false
}

func addrStrings(s AddrSet) []string {
	var out []string
	for p := range s {
		if p.IsSingleIP() {
			out = append(out, p.Addr().String())
		} else {
			out = append(out, p.String())
		}
	}
	slices.Sort(out)
	return out
}

func TestContextGolden(t *testing.T) {
	cfg, devs := fixture(t)
	text, addrs, truncated := Context(cfg, devs)
	if truncated {
		t.Error("the fixture fits and was reported as cut")
	}
	golden(t, "context.golden.json", text+"\n")
	want := []string{
		"192.168.1.0/24", "192.168.1.1", "192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.50", "192.168.1.52", "192.168.1.60",
		"192.168.20.0/24", "192.168.20.1", "192.168.20.77", "2001:db8:1::10", "2001:db8:1::50", "2001:db8:1::52", "2001:db8:1::99",
	}
	slices.SortFunc(want, strings.Compare)
	if got := addrStrings(addrs); !reflect.DeepEqual(got, want) {
		t.Errorf("addrs = %v\nwant    %v", got, want)
	}
}

func TestViewMarshalledIsTheContextOfAConfigUnderTheCap(t *testing.T) {
	cfg, devs := fixture(t)
	text, _, truncated := Context(cfg, devs)
	if truncated || len(text) > MaxContext {
		t.Fatal("the fixture does not fit")
	}
	if got := marshalView(View(cfg, devs)); got != text {
		t.Errorf("View, marshalled, differs from Context:\n%s\n%s", got, text)
	}
	if got := marshalView(View(nil, nil)); got == "" {
		t.Error("View of nothing is empty")
	}
}

func TestContextOfNothing(t *testing.T) {
	text, addrs, truncated := Context(nil, nil)
	parse(t, text)
	if len(addrs) != 0 || truncated {
		t.Errorf("addrs = %v, truncated = %v", addrs, truncated)
	}
	text, _, _ = Context(&model.Config{}, nil)
	parse(t, text)
}

func TestContextDoesNotTouchTheDraft(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Interfaces[0].PPPoE = &model.PPPoE{Password: "kept"}
	cfg.Aliases = append(cfg.Aliases, model.Alias{Name: "feed", Type: model.AliasHosts, Entries: []string{"https://user:pw@lists.example.net/x?key=1"}})
	Context(cfg, devs)
	if cfg.Interfaces[0].PPPoE.Password != "kept" || cfg.Aliases[3].Entries[0] != "https://user:pw@lists.example.net/x?key=1" {
		t.Error("Context changed the draft it was given")
	}
}

// secretName is what a field holding a secret is called, as model's own test
// reads it.
var secretName = regexp.MustCompile(`(?i)(password|passphrase|privatekey|presharedkey|secret|authkey|hmac|keypem|token|licencekey)$`)

const marker = "ZMARKQ"

// fillSecrets sets every secret-shaped string of v to the marker and every
// string named like a URL to a URL with the marker in each part, building the
// pointers and slice elements it walks through.
func fillSecrets(v reflect.Value, path string, seen []reflect.Type) []string {
	if slices.Contains(seen, v.Type()) {
		return nil
	}
	seen = append(seen, v.Type())
	var out []string
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return fillSecrets(v.Elem(), path, seen)
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			p := path + "." + f.Name
			switch {
			case f.Type.Kind() == reflect.String && secretName.MatchString(f.Name):
				v.Field(i).SetString(marker + p)
				out = append(out, p)
			case f.Type.Kind() == reflect.String && strings.HasSuffix(f.Name, "URL"):
				v.Field(i).SetString("https://" + marker + "user:" + marker + "pw@lists.example.net/" + marker + "path?key=" + marker + "q#" + marker + "f")
				out = append(out, p)
			default:
				out = append(out, fillSecrets(v.Field(i), p, seen)...)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() != reflect.Struct && v.Type().Elem().Kind() != reflect.Pointer {
			return nil
		}
		if v.Len() == 0 {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		for i := range v.Len() {
			out = append(out, fillSecrets(v.Index(i), path+"[]", seen)...)
		}
	}
	return out
}

func TestContextCarriesNoSecret(t *testing.T) {
	cfg, devs := fixture(t)
	filled := fillSecrets(reflect.ValueOf(cfg).Elem(), "", nil)
	if len(filled) < 25 {
		t.Fatalf("only %d secret-shaped fields were filled; the walk is broken: %v", len(filled), filled)
	}
	cfg.Backup.Remote.KeyID = marker + "keyid"
	cfg.DNSProviders = []model.DNSProvider{{ID: "x", Kind: "not-built-in", Settings: map[string]string{"anything": marker + "setting"}}}
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "wg0", Zone: "lan", Enabled: true, WireGuard: &model.WireGuard{
		PrivateKey: marker + "wgkey", PublicKey: marker + "pub",
		Peers: []model.WireGuardPeer{{Name: "laptop", PublicKey: marker + "peerpub", PresharedKey: marker + "psk", Endpoint: marker + ".example.net:51820",
			AllowedIPs: []string{"10.9.0.2/32", marker + "not-an-address"}}},
	}})
	cfg.Aliases = append(cfg.Aliases,
		model.Alias{Name: "feeds", Type: model.AliasHosts, Entries: []string{
			"192.0.2.9",
			"https://" + marker + "user:" + marker + "pw@lists.example.net/" + marker + "path/list.txt?key=" + marker + "q&x=1#" + marker + "frag",
			"https://lists.example.net/l?whatever=" + marker + "any",
			"https://lists.example.net/l?" + marker + "bare",
			"https://lists.example.net/l;" + marker + "semi",
			"https://lists.example.net/l?k=%zz" + marker + "broken",
			"http://192.0.2.77:8080/" + marker + "ip",
			"lists.example.org/" + marker + "noscheme",
			"//" + marker + "user:" + marker + "x@host.example/p",
			"https:/" + marker + "user:x@host.example/p",
			marker + "host",
			"fe80::1%" + marker + "zone",
		}},
		model.Alias{Name: "feed_ports", Type: model.AliasPorts, Entries: []string{"443", "https://lists.example.net/ports?" + marker + "tok"}},
		model.Alias{Name: "feed_geo", Type: model.AliasGeoIP, Entries: []string{"de", "https://lists.example.net/geo?" + marker + "tok"}})
	text, addrs, _ := Context(cfg, devs)
	for _, mode := range endpoint.Modes() {
		sys, user := Prompt(text, "who is "+"192.0.2.9?", mode)
		for _, out := range []string{text, sys, user} {
			if strings.Contains(strings.ToLower(out), strings.ToLower(marker)) {
				i := strings.Index(strings.ToLower(out), strings.ToLower(marker))
				t.Fatalf("%s: a secret reached the text: ...%s...", mode, out[max(i-40, 0):min(i+60, len(out))])
			}
		}
	}
	if strings.Contains(text, "51820") {
		t.Error("a peer's endpoint was sent")
	}
	p := parse(t, text)
	var feeds, ports, geo = p.Aliases[3], p.Aliases[4], p.Aliases[5]
	if !reflect.DeepEqual(feeds.Entries, []string{"192.0.2.9"}) || feeds.Unparsed != 5 || !reflect.DeepEqual(feeds.ListsFrom, []string{"lists.example.net", "192.0.2.77"}) {
		t.Errorf("feeds = %+v", feeds)
	}
	if !reflect.DeepEqual(ports.ListsFrom, []string{"lists.example.net"}) || !reflect.DeepEqual(geo.ListsFrom, []string{"lists.example.net"}) {
		t.Errorf("ports = %+v, geo = %+v", ports, geo)
	}
	if !addrs.Has("192.0.2.9") || addrs.Has("192.0.2.77") {
		t.Errorf("addrs hold %v: an entry is an address, a list's host never is", addrStrings(addrs))
	}
	last := p.Peers[len(p.Peers)-1]
	if last.ID != "wg0/laptop" || !reflect.DeepEqual(last.AllowedAddresses, []string{"10.9.0.2/32"}) {
		t.Errorf("peers = %+v", p.Peers)
	}
}

// sumUnparsed adds up every unparsed count in a context, wherever it stands.
func sumUnparsed(t *testing.T, text string) int {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	var walk func(n any) int
	walk = func(n any) int {
		sum := 0
		switch n := n.(type) {
		case map[string]any:
			for k, x := range n {
				if f, ok := x.(float64); ok && k == "unparsed" {
					sum += int(f)
				} else {
					sum += walk(x)
				}
			}
		case []any:
			for _, x := range n {
				sum += walk(x)
			}
		}
		return sum
	}
	return walk(v)
}

func TestContextReadsEverySlotByItsKind(t *testing.T) {
	cfg, devs := fixture(t)
	hostile := "https://" + marker + "user:" + marker + "pw@lists.example.net/p?token=" + marker
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{Name: "eth4\u202e", Zone: "guest", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: hostile}},
		model.Interface{Name: "et\u2028h5\u202e", Zone: "guest", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/24"}},
		model.Interface{Name: "https://" + marker + "u@lists.example.net/x", Zone: "guest", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"}},
		model.Interface{Name: "wg0", Zone: "lan", Enabled: true, WireGuard: &model.WireGuard{Peers: []model.WireGuardPeer{
			{Name: "lap\u202etop", AllowedIPs: []string{"10.9.0.2/32", hostile}}}}})
	cfg.Services.DHCP.StaticLeases = append(cfg.Services.DHCP.StaticLeases,
		model.StaticLease{MAC: "00:00:5e:00:53:40", IP: "192.0.2.50", Hostname: "pinned-a"},
		model.StaticLease{MAC: "00:00:5e:00:53:41", IP: "198.51.100.50", Hostname: "pinned-b"})
	devs = append(devs,
		Device{Name: "leased-a", Addrs: []netip.Addr{addr("192.168.1.70")}, MAC: "00:00:5e:00:53:42", Iface: "eth9\u202e"},
		Device{Name: "leased-b", Addrs: []netip.Addr{addr("192.168.1.71")}, MAC: "00:00:5e:00:53:43", Iface: "https://" + marker + ".example.net/x"})
	cfg.Schedules = append(cfg.Schedules, model.Schedule{Name: "odd\u202e", Days: []string{"Friday", marker + "day"}, Start: marker + "start", End: "17:00"})
	cfg.Gateways = append(cfg.Gateways, model.Gateway{Name: "wan\u202e2", Interface: "eth0\u202e", Address: hostile})
	cfg.Rules = append(cfg.Rules,
		model.Rule{ID: "typed", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Source:      model.Endpoint{Addresses: []string{"192.0.2.5", hostile}},
			Destination: model.Endpoint{Addresses: []string{hostile, "198.51.100.0/24"}, Alias: "mail\u202e", Ports: []string{"443", marker + "port", "8000-8100"}},
			Schedule:    "mornings\u202e", Gateway: "wan\u202e2"},
		model.Rule{ID: "zoned", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Source: model.Endpoint{Addresses: []string{"fe80::1%eth1"}}},
		model.Rule{ID: "a/b", Enabled: true, Zone: "lan", Action: model.Action("see " + hostile), Protocol: "tcp\u202e", Priority: model.TierHigh,
			Limit:       &model.RateLimit{Rate: 5, Unit: "decade"},
			Source:      model.Endpoint{Peer: "wg0/lap\u202etop"},
			Destination: model.Endpoint{Alias: "x@y", Peer: "wg0/a/b"}})
	cfg.NAT.PortForwards = []model.PortForward{{ID: "fwd", Enabled: true, Zone: "wan", Protocol: "gre", Ports: []string{"8080", marker + "p"}, Target: hostile, TargetPort: marker + "tp"}}
	cfg.NAT.Outbound.Mode = model.OutboundMode(hostile)
	cfg.NAT.Outbound.Rules = []model.OutboundRule{{ID: "out", Enabled: true, Zone: "wan", Source: []string{hostile}, Destination: []string{"203.0.113.0/24", hostile}, Address: hostile}}
	cfg.NAT.OneToOne = []model.OneToOneNAT{{ID: "one", Enabled: true, Zone: "wan", External: hostile, Internal: "192.168.1.11"}}
	text, addrs, truncated := Context(cfg, devs)
	if strings.Contains(strings.ToLower(text), strings.ToLower(marker)) || strings.ContainsAny(text, "\u202e\u2028\u2029") || strings.Contains(text, `\u2028`) {
		t.Fatalf("a typed value or a format character reached the text: %s", text)
	}
	if truncated {
		t.Error("values that do not parse are counted, not cut")
	}
	p := parse(t, text)
	rules := p.Rules[len(p.Rules)-3:]
	typed, zoned, words := rules[0], rules[1], rules[2]
	fwd, out, one := p.PortForwards[0], p.Outbound.Rules[0], p.OneToOne[0]
	device := func(name string) parsedDevice {
		for _, d := range p.Devices {
			if d.Name == name {
				return d
			}
		}
		t.Fatalf("no device %s", name)
		return parsedDevice{}
	}
	checks := []struct {
		name      string
		got, want any
	}{
		{"rule source", typed.Source.Addresses, []string{"192.0.2.5"}},
		{"rule destination", typed.Destination.Addresses, []string{"198.51.100.0/24"}},
		{"rule ports", typed.Destination.Ports, []string{"443", "8000-8100"}},
		{"rule names", []string{typed.Destination.Alias, typed.Schedule, typed.Gateway}, []string{"mail", "mornings", "wan2"}},
		{"rule counts", []int{typed.Unparsed, zoned.Unparsed, words.Unparsed}, []int{3, 1, 6}},
		{"a source that lost its only address is empty and says so", []any{zoned.Source.Addresses, zoned.Unparsed}, []any{[]string(nil), 1}},
		{"keywords", []string{words.Action, words.Protocol, words.Priority, words.Limit.Unit}, []string{"", "", "high", ""}},
		{"names", []string{words.ID, words.Destination.Alias, words.Source.Peer, words.Destination.Peer}, []string{"", "", "wg0/laptop", "wg0/"}},
		{"forward", []any{fwd.Protocol, fwd.Ports, fwd.Target, fwd.TargetPort, fwd.Unparsed}, []any{"", []string{"8080"}, "", "", 4}},
		{"outbound mode", []any{p.Outbound.Mode, p.Outbound.Unparsed}, []any{"", 1}},
		{"outbound", []any{out.Source, out.Destination, out.Address, out.Unparsed}, []any{[]string(nil), []string{"203.0.113.0/24"}, "", 3}},
		{"1:1", []any{one.External, one.Internal, one.Unparsed}, []any{"", "192.168.1.11", 1}},
		{"schedule", []any{p.Schedules[1].Name, p.Schedules[1].Days, p.Schedules[1].Start, p.Schedules[1].End, p.Schedules[1].Unparsed}, []any{"odd", []string{"friday"}, "", "17:00", 2}},
		{"gateway", []any{p.Gateways[1].Name, p.Gateways[1].Interface, p.Gateways[1].Address, p.Gateways[1].Unparsed}, []any{"wan2", "eth0", "", 1}},
		{"peer", []any{p.Peers[0].ID, p.Peers[0].AllowedAddresses, p.Peers[0].Unparsed}, []any{"wg0/laptop", []string{"10.9.0.2/32"}, 1}},
		{"interface", []any{p.Interfaces[3].Name, p.Interfaces[3].Unparsed}, []any{"eth4", 1}},
		{"static device on a named interface", []string{device("pinned-a").Interface, device("pinned-b").Interface}, []string{"eth5", ""}},
		{"static device counts", []int{device("pinned-a").Unparsed, device("pinned-b").Unparsed}, []int{0, 1}},
		{"lease interfaces", []string{device("leased-a").Interface, device("leased-b").Interface}, []string{"eth9", ""}},
		{"lease counts", []int{device("leased-a").Unparsed, device("leased-b").Unparsed}, []int{0, 1}},
		{"every count is on a row", sumUnparsed(t, text), (3 + 1 + 6) + 4 + 1 + 3 + 1 + 2 + 1 + 1 + (1 + 1 + 1) + (1 + 1)},
	}
	for _, c := range checks {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %#v, want %#v", c.name, c.got, c.want)
		}
	}
	if !addrs.Has("198.51.100.0/24") || addrs.Has("192.0.2.9") {
		t.Errorf("addrs = %v", addrStrings(addrs))
	}
}

func TestListHost(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"https://lists.example.net/path/list.txt?key=1#frag", "lists.example.net"},
		{"https://user:pw@lists.example.net/x", "lists.example.net"},
		{"https://token@lists.example.net/x", "lists.example.net"},
		{"http://lists.example.net:8080/x", "lists.example.net"},
		{"HTTPS://Lists.Example.NET./x", "lists.example.net"},
		{"https://lists.example.net", "lists.example.net"},
		{"https://lists.example.net?key=1", "lists.example.net"},
		{"https://%6cists.example.net/x", "a URL"},
		{"http://192.0.2.9/list.txt", "192.0.2.9"},
		{"http://192.0.2.9:81/list.txt", "192.0.2.9"},
		{"http://[2001:db8::1]/list.txt", "2001:db8::1"},
		{"http://[2001:DB8::A]:8080/list.txt", "2001:db8::a"},
		{"https://l\u00fcsts.example.net/x", "l\u00fcsts.example.net"},
		{"https:///x", "a URL"},
		{"http://:8080/x", "a URL"},
		{"https://user@/x", "a URL"},
		{"https://./x", "a URL"},
		{"https://../x", "a URL"},
		{"https://.example.net/x", "a URL"},
		{"https://a..b/x", "a URL"},
		{"https://lists.example.net../x", "a URL"},
		{"file:///x", "a URL"},
		{"file://lists.example.net/x", "a URL"},
		{"ftp://lists.example.net/x", "a URL"},
		{"gopher://lists.example.net/x", "a URL"},
		{"javascript://lists.example.net/%0Aalert(1)", "a URL"},
		{"https://lists.example.net:port/x", "a URL"},
		{"https://lists .example.net/x", "a URL"},
		{"https://lists.example.net/x y", "a URL"},
		{" https://lists.example.net/x", "a URL"},
		{"https://lists.example.net/x\t", "a URL"},
		{"https://lists.example.net/x\u00a0", "a URL"},
		{"https://lists.example.net/\x00", "a URL"},
		{"https://[fe80::1%25secret]/x", "a URL"},
		{"https://host\\@evil.example/x", "a URL"},
		{"https://lists.example.net%00.evil.example/x", "a URL"},
		{"https://" + strings.Repeat("a", 300) + ".example/x", "a URL"},
		{"lists.example.net/x", "a URL"},
		{"//lists.example.net/x", "a URL"},
		{"https:/lists.example.net/x", "a URL"},
		{"x https://lists.example.net/x", "a URL"},
		{"", "a URL"},
	} {
		if got := ListHost(c.in); got != c.want {
			t.Errorf("ListHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestContextReadsAliasEntriesByTheirKind(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Aliases = []model.Alias{
		{Name: "h", Type: model.AliasHosts, Entries: []string{"192.0.2.1", " 192.0.2.0/24 ", "2001:db8::1", "80", "example.com", "fe80::1%eth0", "https://a.example.net/x", "https://a.example.net/y"}},
		{Name: "p", Type: model.AliasPorts, Entries: []string{"80", "8000-8100", " 443 ", "0", "70000", "a-b", "192.0.2.1", "https://p.example.net/q"}},
		{Name: "g", Type: model.AliasGeoIP, Entries: []string{"de", "FR", "deu", "1a", "\u00e9a", "https://g.example.net/x"}},
		{Name: "a", Type: model.AliasASN, Entries: []string{"AS15169", "as64500", "13335", "15169x", "0", "99999999999"}},
		{Name: "u", Type: "mystery", Entries: []string{"192.0.2.1"}},
	}
	text, _, _ := Context(cfg, devs)
	got := parse(t, text).Aliases
	type want struct {
		entries, lists []string
		unparsed       int
	}
	for i, w := range []want{
		{[]string{"192.0.2.1", "192.0.2.0/24", "2001:db8::1"}, []string{"a.example.net"}, 3},
		{[]string{"80", "8000-8100", "443"}, []string{"p.example.net"}, 4},
		{[]string{"de", "fr"}, []string{"g.example.net"}, 3},
		{[]string{"AS15169", "AS64500", "AS13335"}, nil, 3},
		{[]string{}, nil, 2},
	} {
		a := got[i]
		if !reflect.DeepEqual(a.Entries, w.entries) || !reflect.DeepEqual(a.ListsFrom, w.lists) || a.Unparsed != w.unparsed {
			t.Errorf("alias %s = entries %q, from %q, unparsed %d; want %q, %q, %d", a.Name, a.Entries, a.ListsFrom, a.Unparsed, w.entries, w.lists, w.unparsed)
		}
	}
}

func TestContextEmbedsOnlyModelTypesWhoseFieldsArePinned(t *testing.T) {
	pins := map[string][]string{
		"Rule": {"action", "description", "destZone", "destination", "destination.addresses", "destination.alias", "destination.notAddresses",
			"destination.notPorts", "destination.peer", "destination.portAlias", "destination.ports", "destination.self", "enabled", "gateway", "id",
			"limit", "limit.burst", "limit.perSource", "limit.rate", "limit.unit", "log", "priority", "protocol", "schedule", "source",
			"source.addresses", "source.alias", "source.notAddresses", "source.notPorts", "source.peer", "source.portAlias", "source.ports",
			"source.self", "zone"},
		"PortForward":  {"description", "enabled", "id", "ports", "priority", "protocol", "reflection", "target", "targetPort", "zone"},
		"OutboundRule": {"address", "description", "destination", "enabled", "id", "noNat", "source", "zone"},
		"OneToOneNAT":  {"description", "enabled", "external", "id", "internal", "zone"},
		"Schedule":     {"days", "description", "end", "name", "start"},
	}
	embedded := map[string]reflect.Type{}
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for i := range t.NumField() {
			ft := t.Field(i).Type
			for ft.Kind() == reflect.Pointer || ft.Kind() == reflect.Slice || ft.Kind() == reflect.Map {
				ft = ft.Elem()
			}
			if ft.Kind() != reflect.Struct {
				continue
			}
			if ft.PkgPath() == reflect.TypeFor[model.Rule]().PkgPath() {
				embedded[ft.Name()] = ft
			} else {
				walk(ft)
			}
		}
	}
	walk(reflect.TypeFor[ContextView]())
	if len(embedded) != 5 {
		t.Errorf("the context embeds %v; every model type it holds needs its field list pinned here", slices.Sorted(maps.Keys(embedded)))
	}
	for name, typ := range embedded {
		want, ok := pins[name]
		if !ok {
			t.Errorf("model.%s is embedded in the context and its fields are not pinned", name)
			continue
		}
		got := modelFields(typ, "")
		slices.Sort(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("model.%s now has the fields\n%q\nthe context sent\n%q\nDecide whether each new one may leave, then change the pin.", name, got, want)
		}
	}
}

// modelFields lists the JSON names of a struct and, as dotted paths, of the
// structs inside it.
func modelFields(t reflect.Type, prefix string) []string {
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out = append(out, prefix+name)
		ft := f.Type
		for ft.Kind() == reflect.Pointer || ft.Kind() == reflect.Slice {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct {
			out = append(out, modelFields(ft, prefix+name+".")...)
		}
	}
	return out
}

func TestContextHoldsTheNamedParts(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Zones[1].DropSilently = true
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{Name: "wg0", Zone: "lan", Enabled: true, Description: "tunnel", WireGuard: &model.WireGuard{Peers: []model.WireGuardPeer{
			{Name: "laptop", AllowedIPs: []string{"10.9.0.2/32", "10.9.1.0/24"}}, {Name: "phone", AllowedIPs: []string{"10.9.0.3/32"}}}}},
		model.Interface{Name: "eth3", Zone: "guest", VLAN: &model.VLAN{Parent: "eth2", ID: 30}, IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:30::1/64"}})
	cfg.Gateways = append(cfg.Gateways, model.Gateway{Name: "backup", Interface: "eth0", Address: "198.51.100.1", Monitor: "198.51.100.99", Description: "kept off"})
	cfg.GatewayGroups = []model.GatewayGroup{{Name: "both", Members: []model.GatewayMember{{Gateway: "gw_eth0", Tier: 1}, {Gateway: "backup", Tier: 2}}}}
	cfg.NAT.PortForwards = []model.PortForward{{ID: "web", Enabled: true, Zone: "wan", Protocol: model.ProtocolTCP, Ports: []string{"443"}, Target: "192.168.1.10", Description: "web"}}
	cfg.NAT.Outbound = model.OutboundNAT{Mode: model.OutboundHybrid, Rules: []model.OutboundRule{{ID: "o1", Enabled: true, Zone: "wan", Source: []string{"192.168.1.0/24"}, Address: "203.0.113.5"}}}
	cfg.NAT.OneToOne = []model.OneToOneNAT{{ID: "n1", Enabled: true, Zone: "wan", External: "203.0.113.6", Internal: "192.168.1.11"}}
	cfg.Rules = append(cfg.Rules, model.Rule{ID: "src", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
		Source: model.Endpoint{Addresses: []string{"10.8.0.0/16", "192.0.2.200"}}, Destination: model.Endpoint{Peer: "wg0/laptop", Ports: []string{"22"}}})
	text, addrs, _ := Context(cfg, devs)
	p := parse(t, text)
	if !p.Zones[1].DropSilently || p.Zones[0].DropSilently {
		t.Errorf("zones = %+v, want DropSilently on %s only", p.Zones, cfg.Zones[1].Name)
	}
	if p.Management.WebPort == 0 || p.Management.SSHPort != 22 || p.Outbound.Mode != "hybrid" || len(p.Outbound.Rules) != 1 || len(p.OneToOne) != 1 || len(p.PortForwards) != 1 {
		t.Errorf("management %+v, outbound %+v, 1:1 %d, forwards %d", p.Management, p.Outbound, len(p.OneToOne), len(p.PortForwards))
	}
	if !reflect.DeepEqual(p.GatewayGroups[0].Members, []string{"gw_eth0", "backup"}) || p.Gateways[1].Address != "198.51.100.1" {
		t.Errorf("gateways %+v, groups %+v", p.Gateways, p.GatewayGroups)
	}
	if strings.Contains(text, "198.51.100.99") || strings.Contains(text, "kept off") {
		t.Error("a gateway's monitor or description was sent")
	}
	if len(p.Peers) != 2 || p.Peers[0].ID != "wg0/laptop" || !reflect.DeepEqual(p.Peers[0].AllowedAddresses, []string{"10.9.0.2/32", "10.9.1.0/24"}) {
		t.Errorf("peers = %+v", p.Peers)
	}
	types := map[string]string{}
	for _, in := range p.Interfaces {
		types[in.Name] = in.Type
	}
	if types["wg0"] != "wireguard" || types["eth3"] != "vlan" || types["eth1"] != "ethernet" {
		t.Errorf("types = %v", types)
	}
	for _, a := range []string{"192.168.1.1", "192.168.1.0/24", "198.51.100.1", "10.9.0.2", "10.9.1.0/24", "203.0.113.5", "203.0.113.6", "192.168.1.11", "10.8.0.0/16", "192.0.2.200", "2001:db8:30::1", "2001:db8:30::/64"} {
		if !addrs.Has(a) {
			t.Errorf("addrs lacks %s", a)
		}
	}
	if addrs.Has("198.51.100.99") {
		t.Error("a monitor address the view does not hold is in addrs")
	}
}

func TestContextBoundsDescriptionsAndNames(t *testing.T) {
	cfg, devs := fixture(t)
	long := strings.Repeat("d", 300)
	cfg.Zones[0].Description = "zone\u202e\x00desc\nline"
	cfg.Rules[0].Description = long
	cfg.Services.DHCP.StaticLeases[0].Hostname = strings.Repeat("h", 100)
	devs = append(devs, Device{Name: "bad\u200bname\x1b[31m\ufffd" + strings.Repeat("n", 100), Addrs: []netip.Addr{addr("192.168.1.150")}, Iface: "eth1"})
	text, _, _ := Context(cfg, devs)
	p := parse(t, text)
	if got := p.Zones[0].Description; got != "zone desc line" && got != "zonedesc line" {
		t.Errorf("zone description = %q", got)
	}
	if got := p.Rules[0].Description; got != strings.Repeat("d", maxDescription) {
		t.Errorf("a description is %d characters", len(got))
	}
	nas, _ := p.device("192.168.1.10")
	if nas.Name != strings.Repeat("h", maxDeviceName) {
		t.Errorf("a static name is %d characters", len(nas.Name))
	}
	d, _ := p.device("192.168.1.150")
	if !strings.HasPrefix(d.Name, "badname[31m") || len([]rune(d.Name)) != maxDeviceName || strings.ContainsAny(d.Name, "\u200b\x1b") {
		t.Errorf("a lease's name = %q", d.Name)
	}
	if strings.Contains(text, "\\u202e") || strings.Contains(text, "\\u0000") || strings.Contains(text, "\\u001b") {
		t.Error("a control or format character reached the text")
	}
}

func TestContextStaticMappingsAndLeases(t *testing.T) {
	cfg, devs := fixture(t)
	cfg.Interfaces[0].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}
	cfg.Services.DHCP.StaticLeases = append(cfg.Services.DHCP.StaticLeases,
		model.StaticLease{MAC: "00:00:5e:00:53:09", IP: "192.168.1.20", IPv6: "::20", Hostname: "v6box"},
		model.StaticLease{MAC: "00:00:5e:00:53:30", IP: "192.168.1.30"})
	cfg.Services.DNS.HostOverrides = []model.HostOverride{{Hostname: "printer", IP: "192.168.1.40"}}
	devs = append(devs,
		Device{Name: "laptop-x", Addrs: []netip.Addr{addr("192.168.1.30")}, MAC: "00:00:5e:00:53:30", Iface: "eth1"},
		Device{Name: "printer-lease", Addrs: []netip.Addr{addr("192.168.1.40")}, Iface: "eth1"},
		Device{Name: "v4mapped", Addrs: []netip.Addr{addr("::ffff:192.168.1.41")}, Iface: "eth1"})
	text, _, _ := Context(cfg, devs)
	p := parse(t, text)
	if d, ok := p.device("2001:db8:1::20"); !ok || d.Name != "v6box" || !slices.Contains(d.Addresses, "192.168.1.20") {
		t.Errorf("the host part ::20 is not expanded onto the interface's prefix: %+v", d)
	}
	d, ok := p.device("192.168.1.30")
	if !ok || d.Name != "" || d.NamedBy != "" || d.Source != sourceStatic || strings.Contains(text, "laptop-x") {
		t.Errorf("a mapping with no name took a lease's: %+v", d)
	}
	d, _ = p.device("192.168.1.40")
	if d.Source != sourceOverride || !strings.HasPrefix(d.Name, "printer") || d.NamedBy != "admin" || strings.Contains(text, "printer-lease") {
		t.Errorf("an override = %+v", d)
	}
	if d, _ := p.device("192.168.1.41"); d.Source != sourceLease || d.NamedBy != "device" {
		t.Errorf("a v4-mapped lease = %+v", d)
	}
	if d, _ := p.device("192.168.1.1"); d.Name != "" {
		t.Error("the router's own address is a device")
	}
	for _, d := range p.Devices {
		if d.Source == sourceLease && d.NamedBy != "device" && d.Name != "" {
			t.Errorf("a lease's name is the device's own: %+v", d)
		}
		if d.Source != sourceLease && d.Name != "" && d.NamedBy != "admin" {
			t.Errorf("a configured name is the admin's: %+v", d)
		}
	}
	// A lease that has one address a mapping holds and one it does not is the second only.
	nas, _ := p.device("2001:db8:1::99")
	if nas.Name != "nas-lease" || slices.Contains(nas.Addresses, "192.168.1.10") {
		t.Errorf("nas-lease = %+v", nas)
	}
	// Sorted by address, IPv4 first.
	var firsts []netip.Addr
	for _, d := range p.Devices {
		firsts = append(firsts, addr(d.Addresses[0]))
	}
	if !slices.IsSortedFunc(firsts, netip.Addr.Compare) {
		t.Errorf("devices are not sorted by address: %v", firsts)
	}
}

func TestContextIsTheSameWhateverTheLeaseOrder(t *testing.T) {
	cfg, _ := fixture(t)
	devs := manyLeases(1500, "eth1", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	devs = append(devs, manyLeases(40, "eth2", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))...)
	for i := len(devs) - 40; i < len(devs); i++ {
		devs[i].Addrs = []netip.Addr{netip.AddrFrom4([4]byte{10, 30, 0, byte(i)})}
	}
	first, _, cut := Context(cfg, devs)
	if !cut {
		t.Fatal("the leases fit; the test needs a cut")
	}
	rev := slices.Clone(devs)
	slices.Reverse(rev)
	rot := append(slices.Clone(devs[700:]), devs[:700]...)
	for name, order := range map[string][]Device{"reversed": rev, "rotated": rot} {
		if got, _, _ := Context(cfg, order); got != first {
			t.Errorf("%s: the text depends on the order of the lease file", name)
		}
	}
	small, _ := fixture(t)
	_, sd := fixture(t)
	a, _, _ := Context(small, sd)
	slices.Reverse(sd)
	if b, _, _ := Context(small, sd); a != b {
		t.Error("the fixture's text depends on the lease order")
	}
}

// bigDraft has long descriptions, hundreds of rules, static mappings and
// leases, and aliases with many entries.
func bigDraft(t *testing.T) (*model.Config, []Device) {
	t.Helper()
	cfg, devs := fixture(t)
	long := strings.Repeat("a long description ", 20)
	for i := range 300 {
		cfg.Rules = append(cfg.Rules, model.Rule{ID: fmt.Sprintf("r%03d", i), Description: long, Enabled: true, Zone: "lan", Action: model.ActionAccept,
			Protocol: model.ProtocolTCP, Destination: model.Endpoint{Addresses: []string{fmt.Sprintf("203.0.%d.%d", i/200, i%200)}, Ports: []string{"443"}}})
	}
	for i := range 400 {
		cfg.Services.DHCP.StaticLeases = append(cfg.Services.DHCP.StaticLeases, model.StaticLease{
			MAC: fmt.Sprintf("00:00:5e:01:%02x:%02x", i>>8, i&0xff), IP: fmt.Sprintf("192.168.1.%d", 100+i%100), Hostname: fmt.Sprintf("host-%03d", i)})
	}
	for i := range 20 {
		entries := make([]string, 200)
		for j := range entries {
			entries[j] = fmt.Sprintf("198.51.%d.%d", i, j)
		}
		cfg.Aliases = append(cfg.Aliases, model.Alias{Name: fmt.Sprintf("big_%02d", i), Type: model.AliasHosts, Description: long, Entries: entries})
	}
	devs = append(devs, manyLeases(2000, "eth1", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))...)
	return cfg, devs
}

func TestContextOfABigDraftEndsAtTheCapWithItsCounts(t *testing.T) {
	t.Parallel()
	cfg, devs := bigDraft(t)
	text, _, truncated := Context(cfg, devs)
	t.Logf("the big draft is %d bytes", len(text))
	if len(text) > MaxContext || !truncated {
		t.Fatalf("%d bytes, truncated %v", len(text), truncated)
	}
	p := parse(t, text)
	if p.LeftOut["leases"] == 0 {
		t.Errorf("left out = %v", p.LeftOut)
	}
	if got := len(p.leases()) + p.LeftOut["leases"]; got != len(devs) {
		t.Errorf("%d leases shown and %d left out do not make %d", len(p.leases()), p.LeftOut["leases"], len(devs))
	}
	if got := len(p.Rules) + p.LeftOut["rules"]; got != len(cfg.Rules) {
		t.Errorf("%d rules shown and %d left out do not make %d", len(p.Rules), p.LeftOut["rules"], len(cfg.Rules))
	}
}

// cutOrder is the order the trim takes its steps in, each with whether the
// view still shows any of it.
func cutOrder(p parsedContext) []struct {
	name  string
	shown bool
} {
	aliasEntries, descriptions := false, false
	for _, a := range p.Aliases {
		aliasEntries = aliasEntries || len(a.Entries)+len(a.ListsFrom) > 0
		descriptions = descriptions || a.Description != ""
	}
	for _, r := range p.Rules {
		descriptions = descriptions || r.Description != ""
	}
	for _, z := range p.Zones {
		descriptions = descriptions || z.Description != ""
	}
	static := false
	for _, d := range p.Devices {
		static = static || d.Source != sourceLease
	}
	return []struct {
		name  string
		shown bool
	}{
		{"leases", len(p.leases()) > 0},
		{"aliasEntries", aliasEntries},
		{"descriptions", descriptions},
		{"rules", len(p.Rules)+len(p.PortForwards)+len(p.Outbound.Rules)+len(p.OneToOne) > 0},
		{"staticDevices", static},
		{"peers", len(p.Peers) > 0},
		{"aliases", len(p.Aliases)+len(p.Schedules) > 0},
	}
}

func TestContextCutsInTheFixedOrder(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	cuts := map[string]int{}
	t.Run("scenarios", func(t *testing.T) {
		for _, rules := range []int{0, 50, 150, 300, 600, 1200} {
			for _, leases := range []int{0, 200, 1000, 4000} {
				t.Run(fmt.Sprintf("r%d_l%d", rules, leases), func(t *testing.T) {
					t.Parallel()
					cfg, devs := bigDraft(t)
					cfg.Rules = cfg.Rules[:min(rules+3, len(cfg.Rules))]
					for len(cfg.Rules) < rules+3 {
						cfg.Rules = append(cfg.Rules, model.Rule{ID: fmt.Sprintf("x%d", len(cfg.Rules)), Description: strings.Repeat("e", 150), Enabled: true, Zone: "lan", Action: model.ActionDrop, Protocol: model.ProtocolAny})
					}
					devs = devs[:6]
					devs = append(devs, manyLeases(leases, "eth1", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))...)
					text, _, _ := Context(cfg, devs)
					if len(text) > MaxContext {
						return
					}
					p := parse(t, text)
					mu.Lock()
					for k := range p.LeftOut {
						cuts[k]++
					}
					mu.Unlock()
					steps := cutOrder(p)
					for i, s := range steps {
						if p.LeftOut[s.name] == 0 {
							continue
						}
						for _, earlier := range steps[:i] {
							if earlier.shown {
								t.Errorf("%d rules, %d leases: %s was cut while %s is still shown (left out %v)", rules, leases, s.name, earlier.name, p.LeftOut)
							}
						}
					}
				})
			}
		}
	})
	if !t.Failed() {
		for _, step := range []string{"leases", "aliasEntries", "descriptions", "rules", "staticDevices"} {
			if cuts[step] == 0 {
				t.Errorf("no scenario cut %s: the check says nothing about it (%v)", step, cuts)
			}
		}
	}
}

func TestContextCutsPeersThenAliasesAndSchedules(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	cuts := map[string]int{}
	t.Run("scenarios", func(t *testing.T) {
		for _, peers := range []int{0, 100, 300, 700} {
			for _, aliases := range []int{0, 300, 1200, 2500} {
				t.Run(fmt.Sprintf("p%d_a%d", peers, aliases), func(t *testing.T) {
					t.Parallel()
					cfg, devs := fixture(t)
					wg := model.Interface{Name: "wg0", Zone: "lan", Enabled: true, WireGuard: &model.WireGuard{}}
					for i := range peers {
						allowed := make([]string, 6)
						for j := range allowed {
							allowed[j] = fmt.Sprintf("10.%d.%d.%d/32", 100+i/250, i%250, j+1)
						}
						wg.WireGuard.Peers = append(wg.WireGuard.Peers, model.WireGuardPeer{Name: fmt.Sprintf("peer%04d", i), AllowedIPs: allowed})
					}
					cfg.Interfaces = append(cfg.Interfaces, wg)
					for i := range aliases {
						cfg.Aliases = append(cfg.Aliases, model.Alias{Name: fmt.Sprintf("a%04d", i), Type: model.AliasHosts})
						if i%4 == 0 {
							cfg.Schedules = append(cfg.Schedules, model.Schedule{Name: fmt.Sprintf("s%04d", i), Start: "08:00", End: "09:00"})
						}
					}
					text, _, truncated := Context(cfg, devs)
					if len(text) > MaxContext {
						t.Fatalf("%d peers, %d aliases: %d bytes, over the cap", peers, aliases, len(text))
					}
					p := parse(t, text)
					if want := len(p.LeftOut) > 0; truncated != want {
						t.Errorf("%d peers, %d aliases: truncated = %v, left out %v", peers, aliases, truncated, p.LeftOut)
					}
					mu.Lock()
					for k := range p.LeftOut {
						cuts[k]++
					}
					mu.Unlock()
					steps := cutOrder(p)
					for i, s := range steps {
						if p.LeftOut[s.name] == 0 {
							continue
						}
						for _, earlier := range steps[:i] {
							if earlier.shown {
								t.Errorf("%d peers, %d aliases: %s was cut while %s is still shown (left out %v)", peers, aliases, s.name, earlier.name, p.LeftOut)
							}
						}
					}
					if p.LeftOut["aliases"] > 0 {
						mu.Lock()
						cuts["aliases after every peer"]++
						mu.Unlock()
						if p.LeftOut["peers"] != peers || len(p.Peers) != 0 {
							t.Errorf("%d peers, %d aliases: aliases were cut with peers left: %v, %d shown", peers, aliases, p.LeftOut, len(p.Peers))
						}
						if p.LeftOut["schedules"] == 0 {
							t.Errorf("%d peers, %d aliases: schedules were not cut with the aliases: %v", peers, aliases, p.LeftOut)
						}
					}
					if p.LeftOut["peers"] > 0 && p.LeftOut["peers"] < peers {
						mu.Lock()
						cuts["some peers"]++
						mu.Unlock()
						if len(p.Aliases) != len(cfg.Aliases) || len(p.Schedules) != len(cfg.Schedules) {
							t.Errorf("%d peers, %d aliases: peers were cut, yet %d aliases and %d schedules are shown", peers, aliases, len(p.Aliases), len(p.Schedules))
						}
					}
				})
			}
		}
	})
	for _, step := range []string{"peers", "aliases", "schedules", "some peers", "aliases after every peer"} {
		if cuts[step] == 0 {
			t.Errorf("no scenario cut %s: the check says nothing about it (%v)", step, cuts)
		}
	}
}

func TestContextCutsOnlyLeasesWhenOnlyTheyAreTooMany(t *testing.T) {
	t.Parallel()
	cfg, _ := fixture(t)
	text, _, truncated := Context(cfg, manyLeases(1000, "eth1", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)))
	p := parse(t, text)
	if !truncated || len(text) > MaxContext || len(p.LeftOut) != 1 || p.LeftOut["leases"] == 0 {
		t.Errorf("%d bytes, truncated %v, left out %v", len(text), truncated, p.LeftOut)
	}
	if len(p.Rules) != len(cfg.Rules) || p.Aliases[0].Entries == nil {
		t.Error("something was cut that was not needed")
	}
}

func TestContextFloodOnOneInterfaceLeavesTheOthers(t *testing.T) {
	t.Parallel()
	cfg, _ := fixture(t)
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	flood := manyLeases(3000, "eth2", base.Add(time.Hour))
	var locals []Device
	for i := range 20 {
		locals = append(locals, Device{Name: fmt.Sprintf("real-%02d", i), Addrs: []netip.Addr{netip.AddrFrom4([4]byte{192, 168, 1, byte(100 + i)})}, Iface: "eth1", Seen: base})
	}
	text, _, truncated := Context(cfg, append(locals, flood...))
	p := parse(t, text)
	if !truncated || len(text) > MaxContext {
		t.Fatalf("%d bytes, truncated %v", len(text), truncated)
	}
	kept := map[string]int{}
	for _, d := range p.leases() {
		kept[d.Interface]++
	}
	if kept["eth1"] != 20 || kept["eth2"] == 0 || kept["eth2"] >= 3000 {
		t.Errorf("leases kept by interface = %v: the flood should cost its own network, not the other", kept)
	}
}

func TestContextKeepsLongestTheLeasesAnAddressFieldNames(t *testing.T) {
	t.Parallel()
	cfg, _ := fixture(t)
	devs := manyLeases(3000, "eth1", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	oldest := devs[0].Addrs[0].String()
	cfg.Rules = append(cfg.Rules, model.Rule{ID: "names-it", Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
		Destination: model.Endpoint{Addresses: []string{oldest}, Ports: []string{"22"}}})
	text, addrs, _ := Context(cfg, devs)
	p := parse(t, text)
	if d, ok := p.device(oldest); !ok || d.Source != sourceLease {
		t.Errorf("the lease a rule names was cut with the rest (%d kept)", len(p.leases()))
	}
	if len(p.leases()) >= 3000 || !addrs.Has(oldest) {
		t.Errorf("%d leases kept, addrs hold the named one: %v", len(p.leases()), addrs.Has(oldest))
	}
	// Named leases outlast the rest, but they go too when they alone are over.
	for i := range 3000 {
		cfg.Rules = append(cfg.Rules, model.Rule{ID: fmt.Sprintf("n%d", i), Enabled: true, Zone: "lan", Action: model.ActionAccept, Protocol: model.ProtocolTCP,
			Destination: model.Endpoint{Addresses: []string{devs[i].Addrs[0].String()}}})
	}
	text, _, _ = Context(cfg, devs)
	if len(text) > MaxContext {
		t.Errorf("%d bytes", len(text))
	}
}

func TestContextThatIsStillOverAfterEveryCutIsSentTruncated(t *testing.T) {
	t.Parallel()
	cfg, devs := fixture(t)
	for i := range 800 {
		cfg.Zones = append(cfg.Zones, model.Zone{Name: fmt.Sprintf("zone_%04d_%s", i, strings.Repeat("z", 40))})
	}
	text, _, truncated := Context(cfg, devs)
	if len(text) <= MaxContext || !truncated {
		t.Errorf("%d bytes, truncated %v", len(text), truncated)
	}
	parse(t, text)
}

func TestContextFitsAndIsNotCutWhenSmall(t *testing.T) {
	cfg, devs := fixture(t)
	text, _, truncated := Context(cfg, devs)
	if truncated || strings.Contains(text, "left out") {
		t.Errorf("a context that fits was cut: %v", truncated)
	}
}

// ListHost gives a host that is plain text taken from the entry, whatever the
// entry is, or the words "a URL".
func FuzzListHost(f *testing.F) {
	for _, s := range []string{"https://u:p@lists.example.net:80/a?b=c#d", "http://[2001:db8::1]/x", "https:///x", "//h/x", "https://h%00/", "HTTPS://H./", "http://a@b@c/", "https://h;x/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, entry string) {
		got := ListHost(entry)
		if got == "a URL" {
			return
		}
		if len(got) > maxHostName || strings.ContainsAny(got, "/?#@%\\ \t\r\n;=&") || !strings.Contains(strings.ToLower(entry), got) {
			t.Fatalf("ListHost(%q) = %q", entry, got)
		}
	})
}

func FuzzQuestionAddrs(f *testing.F) {
	for _, s := range []string{"[2001:db8::1]:443 (192.0.2.5)", "::ffff:1.2.3.4/120 fe80::1%x", "", "...", "[[[::1]]]:1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, q string) {
		for p := range questionAddrs(q) {
			if p != canonPrefix(p) {
				t.Fatalf("%v is not canonical", p)
			}
		}
	})
}

// Alias entries go before descriptions: when cutting the entries is enough,
// every description is still there.
func TestContextCutsAliasEntriesBeforeDescriptions(t *testing.T) {
	t.Parallel()
	cfg, devs := fixture(t)
	for i := range 40 {
		entries := make([]string, 100)
		for j := range entries {
			entries[j] = fmt.Sprintf("198.51.%d.%d", i, j)
		}
		cfg.Aliases = append(cfg.Aliases, model.Alias{Name: fmt.Sprintf("many_%02d", i), Type: model.AliasHosts, Entries: entries})
	}
	for i := range 50 {
		cfg.Rules = append(cfg.Rules, model.Rule{ID: fmt.Sprintf("d%02d", i), Description: strings.Repeat("d", 190), Enabled: true, Zone: "lan",
			Action: model.ActionAccept, Protocol: model.ProtocolTCP})
	}
	text, _, truncated := Context(cfg, devs)
	p := parse(t, text)
	if !truncated || len(text) > MaxContext || p.LeftOut["aliasEntries"] == 0 || p.LeftOut["descriptions"] != 0 || p.LeftOut["rules"] != 0 {
		t.Errorf("%d bytes, truncated %v, left out %v", len(text), truncated, p.LeftOut)
	}
}

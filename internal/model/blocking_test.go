package model

import (
	"strings"
	"testing"
)

func TestNeverBlockedCoversTheExpandedNames(t *testing.T) {
	c := &Config{}
	c.System.Hostname = "gateway"
	c.Services.DNS.Domain = "lan"
	c.Services.DNS.HostOverrides = []HostOverride{
		{Hostname: "printer", IP: "192.168.1.5", Aliases: []string{"print"}},
		{Hostname: "potato", Domain: "test", IP: "192.168.1.6"},
	}
	c.Services.DHCP.StaticLeases = []StaticLease{{MAC: "aa:bb:cc:dd:ee:01", Hostname: "nas"}}

	got := map[string]bool{}
	for _, n := range c.NeverBlocked() {
		got[n] = true
	}
	// dnsmasq is told expand-hosts, so both forms answer and both matter.
	for _, want := range []string{"lan", "gateway", "gateway.lan", "printer", "printer.lan", "print", "print.lan", "nas", "nas.lan", "potato.test"} {
		if !got[want] {
			t.Errorf("%q is not protected; have %v", want, c.NeverBlocked())
		}
	}
	// A name in another domain answers in full only; neither the bare
	// label nor the local domain on the end is ever asked for.
	for _, unwanted := range []string{"potato", "potato.test.lan"} {
		if got[unwanted] {
			t.Errorf("%q is protected but never answered; have %v", unwanted, c.NeverBlocked())
		}
	}
}

func TestDenyingAParentOfOurOwnNameIsRefused(t *testing.T) {
	c := starterForBlocking()
	c.Blocking.Deny = []string{"lan"}
	if err := c.Validate(); err == nil {
		t.Fatal("denying the local domain was accepted")
	}
	// A name that merely looks similar is fine.
	c.Blocking.Deny = []string{"notlan"}
	if err := c.Validate(); err != nil {
		t.Fatalf("an unrelated name was refused: %v", err)
	}
}

func TestDenyingADelegatedDomainIsRefused(t *testing.T) {
	c := starterForBlocking()
	c.Services.DNS.DomainOverrides = []DomainOverride{{Domain: "ts.net", Servers: []string{"100.100.100.100"}}}
	c.Blocking.Deny = []string{"net"}
	err := c.Validate()
	if err == nil {
		t.Fatal("denying a parent of a delegated domain was accepted")
	}
	if !strings.Contains(err.Error(), "undo the delegation") {
		t.Errorf("unhelpful error: %v", err)
	}
	// A name inside the delegation is not a contradiction in itself; the
	// render drops it because the whole subtree belongs to another resolver.
	c.Blocking.Deny = []string{"ads.example.com"}
	if err := c.Validate(); err != nil {
		t.Fatalf("an unrelated name was refused: %v", err)
	}
}

// A service name like _dns.resolver.arpa is how a client finds an encrypted
// resolver on its own, and the lists carry names like it already.
func TestExceptionsTakeServiceNames(t *testing.T) {
	c := starterForBlocking()
	c.Blocking.Deny = []string{"_dns.resolver.arpa", "_dmarc.example.com."}
	c.Blocking.Allow = []string{"_ldap._tcp.example.org"}
	if err := c.Validate(); err != nil {
		t.Fatalf("service names were refused: %v", err)
	}
	c.Blocking.Allow = nil
	for _, bad := range []string{"bad name.example", "-ads.example.com", "ads..example.com", "_ads-.example.com"} {
		c.Blocking.Deny = []string{bad}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "is not a domain name") {
			t.Errorf("deny %q: %v", bad, err)
		}
	}
}

func TestBlockingNeedsTheDNSServer(t *testing.T) {
	c := starterForBlocking()
	c.Services.DNS.Enabled = false
	err := c.Validate()
	if err == nil {
		t.Fatal("blocking with the DNS server off was accepted")
	}
	if !strings.Contains(err.Error(), "dnsmasq is what refuses the names") {
		t.Errorf("unhelpful error: %v", err)
	}
}

// The redirect sends every client's DNS to this router, so this router had
// better be answering.
func TestRedirectNeedsTheDNSServer(t *testing.T) {
	c := starterForBlocking()
	c.Blocking.Enabled = false
	c.Blocking.Enforce.RedirectDNS = true
	if err := c.Validate(); err != nil {
		t.Fatalf("the redirect was refused with the DNS server on: %v", err)
	}
	c.Services.DNS.Enabled = false
	err := c.Validate()
	if err == nil {
		t.Fatal("the redirect with the DNS server off was accepted")
	}
	if !strings.Contains(err.Error(), "every client would lose DNS") {
		t.Errorf("unhelpful error: %v", err)
	}
	// The drops need no resolver here, so they are fine on their own.
	c.Blocking.Enforce.RedirectDNS = false
	c.Blocking.Enforce.BlockDoT = true
	if err := c.Validate(); err != nil {
		t.Fatalf("dropping DoT with the DNS server off was refused: %v", err)
	}
}

// Both exceptions name an alias of addresses, and one alias may be both: a
// machine left to resolve for itself and the resolver it asks.
func TestEnforcementExceptionsNameAddressAliases(t *testing.T) {
	c := starterForBlocking()
	c.Aliases = []Alias{
		{Name: "resolver_allowed", Type: AliasHosts, Entries: []string{"192.168.1.9", "203.0.113.53"}},
		{Name: "web_ports", Type: AliasPorts, Entries: []string{"443"}},
	}
	for _, tc := range []struct {
		enforce DNSEnforce
		want    string
	}{
		{DNSEnforce{ExemptClients: "missing"}, `blocking.enforce.exemptClients: unknown alias "missing"`},
		{DNSEnforce{ExemptDestinations: "missing"}, `blocking.enforce.exemptDestinations: unknown alias "missing"`},
		{DNSEnforce{ExemptClients: "web_ports"}, `blocking.enforce.exemptClients: alias "web_ports" holds ports, not addresses`},
		{DNSEnforce{ExemptDestinations: "web_ports"}, `blocking.enforce.exemptDestinations: alias "web_ports" holds ports, not addresses`},
	} {
		c.Blocking.Enforce = tc.enforce
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want %s", tc.enforce, err, tc.want)
		}
	}
	c.Blocking.Enforce = DNSEnforce{ExemptClients: "resolver_allowed", ExemptDestinations: "resolver_allowed"}
	if err := c.Validate(); err != nil {
		t.Errorf("the same alias in both was refused: %v", err)
	}
}

// Enforcement names zones behind the router, each once.
func TestEnforcementZonesAreInternalOnes(t *testing.T) {
	c := starterForBlocking()
	c.Zones = append(c.Zones, Zone{Name: "guest"})
	for _, tc := range []struct {
		zones []string
		want  string
	}{
		{[]string{"lan", "missing"}, `blocking.enforce.zones[1]: unknown zone "missing"`},
		{[]string{"wan"}, `blocking.enforce.zones[0]: zone "wan" is external; DNS enforcement is for the zones behind this router`},
		{[]string{"lan", "guest", "lan"}, `blocking.enforce.zones[2]: duplicate zone "lan"`},
	} {
		c.Blocking.Enforce.Zones = tc.zones
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %s", tc.zones, err, tc.want)
		}
	}
	c.Blocking.Enforce.Zones = []string{"guest", "lan"}
	if err := c.Validate(); err != nil {
		t.Errorf("two internal zones were refused: %v", err)
	}
}

// starterForBlocking is the first configuration `ostiole init` writes, with
// the DNS server on and blocking turned on over it.
func starterForBlocking() *Config {
	c := Starter(StarterOptions{Hostname: "gateway"})
	c.Services.DNS.Enabled = true
	c.Services.DNS.Domain = "lan"
	c.Services.DNS.Upstreams = []string{"1.1.1.1"}
	c.Blocking = Blocking{
		Enabled: true,
		Lists:   []BlockList{{Name: "ads", Enabled: true, URL: "https://example.test/hosts"}},
	}
	return c
}

// The UI picks countries from a list now, so this is the only thing standing
// between a hand-written configuration and a GeoIP alias that fetches 404s.
func TestCountryAliasRefusesWhatIsNotACode(t *testing.T) {
	c := starterForBlocking()
	c.Aliases = []Alias{{Name: "countries", Type: AliasGeoIP, Entries: []string{"de", "not-a-country"}}}
	err := c.Validate()
	if err == nil {
		t.Fatal("a GeoIP alias with junk in it was accepted")
	}
	if !strings.Contains(err.Error(), "two-letter country code") {
		t.Errorf("unhelpful error: %v", err)
	}

	c.Aliases[0].Entries = []string{"de", "FR"}
	if err := c.Validate(); err != nil {
		t.Errorf("real country codes were refused: %v", err)
	}

	c.Aliases[0].Entries = nil
	if err := c.Validate(); err == nil {
		t.Error("a country alias with no countries was accepted")
	}
}

func TestAIServicesAreKnownOnce(t *testing.T) {
	c := starterForBlocking()
	ai := func(ids ...string) {
		c.Blocking.Lists = []BlockList{{Name: "ai", Enabled: true, AIServices: ids}}
	}
	ai("chatgpt", "anthropic_api")
	if err := c.Validate(); err != nil {
		t.Fatalf("known services were refused: %v", err)
	}
	for _, bad := range [][]string{{"chatgpt", "chatgpt"}, {"clippy"}, {"ChatGPT"}} {
		ai(bad...)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "blocking.lists[0].aiServices") {
			t.Errorf("%v: %v", bad, err)
		}
	}
	// Two lists may share a service, as two published lists share names.
	c.Blocking.Lists = []BlockList{{Name: "a", AIServices: []string{"poe"}}, {Name: "b", AIServices: []string{"poe"}}}
	if err := c.Validate(); err != nil {
		t.Errorf("two lists sharing a service: %v", err)
	}
	for _, l := range []BlockList{
		{Name: "ai", AIServices: []string{"poe"}, URL: "https://lists.example.com/ai.txt"},
		{Name: "ai", AIServices: []string{"poe"}, Format: FormatDomains},
		{Name: "ai", AIServices: []string{"poe"}, RefreshHours: 6},
	} {
		c.Blocking.Lists = []BlockList{l}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "comes with the release") {
			t.Errorf("%+v: %v", l, err)
		}
	}
	c.Services.DNS.DomainOverrides = []DomainOverride{{Domain: "corp.claude.ai", Servers: []string{"192.0.2.53"}}}
	ai("claude")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "undo the delegation") {
		t.Errorf("blocking a service over a domain override: %v", err)
	}
	c.Services.DNS.DomainOverrides = nil
	c.Services.DNS.HostOverrides = []HostOverride{{Hostname: "chat", Domain: "mistral.ai", IP: "192.0.2.10"}}
	ai("le_chat")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "take the UI away") {
		t.Errorf("blocking a service over a name this router answers for: %v", err)
	}
}

// Every service has a unique ID that config keys can hold, a known kind
// and valid names, and no name is in two services: a name in two would
// keep blocking after one of them is unticked.
func TestAIServiceTable(t *testing.T) {
	ids := map[string]bool{}
	owner := map[string]string{}
	for _, s := range AIServices() {
		if !nameRe.MatchString(s.ID) || ids[s.ID] {
			t.Errorf("ID %q is a duplicate or not a valid name", s.ID)
		}
		ids[s.ID] = true
		if s.Kind != AIKindAssistant && s.Kind != AIKindDeveloper {
			t.Errorf("%s: kind %q", s.ID, s.Kind)
		}
		if s.Name == "" || len(s.Domains) == 0 {
			t.Errorf("%s: no name or no domains", s.ID)
		}
		for _, d := range s.Domains {
			if len(d) > 253 || !blockNameRe.MatchString(d) || strings.ToLower(d) != d {
				t.Errorf("%s: %q is not a name", s.ID, d)
			}
			for other, o := range owner {
				if CoversName(other, d) || CoversName(d, other) {
					t.Errorf("%s's %q overlaps %s's %q", s.ID, d, o, other)
				}
			}
			owner[d] = s.ID
		}
	}
	if _, ok := AIServiceByID("chatgpt"); !ok {
		t.Error("chatgpt is not found by its ID")
	}
}

// A shipped ID stays in the table. A saved list naming one the table lost
// is refused at every save until the operator unticks it, so retiring a
// service takes a migration step that strips its ID, not a deletion here.
func TestAIServiceIDsStay(t *testing.T) {
	for _, id := range []string{
		"chatgpt", "claude", "gemini", "copilot", "meta_ai", "grok", "perplexity", "deepseek",
		"le_chat", "qwen", "kimi", "character_ai", "poe", "midjourney",
		"openai_api", "anthropic_api", "gemini_api", "mistral_api", "deepseek_api", "xai_api",
		"openrouter", "github_copilot", "cursor",
	} {
		if _, ok := AIServiceByID(id); !ok {
			t.Errorf("%s is gone from the table", id)
		}
	}
}

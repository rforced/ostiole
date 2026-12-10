package pseudo

import (
	"strings"
	"testing"

	"ostiole/internal/model"
)

// secretConfig is the fixture with a value in every kind of secret field. With
// keys false the long random values are left empty: keys, key ids, tokens and
// HMACs.
func secretConfig(keys bool) (*model.Config, []Device) {
	cfg, devs := fixture()
	devs = devs[:40]
	key := func(v string) string {
		if keys {
			return v
		}
		return ""
	}
	for i := range cfg.Interfaces {
		in := &cfg.Interfaces[i]
		if in.WireGuard != nil && keys {
			in.WireGuard.PrivateKey = "kGoUpWe+AnTheDoBeMeUsOn1234567890AbCdEfGh0="
			in.WireGuard.PublicKey = "xSoNoIfGoMyHiOx+Ab1234567890QrStUvWxYzAbCd="
			in.WireGuard.Peers[0].PresharedKey = "pUpGoWeSoAm1234567890+AbCdEfGhIjKlMnOpQr0="
		}
		if in.Wireless != nil {
			in.Wireless.Passphrase = "OrchardLantern77"
		}
	}
	cfg.Notifications.Email.Password = "HazelCobble"
	cfg.Notifications.Webhook = model.NotifyWebhook{URL: "https://hooks.wrenfield.example/services/T000/velvetparrot", Token: key("BrassKettle")}
	cfg.Backup.Remote.Secret, cfg.Backup.Remote.Passphrase, cfg.Backup.Remote.KeyID = key("TinRoof"), "AmberMoss", key("KEYIDQUAIL")
	cfg.Backup.Remote.Region = "ap-southeast-2"
	cfg.System.MaxMindLicenceKey = key("MossyGate42")
	cfg.ACME.Accounts = append(cfg.ACME.Accounts, model.ACMEAccount{ID: "le", Directory: "https://acme.example.net/dir",
		PrivateKey: key("GoMeUpSoDo"), EABKeyID: key("KidFern"), EABHMAC: key("SoapStone")})
	cfg.Crons = append(cfg.Crons, model.Cron{ID: "bk", Kind: model.CronBackup, Schedule: "0 3 * * *", Passphrase: "CedarWhistle"})
	cfg.Aliases = append(cfg.Aliases, model.Alias{Name: "private_list", Type: model.AliasHosts,
		Entries: []string{"https://pebble:Flint@lists.example.org/x.txt?token=Juniper"}})
	cfg.Blocking.Lists = append(cfg.Blocking.Lists, model.BlockList{Name: "betting",
		URL: "https://raw.example.org/hosts/master/alternates/gambling-only/hosts"})
	cfg.DNSProviders = append(cfg.DNSProviders,
		model.DNSProvider{ID: "cf", Kind: "cloudflare", Settings: map[string]string{"token": key("PlumTartan"), "zoneToken": key("OakLedger")}},
		model.DNSProvider{ID: "ns", Kind: "rfc2136", Settings: map[string]string{"nameserver": "ns1.example.net:53", "tsigKey": "box",
			"tsigSecret": key("ReedHarbor"), "tsigAlgorithm": "hmac-sha256."}},
		model.DNSProvider{ID: "r53", Kind: "route53", Settings: map[string]string{"accessKeyId": key("AKIASLATEFOX"),
			"secretAccessKey": key("CopperVane"), "region": "us-east-1"}},
		model.DNSProvider{ID: "odd", Kind: "acmedns", Settings: map[string]string{"user": "tamsin", "apiKey": key("LinnetMarsh"),
			"subdomain": "wick", "ttl": "300", "proxied": "true", "Region": "eu-central-2"}},
	)
	return cfg, devs
}

func TestSecretsAreNotPrivate(t *testing.T) {
	cfg, devs := secretConfig(true)
	m := Build(cfg, devs)
	without := Build(secretConfig(false))
	for w := range m.private {
		if !without.private[w] {
			t.Errorf("%q is private only through a key", w)
		}
	}
	for _, w := range []string{"go", "up", "we", "do", "be", "me", "us", "on", "so", "if", "my", "hi", "am", "brass", "kettle",
		"tin", "roof", "quail", "mossy", "gate", "kid", "fern", "soap", "stone", "plum", "tartan", "oak", "ledger", "reed", "harbor",
		"copper", "vane", "slate", "linnet", "marsh", "flint", "juniper", "velvetparrot", "velvet", "parrot", "services", "master",
		"alternates", "gambling", "hosts", "txt", "300", "true", "keyidquail", "us", "east", "eu", "central", "ap", "southeast"} {
		if m.private[w] {
			t.Errorf("%q is private", w)
		}
	}
	for _, w := range []string{"orchard", "lantern", "hazel", "cobble", "amber", "moss", "cedar", "whistle", "pebble", "wrenfield",
		"tamsin", "wick", "box"} {
		if !m.private[w] {
			t.Errorf("%q is not private", w)
		}
	}
	if out, words := withheld(t, m, "let the kids go up to bed if we do"); len(words) > 0 {
		t.Errorf("a key withholds ordinary words: %q", out)
	}
	for _, q := range []string{"allow hooks.wrenfield.example", "allow wrenfield.example"} {
		if out := ask(t, Build(cfg, devs), q); !strings.HasPrefix(out, "allow DOMAIN_") {
			t.Errorf("%q -> %q, want the webhook's host as an own domain", q, out)
		}
	}
}

func TestDottedNamesKeepTheTopLevel(t *testing.T) {
	m := leaseMap("macbook.example.com", "printer.home.arpa", "tv.example.co.uk")
	m.AddPrivate("dana@example.com", "backup.example.net")
	for _, w := range []string{"com", "net", "co", "uk"} {
		if m.private[w] {
			t.Errorf("%q is private", w)
		}
	}
	for _, d := range []string{"github.com", "bbc.co.uk", "debian.net"} {
		if out := ask(t, m, "allow "+d); out != "allow "+d {
			t.Errorf("%q -> %q", d, out)
		}
	}
	if !m.private["dana"] {
		t.Error("dana is not private")
	}
}

func TestBareContractionsArePrivate(t *testing.T) {
	for _, n := range []string{"Well", "Were", "Ive", "Lets", "Hes", "Wed", "Ill"} {
		w := strings.ToLower(n)
		m := leaseMap(n, "Don")
		if !m.private[w] {
			t.Errorf("a lease %s does not make %q private", n, w)
		}
		if out := ask(t, leaseMap(n), "block "+w+" now"); strings.Contains(out, w) {
			t.Errorf("a lease %s: %q", n, out)
		}
	}
	for _, q := range []string{"we were told", "it was well", "youre right", "lets go", "dont allow it", "it doesnt work",
		"they didnt", "isnt it", "i cant", "it wont"} {
		for _, m := range []*Map{Build(starterConfig(), nil), leaseMap("Don")} {
			if out, words := withheld(t, m, q); out != q || len(words) > 0 {
				t.Errorf("%q -> %q", q, out)
			}
		}
	}
}

func TestPrivateStems(t *testing.T) {
	for lease, words := range map[string][]string{
		"gardening":   {"garden", "gardens"},
		"policies":    {"policy"},
		"foxes":       {"fox"},
		"Sam":         {"Sam-Sung", "sam-sung", "Sam'Sung"},
		"xn--rle-kna": {"role", "rôle", "roles"},
	} {
		for _, w := range words {
			if out := ask(t, leaseMap(lease), "block "+w+" now"); strings.Contains(strings.ToLower(out), strings.ToLower(w)) {
				t.Errorf("a lease %s: %q -> %q", lease, w, out)
			}
		}
	}
	if m := leaseMap("Sam"); !m.privateIn("Sam-Sung", cut("Sam-Sung")) {
		t.Error("Sam-Sung is not private with a lease Sam")
	}
	if m := leaseMap("Bed", "Seed", "Garden-Shed"); m.private["be"] || m.private["see"] || m.private["she"] {
		t.Error("a short stem of a verb form is private")
	}
	if out := ask(t, leaseMap("Bed"), "block it to be safe"); out != "block it to be safe" {
		t.Errorf("a lease Bed: %q", out)
	}
	if out := ask(t, leaseMap("Booked"), "block the book"); out != "block the book" {
		t.Errorf("a product word is private: %q", out)
	}
}

func TestCountriesThatAreNames(t *testing.T) {
	for _, w := range []string{"mariana", "dominica", "rico", "cook", "holland", "kenya", "india", "asia", "israel"} {
		if safeWord(w) {
			t.Errorf("%q is a safe word", w)
		}
	}
	for _, w := range []string{"russia", "china", "america", "heard"} {
		if !safeWord(w) {
			t.Errorf("%q is not a safe word", w)
		}
	}
}

func TestEnclosingMarks(t *testing.T) {
	for _, q := range []string{"block port⃝ now", "block portः now"} {
		if out, words := withheld(t, Build(starterConfig(), nil), q); len(words) != 1 || strings.Contains(out, "port") {
			t.Errorf("%q -> %q %v", q, out, words)
		}
	}
	if out, words := withheld(t, Build(starterConfig(), nil), "block p\u00f3rt now"); len(words) > 0 {
		t.Errorf("an accent is withheld: %q", out)
	}
}

func TestCapitalSuffixAfterALowerName(t *testing.T) {
	m := leaseMap("lan")
	for _, d := range []string{"jeremy.Co", "ann.De", "jeremy.COM"} {
		if m.keepDomain(d) {
			t.Errorf("%q is kept", d)
		}
	}
	for _, d := range []string{"Example.ORG", "EXAMPLE.COM", "netflix.com", "Netflix.com", "www.Example.com"} {
		if !m.keepDomain(d) {
			t.Errorf("%q is not kept", d)
		}
	}
}

func TestShortPrivateWordsInDomains(t *testing.T) {
	m := leaseMap("bob", "jo2")
	for _, d := range []string{"bobsmith.com", "jobsite.com", "bobs-burgers.com", "smith-bob.org", "anna-bob.de"} {
		if m.keepDomain(d) {
			t.Errorf("%q is kept", d)
		}
		if out := ask(t, leaseMap("bob", "jo2"), "block "+d+" now"); strings.Contains(out, "bob") {
			t.Errorf("%q -> %q", d, out)
		}
	}
	for _, d := range []string{"netflix.com", "smithbob.org"} {
		if !m.keepDomain(d) {
			t.Errorf("%q is not kept", d)
		}
	}
	m = leaseMap("garden-box", "guest-out")
	m.AddPrivate("ed", "al", "ou", "be", "co", "de", "ec", "br", "smithfield")
	for _, d := range []string{"reddit.com", "wikipedia.org", "linkedin.com", "paypal.com", "youtube.com", "dropbox.com",
		"github.com", "netflix.com", "edge.com", "mit.edu", "example.co.uk", "jetbrains.com", "videolan.org", "tech.de", "spiegel.de",
		"example.tech", "9gag.com"} {
		if !m.keepDomain(d) {
			t.Errorf("%q is not kept", d)
		}
	}
	for _, d := range []string{"ecosia.org", "outlook.com", "smithfields.com", "my-smithfield.net", "debian.org",
		"brave.com.br", "coursera.org", "a1b2.example.com", "1.2.example.com", "x1.y2.example.com"} {
		if m.keepDomain(d) {
			t.Errorf("%q is kept", d)
		}
	}
}

func TestSafeLabelsKeepTheirDomain(t *testing.T) {
	m := Build(starterConfig(), nil)
	m.AddPrivate("net", "eth", "goo")
	for _, d := range []string{"netflix.com", "ethereum.org", "netgear.com", "google.com"} {
		if !m.keepDomain(d) {
			t.Errorf("%q is not kept", d)
		}
	}
	for _, d := range []string{"netbob.com", "ethan.org", "goober.net"} {
		if m.keepDomain(d) {
			t.Errorf("%q is kept", d)
		}
	}
	cfg := starterConfig()
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "wlan1", Zone: "lan", Enabled: true,
		Wireless: &model.WirelessNetwork{SSID: "HomeNet"}})
	for _, q := range []string{"block netflix.com", "block ethereum.org"} {
		if out, words := withheld(t, Build(cfg, nil), q); out != q || len(words) > 0 {
			t.Errorf("%q -> %q %v", q, out, words)
		}
	}
}

func TestSettingsPathsAndArgsAreNoNames(t *testing.T) {
	cfg := starterConfig()
	cfg.DNSProviders = append(cfg.DNSProviders,
		model.DNSProvider{ID: "r53", Kind: "route53", Settings: map[string]string{"sessionToken": "TidalQuartz", "credentialSig": "OpalMoss"}},
		model.DNSProvider{ID: "odd", Kind: "acmedns", Settings: map[string]string{"zone_id": "ZoneFernhill", "api-key": "KeyBramble",
			"pass_word": "Gl1mmerStone"}},
	)
	cfg.Crons = append(cfg.Crons, model.Cron{ID: "push", Kind: model.CronCommand, Schedule: "0 4 * * *", Command: "/usr/bin/curl",
		Args: []string{"https://ops.example.net/hook?token=velvetsecret", "192.0.2.0/24", "https://wrenuser:Pw0rd@dl.example.org/feed"}})
	cfg.Services.Proxy.Pools = append(cfg.Services.Proxy.Pools, model.ProxyPool{ID: "apps", HealthPath: "/health/status"})
	cfg.Services.Proxy.Sites = append(cfg.Services.Proxy.Sites, model.ProxySite{ID: "web", Hosts: []string{"www.example.org"}, Pool: "apps",
		Paths: []model.ProxyPath{{Prefix: "/files", Pool: "apps"}}, RedactPaths: []string{"/reset"}})
	cfg.Services.Proxy.Profiles = append(cfg.Services.Proxy.Profiles, model.WAFProfile{ID: "strict", Exclusions: []model.WAFExclusion{{Rule: "942100", Path: "/login"}}})
	m := Build(cfg, nil)
	for _, w := range []string{"tidal", "quartz", "opal", "moss", "fernhill", "zone", "bramble", "key", "hook", "token", "velvetsecret",
		"health", "status", "files", "reset", "login", "feed", "pw", "rd", "net", "org", "gl"} {
		if m.private[w] {
			t.Errorf("%q is private", w)
		}
	}
	for _, w := range []string{"ops", "wrenuser", "mmer", "stone"} {
		if !m.private[w] {
			t.Errorf("%q is not private", w)
		}
	}
	if out := ask(t, Build(cfg, nil), "allow outbound to ops.example.net"); !strings.Contains(out, "DOMAIN_") {
		t.Errorf("a cron URL host is no own domain: %q", out)
	}
}

func TestOnlyNamesArePrivate(t *testing.T) {
	cfg := starterConfig()
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "wlan1", Zone: "lan", Enabled: true,
		Wireless: &model.WirelessNetwork{SSID: "Hearth", Passphrase: "T7m!pQ2xLz9wBe4Ou"}})
	cfg.System.Timezone = "America/New_York"
	cfg.Notifications.Email = model.NotifyEmail{Server: "smtp.example.net", Security: "tls", Password: "Go2Bed!Now", Username: "tamsin"}
	cfg.Notifications.Webhook = model.NotifyWebhook{URL: "https://garden/hook", Format: "discord"}
	cfg.Aliases = append(cfg.Aliases,
		model.Alias{Name: "badlands", Type: model.AliasGeoIP, Entries: []string{"CO", "BE", "US", "DE"}},
		model.Alias{Name: "carriers", Type: model.AliasASN, Entries: []string{"AS64500"}},
		model.Alias{Name: "feeds", Type: model.AliasHosts, Entries: []string{"https://secretcotoken@lists.example.org/feed.txt",
			"https://pebble:Flint@lists.example.org/x.txt"}})
	cfg.Certificates = append(cfg.Certificates, model.Certificate{ID: "web", KeyType: "ec256", Profile: "shortlived", Names: []string{"web.example.org"}})
	cfg.Crons = append(cfg.Crons, model.Cron{ID: "nightly", Kind: model.CronCommand, Schedule: "0 3 * * *",
		Command: "/usr/local/bin/wrenfield-sync", Args: []string{"--to", "/srv/archive/marigoldvault"}})
	cfg.DNSProviders = append(cfg.DNSProviders,
		model.DNSProvider{ID: "r53", Kind: "route53", Settings: map[string]string{"hostedZoneId": "Z1CO23456789"}},
		model.DNSProvider{ID: "ns", Kind: "rfc2136", Settings: map[string]string{"nameserver": "ns1.example.net:53",
			"tsigKey": "acme.example.com.", "tsigAlgorithm": "hmac-sha256."}},
		model.DNSProvider{ID: "hook", Kind: model.ProviderExec, Settings: map[string]string{"program": "/usr/bin/dnshook", "mode": "RAW"}},
		model.DNSProvider{ID: "odd", Kind: "acmedns", Settings: map[string]string{"sig": "SoapStone", "session": "OakLedger",
			"cert": "PlumTartan", "pem": "ReedHarbor", "password": "Lx!Copper9", "pwd": "gl1mmer", "user": "kestrel"}},
	)
	m := Build(cfg, nil)
	for _, w := range []string{"co", "be", "us", "de", "as", "new", "york", "america", "tls", "discord", "ec", "shortlived", "usr",
		"local", "bin", "srv", "archive", "ou", "lz", "go", "mp", "pq", "secretcotoken", "secret", "token", "flint", "z1co", "hmac",
		"sha", "raw", "soap", "stone", "oak", "ledger", "plum", "tartan", "reed", "harbor", "com", "org", "net", "lx", "gl"} {
		if m.private[w] {
			t.Errorf("%q is private", w)
		}
	}
	for _, w := range []string{"hearth", "bed", "now", "tamsin", "garden", "pebble", "wrenfield", "marigoldvault", "acme",
		"copper", "kestrel", "dnshook", "mmer"} {
		if !m.private[w] {
			t.Errorf("%q is not private", w)
		}
	}
	if out := ask(t, Build(cfg, nil), "allow https to garden"); !strings.Contains(out, "DOMAIN_") {
		t.Errorf("a one-label webhook host is no own domain: %q", out)
	}
}

func TestBareLabelOfAClientName(t *testing.T) {
	if out := ask(t, leaseMap("printer.corp.invalid"), "allow the printer"); out != "allow the printer" {
		t.Errorf("a client's dotted name is read by its first label with no server registering it: %q", out)
	}
	if out := ask(t, leaseMap("printer"), "allow the printer"); !strings.HasPrefix(out, "allow the HOST_") {
		t.Errorf("a client's name is not read: %q", out)
	}
}

func TestListURLPathsAreNotNames(t *testing.T) {
	cfg := starterConfig()
	cfg.Blocking.Lists = append(cfg.Blocking.Lists, model.BlockList{Name: "betting",
		URL: "https://lists.example.org/example/hosts/master/alternates/gambling-only/hosts?format=plain#top"})
	m := Build(cfg, nil)
	for _, w := range []string{"hosts", "master", "alternates", "gambling", "only", "format", "plain", "top"} {
		if m.private[w] {
			t.Errorf("%q is private", w)
		}
	}
	if out, words := withheld(t, m, "add the hosts to an alias for the master bedroom"); len(words) > 0 {
		t.Errorf("%q", out)
	}
}

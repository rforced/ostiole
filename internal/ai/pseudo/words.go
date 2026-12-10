package pseudo

import "strings"

// kindWords is the closed list of generic role nouns that may leave the box
// as hints. A name that is not in it contributes nothing.
var kindWords = set(
	"guest", "guests", "iot", "lan", "wan", "dmz", "mgmt", "management", "admin",
	"kids", "kid", "children", "work", "office", "home", "lab", "vpn", "servers",
	"server", "cameras", "camera", "cctv", "voip", "printer", "printers", "nas",
	"tv", "phone", "phones", "laptop", "desktop", "console", "backup", "media",
	"dns", "web", "mail", "wifi", "wireless", "trusted", "untrusted", "public",
	"private", "internal", "external", "storage", "security", "smart", "gaming",
	"streaming", "speaker", "speakers", "router", "switch", "ap", "workstation",
	"pc", "mobile", "tablet", "doorbell", "thermostat", "sensor", "sensors",
	"lights", "light", "vm", "vms", "docker", "cluster", "proxy", "database",
	"ntp", "ssh", "test", "dev", "prod", "staging", "family", "visitors",
	"remote", "transit", "uplink", "lte", "fiber", "cable",
)

// functionWords are never matched as names: left in clear they cannot be told
// from the plain word.
var functionWords = set(
	"a", "an", "the", "to", "on", "in", "of", "at", "by", "or", "and", "all",
	"any", "only", "from", "for", "with", "is", "it", "no", "not",
)

// firewallWords are not matched when a client chose the name.
var firewallWords = set(
	"port", "allow", "block", "deny", "pass", "drop", "tcp", "udp", "icmp",
	"wifi", "rule", "zone", "alias", "host",
	"reach", "access", "open", "close", "traffic", "web", "ssh", "http", "https", "dns", "ntp", "smtp", "ping",
)

// publicSuffixes are two-label registry suffixes that are never made an own
// domain as the ancestor of a name.
var publicSuffixes = set(
	"co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "net.uk",
	"com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "co.nz", "net.nz",
	"org.nz", "co.jp", "ne.jp", "or.jp", "com.br", "net.br", "org.br", "co.za",
	"co.in", "com.cn", "com.mx", "com.tr", "co.kr", "com.sg", "com.hk", "com.tw",
)

func set(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

// contractions go out whole, with their apostrophe or without: masking "don't"
// would turn a request around.
var contractions = set(
	"don't", "doesn't", "didn't", "can't", "couldn't", "won't", "wouldn't", "shouldn't", "isn't", "aren't",
	"wasn't", "weren't", "hasn't", "haven't", "hadn't", "mustn't", "needn't", "i'm", "i'd", "i'll", "i've",
	"you're", "you've", "you'll", "you'd", "we're", "we've", "we'll", "we'd", "they're", "they've", "they'll",
	"they'd", "it's", "it'll", "that's", "there's", "what's", "who's", "where's", "how's", "let's", "he's",
	"she's", "here's",
)

// sureContractions are the forms without an apostrophe that are no name and
// no other word: like the apostrophe forms they are never private.
var sureContractions = set("dont", "cant", "wont", "isnt", "doesnt", "didnt")

// bareContractions are the contractions typed without the apostrophe. Many
// are also words or names (well, ill, ive), so a name here masks them.
var bareContractions = func() map[string]bool {
	m := map[string]bool{}
	for w := range contractions {
		m[strings.ReplaceAll(w, "'", "")] = true
	}
	return m
}()

// productWords name products and vendors nobody is named after. Like the
// function, firewall and kind words they go out whatever the config holds.
var productWords = set(
	"iphone", "ipad", "imac", "macbook", "homepod", "airpods", "chromecast", "playstation", "xbox", "nintendo",
	"laserjet", "kindle", "synology", "qnap", "ubiquiti", "unifi", "netgear", "tplink", "sonos", "samsung",
	"microsoft", "lenovo", "asus", "acer", "epson", "lg", "hp", "ps", "android", "google", "amazon", "apple",
	"windows", "linux", "echo", "show", "pro", "plus", "ultra", "air", "book", "watch", "fire", "laser", "nest",
	"pixel", "galaxy", "brother", "ps4", "ps5",
)

// vendorWords are vendor and product words that are also a given name, a
// surname or a place. A name on this router masks them.
var vendorWords = set(
	"max", "philips", "dot", "dell", "hue", "alexa", "canon", "ring", "mac", "sony", "roku", "jet", "mini",
)

// topLevel are the last labels that keep a dotted name whole in a question.
// Special-use and local suffixes, and those that are common short words, are
// left out on purpose.
var topLevel = set(
	"com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "io", "dev", "app", "cloud", "site", "tech",
	"xyz", "tv", "cc", "co", "ai", "eu", "uk", "de", "fr", "nl", "es", "pt", "se", "dk", "fi", "pl", "cz", "ch",
	"ie", "ca", "au", "nz", "jp", "cn", "kr", "br", "mx", "ru", "ua", "tr", "za", "gr", "hu", "ro",
)

// netWords is the networking vocabulary, with its plurals and verb forms
// written out, the days and months, and common service names. A name on this
// router masks them.
var netWords = set(
	"accept", "accepted", "accepting", "accepts", "ad", "adblock", "adblocker", "adblocking", "addresses",
	"adguard", "ads", "airplay", "allowed", "allowing", "allowlist", "allowlisted", "allows", "anycast", "app",
	"apps", "apr", "aps", "arp", "asn", "asns", "aug", "automatic", "babies", "baby", "bandwidth", "beats",
	"bedroom", "bedtime", "bgp", "bittorrent", "blacklist", "blacklisted", "blocked", "blocking", "blocklist",
	"blocklisted", "blocks", "bonjour", "bridge", "bridged", "bridges", "broadcast", "browse", "browsing",
	"bulb", "bulbs", "cam", "cams", "cctv", "chromecasts", "cidr", "cifs", "cloud", "cloudflare", "clouds",
	"config", "configure", "configured", "configuring", "connect", "connected", "connecting", "connection",
	"connections", "connects", "conntrack", "consoles", "dad", "daily", "daughter", "daughters", "dec",
	"december", "denied", "denies", "denying", "denylist", "dest", "destination", "destinations", "dhcp",
	"dhcpv6", "disable", "disabled", "disabling", "disconnect", "disconnected", "discord", "dishwasher", "dlna",
	"dns", "dnssec", "doh", "domains", "doorbells", "downlink", "download", "downloading", "downloads",
	"downstream", "dropbox", "dropped", "dropping", "drops", "dryer", "duid", "duids", "dvr", "dynamic",
	"egress", "email", "emails", "enable", "enabled", "enabling", "endpoint", "endpoints", "eth", "ethereum", "ethernet",
	"exit", "exits", "explanation", "explanations", "expose", "exposed", "exposing", "extender", "facebook",
	"feb", "february", "filter", "filtered", "filtering", "filters", "firewall", "firewalls", "fortnite",
	"forward", "forwarded", "forwarding", "forwards", "fqdn", "fri", "friday", "fridays", "fridge", "fridges",
	"ftp", "ftps", "games", "gaming", "garage", "gateway", "gateways", "gb", "gbit", "gbps", "geo", "geoblock",
	"geoblocking", "geoip", "ghz", "github", "gmail", "grandma", "grandpa", "gre", "hairpin", "hairpinning",
	"homelab", "homepods", "homework", "hostname", "hostnames", "hotspot", "hotspots", "hourly", "hr", "hrs",
	"http", "http2", "http3", "https", "hub", "hubs", "hulu", "hybrid", "icloud", "icmp", "icmpv6", "id", "ids",
	"igmp", "ike", "ikev2", "imacs", "imap", "imaps", "inbound", "ingress", "instagram", "interface",
	"interfaces", "internet", "invert", "inverted", "inverts", "ip", "ipads", "iphones", "ips", "ipsec",
	"iptables", "ipv4", "ipv6", "isolate", "isolated", "isolating", "isolation", "isp", "isps", "january",
	"jellyfin", "json", "jul", "july", "kb", "kbit", "kbps", "kindles", "kitchen", "l2tp", "lamp", "lamps",
	"lans", "laptop", "laptops", "latency", "ldap", "ldaps", "lease", "leased", "leases", "limit", "limited",
	"limiting", "limits", "literal", "literals", "llmnr", "localhost", "log", "logged", "logging", "logs",
	"loopback", "macbooks", "macs", "manual", "mar", "masquerade", "masquerading", "mb", "mbit", "mbps", "mdns",
	"mesh", "mhz", "microwave", "midnight", "min", "minecraft", "mins", "modem", "modems", "mom", "mon",
	"monday", "mondays", "monthly", "mqtt", "ms", "mss", "mtu", "multicast", "mum", "narrowest", "narrows",
	"nat", "natted", "ndp", "netbios", "netflix", "netmask", "nfs", "nftables", "nightly", "node", "nodes",
	"noon", "nov", "november", "ntp", "null", "nursery", "nvr", "oct", "october", "offline", "ok", "okay",
	"online", "opendns", "openvpn", "openwrt", "opnsense", "ospf", "ostiole", "outbound", "oven", "overnight",
	"override", "overrides", "packet", "packets", "parental", "partner", "payload", "pcs", "pfsense", "pihole",
	"ping", "pinged", "pinging", "pings", "playstations", "plex", "plug", "plugs", "pm", "pod", "pods", "pop",
	"pop3", "pptp", "prefix", "prefixes", "printers", "proposal", "proposals", "propose", "proposed",
	"protocol", "protocols", "psk", "qos", "quad9", "queried", "queries", "query", "querying", "quic",
	"ratelimit", "rdp", "reach", "reachable", "reached", "reaches", "reaching", "reddit", "redirect",
	"redirected", "redirecting", "redirects", "ref", "reflection", "refs", "reject", "rejected", "rejecting",
	"rejects", "reorder", "repeater", "resolve", "resolved", "resolver", "resolvers", "resolving", "restrict",
	"restricted", "restricting", "restriction", "restrictions", "roblox", "robot", "robots", "route", "routed",
	"router", "routers", "routes", "routing", "rtp", "rtsp", "ruleset", "rulesets", "sat", "saturday",
	"saturdays", "scanner", "scanners", "schedule", "scheduled", "schedules", "schema", "scope", "sec", "secs",
	"sep", "sept", "september", "server", "servers", "session", "sessions", "setup", "sftp", "sip", "skype",
	"slaac", "slot", "slots", "smartphone", "smartphones", "smb", "smtp", "smtps", "snapchat", "snmp",
	"spotify", "ssdp", "ssh", "ssid", "ssids", "ssl", "standin", "standins", "stateful", "stateless", "static",
	"steam", "stream", "streaming", "streams", "stun", "subnet", "subnets", "suffix", "suffixes", "sun",
	"sunday", "sundays", "syslog", "tablet", "tablets", "tailscale", "tb", "tcp", "telnet", "tftp",
	"thermostats", "throttle", "throttled", "throttling", "throughput", "thu", "thur", "thurs", "thursday",
	"thursdays", "tiktok", "tld", "tls", "tonight", "tor", "torrent", "torrenting", "torrents", "traceroute",
	"tracker", "trackers", "ttl", "tue", "tues", "tuesday", "tuesdays", "tvs", "twitch", "twitter", "udp",
	"unblock", "unblocked", "unblocking", "underscore", "underscores", "unicast", "unreachable", "uplink",
	"uplinks", "upload", "uploading", "uploads", "upnp", "upstream", "upstreams", "url", "urls", "v4", "v6",
	"vacuum", "vacuums", "vlan", "vlans", "vnc", "vpn", "vpns", "vrrp", "wans", "warning", "warnings", "washer",
	"webcam", "webcams", "website", "websites", "websocket", "websockets", "wed", "wednesday", "wednesdays",
	"weekday", "weekdays", "weekend", "weekends", "weekly", "weigh", "whatsapp", "whitelist", "whitelisted",
	"wifi", "wifi6", "wifi7", "wireguard", "wireless", "withheld", "wlan", "wlans", "wpa", "wpa2", "wpa3", "xboxes", "youtube",
	"zones", "zoom",
)

// countryWords are the words of the English short names of the ISO 3166-1
// countries, less those that are given names or surnames. A name on this
// router masks them.
var countryWords = set(
	"afghanistan", "africa", "african", "aland", "albania", "algeria", "america", "american", "andorra",
	"angola", "anguilla", "antarctica", "antigua", "arab", "arabia", "argentina", "armenia", "aruba",
	"ascension", "australia", "austria", "azerbaijan", "bahamas", "bahrain", "bangladesh", "barbados",
	"barbuda", "belarus", "belgium", "belize", "benin", "bermuda", "bhutan", "bissau", "bolivarian", "bolivia",
	"bonaire", "bosnia", "botswana", "bouvet", "brazil", "britain", "british", "brunei", "bulgaria", "burkina",
	"burma", "burundi", "cabo", "caicos", "caledonia", "cambodia", "cameroon", "canada", "cayman", "central",
	"chile", "china", "christmas", "cocos", "colombia", "comoros", "congo", "cote", "croatia", "cuba",
	"curacao", "cyprus", "czech", "czechia", "darussalam", "democratic", "denmark", "djibouti", "dominican",
	"dutch", "ecuador", "egypt", "el", "emirates", "england", "equatorial", "eritrea", "estonia", "eswatini",
	"ethiopia", "europe", "eustatius", "falkland", "faroe", "faso", "federated", "federation", "fiji",
	"finland", "france", "futuna", "gabon", "gambia", "germany", "ghana", "gibraltar", "great", "greece",
	"greenland", "grenada", "grenadines", "guadeloupe", "guam", "guatemala", "guernsey", "guiana", "guinea",
	"guyana", "haiti", "herzegovina", "holy", "honduras", "hong", "hungary", "iceland", "indian", "indonesia",
	"iran", "iraq", "ireland", "islamic", "island", "islands", "isle", "italy", "ivoire", "jamaica", "japan",
	"jersey", "kazakhstan", "kingdom", "kiribati", "kitts", "kong", "korea", "kosovo", "kuwait", "kyrgyzstan",
	"lanka", "lao", "laos", "latvia", "lebanon", "lesotho", "leste", "liberia", "libya", "liechtenstein",
	"lithuania", "luxembourg", "macao", "macedonia", "madagascar", "malawi", "malaysia", "maldives", "mali",
	"malta", "malvinas", "man", "martinique", "mauritania", "mauritius", "mayen", "mayotte", "mexico",
	"micronesia", "minor", "miquelon", "moldova", "monaco", "mongolia", "montenegro", "montserrat", "morocco",
	"mozambique", "myanmar", "nam", "namibia", "nauru", "nepal", "netherlands", "nevis", "new", "nicaragua",
	"niger", "nigeria", "niue", "norfolk", "north", "northern", "norway", "ocean", "oman", "outlying",
	"pakistan", "palau", "palestine", "panama", "papua", "paraguay", "part", "people", "peru", "philippines",
	"pitcairn", "plurinational", "poland", "polynesia", "portugal", "principe", "province", "puerto", "qatar",
	"republic", "reunion", "rica", "romania", "russia", "russian", "rwanda", "saba", "sahara", "saint", "samoa",
	"san", "sandwich", "sao", "saudi", "scotland", "see", "senegal", "serbia", "seychelles", "singapore",
	"sint", "slovakia", "slovenia", "somalia", "south", "southern", "spain", "sri", "state", "states", "sudan",
	"suriname", "svalbard", "sweden", "switzerland", "syria", "syrian", "taiwan", "tajikistan", "tanzania",
	"territories", "territory", "thailand", "timor", "tobago", "togo", "tokelau", "tome", "tonga", "trinidad",
	"tunisia", "turkiye", "turkmenistan", "turks", "tuvalu", "uae", "uganda", "uk", "ukraine", "united",
	"uruguay", "usa", "uzbekistan", "vanuatu", "venezuela", "verde", "viet", "vietnam", "virgin", "wales",
	"western", "yemen", "zambia", "zealand", "zimbabwe",
)

package model

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func lockoutConfig(sources ...string) *Config {
	cfg := Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", ManagementFromWAN: true})
	cfg.Zones[0].AntiLockout.Sources = sources
	return cfg
}

func TestValidateAntiLockoutSources(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		mutate  func(*Config)
		bad     bool
		message string
	}{
		{"none", func(*Config) {}, false, ""},
		{"addresses and networks of both families", func(c *Config) {
			c.Zones[0].AntiLockout.Sources = []string{"198.51.100.7", "203.0.113.0/24", "2001:db8::1", "2001:db8:1::/48"}
		}, false, ""},
		{"host bits are masked, not refused", func(c *Config) {
			c.Zones[0].AntiLockout.Sources = []string{"203.0.113.9/24", "2001:db8::1/32"}
		}, false, ""},
		{"overlapping and repeated entries", func(c *Config) {
			c.Zones[0].AntiLockout.Sources = []string{"203.0.113.0/24", "203.0.113.7", "203.0.113.0/24"}
		}, false, ""},
		{"a list on a switched-off block", func(c *Config) {
			c.Zones[0].AntiLockout = AntiLockout{Sources: []string{"198.51.100.7"}}
		}, true, "needs anti-lockout switched on"},
		{"every IPv4 address", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"0.0.0.0/0"} }, true, "every address"},
		{"every IPv6 address", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"::/0"} }, true, "every address"},
		{"an IPv4-mapped address", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"::ffff:198.51.100.7"} }, true, "IPv4-mapped"},
		{"an IPv4-mapped network", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"::ffff:198.51.100.0/120"} }, true, "IPv4-mapped"},
		{"an IPv4-mapped network shorter than the mapped range", func(c *Config) {
			c.Zones[0].AntiLockout.Sources = []string{"::ffff:198.51.100.0/64"}
		}, true, "IPv4-mapped"},
		{"the IPv4 loopback", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"127.0.0.1"} }, true, "loopback"},
		{"the IPv4 loopback network", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"127.0.0.0/8"} }, true, "loopback"},
		{"the IPv6 loopback", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"::1"} }, true, "loopback"},
		{"the unspecified IPv4 address", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"0.0.0.0"} }, true, "unspecified"},
		{"the unspecified IPv6 address", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"::"} }, true, "unspecified"},
		{"this network", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"0.0.0.0/8"} }, true, "unspecified"},
		{"an IPv4 multicast address", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"224.0.0.1"} }, true, "multicast"},
		{"the IPv4 multicast range", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"224.0.0.0/4"} }, true, "multicast"},
		{"an IPv6 multicast address", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"ff02::1"} }, true, "multicast"},
		{"an address with a zone", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"fe80::1%eth0"} }, true, "names an interface"},
		{"a network with a zone", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"fe80::%eth0/64"} }, true, "names an interface"},
		{"link-local without a zone, for an admin on the same link", func(c *Config) {
			c.Zones[0].AntiLockout.Sources = []string{"fe80::1", "169.254.1.1"}
		}, false, ""},
		{"a range that only starts at the unspecified address", func(c *Config) {
			c.Zones[0].AntiLockout.Sources = []string{"0.0.0.0/1", "::/1"}
		}, false, ""},
		{"not an address", func(c *Config) { c.Zones[0].AntiLockout.Sources = []string{"office"} }, true, "invalid address"},
		{"an alias name", func(c *Config) {
			c.Aliases = []Alias{{Name: "office", Type: AliasHosts, Entries: []string{"198.51.100.7"}}}
			c.Zones[0].AntiLockout.Sources = []string{"office"}
		}, true, "invalid address"},
		{"too many", func(c *Config) {
			var list []string
			for i := range MaxManagementSources + 1 {
				list = append(list, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 32).String())
			}
			c.Zones[0].AntiLockout.Sources = list
		}, true, "at most"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := lockoutConfig()
			tc.mutate(cfg)
			err := cfg.Validate()
			if !tc.bad {
				if err != nil {
					t.Fatalf("Validate = %v, want it valid", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "zones[0].antiLockout.sources") || !strings.Contains(err.Error(), tc.message) {
				t.Errorf("Validate = %v, want an issue under zones[0].antiLockout.sources saying %q", err, tc.message)
			}
		})
	}
}

func TestManagementAdmitsOn(t *testing.T) {
	t.Parallel()
	open := lockoutConfig()
	limited := lockoutConfig("198.51.100.7", "203.0.113.0/24", "2001:db8::/32")
	off := lockoutConfig()
	off.Zones[0].AntiLockout = AntiLockout{}
	for _, tc := range []struct {
		name string
		cfg  *Config
		zone string
		addr string
		want bool
	}{
		{"no list admits any address", open, "wan", "192.0.2.50", true},
		{"no list admits an IPv6 address", open, "wan", "2001:db8:ffff::1", true},
		{"a listed address", limited, "wan", "198.51.100.7", true},
		{"inside a listed network", limited, "wan", "203.0.113.200", true},
		{"outside the list", limited, "wan", "192.0.2.50", false},
		{"beside a listed address", limited, "wan", "198.51.100.8", false},
		{"an IPv6 network", limited, "wan", "2001:db8:1::5", true},
		{"IPv6 outside", limited, "wan", "2001:db9::1", false},
		{"a mapped address is its IPv4 form", limited, "wan", "::ffff:198.51.100.7", true},
		{"a mapped address outside the list", limited, "wan", "::ffff:192.0.2.50", false},
		{"a zone with the block off", off, "wan", "198.51.100.7", false},
		{"a zone with the block on, no list", limited, "lan", "192.0.2.50", true},
		{"an unknown zone", limited, "dmz", "198.51.100.7", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.cfg.ManagementAdmitsOn(tc.zone, netip.MustParseAddr(tc.addr)); got != tc.want {
				t.Errorf("ManagementAdmitsOn(%s, %s) = %v, want %v", tc.zone, tc.addr, got, tc.want)
			}
		})
	}
}

// The order of the sources is no change; one more or fewer is.
func TestAdminChangesIgnoresTheOrderOfSources(t *testing.T) {
	t.Parallel()
	a := lockoutConfig("198.51.100.7", "203.0.113.0/24")
	b := lockoutConfig("203.0.113.0/24", "198.51.100.7")
	if got := AdminChanges(a, b); len(got) != 0 {
		t.Errorf("AdminChanges = %q, want none", got)
	}
	if got := AdminChanges(a, lockoutConfig("198.51.100.7")); !slices.Equal(got, []string{"anti-lockout"}) {
		t.Errorf("AdminChanges = %q, want anti-lockout", got)
	}
}

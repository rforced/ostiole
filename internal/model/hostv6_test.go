package model

import (
	"testing"
)

func TestStaticLeaseIPv6Addrs(t *testing.T) {
	two := &Config{Interfaces: []Interface{
		{Name: "eth1", Enabled: true, IPv4: IPv4{Address: "192.0.2.1/24"}, IPv6: IPv6{Address: "2001:db8:1::1/64"}},
		{Name: "eth2", Enabled: true, IPv4: IPv4{Address: "198.51.100.1/24"}, IPv6: IPv6{Address: "2001:db8:2::1/64"}},
	}}
	one := &Config{Interfaces: []Interface{
		{Name: "eth1", Enabled: true, IPv4: IPv4{Address: "192.0.2.1/24"}, IPv6: IPv6{Address: "2001:db8:1::1/64"}},
		{Name: "eth2", Enabled: true, IPv4: IPv4{Address: "198.51.100.1/24"}},
	}}
	narrow := &Config{Interfaces: []Interface{{Name: "eth1", Enabled: true, IPv6: IPv6{Address: "2001:db8:1:2::1/72"}}}}
	// The LAN takes a delegated prefix; the only static one is the WAN's.
	wan := &Config{
		Zones: []Zone{{Name: "wan", External: true}, {Name: "lan"}},
		Interfaces: []Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: IPv4{Address: "203.0.113.10/28"}, IPv6: IPv6{Address: "2001:db8:ffff::2/64"}},
			{Name: "eth1", Zone: "lan", Enabled: true, IPv4: IPv4{Address: "192.0.2.1/24"}, IPv6: IPv6{Mode: "delegated"}},
		},
	}
	off := &Config{Interfaces: []Interface{
		{Name: "eth1", Enabled: true, IPv4: IPv4{Address: "192.0.2.1/24"}},
		{Name: "eth2", IPv4: IPv4{Address: "198.51.100.1/24"}, IPv6: IPv6{Address: "2001:db8:2::1/64"}},
	}}
	other := &Config{Interfaces: []Interface{
		{Name: "eth1", Enabled: true, IPv4: IPv4{Address: "192.0.2.1/24"}},
		{Name: "eth2", Enabled: true, IPv4: IPv4{Address: "198.51.100.1/24"}, IPv6: IPv6{Address: "2001:db8:2::1/64"}},
	}}
	for name, tc := range map[string]struct {
		lease StaticLease
		cfg   *Config
		want  []string
	}{
		"whole address":                {StaticLease{IPv6: "2001:db8:9::5"}, two, []string{"2001:db8:9::5"}},
		"whole address with zone":      {StaticLease{IPv6: "fe80::5%eth1"}, two, []string{"fe80::5"}},
		"host part, owner by IPv4":     {StaticLease{IP: "198.51.100.7", IPv6: "::20"}, two, []string{"2001:db8:2::20"}},
		"host part, other owner":       {StaticLease{IP: "192.0.2.7", IPv6: "::20"}, two, []string{"2001:db8:1::20"}},
		"host part, no owner, two":     {StaticLease{IP: "203.0.113.7", IPv6: "::20"}, two, nil},
		"host part, no IPv4, two":      {StaticLease{IPv6: "::20"}, two, nil},
		"host part, the only prefix":   {StaticLease{IP: "203.0.113.7", IPv6: "::20"}, one, []string{"2001:db8:1::20"}},
		"host part, prefix not on /64": {StaticLease{IPv6: "::1:20"}, narrow, []string{"2001:db8:1:2::1:20"}},
		"host part keeps prefix bits":  {StaticLease{IPv6: "::ffff:ffff:ffff:ffff"}, narrow, []string{"2001:db8:1:2:ff:ffff:ffff:ffff"}},
		"empty":                        {StaticLease{}, two, nil},
		"IPv4 in the IPv6 field":       {StaticLease{IPv6: "192.0.2.9"}, two, nil},
		"not an address":               {StaticLease{IPv6: "nope"}, two, nil},
		"no interfaces":                {StaticLease{IPv6: "::20"}, &Config{}, nil},
		"spaces around":                {StaticLease{IPv6: " 2001:db8:9::5 "}, two, []string{"2001:db8:9::5"}},
		"IPv4-mapped":                  {StaticLease{IP: "192.0.2.7", IPv6: "::ffff:192.0.2.5"}, two, nil},
		"no config":                    {StaticLease{IP: "192.0.2.7", IPv6: "::20"}, nil, nil},
		"never the WAN prefix":         {StaticLease{IP: "192.0.2.7", IPv6: "::10"}, wan, nil},
		"never a disabled interface":   {StaticLease{IPv6: "::10"}, off, nil},
		"owner has no static prefix":   {StaticLease{IP: "192.0.2.7", IPv6: "::10"}, other, nil},
		"no owner, the only prefix":    {StaticLease{IPv6: "::10"}, other, []string{"2001:db8:2::10"}},
	} {
		var got []string
		for _, a := range tc.lease.IPv6Addrs(tc.cfg) {
			got = append(got, a.String())
		}
		if len(got) != len(tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: %v, want %v", name, got, tc.want)
			}
		}
	}
}

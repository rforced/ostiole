package arrival_test

import (
	"net/netip"
	"testing"

	"ostiole/internal/arrival"
	"ostiole/internal/model"
)

func lockout(sources ...string) model.AntiLockout {
	return model.AntiLockout{Enabled: true, Sources: sources}
}

// lanWAN is a LAN on eth1 and a WAN on eth0 with the zones' anti-lockout as
// given.
func lanWAN(wan, lan model.AntiLockout) *model.Config {
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	for i := range cfg.Zones {
		switch cfg.Zones[i].Name {
		case "wan":
			cfg.Zones[i].AntiLockout = wan
		case "lan":
			cfg.Zones[i].AntiLockout = lan
		}
	}
	return cfg
}

// renamed is the configuration with its zone wan called name.
func renamed(c *model.Config, name string) *model.Config {
	for i := range c.Zones {
		if c.Zones[i].Name == "wan" {
			c.Zones[i].Name = name
		}
	}
	for i := range c.Interfaces {
		if c.Interfaces[i].Zone == "wan" {
			c.Interfaces[i].Zone = name
		}
	}
	return c
}

// withZone is the configuration with a zone called name like wan, with the
// anti-lockout given, and eth0 moved into it when move is set.
func withZone(c *model.Config, name string, al model.AntiLockout, move bool) *model.Config {
	wan, _ := c.Zone("wan")
	z := *wan
	z.Name, z.AntiLockout = name, al
	c.Zones = append(c.Zones, z)
	for i := range c.Interfaces {
		if move && c.Interfaces[i].Name == "eth0" {
			c.Interfaces[i].Zone = name
		}
	}
	return c
}

// carried is the configuration with eth1 a port of br0 in lan, and eth0 the
// link ppp0 is dialled over in wan. With bond set, a bond0 sits between eth1
// and the bridge.
func carried(c *model.Config, bond bool) *model.Config {
	bridge := &model.Bridge{Members: []string{"eth1"}}
	if bond {
		bridge.Members = []string{"bond0"}
		c.Interfaces = append(c.Interfaces, model.Interface{Name: "bond0", Enabled: true, Bond: &model.Bond{Members: []string{"eth1"}}})
	}
	for i := range c.Interfaces {
		if c.Interfaces[i].Name == "eth0" || c.Interfaces[i].Name == "eth1" {
			c.Interfaces[i].Zone = ""
		}
	}
	c.Interfaces = append(c.Interfaces,
		model.Interface{Name: "br0", Enabled: true, Zone: "lan", Bridge: bridge},
		model.Interface{Name: "ppp0", Enabled: true, Zone: "wan", PPPoE: &model.PPPoE{Parent: "eth0"}},
	)
	return c
}

func zones(rs []arrival.Refusal) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Zone)
	}
	return out
}

func TestJudge(t *testing.T) {
	t.Parallel()
	open := lockout()
	off := model.AntiLockout{}
	client := netip.MustParseAddr("203.0.113.99")
	for _, tc := range []struct {
		name          string
		running, next *model.Config
		res           arrival.Result
		want          []string
		known         bool
	}{
		{"a first apply with a list that leaves the client out", nil, lanWAN(lockout("203.0.113.0/28"), open), arrival.Result{Link: "eth0"}, []string{"wan"}, true},
		{"a first apply with a list that holds the client", nil, lanWAN(lockout("203.0.113.0/24"), open), arrival.Result{Link: "eth0"}, nil, true},
		{"open before, a list that leaves the client out after", lanWAN(open, open), lanWAN(lockout("203.0.113.0/28"), open), arrival.Result{Link: "eth0"}, []string{"wan"}, true},
		{"in the list before, out of it after", lanWAN(lockout("203.0.113.0/24"), open), lanWAN(lockout("203.0.113.0/28"), open), arrival.Result{Link: "eth0"}, []string{"wan"}, true},
		{"out of the list before and after: an unrelated edit", lanWAN(lockout("203.0.113.0/28"), open), lanWAN(lockout("203.0.113.0/28"), open), arrival.Result{Link: "eth0"}, nil, true},
		{"anti-lockout off before: the client got in some other way", lanWAN(off, open), lanWAN(lockout("203.0.113.0/28"), open), arrival.Result{Link: "eth0"}, nil, true},
		{"anti-lockout off after: not this check's to refuse", lanWAN(open, open), lanWAN(off, open), arrival.Result{Link: "eth0"}, nil, true},
		{"the other zone's list is not the arrival zone's", lanWAN(open, open), lanWAN(open, lockout("192.0.2.0/30")), arrival.Result{Link: "eth0"}, nil, true},
		{"the router itself", nil, lanWAN(lockout("203.0.113.0/28"), open), arrival.Result{Self: true}, nil, true},
		{"an interface the next configuration does not manage", lanWAN(open, open), lanWAN(lockout("203.0.113.0/28"), open), arrival.Result{Link: "eth7"}, nil, true},
		{"an interface that moves to another zone with a list", lanWAN(open, open), func() *model.Config {
			c := lanWAN(open, lockout("192.0.2.0/30"))
			for i := range c.Interfaces {
				if c.Interfaces[i].Name == "eth0" {
					c.Interfaces[i].Zone = "lan"
				}
			}
			return c
		}(), arrival.Result{Link: "eth0"}, []string{"lan"}, true},

		{"a zone renamed, with a list", lanWAN(open, open), renamed(lanWAN(lockout("203.0.113.0/28"), open), "internet"), arrival.Result{Link: "eth0"}, []string{"internet"}, true},
		{"a bridge torn down, its port in a zone with a list", carried(lanWAN(open, open), false), lanWAN(open, lockout("192.0.2.0/30")), arrival.Result{Link: "br0"}, []string{"lan"}, true},
		{"a bridge and the bond under it torn down", carried(lanWAN(open, open), true), lanWAN(open, lockout("192.0.2.0/30")), arrival.Result{Link: "br0"}, []string{"lan"}, true},
		{"a session torn down, the link it was dialled over in a zone with a list", carried(lanWAN(open, open), false), lanWAN(lockout("203.0.113.0/28"), open), arrival.Result{Link: "ppp0"}, []string{"wan"}, true},
		{"a bridge disabled, its port in a zone with a list", carried(lanWAN(open, open), false), func() *model.Config {
			c := lanWAN(open, lockout("192.0.2.0/30"))
			c.Interfaces = append(c.Interfaces, model.Interface{Name: "br0", Zone: "lan", Bridge: &model.Bridge{}})
			return c
		}(), arrival.Result{Link: "br0"}, []string{"lan"}, true},
		{"a bridge kept with no zone is not managed", carried(lanWAN(open, open), false), func() *model.Config {
			c := lanWAN(open, lockout("192.0.2.0/30"))
			c.Interfaces = append(c.Interfaces, model.Interface{Name: "br0", Enabled: true})
			return c
		}(), arrival.Result{Link: "br0"}, nil, true},
		{"a bridge torn down whose zone kept the client out before", carried(lanWAN(open, lockout("192.0.2.0/30")), false), lanWAN(open, lockout("192.0.2.0/30")), arrival.Result{Link: "br0"}, nil, true},

		{"unknown: a zone renamed, with a list", lanWAN(open, open), renamed(lanWAN(lockout("203.0.113.0/28"), open), "internet"), arrival.Result{}, []string{"internet"}, false},
		{"unknown: interfaces moved into a new zone with a list", lanWAN(open, open), withZone(lanWAN(open, open), "edge", lockout("203.0.113.0/28"), true), arrival.Result{}, []string{"edge"}, false},
		{"unknown: interfaces moved into a zone that had none, with a list", withZone(lanWAN(open, open), "dmz", open, false), withZone(lanWAN(open, open), "dmz", lockout("203.0.113.0/28"), true), arrival.Result{}, []string{"dmz"}, false},
		{"unknown: interfaces moved out of a zone that kept them out", lanWAN(lockout("203.0.113.0/28"), open), withZone(lanWAN(lockout("203.0.113.0/28"), open), "edge", lockout("203.0.113.0/28"), true), arrival.Result{}, nil, false},
		{"unknown: every zone the list is new in", lanWAN(open, open), lanWAN(lockout("203.0.113.0/28"), lockout("192.0.2.0/30")), arrival.Result{}, []string{"wan", "lan"}, false},
		{"unknown: only the zone that changed", lanWAN(lockout("203.0.113.0/28"), open), lanWAN(lockout("203.0.113.0/28"), lockout("192.0.2.0/30")), arrival.Result{}, []string{"lan"}, false},
		{"unknown: an unrelated edit", lanWAN(lockout("203.0.113.0/28"), lockout("192.0.2.0/30")), lanWAN(lockout("203.0.113.0/28"), lockout("192.0.2.0/30")), arrival.Result{}, nil, false},
		{"unknown, no running configuration", nil, lanWAN(lockout("203.0.113.0/28"), lockout("192.0.2.0/30")), arrival.Result{}, []string{"wan", "lan"}, false},
		{"unknown: a zone with no interface", lanWAN(open, open), func() *model.Config {
			c := lanWAN(lockout("203.0.113.0/28"), open)
			for i := range c.Interfaces {
				c.Interfaces[i].Enabled = c.Interfaces[i].Name != "eth0"
			}
			return c
		}(), arrival.Result{}, nil, false},
		{"unknown: a zone with no interface before", func() *model.Config {
			c := lanWAN(open, open)
			for i := range c.Interfaces {
				c.Interfaces[i].Enabled = c.Interfaces[i].Name != "eth0"
			}
			return c
		}(), lanWAN(lockout("203.0.113.0/28"), open), arrival.Result{}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := arrival.Judge(tc.running, tc.next, tc.res, client)
			if !equal(zones(got), tc.want) {
				t.Fatalf("Judge = %+v, want zones %v", got, tc.want)
			}
			for _, r := range got {
				if r.Known != tc.known || tc.next.Zones[r.Index].Name != r.Zone {
					t.Errorf("refusal %+v: want known=%v and the index of its zone", r, tc.known)
				}
			}
		})
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The zone a port is judged by is its carrier's: a bridge's or a bond's
// members, and the link a session is dialled over.
func TestZoneFollowsThePortToItsCarrier(t *testing.T) {
	t.Parallel()
	cfg := lanWAN(lockout(), lockout("192.0.2.0/30"))
	for i := range cfg.Interfaces {
		if cfg.Interfaces[i].Name == "eth1" {
			cfg.Interfaces[i].Zone = ""
		}
	}
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{Name: "br0", Enabled: true, Zone: "lan", Bridge: &model.Bridge{Members: []string{"bond0"}}},
		model.Interface{Name: "bond0", Enabled: true, Bond: &model.Bond{Members: []string{"eth1"}}},
		model.Interface{Name: "ppp0", Enabled: true, Zone: "wan", PPPoE: &model.PPPoE{Parent: "eth2"}},
		model.Interface{Name: "eth9", Enabled: true, Zone: "wan"},
	)
	for link, want := range map[string]string{
		"eth0": "wan", "br0": "lan", "bond0": "lan", "eth1": "lan", "ppp0": "wan", "eth2": "wan", "eth9": "wan", "eth7": "",
	} {
		if got := arrival.Zone(cfg, link); got != want {
			t.Errorf("Zone(%s) = %q, want %q", link, got, want)
		}
	}
	cfg.Interfaces[len(cfg.Interfaces)-1].Enabled = false
	if got := arrival.Zone(cfg, "eth9"); got != "" {
		t.Errorf("Zone of a disabled interface = %q, want none", got)
	}
}

// A disabled bridge or bond that still names a port carries nothing, so the
// port goes on to the session dialled over it.
func TestZonePassesOverADisabledCarrier(t *testing.T) {
	t.Parallel()
	cfg := lanWAN(lockout(), lockout())
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{Name: "br9", Zone: "lan", Bridge: &model.Bridge{Members: []string{"eth2"}}},
		model.Interface{Name: "bond9", Zone: "lan", Bond: &model.Bond{Members: []string{"eth3"}}},
		model.Interface{Name: "ppp0", Enabled: true, Zone: "wan", PPPoE: &model.PPPoE{Parent: "eth2"}},
		model.Interface{Name: "ppp1", Zone: "wan", PPPoE: &model.PPPoE{Parent: "eth3"}},
	)
	for link, want := range map[string]string{"eth2": "wan", "eth3": "", "br9": "", "ppp1": ""} {
		if got := arrival.Zone(cfg, link); got != want {
			t.Errorf("Zone(%s) = %q, want %q", link, got, want)
		}
	}
}

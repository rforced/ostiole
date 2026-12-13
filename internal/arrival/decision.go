package arrival

import (
	"net/netip"
	"slices"

	"ostiole/internal/model"
)

// Refusal is a zone whose list of management sources would cut the client
// off if the next configuration were applied.
type Refusal struct {
	// Index is the zone's place in the next configuration's zones.
	Index int
	Zone  string
	// Known is false when the arrival interface was not named, so the zone is
	// one the client may have come in through.
	Known bool
}

// Judge compares what the client is admitted by now with what it would be
// admitted by after the apply, and names the zones that would cut it off. A
// zone does only when the client gets in through it under the running
// configuration (anti-lockout on, with no list or one that holds it) and
// would not under the next (anti-lockout on, with a list that does not). An
// edit that leaves a zone's list as it was never refuses, nor does one an
// operator makes, who cannot change a list.
//
// The zone is the one the arrival interface is in under each configuration,
// through a bridge, a bond or a dialled session. When the interface is not
// known every zone with an interface under both is a candidate. A nil running
// configuration is a router that has none, whose bootstrap ruleset lets
// everybody in, or one whose running configuration is not known. Nothing is
// refused for the router itself.
func Judge(running, next *model.Config, res Result, client netip.Addr) []Refusal {
	if res.Self {
		return nil
	}
	client = client.Unmap().WithZone("")
	if res.Link != "" {
		zone := Zone(next, res.Link)
		zi := slices.IndexFunc(next.Zones, func(z model.Zone) bool { return z.Name == zone })
		if zi < 0 || !excludes(next, zone, client) {
			return nil
		}
		if running != nil && !running.ManagementAdmitsOn(Zone(running, res.Link), client) {
			return nil
		}
		return []Refusal{{Index: zi, Zone: zone, Known: true}}
	}
	var out []Refusal
	for zi, z := range next.Zones {
		if len(next.ZoneInterfaces(z.Name)) == 0 || !excludes(next, z.Name, client) {
			continue
		}
		if running != nil && (len(running.ZoneInterfaces(z.Name)) == 0 || !running.ManagementAdmitsOn(z.Name, client)) {
			continue
		}
		out = append(out, Refusal{Index: zi, Zone: z.Name})
	}
	return out
}

// excludes says whether a zone limits management to a list that leaves the
// client out.
func excludes(cfg *model.Config, zone string, client netip.Addr) bool {
	z, ok := cfg.Zone(zone)
	return ok && z.AntiLockout.Enabled && len(z.AntiLockout.Sources) > 0 && !cfg.ManagementAdmitsOn(zone, client)
}

// Zone is the zone of the interface a connection arrives on under a
// configuration: its own, or for a port of a bridge or a bond, or the link a
// session is dialled over, the one of the interface that carries its traffic,
// which is the one the ruleset sees. It is "" for an interface the
// configuration does not manage. A disabled interface carries nothing.
func Zone(cfg *model.Config, link string) string {
	carriers := map[string]string{}
	for _, in := range cfg.Interfaces {
		if in.Enabled {
			for _, m := range in.Members() {
				carriers[m] = in.Name
			}
		}
	}
	for _, in := range cfg.Interfaces {
		if in.Enabled && in.PPPoE != nil && in.PPPoE.Parent != "" {
			if _, taken := carriers[in.PPPoE.Parent]; !taken {
				carriers[in.PPPoE.Parent] = in.Name
			}
		}
	}
	for range len(cfg.Interfaces) + 1 {
		if i := slices.IndexFunc(cfg.Interfaces, func(i model.Interface) bool { return i.Enabled && i.Name == link }); i >= 0 && cfg.Interfaces[i].Zone != "" {
			return cfg.Interfaces[i].Zone
		}
		carrier, ok := carriers[link]
		if !ok {
			break
		}
		link = carrier
	}
	return ""
}

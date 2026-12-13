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
// through a bridge, a bond or a dialled session. One the next configuration
// tears down is judged by the zones of the ports it had. When the interface
// is not known, each enabled interface of the next configuration is a
// candidate, judged by the zone it is in under each, so a zone renamed or
// interfaces moved into another one are judged as if the name had stayed. A
// nil running configuration is a router that has none, whose bootstrap
// ruleset lets everybody in, or one whose running configuration is not known.
// Nothing is refused for the router itself.
func Judge(running, next *model.Config, res Result, client netip.Addr) []Refusal {
	if res.Self {
		return nil
	}
	client = client.Unmap().WithZone("")
	admitted := func(link string) bool {
		return running == nil || running.ManagementAdmitsOn(Zone(running, link), client)
	}
	var out []Refusal
	refuse := func(zone string, known bool) {
		zi := slices.IndexFunc(next.Zones, func(z model.Zone) bool { return z.Name == zone })
		if zi >= 0 && excludes(next, zone, client) && !slices.ContainsFunc(out, func(r Refusal) bool { return r.Index == zi }) {
			out = append(out, Refusal{Index: zi, Zone: zone, Known: known})
		}
	}
	if res.Link != "" {
		if admitted(res.Link) {
			for _, zone := range zonesAfter(running, next, res.Link) {
				refuse(zone, true)
			}
		}
		return out
	}
	for _, in := range next.Interfaces {
		if in.Enabled && admitted(in.Name) {
			refuse(Zone(next, in.Name), false)
		}
	}
	slices.SortFunc(out, func(a, b Refusal) int { return a.Index - b.Index })
	return out
}

// zonesAfter are the zones the traffic of a link is judged by under next: the
// link's own, or for a bridge, a bond or a dialled session that next has
// removed or disabled, those of the ports that carried it under running,
// which carry it then. A link next keeps with no zone has none.
func zonesAfter(running, next *model.Config, link string) []string {
	var out []string
	queue, seen := []string{link}, map[string]bool{}
	for len(queue) > 0 {
		link, queue = queue[0], queue[1:]
		if seen[link] {
			continue
		}
		seen[link] = true
		if zone := Zone(next, link); zone != "" {
			out = append(out, zone)
			continue
		}
		if running == nil || slices.ContainsFunc(next.Interfaces, func(i model.Interface) bool { return i.Enabled && i.Name == link }) {
			continue
		}
		if i := slices.IndexFunc(running.Interfaces, func(i model.Interface) bool { return i.Name == link }); i >= 0 {
			in := running.Interfaces[i]
			queue = append(queue, in.Members()...)
			if in.PPPoE != nil && in.PPPoE.Parent != "" {
				queue = append(queue, in.PPPoE.Parent)
			}
		}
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

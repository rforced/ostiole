package rulecheck

import (
	"slices"

	"ostiole/internal/model"
)

// openingHits are the settings that open the router to the internet with no
// rule written for it, all opens_wan:
//
//   - an enabled interface that sat in an external zone and is in a zone that is
//     not external now, because it moved or its zone is no longer external: what
//     is meant for the inside, a zone's accepts, DNS, DHCP and UPnP, now faces its
//     network (movedInside);
//   - anti-lockout that lets a management port in from outside where it did not
//     (exposure): on a zone that is external in the draft, a link its enabled
//     interfaces' traffic arrives on, and a port that is not zero, that was not
//     open before or was open to fewer sources. Reading it on the links, the
//     same way on both sides, keeps an uplink that changes shape over the same
//     links quiet (a PPPoE session, a VLAN, a bridge or a bond, forward, back,
//     renamed or nested), and raises a link that is new under a bridge or a bond.
//
// A zone gets one risk, whichever of these made it. Anti-lockout on an internal
// zone is not one.
func openingHits(saved, draft *model.Config) []hit {
	sl, dl := newLinks(saved), newLinks(draft)
	out := movedInside(saved, draft, sl, dl)
	was := exposure(saved, sl)
	web, ssh := draft.System.Management.WebPort != 0, draft.System.Management.SSHPort != 0
	for i := range draft.Zones {
		z := &draft.Zones[i]
		for k, sources := range doorsOf(draft, dl, z) {
			if before, open := covers(was, k); !open || wider(before, sources) {
				out = append(out, hit{KindZone, z.Name, z.Name, CodeOpensWAN, textAntiLockoutOutside(z.Name, web, ssh)})
				break
			}
		}
	}
	return out
}

// movedInside are the enabled interfaces whose zone was external and is
// internal now. An interface is read in the zone of its owner when it is a port:
// a bridge or a bond that lists it, or the PPPoE interface over it (links.go),
// so a port put under an inside bridge is one, and one put under an outside
// bridge or a PPPoE session in an outside zone is not. An interface left in no
// zone that nothing owns is not one: the renderer drops all traffic on it. Each
// is raised on the topmost interface that moved: a port whose owner moved
// inside is that owner's risk, when the owner held it before too. A port that
// another owner, or none, held before is its own.
func movedInside(saved, draft *model.Config, sl, dl links) []hit {
	var out []hit
	moved := map[string]bool{}
	for _, name := range sl.names() {
		if !sl.up(name) || !zoneExternal(saved, sl.zoneOf(name)) || !dl.up(name) {
			continue
		}
		if zone := dl.zoneOf(name); zone != "" && !zoneExternal(draft, zone) {
			moved[name] = true
			out = append(out, hit{KindInterface, name, zone, CodeOpensWAN, textInterfaceInside(name)})
		}
	}
	return slices.DeleteFunc(out, func(h hit) bool {
		return slices.ContainsFunc(dl.owners(h.id), func(owner string) bool {
			return moved[owner] && slices.Contains(sl.owners(h.id), owner)
		})
	})
}

func zoneExternal(cfg *model.Config, name string) bool {
	z, ok := cfg.Zone(name)
	return ok && z.External
}

// openKey is a management door: the link traffic arrives on, with its VLAN tags,
// and the port's role, "web" or "ssh", since a port that moves to another number
// is still the same door.
type openKey struct {
	at   arrival
	role string
}

// doorsOf are the doors a zone opens from outside, as the renderer writes its
// anti-lockout accepts: on an external zone with anti-lockout, for each link
// its enabled interfaces' traffic arrives on and each management port that is
// not zero, with the zone's source list, which is empty for any source.
func doorsOf(cfg *model.Config, l links, z *model.Zone) map[openKey][]string {
	out := map[openKey][]string{}
	if !z.External || !z.AntiLockout.Enabled {
		return out
	}
	m := cfg.System.Management
	for _, name := range cfg.ZoneInterfaces(z.Name) {
		for _, link := range l.arrivals(name) {
			if m.WebPort != 0 {
				out[openKey{link, "web"}] = z.AntiLockout.Sources
			}
			if m.SSHPort != 0 {
				out[openKey{link, "ssh"}] = z.AntiLockout.Sources
			}
		}
	}
	return out
}

// exposure is what each door is open to from outside, over every zone: a link
// that two zones open is open to the sources of both, or to any when either
// takes any.
func exposure(cfg *model.Config, l links) map[openKey][]string {
	out := map[openKey][]string{}
	for i := range cfg.Zones {
		for k, sources := range doorsOf(cfg, l, &cfg.Zones[i]) {
			if before, open := out[k]; open && (len(before) == 0 || len(sources) == 0) {
				out[k] = nil
			} else {
				out[k] = append(slices.Clone(before), sources...)
			}
		}
	}
	return out
}

// covers is what the saved exposure opens to a door of the draft: the sources of
// the same door when the saved side has it, else those of every door on the same
// link whose tag stack is nested with the draft's (nested), any source winning.
// A sibling VLAN at any depth is not the same door, and a door whose arrivals
// the walk gave up on is covered by none.
func covers(was map[openKey][]string, k openKey) (sources []string, open bool) {
	if k.at.tags == overflowTags {
		return nil, false
	}
	if ws, ok := was[k]; ok {
		return ws, true
	}
	for wk, ws := range was {
		if wk.role != k.role || wk.at.link != k.at.link || wk.at.tags == overflowTags || !nested(wk.at.tags, k.at.tags) {
			continue
		}
		if open && len(sources) == 0 || len(ws) == 0 {
			sources = nil
		} else {
			sources = append(sources, ws...)
		}
		open = true
	}
	return sources, open
}

// wider reports whether a list of anti-lockout sources lets in more than before:
// a list that was not empty is empty now, or holds a source it did not. Sources
// compare as canonical prefixes, as in narrower.
func wider(was, now []string) bool {
	if len(was) == 0 {
		return false
	}
	if len(now) == 0 {
		return true
	}
	have := map[string]bool{}
	for _, s := range was {
		have[canonSource(s)] = true
	}
	return slices.ContainsFunc(now, func(s string) bool { return !have[canonSource(s)] })
}

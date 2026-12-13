package rulecheck

import (
	"slices"

	"ostiole/internal/model"
)

// links reads which interface owns a port: a bridge or a bond that lists it, or
// the PPPoE interface that dials over it. A port has no zone of its own,
// validation sees to that; its traffic is read in its owner's.
type links struct {
	cfg     *model.Config
	masters map[string]string
}

func newLinks(cfg *model.Config) links {
	masters := cfg.MasterOf()
	for port, session := range cfg.PPPoEParents() {
		if _, taken := masters[port]; !taken {
			masters[port] = session
		}
	}
	return links{cfg, masters}
}

// names are the interfaces the configuration lists and the ports it names under
// a master without listing them, which validation allows.
func (l links) names() []string {
	var out []string
	for i := range l.cfg.Interfaces {
		out = append(out, l.cfg.Interfaces[i].Name)
	}
	var unlisted []string
	for port := range l.masters {
		if _, listed := l.cfg.Interface(port); !listed {
			unlisted = append(unlisted, port)
		}
	}
	slices.Sort(unlisted)
	return append(out, unlisted...)
}

// up reports whether the interface is not switched off. One the configuration
// does not list is a port, whose owner decides.
func (l links) up(name string) bool {
	in, listed := l.cfg.Interface(name)
	return !listed || in.Enabled
}

// zoneOf is the zone an interface's traffic is read in: its own, or that of the
// enabled interface that owns it, up the chain of a bond in a bridge. It is
// empty for one with none, and for a port whose owner, or whose owner's owner, is
// switched off or not listed.
func (l links) zoneOf(name string) string {
	seen := map[string]bool{}
	for !seen[name] {
		seen[name] = true
		if in, listed := l.cfg.Interface(name); listed && in.Zone != "" {
			return in.Zone
		}
		master, owned := l.masters[name]
		if !owned {
			return ""
		}
		if in, listed := l.cfg.Interface(master); !listed || !in.Enabled {
			return ""
		}
		name = master
	}
	return ""
}

// owners are the interfaces above a port, nearest first: the bridge, bond or
// PPPoE session that owns it, then the one that owns that.
func (l links) owners(name string) []string {
	var out []string
	seen := map[string]bool{name: true}
	for {
		master, owned := l.masters[name]
		if !owned || seen[master] {
			return out
		}
		seen[master] = true
		out = append(out, master)
		name = master
	}
}

// arrivals are the links an interface's traffic comes in on: the interface
// itself when it runs over nothing, else the arrivals of each of its ports. A
// link that is switched off brings in nothing.
//
// A VLAN arrives on its parent, so a VLAN added beside any interface that
// already opens a door on that parent (the parent or a sibling VLAN) reads as
// that door, though its tagged traffic was dropped before. That is accepted,
// to keep a switch of an uplink to a VLAN quiet.
func (l links) arrivals(name string) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(string)
	walk = func(name string) {
		if seen[name] || !l.up(name) {
			return
		}
		seen[name] = true
		ports := l.ports(name)
		if len(ports) == 0 {
			out = append(out, name)
		}
		for _, port := range ports {
			walk(port)
		}
	}
	walk(name)
	return out
}

// ports are the links an interface runs over: the members of a bridge or a
// bond, the link a PPPoE session is dialled over, the parent of a VLAN.
func (l links) ports(name string) []string {
	in, ok := l.cfg.Interface(name)
	if !ok {
		return nil
	}
	out := slices.Clone(in.Members())
	if in.PPPoE != nil && in.PPPoE.Parent != "" {
		out = append(out, in.PPPoE.Parent)
	}
	if in.VLAN != nil && in.VLAN.Parent != "" {
		out = append(out, in.VLAN.Parent)
	}
	return out
}

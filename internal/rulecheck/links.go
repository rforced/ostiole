package rulecheck

import (
	"slices"
	"strconv"
	"strings"

	"ostiole/internal/model"
)

// links reads which interface owns a port: a bridge or a bond that lists it, or
// the PPPoE interface that dials over it. A port has no zone of its own,
// validation sees to that; its traffic is read in its owner's.
type links struct {
	cfg     *model.Config
	masters map[string]string
	byName  map[string]*model.Interface
}

func newLinks(cfg *model.Config) links {
	masters := cfg.MasterOf()
	for port, session := range cfg.PPPoEParents() {
		if _, taken := masters[port]; !taken {
			masters[port] = session
		}
	}
	byName := make(map[string]*model.Interface, len(cfg.Interfaces))
	for i := range cfg.Interfaces {
		if _, dup := byName[cfg.Interfaces[i].Name]; !dup {
			byName[cfg.Interfaces[i].Name] = &cfg.Interfaces[i]
		}
	}
	return links{cfg, masters, byName}
}

// iface is the listed interface of that name, as Config.Interface finds it.
func (l links) iface(name string) (*model.Interface, bool) {
	in, ok := l.byName[name]
	return in, ok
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
		if _, listed := l.iface(port); !listed {
			unlisted = append(unlisted, port)
		}
	}
	slices.Sort(unlisted)
	return append(out, unlisted...)
}

// up reports whether the interface is not switched off. One the configuration
// does not list is a port, whose owner decides.
func (l links) up(name string) bool {
	in, listed := l.iface(name)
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
		if in, listed := l.iface(name); listed && in.Zone != "" {
			return in.Zone
		}
		master, owned := l.masters[name]
		if !owned {
			return ""
		}
		if in, listed := l.iface(master); !listed || !in.Enabled {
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

// arrival is a link traffic comes in on and the 802.1Q tags it carries, the
// IDs of the VLANs it passes outermost first and joined by dots, empty for none.
type arrival struct {
	link string
	tags string
}

// maxArrivalStates bounds the walk of arrivals, whose states multiply with the
// VLANs in a nest of bridges. overflowTags marks the arrival a walk that hit the
// bound ends with, which no door covers.
const (
	maxArrivalStates = 4096
	overflowTags     = "?"
)

// arrivals are the links an interface's traffic comes in on: the interface
// itself when it runs over nothing, else the arrivals of each of its ports. A
// link that is switched off brings in nothing. Each way down to a link with a
// different tag stack is its own arrival, and one that ends in a loop is not.
//
// A VLAN arrives on the link under it with its tag. A VLAN-filtering bridge
// carries only the default untagged PVID, so tagged arrivals stop there. A door
// covers another on the same link when one tag stack is a prefix of the other
// (covers), so a switch of an uplink to or from a VLAN, or from a VLAN to one
// nested in it, stays quiet; a sibling VLAN at any depth is new. An untagged
// door added to a link whose VLAN had one reads as that door, and is accepted.
func (l links) arrivals(name string) []arrival {
	var out []arrival
	seen := map[arrival]bool{}
	onPath := map[string]bool{}
	over := false
	var walk func(string, string)
	walk = func(name, tags string) {
		at := arrival{name, tags}
		if over || seen[at] || onPath[name] || !l.up(name) {
			return
		}
		if len(seen) >= maxArrivalStates {
			over = true
			return
		}
		seen[at] = true
		onPath[name] = true
		defer delete(onPath, name)
		in, _ := l.iface(name)
		if in != nil && in.Bridge != nil && in.Bridge.VLANFiltering && tags != "" {
			return
		}
		if in != nil && in.VLAN != nil {
			tags = strings.TrimSuffix(strconv.Itoa(int(in.VLAN.ID))+"."+tags, ".")
		}
		ports := l.ports(name)
		if len(ports) == 0 {
			out = append(out, arrival{name, tags})
		}
		for _, port := range ports {
			walk(port, tags)
		}
	}
	walk(name, "")
	if over {
		out = append(out, arrival{name, overflowTags})
	}
	return out
}

// nested reports whether one tag stack is the other, or starts with it: the
// empty stack is nested in all.
func nested(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	return a == "" || a == b || strings.HasPrefix(b, a+".")
}

// ports are the links an interface runs over: the members of a bridge or a
// bond, the link a PPPoE session is dialled over, the parent of a VLAN.
func (l links) ports(name string) []string {
	in, ok := l.iface(name)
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

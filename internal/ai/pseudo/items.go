package pseudo

import (
	"strings"

	"ostiole/internal/model"
)

func (m *Map) ref(by map[string]*entity, name string) *entity {
	e := by[name]
	if e == nil {
		e = m.nameEntity(name)
	}
	return e
}

func word(s string, ok ...string) string {
	for _, o := range ok {
		if s == o {
			return s
		}
	}
	return "unknown"
}

func (m *Map) portText(ports []string, refs *[]*entity) string {
	var out []string
	for _, p := range ports {
		p = strings.TrimSpace(p)
		if portRe.MatchString(p) {
			out = append(out, p)
			continue
		}
		e := m.nameEntity(p)
		*refs = append(*refs, e)
		out = append(out, e.tok)
	}
	return strings.Join(out, ", ")
}

const maxListed = 16

func (m *Map) endpoint(ep model.Endpoint, refs *[]*entity) (who, ports string) {
	var parts []string
	add := func(e *entity) {
		*refs = append(*refs, e)
		parts = append(parts, e.tok)
	}
	if ep.Self {
		parts = append(parts, "self")
	}
	if ep.Alias != "" {
		add(m.ref(m.aliases, ep.Alias))
	}
	if ep.Peer != "" {
		add(m.ref(m.peers, ep.Peer))
	}
	for i, s := range ep.Addresses {
		if i == maxListed {
			parts = append(parts, "and more")
			break
		}
		add(m.refAddress(s))
	}
	who = "any"
	if len(parts) > 0 {
		who = strings.Join(parts, ", ")
		if ep.NotAddresses {
			who = "not " + who
		}
	}
	switch {
	case ep.PortAlias != "":
		e := m.ref(m.aliases, ep.PortAlias)
		*refs = append(*refs, e)
		ports = e.tok
	case len(ep.Ports) > 0:
		ports = m.portText(ep.Ports, refs)
	}
	if ports != "" && ep.NotPorts {
		ports = "not " + ports
	}
	return who, ports
}

func enabled(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

func (m *Map) buildItems(cfg *model.Config) {
	type ruleItem struct {
		zone string
		item
	}
	rules := make([]ruleItem, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		e := m.mint(Rule)
		e.name, e.ruleZone = r.ID, r.Zone
		m.addName(e, r.ID, true)
		var refs []*entity
		z := m.ref(m.zones, r.Zone)
		refs = append(refs, z)
		head := z.tok
		if r.DestZone != "" {
			dz := m.ref(m.zones, r.DestZone)
			refs = append(refs, dz)
			head += " to " + dz.tok
		}
		src, sports := m.endpoint(r.Source, &refs)
		dst, dports := m.endpoint(r.Destination, &refs)
		parts := []string{head, word(string(r.Action), "accept", "drop", "reject"),
			word(string(r.Protocol), "any", "tcp", "udp", "tcp+udp", "icmp"), "from " + src}
		if sports != "" {
			parts = append(parts, "source ports "+sports)
		}
		if r.DestZone == "" || dst != "any" || dports != "" {
			parts = append(parts, "to "+dst)
		}
		if dports != "" {
			parts = append(parts, "ports "+dports)
		}
		if r.Schedule != "" {
			s := m.ref(m.scheds, r.Schedule)
			refs = append(refs, s)
			parts = append(parts, "schedule "+s.tok)
		}
		if r.Gateway != "" {
			g := m.ref(m.gws, r.Gateway)
			refs = append(refs, g)
			parts = append(parts, "gateway "+g.tok)
		}
		if r.Log {
			parts = append(parts, "logged")
		}
		parts = append(parts, enabled(r.Enabled))
		rules = append(rules, ruleItem{r.Zone, item{line: e.tok + ": " + strings.Join(parts, ", "), refs: refs}})
	}
	done := make([]bool, len(rules))
	for _, z := range cfg.Zones {
		for i, r := range rules {
			if !done[i] && r.zone == z.Name {
				done[i] = true
				m.rules = append(m.rules, r.item)
			}
		}
	}
	for i, r := range rules {
		if !done[i] {
			m.rules = append(m.rules, r.item)
		}
	}

	for _, f := range cfg.NAT.PortForwards {
		e := m.mint(Fwd)
		e.name, e.ruleZone = f.ID, f.Zone
		m.addName(e, f.ID, true)
		z := m.ref(m.zones, f.Zone)
		refs := []*entity{z}
		parts := []string{z.tok, word(string(f.Protocol), "any", "tcp", "udp", "tcp+udp", "icmp")}
		if p := m.portText(f.Ports, &refs); p != "" {
			parts = append(parts, "ports "+p)
		}
		t := m.refAddress(f.Target)
		refs = append(refs, t)
		to := "to " + t.tok
		if f.TargetPort != "" {
			to += " port " + m.portText([]string{f.TargetPort}, &refs)
		}
		parts = append(parts, to)
		if f.Reflection {
			parts = append(parts, "reflection")
		}
		parts = append(parts, enabled(f.Enabled))
		m.fwds = append(m.fwds, item{line: e.tok + ": " + strings.Join(parts, ", "), refs: refs})
	}

	for _, o := range cfg.NAT.Outbound.Rules {
		e := m.mint(ONat)
		e.name, e.ruleZone = o.ID, o.Zone
		m.addName(e, o.ID, true)
		z := m.ref(m.zones, o.Zone)
		refs := []*entity{z}
		parts := []string{z.tok, "from " + m.addrList(o.Source, &refs), "to " + m.addrList(o.Destination, &refs)}
		switch {
		case o.NoNAT:
			parts = append(parts, "no NAT")
		case o.Address != "":
			a := m.refAddress(o.Address)
			refs = append(refs, a)
			parts = append(parts, "translate to "+a.tok)
		default:
			parts = append(parts, "masquerade")
		}
		parts = append(parts, enabled(o.Enabled))
		m.onats = append(m.onats, item{line: e.tok + ": " + strings.Join(parts, ", "), refs: refs})
	}
}

func (m *Map) addrList(list []string, refs *[]*entity) string {
	if len(list) == 0 {
		return "any"
	}
	var out []string
	for i, s := range list {
		if i == maxListed {
			out = append(out, "and more")
			break
		}
		e := m.refAddress(s)
		*refs = append(*refs, e)
		out = append(out, e.tok)
	}
	return strings.Join(out, ", ")
}

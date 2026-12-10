package pseudo

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// MaxHosts and MaxItems cap the listed hosts and the listed rules, forwards
// and outbound rules together. ContextBudget leaves room for the system text
// and the question inside 48 KiB.
const (
	MaxHosts      = 400
	MaxItems      = 300
	ContextBudget = 40 << 10
	maxMembers    = 20
	maxPorts      = 30
)

// leaseOrder is where hosts that only a lease names start in the host order.
const leaseOrder = 1_000_000

type limits struct{ hosts, items, members, aliases, misc int }

// Context returns the entities, relations and existing items, and whether a cap cut anything.
func (m *Map) Context() (text string, truncated bool) {
	lim := limits{MaxHosts, MaxItems, maxMembers, 0, 0}
	for _, e := range m.ents {
		if e.kind == Alias {
			lim.aliases++
		}
		if isMisc(e) {
			lim.misc++
		}
	}
	for {
		text, truncated = m.render(lim)
		if len(text) <= ContextBudget {
			return text, truncated
		}
		switch {
		case lim.hosts > 0:
			lim.hosts = lim.hosts * 3 / 4
		case lim.items > 0:
			lim.items = lim.items * 3 / 4
		case lim.members > 0:
			lim.members /= 2
		case lim.aliases > 0:
			lim.aliases = lim.aliases * 3 / 4
		case lim.misc > 0:
			lim.misc = lim.misc * 3 / 4
		default:
			return text, true
		}
	}
}

// isMisc tells an entity that is always listed until the budget has taken
// everything else: the zones stay.
func isMisc(e *entity) bool {
	switch e.kind {
	case Iface, Sched, GW, Peer:
		return true
	case Net:
		return e.subnet
	case Domain:
		return e.router
	}
	return false
}

func familyOf(a netip.Addr) string {
	if a.Unmap().Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func (m *Map) render(lim limits) (string, bool) {
	cut := false
	show := map[*entity]bool{}
	aliases, misc := 0, 0
	for _, e := range m.ents {
		switch {
		case e.kind == Alias:
			show[e] = aliases < lim.aliases || e.touched
			aliases++
		case e.kind == Zone:
			show[e] = true
		case isMisc(e):
			show[e] = misc < lim.misc || e.touched
			misc++
			cut = cut || !show[e]
		default:
			show[e] = e.touched
		}
	}
	var hosts []*entity
	for _, e := range m.ents {
		if e.kind == Host {
			hosts = append(hosts, e)
		}
	}
	sort.SliceStable(hosts, func(i, j int) bool {
		a, b := hosts[i], hosts[j]
		if a.order >= leaseOrder && b.order >= leaseOrder && !a.seen.Equal(b.seen) {
			return a.seen.After(b.seen)
		}
		return a.order < b.order
	})
	for i, h := range hosts {
		if i < lim.hosts || h.touched {
			show[h] = true
		} else {
			cut = true
		}
	}
	remaining := lim.items
	itemLines := func(items []item) []string {
		var out []string
		for i, it := range items {
			if remaining == 0 {
				out = append(out, fmt.Sprintf("%d more not shown", len(items)-i))
				cut = true
				break
			}
			remaining--
			out = append(out, it.line)
			for _, r := range it.refs {
				show[r] = true
			}
		}
		return out
	}
	ruleLines, fwdLines, onatLines := itemLines(m.rules), itemLines(m.fwds), itemLines(m.onats)

	for _, e := range m.ents {
		cut = cut || e.kind == Alias && !show[e]
	}
	memberCut := map[*entity]int{}
	for _, e := range m.ents {
		if e.kind != Alias || !show[e] {
			continue
		}
		for i, mem := range e.members {
			if i >= lim.members {
				memberCut[e] = len(e.members) - i
				cut = true
				break
			}
			show[mem] = true
		}
	}
	for _, e := range m.ents {
		if !show[e] {
			continue
		}
		for _, d := range []*entity{e.of, e.in, e.under, e.parent, e.zone} {
			if d != nil {
				show[d] = true
			}
		}
	}

	var shown []*entity
	for _, k := range kindOrder {
		for _, e := range m.ents {
			if e.kind == k && show[e] && k&(Rule|Fwd|ONat) == 0 {
				shown = append(shown, e)
			}
		}
	}
	var ent, rel []string
	for _, e := range shown {
		if l := entityLine(e); l != "" {
			ent = append(ent, l)
		}
		rel = append(rel, m.relations(e, lim.members, memberCut, show)...)
	}
	rel = append(rel, m.clashes(show)...)

	var b strings.Builder
	block := func(title string, lines []string) {
		b.WriteString(title + "\n")
		for _, l := range lines {
			b.WriteString(l + "\n")
		}
	}
	if n := len(hosts); n > 0 {
		if shownHosts := countShown(hosts, show); shownHosts < n {
			ent = append(ent, fmt.Sprintf("%d more hosts not shown", n-shownHosts))
		}
	}
	block("Entities:", ent)
	block("Relations:", rel)
	items := []string{}
	if m.outMode != "" {
		items = append(items, "Outbound NAT mode: "+word(m.outMode, "automatic", "hybrid", "manual", "disabled"))
	}
	items = append(items, ruleLines...)
	items = append(items, fwdLines...)
	items = append(items, onatLines...)
	block("Existing items:", items)
	return b.String(), cut
}

func countShown(es []*entity, show map[*entity]bool) int {
	n := 0
	for _, e := range es {
		if show[e] {
			n++
		}
	}
	return n
}

func attrs(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return " (" + strings.Join(out, ", ") + ")"
}

func kindAttr(words []string) string {
	if len(words) == 0 {
		return ""
	}
	return "kind: " + strings.Join(words, ", ")
}

func entityLine(e *entity) string {
	switch e.kind {
	case Zone:
		side := "internal"
		if e.external {
			side = "external"
		}
		return e.tok + attrs(side, kindAttr(e.kinds))
	case Iface:
		return e.tok + attrs(e.ifType)
	case Net:
		return e.tok + attrs(familyOf(e.prefix.Addr()), "/"+strconv.Itoa(e.prefix.Bits()))
	case Host:
		src := "lease"
		switch e.source {
		case Static:
			src = "static"
		case Override:
			src = "override"
		}
		if e.admin == "" && e.source != Lease && len(e.addrs) == 0 {
			src = "lease"
		}
		return e.tok + attrs(src, kindAttr(e.kinds))
	case Addr:
		fam := familyOf(e.addr)
		if e.literal != "" {
			fam += " range"
		}
		vis := "public"
		if isPrivateAddr(e.addr) {
			vis = "private"
		}
		return e.tok + attrs(fam, vis)
	case Alias:
		n := "entries"
		if e.entries == 1 {
			n = "entry"
		}
		a := attrs(word(string(e.aliasType), "hosts", "ports", "geoip", "asn"), fmt.Sprintf("%d %s", e.entries, n))
		if len(e.ports) > 0 {
			ports := e.ports
			if len(ports) > maxPorts {
				ports = ports[:maxPorts]
			}
			a = a[:len(a)-1] + ": " + strings.Join(ports, ", ") + ")"
		}
		return e.tok + a
	case Domain:
		if e.router {
			return e.tok + " (this router's name)"
		}
		return e.tok
	case Name:
		if e.held {
			return e.tok + " (a word the user typed, withheld)"
		}
		return e.tok
	case Sched:
		days := "every day"
		if len(e.days) > 0 {
			days = strings.Join(e.days, ", ")
		}
		window := ""
		if e.start != "" {
			window = e.start + "-" + e.end
		}
		return e.tok + attrs(days, window)
	}
	return e.tok
}

// relations names what links an entity to others. A link to an entity the
// budget left out is not written: its stand-in would be undefined.
func (m *Map) relations(e *entity, members int, memberCut map[*entity]int, show map[*entity]bool) []string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	other := func(o *entity) bool { return o != nil && show[o] }
	switch e.kind {
	case Iface:
		if other(e.zone) {
			add("%s is in %s", e.tok, e.zone.tok)
		}
		for _, n := range e.members {
			if other(n) {
				add("%s is %s's subnet", n.tok, e.tok)
			}
		}
	case Net:
		if other(e.in) {
			add("%s is in %s", e.tok, e.in.tok)
		}
	case Host:
		seen := map[*entity]bool{}
		for _, a := range append(append([]netip.Addr(nil), e.addrs...), e.leaseAddrs...) {
			if n := m.containing(a, a.BitLen()); other(n) && !seen[n] {
				seen[n] = true
				add("%s is in %s", e.tok, n.tok)
			}
		}
	case Addr:
		if other(e.of) {
			add("%s is %s's address", e.tok, e.of.tok)
		}
		if other(e.in) {
			add("%s is in %s", e.tok, e.in.tok)
		}
	case Name:
		if other(e.under) {
			add("%s is a name under %s", e.tok, e.under.tok)
		}
	case GW, Peer:
		if other(e.parent) {
			add("%s is on %s", e.tok, e.parent.tok)
		}
	case Alias:
		if len(e.members) > 0 && members > 0 {
			var toks []string
			for i, mem := range e.members {
				if i >= members {
					break
				}
				toks = append(toks, mem.tok)
			}
			line := fmt.Sprintf("%s contains %s", e.tok, strings.Join(toks, ", "))
			if c := memberCut[e]; c > 0 {
				line += fmt.Sprintf(" and %d more", c)
			}
			out = append(out, line)
		}
	}
	return out
}

// clashes names the entities that share one name, so the model learns that a
// name in the question could mean either.
func (m *Map) clashes(show map[*entity]bool) []string {
	keys := make([]string, 0, len(m.idx))
	for k := range m.idx {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	seen := map[string]bool{}
	for _, k := range keys {
		cands := m.idx[k]
		if len(cands) < 2 {
			continue
		}
		best, _ := pick(cands)
		for _, c := range cands {
			if c.ent == best.ent || !show[c.ent] || !show[best.ent] {
				continue
			}
			line := fmt.Sprintf("%s and %s share one name", best.ent.tok, c.ent.tok)
			if !seen[line] {
				seen[line] = true
				out = append(out, line)
			}
		}
	}
	return out
}

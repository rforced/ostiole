package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// A configuration is read by every Ostiole that comes after the one that
// wrote it: the router's own file after an update, a revision in History,
// a backup, a draft from a page left open across an update. A change to
// its shape bumps SchemaVersion and adds a step to migrations that rewrites
// the version before, so the rest of the code only ever sees the current
// shape. Nothing is written back: the next save stores the new version,
// and until then a binary put back after a failed update still finds a
// file it can read.

// oldestMigrated is the version every release up to 1.4.0 wrote. Anything
// older is left for Validate to refuse.
const oldestMigrated = 6

// migrations[v] rewrites version v as version v+1.
var migrations = map[int]func(doc map[string]any){
	// 7 renamed the DNS resolver "validate" to "recursive".
	6: func(doc map[string]any) {
		if dns := object(doc, "services", "dns"); dns != nil && dns["resolver"] == "validate" {
			dns["resolver"] = string(ResolverRecursive)
		}
	},
	// 8 moved the DNS providers out of "acme", since dynamic DNS writes
	// through them as well.
	7: func(doc map[string]any) {
		acme := object(doc, "acme")
		if acme == nil {
			return
		}
		if providers, ok := acme["providers"]; ok {
			doc["dnsProviders"] = providers
			delete(acme, "providers")
		}
	},
	// 9 turned the proxy's zones into its access list: each zone one line
	// accepting HTTP, HTTPS and every route from anywhere, which opens what
	// the zone did.
	8: func(doc map[string]any) {
		proxy := object(doc, "services", "proxy")
		if proxy == nil {
			return
		}
		zones, _ := proxy["zones"].([]any)
		delete(proxy, "zones")
		var routes []any
		list, _ := proxy["routes"].([]any)
		for _, r := range list {
			if route, ok := r.(map[string]any); ok && route["id"] != nil {
				routes = append(routes, route["id"])
			}
		}
		var access []any
		seen := map[string]bool{}
		for _, z := range zones {
			name, ok := z.(string)
			if !ok || seen[name] {
				continue
			}
			seen[name] = true
			line := map[string]any{
				"id": name, "enabled": true, "zone": name, "action": string(ActionAccept),
				"ports": []any{ProxyPortHTTP, ProxyPortHTTPS}, "source": map[string]any{},
			}
			if len(routes) > 0 {
				line["routes"] = routes
			}
			access = append(access, line)
		}
		if len(access) > 0 {
			proxy["access"] = access
		}
	},
	// 10 gave the query log days, as every log in memory had, for hours:
	// rounded up, so nothing kept before goes early.
	9: func(doc map[string]any) {
		q := object(doc, "services", "dns", "queryLog")
		if q == nil {
			return
		}
		hours, _ := q["hours"].(json.Number)
		delete(q, "hours")
		if n, err := hours.Int64(); err == nil && n > 0 {
			q["days"] = json.Number(strconv.FormatInt((n+23)/24, 10))
		}
	},
	// 11 dropped a backup cron's directory: every one writes to the one
	// the unit opens. Backups already written elsewhere stay there.
	10: func(doc map[string]any) {
		crons, _ := doc["crons"].([]any)
		for _, c := range crons {
			if cron, ok := c.(map[string]any); ok {
				delete(cron, "directory")
			}
		}
	},
	// 12 dropped the Drupal, phpMyAdmin, cPanel and DokuWiki exclusion
	// sets. A profile keeps the other sets it loaded.
	11: func(doc map[string]any) {
		profiles, _ := object(doc, "services", "proxy")["wafProfiles"].([]any)
		for _, p := range profiles {
			profile, ok := p.(map[string]any)
			if !ok {
				continue
			}
			apps, _ := profile["applications"].([]any)
			var kept []any
			for _, app := range apps {
				switch app {
				case "drupal", "phpmyadmin", "cpanel", "dokuwiki":
				default:
					kept = append(kept, app)
				}
			}
			if len(kept) == 0 {
				delete(profile, "applications")
			} else {
				profile["applications"] = kept
			}
		}
	},
	// 13 replaced each log's days in memory with one setting under logging
	// for them all: the largest any log had.
	12: func(doc map[string]any) {
		var most int64
		for _, keys := range [][]string{
			{"system", "management", "firewallLog"},
			{"services", "dns", "queryLog"},
			{"services", "proxy", "events"},
			{"services", "proxy", "requests"},
			{"traffic", "destinations"},
			{"services", "dhcp", "log"},
			{"wireless", "log"},
			{"vpn", "wireguardLog"},
			{"vpn", "tailscaleLog"},
		} {
			l := object(doc, keys...)
			if l == nil {
				continue
			}
			days, _ := l["days"].(json.Number)
			delete(l, "days")
			if n, err := days.Int64(); err == nil && n > most {
				most = n
			}
		}
		if most > 0 && most != DefaultLogDays {
			if logging := makeObject(doc, "system", "logging"); logging != nil {
				logging["days"] = most
			}
		}
	},
	// 14 split DNS enforcement's exempt alias into clients and destinations;
	// the one there was matched clients. An alias's URL became one of its
	// entries, and the selection of a JSON list went.
	13: func(doc map[string]any) {
		if enforce := object(doc, "blocking", "enforce"); enforce != nil {
			if name, ok := enforce["exemptAlias"]; ok {
				enforce["exemptClients"] = name
				delete(enforce, "exemptAlias")
			}
		}
		aliases, _ := doc["aliases"].([]any)
		for _, item := range aliases {
			alias, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if u, _ := alias["url"].(string); u != "" && (alias["type"] == "hosts" || alias["type"] == "ports") {
				entries, _ := alias["entries"].([]any)
				alias["entries"] = append(entries, u)
			}
			delete(alias, "url")
			delete(alias, "select")
		}
	},
	// 15 made the destination zone a destination match, so it no longer
	// combines with destination addresses, an alias, a peer or self; the
	// zone goes, the addresses stay. Beside self the pair matched nothing,
	// so that rule is disabled rather than made to match the router.
	14: func(doc map[string]any) {
		rules, _ := doc["rules"].([]any)
		for _, item := range rules {
			rule, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if zone, _ := rule["destZone"].(string); zone == "" {
				continue
			}
			dest, _ := rule["destination"].(map[string]any)
			addresses, _ := dest["addresses"].([]any)
			alias, _ := dest["alias"].(string)
			peer, _ := dest["peer"].(string)
			self, _ := dest["self"].(bool)
			if self {
				rule["enabled"] = false
			}
			if len(addresses) > 0 || alias != "" || peer != "" || self {
				delete(rule, "destZone")
			}
		}
	},
	// 16 dropped the proxy's layer 4 routes and the access lines' names of
	// them. A line that named only routes opened nothing else, so it goes.
	15: func(doc map[string]any) {
		proxy := object(doc, "services", "proxy")
		if proxy == nil {
			return
		}
		delete(proxy, "routes")
		access, ok := proxy["access"].([]any)
		if !ok {
			return
		}
		kept := []any{}
		for _, item := range access {
			line, ok := item.(map[string]any)
			if !ok {
				kept = append(kept, item)
				continue
			}
			_, named := line["routes"]
			delete(line, "routes")
			if ports, _ := line["ports"].([]any); named && len(ports) == 0 {
				continue
			}
			kept = append(kept, line)
		}
		if len(kept) == 0 {
			delete(proxy, "access")
		} else {
			proxy["access"] = kept
		}
	},
	// 17 turned a zone's antiLockout into a block that can carry the
	// sources it is limited to. A value of any other type stays, for the
	// decoder to refuse.
	16: func(doc map[string]any) {
		zones, _ := doc["zones"].([]any)
		for _, item := range zones {
			zone, ok := item.(map[string]any)
			if !ok {
				continue
			}
			on, isBool := zone["antiLockout"].(bool)
			switch {
			case !isBool:
			case on:
				zone["antiLockout"] = map[string]any{"enabled": true}
			default:
				delete(zone, "antiLockout")
			}
		}
	},
	// 18 dropped the zone from stored IP addresses, keeping valid interface
	// zones on dialled fields and leaving secrets and passthrough fields
	// alone. Stripping can make a previously rejected setting, such as a
	// zoned IPv6 gateway, take effect at boot.
	17: migrateDropIPZones,
	// 19 broke stored interface parent loops so configurations that passed
	// version 18 still load once cycle validation refuses new loops.
	interfaceLoopStep: migrateBreakInterfaceCycles,
}

// Migrate brings a configuration written at an older version up to
// SchemaVersion. What it cannot bring up comes back as it was, for the
// decoder or Validate to report: JSON it cannot read, the current version
// or a newer one, and anything older than the first step.
func Migrate(raw []byte) []byte {
	var head struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &head) != nil || head.Version < oldestMigrated || head.Version >= SchemaVersion {
		return raw
	}
	// Numbers stay as written: through a float64 the large ones would round.
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		return raw
	}
	for v := head.Version; v < SchemaVersion; v++ {
		step, ok := migrations[v]
		if !ok {
			return raw
		}
		step(doc)
	}
	doc["version"] = SchemaVersion
	out, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return out
}

// ParseConfig reads a configuration written by this version or by one
// Migrate can bring up to it.
func ParseConfig(raw []byte) (*Config, error) {
	var cfg Config
	if err := json.Unmarshal(Migrate(raw), &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// object follows keys down doc, nil when one of them is not an object.
func object(doc map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		next, ok := doc[k].(map[string]any)
		if !ok {
			return nil
		}
		doc = next
	}
	return doc
}

// makeObject follows keys down doc as object does, making the objects that
// are missing; nil when one of them is something else.
func makeObject(doc map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		switch next := doc[k].(type) {
		case map[string]any:
			doc = next
		case nil:
			m := map[string]any{}
			doc[k] = m
			doc = m
		default:
			return nil
		}
	}
	return doc
}

type ipZoneKind int

const (
	ipZoneStrip ipZoneKind = iota
	ipZoneKeepRaw
	ipZoneDialIP
	ipZoneDNSServer
)

func migrateDropIPZones(doc map[string]any) {
	walkIPZones(doc, "", "", false)
	dedupeNTPServers(doc)
}

func classifyIPZoneKey(key, parent string, parentInArray bool) ipZoneKind {
	switch key {
	case "server", "nameserver", "args":
		return ipZoneKeepRaw
	case "upstreams", "dnsServers":
		return ipZoneDialIP
	case "servers":
		return ipZoneDNSServer
	case "host":
		if parent == "remotes" && parentInArray {
			return ipZoneDialIP
		}
		return ipZoneStrip
	}
	lower := strings.ToLower(key)
	if strings.Contains(lower, "password") ||
		strings.Contains(lower, "passphrase") ||
		strings.Contains(lower, "secret") ||
		strings.Contains(lower, "token") ||
		strings.Contains(lower, "hmac") ||
		strings.HasSuffix(lower, "key") ||
		strings.HasSuffix(lower, "keypem") ||
		strings.HasSuffix(lower, "keyid") {
		return ipZoneKeepRaw
	}
	return ipZoneStrip
}

func walkIPZones(v any, key, parent string, inArray bool) {
	switch x := v.(type) {
	case map[string]any:
		if key == "settings" {
			return
		}
		for k, child := range x {
			if s, ok := child.(string); ok {
				x[k] = rewriteIPZone(s, classifyIPZoneKey(k, key, inArray))
			} else {
				walkIPZones(child, k, key, false)
			}
		}
	case []any:
		for i, child := range x {
			if s, ok := child.(string); ok {
				x[i] = rewriteIPZone(s, classifyIPZoneKey(key, parent, false))
			} else {
				walkIPZones(child, key, parent, true)
			}
		}
	}
}

func parseZonedAddr(s string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		return addr, nil
	}
	// Retry without trimming the right so a whitespace-only zone still parses and strips.
	return netip.ParseAddr(strings.TrimLeftFunc(s, unicode.IsSpace))
}

func rewriteIPZone(s string, kind ipZoneKind) string {
	switch kind {
	case ipZoneKeepRaw:
		return s
	case ipZoneDNSServer:
		host, port, found := strings.Cut(s, "#")
		addr, err := parseZonedAddr(host)
		if err != nil || addr.Zone() == "" {
			return s
		}
		if _, err := ParseDNSServer(s); err == nil {
			return strings.TrimSpace(s)
		}
		stripped := addr.WithZone("").String()
		if found {
			if p, err := parsePort(port); err == nil {
				return stripped + "#" + strconv.Itoa(int(p))
			}
		}
		return stripped
	default:
		addr, err := parseZonedAddr(s)
		if err != nil || addr.Zone() == "" {
			return s
		}
		if kind == ipZoneDialIP {
			if _, err := ParseDialIP(s); err == nil {
				return strings.TrimSpace(s)
			}
		}
		return addr.WithZone("").String()
	}
}

func dedupeNTPServers(doc map[string]any) {
	ntp := object(doc, "services", "ntp")
	if ntp == nil {
		return
	}
	servers, ok := ntp["servers"].([]any)
	if !ok {
		return
	}
	seen := map[string]bool{}
	kept := make([]any, 0, len(servers))
	for _, item := range servers {
		entry, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		host, ok := entry["host"].(string)
		if !ok {
			kept = append(kept, item)
			continue
		}
		key := strings.ToLower(strings.TrimSpace(host))
		if key != "" && seen[key] {
			continue
		}
		if key != "" {
			seen[key] = true
		}
		kept = append(kept, item)
	}
	if len(kept) != len(servers) {
		ntp["servers"] = kept
	}
}

const (
	interfaceLoopStep     = 18
	maxInterfaceLoopEdits = 256
)

// InterfaceLoopEdit describes one edge removed to break a stored interface parent loop.
type InterfaceLoopEdit struct {
	Kind           Kind
	Interface      string
	Target         string
	VLANID         string
	ClearedPrimary bool
}

// String formats the edit as a short human-readable description.
func (e InterfaceLoopEdit) String() string {
	switch e.Kind {
	case KindVLAN:
		if e.VLANID != "" {
			return fmt.Sprintf("vlan parent %s id %s dropped from %s", e.Target, e.VLANID, e.Interface)
		}
		return fmt.Sprintf("vlan parent %s dropped from %s", e.Target, e.Interface)
	default:
		if e.ClearedPrimary {
			return fmt.Sprintf("member %s dropped from %s %s, which also clears its primary", e.Target, e.Kind, e.Interface)
		}
		return fmt.Sprintf("member %s dropped from %s %s", e.Target, e.Kind, e.Interface)
	}
}

// InterfaceLoopReport is what the version 18 to 19 migration would change on a config.
type InterfaceLoopReport struct {
	Edits       []InterfaceLoopEdit
	Unbreakable string
}

// InterfaceLoopEdits reports the interface loop rewrites Migrate would apply to raw.
func InterfaceLoopEdits(raw []byte) InterfaceLoopReport {
	var head struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &head) != nil || head.Version < oldestMigrated || head.Version > interfaceLoopStep {
		return InterfaceLoopReport{}
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		return InterfaceLoopReport{}
	}
	for v := head.Version; v < interfaceLoopStep; v++ {
		step, ok := migrations[v]
		if !ok {
			return InterfaceLoopReport{}
		}
		step(doc)
	}
	return planInterfaceLoopEdits(doc)
}

func migrateBreakInterfaceCycles(doc map[string]any) {
	report := planInterfaceLoopEdits(doc)
	if report.Unbreakable != "" || len(report.Edits) == 0 {
		return
	}
	applyInterfaceLoopEdits(doc, report.Edits)
}

type loopEdgeKind int

const (
	loopEdgeBridge loopEdgeKind = iota
	loopEdgeBond
	loopEdgeVLAN
	loopEdgePPPoE
)

type loopEdge struct {
	from       int
	to         int
	kind       loopEdgeKind
	targetName string
	removed    bool
}

type loopNode struct {
	name          string
	enabled       bool
	zone          string
	isBond        bool
	pureVLAN      bool
	vlanID        string
	bondPrimary   string
	bridgeMembers []string
	bondMembers   []string
	vlanParent    string
	pppoeParent   string
}

func hasNonNilKey(m map[string]any, key string) bool {
	v, ok := m[key]
	return ok && v != nil
}

func planInterfaceLoopEdits(doc map[string]any) InterfaceLoopReport {
	ifaces, ok := doc["interfaces"].([]any)
	if !ok || len(ifaces) == 0 {
		return InterfaceLoopReport{}
	}
	nodes := make([]loopNode, len(ifaces))
	index := make(map[string]int, len(ifaces))
	for i, item := range ifaces {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		if name == "" {
			continue
		}
		n := loopNode{name: name}
		n.enabled, _ = m["enabled"].(bool)
		n.zone, _ = m["zone"].(string)
		if bridge, ok := m["bridge"].(map[string]any); ok {
			if members, ok := bridge["members"].([]any); ok {
				for _, member := range members {
					if s, ok := member.(string); ok {
						n.bridgeMembers = append(n.bridgeMembers, s)
					}
				}
			}
		}
		if bond, ok := m["bond"].(map[string]any); ok {
			n.isBond = true
			n.bondPrimary, _ = bond["primary"].(string)
			if members, ok := bond["members"].([]any); ok {
				for _, member := range members {
					if s, ok := member.(string); ok {
						n.bondMembers = append(n.bondMembers, s)
					}
				}
			}
		}
		if vlan, ok := m["vlan"].(map[string]any); ok {
			n.vlanParent, _ = vlan["parent"].(string)
			if num, ok := vlan["id"].(json.Number); ok {
				n.vlanID = num.String()
			}
			// Tier 2 only strips a node whose sole kind block is vlan, so
			// removing it never turns a multi-kind node into another kind.
			n.pureVLAN = !hasNonNilKey(m, "pppoe") &&
				!hasNonNilKey(m, "bridge") &&
				!hasNonNilKey(m, "bond") &&
				!hasNonNilKey(m, "wireguard") &&
				!hasNonNilKey(m, "tailscale") &&
				!hasNonNilKey(m, "openvpn") &&
				!hasNonNilKey(m, "wireless")
		}
		if pppoe, ok := m["pppoe"].(map[string]any); ok {
			n.pppoeParent, _ = pppoe["parent"].(string)
		}
		nodes[i] = n
		if _, dup := index[name]; !dup {
			index[name] = i
		}
	}

	adj := make([][]loopEdge, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		if n.name == "" {
			continue
		}
		type edgeKey struct {
			kind loopEdgeKind
			to   int
		}
		seen := map[edgeKey]bool{}
		add := func(kind loopEdgeKind, target string) {
			if target == "" || target == n.name {
				return
			}
			to, ok := index[target]
			if !ok {
				return
			}
			k := edgeKey{kind: kind, to: to}
			if seen[k] {
				return
			}
			seen[k] = true
			adj[i] = append(adj[i], loopEdge{
				from:       i,
				to:         to,
				kind:       kind,
				targetName: target,
			})
		}
		for _, m := range n.bridgeMembers {
			add(loopEdgeBridge, m)
		}
		for _, m := range n.bondMembers {
			add(loopEdgeBond, m)
		}
		if n.vlanParent != "" {
			add(loopEdgeVLAN, n.vlanParent)
		}
		if n.pppoeParent != "" {
			add(loopEdgePPPoE, n.pppoeParent)
		}
	}

	state := make([]int, len(nodes))
	pos := make([]int, len(nodes))
	start := 0
	var edits []InterfaceLoopEdit
	for {
		cycle := findOneLoop(adj, state, pos, &start)
		if len(cycle) == 0 {
			return InterfaceLoopReport{Edits: edits}
		}
		loop := canonicalLoopString(nodes, cycle)
		hasVLANOrPPPoE := false
		for _, e := range cycle {
			if e.kind == loopEdgeVLAN || e.kind == loopEdgePPPoE {
				hasVLANOrPPPoE = true
				break
			}
		}
		if !hasVLANOrPPPoE {
			return InterfaceLoopReport{Unbreakable: "interface parent loop: " + loop}
		}

		var best1 *loopEdge
		for _, e := range cycle {
			var members []string
			switch e.kind {
			case loopEdgeBridge:
				members = nodes[e.from].bridgeMembers
			case loopEdgeBond:
				members = nodes[e.from].bondMembers
			default:
				continue
			}
			if !hasOtherDistinctMember(members, e.targetName) {
				continue
			}
			if best1 == nil || tier1Better(e, best1, nodes) {
				best1 = e
			}
		}

		var chosen *loopEdge
		if best1 != nil {
			chosen = best1
		} else {
			enslaved := enslavedInSnapshot(nodes, index)
			var best2 *loopEdge
			for _, e := range cycle {
				if e.kind != loopEdgeVLAN || !nodes[e.from].pureVLAN {
					continue
				}
				if best2 == nil || tier2Better(e, best2, nodes, enslaved) {
					best2 = e
				}
			}
			chosen = best2
		}

		if chosen == nil {
			return InterfaceLoopReport{Unbreakable: "interface parent loop: " + loop}
		}
		if len(edits) == maxInterfaceLoopEdits {
			return InterfaceLoopReport{Unbreakable: fmt.Sprintf("more than %d interface parent loops", maxInterfaceLoopEdits)}
		}

		switch chosen.kind {
		case loopEdgeBridge:
			edits = append(edits, InterfaceLoopEdit{
				Kind:      KindBridge,
				Interface: nodes[chosen.from].name,
				Target:    chosen.targetName,
			})
			nodes[chosen.from].bridgeMembers = filterOutMember(nodes[chosen.from].bridgeMembers, chosen.targetName)
		case loopEdgeBond:
			cleared := nodes[chosen.from].bondPrimary == chosen.targetName
			if cleared {
				nodes[chosen.from].bondPrimary = ""
			}
			edits = append(edits, InterfaceLoopEdit{
				Kind:           KindBond,
				Interface:      nodes[chosen.from].name,
				Target:         chosen.targetName,
				ClearedPrimary: cleared,
			})
			nodes[chosen.from].bondMembers = filterOutMember(nodes[chosen.from].bondMembers, chosen.targetName)
		case loopEdgeVLAN:
			edits = append(edits, InterfaceLoopEdit{
				Kind:      KindVLAN,
				Interface: nodes[chosen.from].name,
				Target:    chosen.targetName,
				VLANID:    nodes[chosen.from].vlanID,
			})
			nodes[chosen.from].pureVLAN = false
			nodes[chosen.from].vlanParent = ""
		}
		chosen.removed = true
	}
}

func findOneLoop(adj [][]loopEdge, state, pos []int, start *int) []*loopEdge {
	const (
		unvisited = 0
		visiting  = 1
		done      = 2
	)
	var stack []*loopEdge
	var found []*loopEdge

	var walk func(u int) bool
	walk = func(u int) bool {
		state[u] = visiting
		pos[u] = len(stack)
		stack = append(stack, nil)
		for i := range adj[u] {
			e := &adj[u][i]
			if e.removed {
				continue
			}
			stack[len(stack)-1] = e
			switch state[e.to] {
			case unvisited:
				if walk(e.to) {
					return true
				}
			case visiting:
				found = append([]*loopEdge(nil), stack[pos[e.to]:]...)
				return true
			}
		}
		stack = stack[:len(stack)-1]
		state[u] = done
		return false
	}

	for ; *start < len(adj); *start++ {
		if state[*start] == unvisited && walk(*start) {
			// Removing an edge cannot create a cycle, so done nodes stay done;
			// only the unfinished path on the stack needs revisiting.
			for _, e := range stack {
				state[e.from] = unvisited
			}
			return found
		}
	}
	return nil
}

func canonicalLoopString(nodes []loopNode, cycle []*loopEdge) string {
	minAt := 0
	for k := 1; k < len(cycle); k++ {
		if cycle[k].from < cycle[minAt].from {
			minAt = k
		}
	}
	names := make([]string, len(cycle)+1)
	for k := range cycle {
		names[k] = nodes[cycle[(minAt+k)%len(cycle)].from].name
	}
	names[len(cycle)] = names[0]
	return strings.Join(names, " -> ")
}

func hasOtherDistinctMember(members []string, drop string) bool {
	for _, m := range members {
		if m != "" && m != drop {
			return true
		}
	}
	return false
}

func filterOutMember(members []string, drop string) []string {
	kept := members[:0]
	for _, m := range members {
		if m != drop {
			kept = append(kept, m)
		}
	}
	return kept
}

func enslavedInSnapshot(nodes []loopNode, index map[string]int) []bool {
	enslaved := make([]bool, len(nodes))
	for i := range nodes {
		for _, m := range nodes[i].bridgeMembers {
			if to, ok := index[m]; ok {
				enslaved[to] = true
			}
		}
		for _, m := range nodes[i].bondMembers {
			if to, ok := index[m]; ok {
				enslaved[to] = true
			}
		}
		if nodes[i].pppoeParent != "" {
			if to, ok := index[nodes[i].pppoeParent]; ok {
				enslaved[to] = true
			}
		}
	}
	return enslaved
}

func tier1Better(a, b *loopEdge, nodes []loopNode) bool {
	aBond, bBond := nodes[a.to].isBond, nodes[b.to].isBond
	if aBond != bBond {
		return !aBond
	}
	return a.from < b.from
}

func tier2Better(a, b *loopEdge, nodes []loopNode, enslaved []bool) bool {
	ua, ub := a.from, b.from
	if enslaved[ua] != enslaved[ub] {
		return enslaved[ua]
	}
	if nodes[ua].enabled != nodes[ub].enabled {
		return !nodes[ua].enabled
	}
	aZoneless, bZoneless := nodes[ua].zone == "", nodes[ub].zone == ""
	if aZoneless != bZoneless {
		return aZoneless
	}
	return ua > ub
}

func applyInterfaceLoopEdits(doc map[string]any, edits []InterfaceLoopEdit) {
	ifaces, ok := doc["interfaces"].([]any)
	if !ok {
		return
	}
	byName := make(map[string]map[string]any, len(ifaces))
	for _, item := range ifaces {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		if name == "" {
			continue
		}
		if _, dup := byName[name]; !dup {
			byName[name] = m
		}
	}
	for _, e := range edits {
		m := byName[e.Interface]
		if m == nil {
			continue
		}
		switch e.Kind {
		case KindVLAN:
			delete(m, "vlan")
		case KindBridge, KindBond:
			key := "bridge"
			if e.Kind == KindBond {
				key = "bond"
			}
			block, ok := m[key].(map[string]any)
			if !ok {
				continue
			}
			if raw, ok := block["members"].([]any); ok {
				kept := make([]any, 0, len(raw))
				for _, item := range raw {
					if s, ok := item.(string); ok && s == e.Target {
						continue
					}
					kept = append(kept, item)
				}
				block["members"] = kept
			}
			if e.Kind == KindBond && e.ClearedPrimary {
				if p, ok := block["primary"].(string); ok && p == e.Target {
					delete(block, "primary")
				}
			}
		}
	}
}

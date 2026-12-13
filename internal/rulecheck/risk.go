package rulecheck

import (
	"slices"
	"strings"

	"ostiole/internal/model"
)

// The risk codes. OpensWAN and MayLockOut are warnings, AnyToAny and
// RouterItself read wide, and Closes and Opens are notes.
const (
	CodeOpensWAN     = "opens_wan"
	CodeMayLockOut   = "may_lock_out"
	CodeAnyToAny     = "any_to_any"
	CodeRouterItself = "router_itself"
	CodeCloses       = "closes"
	CodeOpens        = "opens"
)

// What a risk is about. The ID of a rule, a forward or a mapping is its id; of
// a zone or an interface its name. UPnP has none. Management is one of
// webPort, sshPort or sshPasswords, and a service is dns or ntp.
const (
	KindRule        = "rule"
	KindPortForward = "portForward"
	KindOneToOne    = "oneToOne"
	KindUPnP        = "upnp"
	KindZone        = "zone"
	KindInterface   = "interface"
	KindManagement  = "management"
	KindService     = "service"
)

// Risk is what one item of a configuration opens or may cut off. Codes are in
// the order above and Text holds one fixed sentence for each reason, naming
// the item by id or name and never holding a description.
type Risk struct {
	Kind  string   `json:"kind"`
	ID    string   `json:"id"`
	Zone  string   `json:"zone"`
	Codes []string `json:"codes"`
	Text  string   `json:"text"`
}

// codeOrder ranks the codes of one item.
var codeOrder = []string{CodeOpensWAN, CodeMayLockOut, CodeAnyToAny, CodeRouterItself, CodeCloses, CodeOpens}

// hit is one reason an item carries a code, before the reasons of an item are
// merged into its Risk.
type hit struct {
	kind, id, zone, code, text string
}

type hitKey struct{ kind, id, code string }

func (h hit) key() hitKey { return hitKey{h.kind, h.id, h.code} }

// Risks flags every enabled item of one configuration: an accept rule, a port
// forward or a 1:1 mapping in an external zone, UPnP, a block that may cut off
// the management ports, a rule that matches any source and destination or the
// router itself. A disabled item raises nothing.
func Risks(cfg *model.Config) []Risk {
	return merge(itemHits(cfg))
}

// itemHits are the risks of each enabled item of cfg, rules first, then
// forwards, mappings and UPnP, each in the order of the configuration.
func itemHits(cfg *model.Config) []hit {
	if cfg == nil {
		return nil
	}
	var out []hit
	alias := InConfig(cfg)
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		if !r.Enabled {
			continue
		}
		h := CheckRule(cfg, alias, r)
		add := func(on bool, code, text string) {
			if on {
				out = append(out, hit{KindRule, r.ID, r.Zone, code, text})
			}
		}
		add(h.OpensWAN, CodeOpensWAN, textRuleOpensWAN(r.ID, r.Zone))
		add(h.AnyToAny, CodeAnyToAny, textRuleAnyToAny(r.ID))
		add(h.RouterItself, CodeRouterItself, textRuleRouterItself(r.ID))
		add(h.MayLockOut, CodeMayLockOut, textRuleMayLockOut(r.ID, r.Zone))
	}
	for i := range cfg.NAT.PortForwards {
		f := &cfg.NAT.PortForwards[i]
		if !f.Enabled {
			continue
		}
		h := CheckForward(cfg, f)
		if h.OpensWAN {
			out = append(out, hit{KindPortForward, f.ID, f.Zone, CodeOpensWAN, textForwardOpensWAN(f.ID, f.Zone)})
		}
		if h.MayLockOut {
			out = append(out, hit{KindPortForward, f.ID, f.Zone, CodeMayLockOut, textForwardMayLockOut(f.ID)})
		}
	}
	for i := range cfg.NAT.OneToOne {
		m := &cfg.NAT.OneToOne[i]
		if !m.Enabled {
			continue
		}
		if z, ok := cfg.Zone(m.Zone); ok && z.External {
			out = append(out, hit{KindOneToOne, m.ID, m.Zone, CodeOpensWAN, textMappingOpensWAN(m.ID, m.Zone)})
		}
		// A mapping of the router's own address sends every port, the web UI's
		// and SSH's too, to the host inside.
		if a, err := model.ParseIP(m.External); err == nil && slices.Contains(routerAddrs(cfg), a.WithZone("")) {
			out = append(out, hit{KindOneToOne, m.ID, m.Zone, CodeMayLockOut, textMappingMayLockOut(m.ID)})
		}
	}
	if cfg.Services.UPnP.Enabled {
		out = append(out, hit{KindUPnP, "", "", CodeOpensWAN, textUPnPOpensWAN})
	}
	return out
}

// merge turns reasons into one Risk per item. A block that may cut off access
// is not also a note that something closes.
func merge(hits []hit) []Risk {
	type item struct{ kind, id string }
	var order []item
	byItem := map[item][]hit{}
	for _, h := range hits {
		k := item{h.kind, h.id}
		if _, seen := byItem[k]; !seen {
			order = append(order, k)
		}
		byItem[k] = append(byItem[k], h)
	}
	out := []Risk{}
	for _, k := range order {
		hs := byItem[k]
		if slices.ContainsFunc(hs, func(h hit) bool { return h.code == CodeMayLockOut }) {
			hs = slices.DeleteFunc(slices.Clone(hs), func(h hit) bool { return h.code == CodeCloses })
		}
		slices.SortStableFunc(hs, func(a, b hit) int {
			return slices.Index(codeOrder, a.code) - slices.Index(codeOrder, b.code)
		})
		r := Risk{Kind: k.kind, ID: k.id, Codes: []string{}}
		var text []string
		for _, h := range hs {
			if r.Zone == "" {
				r.Zone = h.zone
			}
			if !slices.Contains(r.Codes, h.code) {
				r.Codes = append(r.Codes, h.code)
			}
			if !slices.Contains(text, h.text) {
				text = append(text, h.text)
			}
		}
		r.Text = strings.Join(text, " ")
		out = append(out, r)
	}
	return out
}

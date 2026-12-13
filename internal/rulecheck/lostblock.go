package rulecheck

import "ostiole/internal/model"

// lostBlocks are the drop and reject rules of the saved configuration that held
// traffic back and are gone, disabled, turned into an accept or changed in the
// draft, where something can become live by it. Zone rules run in order and the
// first match decides, so taking a block away makes later accepts live. A block
// that only moved is a reorder, which is not checked. A changed block counts
// whole.
//
// A change counts when it can make the block hold less back: any field of the
// rule but its description, logging, priority and gateway, and drop against
// reject; or something it names that changed (blockReferencesWeakened): an
// alias edited so that more gets through, a schedule or a WireGuard peer that
// differs.
//
// Something can become live when the draft has an enabled accept in the zone
// that did not come before the block's old place (one that followed it, or a
// new one), or what the zone's chain accepts after its rules (zoneTailAccepts).
// No overlap is worked out.
func lostBlocks(saved, draft *model.Config) []hit {
	var out []hit
	draftRules := ruleIndex(draft)
	for i := range saved.Rules {
		b := &saved.Rules[i]
		if !b.Enabled || (b.Action != model.ActionDrop && b.Action != model.ActionReject) {
			continue
		}
		if d := draftRules[b.ID]; d != nil && same(blockShape(b), blockShape(d)) && !blockReferencesWeakened(saved, draft, b) {
			continue
		}
		if !liveAfter(saved, draft, i) {
			continue
		}
		external := false
		if z, ok := draft.Zone(b.Zone); ok {
			external = z.External
		}
		code := CodeOpens
		if external {
			code = CodeOpensWAN
		}
		out = append(out, hit{KindRule, b.ID, b.Zone, code, textLostBlock(b.ID, b.Zone, external)})
	}
	return out
}

// blockShape is a rule less what does not change which packets it holds back.
func blockShape(r *model.Rule) model.Rule {
	c := *r
	c.Description, c.Log, c.Priority, c.Gateway = "", false, "", ""
	if c.Action == model.ActionReject {
		c.Action = model.ActionDrop
	}
	return c
}

// liveAfter reports whether something in the draft can become live by the loss
// of the saved rule at index at.
func liveAfter(saved, draft *model.Config, at int) bool {
	b := &saved.Rules[at]
	before := map[string]bool{}
	for i := 0; i < at; i++ {
		if saved.Rules[i].Zone == b.Zone {
			before[saved.Rules[i].ID] = true
		}
	}
	for i := range draft.Rules {
		a := &draft.Rules[i]
		if a.Enabled && a.Action == model.ActionAccept && a.Zone == b.Zone && a.ID != b.ID && !before[a.ID] {
			return true
		}
	}
	return zoneTailAccepts(draft, b.Zone)
}

// zoneTailAccepts reports whether the zone's chain accepts something after the
// zone's own rules, where a block written above it narrows who may use it: a
// port forward or a 1:1 mapping, a reverse proxy access entry that accepts, the
// ports WireGuard and Tailscale are dialled on in an external zone with
// interfaces, and the jump to what UPnP opened when its external interface is in
// the zone.
func zoneTailAccepts(cfg *model.Config, zone string) bool {
	for i := range cfg.NAT.PortForwards {
		if f := &cfg.NAT.PortForwards[i]; f.Enabled && f.Zone == zone {
			return true
		}
	}
	for i := range cfg.NAT.OneToOne {
		if m := &cfg.NAT.OneToOne[i]; m.Enabled && m.Zone == zone {
			return true
		}
	}
	if len(cfg.ZoneInterfaces(zone)) > 0 {
		if cfg.ProxyEnabled() {
			for _, a := range cfg.Services.Proxy.Access {
				if a.Enabled && a.Zone == zone && a.Action == model.ActionAccept {
					return true
				}
			}
		}
		if z, ok := cfg.Zone(zone); ok && z.External && dialsIn(cfg) {
			return true
		}
	}
	u := cfg.Services.UPnP
	if in, ok := cfg.Interface(u.ExternalInterface); ok && u.Enabled && (u.IGD || u.PCP) && in.Zone == zone {
		return true
	}
	return false
}

// dialsIn reports whether an enabled WireGuard tunnel listens on a port, or an
// enabled Tailscale interface has one for peers to dial.
func dialsIn(cfg *model.Config) bool {
	for i := range cfg.Interfaces {
		in := &cfg.Interfaces[i]
		if in.Enabled && in.WireGuard != nil && in.WireGuard.ListenPort != 0 {
			return true
		}
	}
	ts, ok := cfg.TailscaleInterface()
	return ok && ts.Enabled && ts.Tailscale.Port != 0
}

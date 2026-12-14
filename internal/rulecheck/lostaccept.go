package rulecheck

import "ostiole/internal/model"

// lostAccepts are the accept rules of the saved configuration that reached the
// management ports and, in the draft, no longer do or let in less: the rule is
// gone, disabled or no longer an accept, no longer passes CoversManagement,
// loses a management port it covered (acceptPorts), has a destination that
// changed other than by plainly widening, sits in another zone, has a source
// that differs and is not open, or gained or changed a schedule or a limit. A
// lost rule is may_lock_out, or only a closes note when the zone's
// anti-lockout, with no source list, still keeps every management port it
// covered open. Over-warning is accepted. The ids it raised something for come
// back as well.
func lostAccepts(pc *pairCache) ([]hit, map[string]bool) {
	saved, draft := pc.saved.cfg, pc.draft.cfg
	var out []hit
	handled := map[string]bool{}
	draftRules := ruleIndex(draft)
	for i := range saved.Rules {
		s := &saved.Rules[i]
		if !s.Enabled || s.Action != model.ActionAccept || handled[s.ID] || !pc.saved.coversManagement(s) {
			continue
		}
		// A rule that matches no management port, as the renderer reads its
		// ports alias, never kept anyone in.
		if web, ssh := pc.saved.acceptPorts(s); !web && !ssh {
			continue
		}
		d := draftRules[s.ID]
		if d != nil && !acceptNarrowed(pc, s, d) {
			continue
		}
		handled[s.ID] = true
		if antiLockoutHolds(pc, s) {
			out = append(out, hit{KindRule, s.ID, s.Zone, CodeCloses, textLostAcceptKept(s.ID, s.Zone)})
			continue
		}
		out = append(out, hit{KindRule, s.ID, s.Zone, CodeMayLockOut, textLostAccept(s.ID)})
	}
	return out, handled
}

// acceptNarrowed reports whether d, the draft's rule for the saved accept s,
// is no longer the accept that let management in.
func acceptNarrowed(pc *pairCache, s, d *model.Rule) bool {
	saved, draft := pc.saved.cfg, pc.draft.cfg
	switch {
	case !d.Enabled, d.Action != model.ActionAccept, d.Zone != s.Zone:
		return true
	case !pc.draft.coversManagement(d):
		return true
	case pc.losesPort(s, d):
		return true
	case pc.destinationNarrowed(s, d):
		return true
	case !openSource(d.Source) && (!same(s.Source, d.Source) || pc.namesChangedAlias(s.Source, d.Source) || pc.namesChangedPeer(s.Source, d.Source)):
		return true
	case d.Schedule != "" && (d.Schedule != s.Schedule || scheduleChanged(saved, draft, d.Schedule)):
		return true
	case d.Limit != nil && (s.Limit == nil || *d.Limit != *s.Limit):
		return true
	}
	return false
}

// openSource is a source that holds nothing back: no addresses, alias, peer or
// ports, and not inverted. It is stricter than an open end of the review, which
// looks at addresses alone: a source port range is a way to narrow a rule.
func openSource(e model.Endpoint) bool {
	return len(e.Addresses) == 0 && e.Alias == "" && e.Peer == "" && !e.Self && !e.NotAddresses &&
		len(e.Ports) == 0 && e.PortAlias == "" && !e.NotPorts
}

func scheduleChanged(saved, draft *model.Config, name string) bool {
	was, _ := saved.Schedule(name)
	now, _ := draft.Schedule(name)
	if was == nil || now == nil {
		return was != now
	}
	a, b := *was, *now
	a.Description, b.Description = "", ""
	return !same(a, b)
}

// antiLockoutHolds reports whether, in the draft, the zone the saved rule sat in
// has anti-lockout on with no source list and every management port the rule
// covered is non-zero, so the built-in accept lets the admin in.
func antiLockoutHolds(pc *pairCache, s *model.Rule) bool {
	draft := pc.draft.cfg
	z := pc.draft.zones[s.Zone]
	if z == nil || !z.AntiLockout.Enabled || len(z.AntiLockout.Sources) != 0 {
		return false
	}
	web, ssh := pc.saved.acceptPorts(s)
	m := draft.System.Management
	return (!web || m.WebPort != 0) && (!ssh || m.SSHPort != 0)
}

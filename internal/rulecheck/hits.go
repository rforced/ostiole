package rulecheck

import "ostiole/internal/model"

// RuleHits are the checks one rule trips, whatever its place in the list. The
// caller decides whether a disabled rule counts.
type RuleHits struct {
	// OpensWAN: an accept rule in an external zone.
	OpensWAN bool
	// AnyToAny: an accept rule with any source and any destination.
	AnyToAny bool
	// RouterItself: the destination is this router.
	RouterItself bool
	// MayLockOut: a rule that is not an accept and sits in an anti-lockout
	// zone or covers the management ports.
	MayLockOut bool
}

// CheckRule reads one rule against cfg. A rule with a DestZone is never
// AnyToAny and never names the router: it is the "this zone may go out" rule.
func CheckRule(cfg *model.Config, alias Aliases, r *model.Rule) RuleHits {
	var h RuleHits
	z, _ := cfg.Zone(r.Zone)
	if r.Action == model.ActionAccept {
		h.OpensWAN = z != nil && z.External
		sv4, sv6 := AnyEndpoint(cfg, alias, r.Source)
		dv4, dv6 := AnyEndpoint(cfg, alias, r.Destination)
		h.AnyToAny = r.DestZone == "" && ((sv4 && dv4) || (sv6 && dv6))
	}
	h.RouterItself = r.DestZone == "" && NamesRouter(cfg, alias, r.Destination)
	h.MayLockOut = r.Action != model.ActionAccept && (z != nil && z.AntiLockout.Enabled || CoversManagement(cfg, alias, r))
	return h
}

// ForwardHits are the checks one port forward trips.
type ForwardHits struct {
	// OpensWAN: a forward in an external zone.
	OpensWAN bool
	// MayLockOut: a forward on the web or SSH port. A forward translates every
	// packet that enters its zone on its ports, the router's own included, so
	// it takes that port from the router.
	MayLockOut bool
}

// CheckForward reads one port forward against cfg.
func CheckForward(cfg *model.Config, f *model.PortForward) ForwardHits {
	z, ok := cfg.Zone(f.Zone)
	return ForwardHits{
		OpensWAN:   ok && z.External,
		MayLockOut: f.Protocol != model.ProtocolUDP && HoldsManagement(cfg, f.Ports, false),
	}
}

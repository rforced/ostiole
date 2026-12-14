package rulecheck

import (
	"context"
	"fmt"
	"slices"

	"ostiole/internal/model"
)

// Review finding codes.
const (
	CodeShadowed = "shadowed"
	CodeWANOpen  = "wan_open"
	CodeWide     = "wide"
)

// Review finding levels.
const (
	LevelWarning = "warning"
	LevelNote    = "note"
)

// Review finding reasons.
const (
	ReasonOverridden  = "overridden"
	ReasonRepeats     = "repeats"
	ReasonWide        = "wide"
	ReasonAnySource   = "any_source"
	ReasonLimited     = "limited"
	ReasonPortForward = "port_forward"
	ReasonOneToOne    = "one_to_one"
	ReasonUPnP        = "upnp"
)

// Review action names offered on findings.
const (
	ActionRemove    = "remove"
	ActionEdit      = "edit"
	ActionMoveAbove = "move_above"
)

// Reasons a rule is left out of the shadowing proof.
const (
	SkipDisabled        = "disabled"
	SkipMatchesNothing  = "matches_nothing"
	SkipPeer            = "peer"
	SkipGateway         = "gateway"
	SkipUnreadableAddr  = "unreadable_address"
	SkipUnreadablePorts = "unreadable_ports"
	SkipPairBudget      = "too_many_rules"
)

// Review work and output bounds.
const (
	MaxFindings      = 200
	MaxRulePairs     = 20000
	MaxReviewLookups = 2_000_000
)

// Report is the result of reviewing one configuration's rules, port forwards,
// 1:1 mappings and UPnP setting. Findings are ordered warnings first and notes
// last (with internal wide notes very last) and capped at MaxFindings.
type Report struct {
	Findings            []ReviewFinding `json:"findings"`
	NotJudged           map[string]int  `json:"notJudged"`
	PairBudgetExhausted bool            `json:"pairBudgetExhausted"`
}

// ReviewFinding is one issue found in a configuration. Text is a fixed
// sentence naming items by id or name only.
type ReviewFinding struct {
	Code    string         `json:"code"`
	Reason  string         `json:"reason"`
	Level   string         `json:"level"`
	Items   []ReviewItem   `json:"items"`
	Text    string         `json:"text"`
	Actions []ReviewAction `json:"actions"`
}

// ReviewItem names one rule, port forward or 1:1 mapping a finding is about.
type ReviewItem struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Zone string `json:"zone"`
}

// ReviewAction is one plain draft edit offered for a finding. Above is set
// only on ActionMoveAbove and names the earlier rule ID to move ahead of.
// Warn is CodeMayLockOut when moving a drop or reject above an accept can
// cut off access to the router.
type ReviewAction struct {
	Action string `json:"action"`
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	Above  string `json:"above,omitempty"`
	Warn   string `json:"warn,omitempty"`
}

type taggedFinding struct {
	finding  ReviewFinding
	moveRule *model.Rule
}

// Review checks a configuration for shadowed rules, WAN openings (external
// accept rules, port forwards, 1:1 mappings and UPnP) and wide any-to-any
// internal accepts. Shadow testing stops at MaxRulePairs rule pairs or
// MaxReviewLookups address/port lookups, marking the rest under SkipPairBudget
// with PairBudgetExhausted set. It checks ctx every 256 pairs in the shadow
// pass, every 256 rules in the WAN and wide pass, and while finishing kept
// findings; if ctx is cancelled it stops early and returns what it has
// collected so far together with ctx.Err() (also marking remaining shadow
// rules under SkipPairBudget with PairBudgetExhausted set when cancelled
// during the shadow pass). It never reads or depends on secrets.
func Review(ctx context.Context, cfg *model.Config) (Report, error) {
	rep := Report{
		Findings:  []ReviewFinding{},
		NotJudged: map[string]int{},
	}
	if cfg == nil {
		if ctx != nil && ctx.Err() != nil {
			return rep, ctx.Err()
		}
		return rep, nil
	}

	aliases := compileAliases(cfg)

	var zoneOrder []string
	byZone := map[string][]compiledRule{}
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		cr, skip := compileRule(cfg, aliases, r)
		if skip != "" {
			rep.NotJudged[skip]++
			continue
		}
		if _, seen := byZone[r.Zone]; !seen {
			zoneOrder = append(zoneOrder, r.Zone)
		}
		byZone[r.Zone] = append(byZone[r.Zone], cr)
	}

	var findings []taggedFinding
	var cache shadowCache
	var cancelErr error
	markBudget := func(zi, bi int) {
		rep.PairBudgetExhausted = true
		rem := len(byZone[zoneOrder[zi]]) - bi
		for _, oz := range zoneOrder[zi+1:] {
			if n := len(byZone[oz]); n > 1 {
				rem += n - 1
			}
		}
		if rem > 0 {
			rep.NotJudged[SkipPairBudget] += rem
		}
	}
	pairs := 0
	lookups := 0
	for zi, z := range zoneOrder {
		zs := byZone[z]
		for bi := 1; bi < len(zs); bi++ {
			b := zs[bi]
			for ai := 0; ai < bi; ai++ {
				if pairs&255 == 0 && ctx != nil && ctx.Err() != nil {
					cancelErr = ctx.Err()
					markBudget(zi, bi)
					goto finish
				}
				if pairs >= MaxRulePairs || lookups >= MaxReviewLookups {
					markBudget(zi, bi)
					goto afterShadow
				}
				pairs++
				a := zs[ai]
				sh, exhausted := shadows(&cache, a, b, &lookups, MaxReviewLookups)
				if exhausted {
					markBudget(zi, bi)
					goto afterShadow
				}
				if sh {
					findings = append(findings, shadowedFinding(a.rule, b.rule))
					break
				}
			}
		}
	}

afterShadow:
	if ctx != nil && ctx.Err() != nil {
		cancelErr = ctx.Err()
		goto finish
	}
	// WAN openings and wide rules.
	for i := range cfg.Rules {
		if i&255 == 0 && ctx != nil && ctx.Err() != nil {
			cancelErr = ctx.Err()
			goto finish
		}
		r := &cfg.Rules[i]
		if !r.Enabled || r.Action != model.ActionAccept {
			continue
		}
		z, _ := cfg.Zone(r.Zone)
		external := z != nil && z.External
		wide := isWideRule(cfg, aliases, r)
		if external {
			findings = append(findings, taggedFinding{finding: wanRuleFinding(cfg, aliases, r, wide)})
		} else if wide {
			findings = append(findings, taggedFinding{finding: ReviewFinding{
				Code:    CodeWide,
				Reason:  ReasonWide,
				Level:   LevelNote,
				Items:   []ReviewItem{{Kind: KindRule, ID: r.ID, Zone: r.Zone}},
				Text:    textReviewWide(r.ID, r.Zone),
				Actions: []ReviewAction{{Action: ActionEdit, Kind: KindRule, ID: r.ID}},
			}})
		}
	}
	for i := range cfg.NAT.PortForwards {
		f := &cfg.NAT.PortForwards[i]
		if !f.Enabled {
			continue
		}
		if z, ok := cfg.Zone(f.Zone); ok && z.External {
			findings = append(findings, taggedFinding{finding: ReviewFinding{
				Code:    CodeWANOpen,
				Reason:  ReasonPortForward,
				Level:   LevelWarning,
				Items:   []ReviewItem{{Kind: KindPortForward, ID: f.ID, Zone: f.Zone}},
				Text:    textForwardOpensWAN(f.ID, f.Zone),
				Actions: []ReviewAction{{Action: ActionEdit, Kind: KindPortForward, ID: f.ID}},
			}})
		}
	}
	for i := range cfg.NAT.OneToOne {
		m := &cfg.NAT.OneToOne[i]
		if !m.Enabled {
			continue
		}
		if z, ok := cfg.Zone(m.Zone); ok && z.External {
			findings = append(findings, taggedFinding{finding: ReviewFinding{
				Code:    CodeWANOpen,
				Reason:  ReasonOneToOne,
				Level:   LevelWarning,
				Items:   []ReviewItem{{Kind: KindOneToOne, ID: m.ID, Zone: m.Zone}},
				Text:    textMappingOpensWAN(m.ID, m.Zone),
				Actions: []ReviewAction{{Action: ActionEdit, Kind: KindOneToOne, ID: m.ID}},
			}})
		}
	}
	if cfg.Services.UPnP.Enabled {
		findings = append(findings, taggedFinding{finding: ReviewFinding{
			Code:    CodeWANOpen,
			Reason:  ReasonUPnP,
			Level:   LevelWarning,
			Items:   []ReviewItem{},
			Text:    textUPnPOpensWAN,
			Actions: []ReviewAction{{Action: ActionEdit, Kind: KindUPnP, ID: ""}},
		}})
	}

finish:
	slices.SortStableFunc(findings, func(a, b taggedFinding) int {
		return findingRank(a.finding) - findingRank(b.finding)
	})
	if len(findings) > MaxFindings {
		findings = findings[:MaxFindings]
	}
	if len(findings) > 0 {
		routers := routerAddrs(cfg)
		webPort, sshPort := managementPorts(cfg)
		rep.Findings = make([]ReviewFinding, 0, len(findings))
		for _, tf := range findings {
			if ctx != nil && ctx.Err() != nil {
				cancelErr = ctx.Err()
				break
			}
			f := tf.finding
			if tf.moveRule != nil && coversManagementWith(cfg, aliases, routers, webPort, sshPort, tf.moveRule) {
				for j := range f.Actions {
					if f.Actions[j].Action == ActionMoveAbove {
						f.Actions[j].Warn = CodeMayLockOut
					}
				}
			}
			rep.Findings = append(rep.Findings, f)
		}
	}
	return rep, cancelErr
}

func findingRank(f ReviewFinding) int {
	if f.Level == LevelWarning {
		return 0
	}
	if f.Code == CodeWide {
		return 2
	}
	return 1
}

func shadowedFinding(a, b *model.Rule) taggedFinding {
	items := []ReviewItem{
		{Kind: KindRule, ID: b.ID, Zone: b.Zone},
		{Kind: KindRule, ID: a.ID, Zone: a.Zone},
	}
	if a.Action == b.Action {
		return taggedFinding{finding: ReviewFinding{
			Code:    CodeShadowed,
			Reason:  ReasonRepeats,
			Level:   LevelNote,
			Items:   items,
			Text:    textReviewRepeats(b.ID, a.ID, b.Zone),
			Actions: []ReviewAction{{Action: ActionRemove, Kind: KindRule, ID: b.ID}},
		}}
	}
	actions := []ReviewAction{
		{Action: ActionRemove, Kind: KindRule, ID: b.ID},
		{Action: ActionEdit, Kind: KindRule, ID: b.ID},
	}
	var moveRule *model.Rule
	if b.Action != model.ActionAccept {
		actions = append(actions, ReviewAction{Action: ActionMoveAbove, Kind: KindRule, ID: b.ID, Above: a.ID})
		moveRule = b
	}
	return taggedFinding{
		finding: ReviewFinding{
			Code:    CodeShadowed,
			Reason:  ReasonOverridden,
			Level:   LevelWarning,
			Items:   items,
			Text:    textReviewOverridden(b.ID, a.ID, b.Zone),
			Actions: actions,
		},
		moveRule: moveRule,
	}
}

func wanRuleFinding(cfg *model.Config, compiled *compiledConfig, r *model.Rule, wide bool) ReviewFinding {
	item := []ReviewItem{{Kind: KindRule, ID: r.ID, Zone: r.Zone}}
	actions := []ReviewAction{{Action: ActionEdit, Kind: KindRule, ID: r.ID}}
	if wide {
		return ReviewFinding{
			Code:    CodeWANOpen,
			Reason:  ReasonWide,
			Level:   LevelWarning,
			Items:   item,
			Text:    textReviewWANWide(r.ID, r.Zone),
			Actions: actions,
		}
	}
	sv4, sv6 := anyEndpointCompiled(cfg, compiled, r.Source)
	if sv4 || sv6 || hasUnreadableAddr(compiled, r.Source) || isInvertedSource(compiled, r.Source) {
		return ReviewFinding{
			Code:    CodeWANOpen,
			Reason:  ReasonAnySource,
			Level:   LevelWarning,
			Items:   item,
			Text:    textReviewWANAnySource(r.ID, r.Zone),
			Actions: actions,
		}
	}
	return ReviewFinding{
		Code:    CodeWANOpen,
		Reason:  ReasonLimited,
		Level:   LevelNote,
		Items:   item,
		Text:    textReviewWANLimited(r.ID, r.Zone),
		Actions: actions,
	}
}

// isInvertedSource reports an inverted source on a WAN accept, whether written
// addresses, any address alias or a WireGuard peer: matching everything except
// a listed set is treated as any source on WAN.
func isInvertedSource(compiled *compiledConfig, e model.Endpoint) bool {
	if e.Self || !e.NotAddresses {
		return false
	}
	if e.Alias != "" {
		ca, ok := compiled.aliases[e.Alias]
		return ok && ca.typ.HoldsAddresses()
	}
	return e.Peer != "" || len(e.Addresses) > 0
}

func isWideRule(cfg *model.Config, compiled *compiledConfig, r *model.Rule) bool {
	if r.DestZone != "" {
		return false
	}
	sv4, sv6 := anyEndpointCompiled(cfg, compiled, r.Source)
	dv4, dv6 := anyEndpointCompiled(cfg, compiled, r.Destination)
	if (!sv4 || !dv4) && (!sv6 || !dv6) {
		return false
	}
	return r.Protocol == model.ProtocolAny || (endpointNoPorts(compiled, r.Source) && endpointNoPorts(compiled, r.Destination))
}

func endpointNoPorts(compiled *compiledConfig, e model.Endpoint) bool {
	if len(e.Ports) > 0 {
		return false
	}
	if e.PortAlias == "" {
		return true
	}
	ca, ok := compiled.aliases[e.PortAlias]
	return ok && ca.typ == model.AliasPorts && ca.emptyWritten && e.NotPorts
}

func textReviewOverridden(bID, aID, zone string) string {
	return fmt.Sprintf("Rule %s is never reached because earlier rule %s in zone %s matches the same traffic with a different action.", bID, aID, zone)
}

func textReviewRepeats(bID, aID, zone string) string {
	return fmt.Sprintf("Rule %s is never reached because earlier rule %s in zone %s already handles the same traffic.", bID, aID, zone)
}

func textReviewWANWide(id, zone string) string {
	return fmt.Sprintf("Rule %s lets traffic in from any source to any destination on the external zone %s.", id, zone)
}

func textReviewWANAnySource(id, zone string) string {
	return fmt.Sprintf("Rule %s lets traffic in from any source on the external zone %s.", id, zone)
}

func textReviewWANLimited(id, zone string) string {
	return fmt.Sprintf("Rule %s lets traffic in from limited sources on the external zone %s.", id, zone)
}

func textReviewWide(id, zone string) string {
	return fmt.Sprintf("Rule %s in zone %s lets any source reach any destination.", id, zone)
}

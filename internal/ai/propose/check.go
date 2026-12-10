package propose

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"ostiole/internal/model"
)

type placed struct {
	root string
	item int
}

// Check validates the proposal appended to a copy of the draft and returns
// the issues the draft did not already have. Every item goes at the end of
// its list, so a fault the draft had keeps its path.
func Check(draft *model.Config, p *Proposal) []model.Issue {
	known := map[string]bool{}
	for _, i := range issuesOf(draft) {
		known[i.Path+"\x00"+i.Message] = true
	}
	cp, roots := apply(draft, p)
	var out []model.Issue
	for _, i := range issuesOf(cp) {
		if known[i.Path+"\x00"+i.Message] {
			continue
		}
		out = append(out, locate(i, roots))
	}
	return append(append(out, outboundIssues(draft, p, out)...), urlIssues(p)...)
}

// outboundIssues refuses an enabled outbound rule in automatic mode, which
// ignores the rules written. Validate reports only the first enabled rule, so
// a draft that already has one would hide every new one.
func outboundIssues(draft *model.Config, p *Proposal, found []model.Issue) []model.Issue {
	if draft.NAT.Outbound.Mode != model.OutboundAutomatic {
		return nil
	}
	var out []model.Issue
	for i, it := range p.Items {
		path := fmt.Sprintf("items[%d]", i)
		if it.Kind == KindOutboundRule && it.Outbound.Enabled &&
			!slices.ContainsFunc(found, func(f model.Issue) bool { return f.Path == path }) {
			out = append(out, model.Issue{Path: path, Message: "automatic mode ignores the rules you write; switch outbound NAT to hybrid first"})
		}
	}
	return out
}

// urlIssues refuses a URL in a proposed alias: saved, it would make the
// router fetch a list the model chose.
func urlIssues(p *Proposal) []model.Issue {
	var out []model.Issue
	for i, it := range p.Items {
		if it.Kind != KindAlias || it.Alias.Type != model.AliasHosts && it.Alias.Type != model.AliasPorts {
			continue
		}
		for j, e := range it.Alias.Entries {
			if model.IsURLEntry(e) {
				out = append(out, model.Issue{
					Path:    fmt.Sprintf("items[%d].entries[%d]", i, j),
					Message: "the assistant does not add list URLs, since the router would fetch them from the internet; add the list yourself in Aliases",
				})
			}
		}
	}
	return out
}

func issuesOf(c *model.Config) []model.Issue {
	var ve *model.ValidationError
	if errors.As(c.Validate(), &ve) {
		return ve.Issues
	}
	return nil
}

func locate(i model.Issue, roots []placed) model.Issue {
	for _, r := range roots {
		if rest, ok := strings.CutPrefix(i.Path, r.root); ok && (rest == "" || rest[0] == '.' || rest[0] == '[') {
			return model.Issue{Path: fmt.Sprintf("items[%d]%s", r.item, rest), Message: i.Message}
		}
	}
	return model.Issue{Message: i.Message}
}

// apply clips the four lists so an append never writes into the draft's
// arrays, and gives new items ids the draft does not use.
func apply(draft *model.Config, p *Proposal) (*model.Config, []placed) {
	cp := *draft
	cp.Aliases = slices.Clip(draft.Aliases)
	cp.Rules = slices.Clip(draft.Rules)
	cp.NAT.PortForwards = slices.Clip(draft.NAT.PortForwards)
	cp.NAT.Outbound.Rules = slices.Clip(draft.NAT.Outbound.Rules)

	ruleIDs, fwdIDs, onatIDs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, r := range draft.Rules {
		ruleIDs[r.ID] = true
	}
	for _, f := range draft.NAT.PortForwards {
		fwdIDs[f.ID] = true
	}
	for _, o := range draft.NAT.Outbound.Rules {
		onatIDs[o.ID] = true
	}
	var roots []placed
	for i, it := range p.Items {
		switch it.Kind {
		case KindAlias:
			roots = append(roots, placed{fmt.Sprintf("aliases[%d]", len(cp.Aliases)), i})
			cp.Aliases = append(cp.Aliases, *it.Alias)
		case KindRule:
			r := *it.Rule
			r.ID = freshID(ruleIDs)
			roots = append(roots, placed{fmt.Sprintf("rules[%d]", len(cp.Rules)), i})
			cp.Rules = append(cp.Rules, r)
		case KindPortForward:
			f := *it.Forward
			f.ID = freshID(fwdIDs)
			roots = append(roots, placed{fmt.Sprintf("nat.portForwards[%d]", len(cp.NAT.PortForwards)), i})
			cp.NAT.PortForwards = append(cp.NAT.PortForwards, f)
		case KindOutboundRule:
			o := *it.Outbound
			o.ID = freshID(onatIDs)
			roots = append(roots, placed{fmt.Sprintf("nat.outbound.rules[%d]", len(cp.NAT.Outbound.Rules)), i})
			cp.NAT.Outbound.Rules = append(cp.NAT.Outbound.Rules, o)
		}
	}
	return &cp, roots
}

func freshID(used map[string]bool) string {
	for n := 1; ; n++ {
		if id := fmt.Sprintf("ai-%d", n); !used[id] {
			used[id] = true
			return id
		}
	}
}

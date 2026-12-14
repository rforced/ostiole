package explain

import (
	"ostiole/internal/ai/propose"
	"ostiole/internal/rulecheck"
)

// The caps of a review's subject: the full one, and the one sent when the
// context text is still over propose.MaxContext after every cut.
const (
	maxReviewFindings   = 30
	smallReviewFindings = 10
)

// reviewFinding is one finding of the rule review as it is sent: its code,
// reason, level and fixed text, together with the view rows of the items it
// names (with lists capped at maxListValues).
type reviewFinding struct {
	Code         string                 `json:"code"`
	Reason       string                 `json:"reason"`
	Level        string                 `json:"level"`
	Text         string                 `json:"text"`
	Rules        []propose.RuleView     `json:"rules,omitempty"`
	PortForwards []propose.ForwardView  `json:"portForwards,omitempty"`
	OneToOne     []propose.OneToOneView `json:"oneToOneNat,omitempty"`
	LeftOut      map[string]int         `json:"left out,omitempty"`
}

type reviewSubject struct {
	Findings            []reviewFinding `json:"findings"`
	NotJudged           map[string]int  `json:"notJudged,omitempty"`
	PairBudgetExhausted bool            `json:"pairBudgetExhausted,omitempty"`
	LeftOut             map[string]int  `json:"left out,omitempty"`
}

// Review builds the subject of an explanation of Ostiole's rule review: up to
// 30 findings (10 when overCap, the context text being still over
// propose.MaxContext after every cut), warnings first as rulecheck.Review
// orders them, each carrying the view rows of the items it names so the model
// still sees them when the context trimmed rules. Lists inside a row are cut
// to 50 values with a count. Any attached row with values that did not read
// adds the unread fact. A report with no findings is ErrNothingToExplain.
func Review(rep rulecheck.Report, v propose.ContextView, overCap bool) (Subject, error) {
	if len(rep.Findings) == 0 {
		return Subject{}, ErrNothingToExplain
	}

	rulesByID := make(map[string]propose.RuleView, len(v.Rules))
	for _, r := range v.Rules {
		if r.ID != "" {
			rulesByID[r.ID] = r
		}
	}
	forwardsByID := make(map[string]propose.ForwardView, len(v.PortForwards))
	for _, f := range v.PortForwards {
		if f.ID != "" {
			forwardsByID[f.ID] = f
		}
	}
	oneToOneByID := make(map[string]propose.OneToOneView, len(v.OneToOne))
	for _, m := range v.OneToOne {
		if m.ID != "" {
			oneToOneByID[m.ID] = m
		}
	}

	limit := maxReviewFindings
	if overCap {
		limit = smallReviewFindings
	}

	cut := false
	left := map[string]int{}
	findings := rep.Findings
	if n := len(findings) - limit; n > 0 {
		left["findings"] = n
		findings = findings[:limit]
		cut = true
	}

	sub := reviewSubject{
		Findings:            make([]reviewFinding, 0, len(findings)),
		PairBudgetExhausted: rep.PairBudgetExhausted,
	}
	for reason, count := range rep.NotJudged {
		if count <= 0 {
			continue
		}
		if sub.NotJudged == nil {
			sub.NotJudged = map[string]int{}
		}
		sub.NotJudged[boundLine(reason, maxRiskName, &cut)] = count
	}

	unparsed := 0
	seenUnparsed := map[string]bool{}
	countUnparsed := func(kind, id string, n int) {
		if n <= 0 {
			return
		}
		key := kind + "\x00" + id
		if seenUnparsed[key] {
			return
		}
		seenUnparsed[key] = true
		unparsed += n
	}

	for _, f := range findings {
		rf := reviewFinding{
			Code:   boundLine(f.Code, maxRiskName, &cut),
			Reason: boundLine(f.Reason, maxRiskName, &cut),
			Level:  boundLine(f.Level, maxRiskName, &cut),
			Text:   boundLine(f.Text, maxRiskText, &cut),
		}
		rowLeft := map[string]int{}
		for _, it := range f.Items {
			switch it.Kind {
			case rulecheck.KindRule:
				if r, ok := rulesByID[it.ID]; ok {
					capped, cl := capLists(r)
					rf.Rules = append(rf.Rules, capped)
					for k, n := range cl {
						rowLeft[k] += n
					}
					countUnparsed(it.Kind, it.ID, r.Unparsed)
				}
			case rulecheck.KindPortForward:
				if pf, ok := forwardsByID[it.ID]; ok {
					capped, cl := capLists(pf)
					rf.PortForwards = append(rf.PortForwards, capped)
					for k, n := range cl {
						rowLeft[k] += n
					}
					countUnparsed(it.Kind, it.ID, pf.Unparsed)
				}
			case rulecheck.KindOneToOne:
				if m, ok := oneToOneByID[it.ID]; ok {
					capped, cl := capLists(m)
					rf.OneToOne = append(rf.OneToOne, capped)
					for k, n := range cl {
						rowLeft[k] += n
					}
					countUnparsed(it.Kind, it.ID, m.Unparsed)
				}
			}
		}
		if len(rowLeft) > 0 {
			rf.LeftOut = rowLeft
			cut = true
		}
		sub.Findings = append(sub.Findings, rf)
	}
	if len(left) > 0 {
		sub.LeftOut = left
	}

	out := Subject{Text: compact(sub), Truncated: cut}
	if unparsed > 0 {
		out.Facts = []string{unreadFact(unparsed)}
	}
	return out, nil
}

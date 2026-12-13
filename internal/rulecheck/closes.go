package rulecheck

import "ostiole/internal/model"

// closesHits are the notes that something closes: an accept rule removed,
// disabled or no longer an accept, and a block that is new or newly enabled. The
// ids in handled were said already by a lost accept.
func closesHits(saved, draft *model.Config, handled map[string]bool) []hit {
	var out []hit
	savedRules, draftRules := ruleIndex(saved), ruleIndex(draft)
	for i := range saved.Rules {
		s := &saved.Rules[i]
		if !s.Enabled || s.Action != model.ActionAccept || handled[s.ID] {
			continue
		}
		if d := draftRules[s.ID]; d == nil || !d.Enabled || d.Action != model.ActionAccept {
			out = append(out, hit{KindRule, s.ID, s.Zone, CodeCloses, textClosesAccept(s.ID)})
		}
	}
	for i := range draft.Rules {
		d := &draft.Rules[i]
		if !d.Enabled || d.Action == model.ActionAccept {
			continue
		}
		if s := savedRules[d.ID]; s == nil || !s.Enabled {
			out = append(out, hit{KindRule, d.ID, d.Zone, CodeCloses, textClosesBlock(d.ID)})
		}
	}
	return out
}

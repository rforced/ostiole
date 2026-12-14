package rulecheck

import (
	"bytes"
	"encoding/json"

	"ostiole/internal/model"
)

// DraftRisks is what the draft adds to the saved configuration. It is the
// union of three sets:
//
//  1. every risk of the draft that the saved configuration does not hold,
//     keyed by kind, id and code;
//  2. every risk of the draft whose item differs between the two, or names an
//     alias whose entries differ;
//  3. the pair checks, which read both: an accept that kept you in is lost, a
//     block that held traffic back is lost, the management settings changed
//     for the worse, a setting opens the router to the internet, and an accept
//     or a block closes something.
//
// An item the draft disables has no risk of its own in sets 1 and 2. A nil
// saved configuration is an empty one.
//
// Both are compared as redacted copies, so a credential in a list URL never
// decides the answer: a viewer who posts the configuration they were shown
// cannot tell a right guess from a wrong one, and the explanation of a draft
// cannot tell that a secret was rotated.
func DraftRisks(saved, draft *model.Config) []Risk {
	if draft == nil {
		return []Risk{}
	}
	if saved == nil {
		saved = &model.Config{}
	}
	saved, draft = redacted(saved), redacted(draft)
	sc, dc := newConfigCache(saved), newConfigCache(draft)
	pc := newPairCache(sc, dc)
	known := map[hitKey]bool{}
	for _, h := range itemHits(saved, sc) {
		known[h.key()] = true
	}
	touched := touchedItems(pc)
	var hits []hit
	for _, h := range itemHits(draft, dc) {
		if !known[h.key()] || touched(h.kind, h.id) {
			hits = append(hits, h)
		}
	}
	lost, handled := lostAccepts(pc)
	hits = append(hits, lost...)
	hits = append(hits, lostBlocks(pc)...)
	hits = append(hits, settingsHits(saved, draft)...)
	hits = append(hits, openingHits(saved, draft)...)
	hits = append(hits, serviceHits(saved, draft)...)
	hits = append(hits, closesHits(saved, draft, handled)...)
	return merge(hits)
}

// redacted is cfg with its secrets blanked. A copy that cannot be made is an
// empty configuration, never cfg itself: the answer may be wrong then, but it
// does not depend on a secret.
func redacted(cfg *model.Config) *model.Config {
	if r := cfg.Redacted(); r != nil {
		return r
	}
	return &model.Config{}
}

// touchedItems answers whether an item of the draft differs from the saved
// one of the same kind and id, or, for a rule, names an alias, a schedule or a
// peer that differs. UPnP is one item.
func touchedItems(pc *pairCache) func(kind, id string) bool {
	saved, draft := pc.saved.cfg, pc.draft.cfg
	savedRules, draftRules := ruleIndex(saved), ruleIndex(draft)
	return func(kind, id string) bool {
		switch kind {
		case KindRule:
			was, now := savedRules[id], draftRules[id]
			return was == nil || now == nil || !same(was, now) || pc.referencesChanged(now)
		case KindPortForward:
			was, now := forwardByID(saved, id), forwardByID(draft, id)
			return was == nil || now == nil || !same(was, now)
		case KindOneToOne:
			was, now := mappingByID(saved, id), mappingByID(draft, id)
			return was == nil || now == nil || !same(was, now)
		case KindUPnP:
			return !same(saved.Services.UPnP, draft.Services.UPnP)
		}
		return true
	}
}

// ruleIndex finds a rule by id. The first of two with one id wins.
func ruleIndex(cfg *model.Config) map[string]*model.Rule {
	out := make(map[string]*model.Rule, len(cfg.Rules))
	for i := range cfg.Rules {
		if _, dup := out[cfg.Rules[i].ID]; !dup {
			out[cfg.Rules[i].ID] = &cfg.Rules[i]
		}
	}
	return out
}

func forwardByID(cfg *model.Config, id string) *model.PortForward {
	for i := range cfg.NAT.PortForwards {
		if cfg.NAT.PortForwards[i].ID == id {
			return &cfg.NAT.PortForwards[i]
		}
	}
	return nil
}

func mappingByID(cfg *model.Config, id string) *model.OneToOneNAT {
	for i := range cfg.NAT.OneToOne {
		if cfg.NAT.OneToOne[i].ID == id {
			return &cfg.NAT.OneToOne[i]
		}
	}
	return nil
}

// same compares two items as they are written, so a list that is empty on one
// side and missing on the other is no difference.
func same(a, b any) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

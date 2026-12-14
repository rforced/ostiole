package server

import (
	"reflect"

	"ostiole/internal/rulecheck"
)

func init() {
	coreAPITypes = append(coreAPITypes,
		reflect.TypeFor[configRisksReply](),
		reflect.TypeFor[rulecheck.Risk](),
		reflect.TypeFor[rulesReviewReply](),
		reflect.TypeFor[rulecheck.ReviewFinding](),
		reflect.TypeFor[rulecheck.ReviewItem](),
		reflect.TypeFor[rulecheck.ReviewAction](),
	)
}

// configRisksReply is what a draft opens or may lock out that the saved
// configuration does not. The page adds the fixed line about what is not
// checked.
type configRisksReply struct {
	Risks []rulecheck.Risk `json:"risks"`
}

// rulesReviewReply is what the rule review found in a draft, with counts of
// rules left out of the shadowing proof and whether the pair budget ran out.
type rulesReviewReply struct {
	rulecheck.Report
}

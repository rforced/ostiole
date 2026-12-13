package server

import (
	"reflect"

	"ostiole/internal/rulecheck"
)

func init() {
	coreAPITypes = append(coreAPITypes,
		reflect.TypeFor[configRisksReply](),
		reflect.TypeFor[rulecheck.Risk](),
	)
}

// configRisksReply is what a draft opens or may lock out that the saved
// configuration does not. The page adds the fixed line about what is not
// checked.
type configRisksReply struct {
	Risks []rulecheck.Risk `json:"risks"`
}

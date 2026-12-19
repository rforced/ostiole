package endpoint

// Effort is the reasoning effort a chat request asks for. The zero value is
// EffortLow, so settings saved before the choice existed keep their behaviour.
type Effort string

// The efforts an administrator can pick.
const (
	// EffortDefault sends no reasoning_effort, leaving it to the endpoint.
	EffortDefault Effort = "default"
	// EffortLow sends a low reasoning_effort.
	EffortLow Effort = "low"
	// EffortMedium sends a medium reasoning_effort.
	EffortMedium Effort = "medium"
	// EffortHigh sends a high reasoning_effort.
	EffortHigh Effort = "high"
)

// Efforts lists the efforts an administrator can pick.
func Efforts() []Effort { return []Effort{EffortDefault, EffortLow, EffortMedium, EffortHigh} }

// Valid reports whether e is one of the named efforts; the zero value is not.
func (e Effort) Valid() bool {
	switch e {
	case EffortDefault, EffortLow, EffortMedium, EffortHigh:
		return true
	}
	return false
}

// Effective resolves the zero value to EffortLow.
func (e Effort) Effective() Effort {
	if e == "" {
		return EffortLow
	}
	return e
}

// Wire is the reasoning_effort value sent, empty for EffortDefault.
func (e Effort) Wire() string {
	if e.Effective() == EffortDefault {
		return ""
	}
	return string(e.Effective())
}

// MaxTokens is the reply token cap for e. Reasoning tokens count against it,
// so a higher effort needs more room.
func (e Effort) MaxTokens() int {
	switch e {
	case EffortMedium:
		return 32000
	case EffortHigh:
		return 48000
	}
	return 16000
}

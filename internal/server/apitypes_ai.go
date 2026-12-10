package server

import (
	"reflect"
	"time"

	"ostiole/internal/ai"
)

var aiAPITypes = []reflect.Type{
	reflect.TypeFor[aiSettingsReply](),
	reflect.TypeFor[aiSettingsRequest](),
	reflect.TypeFor[aiKeyTestRequest](),
	reflect.TypeFor[aiKeyTestReply](),
	reflect.TypeFor[aiModel](),
	reflect.TypeFor[aiModelsReply](),
}

// aiSettingsReply is the AI assistant's state. An operator reads the first
// three, which is what the Ask AI button needs; an administrator gets the
// rest, from the cached catalog and never from DeepInfra. The key is in
// none of it.
type aiSettingsReply struct {
	Enabled bool `json:"enabled"`
	// Ready is on, with a key saved, and a model the catalog does not
	// refuse. A catalog that is not cached yet counts as fine; the ask
	// settles it.
	Ready bool   `json:"ready"`
	Model string `json:"model"`
	// KeySet says a key is saved. Administrators only.
	KeySet *bool `json:"keySet,omitempty"`
	// ModelState is what the cached catalog says of the model: ok,
	// deprecated, notZdr, or unknown when it is not cached. Administrators
	// only.
	ModelState ai.State `json:"modelState,omitempty"`
	// InPerM and OutPerM are dollars per million tokens, when the cached
	// catalog lists the model with a price. Administrators only.
	InPerM  *float64 `json:"inPerM,omitempty"`
	OutPerM *float64 `json:"outPerM,omitempty"`
}

// aiSettingsRequest saves the settings. A key is stored as sent, and only
// when one is; ClearKey removes it and turns the assistant off in the same
// write, without calling DeepInfra.
type aiSettingsRequest struct {
	Enabled  bool   `json:"enabled"`
	Model    string `json:"model"`
	Key      string `json:"key,omitempty"`
	ClearKey bool   `json:"clearKey,omitempty"`
}

// aiKeyTestRequest tests a key before it is saved; with none it tests the
// stored one.
type aiKeyTestRequest struct {
	Key string `json:"key,omitempty"`
}

// aiKeyTestReply is what testing a key found. Reason is auth, quota,
// upstream, timeout, canceled or config for a call that failed, format for
// a key of the wrong shape, and no_key when none is saved to test.
type aiKeyTestReply struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitempty"`
}

// aiModel is a model the assistant may use. Prices are dollars per million
// tokens, rounded to the cent, and zero when DeepInfra lists none.
type aiModel struct {
	ID        string  `json:"id"`
	InPerM    float64 `json:"inPerM"`
	OutPerM   float64 `json:"outPerM"`
	Context   int64   `json:"context"`
	Reasoning bool    `json:"reasoning"`
	Default   bool    `json:"default"`
}

// aiModelsReply is the cached list of models and when it was fetched. Both
// are empty before any fetch.
type aiModelsReply struct {
	Models    []aiModel  `json:"models"`
	FetchedAt *time.Time `json:"fetchedAt,omitempty"`
}

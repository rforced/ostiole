package server

import (
	"reflect"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
)

var aiAPITypes = []reflect.Type{
	reflect.TypeFor[aiSettingsReply](),
	reflect.TypeFor[aiSettingsRequest](),
	reflect.TypeFor[aiBasedOnRequest](),
	reflect.TypeFor[aiTestReply](),
	reflect.TypeFor[aiModel](),
	reflect.TypeFor[aiModelsReply](),
}

// aiSettingsReply is the AI assistant's state. An operator reads the first
// four fields, which is what the Ask AI button needs: the host is where a
// question goes, and the path may hold a tenant id. An administrator gets the
// rest. The key is in none of it.
type aiSettingsReply struct {
	Enabled bool `json:"enabled"`
	// Ready is on, which already means an endpoint, a model and a probed
	// mode are saved.
	Ready bool   `json:"ready"`
	Model string `json:"model"`
	// Host is the endpoint's host and port, without its path.
	Host string `json:"host"`
	// ReportReady says status reports are summarised: the assistant is on and
	// so is the report switch. Everyone this answers.
	ReportReady bool `json:"reportReady,omitempty"`
	// LogsReady says firewall log lines may be explained: the assistant is on
	// and so is the sendLogs switch. Everyone this answers.
	LogsReady bool `json:"logsReady,omitempty"`
	// LogAnalysisReady says log analysis may call the AI endpoint: the assistant
	// is on and so is the logAnalysis switch. Everyone this answers.
	LogAnalysisReady bool `json:"logAnalysisReady,omitempty"`
	// Report is the report switch as saved, which counts only while the
	// assistant is on. Administrators only.
	Report *bool `json:"report,omitempty"`
	// SendLogs is the firewall log lines switch as saved, which counts only
	// while the assistant is on. Administrators only.
	SendLogs *bool `json:"sendLogs,omitempty"`
	// LogAnalysis is the log analysis switch as saved, which counts only while
	// the assistant is on. Administrators only.
	LogAnalysis *bool `json:"logAnalysis,omitempty"`
	// Endpoint is the saved base URL, in its normal form; empty before one
	// is saved. Administrators only.
	Endpoint *string `json:"endpoint,omitempty"`
	// KeySet says a key is saved. Administrators only.
	KeySet *bool `json:"keySet,omitempty"`
	// Mode is the request shape the last probe found, empty when none has
	// run for these settings. Administrators only.
	Mode endpoint.Mode `json:"mode,omitempty"`
	// Effort is the saved reasoning effort, empty before an endpoint is
	// saved. Administrators only.
	Effort endpoint.Effort `json:"effort,omitempty"`
	// PlainHTTP says the endpoint's scheme is http. Administrators only.
	PlainHTTP *bool `json:"plainHttp,omitempty"`
	// Updated is the stamp of the last save, empty when never saved; a save
	// sends it back as basedOn. Administrators only.
	Updated *string `json:"updated,omitempty"`
	// Damaged says the settings file exists and could not be read, so the
	// assistant reads as not set up while the file may still hold a key; a
	// save with an empty endpoint clears it. Administrators only.
	Damaged bool `json:"damaged,omitempty"`
	// KeyCleared is set in the answer to a save that dropped the saved key
	// because the endpoint changed and no key was typed.
	KeyCleared bool `json:"keyCleared,omitempty"`
}

// aiSettingsRequest saves the settings. Endpoint and BasedOn are required: a
// request without them is 400, since an absent endpoint must never read as an
// empty one, which would drop the key. BasedOn is the Updated of the read the
// form was built from, empty when nothing was ever saved. A key is stored as
// sent, and only when one is; ClearKey removes it and turns the assistant off
// in the same write, without a call to the endpoint. Saving a different
// endpoint removes the saved key.
type aiSettingsRequest struct {
	Enabled  bool    `json:"enabled"`
	Endpoint *string `json:"endpoint"`
	Model    string  `json:"model"`
	BasedOn  *string `json:"basedOn"`
	Key      string  `json:"key,omitempty"`
	ClearKey bool    `json:"clearKey,omitempty"`
	// Report switches the summary of status reports; absent keeps the saved
	// one. It needs an endpoint, and works while the assistant is off.
	Report *bool `json:"report,omitempty"`
	// SendLogs switches sending firewall log lines to the endpoint; absent
	// keeps the saved one. It needs an endpoint, and works while the assistant
	// is off.
	SendLogs *bool `json:"sendLogs,omitempty"`
	// LogAnalysis switches sending log analysis digests to the endpoint; absent
	// keeps the saved one. It needs an endpoint, and works while the assistant
	// is off.
	LogAnalysis *bool `json:"logAnalysis,omitempty"`
	// Effort sets the reasoning effort; absent keeps the saved one. It needs
	// an endpoint.
	Effort *endpoint.Effort `json:"effort,omitempty"`
}

// aiBasedOnRequest is the optional body of a Test and of a model refresh:
// BasedOn is the Updated of the read the card was built from. When it is
// sent and the saved settings have another stamp, the answer is 409
// settings_changed before anything is dialled. No body, or no basedOn, asks
// for no such check.
type aiBasedOnRequest struct {
	BasedOn *string `json:"basedOn,omitempty"`
}

// aiTestReply is what probing the saved settings found. Mode is the request
// shape the endpoint accepted. Reason is auth, quota, model, too_small,
// request_refused, endpoint_refused, certificate, bad_reply, unknown_host,
// upstream, timeout or canceled for a probe that failed.
type aiTestReply struct {
	OK     bool          `json:"ok"`
	Mode   endpoint.Mode `json:"mode,omitempty"`
	Reason string        `json:"reason,omitempty"`
}

// aiModel is a model the endpoint listed.
type aiModel struct {
	ID string `json:"id"`
}

// aiModelsReply is the cached list of models and when it was fetched. State
// is none before any fetch for the saved endpoint, listed, or unlisted for an
// endpoint that has no model list. Skipped counts the entries left out because
// their id is missing or one Ostiole cannot use, and Truncated says the list
// was longer than what was read.
type aiModelsReply struct {
	Models    []aiModel      `json:"models"`
	State     ai.ModelsState `json:"state"`
	FetchedAt *time.Time     `json:"fetchedAt,omitempty"`
	Skipped   int            `json:"skipped"`
	Truncated bool           `json:"truncated"`
}

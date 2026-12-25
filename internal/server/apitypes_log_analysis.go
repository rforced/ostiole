package server

import (
	"reflect"
	"time"

	"ostiole/internal/loganalysis"
)

func init() {
	aiAPITypes = append(aiAPITypes,
		reflect.TypeFor[logAnalysisRequest](),
		reflect.TypeFor[logAnalysisAIRequest](),
		reflect.TypeFor[logAnalysisSourceInfo](),
		reflect.TypeFor[logAnalysisSourcesReply](),
		reflect.TypeFor[logAnalysisOutgoing](),
		reflect.TypeFor[logAnalysisStale](),
		reflect.TypeFor[loganalysis.AnalysisEntry](),
		reflect.TypeFor[loganalysis.Analysis](),
	)
}

// logAnalysisRequest starts a plain log analysis over window ("1h", "6h",
// "24h", "7d"; empty is "24h") across sources (empty picks every available,
// enabled source).
type logAnalysisRequest struct {
	Window  string   `json:"window,omitempty"`
	Sources []string `json:"sources,omitempty"`
}

// logAnalysisAIRequest asks the AI endpoint to analyse a kept plain analysis.
type logAnalysisAIRequest struct {
	PreviewHash string `json:"previewHash,omitempty"`
}

// logAnalysisSourceInfo reports whether one log source can be analysed now.
type logAnalysisSourceInfo struct {
	Source    string     `json:"source"`
	Available bool       `json:"available"`
	Enabled   bool       `json:"enabled"`
	Reason    string     `json:"reason,omitempty"`
	Held      int        `json:"held"`
	Oldest    *time.Time `json:"oldest,omitempty"`
}

// logAnalysisSourcesReply describes all three log sources and file logging state.
type logAnalysisSourcesReply struct {
	Sources []logAnalysisSourceInfo `json:"sources"`
	InFiles bool                    `json:"inFiles"`
}

// logAnalysisOutgoing is the exact system and user text an AI log analysis
// call would send, with its SHA-256 hash and whether the payload was trimmed.
type logAnalysisOutgoing struct {
	System    string `json:"system"`
	User      string `json:"user"`
	Hash      string `json:"hash"`
	Truncated bool   `json:"truncated"`
}

// logAnalysisStale is the 409 reply when previewHash no longer matches.
type logAnalysisStale struct {
	Error   string              `json:"error"`
	Code    string              `json:"code"`
	Preview logAnalysisOutgoing `json:"preview"`
}

package loganalysis

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"ostiole/internal/ai/propose"
	"ostiole/internal/model"
)

const (
	maxSummary        = 1500
	maxAnomalies      = 15
	maxAnomalyTitle   = 140
	maxAnomalyDetail  = 500
	maxAnomalyEvid    = 240
	maxTrafficSummary = 8
	maxTrafficLine    = 300
	maxRecs           = 10
	maxRecText        = 400
	maxCaveats        = 6
	maxCaveatText     = 300
)

// Decode errors.
var (
	// ErrBadReply means the model's answer did not match the schema.
	ErrBadReply = errors.New("loganalysis: the reply is not in the schema's shape")
	// ErrTruncated means the reply ended before its JSON object finished.
	ErrTruncated = errors.New("loganalysis: the reply ends before its JSON does")
)

type wireReply struct {
	Summary         string        `json:"summary"`
	Anomalies       []wireAnomaly `json:"anomalies"`
	TrafficSummary  []string      `json:"trafficSummary"`
	Recommendations []wireRec     `json:"recommendations"`
	Caveats         []string      `json:"caveats"`
}

type wireAnomaly struct {
	Source   string `json:"source"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence"`
}

type wireRec struct {
	Kind string `json:"kind"`
	Ref  string `json:"ref"`
	Text string `json:"text"`
}

// Decode strictly parses an AI reply, cleans and caps every string, validates
// recommendation references against cfg, and reports whether anything was cut.
func Decode(text []byte, cfg *model.Config) (*AIResult, error) {
	var w wireReply
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrTruncated
		}
		return nil, ErrBadReply
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) || w.Anomalies == nil || w.TrafficSummary == nil || w.Recommendations == nil || w.Caveats == nil {
		return nil, ErrBadReply
	}
	var cut bool
	out := &AIResult{
		State:           AIStateOK,
		Summary:         shorten(propose.Clean(w.Summary, true), maxSummary, &cut),
		Anomalies:       []AIAnomaly{},
		TrafficSummary:  []string{},
		Recommendations: []AIRecommendation{},
		Caveats:         []string{},
	}
	if out.Summary == "" {
		return nil, ErrBadReply
	}
	for _, a := range w.Anomalies {
		title := shorten(propose.Clean(a.Title, false), maxAnomalyTitle, &cut)
		detail := shorten(propose.Clean(a.Detail, false), maxAnomalyDetail, &cut)
		if title == "" || detail == "" {
			continue
		}
		if len(out.Anomalies) == maxAnomalies {
			cut = true
			break
		}
		src := validSource(propose.Clean(a.Source, false))
		out.Anomalies = append(out.Anomalies, AIAnomaly{
			Source:   src,
			Title:    title,
			Detail:   detail,
			Evidence: shorten(propose.Clean(a.Evidence, false), maxAnomalyEvid, &cut),
		})
	}
	for _, line := range w.TrafficSummary {
		t := shorten(propose.Clean(line, false), maxTrafficLine, &cut)
		if t == "" {
			continue
		}
		if len(out.TrafficSummary) == maxTrafficSummary {
			cut = true
			break
		}
		out.TrafficSummary = append(out.TrafficSummary, t)
	}
	known := knownRefs(cfg)
	for _, r := range w.Recommendations {
		t := shorten(propose.Clean(r.Text, false), maxRecText, &cut)
		if t == "" {
			continue
		}
		if len(out.Recommendations) == maxRecs {
			cut = true
			break
		}
		rec := AIRecommendation{Text: t}
		kind, ref := propose.Clean(r.Kind, false), propose.Clean(r.Ref, false)
		if known[kind][ref] {
			rec.Kind, rec.Ref = kind, ref
		}
		out.Recommendations = append(out.Recommendations, rec)
	}
	for _, c := range w.Caveats {
		t := shorten(propose.Clean(c, false), maxCaveatText, &cut)
		if t == "" {
			continue
		}
		if len(out.Caveats) == maxCaveats {
			cut = true
			break
		}
		out.Caveats = append(out.Caveats, t)
	}
	out.Cut = cut
	return out, nil
}

func validSource(s string) string {
	switch s {
	case SourceFirewall, SourceWAF, SourceRequests, SourceCrossLog:
		return s
	}
	return SourceCrossLog
}

func knownRefs(cfg *model.Config) map[string]map[string]bool {
	out := map[string]map[string]bool{
		"rule":      {},
		"site":      {},
		"waf":       {},
		"zone":      {},
		"interface": {},
	}
	if cfg == nil {
		return out
	}
	for _, r := range cfg.Rules {
		if r.ID != "" {
			out["rule"][r.ID] = true
		}
	}
	for _, s := range cfg.Services.Proxy.Sites {
		if s.ID != "" {
			out["site"][s.ID] = true
		}
	}
	for _, p := range cfg.Services.Proxy.Profiles {
		if p.ID != "" {
			out["waf"][p.ID] = true
		}
	}
	for _, z := range cfg.Zones {
		if z.Name != "" {
			out["zone"][z.Name] = true
		}
	}
	for _, in := range cfg.Interfaces {
		if in.Name != "" {
			out["interface"][in.Name] = true
		}
	}
	return out
}

func shorten(s string, maxRunes int, cut *bool) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	*cut = true
	return strings.TrimSpace(string([]rune(s)[:maxRunes]))
}

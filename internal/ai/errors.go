// Package ai talks to DeepInfra for the rule assistant: the chat call, the
// model catalog and the settings file. It is plain net/http with no SDK, so
// no environment, proxy or vendor header can reach a request, and nothing
// here keeps or logs what was asked or answered.
package ai

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Reason is why a call failed, in the terms a caller can act on.
type Reason string

// The reasons an Error carries.
const (
	// ReasonAuth is a key DeepInfra refused.
	ReasonAuth Reason = "auth"
	// ReasonQuota is an account that is out of credit.
	ReasonQuota Reason = "quota"
	// ReasonConfig is a request DeepInfra refused as malformed, or a model
	// it does not know.
	ReasonConfig Reason = "config"
	// ReasonUpstream is DeepInfra failing, or not being reachable.
	ReasonUpstream Reason = "upstream"
	// ReasonTimeout is no answer in time.
	ReasonTimeout Reason = "timeout"
	// ReasonTooLarge is a request over the model's context.
	ReasonTooLarge Reason = "tooLarge"
	// ReasonCanceled is a call its caller gave up on.
	ReasonCanceled Reason = "canceled"
)

// Error is a failed call. It holds what may be logged: the reason, the
// HTTP status, a code that passed a strict character check and DeepInfra's
// request id. Never the message or body of the reply, whose text can echo
// the request.
type Error struct {
	Reason    Reason
	Status    int
	Code      string
	RequestID string
	// RetryAfter is what a 429 asked for, zero otherwise.
	RetryAfter time.Duration
	// Cause is the transport failure, for errors.Is. It never holds a
	// reply body.
	Cause error
}

func (e *Error) Error() string {
	s := "deepinfra: " + string(e.Reason)
	if e.Status != 0 {
		s += " HTTP " + strconv.Itoa(e.Status)
	}
	if e.Code != "" {
		s += " " + e.Code
	}
	if e.RequestID != "" {
		s += " (request " + e.RequestID + ")"
	}
	return s
}

func (e *Error) Unwrap() error { return e.Cause }

// safeIdent keeps a code or request id only when it is at most 64 of
// [A-Za-z0-9._-] (lower case only for a code), so an upstream string cannot
// carry free text into a log line.
func safeIdent(s string, upper bool) string {
	if s == "" || len(s) > 64 {
		return ""
	}
	for _, c := range s {
		if !identRune(c, upper) {
			return ""
		}
	}
	return s
}

func retryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		return max(time.Duration(secs)*time.Second, 0)
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}

func identRune(c rune, upper bool) bool {
	return c == '-' || c == '_' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || upper && c >= 'A' && c <= 'Z'
}

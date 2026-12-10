package endpoint

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Reason is why a call failed, in the terms a caller can act on.
type Reason string

// The reasons an Error carries.
const (
	// ReasonAuth is a key the endpoint refused (401, 403).
	ReasonAuth Reason = "auth"
	// ReasonQuota is an account that is out of credit (402, or a 429 whose
	// code is insufficient_quota).
	ReasonQuota Reason = "quota"
	// ReasonModel is a model the endpoint does not know: a 404, or a refusal
	// whose code is model_not_found.
	ReasonModel Reason = "model"
	// ReasonRequest is a request the endpoint refused as malformed or not
	// supported (400, 422), other than for the context length.
	ReasonRequest Reason = "request_refused"
	// ReasonTooLarge is a request over the model's context (413, or a refusal
	// that names the context length).
	ReasonTooLarge Reason = "too_large"
	// ReasonEndpoint is a connection the caller's Permanent rule refused.
	ReasonEndpoint Reason = "endpoint_refused"
	// ReasonUpstream is the endpoint failing, being unreachable, or sending
	// something that is not a completion.
	ReasonUpstream Reason = "upstream"
	// ReasonBadReply is a probe answered with a 2xx whose text is not one
	// complete JSON object: a model that ignores the reply format, or answers
	// nothing, as against a server that is broken (ReasonUpstream).
	ReasonBadReply Reason = "bad_reply"
	// ReasonTimeout is no answer in time.
	ReasonTimeout Reason = "timeout"
	// ReasonCanceled is a call its caller gave up on.
	ReasonCanceled Reason = "canceled"
	// ReasonConfig is a request that could not be built: a bad schema or an
	// unknown mode. Nothing was sent.
	ReasonConfig Reason = "config"
)

// Error is a failed call. It holds what may be logged: the reason, the HTTP
// status, a code and a request id that passed a strict character check and do
// not hold the key. Never the message or body of the reply, whose text can
// echo the request.
type Error struct {
	Reason    Reason
	Status    int
	Code      string
	RequestID string
	// RetryAfter is what a 429 asked for, zero otherwise.
	RetryAfter time.Duration
	// UnknownHost says the endpoint's host name did not resolve (the
	// resolver answered that it does not exist). The reason stays
	// ReasonUpstream; the flag lets a caller say what to check.
	UnknownHost bool
	// Cause is the transport failure, for errors.Is. It never holds a reply
	// body.
	Cause error
}

func (e *Error) Error() string {
	s := "ai endpoint: " + string(e.Reason)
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

const (
	// minKeyRun is the length of a run of characters shared with the key that
	// makes cleanIdent drop a value.
	minKeyRun = 12
	// minKeyHeld is the shortest key whose presence inside a value drops it:
	// a one-letter key would drop nearly every id.
	minKeyHeld = 4
	// minValueHeld is the shortest value that a key holding it drops.
	minValueHeld = 4
)

// cleanIdent is safeIdent, and also drops what echoes the key: a proxy can
// write Authorization into a header or a code, and many keys fit the
// character set. A value goes when, without regard to case, it holds the key,
// a key of 8 characters or more holds it (a value of 4 or more), or it shares
// a run of 12 characters with the key: a prefix, a suffix or a cut do not hide
// a key. A key under 4 characters drops only a value that is the key.
func cleanIdent(s, key string, upper bool) string {
	s = safeIdent(s, upper)
	if s == "" || key == "" {
		return s
	}
	ls, lk := strings.ToLower(s), strings.ToLower(key)
	if len(lk) < minKeyHeld {
		// Too short to tell an echo from a coincidence: only the whole key.
		if ls == lk {
			return ""
		}
		return s
	}
	if strings.Contains(ls, lk) || len(lk) >= 8 && len(ls) >= minValueHeld && strings.Contains(lk, ls) {
		return ""
	}
	for i := 0; i+minKeyRun <= len(ls); i++ {
		if strings.Contains(lk, ls[i:i+minKeyRun]) {
			return ""
		}
	}
	return s
}

func identRune(c rune, upper bool) bool {
	return c == '-' || c == '_' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || upper && c >= 'A' && c <= 'Z'
}

func retryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		return time.Duration(max(min(secs, math.MaxInt32), 0)) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}

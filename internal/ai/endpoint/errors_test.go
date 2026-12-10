package endpoint

import (
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestErrorText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		e    Error
		want string
	}{
		{Error{Reason: ReasonTimeout}, "ai endpoint: timeout"},
		{Error{Reason: ReasonAuth, Status: 401, Code: "invalid_api_key", RequestID: "req-1"}, "ai endpoint: auth HTTP 401 invalid_api_key (request req-1)"},
		{Error{Reason: ReasonUpstream, Status: 502}, "ai endpoint: upstream HTTP 502"},
	} {
		if got := tc.e.Error(); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
	cause := errors.New("x")
	if !errors.Is(&Error{Reason: ReasonUpstream, Cause: cause}, cause) {
		t.Error("the cause is not reachable")
	}
}

func TestSafeIdent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in    string
		upper bool
		want  string
	}{
		{"abc-1_2.x", false, "abc-1_2.x"},
		{"Abc", false, ""},
		{"Abc", true, "Abc"},
		{"", false, ""},
		{strings.Repeat("a", 64), false, strings.Repeat("a", 64)},
		{strings.Repeat("a", 65), false, ""},
		{"a b", false, ""},
		{"a\nb", true, ""},
		{"é", true, ""},
	} {
		if got := safeIdent(tc.in, tc.upper); got != tc.want {
			t.Errorf("safeIdent(%q, %v) = %q, want %q", tc.in, tc.upper, got, tc.want)
		}
	}
}

const longKey = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcdefghijkl"

func TestCleanIdent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, in, key, want string
	}{
		{"no key", "abc", "", "abc"},
		{"unrelated", "req-1", "sk-example-key-123", "req-1"},
		{"is the key", "sk-example-key-123", "sk-example-key-123", ""},
		{"holds the key", "id-sk-example-key-123-x", "sk-example-key-123", ""},
		{"held by a long key", "example-key", "sk-example-key-123", ""},
		{"the start of a long key", "sk-exam", "sk-example-key-123", ""},
		{"held by a short key is kept", "ab", "xabcdef", "ab"},
		{"held by an 8 character key", "abcd", "xabcdefg", ""},
		{"too short to be held by a key", "abc", "xabcdefg", "abc"},
		{"a 4 character key inside the id", "id-abcd-1", "abcd", ""},
		{"a 3 character key inside the id is kept", "id-abc-1", "abc", "id-abc-1"},
		{"a 3 character key echoed whole", "abc", "abc", ""},
		{"a 3 character key echoed in another case", "ABC", "abc", ""},
		{"a one character key does not wipe ids", "invalid_api_key", "a", "invalid_api_key"},
		{"a one character key does not wipe request ids", "req-abc123", "a", "req-abc123"},
		{"a one character key echoed whole", "a", "a", ""},
		{"a short id in a long key is kept", "42", "sk-proj-4242-AbCdEfGh", "42"},
		{"a 3 character id in a long key is kept", "key", "sk-example-key-123", "key"},
		{"a 4 character id in a long key goes", "-key", "sk-example-key-123", ""},
		{"short key not in the id", "id-1", "abc", "id-1"},
		{"unsafe stays dropped", "a b", "zzz", ""},
		{"empty", "", "key-123456", ""},
		{"case folded", "sk-abcdef1234567890", "sk-AbCdEf1234567890", ""},
		{"upper cased", "SK-ABCDEF1234567890", "sk-AbCdEf1234567890", ""},
		{"a prefix and most of a long key", "Bearer-" + longKey[:40], longKey, ""},
		{"a cut from the middle of a long key", "x-" + longKey[10:35] + "-y", longKey, ""},
		{"a truncated long key", longKey[:30], longKey, ""},
		{"a suffix of a long key", "id." + longKey[len(longKey)-20:], longKey, ""},
		{"a run of 12 is enough", "id-sk-example-k", "sk-example-key-123", ""},
		{"a run of 11 is not", "id-sk-example-x", "sk-example-key-123", "id-sk-example-x"},
		{"a short key in the middle", "zzabcdefghzz", "abcdefgh", ""},
		{"a short key's run is too short", "zzabcdefgzz", "abcdefgh", "zzabcdefgzz"},
		{"unrelated beside a long key", "req-" + strings.Repeat("q", 40), longKey, "req-" + strings.Repeat("q", 40)},
	} {
		if got := cleanIdent(tc.in, tc.key, true); got != tc.want {
			t.Errorf("%s: cleanIdent(%q, %q) = %q, want %q", tc.name, tc.in, tc.key, got, tc.want)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"12", 12 * time.Second},
		{"-3", 0},
		{"junk", 0},
		{"99999999999999999999", 0},
		{"4294967296", 2147483647 * time.Second},
		{"99999999999999999", 2147483647 * time.Second},
		{now.Add(30 * time.Second).Format(http.TimeFormat), 30 * time.Second},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0},
	} {
		h := http.Header{}
		if tc.in != "" {
			h.Set("Retry-After", tc.in)
		}
		if got := retryAfter(h, now); got != tc.want {
			t.Errorf("retryAfter(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestStripFence(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`{"a":1}`:                 `{"a":1}`,
		"```json\n{\"a\":1}\n```": `{"a":1}`,
		"```\n{\"a\":1}\n```":     `{"a":1}`,
		"```{\"a\":1}```":         `{"a":1}`,
		"  ```json\n[1]\n```  ":   `[1]`,
		"```":                     "```",
		"``````":                  "",
		"text ``` mid":            "text ``` mid",
	} {
		if got := string(stripFence([]byte(in))); got != want {
			t.Errorf("stripFence(%q) = %q, want %q", in, got, want)
		}
	}
}

// The dialer wraps a resolver failure in the dial's own error, so the
// resolver's verdict has to be read first.
func TestRetryableConnReadsTheResolverThroughTheDial(t *testing.T) {
	t.Parallel()
	c := New(&http.Client{}, "https://api.example.com/v1", Options{Permanent: func(err error) bool { return errors.Is(err, errRefusedByRule) }})
	dial := func(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: err} }
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"a refused dial", dial(errors.New("connection refused")), true},
		{"a name that does not exist", dial(&net.DNSError{Err: "no such host", Name: "api.example.com", IsNotFound: true}), false},
		{"a resolver that is busy", dial(&net.DNSError{Err: "try again", Name: "api.example.com", IsTemporary: true}), true},
		{"a resolver that failed for good", dial(&net.DNSError{Err: "refused", Name: "api.example.com"}), false},
		{"a bare name that does not exist", &net.DNSError{Err: "no such host", IsNotFound: true}, false},
		{"a bare busy resolver", &net.DNSError{Err: "try again", IsTemporary: true}, true},
		{"a resolver that timed out", &net.DNSError{Err: "i/o timeout", IsTimeout: true}, true},
		{"a resolver that timed out under the dial", dial(&net.DNSError{Err: "i/o timeout", IsTimeout: true}), true},
		{"a missing name that also timed out", &net.DNSError{Err: "no such host", IsTimeout: true, IsNotFound: true}, false},
		{"a reset after the connection was up", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset")}, false},
		{"a dial the caller's rule refused", dial(errRefusedByRule), false},
		{"a dial timeout", dial(timeoutErr{}), false},
	} {
		if got := c.retryableConn(t.Context(), tc.err); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

package ai

import (
	"errors"
	"net"
	"testing"
)

// The dialer wraps a resolver failure in the dial's own error, so the
// resolver's verdict has to be read first.
func TestRetryableConnErrorReadsTheResolverThroughTheDial(t *testing.T) {
	t.Parallel()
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
		{"a reset after the connection was up", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset")}, false},
	} {
		if got := retryableConnError(t.Context(), tc.err); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

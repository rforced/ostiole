package server

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ostiole/internal/certs"
)

// newRedirectServer layers the listeners as Run does: TLS over the
// redirect over TCP.
func newRedirectServer(t *testing.T, logger *slog.Logger) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(Handler(Deps{}))
	srv.Listener = redirectListener{srv.Listener}
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = log.New(serverLog{logger}, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// plainRequest writes raw to addr and reads the answer.
func plainRequest(t *testing.T, addr, raw string) (*http.Response, error) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err == nil {
		resp.Body.Close()
	}
	return resp, err
}

func TestPlainHTTPIsRedirectedToHTTPS(t *testing.T) {
	t.Parallel()
	srv := newRedirectServer(t, slog.New(slog.DiscardHandler))
	addr := srv.Listener.Addr().String()
	resp, err := srv.Client().Get("http://" + addr + "/api/v1/health?x=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Request.URL.String() != "https://"+addr+"/api/v1/health?x=1" || resp.ProtoMajor != 2 {
		t.Errorf("ended at %s with %d over %s", resp.Request.URL, resp.StatusCode, resp.Proto)
	}
}

func TestPlainHTTPRedirectTarget(t *testing.T) {
	t.Parallel()
	srv := newRedirectServer(t, slog.New(slog.DiscardHandler))
	addr := srv.Listener.Addr().String()
	for _, tc := range []struct{ name, req, want string }{
		{"host and port kept", "GET /rules?tab=nat HTTP/1.1\r\nHost: fw.lan:9443\r\n\r\n", "https://fw.lan:9443/rules?tab=nat"},
		{"no host", "GET /x HTTP/1.0\r\n\r\n", "https://" + addr + "/x"},
		{"bad host", "GET / HTTP/1.1\r\nHost: evil.example/phish\r\n\r\n", "https://" + addr + "/"},
		{"no path", "OPTIONS * HTTP/1.1\r\nHost: fw.lan:9443\r\n\r\n", "https://fw.lan:9443/"},
	} {
		resp, err := plainRequest(t, addr, tc.req)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := resp.Header.Get("Location"); resp.StatusCode != http.StatusTemporaryRedirect || got != tc.want {
			t.Errorf("%s: %d to %q, want 307 to %q", tc.name, resp.StatusCode, got, tc.want)
		}
	}
}

// A redirect is routine and logs at debug. A client that speaks neither
// TLS nor HTTP failed its own handshake and logs at info.
func TestFailedHandshakesLogBelowError(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	srv := newRedirectServer(t, slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	addr := srv.Listener.Addr().String()
	if _, err := plainRequest(t, addr, "GET / HTTP/1.1\r\nHost: fw.lan\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if resp, err := plainRequest(t, addr, "\x00\r\n\r\n"); err == nil {
		t.Errorf("neither TLS nor HTTP answered %d", resp.StatusCode)
	}
	// Close waits for both connections, which log before they close.
	srv.Close()
	got := buf.String()
	if !strings.Contains(got, `level=DEBUG msg="http: TLS handshake error`) || !strings.Contains(got, `level=INFO msg="http: TLS handshake error`) || strings.Contains(got, "level=ERROR") {
		t.Errorf("log:\n%s", got)
	}
}

// A certificate the router cannot serve is its own fault and logs at
// error, since nothing else would say so; so does anything net/http says
// outside a handshake. A certificate the client refuses is the client's.
func TestHandshakeLogLevels(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		msg  string
		want string
	}{
		{"http: TLS handshake error from 192.0.2.10:40000: " + certs.ErrNoCertificate.Error(), "ERROR"},
		{"http: TLS handshake error from 192.0.2.10:40000: tls: peer doesn't support any of the certificate's signature algorithms", "ERROR"},
		{"http: TLS handshake error from 192.0.2.10:40000: local error: tls: internal error", "ERROR"},
		{"http: TLS handshake error from 192.0.2.10:40000: tls: failed to sign handshake: crypto/rsa: verification error", "ERROR"},
		{"http: Accept error: accept tcp [::]:9443: accept4: too many open files; retrying in 5ms", "ERROR"},
		{"http: TLS handshake error from 192.0.2.10:40000: remote error: tls: unknown certificate", "INFO"},
		{"http: TLS handshake error from 192.0.2.10:40000: EOF", "INFO"},
		{"http: TLS handshake error from 192.0.2.10:40000: tls: client offered only unsupported versions: [301]", "INFO"},
	} {
		var buf bytes.Buffer
		l := log.New(serverLog{slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))}, "", 0)
		l.Print(tc.msg)
		if !strings.Contains(buf.String(), "level="+tc.want+" ") {
			t.Errorf("%q logged as %s, want %s", tc.msg, buf.String(), tc.want)
		}
	}
}

// Through a real handshake, so a change in how Go reports a failed
// GetCertificate cannot quietly move the router's own fault below error.
func TestNoCertificateLogsAtError(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	srv := httptest.NewUnstartedServer(Handler(Deps{}))
	srv.Listener = redirectListener{srv.Listener}
	srv.Config.ErrorLog = log.New(serverLog{slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))}, "", 0)
	// httptest installs a certificate of its own, and Go asks
	// GetCertificate first only when the client names a server.
	srv.TLS = &tls.Config{GetCertificate: (&certs.Manager{}).GetCertificate}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{ServerName: "fw.example", InsecureSkipVerify: true})
	if err == nil {
		conn.Close()
		t.Fatal("the handshake succeeded with no certificate installed")
	}
	srv.Close()
	if got := buf.String(); !strings.Contains(got, "level=ERROR") || !strings.Contains(got, certs.ErrNoCertificate.Error()) {
		t.Errorf("log:\n%s", got)
	}
}

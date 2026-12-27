package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() { caddy.RegisterModule(websocketHandler{}) }

// defaultWriteTimeout caps a single write to a hijacked HTTP/1.1 WebSocket,
// matching Caddy's 60 s write_idle_timeout for HTTP/2 and HTTP/3. Without a
// limit, one stalled client blocks Caddy's reload close loop under its
// connections lock and leaves every other old tunnel behind it open.
const defaultWriteTimeout = time.Minute

// websocketHandler adapts WebSockets across protocols: it turns an HTTP/2 or
// HTTP/3 extended CONNECT into the HTTP/1.1 upgrade the WAF and backend expect,
// and bounds writes on hijacked HTTP/1.1 WebSockets so one stalled client
// cannot hold Caddy's reload close lock forever.
type websocketHandler struct {
	WriteTimeout caddy.Duration `json:"write_timeout,omitempty"`
}

func (h websocketHandler) writeTimeout() time.Duration {
	if h.WriteTimeout > 0 {
		return time.Duration(h.WriteTimeout)
	}
	return defaultWriteTimeout
}

// CaddyModule returns the Caddy module information.
func (websocketHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.ostiole_websocket",
		New: func() caddy.Module { return new(websocketHandler) },
	}
}

// ServeHTTP implements caddyhttp.MiddlewareHandler.
func (h websocketHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if websocketConnect(r) {
		key := make([]byte, 16)
		_, _ = rand.Read(key) // never fails
		up := r.WithContext(r.Context())
		up.Method = http.MethodGet
		up.Proto = "HTTP/2.0"
		if r.ProtoMajor == 3 {
			up.Proto = "HTTP/3.0"
		}
		up.Body, up.ContentLength = http.NoBody, 0
		up.Header = r.Header.Clone()
		up.Header.Del(":protocol")
		up.Header.Set("Upgrade", "websocket")
		up.Header.Set("Connection", "Upgrade")
		up.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key))
		return next.ServeHTTP(&upgradeWriter{ResponseWriter: w, r: r}, up)
	}
	if websocketUpgrade(r) {
		return next.ServeHTTP(&hijackWriter{ResponseWriter: w, timeout: h.writeTimeout()}, r)
	}
	return next.ServeHTTP(w, r)
}

// websocketUpgrade reports whether r is an HTTP/1.1 WebSocket upgrade, the
// only upgrade Caddy sends a close frame to on a reload.
func websocketUpgrade(r *http.Request) bool {
	return r.ProtoMajor == 1 &&
		headerHasToken(r.Header.Values("Connection"), "upgrade") &&
		headerHasToken(r.Header.Values("Upgrade"), "websocket")
}

func headerHasToken(vals []string, token string) bool {
	for _, v := range vals {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.Trim(part, " \t"), token) {
				return true
			}
		}
	}
	return false
}

// websocketConnect is the test Caddy's reverse proxy makes: quic-go puts the
// protocol in r.Proto, net/http in a header.
func websocketConnect(r *http.Request) bool {
	if r.Method != http.MethodConnect {
		return false
	}
	return r.ProtoMajor == 2 && r.Header.Get(":protocol") == "websocket" ||
		r.ProtoMajor == 3 && r.Proto == "websocket"
}

// upgradeWriter answers the CONNECT r with what was written for the upgrade:
// a 101 becomes a 200, after which Hijack hands out the stream.
type upgradeWriter struct {
	http.ResponseWriter
	r                            *http.Request
	answered, switched, hijacked bool
}

// Unwrap is for http.ResponseController.
func (w *upgradeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// WriteHeader implements http.ResponseWriter.
func (w *upgradeWriter) WriteHeader(code int) {
	if code == http.StatusSwitchingProtocols && !w.answered {
		h := w.Header()
		for name := range h {
			// Caddy writes Sec-WebSocket-Accept in a casing Del misses.
			switch strings.ToLower(name) {
			// A length is wrong on a 101 already, and on a 200 it would end
			// the tunnel.
			case "upgrade", "connection", "sec-websocket-accept", "content-length":
				delete(h, name)
			}
		}
		w.switched = true
		code = http.StatusOK
	}
	w.answered = w.answered || code >= http.StatusOK
	w.ResponseWriter.WriteHeader(code)
}

// Write implements http.ResponseWriter.
func (w *upgradeWriter) Write(p []byte) (int, error) {
	if w.hijacked {
		return 0, http.ErrHijacked
	}
	w.answered = true
	return w.ResponseWriter.Write(p)
}

// Hijack implements http.Hijacker. Without the backend's 101 there is no
// tunnel: the response is one the WAF has to read to the end.
func (w *upgradeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	switch {
	case w.hijacked:
		return nil, nil, http.ErrHijacked
	case !w.switched:
		return nil, nil, errors.New("hijack of a WebSocket the backend did not accept")
	}
	rc := http.NewResponseController(w.ResponseWriter)
	if err := rc.Flush(); err != nil {
		return nil, nil, err
	}
	w.hijacked = true
	// The body is a tunnel from here on, with no idle limit, as after an
	// HTTP/1.1 hijack. A timeout of 0 would mean expired.
	if idle, _ := caddyhttp.IdleTimeoutsFromContext(w.r.Context()); idle != nil {
		idle.Override(100*365*24*time.Hour, 0)
	}
	conn := &streamConn{body: w.r.Body, w: w.ResponseWriter, rc: rc, remote: streamAddr(w.r.RemoteAddr)}
	conn.local, _ = w.r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if conn.local == nil {
		conn.local = streamAddr("")
	}
	return conn, bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn)), nil
}

// streamConn is a CONNECT's stream as a connection. It has no CloseWrite, as
// Caddy's own has none: a stream's write side ends with the handler, so the
// backend's end closes the tunnel.
type streamConn struct {
	body          io.ReadCloser
	rc            *http.ResponseController
	local, remote net.Addr
	closed        atomic.Bool

	// Caddy writes a close frame on a reload while its copier may be writing.
	mu sync.Mutex
	w  io.Writer
}

func (c *streamConn) Read(p []byte) (int, error) { return c.body.Read(p) }

func (c *streamConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.w.Write(p)
	if err != nil {
		return n, err
	}
	return n, c.rc.Flush()
}

func (c *streamConn) Close() error {
	c.closed.Store(true)
	return c.body.Close()
}

func (c *streamConn) LocalAddr() net.Addr  { return c.local }
func (c *streamConn) RemoteAddr() net.Addr { return c.remote }

func (c *streamConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *streamConn) SetReadDeadline(t time.Time) error  { return c.rc.SetReadDeadline(t) }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return c.rc.SetWriteDeadline(t) }

// streamAddr is the client's address as the server gives it.
type streamAddr string

func (streamAddr) Network() string  { return "ip" }
func (a streamAddr) String() string { return string(a) }

// hijackWriter wraps an HTTP/1.1 WebSocket's hijacked connection with a
// per-write deadline, returning the buffered ReadWriter as it came so any
// early bytes already read from the client stay intact.
type hijackWriter struct {
	http.ResponseWriter
	timeout time.Duration
}

// Unwrap is for http.ResponseController.
func (w *hijackWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Hijack implements http.Hijacker.
func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return &deadlineConn{Conn: conn, timeout: w.timeout}, brw, nil
}

// deadlineConn bounds each write to a hijacked HTTP/1.1 WebSocket. Writes are
// serialised so a reload's close frame cannot push out the deadline of a write
// already stuck on a full buffer, and a failed write fails subsequent writes at
// once rather than starting a second timeout window on a plain TCP socket. On
// success the write deadline is cleared so TLS 1.3 KeyUpdate on a quiet tunnel
// does not trip an expired deadline, and Close marks the connection closed
// before closing so no later SetWriteDeadline can race with tls.Conn.Close.
type deadlineConn struct {
	net.Conn
	timeout time.Duration

	mu  sync.Mutex
	err error

	deadlineMu sync.Mutex
	closed     bool
}

func (c *deadlineConn) setWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	return c.setWriteDeadline(t)
}

func (c *deadlineConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.setWriteDeadline(t))
}

func (c *deadlineConn) Close() error {
	c.deadlineMu.Lock()
	c.closed = true
	c.deadlineMu.Unlock()
	return c.Conn.Close()
}

func (c *deadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return 0, c.err
	}
	if err := c.setWriteDeadline(time.Now().Add(c.timeout)); err != nil {
		c.err = err
		return 0, err
	}
	n, err := c.Conn.Write(p)
	if err != nil {
		c.err = err
		return n, err
	}
	_ = c.setWriteDeadline(time.Time{})
	return n, nil
}

// CloseWrite forwards half-close to connections that support it (TCP and TLS)
// and returns an error when the underlying connection has none, so Caddy closes
// the tunnel instead of waiting on an unclosed write side.
func (c *deadlineConn) CloseWrite() error {
	wc, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.ErrUnsupported
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	if err := c.setWriteDeadline(time.Now().Add(c.timeout)); err != nil {
		c.err = err
		return err
	}
	err := wc.CloseWrite()
	if err != nil {
		c.err = err
		return err
	}
	_ = c.setWriteDeadline(time.Time{})
	return nil
}

var (
	_ caddyhttp.MiddlewareHandler     = websocketHandler{}
	_ http.Hijacker                   = (*upgradeWriter)(nil)
	_ http.Hijacker                   = (*hijackWriter)(nil)
	_ net.Conn                        = (*streamConn)(nil)
	_ net.Conn                        = (*deadlineConn)(nil)
	_ interface{ CloseWrite() error } = (*deadlineConn)(nil)
)

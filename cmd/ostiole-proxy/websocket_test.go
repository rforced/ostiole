package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// websocketCONNECT is the request a server hands on for a WebSocket opened
// over HTTP/2 (net/http) or HTTP/3 (quic-go).
func websocketCONNECT(major int, body io.Reader) *http.Request {
	r := httptest.NewRequest(http.MethodConnect, "/chat?room=1", body)
	r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", major, 0
	r.ContentLength = -1
	if major == 3 {
		r.Proto = "websocket"
	} else {
		r.Header.Set(":protocol", "websocket")
	}
	return r
}

func TestOnlyAWebSocketCONNECTIsConverted(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(*http.Request){
		"a GET":                        func(r *http.Request) { r.Method = http.MethodGet },
		"a plain CONNECT":              func(r *http.Request) { r.Header.Del(":protocol") },
		"a CONNECT for something else": func(r *http.Request) { r.Header.Set(":protocol", "connect-udp") },
		"an HTTP/1.1 non-websocket upgrade": func(r *http.Request) {
			r.Method, r.Proto, r.ProtoMajor, r.ProtoMinor = http.MethodGet, "HTTP/1.1", 1, 1
			r.Header.Del(":protocol")
			r.Header.Set("Upgrade", "h2c")
			r.Header.Set("Connection", "Upgrade")
		},
		"an HTTP/1.1 Upgrade without Connection upgrade": func(r *http.Request) {
			r.Method, r.Proto, r.ProtoMajor, r.ProtoMinor = http.MethodGet, "HTTP/1.1", 1, 1
			r.Header.Del(":protocol")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Connection", "keep-alive")
		},
		"an HTTP/2 request with Upgrade headers": func(r *http.Request) {
			r.Method = http.MethodGet
			r.Header.Del(":protocol")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Connection", "Upgrade")
		},
		"an HTTP/1.1 CONNECT naming it": func(r *http.Request) { r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/1.1", 1, 1 },
		"an HTTP/3 CONNECT for something else": func(r *http.Request) {
			r.Header.Del(":protocol")
			r.Proto, r.ProtoMajor = "connect-udp", 3
		},
	} {
		r, w := websocketCONNECT(2, strings.NewReader("x")), httptest.NewRecorder()
		edit(r)
		failed := errors.New("from next")
		err := websocketHandler{}.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(gotW http.ResponseWriter, gotR *http.Request) error {
			if gotW != http.ResponseWriter(w) || gotR != r {
				t.Errorf("%s was not passed on as it came", name)
			}
			return failed
		}))
		if !errors.Is(err, failed) {
			t.Errorf("%s: %v, want the next handler's error", name, err)
		}
	}
}

func TestAWebSocketCONNECTBecomesTheUpgrade(t *testing.T) {
	t.Parallel()
	keys := map[string]bool{}
	for major, proto := range map[int]string{2: "HTTP/2.0", 3: "HTTP/3.0"} {
		r := websocketCONNECT(major, strings.NewReader("tunnel bytes"))
		r.Header.Set("Sec-WebSocket-Key", "from the client")
		r.Header.Set("Sec-WebSocket-Protocol", "chat")
		r.Header.Set("Content-Length", "12")
		before := r.Header.Clone()
		called := false
		err := websocketHandler{}.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(_ http.ResponseWriter, up *http.Request) error {
			called = true
			if up.Method != http.MethodGet || up.Proto != proto || up.ProtoMajor != major || up.ProtoMinor != 0 ||
				up.Body != http.NoBody || up.ContentLength != 0 || up.RequestURI != r.RequestURI || up.URL.String() != "/chat?room=1" {
				t.Errorf("HTTP/%d became %+v", major, up)
			}
			if _, ok := up.Header[":protocol"]; ok {
				t.Errorf("HTTP/%d keeps :protocol", major)
			}
			for name, want := range map[string]string{
				"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Protocol": "chat", "Content-Length": "12",
			} {
				if got := up.Header.Values(name); len(got) != 1 || got[0] != want {
					t.Errorf("HTTP/%d: %s is %q, want %q", major, name, got, want)
				}
			}
			key := up.Header.Values("Sec-WebSocket-Key")
			if len(key) != 1 {
				t.Fatalf("HTTP/%d: keys %q, want one", major, key)
			}
			if b, err := base64.StdEncoding.DecodeString(key[0]); err != nil || len(b) != 16 || keys[key[0]] {
				t.Errorf("HTTP/%d: key %q is not 16 fresh bytes", major, key[0])
			}
			keys[key[0]] = true
			return nil
		}))
		if err != nil || !called {
			t.Fatalf("HTTP/%d: called %v, %v", major, called, err)
		}
		if r.Method != http.MethodConnect || len(r.Header) != len(before) || r.Header.Get("Sec-WebSocket-Key") != "from the client" {
			t.Errorf("HTTP/%d: the server's own request was changed: %+v", major, r)
		}
	}
}

func TestTheBackendsSwitchOpensTheStream(t *testing.T) {
	t.Parallel()
	body := &closedBody{Reader: strings.NewReader("from the client")}
	r, rec := websocketCONNECT(2, nil), httptest.NewRecorder()
	r.Body = body
	w := &upgradeWriter{ResponseWriter: rec, r: r}
	w.Header().Set("Upgrade", "websocket")
	w.Header().Set("Connection", "Upgrade")
	w.Header()["Sec-WebSocket-Accept"] = []string{"x"}
	w.Header()["Sec-Websocket-Accept"] = []string{"x"}
	w.Header().Set("Content-Length", "0")
	w.Header().Set("Sec-WebSocket-Protocol", "chat")
	w.WriteHeader(http.StatusSwitchingProtocols)

	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		t.Fatal(err)
	}
	if h := rec.Result().Header; rec.Code != http.StatusOK || !rec.Flushed || len(h) != 1 || h.Get("Sec-WebSocket-Protocol") != "chat" {
		t.Errorf("answered %d %v, flushed %v; want a bare 200", rec.Code, h, rec.Flushed)
	}
	if brw.Reader.Buffered() != 0 {
		t.Error("bytes are buffered before anything was read")
	}
	if got, err := io.ReadAll(conn); err != nil || string(got) != "from the client" {
		t.Errorf("read %q, %v", got, err)
	}
	if n, err := conn.Write([]byte("back")); n != 4 || err != nil || rec.Body.String() != "back" {
		t.Errorf("wrote %d %v, the client got %q", n, err, rec.Body)
	}
	if conn.LocalAddr() == nil || conn.RemoteAddr().String() != r.RemoteAddr {
		t.Errorf("addresses %v and %v", conn.LocalAddr(), conn.RemoteAddr())
	}
	if _, _, err := w.Hijack(); !errors.Is(err, http.ErrHijacked) {
		t.Errorf("a second hijack: %v", err)
	}
	if _, err := w.Write([]byte("x")); !errors.Is(err, http.ErrHijacked) {
		t.Errorf("a write past the hijack: %v", err)
	}
	if err := conn.Close(); err != nil || !body.closed {
		t.Errorf("close: %v, the stream closed %v", err, body.closed)
	}
	if _, err := conn.Write([]byte("late")); !errors.Is(err, net.ErrClosed) || rec.Body.String() != "back" {
		t.Errorf("a write past the close: %v, the client got %q", err, rec.Body)
	}
}

// An early hint is not the answer yet.
func TestTheSwitchMayFollowAnEarlyHint(t *testing.T) {
	t.Parallel()
	rec := &codes{ResponseRecorder: httptest.NewRecorder()}
	w := &upgradeWriter{ResponseWriter: rec, r: websocketCONNECT(3, strings.NewReader(""))}
	w.WriteHeader(http.StatusEarlyHints)
	w.WriteHeader(http.StatusSwitchingProtocols)
	if _, _, err := w.Hijack(); err != nil {
		t.Error(err)
	}
	if want := []int{http.StatusEarlyHints, http.StatusOK}; !slices.Equal(rec.got, want) {
		t.Errorf("answered %v, want %v", rec.got, want)
	}
}

// A reload writes a close frame while the backend's bytes are still being
// copied, and the server's writer takes one write at a time. The race
// detector is what sees two.
func TestTheStreamTakesConcurrentWrites(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	w := &upgradeWriter{ResponseWriter: rec, r: websocketCONNECT(3, strings.NewReader(""))}
	w.WriteHeader(http.StatusSwitchingProtocols)
	conn, _, err := w.Hijack()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 100 {
				if _, err := conn.Write([]byte("frame")); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if got := rec.Body.String(); got != strings.Repeat("frame", 200) {
		t.Errorf("%d bytes arrived, want 1000 in whole frames", len(got))
	}
}

// Without the backend's 101 the stream stays closed, and what the backend
// answered goes out as it is.
func TestNoStreamWithoutTheBackendsSwitch(t *testing.T) {
	t.Parallel()
	for name, answer := range map[string]func(http.ResponseWriter){
		"nothing":       func(http.ResponseWriter) {},
		"an early hint": func(w http.ResponseWriter) { w.WriteHeader(http.StatusEarlyHints) },
		"a 200":         func(w http.ResponseWriter) { w.WriteHeader(http.StatusOK) },
		"a refusal":     func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) },
		"a body":        func(w http.ResponseWriter) { _, _ = io.WriteString(w, "page") },
		"a 101 after a 200": func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusOK)
			w.WriteHeader(http.StatusSwitchingProtocols)
		},
		"a 101 after a body": func(w http.ResponseWriter) {
			_, _ = io.WriteString(w, "page")
			w.WriteHeader(http.StatusSwitchingProtocols)
		},
	} {
		rec, plain := httptest.NewRecorder(), httptest.NewRecorder()
		w := &upgradeWriter{ResponseWriter: rec, r: websocketCONNECT(3, strings.NewReader("tunnel bytes"))}
		w.Header().Set("Connection", "close")
		plain.Header().Set("Connection", "close")
		answer(w)
		answer(plain)
		if conn, _, err := w.Hijack(); err == nil || conn != nil {
			t.Errorf("%s gave the stream away", name)
		}
		if rec.Code != plain.Code || rec.Body.String() != plain.Body.String() || rec.Header().Get("Connection") != "close" {
			t.Errorf("%s: %d %q %v, want %d %q", name, rec.Code, rec.Body, rec.Header(), plain.Code, plain.Body)
		}
	}
}

// codes records every status written.
type codes struct {
	*httptest.ResponseRecorder
	got []int
}

func (c *codes) WriteHeader(code int) {
	c.got = append(c.got, code)
	c.ResponseRecorder.WriteHeader(code)
}

type closedBody struct {
	io.Reader
	closed bool
}

func (b *closedBody) Close() error {
	b.closed = true
	return nil
}

func TestHTTP11WebSocketUpgradeWrapsOnlyHijack(t *testing.T) {
	t.Parallel()
	for name, headers := range map[string][2]string{
		"plain":           {"Upgrade", "websocket"},
		"mixed case list": {"keep-alive, Upgrade", "WebSocket"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodGet, "/chat", nil)
			r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/1.1", 1, 1
			r.Header.Set("Connection", headers[0])
			r.Header.Set("Upgrade", headers[1])
			client, server := net.Pipe()
			t.Cleanup(func() {
				_ = client.Close()
				_ = server.Close()
			})
			rec := &recordingConn{Conn: server}
			wantBRW := bufio.NewReadWriter(bufio.NewReader(strings.NewReader("early")), bufio.NewWriter(io.Discard))
			hw := &fakeHijacker{ResponseRecorder: httptest.NewRecorder(), conn: rec, brw: wantBRW}
			h := websocketHandler{WriteTimeout: caddy.Duration(50 * time.Millisecond)}
			called := false
			err := h.ServeHTTP(hw, r, caddyhttp.HandlerFunc(func(gotW http.ResponseWriter, gotR *http.Request) error {
				called = true
				if gotR != r {
					t.Error("the HTTP/1.1 request was rewritten")
				}
				conn, brw, err := http.NewResponseController(gotW).Hijack()
				if err != nil {
					return err
				}
				if brw != wantBRW {
					t.Error("Hijack replaced the buffered ReadWriter")
				}
				if _, ok := conn.(io.ReaderFrom); ok {
					t.Error("deadlineConn implements io.ReaderFrom and would bypass Write deadlines")
				}
				// A stalled peer times out Write at the configured deadline.
				_, firstErr := conn.Write([]byte("blocked"))
				if firstErr == nil {
					t.Error("Write on a stalled pipe succeeded")
				}
				// A second write (such as Caddy's reload close frame) returns the
				// cached error without touching the underlying connection again.
				_, secondErr := conn.Write([]byte("close"))
				if !errors.Is(secondErr, firstErr) {
					t.Errorf("second Write = %v, want cached %v", secondErr, firstErr)
				}
				if writes, deadlines := rec.counts(); writes != 1 || deadlines != 1 {
					t.Errorf("underlying calls: writes=%d deadlines=%d, want 1 and 1", writes, deadlines)
				}
				return nil
			}))
			if err != nil || !called {
				t.Fatalf("called %v, err %v", called, err)
			}
		})
	}
}

// A successful write clears its write deadline so TLS 1.3 KeyUpdate on a
// quiet long-lived tunnel never trips an expired deadline, and Close stops
// any later SetWriteDeadline from racing with tls.Conn.Close.
func TestDeadlineConnClearsDeadlineAfterWriteAndStopsAfterClose(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	rec := &recordingConn{Conn: server}
	conn := &deadlineConn{Conn: rec, timeout: time.Second}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 5)
		_, _ = io.ReadFull(client, buf)
	}()
	if n, err := conn.Write([]byte("hello")); n != 5 || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	<-readDone
	_, beforeClose := rec.counts()
	if beforeClose != 2 || !rec.lastDeadline().IsZero() {
		t.Errorf("after successful Write: deadline calls = %d, last = %v; want 2 ending in zero (cleared)", beforeClose, rec.lastDeadline())
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("SetWriteDeadline after Close = %v, want net.ErrClosed", err)
	}
	if _, afterClose := rec.counts(); afterClose != beforeClose {
		t.Errorf("SetWriteDeadline reached underlying conn after Close: %d -> %d", beforeClose, afterClose)
	}
}

// A concurrent write (such as Caddy's reload close frame) must not push out
// the deadline of a write already stuck on a full buffer.
func TestDeadlineConnDoesNotPushOutStuckWriteDeadline(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	rec := &recordingConn{Conn: server}
	conn := &deadlineConn{Conn: rec, timeout: 80 * time.Millisecond}
	firstDone := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("stuck"))
		firstDone <- err
	}()
	rec.waitInWrite(t)
	secondDone := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("close-frame"))
		secondDone <- err
	}()
	firstErr := <-firstDone
	secondErr := <-secondDone
	if firstErr == nil {
		t.Fatal("first write succeeded on a stalled pipe")
	}
	if !errors.Is(secondErr, firstErr) {
		t.Errorf("second write = %v, want cached %v", secondErr, firstErr)
	}
	if rec.deadlineDuringWrite() {
		t.Error("SetWriteDeadline was called while a Write was already in flight")
	}
	if writes, deadlines := rec.counts(); writes != 1 || deadlines != 1 {
		t.Errorf("underlying calls: writes=%d deadlines=%d, want 1 and 1", writes, deadlines)
	}
}

// CloseWrite forwards half-close when the underlying connection supports it,
// returns an error when it does not so Caddy ends the tunnel, and shares
// cached write-error state with Write.
func TestDeadlineConnCloseWrite(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	bare := &deadlineConn{Conn: server, timeout: time.Second}
	if err := bare.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("CloseWrite on conn without half-close = %v, want ErrUnsupported", err)
	}

	cw := &closeWriteConn{Conn: server}
	wrapped := &deadlineConn{Conn: cw, timeout: time.Second}
	if err := wrapped.CloseWrite(); err != nil || cw.calls != 1 {
		t.Errorf("CloseWrite = %v, calls = %d", err, cw.calls)
	}
	if len(cw.deadlines) != 2 || cw.deadlines[0].IsZero() || !cw.deadlines[1].IsZero() {
		t.Errorf("CloseWrite deadlines = %v, want [non-zero, zero]", cw.deadlines)
	}

	// A failed CloseWrite caches its error so a subsequent Write short-circuits.
	failErr := errors.New("close write failed")
	recFail := &recordingConn{Conn: server}
	cwFail := &closeWriteConn{Conn: recFail, err: failErr}
	dcFail := &deadlineConn{Conn: cwFail, timeout: time.Second}
	if err := dcFail.CloseWrite(); !errors.Is(err, failErr) {
		t.Errorf("CloseWrite error = %v, want %v", err, failErr)
	}
	if _, err := dcFail.Write([]byte("late")); !errors.Is(err, failErr) {
		t.Errorf("Write after failed CloseWrite = %v, want %v", err, failErr)
	}
	if writes, _ := recFail.counts(); writes != 0 {
		t.Errorf("Write reached underlying conn after failed CloseWrite: %d", writes)
	}

	// A failed Write caches its error so a subsequent CloseWrite short-circuits.
	cwAfterWrite := &closeWriteConn{Conn: server}
	dcAfterWrite := &deadlineConn{Conn: cwAfterWrite, timeout: 40 * time.Millisecond}
	_, writeErr := dcAfterWrite.Write([]byte("blocked"))
	if writeErr == nil {
		t.Fatal("Write on stalled pipe succeeded")
	}
	if err := dcAfterWrite.CloseWrite(); !errors.Is(err, writeErr) || cwAfterWrite.calls != 0 {
		t.Errorf("CloseWrite after failed Write = %v (calls=%d), want %v (calls=0)", err, cwAfterWrite.calls, writeErr)
	}

	hijackErr := errors.New("hijack failed")
	if _, _, err := (&hijackWriter{ResponseWriter: &fakeHijacker{ResponseRecorder: httptest.NewRecorder(), err: hijackErr}, timeout: time.Second}).Hijack(); !errors.Is(err, hijackErr) {
		t.Errorf("Hijack error = %v, want %v", err, hijackErr)
	}
}

// Close unblocks a stalled Write without deadlocking on the write mutex.
func TestDeadlineConnCloseUnblocksWrite(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	rec := &recordingConn{Conn: server}
	conn := &deadlineConn{Conn: rec, timeout: 10 * time.Second}
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("stuck"))
		done <- err
	}()
	rec.waitInWrite(t)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("Write succeeded after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock stalled Write")
	}
}

type fakeHijacker struct {
	*httptest.ResponseRecorder
	conn net.Conn
	brw  *bufio.ReadWriter
	err  error
}

func (f *fakeHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if f.err != nil {
		return nil, nil, f.err
	}
	return f.conn, f.brw, nil
}

type recordingConn struct {
	net.Conn
	mu          sync.Mutex
	inWrite     bool
	entered     chan struct{}
	enteredOnce sync.Once
	writes      int
	deadlines   int
	last        time.Time
	raced       bool
}

func (r *recordingConn) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.writes++
	r.inWrite = true
	ch := r.entered
	r.mu.Unlock()
	if ch != nil {
		r.enteredOnce.Do(func() { close(ch) })
	}
	defer func() {
		r.mu.Lock()
		r.inWrite = false
		r.mu.Unlock()
	}()
	return r.Conn.Write(p)
}

func (r *recordingConn) SetWriteDeadline(t time.Time) error {
	r.mu.Lock()
	r.deadlines++
	r.last = t
	if r.inWrite {
		r.raced = true
	}
	r.mu.Unlock()
	return r.Conn.SetWriteDeadline(t)
}

func (r *recordingConn) waitInWrite(t *testing.T) {
	t.Helper()
	r.mu.Lock()
	if r.inWrite {
		r.mu.Unlock()
		return
	}
	if r.entered == nil {
		r.entered = make(chan struct{})
	}
	ch := r.entered
	r.mu.Unlock()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("Write did not enter underlying conn")
	}
}

func (r *recordingConn) counts() (writes, deadlines int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.writes, r.deadlines
}

func (r *recordingConn) lastDeadline() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

func (r *recordingConn) deadlineDuringWrite() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.raced
}

type closeWriteConn struct {
	net.Conn
	deadlines []time.Time
	calls     int
	err       error
}

func (c *closeWriteConn) SetWriteDeadline(t time.Time) error {
	c.deadlines = append(c.deadlines, t)
	return c.Conn.SetWriteDeadline(t)
}

func (c *closeWriteConn) CloseWrite() error {
	c.calls++
	return c.err
}

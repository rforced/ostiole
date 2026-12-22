package main

import (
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
		"an HTTP/1.1 upgrade": func(r *http.Request) {
			r.Method, r.Proto, r.ProtoMajor, r.ProtoMinor = http.MethodGet, "HTTP/1.1", 1, 1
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

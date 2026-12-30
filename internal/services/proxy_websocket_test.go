package services

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"ostiole/internal/model"
)

// A WebSocket opened over HTTP/3 is a CONNECT whose body is the open tunnel.
// The WAF reads the upgrade the backend gets instead, by the same rules as
// over HTTP/1.1, and only the backend's 101 opens the tunnel. HTTP/2 has the
// same CONNECT, which Go's server only takes under a GODEBUG that this test
// sets and the unit does not.
func TestWebSocketsOpenThroughTheWAF(t *testing.T) {
	t.Parallel()
	bin := sidecar(t)
	const sqlLeak = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
	stray := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Sec-WebSocket-Key") == "" {
			http.Error(w, "not an upgrade", http.StatusBadRequest)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		if r.URL.Path == "/leak" {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: "+strconv.Itoa(len(sqlLeak))+"\r\n\r\n"+sqlLeak)
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			got, _ := io.ReadAll(brw)
			stray <- string(got)
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n")
		for {
			line, err := brw.ReadString('\n')
			if err != nil || line == "quit\n" {
				return
			}
			_, _ = io.WriteString(conn, "echo "+line)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := &model.Config{}
	cfg.Services.Proxy = model.Proxy{
		Enabled: true, HTTP3: true, HTTPPort: freePort(t), HTTPSPort: freeQUICPort(t),
		Pools: []model.ProxyPool{{ID: "app", Upstreams: []model.ProxyUpstream{{Address: srv.Listener.Addr().String()}}}},
		Profiles: []model.WAFProfile{
			{ID: "block", Mode: "block", InspectResponses: true},
			{ID: "detect", Mode: "detect", InspectResponses: true},
		},
		Sites: []model.ProxySite{
			{ID: "block", Enabled: true, Hosts: []string{"block.example.com"}, Pool: "app", WAF: "block"},
			{ID: "detect", Enabled: true, Hosts: []string{"detect.example.com"}, Pool: "app", WAF: "detect"},
			{ID: "bare", Enabled: true, Hosts: []string{"bare.example.com"}, Pool: "app"},
		},
	}
	s := runSidecarWithEnv(t, bin, cfg, "", map[string][]string{model.SelfCertificate: {"*.example.com"}}, []string{"GODEBUG=http2xconnect=1"}, nil)
	secure := s.secure

	for proto, open := range map[string]openWebSocket{
		"HTTP/1.1": upgradeWebSocket, "HTTP/2": connectOverHTTP2, "HTTP/3": connectOverHTTP3,
	} {
		for _, host := range []string{"block.example.com", "detect.example.com", "bare.example.com"} {
			t.Run(proto+" "+host, func(t *testing.T) {
				for _, tc := range []struct{ what, last string }{{"the client", ""}, {"the backend", "quit\n"}} {
					ws := open(t, secure, host, "/chat")
					if ws.status != ws.open {
						t.Fatalf("status %d, want %d", ws.status, ws.open)
					}
					for name := range ws.header {
						if ws.status == http.StatusOK && strings.EqualFold(name, "Sec-WebSocket-Accept") {
							t.Errorf("the 200 carries %s", name)
						}
					}
					for _, line := range []string{early, "one\n", strings.Repeat("x", 5000) + "\n"} {
						if line != early {
							ws.write(line)
						}
						want := "echo " + line
						got := make([]byte, len(want))
						if _, err := io.ReadFull(ws.r, got); err != nil || string(got) != want {
							t.Fatalf("got %.40q, %v; want %.40q", got, err, want)
						}
					}
					if tc.last != "" {
						ws.write(tc.last)
					} else {
						ws.end()
					}
					if rest, err := io.ReadAll(ws.r); err != nil || len(rest) > 0 {
						t.Errorf("after %s ended it: %q, %v; want the end", tc.what, rest, err)
					}
				}
			})
		}
		t.Run(proto+" attack", func(t *testing.T) {
			if ws := open(t, secure, "block.example.com", "/chat?q=%27%20UNION%20SELECT%20password%20FROM%20users--%20"); ws.status != http.StatusForbidden {
				t.Errorf("status %d, want 403", ws.status)
			}
		})
		t.Run(proto+" leak", func(t *testing.T) {
			ws := open(t, secure, "block.example.com", "/leak")
			if ws.status != http.StatusForbidden {
				t.Errorf("status %d, want 403", ws.status)
			}
			if body, _ := io.ReadAll(ws.r); bytes.Contains(body, []byte("SQL")) {
				t.Errorf("the client got %q", body)
			}
			select {
			case got := <-stray:
				if got != "" {
					t.Errorf("the backend got %q past the request", got)
				}
			case <-time.After(10 * time.Second):
				t.Error("the backend was never asked")
			}
		})
	}
}

// A client that only listens keeps its tunnel. Caddy ends a request's body
// after read_idle_timeout without a byte from the client, whatever the backend
// sends, and here that body is the tunnel.
func TestAQuietClientKeepsItsWebSocket(t *testing.T) {
	t.Parallel()
	bin := sidecar(t)
	const lines = 25
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		for range lines {
			if _, err := io.WriteString(conn, "news\n"); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}))
	t.Cleanup(srv.Close)
	cfg := &model.Config{}
	cfg.Services.Proxy = model.Proxy{
		Enabled: true, HTTP3: true, HTTPPort: freePort(t), HTTPSPort: freeQUICPort(t),
		Pools:    []model.ProxyPool{{ID: "app", Upstreams: []model.ProxyUpstream{{Address: srv.Listener.Addr().String()}}}},
		Profiles: []model.WAFProfile{{ID: "block", Mode: "block", InspectResponses: true}},
		Sites: []model.ProxySite{
			{ID: "block", Enabled: true, Hosts: []string{"block.example.com"}, Pool: "app", WAF: "block"},
			{ID: "bare", Enabled: true, Hosts: []string{"bare.example.com"}, Pool: "app"},
		},
	}
	const header = `"read_header_timeout": "` + proxyHeaderTimeout + `",`
	s := runSidecarWithEnv(t, bin, cfg, "", map[string][]string{model.SelfCertificate: {"*.example.com"}}, []string{"GODEBUG=http2xconnect=1"}, func(conf string) string {
		if !strings.Contains(conf, header) {
			t.Fatal("the servers' read_header_timeout is not where it was")
		}
		return strings.ReplaceAll(conf, header, header+` "read_idle_timeout": "1s",`)
	})
	for proto, open := range map[string]openWebSocket{"HTTP/2": connectOverHTTP2, "HTTP/3": connectOverHTTP3} {
		for _, host := range []string{"block.example.com", "bare.example.com"} {
			t.Run(proto+" "+host, func(t *testing.T) {
				t.Parallel()
				ws := open(t, s.secure, host, "/news")
				if ws.status != ws.open {
					t.Fatalf("status %d, want %d", ws.status, ws.open)
				}
				got, err := io.ReadAll(ws.r)
				if n := strings.Count(string(got), "news\n"); err != nil || n != lines {
					t.Errorf("%d lines, %v; want %d", n, err, lines)
				}
			})
		}
	}
}

// early is what a client sends without waiting for the answer.
const early = "early\n"

// websocket is one opened through the proxy, or its refusal.
type websocket struct {
	status int // of the answer
	open   int // the status that opens one
	header http.Header
	r      io.Reader
	write  func(string)
	end    func() // ends the client's side
}

// openWebSocket asks the proxy at addr for one on host.
type openWebSocket func(t *testing.T, addr, host, target string) websocket

// freeQUICPort is a freePort that is free over UDP too. Tests that listen on
// UDP port 0 get theirs from the ephemeral range, above it.
func freeQUICPort(t *testing.T) uint16 {
	t.Helper()
	for range 100 {
		port := freePort(t)
		if c, err := net.ListenPacket("udp", net.JoinHostPort("", strconv.Itoa(int(port)))); err == nil {
			_ = c.Close()
			return port
		}
	}
	t.Fatal("no port is free over UDP")
	return 0
}

func dialProxy(t *testing.T, addr, sni, proto string) *tls.Conn {
	t.Helper()
	conn, err := (&tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{proto}},
	}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// What used to hang fails here instead.
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn.(*tls.Conn)
}

func upgradeWebSocket(t *testing.T, addr, host, target string) websocket {
	t.Helper()
	conn := dialProxy(t, addr, host, "http/1.1")
	write := func(s string) {
		if _, err := io.WriteString(conn, s); err != nil {
			t.Fatal(err)
		}
	}
	write("GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: test\r\nAccept: */*\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n" + early)
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	ws := websocket{status: resp.StatusCode, open: http.StatusSwitchingProtocols, header: resp.Header, r: r, write: write,
		end: func() { _ = conn.CloseWrite() }}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		ws.r = resp.Body
	}
	return ws
}

// connectOverHTTP3 opens one over HTTP/3 (RFC 9220). QUIC sends its first
// packet again until something answers, which waits for the listener.
func connectOverHTTP3(t *testing.T, addr, host, target string) websocket {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr,
		&tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}},
		&quic.Config{HandshakeIdleTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
	cc := (&http3.Transport{}).NewClientConn(conn)
	select {
	case <-cc.ReceivedSettings():
	case <-ctx.Done():
		t.Fatal("no HTTP/3 settings from the proxy")
	}
	if !cc.Settings().EnableExtendedConnect {
		t.Fatal("the proxy takes no WebSocket over HTTP/3")
	}
	s, err := cc.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse("https://" + host + target)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SendRequestHeader(&http.Request{
		Method: http.MethodConnect, Proto: "websocket", URL: u, Host: host,
		Header: http.Header{"User-Agent": {"test"}, "Accept": {"*/*"}, "Sec-Websocket-Version": {"13"}},
	}); err != nil {
		t.Fatal(err)
	}
	write := func(line string) {
		if _, err := io.WriteString(s, line); err != nil {
			t.Fatal(err)
		}
	}
	write(early)
	resp, err := s.ReadResponse()
	if err != nil {
		t.Fatalf("waiting for the answer: %v", err)
	}
	return websocket{status: resp.StatusCode, open: http.StatusOK, header: resp.Header, r: resp.Body, write: write,
		end: func() { _ = s.Close() }}
}

// connectOverHTTP2 opens one over HTTP/2 (RFC 8441). net/http's client
// refuses the :protocol field, so the frames are written by hand.
func connectOverHTTP2(t *testing.T, addr, host, target string) websocket {
	t.Helper()
	conn := dialProxy(t, addr, host, "h2")
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range [][2]string{
		{":method", "CONNECT"}, {":protocol", "websocket"}, {":scheme", "https"}, {":authority", host}, {":path", target},
		{"user-agent", "test"}, {"accept", "*/*"}, {"sec-websocket-version", "13"},
	} {
		if err := enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]}); err != nil {
			t.Fatal(err)
		}
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		if err := fr.WriteData(1, false, []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	write(early)
	s := &h2Stream{fr: fr}
	for s.header == nil {
		if err := s.next(); err != nil {
			t.Fatalf("waiting for the answer: %v", err)
		}
	}
	status, err := strconv.Atoi(s.header.PseudoValue("status"))
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{}
	for _, f := range s.header.RegularFields() {
		header.Add(f.Name, f.Value)
	}
	return websocket{status: status, open: http.StatusOK, header: header, r: s, write: write,
		end: func() { _ = fr.WriteData(1, true, nil) }}
}

// h2Stream reads the only stream of an HTTP/2 connection.
type h2Stream struct {
	fr     *http2.Framer
	header *http2.MetaHeadersFrame
	data   []byte
	ended  bool
}

func (s *h2Stream) next() error {
	f, err := s.fr.ReadFrame()
	if err != nil {
		return err
	}
	switch f := f.(type) {
	case *http2.SettingsFrame:
		if !f.IsAck() {
			return s.fr.WriteSettingsAck()
		}
	case *http2.MetaHeadersFrame:
		s.header, s.ended = f, f.StreamEnded()
	case *http2.DataFrame:
		s.data, s.ended = append(s.data, f.Data()...), f.StreamEnded()
	case *http2.RSTStreamFrame:
		return http2.StreamError{StreamID: f.StreamID, Code: f.ErrCode}
	case *http2.GoAwayFrame:
		if f.ErrCode != http2.ErrCodeNo {
			return http2.ConnectionError(f.ErrCode)
		}
	}
	return nil
}

func (s *h2Stream) Read(p []byte) (int, error) {
	for len(s.data) == 0 {
		if s.ended {
			return 0, io.EOF
		}
		if err := s.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, s.data)
	s.data = s.data[n:]
	return n, nil
}

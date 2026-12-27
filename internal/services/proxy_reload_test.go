package services

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/model"
)

// A reload closes the WebSockets of the configuration it replaces, and says
// so to each client first. One that has stopped reading never takes that in,
// which held the reload up until systemd gave up on it.
func TestAStalledWebSocketDoesNotHoldAReload(t *testing.T) {
	t.Parallel()
	bin := sidecar(t)
	var sent atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		chunk := make([]byte, 32<<10)
		for {
			n, err := conn.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	cfg := &model.Config{}
	cfg.Services.Proxy = model.Proxy{
		Enabled: true, HTTPPort: freePort(t), HTTPSPort: freePort(t),
		Pools: []model.ProxyPool{{ID: "app", Upstreams: []model.ProxyUpstream{{Address: srv.Listener.Addr().String()}}}},
		Sites: []model.ProxySite{{ID: "live", Enabled: true, Hosts: []string{"live.example.com"}, Pool: "app"}},
	}
	s := runSidecarWith(t, bin, cfg, "", map[string][]string{model.SelfCertificate: {"live.example.com"}}, nil)

	ws := upgradeWebSocket(t, s.secure, "live.example.com", "/")
	if ws.status != ws.open {
		t.Fatalf("status %d, want %d", ws.status, ws.open)
	}
	// Every buffer is full once the backend can send no more, and the
	// proxy's write to the client is the one that waits.
	stalled(t, &sent)

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	admin := "unix/" + filepath.Join(filepath.Dir(s.path), "admin.sock")
	out, err := exec.CommandContext(ctx, bin, "reload", "--config", s.path, "--address", admin, "--force").CombinedOutput()
	if err != nil {
		t.Fatalf("reload: %v (%v)\n%s", err, ctx.Err(), out)
	}
}

// After a reload Caddy closes old WebSockets one by one under one lock. An
// HTTP/1.1 client that has stopped reading used to block that loop forever,
// leaving other tunnels behind it open on the replaced configuration.
func TestAStalledWebSocketDoesNotKeepOtherOldTunnelsOpen(t *testing.T) {
	t.Parallel()
	bin := sidecar(t)
	const liveCount = 20
	for _, tc := range []struct {
		name  string
		plain bool
		waf   bool
	}{
		{"TLS", false, false},
		{"TLS with WAF", false, true},
		{"plain HTTP", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var sent atomic.Int64
			var stallEnded atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, brw, err := http.NewResponseController(w).Hijack()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				if r.URL.Path == "/stall" {
					defer stallEnded.Store(true)
					chunk := make([]byte, 32<<10)
					for {
						n, err := conn.Write(chunk)
						sent.Add(int64(n))
						if err != nil {
							return
						}
					}
				}
				_, _ = io.Copy(io.Discard, brw)
			}))
			t.Cleanup(srv.Close)

			cfg := &model.Config{}
			site := model.ProxySite{
				ID: "live", Enabled: true, Hosts: []string{"live.example.com"}, Pool: "app", PlainHTTP: tc.plain,
			}
			var profiles []model.WAFProfile
			if tc.waf {
				profiles = []model.WAFProfile{{ID: "block", Mode: "block"}}
				site.WAF = "block"
			}
			cfg.Services.Proxy = model.Proxy{
				Enabled: true, HTTPPort: freePort(t), HTTPSPort: freePort(t),
				Pools:    []model.ProxyPool{{ID: "app", Upstreams: []model.ProxyUpstream{{Address: srv.Listener.Addr().String()}}}},
				Profiles: profiles,
				Sites:    []model.ProxySite{site},
			}
			const handler = `"handler": "ostiole_websocket"`
			s := runSidecarWith(t, bin, cfg, "", map[string][]string{model.SelfCertificate: {"live.example.com"}}, func(conf string) string {
				if !strings.Contains(conf, handler) {
					t.Fatal("ostiole_websocket handler is not where it was")
				}
				return strings.ReplaceAll(conf, handler, handler+`, "write_timeout": "4s"`)
			})

			open := func(target string) websocket {
				var conn net.Conn
				var err error
				if tc.plain {
					conn, err = net.DialTimeout("tcp", s.plain, 5*time.Second)
				} else {
					conn, err = (&tls.Dialer{
						NetDialer: &net.Dialer{Timeout: 5 * time.Second},
						Config:    &tls.Config{ServerName: "live.example.com", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
					}).DialContext(t.Context(), "tcp", s.secure)
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				if err := conn.SetDeadline(time.Now().Add(25 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(conn, "GET "+target+" HTTP/1.1\r\nHost: live.example.com\r\nUser-Agent: test\r\nAccept: */*\r\n"+
					"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				r := bufio.NewReader(conn)
				resp, err := http.ReadResponse(r, nil)
				if err != nil {
					t.Fatal(err)
				}
				return websocket{status: resp.StatusCode, open: http.StatusSwitchingProtocols, header: resp.Header, r: r}
			}

			// Open live tunnels first so the 4s write_timeout clock on /stall
			// starts right before reload and still overlaps closeConnections().
			live := make([]websocket, liveCount)
			for i := range live {
				ws := open("/live")
				if ws.status != ws.open {
					t.Fatalf("live[%d] status %d, want %d", i, ws.status, ws.open)
				}
				live[i] = ws
			}
			if ws := open("/stall"); ws.status != ws.open {
				t.Fatalf("stalled status %d, want %d", ws.status, ws.open)
			}
			stalled(t, &sent)

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			admin := "unix/" + filepath.Join(filepath.Dir(s.path), "admin.sock")
			out, err := exec.CommandContext(ctx, bin, "reload", "--config", s.path, "--address", admin, "--force").CombinedOutput()
			if err != nil {
				t.Fatalf("reload: %v (%v)\n%s", err, ctx.Err(), out)
			}
			if stallEnded.Load() {
				t.Fatal("stalled tunnel ended before reload completed, so closeConnections was not contended")
			}

			closed := make(chan struct{})
			var errs sync.Mutex
			var stillOpen int
			var firstErr error
			var wg sync.WaitGroup
			for _, ws := range live {
				wg.Go(func() {
					if _, err := io.Copy(io.Discard, ws.r); err != nil {
						errs.Lock()
						stillOpen++
						if firstErr == nil {
							firstErr = err
						}
						errs.Unlock()
					}
				})
			}
			go func() {
				wg.Wait()
				close(closed)
			}()
			select {
			case <-closed:
			case <-time.After(15 * time.Second):
				t.Fatal("other old tunnels stayed open after the stalled client's write timeout")
			}
			if stillOpen > 0 {
				t.Errorf("%d of %d live tunnels errored instead of closing cleanly (first: %v)", stillOpen, liveCount, firstErr)
			}
		})
	}
}

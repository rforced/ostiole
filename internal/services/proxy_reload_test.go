package services

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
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

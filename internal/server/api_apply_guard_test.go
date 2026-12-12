package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

// guardLinks is a router with a LAN on eth1 and a WAN on eth0 that has a
// static IPv4 address and an IPv6 one.
func guardLinks() ([]network.Link, error) {
	return []network.Link{
		{Name: "lo", Kind: "loopback", Addresses: []string{"127.0.0.1/8", "::1/128"}},
		{Name: "eth0", Addresses: []string{"198.51.100.10/24", "2001:db8:2::10/64", "fe80::1/64"}},
		{Name: "eth1", Addresses: []string{"192.0.2.1/24"}},
	}, nil
}

const guardWAN = "198.51.100.10"

// guardConfig is the starter with eth0 as the WAN and eth1 as the LAN, and
// the two zones' anti-lockout as given.
func guardConfig(wan, lan model.AntiLockout) *model.Config {
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	for i := range cfg.Zones {
		switch cfg.Zones[i].Name {
		case "wan":
			cfg.Zones[i].AntiLockout = wan
		case "lan":
			cfg.Zones[i].AntiLockout = lan
		}
	}
	return cfg
}

// guardRequest is a request from remote (a host and port) to the router's
// address local, as the connection would report them.
func guardRequest(method, path string, body io.Reader, remote, local string) *http.Request {
	req := httptest.NewRequest(method, path, body)
	req.RemoteAddr = remote
	if local != "" {
		addr := &net.TCPAddr{IP: net.ParseIP(local), Port: 9443}
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, net.Addr(addr)))
	}
	return req
}

func applyFrom(remote, local string) *http.Request {
	return guardRequest(http.MethodPost, "/api/v1/apply", nil, remote, local)
}

func netipAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	if s == "" {
		return netip.Addr{}
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func on(sources ...string) model.AntiLockout {
	return model.AntiLockout{Enabled: true, Sources: sources}
}

func TestArrivalLink(t *testing.T) {
	t.Parallel()
	links, _ := guardLinks()
	for _, tc := range []struct {
		name          string
		client, local string
		want          string
	}{
		{"a client on the WAN's own network", "198.51.100.77", guardWAN, "eth0"},
		{"a LAN client that opened the WAN address", "192.0.2.50", guardWAN, "eth1"},
		{"a client through a gateway to the WAN address", "203.0.113.9", guardWAN, "eth0"},
		{"an IPv6 client through a gateway", "2001:db8:ffff::9", "2001:db8:2::10", "eth0"},
		{"an IPv6 neighbour", "2001:db8:2::77", "2001:db8:2::10", "eth0"},
		{"a link-local neighbour reaches the link by its address", "fe80::5", "fe80::1", "eth0"},
		{"a client sent to an address that is not the router's", "203.0.113.9", "203.0.113.200", ""},
		{"a client with no local address", "203.0.113.9", "", ""},
		{"the router's own address", guardWAN, guardWAN, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, local := netipAddr(t, tc.client), netipAddr(t, tc.local)
			if got := arrivalLink(links, client, local); got != tc.want {
				t.Errorf("arrivalLink(%s, %s) = %q, want %q", tc.client, tc.local, got, tc.want)
			}
		})
	}
}

func TestKeepsClientIn(t *testing.T) {
	t.Parallel()
	a := &api{links: guardLinks}
	open := model.AntiLockout{Enabled: true}
	for _, tc := range []struct {
		name          string
		cfg           *model.Config
		remote, local string
		refused       string // the zone named in the refusal, "" when the apply passes
		at            string
	}{
		{"the arrival zone admits the client", guardConfig(on("203.0.113.0/24"), open), "203.0.113.9:4000", guardWAN, "", ""},
		{"the arrival zone leaves the client out", guardConfig(on("203.0.113.0/28"), open), "203.0.113.99:4000", guardWAN, "wan", "zones[0].antiLockout.sources"},
		{"lan open, wan limited: a LAN client who opened the WAN address passes by lan", guardConfig(on("203.0.113.0/28"), open), "192.0.2.50:4000", guardWAN, "", ""},
		{"lan open, wan limited: a WAN client is judged by wan", guardConfig(on("203.0.113.0/28"), open), "203.0.113.99:4000", guardWAN, "wan", "zones[0].antiLockout.sources"},
		{"lan limited, wan open: a LAN client is judged by lan", guardConfig(open, on("192.0.2.0/30")), "192.0.2.50:4000", "192.0.2.1", "lan", "zones[1].antiLockout.sources"},
		{"lan limited, wan open: the same client through the WAN address is still lan's", guardConfig(open, on("192.0.2.0/30")), "192.0.2.50:4000", guardWAN, "lan", "zones[1].antiLockout.sources"},
		{"lan limited, wan open: a WAN client passes by wan", guardConfig(open, on("192.0.2.0/30")), "203.0.113.99:4000", guardWAN, "", ""},
		{"a mapped client address is read as IPv4", guardConfig(on("203.0.113.0/24"), open), "[::ffff:203.0.113.9]:4000", guardWAN, "", ""},
		{"a mapped client address that is left out is named as IPv4", guardConfig(on("203.0.113.0/28"), open), "[::ffff:203.0.113.99]:4000", guardWAN, "wan", "zones[0].antiLockout.sources"},
		{"an IPv6 client against an IPv4-only list", guardConfig(on("203.0.113.0/24"), open), "[2001:db8:ffff::9]:4000", "2001:db8:2::10", "wan", "zones[0].antiLockout.sources"},
		{"an IPv6 client against an IPv6 list", guardConfig(on("2001:db8:ffff::/48"), open), "[2001:db8:ffff::9]:4000", "2001:db8:2::10", "", ""},
		{"a zone with no list admits everyone", guardConfig(open, open), "203.0.113.99:4000", guardWAN, "", ""},
		{"anti-lockout off leaves the apply to the rules", guardConfig(model.AntiLockout{}, model.AntiLockout{}), "203.0.113.99:4000", guardWAN, "", ""},
		{"the loopback", guardConfig(on("203.0.113.0/28"), on("192.0.2.0/30")), "127.0.0.1:4000", "127.0.0.1", "", ""},
		{"the IPv6 loopback", guardConfig(on("203.0.113.0/28"), on("192.0.2.0/30")), "[::1]:4000", "::1", "", ""},
		{"the router's own address", guardConfig(on("203.0.113.0/28"), on("192.0.2.0/30")), guardWAN + ":4000", guardWAN, "", ""},
		{"an address that belongs to no link here", guardConfig(on("203.0.113.0/28"), on("192.0.2.0/30")), "203.0.113.99:4000", "203.0.113.200", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := a.keepsClientIn(applyFrom(tc.remote, tc.local), tc.cfg)
			if tc.refused == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var ve *model.ValidationError
			if !errors.As(err, &ve) || len(ve.Issues) != 1 {
				t.Fatalf("err = %v, want one validation issue", err)
			}
			got := ve.Issues[0]
			host, _, _ := net.SplitHostPort(tc.remote)
			host = strings.TrimPrefix(host, "::ffff:")
			if got.Path != tc.at || !strings.Contains(got.Message, "your address "+host+" is not in zone "+tc.refused+"'s management sources, so this apply would cut you off") {
				t.Errorf("issue = %+v, want %s naming %s in zone %s", got, tc.at, host, tc.refused)
			}
			if statusFor(err) != http.StatusUnprocessableEntity {
				t.Errorf("status = %d, want 422", statusFor(err))
			}
		})
	}
}

// The draft decides which zone an interface is in, so a link it does not
// manage, a disabled one, or one in no zone has no list to refuse by.
func TestKeepsClientInLeavesUnmanagedLinksAlone(t *testing.T) {
	t.Parallel()
	a := &api{links: guardLinks}
	cfg := func(edit func(*model.Config)) *model.Config {
		c := guardConfig(on("203.0.113.0/28"), model.AntiLockout{Enabled: true})
		edit(c)
		return c
	}
	for name, c := range map[string]*model.Config{
		"a draft without the interface": cfg(func(c *model.Config) {
			c.Interfaces = c.Interfaces[:1]
		}),
		"a disabled interface": cfg(func(c *model.Config) {
			for i := range c.Interfaces {
				c.Interfaces[i].Enabled = false
			}
		}),
		"an interface in no zone": cfg(func(c *model.Config) {
			for i := range c.Interfaces {
				c.Interfaces[i].Zone = ""
			}
		}),
		"an interface in a zone the draft lacks": cfg(func(c *model.Config) {
			for i := range c.Interfaces {
				c.Interfaces[i].Zone = "gone"
			}
		}),
	} {
		if err := a.keepsClientIn(applyFrom("203.0.113.99:4000", guardWAN), c); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

func TestKeepsClientInPassesWhenLinksCannotBeRead(t *testing.T) {
	t.Parallel()
	a := &api{links: func() ([]network.Link, error) { return nil, errors.New("no netlink") }}
	cfg := guardConfig(on("203.0.113.0/28"), model.AntiLockout{Enabled: true})
	if err := a.keepsClientIn(applyFrom("203.0.113.99:4000", guardWAN), cfg); err != nil {
		t.Errorf("refused with no links to judge by: %v", err)
	}
}

// guardServer is an API on a fake firewall with one administrator signed
// in, over the stubbed links. Requests go straight to the handler so each
// can come from its own address.
type guardServer struct {
	h       http.Handler
	session string
	store   *store.Store
	fake    *nfttest.Fake
}

func newGuardServer(t *testing.T) *guardServer {
	t.Helper()
	dir := t.TempDir()
	st := store.New(dir)
	fake := &nfttest.Fake{}
	eng := engine.New(st, fake, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := as.Setup("admin", testPassword); err != nil {
		t.Fatal(err)
	}
	h, a := build(Deps{Engine: eng, Auth: as})
	a.links = guardLinks
	sess, err := as.Login("admin", testPassword, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	return &guardServer{h: h, session: sess.ID, store: st, fake: fake}
}

func (g *guardServer) send(t *testing.T, remote, local, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req := guardRequest(method, path, rdr, remote, local)
	req.Header.Set(RequestHeader, RequestHeaderValue)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: g.session})
	rec := httptest.NewRecorder()
	g.h.ServeHTTP(rec, req)
	return rec
}

func (g *guardServer) apply(t *testing.T, remote string, cfg *model.Config) *httptest.ResponseRecorder {
	t.Helper()
	rec := g.send(t, remote, guardWAN, http.MethodGet, "/api/v1/config", nil)
	base, err := strconv.Unquote(rec.Header().Get("ETag"))
	if err != nil {
		t.Fatalf("ETag %q: %v", rec.Header().Get("ETag"), err)
	}
	return g.send(t, remote, guardWAN, http.MethodPost, "/api/v1/apply",
		applyRequest{BaseRevision: base, Config: (*draftConfig)(cfg)})
}

// An apply that would drop the caller's address from the list is a 422 at
// the zone, and nothing is loaded or saved. The same draft from an address on
// the list goes through.
func TestApplyRefusesToCutTheCallerOff(t *testing.T) {
	t.Parallel()
	g := newGuardServer(t)
	cfg := guardConfig(on("203.0.113.0/28"), model.AntiLockout{Enabled: true})

	rec := g.apply(t, "203.0.113.99:4000", cfg)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("apply from an address off the list: %d %s", rec.Code, rec.Body)
	}
	var e errorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || len(e.Issues) != 1 || e.Issues[0].Path != "zones[0].antiLockout.sources" {
		t.Fatalf("reply = %s (%v)", rec.Body, err)
	}
	if g.store.Exists() {
		t.Error("a refused apply saved a configuration")
	}

	if rec := g.apply(t, "203.0.113.9:4000", cfg); rec.Code != http.StatusOK {
		t.Fatalf("apply from an address on the list: %d %s", rec.Code, rec.Body)
	}
	if !g.store.Exists() {
		t.Error("the admitted apply saved nothing")
	}
}

// A request from the shell's loopback is never judged, and neither is a draft
// with no list.
func TestApplyGuardPassesLoopbackAndOpenZones(t *testing.T) {
	t.Parallel()
	g := newGuardServer(t)
	cfg := guardConfig(on("203.0.113.0/28"), model.AntiLockout{Enabled: true})
	if rec := g.apply(t, "127.0.0.1:4000", cfg); rec.Code != http.StatusOK {
		t.Fatalf("apply from the loopback: %d %s", rec.Code, rec.Body)
	}
	open := guardConfig(model.AntiLockout{Enabled: true}, model.AntiLockout{Enabled: true})
	open.System.Hostname = "open"
	if rec := g.apply(t, "203.0.113.99:4000", open); rec.Code != http.StatusOK {
		t.Fatalf("apply of a draft with no list: %d %s", rec.Code, rec.Body)
	}
}

// The session reply says where this request came from, which is what the
// wizard's source list offers as the address to keep, so a mapped form is
// given as IPv4 and an IPv6 zone is dropped. It is not where the session
// was made.
func TestSessionReplyNamesTheCallersAddress(t *testing.T) {
	t.Parallel()
	g := newGuardServer(t)
	for remote, want := range map[string]string{
		"203.0.113.9:4000":          "203.0.113.9",
		"[::ffff:203.0.113.9]:4000": "203.0.113.9",
		"[2001:db8::7]:4000":        "2001:db8::7",
		"[fe80::1%eth0]:4000":       "fe80::1",
	} {
		rec := g.send(t, remote, guardWAN, http.MethodGet, "/api/v1/auth/me", nil)
		var got sessionResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("me from %s: %d %s (%v)", remote, rec.Code, rec.Body, err)
		}
		if got.Address != want {
			t.Errorf("me from %s: address = %q, want %q", remote, got.Address, want)
		}
	}
}

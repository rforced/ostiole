package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAllowed(t *testing.T) {
	t.Parallel()
	own := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")}
	// What each rule says of an address: nil, or the refusal.
	type says struct{ anywhere, inside, public, typedPlain error }
	never := says{ErrNotAllowed, ErrNotAllowed, ErrNotAllowed, ErrNotAllowed}
	internet := says{nil, ErrPlainHTTP, nil, ErrPlainHTTP}
	network := says{nil, nil, ErrNotPublic, ErrNotPublic}
	for addr, want := range map[string]says{
		"1.1.1.1":              internet,
		"2606:4700:4700::1111": internet,
		"::ffff:1.1.1.1":       internet,
		"198.51.100.8":         internet,
		"198.51.100.7":         never,
		"2001:db8::7":          never,
		"127.0.0.1":            never,
		"::1":                  never,
		"::ffff:127.0.0.1":     never,
		"0.0.0.0":              never,
		"::":                   never,
		"169.254.169.254":      never,
		"fe80::1%eth0":         never,
		"224.0.0.1":            never,
		"255.255.255.255":      never,
		"ff02::1":              never,
		"192.168.1.1":          network,
		"172.16.0.1":           network,
		"::ffff:10.0.0.1":      network,
		"fd7a:115c:a1e0::1":    network,
		"100.64.0.1":           network,
		"100.100.100.100":      network,
		"0.0.0.1":              never,
		"0.255.255.255":        never,
		"::ffff:0.1.2.3":       never,
		"1.0.0.0":              internet,
	} {
		ip := netip.MustParseAddr(addr)
		got := says{allowed(anywhere, ip, own), allowed(inside, ip, own), allowed(public, ip, own), allowed(typedPlain, ip, own)}
		if got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

// An IPv6 address that carries an IPv4 one for a translator or a tunnel is
// held to the rule as that address.
func TestAllowedJudgesAnEmbeddedIPv4ByItself(t *testing.T) {
	t.Parallel()
	own := []netip.Addr{netip.MustParseAddr("198.51.100.7")}
	type says struct{ anywhere, inside, public, typedPlain error }
	never := says{ErrNotAllowed, ErrNotAllowed, ErrNotAllowed, ErrNotAllowed}
	internet := says{nil, ErrPlainHTTP, nil, ErrPlainHTTP}
	network := says{nil, ErrPlainHTTP, ErrNotPublic, ErrNotPublic}
	for addr, want := range map[string]says{
		// 127.0.0.1
		"64:ff9b::7f00:1": never,
		"2002:7f00:1::":   never,
		"::7f00:1":        never,
		// 169.254.169.254
		"64:ff9b::a9fe:a9fe": never,
		"2002:a9fe:a9fe::":   never,
		"::a9fe:a9fe":        never,
		// this router's own 198.51.100.7
		"64:ff9b::c633:6407": never,
		"2002:c633:6407::":   never,
		"::c633:6407":        never,
		// 0.0.0.0, 224.0.0.1 and 255.255.255.255
		"64:ff9b::":          never,
		"2002::":             never,
		"64:ff9b::e000:1":    never,
		"2002:e000:1::":      never,
		"64:ff9b::ffff:ffff": never,
		"2002:ffff:ffff::":   never,
		"2002:7f00:1:5::9":   never,
		// 10.0.0.1, 192.168.1.1 and 100.64.0.1
		"64:ff9b::a00:1":  network,
		"2002:a00:1::":    network,
		"::a00:1":         network,
		"2002:c0a8:101::": network,
		"64:ff9b::6440:1": network,
		// 198.51.100.8
		"64:ff9b::c633:6408": internet,
		"2002:c633:6408::":   internet,
		"::c633:6408":        internet,
		"2001:db8::7f00:1":   internet,
		"2003:7f00:1::":      internet,
		// RFC 8215's local-use NAT64 prefix is refused whole, whatever
		// offset its IPv4 address may sit at.
		"64:ff9b:1::":                        never,
		"64:ff9b:1::7f00:1":                  never,
		"64:ff9b:1:5::7f00:1":                never,
		"64:ff9b:1::c633:6408":               never,
		"64:ff9b:1::a00:1":                   never,
		"64:ff9b:1:ffff:ffff::1":             never,
		"64:ff9b:1:ffff:ffff:ffff:ffff:ffff": never,
		// SIIT carries the IPv4 address in the last 32 bits: 127.0.0.1,
		// 169.254.169.254, this router's own, 10.0.0.1, 198.51.100.8.
		"::ffff:0:7f00:1":    never,
		"::ffff:0:a9fe:a9fe": never,
		"::ffff:0:c633:6407": never,
		"::ffff:0:a00:1":     network,
		"::ffff:0:c633:6408": internet,
		"64:ff9b::2":         never,
		"::2":                never,
		"2002:1::":           never,
		// Teredo is judged as the global IPv6 address it is.
		"2001:0:4136:e378:8000:63bf:80ff:fffe": internet,
		// Just outside the ranges.
		"64:ff9b:2::7f00:1":                     internet,
		"64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff": internet,
		"::fffe:0:7f00:1":                       internet,
	} {
		ip := netip.MustParseAddr(addr)
		got := says{allowed(anywhere, ip, own), allowed(inside, ip, own), allowed(public, ip, own), allowed(typedPlain, ip, own)}
		if got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

// Nothing is read from the router itself, however the URL writes it, and
// the error does not repeat what the URL carried.
func TestGetRefusesTheRouterItself(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	count := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("192.0.2.0/24\n"))
	})
	plain := httptest.NewServer(count)
	defer plain.Close()
	secure := httptest.NewTLSServer(count)
	defer secure.Close()
	port := plain.URL[strings.LastIndex(plain.URL, ":"):]

	for _, u := range []string{
		plain.URL + "/list.txt",
		"http://[::ffff:127.0.0.1]" + port + "/list.txt",
		strings.Replace(secure.URL, "https://", "https://alice:hunter2@", 1) + "/list.txt?token=abc123",
	} {
		for _, reach := range []Reach{Named, Internet} {
			_, err := (*Getter)(nil).Get(context.Background(), u, "ostiole", reach)
			if !errors.Is(err, ErrNotAllowed) {
				t.Errorf("%s, reach %d: %v, want ErrNotAllowed", u, reach, err)
			}
			if err != nil && (strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "abc123") || strings.Contains(err.Error(), "alice")) {
				t.Errorf("the error repeats a credential: %v", err)
			}
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the router was reached %d times", n)
	}
}

// pretend has the loopback stand for an address inside this network, or
// on the internet, and holds it to the real rules.
func pretend(srv *httptest.Server, inner bool) *Getter {
	stand := netip.MustParseAddr("198.51.100.1")
	if inner {
		stand = netip.MustParseAddr("192.168.1.10")
	}
	conf := &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	return newGetter(func(r rule, ip netip.Addr) error {
		if ip.IsLoopback() {
			ip = stand
		}
		return allowed(r, ip, nil)
	}, conf)
}

func TestRedirectsAreHeldToTheRulesHopByHop(t *testing.T) {
	t.Parallel()
	var listed atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/list.txt", func(w http.ResponseWriter, _ *http.Request) {
		listed.Add(1)
		_, _ = w.Write([]byte("192.0.2.0/24\n"))
	})
	plain := httptest.NewServer(mux)
	defer plain.Close()
	secure := httptest.NewTLSServer(mux)
	defer secure.Close()
	mux.HandleFunc("/to-plain", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/list.txt", http.StatusFound)
	})
	mux.HandleFunc("/to-secure", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secure.URL+"/list.txt", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/list.txt", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	})

	inside, internet := pretend(secure, true), pretend(secure, false)
	for _, c := range []struct {
		name  string
		g     *Getter
		url   string
		reach Reach
		want  error
	}{
		{"a list inside over plain http", inside, plain.URL + "/moved", Named, nil},
		{"plain http up to https", inside, plain.URL + "/to-secure", Named, nil},
		{"https down to plain http", inside, secure.URL + "/to-plain", Named, ErrPlainHTTP},
		{"plain http from the internet", internet, plain.URL + "/list.txt", Named, ErrPlainHTTP},
		{"a list on the internet over https", internet, secure.URL + "/moved", Named, nil},
		{"a typed URL inside", inside, secure.URL + "/list.txt", Internet, ErrNotPublic},
		{"a typed URL on the internet", internet, secure.URL + "/moved", Internet, nil},
		{"a typed URL over plain http", internet, plain.URL + "/list.txt", Internet, ErrPlainHTTP},
		{"a typed URL inside over plain http", inside, plain.URL + "/list.txt", Internet, ErrNotPublic},
	} {
		before := listed.Load()
		resp, err := c.g.Get(context.Background(), c.url, "ostiole", c.reach)
		if resp != nil {
			_ = resp.Body.Close()
		}
		switch {
		case c.want == nil && (err != nil || resp.StatusCode != http.StatusOK):
			t.Errorf("%s: %v, want the list", c.name, err)
		case c.want != nil && !errors.Is(err, c.want):
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		case c.want != nil && listed.Load() != before:
			t.Errorf("%s: the list was read anyway", c.name)
		}
	}

	_, err := inside.Get(context.Background(), secure.URL+"/loop", "ostiole", Named)
	if err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Errorf("a loop: %v", err)
	}
}

// Inside reads a test's loopback server as a list inside the network:
// plain http and https alike once applied, never for whoever may only
// read the internet.
func TestInsideTakesTheLoopbackForTheNetwork(t *testing.T) {
	t.Parallel()
	var agent atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		agent.Store(r.UserAgent())
	}))
	defer srv.Close()
	resp, err := Inside().Get(context.Background(), srv.URL, "ostiole", Named)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || agent.Load() != "ostiole" {
		t.Errorf("status %d, User-Agent %v", resp.StatusCode, agent.Load())
	}
	secure := strings.Replace(srv.URL, "http://", "https://", 1)
	if _, err := Inside().Get(context.Background(), secure, "ostiole", Internet); !errors.Is(err, ErrNotPublic) {
		t.Errorf("for a typed URL: %v, want ErrNotPublic", err)
	}
}

// What a URL that is sent a key may connect to, by its scheme.
func TestAllowsKeyed(t *testing.T) {
	t.Parallel()
	own := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")}
	g := newGetter(func(r rule, ip netip.Addr) error { return allowed(r, ip, own) }, nil)
	type says struct{ https, http error }
	never := says{ErrNotAllowed, ErrNotAllowed}
	internet := says{nil, ErrPlainHTTP}
	network := says{nil, nil}
	for addr, want := range map[string]says{
		"198.51.100.8":        internet,
		"2001:db8::8":         internet,
		"::ffff:198.51.100.8": internet,
		"172.32.0.1":          internet,
		"100.128.0.1":         internet,
		"10.0.0.1":            network,
		"172.16.0.1":          network,
		"172.31.255.254":      network,
		"192.168.1.1":         network,
		"fc00::1":             network,
		"fd7a:115c:a1e0::1":   network,
		"100.64.0.1":          network,
		"100.127.255.254":     network,
		"127.0.0.1":           never,
		"::1":                 never,
		"169.254.169.254":     never,
		"fe80::1":             never,
		"0.0.0.0":             never,
		"::":                  never,
		"224.0.0.1":           never,
		"ff02::1":             never,
		"255.255.255.255":     never,
		"198.51.100.7":        never,
		"2001:db8::7":         never,
		"::ffff:198.51.100.7": never,
		"64:ff9b::7f00:1":     never,
		"64:ff9b:1::7f00:1":   never,
		"::ffff:0:7f00:1":     never,
		"0.0.0.1":             never,
	} {
		ip := netip.MustParseAddr(addr)
		got := says{g.AllowsKeyed("https", ip), g.AllowsKeyed("http", ip)}
		if got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
	for _, scheme := range []string{"ftp", "ws", "file", "", "HTTPS"} {
		if err := g.AllowsKeyed(scheme, netip.MustParseAddr("198.51.100.8")); !errors.Is(err, errScheme) {
			t.Errorf("scheme %q: %v, want errScheme", scheme, err)
		}
	}
	if err := (*Getter)(nil).AllowsKeyed("https", netip.MustParseAddr("127.0.0.1")); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("a nil Getter, loopback: %v, want ErrNotAllowed", err)
	}
}

func TestKeyedClientIsOneClientWithoutRedirectsOrProxy(t *testing.T) {
	t.Parallel()
	c := (*Getter)(nil).KeyedClient()
	if c == nil || c.CheckRedirect == nil {
		t.Fatalf("client = %+v", c)
	}
	if err := c.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("CheckRedirect = %v", err)
	}
	if (*Getter)(nil).KeyedClient() != c {
		t.Error("KeyedClient hands out a new client each time")
	}
	tr, ok := c.Transport.(schemeTransport)
	if !ok {
		t.Fatalf("transport = %T", c.Transport)
	}
	secure, plain := tr.https.(*http.Transport), tr.http.(*http.Transport)
	if secure == nil || plain == nil || secure == plain {
		t.Fatalf("transports = %v, %v, want two separate ones", tr.https, tr.http)
	}
	if secure.Proxy != nil || plain.Proxy != nil {
		t.Error("a transport has a proxy")
	}
}

// An https URL connects as the anywhere rule says and an http one as the
// inside rule says; the loopback is neither.
func TestKeyedClientConnectsByScheme(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	count := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	})
	plain := httptest.NewServer(count)
	defer plain.Close()
	secure := httptest.NewTLSServer(count)
	defer secure.Close()

	for _, c := range []struct {
		name string
		g    *Getter
		url  string
		want error
	}{
		{"https to this network", pretend(secure, true), secure.URL, nil},
		{"http to this network", pretend(secure, true), plain.URL, nil},
		{"http to this network, as a test's Inside", Inside(), plain.URL, nil},
		{"https to the internet", pretend(secure, false), secure.URL, nil},
		{"http to the internet", pretend(secure, false), plain.URL, ErrPlainHTTP},
		{"https to the loopback", nil, secure.URL, ErrNotAllowed},
		{"http to the loopback", nil, plain.URL, ErrNotAllowed},
	} {
		before := hits.Load()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, c.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.g.KeyedClient().Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		switch {
		case c.want == nil && (err != nil || resp.StatusCode != http.StatusOK || hits.Load() != before+1):
			t.Errorf("%s: %v, want the answer", c.name, err)
		case c.want != nil && !errors.Is(err, c.want):
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		case c.want != nil && hits.Load() != before:
			t.Errorf("%s: the server was reached anyway", c.name)
		}
	}
}

// A redirect is handed back, not followed, so the key stays with the URL it
// was sent to.
func TestKeyedClientFollowsNoRedirect(t *testing.T) {
	t.Parallel()
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer secret")
	resp, err := Inside().KeyedClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Errorf("status %d, want the redirect itself", resp.StatusCode)
	}
	if elsewhere.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

func TestKeyedClientRefusesOtherSchemes(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"ftp://192.0.2.1/x", "ws://192.0.2.1/x", "file:///etc/hostname"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := Inside().KeyedClient().Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, errScheme) {
			t.Errorf("%s: %v, want errScheme", raw, err)
		}
	}
}

// Each new connection is checked as it is made, so a name that changes its
// answer after the first is refused at the second.
func TestKeyedClientChecksEveryNewConnection(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	var dials atomic.Int32
	g := newGetter(func(rule, netip.Addr) error {
		if dials.Add(1) > 1 {
			return ErrNotAllowed
		}
		return nil
	}, nil)
	var errs []error
	for range 2 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Close = true
		resp, err := g.KeyedClient().Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		errs = append(errs, err)
	}
	if errs[0] != nil || !errors.Is(errs[1], ErrNotAllowed) {
		t.Errorf("errors = %v, want none, then ErrNotAllowed", errs)
	}
	if hits.Load() != 1 {
		t.Errorf("the server was reached %d times, want 1", hits.Load())
	}
}

// The client an API key goes through refuses a redirect and an address that is
// not public, so a changed answer cannot send the key to the router or the
// network behind it.
func TestPublicClientRefusesRedirectsAndNonPublicAddresses(t *testing.T) {
	t.Parallel()
	c := PublicClient()
	if c == nil || c.CheckRedirect == nil {
		t.Fatalf("client = %+v", c)
	}
	if err := c.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("CheckRedirect = %v", err)
	}
	if tr, ok := c.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Errorf("transport = %+v, want no proxy", c.Transport)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrNotAllowed) {
		t.Errorf("a loopback server: err = %v, want %v", err, ErrNotAllowed)
	}
	if hits.Load() != 0 {
		t.Error("the loopback server was reached")
	}
	if PublicClient() != c {
		t.Error("PublicClient hands out a new client each time")
	}
}

package services

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/certs"
	"ostiole/internal/model"
	"ostiole/internal/requestlog"
)

// kexDial is a Dial that counts. It returns ctx.Err() once the context is
// done and otherwise dials with a net.Dialer: to when set, else the address
// it was asked for. A test that has a release channel makes it wait there
// first, after telling entered.
type kexDial struct {
	to      string
	release chan struct{}
	entered chan struct{}

	n     atomic.Int32
	mu    sync.Mutex
	asked []string
}

func (d *kexDial) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d.n.Add(1)
	d.mu.Lock()
	d.asked = append(d.asked, address)
	d.mu.Unlock()
	if d.entered != nil {
		d.entered <- struct{}{}
	}
	if d.release != nil {
		select {
		case <-d.release:
		case <-ctx.Done():
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.to != "" {
		address = d.to
	}
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

// kexUnit answers the proxy unit's MainPID with the pid it holds, and
// nothing else. A test that moves pid has the proxy restarted; one that sets
// gone has systemctl fail.
type kexUnit struct {
	pid  atomic.Int32
	gone bool
}

func (u *kexUnit) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if u.gone {
		return nil, errors.New("systemctl failed")
	}
	if name == "systemctl" && slices.Equal(args, []string{"show", "--property=MainPID", "--value", ProxyUnit}) {
		return []byte(strconv.Itoa(int(u.pid.Load())) + "\n"), nil
	}
	return nil, errors.New("unexpected command " + name)
}

// kexServer is a TLS server on a loopback port that offers the groups it
// was given, and says which names it was sent.
type kexServer struct {
	addr  string
	port  uint16
	hold  chan struct{} // when set, a ClientHello waits for it
	hello chan string
	mu    sync.Mutex
	names []string
}

func newKexServer(t *testing.T, curves []tls.CurveID) *kexServer {
	t.Helper()
	cert, key, err := certs.GenerateSelfSigned([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	s := &kexServer{hello: make(chan string, 16)}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{pair},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: curves,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			s.mu.Lock()
			s.names = append(s.names, h.ServerName)
			s.mu.Unlock()
			select {
			case s.hello <- h.ServerName:
			default:
			}
			if s.hold != nil {
				<-s.hold
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s.addr = l.Addr().String()
	port, err := strconv.Atoi(s.addr[strings.LastIndex(s.addr, ":")+1:])
	if err != nil {
		t.Fatal(err)
	}
	s.port = uint16(port)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	return s
}

func (s *kexServer) sent() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.names)
}

// kexCaddyGroups are the groups Caddy offers when its policy names none.
var kexCaddyGroups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}

func kexSite(id string, hosts ...string) model.ProxySite {
	return model.ProxySite{ID: id, Enabled: true, Hosts: hosts, Pool: "web"}
}

// receive waits up to ten seconds for ch.
func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("gave up waiting for %s", what)
	}
	var none T
	return none
}

// kexSettings is a proxy with two sites on port.
func kexSettings(port uint16) model.Proxy {
	return model.Proxy{
		Enabled: true, HTTPSPort: port,
		Sites: []model.ProxySite{kexSite("a", "a.example.com"), kexSite("b", "b.example.com")},
	}
}

// kexProxy is a proxy with a directory and a binary of its own, so no test
// stats or runs anything of the host's, and with both files timed age ago.
// Its Cmd is a *kexUnit.
func kexProxy(t *testing.T, d *kexDial, age time.Duration) *Proxy {
	t.Helper()
	dir := t.TempDir()
	p := &Proxy{Dir: dir, Binary: filepath.Join(dir, "ostiole-proxy"), Dial: d.dial, Cmd: &kexUnit{}}
	for _, f := range []string{p.Binary, p.ConfPath()} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		setAge(t, f, age)
	}
	return p
}

// setAge times a file age ago. A rewrite is never what changes a time, as
// a coarse clock can keep it.
func setAge(t *testing.T, path string, age time.Duration) {
	t.Helper()
	when := time.Now().Add(-age)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

func TestKeyExchangeOfNamesTheGroup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		id   tls.CurveID
		want ProxyKeyExchange
	}{
		{"none", 0, ProxyKeyExchange{}},
		{"classical", tls.X25519, ProxyKeyExchange{Group: "X25519"}},
		{"hybrid", tls.X25519MLKEM768, ProxyKeyExchange{Group: "X25519MLKEM768", PostQuantum: true}},
	} {
		if got := keyExchangeOf(tls.ConnectionState{CurveID: tc.id}); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestKeyExchangeReadsWhatTheServerPicks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		curves []tls.CurveID
		want   ProxyKeyExchange
	}{
		{"Caddy's groups", kexCaddyGroups, ProxyKeyExchange{Group: "X25519MLKEM768", PostQuantum: true}},
		{"no hybrid", []tls.CurveID{tls.X25519, tls.CurveP256}, ProxyKeyExchange{Group: "X25519"}},
		{"P-256 alone", []tls.CurveID{tls.CurveP256}, ProxyKeyExchange{Group: "CurveP256"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newKexServer(t, tc.curves)
			d := &kexDial{}
			got := kexProxy(t, d, time.Minute).KeyExchange(t.Context(), kexSettings(srv.port))
			if got != tc.want {
				t.Errorf("%+v, want %+v", got, tc.want)
			}
			if want := "127.0.0.1:" + strconv.Itoa(int(srv.port)); !slices.Equal(d.asked, []string{want}) {
				t.Errorf("dialled %v, want only %s", d.asked, want)
			}
			if got := srv.sent(); !slices.Equal(got, []string{"a.example.com"}) {
				t.Errorf("the server was sent the names %v", got)
			}
		})
	}
	t.Run("a closed port", func(t *testing.T) {
		t.Parallel()
		got := kexProxy(t, &kexDial{}, time.Minute).KeyExchange(t.Context(), kexSettings(freePort(t)))
		if got != (ProxyKeyExchange{}) {
			t.Errorf("%+v, want nothing", got)
		}
	})
}

func TestKeyExchangeAsksNothingWithNothingToAsk(t *testing.T) {
	t.Parallel()
	off := kexSettings(8443)
	off.Enabled = false
	noneEnabled := kexSettings(8443)
	for i := range noneEnabled.Sites {
		noneEnabled.Sites[i].Enabled = false
	}
	noHosts := kexSettings(8443)
	noHosts.Sites = []model.ProxySite{kexSite("a"), {ID: "b", Hosts: []string{"b.example.com"}, Pool: "web"}}
	for name, pr := range map[string]model.Proxy{
		"the proxy off": off, "no enabled site": noneEnabled, "an enabled site without a host": noHosts,
	} {
		d := &kexDial{}
		p := kexProxy(t, d, time.Minute)
		if got := p.KeyExchange(t.Context(), pr); got != (ProxyKeyExchange{}) {
			t.Errorf("%s: %+v", name, got)
		}
		if n := d.n.Load(); n != 0 {
			t.Errorf("%s: dialled %d times", name, n)
		}
		if p.kex.held {
			t.Errorf("%s: an answer was kept for nothing", name)
		}
	}
}

func TestKeyExchangeSendsTheNameOfTheFirstSiteWithAHost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		sites []model.ProxySite
		want  string
	}{
		{"the first site", []model.ProxySite{kexSite("a", "a.example.com"), kexSite("b", "b.example.com")}, "a.example.com"},
		{"past a site that is off or has no host",
			[]model.ProxySite{{ID: "x", Hosts: []string{"x.example.com"}}, kexSite("y"), kexSite("a", "a.example.com")}, "a.example.com"},
		{"a name before a wildcard", []model.ProxySite{kexSite("a", "*.wild.example.com", "plain.example.com")}, "plain.example.com"},
		{"a wildcard alone", []model.ProxySite{kexSite("a", "*.wild.example.com", "*.other.example.com")}, "probe.wild.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newKexServer(t, kexCaddyGroups)
			pr := model.Proxy{Enabled: true, HTTPSPort: srv.port, Sites: tc.sites}
			got := kexProxy(t, &kexDial{}, time.Minute).KeyExchange(t.Context(), pr)
			if !got.PostQuantum {
				t.Errorf("%+v", got)
			}
			if sent := srv.sent(); !slices.Equal(sent, []string{tc.want}) {
				t.Errorf("sent %v, want %s", sent, tc.want)
			}
		})
	}
}

func TestKeyExchangeIsKeptUntilSomethingChanges(t *testing.T) {
	t.Parallel()
	srv := newKexServer(t, kexCaddyGroups)
	read := func(t *testing.T, p *Proxy, pr model.Proxy) {
		t.Helper()
		if got := p.KeyExchange(t.Context(), pr); !got.PostQuantum {
			t.Fatalf("%+v", got)
		}
	}

	t.Run("two reads dial once", func(t *testing.T) {
		d := &kexDial{}
		p := kexProxy(t, d, 20*time.Second)
		read(t, p, kexSettings(srv.port))
		read(t, p, kexSettings(srv.port))
		if n := d.n.Load(); n != 1 {
			t.Errorf("dialled %d times", n)
		}
	})

	t.Run("a process that cannot be read is one process", func(t *testing.T) {
		d := &kexDial{}
		p := kexProxy(t, d, 20*time.Second)
		p.Cmd.(*kexUnit).gone = true
		read(t, p, kexSettings(srv.port))
		read(t, p, kexSettings(srv.port))
		if n := d.n.Load(); n != 1 {
			t.Errorf("dialled %d times", n)
		}
	})

	for _, tc := range []struct {
		name   string
		change func(t *testing.T, p *Proxy, pr *model.Proxy)
	}{
		{"the configuration's time", func(t *testing.T, p *Proxy, _ *model.Proxy) { setAge(t, p.ConfPath(), 30*time.Second) }},
		{"the configuration's size", func(t *testing.T, p *Proxy, _ *model.Proxy) {
			info, err := os.Stat(p.ConfPath())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p.ConfPath(), []byte("longer"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p.ConfPath(), info.ModTime(), info.ModTime()); err != nil {
				t.Fatal(err)
			}
		}},
		{"the binary's time", func(t *testing.T, p *Proxy, _ *model.Proxy) { setAge(t, p.Binary, 30*time.Second) }},
		{"the port", func(_ *testing.T, _ *Proxy, pr *model.Proxy) { pr.HTTPSPort++ }},
		{"the first site", func(_ *testing.T, _ *Proxy, pr *model.Proxy) { pr.Sites = pr.Sites[1:] }},
		{"the proxy's process", func(_ *testing.T, p *Proxy, _ *model.Proxy) { p.Cmd.(*kexUnit).pid.Add(1) }},
	} {
		t.Run(tc.name+" asks again", func(t *testing.T) {
			d := &kexDial{to: srv.addr}
			p := kexProxy(t, d, 20*time.Second)
			pr := kexSettings(srv.port)
			read(t, p, pr)
			tc.change(t, p, &pr)
			read(t, p, pr)
			read(t, p, pr)
			if n := d.n.Load(); n != 2 {
				t.Errorf("dialled %d times, want 2", n)
			}
		})
	}
}

// An answer lives from the start of its run: kept for ten minutes when both
// files are settled, and for four seconds while either was written within
// the reload window, or is dated in the future.
func TestKeyExchangeLivesAsLongAsItsFilesAreSettled(t *testing.T) {
	t.Parallel()
	srv := newKexServer(t, kexCaddyGroups)
	for _, tc := range []struct {
		name      string
		bin, conf time.Duration // how long ago each was written
		kept      time.Duration
	}{
		{"both settled", 20 * time.Second, 20 * time.Second, kexSettled},
		{"the configuration just written", 20 * time.Second, 0, kexShort},
		{"the binary just written", 0, 20 * time.Second, kexShort},
		{"a time in the future", 20 * time.Second, -time.Hour, kexShort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := &kexDial{}
			p := kexProxy(t, d, time.Minute)
			setAge(t, p.Binary, tc.bin)
			setAge(t, p.ConfPath(), tc.conf)
			pr := kexSettings(srv.port)
			p.KeyExchange(t.Context(), pr)
			for _, probe := range []struct {
				age   time.Duration
				dials int32
			}{{tc.kept - time.Second, 1}, {tc.kept + time.Second, 2}} {
				p.kex.started = time.Now().Add(-probe.age)
				p.KeyExchange(t.Context(), pr)
				if n := d.n.Load(); n != probe.dials {
					t.Errorf("run %v ago: %d dials, want %d", probe.age, n, probe.dials)
				}
			}
		})
	}
}

func TestKeyExchangeMissIsAskedAgainAfterFourSeconds(t *testing.T) {
	t.Parallel()
	d := &kexDial{}
	p := kexProxy(t, d, time.Hour)
	pr := kexSettings(freePort(t))
	p.KeyExchange(t.Context(), pr)
	p.KeyExchange(t.Context(), pr)
	if n := d.n.Load(); n != 1 {
		t.Fatalf("dialled %d times, want a miss kept", n)
	}
	p.kex.started = time.Now().Add(-3 * time.Second)
	p.KeyExchange(t.Context(), pr)
	if n := d.n.Load(); n != 1 {
		t.Errorf("a miss 3 s old was asked again: %d dials", n)
	}
	p.kex.started = time.Now().Add(-5 * time.Second)
	p.KeyExchange(t.Context(), pr)
	if n := d.n.Load(); n != 2 {
		t.Errorf("a miss 5 s old was not asked again: %d dials", n)
	}
}

// A caller that goes away cannot end the run the next reader is served
// from. Taking the detached context out of KeyExchange makes the dial, or
// the handshake, return the caller's cancellation and fail this.
func TestKeyExchangeSurvivesACallerThatGoesAway(t *testing.T) {
	t.Parallel()
	want := ProxyKeyExchange{Group: "X25519MLKEM768", PostQuantum: true}
	check := func(t *testing.T, p *Proxy, pr model.Proxy, d *kexDial, got <-chan ProxyKeyExchange) {
		t.Helper()
		if out := receive(t, got, "the cancelled caller's answer"); out != want {
			t.Errorf("the cancelled caller read %+v, want %+v", out, want)
		}
		if out := p.KeyExchange(t.Context(), pr); out != want {
			t.Errorf("the next reader read %+v, want %+v", out, want)
		}
		if n := d.n.Load(); n != 1 {
			t.Errorf("dialled %d times, want the run shared", n)
		}
	}

	t.Run("in the dial", func(t *testing.T) {
		t.Parallel()
		srv := newKexServer(t, kexCaddyGroups)
		d := &kexDial{release: make(chan struct{}), entered: make(chan struct{}, 1)}
		p, pr := kexProxy(t, d, time.Minute), kexSettings(srv.port)
		ctx, cancel := context.WithCancel(t.Context())
		got := make(chan ProxyKeyExchange, 1)
		go func() { got <- p.KeyExchange(ctx, pr) }()
		receive(t, d.entered, "the dial")
		cancel()
		close(d.release)
		check(t, p, pr, d, got)
	})

	t.Run("in the handshake", func(t *testing.T) {
		t.Parallel()
		srv := newKexServer(t, kexCaddyGroups)
		srv.hold = make(chan struct{})
		d := &kexDial{}
		p, pr := kexProxy(t, d, time.Minute), kexSettings(srv.port)
		ctx, cancel := context.WithCancel(t.Context())
		got := make(chan ProxyKeyExchange, 1)
		go func() { got <- p.KeyExchange(ctx, pr) }()
		receive(t, srv.hello, "the client hello")
		cancel()
		close(srv.hold)
		check(t, p, pr, d, got)
	})
}

// requestsFor counts the request lines in out that name site.
func requestsFor(out, site string) int {
	n := 0
	for l := range strings.SplitSeq(out, "\n") {
		if r, ok := requestlog.Parse(l); ok && r.Site == site {
			n++
		}
	}
	return n
}

// counted is a proxy of its own, asked once, with the dial counted.
func counted(t *testing.T, run kexRun, pr model.Proxy) (ProxyKeyExchange, int32) {
	t.Helper()
	dir := filepath.Dir(run.path)
	bin := filepath.Join(t.TempDir(), "ostiole-proxy")
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := &kexDial{}
	p := &Proxy{Dir: dir, Binary: bin, Dial: d.dial, Cmd: &kexUnit{}}
	return p.KeyExchange(t.Context(), pr), d.n.Load()
}

func TestTheCheckReadsARunningProxy(t *testing.T) {
	t.Parallel()
	run := kexSidecar(t, nil)
	want := ProxyKeyExchange{Group: "X25519MLKEM768", PostQuantum: true}

	if got, _ := counted(t, run, run.pr); got != want {
		t.Errorf("the proxy read as %+v, want %+v", got, want)
	}

	// The name the check makes up for a wildcard has met Caddy's own match.
	wild := run.pr
	wild.Sites = slices.Clone(wild.Sites)
	for i := range wild.Sites {
		wild.Sites[i].Enabled = wild.Sites[i].ID == "wild"
	}
	if got, _ := counted(t, run, wild); got != want {
		t.Errorf("the wildcard site read as %+v, want %+v", got, want)
	}

	// The check leaves no trace at info: nothing names the site it asked,
	// no request line is made, and no handshake is logged.
	other := run.names[1]
	fetch(t, run.secure, other, "https://"+other+"/")
	waitFor(t, "a request line for the second site", func() bool { return requestsFor(run.out.String(), "builtin") >= 1 })
	before := len(run.out.String())
	if got, dials := counted(t, run, run.pr); got != want || dials != 1 {
		t.Errorf("the check read %+v in %d dials, want %+v in one", got, dials, want)
	}
	fetch(t, run.secure, other, "https://"+other+"/")
	waitFor(t, "the second site's request line after the check",
		func() bool { return requestsFor(run.out.String()[before:], "builtin") >= 1 })
	tail := run.out.String()[before:]
	if strings.Contains(tail, run.names[0]) {
		t.Errorf("the check's site is named in what the proxy wrote:\n%s", tail)
	}
	if n := strings.Count(tail, "http.log.access"); n != 1 {
		t.Errorf("%d request lines since the check, want only the second fetch's:\n%s", n, tail)
	}
	for _, trace := range []string{"tls.handshake", "handshake error"} {
		if strings.Contains(tail, trace) {
			t.Errorf("%q in what the proxy wrote:\n%s", trace, tail)
		}
	}
}

func TestTheCheckReadsAProxyWithoutTheHybridAsClassical(t *testing.T) {
	t.Parallel()
	run := kexSidecar(t, onlyX25519(t))
	got, _ := counted(t, run, run.pr)
	if want := (ProxyKeyExchange{Group: "X25519"}); got != want {
		t.Errorf("the proxy read as %+v, want %+v", got, want)
	}
}

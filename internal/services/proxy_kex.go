package services

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"ostiole/internal/model"
)

// ProxyKeyExchange is the key exchange the proxy negotiated with a client
// that offers the hybrid and every classical group. Group is empty when
// nothing was checked.
type ProxyKeyExchange struct {
	Group       string `json:"group"`
	PostQuantum bool   `json:"postQuantum"`
}

// How long the check waits, and how long an answer is kept. A miss and an
// answer read while the proxy may still be loading its configuration are
// kept under the page's poll of 5 s; any other is kept as a bound, since
// the key carries what can change it.
const (
	kexTimeout  = 2 * time.Second
	kexShort    = 4 * time.Second
	kexSettled  = 10 * time.Minute
	kexLoopback = "127.0.0.1"
)

// kexOffer is what a browser offers: the hybrid and every classical group,
// so a proxy that lacks the hybrid answers with what it has.
var kexOffer = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

// kexKey is what can change the answer: the binary and the render, as the
// time of one and the time and size of the other, the process serving, and
// what is asked.
type kexKey struct {
	bin, conf time.Time
	confSize  int64
	pid       string
	port      uint16
	sni       string
}

func (k kexKey) same(o kexKey) bool {
	return k.bin.Equal(o.bin) && k.conf.Equal(o.conf) && k.confSize == o.confSize && k.pid == o.pid && k.port == o.port && k.sni == o.sni
}

// kexSlot is the last answer, the time its run started and how long it
// lives from then.
type kexSlot struct {
	held    bool
	key     kexKey
	started time.Time
	life    time.Duration
	out     ProxyKeyExchange
}

// KeyExchange asks the proxy once, on this router's own address.
func (p *Proxy) KeyExchange(ctx context.Context, pr model.Proxy) ProxyKeyExchange {
	if !pr.Enabled {
		return ProxyKeyExchange{}
	}
	sni := kexName(pr)
	if sni == "" {
		return ProxyKeyExchange{}
	}
	port := pr.HTTPSPortOr()

	p.kexMu.Lock()
	defer p.kexMu.Unlock()
	key := p.kexKey(ctx, port, sni)
	if p.kex.held && p.kex.key.same(key) && time.Since(p.kex.started) < p.kex.life {
		return p.kex.out
	}
	started := time.Now()
	out := p.negotiate(ctx, port, sni)
	p.kex = kexSlot{held: true, key: key, started: started, life: kexLife(out, key, started), out: out}
	return out
}

// kexName is the name the check sends: the first host of the first enabled
// site that has one which is not a wildcard, or that site's first wildcard
// with its star replaced, which Caddy's own SNI match takes. A name is
// never an address, so the handshake always names one.
func kexName(pr model.Proxy) string {
	for _, site := range pr.Sites {
		if !site.Enabled || len(site.Hosts) == 0 {
			continue
		}
		for _, h := range site.Hosts {
			if !strings.HasPrefix(h, "*.") {
				return h
			}
		}
		return "probe." + strings.TrimPrefix(site.Hosts[0], "*.")
	}
	return ""
}

// kexKey reads the two files and the unit's process. A missing file is the
// zero time and a process that cannot be read is empty.
func (p *Proxy) kexKey(ctx context.Context, port uint16, sni string) kexKey {
	key := kexKey{port: port, sni: sni}
	if out, err := p.cmd().Run(ctx, "systemctl", "show", "--property=MainPID", "--value", ProxyUnit); err == nil {
		key.pid = strings.TrimSpace(string(out))
	}
	if p.Binary == "" {
		key.bin = binaryModTime(ProxyBinaryName)
	} else if info, err := os.Stat(p.Binary); err == nil {
		key.bin = info.ModTime()
	}
	if info, err := os.Stat(p.ConfPath()); err == nil {
		key.conf, key.confSize = info.ModTime(), info.Size()
	}
	return key
}

// kexLife is how long an answer is kept, from the start of its run. A file
// is young when the run started less than reloadSettle after it was
// written, as the old configuration or binary may still be serving; a time
// in the future is young too.
func kexLife(out ProxyKeyExchange, key kexKey, started time.Time) time.Duration {
	young := func(mod time.Time) bool { return !mod.IsZero() && started.Sub(mod) < reloadSettle }
	if out.Group == "" || young(key.bin) || young(key.conf) {
		return kexShort
	}
	return kexSettled
}

// negotiate makes the handshake under a context of its own, so a caller
// that goes away cannot end a run the next one is waiting on.
func (p *Proxy) negotiate(ctx context.Context, port uint16, sni string) ProxyKeyExchange {
	run, cancel := context.WithTimeout(context.WithoutCancel(ctx), kexTimeout)
	defer cancel()
	dial := p.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(run, "tcp", net.JoinHostPort(kexLoopback, strconv.Itoa(int(port))))
	if err != nil {
		return ProxyKeyExchange{}
	}
	defer func() { _ = conn.Close() }()
	// The check reads the group a listener on this host negotiated. It
	// sends no request and acts on nothing the peer says. The built-in
	// pair is self-signed, so verifying would fail the sites that use it.
	c := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   kexOffer,
		InsecureSkipVerify: true, //nolint:gosec // loopback, reads the negotiated group only
	})
	if err := c.HandshakeContext(run); err != nil {
		return ProxyKeyExchange{}
	}
	return keyExchangeOf(c.ConnectionState())
}

// keyExchangeOf names the group a finished handshake used.
func keyExchangeOf(state tls.ConnectionState) ProxyKeyExchange {
	if state.CurveID == 0 {
		return ProxyKeyExchange{}
	}
	return ProxyKeyExchange{Group: state.CurveID.String(), PostQuantum: state.CurveID == tls.X25519MLKEM768}
}

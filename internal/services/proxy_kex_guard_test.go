package services

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
)

// kexRun is a proxy kexSidecar started: the run, its settings, and the name
// to dial for each site, which for the wildcard one is a name it covers.
type kexRun struct {
	*runningSidecar
	pr    model.Proxy
	names []string
}

// kexSidecar runs the proxy at the info level with three sites: one on a
// certificate of its own, one on the built-in pair, and one whose only host
// is a wildcard.
func kexSidecar(t *testing.T, edit func(conf string) string) kexRun {
	t.Helper()
	bin := sidecar(t)
	pr := model.Proxy{
		Enabled: true, HTTPPort: freePort(t), HTTPSPort: freePort(t),
		Pools: []model.ProxyPool{{ID: "web", Upstreams: []model.ProxyUpstream{{Address: answer(t, "ok")}}}},
		Sites: []model.ProxySite{
			{ID: "own", Enabled: true, Hosts: []string{"own.example.com"}, Certificate: "own", Pool: "web"},
			{ID: "builtin", Enabled: true, Hosts: []string{"builtin.example.com"}, Pool: "web"},
			{ID: "wild", Enabled: true, Hosts: []string{"*.wild.example.com"}, Certificate: "wild", Pool: "web"},
		},
	}
	cfg := &model.Config{}
	cfg.System.Logging.Level = model.LogInfo
	cfg.Services.Proxy = pr
	run := runSidecarWith(t, bin, cfg, "", map[string][]string{
		"own":                 {"own.example.com"},
		"wild":                {"*.wild.example.com"},
		model.SelfCertificate: {"127.0.0.1"},
	}, edit)
	return kexRun{run, pr, []string{"own.example.com", "builtin.example.com", "probe.wild.example.com"}}
}

// dialOnly makes one TLS 1.3 handshake with addr naming sni and offering
// only group. It has a configuration of its own and never the check it
// guards.
func dialOnly(addr, sni string, group tls.CurveID) (tls.ConnectionState, error) {
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			ServerName:         sni,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{group},
			InsecureSkipVerify: true,
		},
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = conn.Close() }()
	return conn.(*tls.Conn).ConnectionState(), nil
}

// onlyX25519 puts a curve list without the hybrid beside the certificate
// selection of every site's policy. It fails the test when that does not
// change all three.
func onlyX25519(t *testing.T) func(conf string) string {
	return func(conf string) string {
		t.Helper()
		const key = `"certificate_selection"`
		if n := strings.Count(conf, key); n != 3 {
			t.Fatalf("%d site policies in the configuration, want 3", n)
		}
		return strings.ReplaceAll(conf, key, `"curves": ["x25519"], `+key)
	}
}

// A client that offers only the hybrid gets it from every site, and one
// that lacks it still gets in. This is what fails when a Caddy, Go or
// render change drops the hybrid.
func TestProxySitesNegotiateTheHybridKeyExchange(t *testing.T) {
	t.Parallel()
	run := kexSidecar(t, nil)
	for _, sni := range run.names {
		state, err := dialOnly(run.secure, sni, tls.X25519MLKEM768)
		switch {
		case err != nil:
			t.Errorf("%s: offering only the hybrid: %v", sni, err)
		case state.CurveID != tls.X25519MLKEM768:
			t.Errorf("%s: negotiated %v, want %v", sni, state.CurveID, tls.X25519MLKEM768)
		}
		state, err = dialOnly(run.secure, sni, tls.X25519)
		switch {
		case err != nil:
			t.Errorf("%s: offering only X25519: %v", sni, err)
		case state.CurveID != tls.X25519:
			t.Errorf("%s: negotiated %v, want %v", sni, state.CurveID, tls.X25519)
		}
	}
}

// The negative control: a proxy that lists X25519 alone turns the hybrid
// away with a handshake failure, which the drop policy for an unknown name
// does not ("internal error"), and still lets X25519 in. So the test above
// cannot stay green on a wrong listener or a wrong name.
func TestTheKeyExchangeGuardSeesAProxyWithoutTheHybrid(t *testing.T) {
	t.Parallel()
	run := kexSidecar(t, onlyX25519(t))
	for _, sni := range run.names {
		_, err := dialOnly(run.secure, sni, tls.X25519MLKEM768)
		switch {
		case err == nil:
			t.Errorf("%s: the hybrid went through a proxy that lists X25519 alone", sni)
		case !refused(err) || !strings.Contains(err.Error(), "handshake failure"):
			t.Errorf("%s: offering only the hybrid: %v, want a refused handshake failure", sni, err)
		}
		state, err := dialOnly(run.secure, sni, tls.X25519)
		switch {
		case err != nil:
			t.Errorf("%s: offering only X25519: %v", sni, err)
		case state.CurveID != tls.X25519:
			t.Errorf("%s: negotiated %v, want %v", sni, state.CurveID, tls.X25519)
		}
	}
}

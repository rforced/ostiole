package services

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
	"ostiole/internal/wafevent"
)

// A credential in the usual places stays out of an event, whichever rule
// quotes it, and an attack in a plain argument is shown. It is no more than
// that: a password in a sentence or in a field called q is shown.
func TestNoEventHoldsAUsualCredential(t *testing.T) {
	t.Parallel()
	const secret = "zq7mark' or 1=1 -- $(id) <script>&zq7mark"
	bin := sidecar(t)
	cfg := &model.Config{}
	cfg.Services.Proxy = model.Proxy{
		Enabled: true, HTTPPort: freePort(t), HTTPSPort: freePort(t),
		Pools:    []model.ProxyPool{{ID: "app", Upstreams: []model.ProxyUpstream{{Address: answer(t, "ok")}}}},
		Profiles: []model.WAFProfile{{ID: "p1", Paranoia: 4}},
		Sites: []model.ProxySite{{ID: "web", Enabled: true, Hosts: []string{"web.example.com"}, Pool: "app",
			PlainHTTP: true, WAF: "p1", RedactPaths: []string{"/s/"}}},
	}
	plain, _, out := runSidecar(t, bin, cfg, "", map[string][]string{model.SelfCertificate: {"127.0.0.1"}})

	const form = "application/x-www-form-urlencoded"
	for _, r := range []struct {
		name, target, contentType, body string
		header                          []string
	}{
		{"cookie", "/", "", "", []string{"Cookie", "a=1; theme=" + strings.ReplaceAll(secret, ";", "%3B")}},
		{"authorization", "/", "", "", []string{"Authorization", "Bearer " + secret}},
		{"api-key", "/", "", "", []string{"X-Api-Key", secret}},
		{"query", "/?access_token=" + url.QueryEscape("zq7mark' or 1=1 -- $(id)") + "&b=2", "", "", nil},
		{"hidden-path", "/s/" + url.PathEscape("zq7mark' or 1=1"), "", "", nil},
		{"form", "/", form, "user=anna&password=" + url.QueryEscape(secret) + "&b=2", nil},
		{"json", "/", "application/json", `{"user":"anna","password":"` + secret + `"}`, nil},
		{"multipart", "/", "multipart/form-data; boundary=XyZ", mpBody("XyZ", mpField("user", "anna"), mpField("password", secret)), nil},
		{"argument", "/?q=" + url.QueryEscape("word' or 1=1 -- $(id)"), "", "", nil},
	} {
		sep := "?"
		if strings.Contains(r.target, "?") {
			sep = "&"
		}
		req := newRequest(t, "http://web.example.com"+r.target+sep+"case="+r.name, r.contentType, r.body, r.header...)
		if got := send(t, plain, req); got != 200 {
			t.Errorf("%s: status %d", r.name, got)
		}
	}
	waitFor(t, "the last event", func() bool { return strings.Contains(out.String(), "case=argument") })
	events, shown := 0, false
	for line := range strings.Lines(out.String()) {
		ev, ok := wafevent.Parse(line)
		if !ok {
			continue
		}
		events++
		if strings.Contains(strings.ToLower(line), "zq7mark") {
			t.Errorf("shown: %s", line)
		}
		shown = shown || strings.HasSuffix(ev.URI, "case=argument") && slices.ContainsFunc(ev.Rules, func(h wafevent.Hit) bool {
			return strings.Contains(h.Data, "found within ARGS:q: word' or 1=1")
		})
	}
	if events != 9 || !shown {
		t.Errorf("%d events, and a plain argument is shown: %v", events, shown)
	}
}

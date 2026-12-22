package services

import (
	"encoding/hex"
	"net/http"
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

// CRS 4.32 writes some matches from a TX variable or as a list of words, and
// a path in hex. They hide what the older forms hid.
func TestNoEventHoldsAUsualCredentialInCRS432Forms(t *testing.T) {
	t.Parallel()
	bin := sidecar(t)
	cfg := &model.Config{}
	cfg.Services.Proxy = model.Proxy{
		Enabled: true, HTTPPort: freePort(t), HTTPSPort: freePort(t),
		Pools:    []model.ProxyPool{{ID: "app", Upstreams: []model.ProxyUpstream{{Address: answer(t, "ok")}}}},
		Profiles: []model.WAFProfile{{ID: "p1", Paranoia: 2}},
		Sites: []model.ProxySite{{ID: "web", Enabled: true, Hosts: []string{"web.example.com"}, Pool: "app",
			PlainHTTP: true, WAF: "p1", RedactPaths: []string{"/s/"}}},
	}
	plain, _, out := runSidecar(t, bin, cfg, "", map[string][]string{model.SelfCertificate: {"127.0.0.1"}})

	const form = "application/x-www-form-urlencoded"
	fired := map[int]bool{942133: false, 942134: false, 942570: false, 921290: false}
	hexed := hex.EncodeToString([]byte("zq7mark"))
	for _, s := range []string{"x' or zq7mark=zq7mark", "x' or zq7mark<>zq7marb", "exec zq7mark ;xp_cmdshell zq7mark"} {
		for _, req := range []*http.Request{
			newRequest(t, "http://web.example.com/", form, "user=anna&password="+url.QueryEscape(s)),
			newRequest(t, "http://web.example.com/?access_token="+url.QueryEscape(s), "", ""),
			newRequest(t, "http://web.example.com/", "", "", "Cookie", "theme="+strings.ReplaceAll(s, ";", "%3B")),
		} {
			send(t, plain, req)
		}
	}
	send(t, plain, newRequest(t, "http://web.example.com/s/zq7mark%E2%80%A8", "", ""))
	send(t, plain, newRequest(t, "http://web.example.com/?q="+url.QueryEscape("x' or word=word"), "", ""))
	waitFor(t, "the last event", func() bool { return strings.Contains(out.String(), "ARGS:q word/word") })
	for line := range strings.Lines(out.String()) {
		ev, ok := wafevent.Parse(line)
		if !ok {
			continue
		}
		if low := strings.ToLower(line); strings.Contains(low, "zq7mar") || strings.Contains(low, hexed) {
			t.Errorf("shown: %s", line)
		}
		for _, h := range ev.Rules {
			if _, ok := fired[h.ID]; ok {
				fired[h.ID] = true
			}
		}
	}
	for id, ok := range fired {
		if !ok {
			t.Errorf("rule %d did not fire", id)
		}
	}
}

// An exclusion still lifts what it did before CRS 4.32 split 942190, and one
// of an argument works under the rule number an event names.
func TestAnExclusionOutlivesARuleSplit(t *testing.T) {
	t.Parallel()
	bin := sidecar(t)
	cfg := &model.Config{}
	cfg.Services.Proxy = model.Proxy{
		Enabled: true, HTTPPort: freePort(t), HTTPSPort: freePort(t),
		Pools: []model.ProxyPool{{ID: "app", Upstreams: []model.ProxyUpstream{{Address: answer(t, "ok")}}}},
		Profiles: []model.WAFProfile{
			{ID: "paths", Mode: "block", Paranoia: 2, Exclusions: []model.WAFExclusion{
				{Rule: "942190", Path: "/rule"}, {Rule: "942100-942199", Path: "/range"}, {Rule: "942190", Path: "/arg", Target: "ARGS:q"},
				{Rule: "942133", Path: "/pair", Target: "ARGS:q"},
			}},
			{ID: "global", Mode: "block", Paranoia: 2, Exclusions: []model.WAFExclusion{
				{Rule: "942190", Target: "ARGS:q"}, {Rule: "942134", Target: "ARGS:q"}}},
		},
		Sites: []model.ProxySite{
			{ID: "paths", Enabled: true, Hosts: []string{"paths.example.com"}, Pool: "app", PlainHTTP: true, WAF: "paths"},
			{ID: "global", Enabled: true, Hosts: []string{"global.example.com"}, Pool: "app", PlainHTTP: true, WAF: "global"},
		},
	}
	plain, _, _ := runSidecar(t, bin, cfg, "", map[string][]string{model.SelfCertificate: {"127.0.0.1"}})
	const split, same, differ = "Select a lead, then test create_user(name)", "a=a", "a<b"
	for _, c := range []struct {
		target, value string
		want          int
	}{
		{"paths.example.com/other?q=", split, 403},
		{"paths.example.com/rule?q=", split, 200},
		{"paths.example.com/range?q=", split, 200},
		{"paths.example.com/arg?q=", split, 200},
		{"paths.example.com/arg?z=", split, 403},
		{"paths.example.com/other?q=", same, 403},
		{"paths.example.com/pair?q=", same, 200},
		{"paths.example.com/pair?z=", same, 403},
		{"global.example.com/?q=", split, 200},
		{"global.example.com/?z=", split, 403},
		{"global.example.com/?q=", differ, 200},
		{"global.example.com/?z=", differ, 403},
	} {
		if got := send(t, plain, newRequest(t, "http://"+c.target+url.QueryEscape(c.value), "", "")); got != c.want {
			t.Errorf("%s%s: status %d, want %d", c.target, c.value, got, c.want)
		}
	}
}

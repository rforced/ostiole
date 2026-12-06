package services

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/wafevent"
)

// User-Agents as the crawlers' operators document them, by kind.
var crawlerUserAgents = map[string][]string{
	"training": {
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.1; +https://openai.com/gptbot)",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
		"CCBot/2.0 (https://commoncrawl.org/faq/)",
		"Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
		"meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
		"Mozilla/5.0 (compatible; Kangaroo Bot/1.0)",
	},
	"search": {
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +https://www.anthropic.com)",
	},
	"assistants": {
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
		"DuckAssistBot/1.2; (+http://duckduckgo.com/duckassistbot.html)",
	},
}

// Browsers, search engines, link previews and tools that are not AI
// crawlers, some with a name close to one.
var otherUserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
	"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
	"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
	"Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
	"Mozilla/5.0 (compatible; Exabot/3.0; +http://www.exabot.com/go/robot)",
	"iaskspider/2.0(+http://iask.com)",
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Google-CloudVertexBot; +https://cloud.google.com/enterprise-search)",
	"DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
	"Twitterbot/1.0",
	"Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
	"curl/8.11.1",
	"Go-http-client/1.1",
}

// Every name is safe to put in the rule unescaped, sits in one kind only,
// and matches its own kind and no other. The documented User-Agents match
// their kind, and browsers and other bots match none.
func TestAICrawlerPatterns(t *testing.T) {
	t.Parallel()
	safe := regexp.MustCompile(`^[A-Za-z0-9_-]+(?: [A-Za-z0-9_-]+)?$`)
	patterns := map[string]*regexp.Regexp{}
	seen := map[string]string{}
	ids := map[int]bool{}
	for _, k := range aiCrawlerKinds {
		patterns[k.name] = regexp.MustCompile(userAgentPattern(k.userAgents))
		for _, id := range []int{k.blockID, k.logID} {
			if ids[id] || id < 19101 || id > 19199 {
				t.Errorf("%s: rule ID %d is taken or outside 19101-19199", k.name, id)
			}
			ids[id] = true
		}
		for _, n := range k.userAgents {
			if !safe.MatchString(n) {
				t.Errorf("%s: %q needs escaping", k.name, n)
			}
			if other, dup := seen[strings.ToLower(n)]; dup {
				t.Errorf("%q is in %s and %s", n, other, k.name)
			}
			seen[strings.ToLower(n)] = k.name
		}
	}
	for _, k := range aiCrawlerKinds {
		for _, n := range k.userAgents {
			ua := "Mozilla/5.0 (compatible; " + strings.ToLower(n) + "/1.0)"
			for kind, re := range patterns {
				if got := re.MatchString(ua); got != (kind == k.name) {
					t.Errorf("%s pattern on %s's %q: %v", kind, k.name, n, got)
				}
			}
		}
	}
	// No name is already matched by another in its kind, which would make
	// it dead weight.
	for _, k := range aiCrawlerKinds {
		for i, n := range k.userAgents {
			others := slices.Delete(slices.Clone(k.userAgents), i, i+1)
			if regexp.MustCompile(userAgentPattern(others)).MatchString("Mozilla/5.0 (compatible; " + n + "/1.0)") {
				t.Errorf("%s: %q is matched by another name", k.name, n)
			}
		}
	}
	for kind, uas := range crawlerUserAgents {
		for _, ua := range uas {
			for other, re := range patterns {
				if got := re.MatchString(ua); got != (other == kind) {
					t.Errorf("%s pattern on %s %q: %v", other, kind, ua, got)
				}
			}
		}
	}
	for _, ua := range otherUserAgents {
		for kind, re := range patterns {
			if re.MatchString(ua) {
				t.Errorf("%s pattern matches %q", kind, ua)
			}
		}
	}
}

// A kind left empty writes nothing, and each action writes its own ID.
func TestAICrawlerRulesFollowTheProfile(t *testing.T) {
	t.Parallel()
	ids := regexp.MustCompile(`"id:(191[0-9][0-9]),`)
	for _, c := range []struct {
		crawlers model.AICrawlers
		want     []string
	}{
		{model.AICrawlers{}, nil},
		{model.AICrawlers{Training: "block"}, []string{"19101"}},
		{model.AICrawlers{Training: "log", Search: "block", Assistants: "log"}, []string{"19111", "19102", "19113"}},
		{model.AICrawlers{Search: "log", Assistants: "block"}, []string{"19112", "19103"}},
	} {
		var got []string
		for _, m := range ids.FindAllStringSubmatch(wafDirectives("/etc/ostiole/proxy", model.WAFProfile{AICrawlers: c.crawlers}, "shop"), -1) {
			got = append(got, m[1])
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%+v wrote %v, want %v", c.crawlers, got, c.want)
		}
	}
}

// Through the proxy: a profile in block mode refuses the kinds it blocks
// and logs the kinds it logs, letting those through; detect mode logs a
// block as would-block; browsers and kinds left alone pass with no event.
// A path exclusion lifts a block on its path and a global one everywhere.
func TestProxyLogsAndBlocksAICrawlers(t *testing.T) {
	t.Parallel()
	bin := sidecar(t)
	crawlers := model.AICrawlers{Training: "block", Search: "log"}
	cfg := &model.Config{}
	cfg.Services.Proxy = model.Proxy{
		Enabled: true, HTTPPort: freePort(t), HTTPSPort: freePort(t),
		Pools: []model.ProxyPool{{ID: "app", Upstreams: []model.ProxyUpstream{{Address: answer(t, "ok")}}}},
		Profiles: []model.WAFProfile{
			{ID: "block", Mode: "block", AICrawlers: crawlers,
				Exclusions: []model.WAFExclusion{{Rule: "19101", Path: "/open/"}}},
			{ID: "detect", AICrawlers: crawlers},
			{ID: "flip", Mode: "block", AICrawlers: model.AICrawlers{Search: "block", Assistants: "log"}},
			{ID: "lifted", Mode: "block", AICrawlers: crawlers, Exclusions: []model.WAFExclusion{{Rule: "19101"}}},
		},
	}
	for _, id := range []string{"block", "detect", "flip", "lifted"} {
		cfg.Services.Proxy.Sites = append(cfg.Services.Proxy.Sites, model.ProxySite{
			ID: id, Enabled: true, Hosts: []string{id + ".example.com"}, Pool: "app", PlainHTTP: true, WAF: id})
	}
	plain, _, out := runSidecar(t, bin, cfg, "", map[string][]string{model.SelfCertificate: {"127.0.0.1"}})

	msg := map[int]string{}
	for _, k := range aiCrawlerKinds {
		msg[k.blockID], msg[k.logID] = k.msg, k.msg
	}
	type sent struct {
		site, path, ua string
		rule           int
		verdict        string
	}
	var all []sent
	n := 0
	visit := func(site, prefix, ua string, rule int, verdict string) {
		t.Helper()
		n++
		path := prefix + strings.Repeat("p", n)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+site+".example.com"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "text/html")
		want := http.StatusOK
		if verdict == wafevent.VerdictBlocked {
			want = http.StatusForbidden
		}
		if got := send(t, plain, req); got != want {
			t.Errorf("%s%s as %q: status %d, want %d", site, path, ua, got, want)
		}
		all = append(all, sent{site, path, ua, rule, verdict})
	}
	for _, ua := range crawlerUserAgents["training"] {
		visit("block", "/t/", ua, 19101, wafevent.VerdictBlocked)
		visit("detect", "/t/", ua, 19101, wafevent.VerdictWouldBlock)
		visit("block", "/open/", ua, 0, "")
		visit("lifted", "/t/", ua, 0, "")
		visit("flip", "/t/", ua, 0, "")
	}
	for _, ua := range crawlerUserAgents["search"] {
		visit("block", "/s/", ua, 19112, wafevent.VerdictMatched)
		visit("detect", "/s/", ua, 19112, wafevent.VerdictMatched)
		visit("flip", "/s/", ua, 19102, wafevent.VerdictBlocked)
	}
	for _, ua := range crawlerUserAgents["assistants"] {
		visit("block", "/a/", ua, 0, "")
		visit("flip", "/a/", ua, 19113, wafevent.VerdictMatched)
	}
	for _, ua := range otherUserAgents {
		for _, site := range []string{"block", "detect", "flip"} {
			visit(site, "/o/", ua, 0, "")
		}
	}

	event := func(s sent) (wafevent.Event, bool) {
		return findEvent(out, func(ev wafevent.Event) bool { return ev.Site == s.site && ev.URI == s.path })
	}
	waitFor(t, "the events", func() bool {
		for _, s := range all {
			if _, ok := event(s); s.rule != 0 && !ok {
				return false
			}
		}
		return true
	})
	time.Sleep(200 * time.Millisecond) // the passing requests' lines, had there been any
	for _, s := range all {
		ev, ok := event(s)
		if s.rule == 0 {
			if ok {
				t.Errorf("%s%s as %q: an event %+v", s.site, s.path, s.ua, ev.Rules)
			}
			continue
		}
		i := slices.IndexFunc(ev.Rules, func(h wafevent.Hit) bool { return h.ID == s.rule })
		if i < 0 || ev.Verdict != s.verdict {
			t.Errorf("%s%s: %s %+v, want %s by %d", s.site, s.path, ev.Verdict, ev.Rules, s.verdict, s.rule)
			continue
		}
		if h := ev.Rules[i]; h.Message != msg[s.rule] || h.Data != s.ua {
			t.Errorf("%s%s: hit %+v, want %q with the User-Agent", s.site, s.path, h, msg[s.rule])
		}
	}
}

package loganalysis

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/propose"
	"ostiole/internal/fwlog"
	"ostiole/internal/logring"
	"ostiole/internal/model"
	"ostiole/internal/requestlog"
	"ostiole/internal/wafevent"
	"ostiole/internal/waflog"
)

func testConfig() *model.Config {
	return &model.Config{
		System: model.System{
			Timezone: "UTC",
		},
		Zones: []model.Zone{
			{Name: "wan", External: true},
			{Name: "lan", External: false},
		},
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"}},
			{Name: "eth1", Zone: "lan", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.168.10.1/24"}},
		},
		Rules: []model.Rule{
			{ID: "r-block-ssh", Zone: "wan", Action: model.ActionDrop, Description: "Drop external SSH"},
			{ID: "r-unused", Zone: "lan", Action: model.ActionAccept, Description: "SECRET_UNREFERENCED_RULE_DESC"},
		},
		Aliases: []model.Alias{
			{Name: "blocklist", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/SECRET_LIST_TOKEN/ips.txt"}},
		},
		Services: model.Services{
			DHCP: model.DHCPService{
				StaticLeases: []model.StaticLease{
					{Hostname: "nas-box", IP: "192.168.10.20", MAC: "02:00:00:00:00:20"},
				},
			},
			Proxy: model.Proxy{
				Enabled: true,
				Profiles: []model.WAFProfile{
					{ID: "strict", Mode: "block"},
					{ID: "observe", Mode: "detect"},
				},
				Sites: []model.ProxySite{
					{
						ID:          "app",
						Enabled:     true,
						Hosts:       []string{"app.example.com"},
						WAF:         "strict",
						RedactPaths: []string{"/share/"},
					},
					{
						ID:          "retired",
						Enabled:     false,
						Hosts:       []string{"old.example.com"},
						WAF:         "observe",
						RedactPaths: []string{"/old-secret/"},
					},
				},
			},
		},
	}
}

// Space-Saving min-heap preserves heavy hitters, reports exact counts (never
// inflated est) for 1-packet random-IP floods, and zeroes evicted auxiliary state.
func TestTopKFloodBoundsAndEvictionReset(t *testing.T) {
	t.Parallel()
	tk := newTopK[string, fwSourceAux](maxTopKKeys)

	// Heavy hitter seen 500 times with 5 distinct ports.
	for i := range 500 {
		aux := tk.Add("203.0.113.99")
		aux.ports.add(uint16(1000 + i%5))
		addTag(&aux.topKinds, "default-drop", 8)
	}
	// Evictable IP with rich aux state.
	for i := range 2 {
		aux := tk.Add("198.51.100.77")
		aux.ports.add(uint16(2000 + i))
		addTag(&aux.topKinds, "protect-scanner", 8)
	}
	// 250k unique random-IP 1-packet flood.
	for i := range 250_000 {
		ip := fmt.Sprintf("192.0.%d.%d", (i>>8)&0xff, i&0xff)
		if i >= 65536 {
			ip = fmt.Sprintf("198.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		}
		aux := tk.Add(ip)
		aux.ports.add(443)
		addTag(&aux.topKinds, "zone-drop", 8)
	}

	if len(tk.h) != maxTopKKeys || len(tk.pos) != maxTopKKeys {
		t.Fatalf("size mismatch: heap=%d map=%d want %d", len(tk.h), len(tk.pos), maxTopKKeys)
	}
	heavy := tk.Get("203.0.113.99")
	if heavy == nil || heavy.exact != 500 || heavy.aux.ports.count() != 5 {
		t.Fatalf("heavy hitter lost or corrupted: %+v", heavy)
	}
	// Every newly evicted 1-packet flood IP must report exact == 1 and 1 distinct port (zero bleed).
	top := tk.Top(10, strings.Compare)
	if top[0].key != "203.0.113.99" || top[0].exact != 500 {
		t.Fatalf("top[0] = %+v, want heavy hitter", top[0])
	}
	for _, s := range top[1:] {
		if s.exact > 2 {
			t.Errorf("flood key %s has inflated exact=%d (est=%d)", s.key, s.exact, s.est)
		}
		if s.aux.ports.count() != 1 {
			t.Errorf("flood key %s leaked aux ports=%d", s.key, s.aux.ports.count())
		}
	}
}

// WAF entries are ordered, filtered, bucketed, and sampled by Entry.Logged,
// never Event.Time, and re-redacted against all sites' RedactPaths (enabled or disabled).
func TestWAFUsesLoggedTimestampAndReRedactsDisabledSitePaths(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	win, _ := ParseWindow("1h")
	cfg := testConfig()
	col := NewCollector(CollectorConfig{Window: win, From: now.Add(-time.Hour), To: now, Cfg: cfg})
	col.SetSourceStatus(SourceStatus{Source: SourceWAF, Available: true, Enabled: true, Included: true})
	col.SetSourceStatus(SourceStatus{Source: SourceRequests, Available: true, Enabled: true, Included: true})

	// WebSocket opened 3 days ago (Event.Time), logged 10 minutes ago (Entry.Logged) -> MUST be included!
	col.AddWAF(&waflog.Entry{
		Logged: now.Add(-10 * time.Minute),
		Event: wafevent.Event{
			Time:    now.Add(-72 * time.Hour),
			Site:    "retired",
			Client:  "203.0.113.10",
			Method:  "GET",
			URI:     "/old-secret/SUPER_SECRET_TAIL?access_token=MY_SECRET_TOKEN&q=1",
			Status:  403,
			Verdict: wafevent.VerdictBlocked,
			Rules: []wafevent.Hit{
				{
					ID:       942100,
					Message:  "SQL Injection Attack",
					Severity: "CRITICAL",
					Data:     "Matched Data: SUPER_SECRET_TAIL found within REQUEST_URI: /old-secret/SUPER_SECRET_TAIL?access_token=MY_SECRET_TOKEN",
				},
			},
		},
	})
	// Event opened 10 minutes ago (Event.Time) but logged 2 days ago (Entry.Logged) -> MUST be excluded!
	col.AddWAF(&waflog.Entry{
		Logged: now.Add(-48 * time.Hour),
		Event: wafevent.Event{
			Time:    now.Add(-10 * time.Minute),
			Site:    "app",
			Client:  "203.0.113.99",
			Method:  "GET",
			URI:     "/outside",
			Verdict: wafevent.VerdictBlocked,
		},
	})
	// Historical request logged before /old-secret/ was disabled, plus a JWT and query string.
	col.AddRequest(&requestlog.Request{
		Stamp:    logring.Stamp{Time: now.Add(-5 * time.Minute)},
		Site:     "retired",
		Client:   "203.0.113.10",
		Method:   "GET",
		Host:     "old.example.com",
		Path:     "/old-secret/REQ_SECRET_TAIL?pw=hunter2",
		Status:   502,
		By:       requestlog.ByProxy,
		Duration: 2.5,
	})
	col.AddRequest(&requestlog.Request{
		Stamp:  logring.Stamp{Time: now.Add(-4 * time.Minute)},
		Site:   "app",
		Client: "203.0.113.11",
		Method: "GET",
		Host:   "app.example.com",
		Path:   "/tok/eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.c2lnbmF0dXJl/go?secret=1",
		Status: 404,
		By:     requestlog.BySite,
	})

	a := col.Finish("admin")
	if a.WAF == nil || a.WAF.Total != 1 || a.WAF.Blocked != 1 {
		t.Fatalf("WAF digest = %+v, want 1 blocked event", a.WAF)
	}
	if len(a.WAF.Samples) != 1 || !a.WAF.Samples[0].Time.Equal(now.Add(-10*time.Minute)) {
		t.Fatalf("WAF sample time = %+v, want Logged timestamp", a.WAF.Samples)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, secret := range []string{"SUPER_SECRET_TAIL", "MY_SECRET_TOKEN", "REQ_SECRET_TAIL", "hunter2", "eyJhbGciOiJub25lIn0"} {
		if strings.Contains(text, secret) {
			t.Errorf("secret %q leaked into analysis JSON: %s", secret, text)
		}
	}
	if !strings.Contains(text, "/old-secret/REDACTED") {
		t.Errorf("expected /old-secret/REDACTED in JSON: %s", text)
	}
}

// Baseline coverage requires >= 80% of the baseline span, normalizes by covered
// duration, and 7d compares latest 24h against the prior 6 days.
func TestBaselineCoverageGatingAndFindings(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	win, _ := ParseWindow("1h")
	cfg := testConfig()

	// Case 1: Only 50% baseline coverage -> HasBaseline must stay false, no spike finding.
	shortCov := now.Add(-90 * time.Minute) // only 30m of 1h baseline
	colShort := NewCollector(CollectorConfig{Window: win, From: now.Add(-time.Hour), To: now, Cfg: cfg})
	colShort.SetSourceStatus(SourceStatus{Source: SourceFirewall, Available: true, Enabled: true, Included: true, CoveredFrom: &shortCov})
	for i := range 60 {
		colShort.AddFirewall(&fwlog.Entry{
			Stamp:   logring.Stamp{Time: now.Add(-time.Duration(i%50) * time.Minute)},
			Kind:    "default-drop",
			Action:  "drop",
			Zone:    "wan",
			Proto:   "tcp",
			Src:     "203.0.113.5",
			DstPort: 22,
		})
	}
	aShort := colShort.Finish("admin")
	if aShort.Firewall.HasBaseline {
		t.Error("expected HasBaseline=false with 50% coverage")
	}
	if hasFinding(aShort.Findings, "fw_block_spike") {
		t.Error("fw_block_spike fired despite <80% baseline coverage")
	}

	// Case 2: 90% baseline coverage (54m) with 10 baseline blocks vs 80 primary blocks -> spike fires!
	fullCov := now.Add(-114 * time.Minute) // 54m of 60m baseline = 90%
	colFull := NewCollector(CollectorConfig{Window: win, From: now.Add(-time.Hour), To: now, Cfg: cfg})
	colFull.SetSourceStatus(SourceStatus{Source: SourceFirewall, Available: true, Enabled: true, Included: true, CoveredFrom: &fullCov})
	for i := range 10 {
		colFull.AddFirewall(&fwlog.Entry{
			Stamp:  logring.Stamp{Time: now.Add(-70*time.Minute - time.Duration(i)*time.Minute)},
			Kind:   "default-drop",
			Action: "drop",
			Zone:   "wan",
			Src:    "203.0.113.5",
		})
	}
	for i := range 80 {
		colFull.AddFirewall(&fwlog.Entry{
			Stamp:  logring.Stamp{Time: now.Add(-time.Duration(i%50) * time.Minute)},
			Kind:   "default-drop",
			Action: "drop",
			Zone:   "wan",
			Src:    "203.0.113.5",
		})
	}
	aFull := colFull.Finish("admin")
	if !aFull.Firewall.HasBaseline || aFull.Firewall.BaselineBlocked != 10 {
		t.Fatalf("expected HasBaseline=true baseline=10, got %+v", aFull.Firewall)
	}
	if !hasFinding(aFull.Findings, "fw_block_spike") {
		t.Errorf("expected fw_block_spike, got %+v", aFull.Findings)
	}

	// Case 3: 7d window compares latest 24h against prior 6 days.
	win7d, _ := ParseWindow("7d")
	cov7d := now.Add(-7 * 24 * time.Hour)
	col7d := NewCollector(CollectorConfig{Window: win7d, From: now.Add(-7 * 24 * time.Hour), To: now, Cfg: cfg})
	col7d.SetSourceStatus(SourceStatus{Source: SourceFirewall, Available: true, Enabled: true, Included: true, CoveredFrom: &cov7d})
	// 12 blocks spread over first 6 days (~2/day), then 100 blocks in latest 24h.
	for i := range 12 {
		col7d.AddFirewall(&fwlog.Entry{
			Stamp:  logring.Stamp{Time: now.Add(-time.Duration(1+i/2)*24*time.Hour - time.Hour)},
			Kind:   "default-drop",
			Action: "drop",
			Src:    "203.0.113.8",
		})
	}
	for i := range 100 {
		col7d.AddFirewall(&fwlog.Entry{
			Stamp:  logring.Stamp{Time: now.Add(-time.Duration(i%20) * time.Hour)},
			Kind:   "default-drop",
			Action: "drop",
			Src:    "203.0.113.8",
		})
	}
	a7d := col7d.Finish("admin")
	if !a7d.Firewall.HasBaseline || a7d.Firewall.BaselineBlocked != 12 || a7d.Firewall.BaselineCoveredHours != 144 {
		t.Fatalf("7d baseline = %+v", a7d.Firewall)
	}
	if !hasFinding(a7d.Findings, "fw_block_spike") {
		t.Errorf("7d expected fw_block_spike, got %+v", a7d.Findings)
	}

	// Case 4: Partial 7d coverage (~85%, 25.2h after from) normalizes by actual covered baseline hours (118.8h, not 144h).
	cov7dPart := now.Add(-7*24*time.Hour + 25*time.Hour + 12*time.Minute) // 142.8h total = 85% of 168h
	col7dPart := NewCollector(CollectorConfig{Window: win7d, From: now.Add(-7 * 24 * time.Hour), To: now, Cfg: cfg})
	col7dPart.SetSourceStatus(SourceStatus{Source: SourceFirewall, Available: true, Enabled: true, Included: true, CoveredFrom: &cov7dPart})
	a7dPart := col7dPart.Finish("admin")
	if !a7dPart.Firewall.HasBaseline || a7dPart.Firewall.BaselineCoveredHours != 118.8 {
		t.Errorf("partial 7d baseline = %+v, want HasBaseline=true BaselineCoveredHours=118.8", a7dPart.Firewall)
	}
}

// Exercises all deterministic findings, cross-log shared actors, burst buckets,
// proxy-rule ID omission, rule descriptions, and secret-marker non-leakage.
func TestAllFindingsCorrelationsAndNoSecretLeaks(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	win, _ := ParseWindow("1h")
	cov := now.Add(-2 * time.Hour)
	cfg := testConfig()
	// Add secrets that must never appear in Analysis or Prompt.
	cfg.Notifications.Email.Password = "SECRET_EMAIL_PASS"
	cfg.Notifications.Webhook.Token = "SECRET_WEBHOOK_TOKEN"

	col := NewCollector(CollectorConfig{
		Window: win,
		From:   now.Add(-time.Hour),
		To:     now,
		Cfg:    cfg,
		Devices: []propose.Device{
			{Name: "laptop-lease", Addrs: []netip.Addr{netip.MustParseAddr("192.168.10.55")}},
		},
		LivePrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.1/24")},
	})
	for _, s := range AllSources {
		col.SetSourceStatus(SourceStatus{Source: s, Available: true, Enabled: true, Included: true, CoveredFrom: &cov})
	}

	// Cross-log attacker IP hitting FW (scanner + port sweep + rule + proxy access), WAF, and Proxy.
	attacker := "203.0.113.42"
	for i := range 25 {
		col.AddFirewall(&fwlog.Entry{
			Stamp:   logring.Stamp{Time: now.Add(-3 * time.Minute)},
			Kind:    "protect-scanner",
			Action:  "drop",
			InIface: "eth0",
			Proto:   "tcp",
			Src:     attacker,
			Dst:     "198.51.100.1",
			DstPort: uint16(1000 + i),
		})
	}
	// Hardening drops.
	for range 12 {
		col.AddFirewall(&fwlog.Entry{
			Stamp:  logring.Stamp{Time: now.Add(-4 * time.Minute)},
			Kind:   "block-tcp-flags",
			Action: "drop",
			Zone:   "wan",
			Proto:  "tcp",
			Src:    "203.0.113.43",
		})
	}
	// Referenced user rule + proxy access rule (proxy RuleID must be omitted!).
	col.AddFirewall(&fwlog.Entry{
		Stamp:   logring.Stamp{Time: now.Add(-4 * time.Minute)},
		Kind:    "rule",
		RuleID:  "r-block-ssh",
		Action:  "drop",
		Zone:    "wan",
		Proto:   "tcp",
		Src:     "203.0.113.44",
		DstPort: 22,
	})
	col.AddFirewall(&fwlog.Entry{
		Stamp:   logring.Stamp{Time: now.Add(-4 * time.Minute)},
		Kind:    "proxy",
		RuleID:  "SECRET_PROXY_ACCESS_ID",
		Action:  "drop",
		Zone:    "wan",
		Proto:   "tcp",
		Src:     "203.0.113.44",
		DstPort: 443,
	})
	// Internal device generating blocked traffic & DoT attempts.
	for range 12 {
		col.AddFirewall(&fwlog.Entry{
			Stamp:   logring.Stamp{Time: now.Add(-15 * time.Minute)},
			Kind:    "block-dot",
			Action:  "reject",
			Zone:    "lan",
			Proto:   "tcp",
			Src:     "192.168.10.20",
			Dst:     "1.1.1.1",
			DstPort: 853,
		})
	}
	// Baseline WAF: 2 blocks; primary WAF: 25 blocks from attacker + 12 would-block + 6 LAN hits.
	for range 2 {
		col.AddWAF(&waflog.Entry{
			Logged: now.Add(-90 * time.Minute),
			Event:  wafevent.Event{Site: "app", Client: attacker, Verdict: wafevent.VerdictBlocked},
		})
	}
	for range 25 {
		col.AddWAF(&waflog.Entry{
			Logged: now.Add(-3 * time.Minute),
			Event: wafevent.Event{
				Site:    "app",
				Client:  attacker,
				Method:  "POST",
				URI:     "/login",
				Status:  403,
				Verdict: wafevent.VerdictBlocked,
				Rules:   []wafevent.Hit{{ID: 942100, Message: "SQLi", Severity: "CRITICAL"}},
			},
		})
	}
	for range 12 {
		col.AddWAF(&waflog.Entry{
			Logged: now.Add(-12 * time.Minute),
			Event: wafevent.Event{
				Site:    "app",
				Client:  "203.0.113.50",
				Method:  "GET",
				URI:     "/search?q=1",
				Status:  200,
				Verdict: wafevent.VerdictWouldBlock,
				Rules:   []wafevent.Hit{{ID: 941100, Message: "XSS"}},
			},
		})
	}
	for range 6 {
		col.AddWAF(&waflog.Entry{
			Logged: now.Add(-20 * time.Minute),
			Event: wafevent.Event{
				Site:    "app",
				Client:  "192.168.10.55",
				Method:  "POST",
				URI:     "/api/note",
				Status:  403,
				Verdict: wafevent.VerdictBlocked,
				Rules:   []wafevent.Hit{{ID: 932100, Message: "RCE"}},
			},
		})
	}
	// Requests: 12 5xx, 60 4xx (heavy), 6 slow, 12 unmatched hosts, attacker with 25 errors.
	for range 12 {
		col.AddRequest(&requestlog.Request{
			Stamp:    logring.Stamp{Time: now.Add(-3 * time.Minute)},
			Site:     "app",
			Client:   attacker,
			Method:   "GET",
			Host:     "app.example.com",
			Path:     "/api/crash",
			Status:   502,
			By:       requestlog.ByProxy,
			Duration: 3.2,
		})
	}
	for range 60 {
		col.AddRequest(&requestlog.Request{
			Stamp:  logring.Stamp{Time: now.Add(-10 * time.Minute)},
			Site:   "app",
			Client: attacker,
			Method: "GET",
			Host:   "app.example.com",
			Path:   "/wp-login.php",
			Status: 404,
			By:     requestlog.BySite,
		})
	}
	for range 12 {
		col.AddRequest(&requestlog.Request{
			Stamp:  logring.Stamp{Time: now.Add(-18 * time.Minute)},
			Site:   "",
			Client: "203.0.113.70",
			Method: "GET",
			Host:   "unknown.example.net",
			Path:   "/",
			Status: 421,
			By:     requestlog.ByProxy,
		})
	}
	for range 30 {
		col.AddRequest(&requestlog.Request{
			Stamp:  logring.Stamp{Time: now.Add(-25 * time.Minute)},
			Site:   "app",
			Client: "192.168.10.20",
			Method: "GET",
			Host:   "app.example.com",
			Path:   "/ok",
			Status: 200,
			By:     requestlog.BySite,
		})
	}

	a := col.Finish("admin")
	wantFindings := []string{
		"fw_scanner_flood",
		"fw_hardening",
		"fw_port_sweep",
		"fw_internal_blocks",
		"fw_dns_enforcement",
		"waf_block_spike",
		"waf_high_would_block",
		"waf_concentrated_client",
		"waf_lan_hits",
		"proxy_5xx_spike",
		"proxy_4xx_heavy",
		"proxy_slow",
		"proxy_unmatched_hosts",
		"cross_log_actor",
	}
	for _, code := range wantFindings {
		if !hasFinding(a.Findings, code) {
			t.Errorf("missing expected finding %q; got %+v", code, a.Findings)
		}
	}
	if a.Level != LevelWarn {
		t.Errorf("Level = %q, want warn", a.Level)
	}
	if a.Correlations == nil || len(a.Correlations.SharedActors) == 0 || a.Correlations.SharedActors[0].IP != attacker {
		t.Fatalf("SharedActors = %+v, want %s first", a.Correlations, attacker)
	}
	if len(a.Correlations.BurstBuckets) == 0 {
		t.Error("expected at least one burst bucket")
	}
	// Context must carry referenced rule r-block-ssh and matched LAN devices, never secrets or unreferenced rules.
	if len(a.Context.Rules) != 1 || a.Context.Rules[0].ID != "r-block-ssh" || a.Context.Rules[0].Description != "Drop external SSH" {
		t.Errorf("Context.Rules = %+v", a.Context.Rules)
	}
	if len(a.Context.Devices) != 2 {
		t.Errorf("Context.Devices = %+v, want 2 matched LAN devices", a.Context.Devices)
	}

	// Secret-marker leak test across Analysis JSON and Prompt output.
	sys, usr, _, _ := Prompt(a, endpoint.ModeSchema)
	aJSON, _ := json.Marshal(a)
	combined := string(aJSON) + "\n" + sys + "\n" + usr
	for _, secret := range []string{
		"SECRET_EMAIL_PASS",
		"SECRET_WEBHOOK_TOKEN",
		"SECRET_LIST_TOKEN",
		"SECRET_UNREFERENCED_RULE_DESC",
		"SECRET_PROXY_ACCESS_ID",
		"/old-secret/",
		"/share/",
	} {
		if strings.Contains(combined, secret) {
			t.Errorf("forbidden secret/config marker %q leaked into analysis or prompt", secret)
		}
	}
}

// Prompt must be pure (never mutate Analysis or its slices) even when trimming
// a huge digest below MaxPromptBytes under concurrent readers (-race).
func TestPromptPureTrimmingUnderRace(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	a := Analysis{
		ID:       NewID(),
		At:       now,
		From:     now.Add(-24 * time.Hour),
		To:       now,
		Window:   "24h",
		Sources:  []SourceStatus{{Source: SourceFirewall, Included: true}},
		Findings: []AnalysisFinding{},
		Firewall: &FirewallDigest{Total: 1000, Blocked: 1000},
		WAF:      &WAFDigest{Total: 500, Blocked: 500},
		Requests: &RequestsDigest{Total: 500, Status5xx: 500},
		Timeline: make([]TimelineBucket, 24),
	}
	longStr := strings.Repeat("a", 150)
	for i := range 20 {
		a.Firewall.Samples = append(a.Firewall.Samples, FWSample{Time: now, Kind: "default-drop", Src: fmt.Sprintf("203.0.113.%d", i), Dst: longStr})
		a.WAF.Samples = append(a.WAF.Samples, WAFSample{Time: now, Site: "app", URI: "/" + longStr, Evidence: longStr, RuleMessage: longStr})
		a.Requests.Samples = append(a.Requests.Samples, ReqSample{Time: now, Site: "app", Path: "/" + longStr, Agent: longStr, Host: longStr})
	}
	for i := range 15 {
		a.Firewall.TopBlockedSources = append(a.Firewall.TopBlockedSources, FWSourceItem{IP: fmt.Sprintf("203.0.113.%d", i), Count: 100, TopPorts: []string{"tcp/80", "tcp/443", "tcp/22"}})
		a.WAF.TopRules = append(a.WAF.TopRules, WAFRuleItem{ID: 942100 + i, Message: longStr, TopPaths: []string{longStr, longStr, longStr, longStr, longStr}})
		a.WAF.TopPaths = append(a.WAF.TopPaths, WAFPathItem{Site: "app", Method: "POST", Path: "/" + longStr, Count: 40})
		a.Requests.TopErrorPaths = append(a.Requests.TopErrorPaths, ReqPathItem{Site: "app", Path: "/" + longStr, Status: 502, Count: 50})
		a.Requests.SlowPaths = append(a.Requests.SlowPaths, ReqSlowItem{Site: "app", Path: "/" + longStr, Count: 10, MaxDurationMs: 4000})
		a.Requests.TopAgents = append(a.Requests.TopAgents, ReqAgentItem{Agent: longStr, Count: 50})
	}

	beforeJSON, _ := json.Marshal(a)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, usr, hash, trunc := Prompt(a, endpoint.ModePrompt)
			if !trunc {
				t.Errorf("expected truncation for oversized digest (len=%d)", len(usr))
			}
			if hash == "" || len(usr) > MaxPromptBytes+2048 {
				t.Errorf("unexpected prompt len=%d hash=%q", len(usr), hash)
			}
		}()
	}
	wg.Wait()
	afterJSON, _ := json.Marshal(a)
	if string(beforeJSON) != string(afterJSON) {
		t.Error("Prompt mutated Analysis")
	}
}

func TestDecodeStrictSchemaAndRefs(t *testing.T) {
	t.Parallel()
	// Schema must NOT contain model-assigned severity or priority fields (ADR-0087/0088).
	schemaStr := string(Schema())
	if strings.Contains(schemaStr, `"severity"`) || strings.Contains(schemaStr, `"priority"`) {
		t.Fatalf("schema must not expose severity/priority: %s", schemaStr)
	}

	cfg := testConfig()
	reply := `{
		"summary": "Overall posture is stable.\nOne scanner hit WAN and app.",
		"anomalies": [
			{"source": "cross-log", "title": "Scanner\u200b on WAN", "detail": "Hit both firewall and WAF.", "evidence": "203.0.113.42"}
		],
		"trafficSummary": ["Routine WAN drops on port 22."],
		"recommendations": [
			{"kind": "rule", "ref": "r-block-ssh", "text": "Keep SSH blocked."},
			{"kind": "site", "ref": "app", "text": "Review login rate limits."},
			{"kind": "waf", "ref": "strict", "text": "Check rule 942100."},
			{"kind": "zone", "ref": "wan", "text": "WAN looks normal."},
			{"kind": "interface", "ref": "eth0", "text": "Check eth0 counters."},
			{"kind": "rule", "ref": "nonexistent", "text": "Keep this text but clear invalid ref."}
		],
		"caveats": ["System drops are sampled at 10 pps."]
	}`
	res, err := Decode([]byte(reply), cfg)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if res.Cut || len(res.Anomalies) != 1 || res.Anomalies[0].Title != "Scanner on WAN" {
		t.Errorf("unexpected decoded anomalies: %+v", res)
	}
	if len(res.Recommendations) != 6 {
		t.Fatalf("recs = %+v", res.Recommendations)
	}
	for i, want := range []struct{ k, r string }{
		{"rule", "r-block-ssh"},
		{"site", "app"},
		{"waf", "strict"},
		{"zone", "wan"},
		{"interface", "eth0"},
		{"", ""},
	} {
		got := res.Recommendations[i]
		if got.Kind != want.k || got.Ref != want.r {
			t.Errorf("rec[%d] = (%q,%q), want (%q,%q)", i, got.Kind, got.Ref, want.k, want.r)
		}
	}

	// Unknown field rejected.
	if _, err := Decode([]byte(`{"summary":"x","anomalies":[],"trafficSummary":[],"recommendations":[],"caveats":[],"severity":"high"}`), cfg); !errors.Is(err, ErrBadReply) {
		t.Errorf("unknown field err = %v, want ErrBadReply", err)
	}
	// Truncated JSON returns ErrTruncated.
	if _, err := Decode([]byte(`{"summary":"cut off`), cfg); !errors.Is(err, ErrTruncated) {
		t.Errorf("truncated err = %v, want ErrTruncated", err)
	}
}

func TestStoreGenClearLifecycleAndCaps(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	st := NewStore()
	gen0 := st.Gen()

	// Clear bumps gen and refuses stale Add.
	st.Clear()
	if _, ok := st.Add(Analysis{ID: "stale", At: now, By: "admin"}, gen0, now, 24*time.Hour); ok {
		t.Error("Add accepted stale gen after Clear")
	}

	gen1 := st.Gen()
	// Per-caller cap of 2 keeps newest 2 per user.
	for i := range 3 {
		a := Analysis{ID: fmt.Sprintf("a%d", i), At: now.Add(time.Duration(i) * time.Minute), By: "alice", Window: "24h"}
		if _, ok := st.Add(a, gen1, now.Add(5*time.Minute), 24*time.Hour); !ok {
			t.Fatalf("Add a%d failed", i)
		}
	}
	list := st.List(now.Add(5*time.Minute), 24*time.Hour)
	if len(list) != 2 || list[0].ID != "a2" || list[1].ID != "a1" {
		t.Fatalf("perCaller list = %+v, want [a2 a1]", list)
	}

	// Begin -> ErrBusy -> Abort -> Begin -> Finish failed -> retry Begin -> Finish ok -> ErrDone.
	if _, err := st.Begin("a2", now.Add(5*time.Minute), 24*time.Hour); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := st.Begin("a2", now.Add(5*time.Minute), 24*time.Hour); !errors.Is(err, ErrBusy) {
		t.Errorf("second Begin err = %v, want ErrBusy", err)
	}
	st.Abort("a2")
	if _, err := st.Begin("a2", now.Add(5*time.Minute), 24*time.Hour); err != nil {
		t.Fatalf("Begin after Abort: %v", err)
	}
	if _, ok := st.Finish("a2", &AIResult{State: AIStateFailed, Reason: ReasonBadReply}); !ok {
		t.Fatal("Finish failed state returned false")
	}
	// Failed run may be retried.
	if _, err := st.Begin("a2", now.Add(5*time.Minute), 24*time.Hour); err != nil {
		t.Fatalf("retry Begin after failed: %v", err)
	}
	if _, ok := st.Finish("a2", &AIResult{State: AIStateOK, Summary: "Done."}); !ok {
		t.Fatal("Finish ok state returned false")
	}
	if got, err := st.Begin("a2", now.Add(5*time.Minute), 24*time.Hour); !errors.Is(err, ErrDone) || got.AI == nil || got.AI.Summary != "Done." {
		t.Errorf("Begin after ok: err=%v ai=%+v", err, got.AI)
	}

	// Pruning drops aged-out analyses.
	if got := st.List(now.Add(48*time.Hour), 24*time.Hour); len(got) != 0 {
		t.Errorf("expected aged-out list to be empty, got %+v", got)
	}
	if _, err := st.Begin("missing", now, 24*time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing err = %v, want ErrNotFound", err)
	}
}

func TestMatchedOnlyWAFNotSharedActorAndLanDeviceInContext(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	win, _ := ParseWindow("1h")
	cfg := testConfig()
	col := NewCollector(CollectorConfig{Window: win, From: now.Add(-time.Hour), To: now, Cfg: cfg})
	col.SetSourceStatus(SourceStatus{Source: SourceFirewall, Available: true, Enabled: true, Included: true})
	col.SetSourceStatus(SourceStatus{Source: SourceWAF, Available: true, Enabled: true, Included: true})

	// IP with FW block + matched-only WAF hit must NOT become a SharedActor.
	col.AddFirewall(&fwlog.Entry{
		Stamp:  logring.Stamp{Time: now.Add(-5 * time.Minute)},
		Kind:   "default-drop",
		Action: "drop",
		Src:    "203.0.113.88",
	})
	col.AddWAF(&waflog.Entry{
		Logged: now.Add(-5 * time.Minute),
		Event:  wafevent.Event{Site: "app", Client: "203.0.113.88", Verdict: wafevent.VerdictMatched},
	})

	// 16 external scanners outrank LAN device 192.168.10.20 in WAF TopClients,
	// yet waf_lan_hits fires and 192.168.10.20 must still appear in Context.Devices.
	for i := range 16 {
		ip := fmt.Sprintf("198.51.100.%d", 10+i)
		for range 20 {
			col.AddWAF(&waflog.Entry{
				Logged: now.Add(-10 * time.Minute),
				Event:  wafevent.Event{Site: "app", Client: ip, Verdict: wafevent.VerdictBlocked},
			})
		}
	}
	for range 6 {
		col.AddWAF(&waflog.Entry{
			Logged: now.Add(-10 * time.Minute),
			Event:  wafevent.Event{Site: "app", Client: "192.168.10.20", Verdict: wafevent.VerdictBlocked},
		})
	}

	a := col.Finish("admin")
	if a.Correlations != nil && len(a.Correlations.SharedActors) > 0 {
		t.Errorf("matched-only WAF IP leaked into SharedActors: %+v", a.Correlations.SharedActors)
	}
	if !hasFinding(a.Findings, "waf_lan_hits") {
		t.Errorf("expected waf_lan_hits finding, got %+v", a.Findings)
	}
	foundNAS := false
	for _, d := range a.Context.Devices {
		if d.IP == "192.168.10.20" && d.Name == "nas-box" && d.NamedBy == "admin" {
			foundNAS = true
		}
	}
	if !foundNAS {
		t.Errorf("LAN device 192.168.10.20 missing from Context.Devices: %+v", a.Context.Devices)
	}
}

func hasFinding(list []AnalysisFinding, code string) bool {
	for _, f := range list {
		if f.Code == code {
			return true
		}
	}
	return false
}

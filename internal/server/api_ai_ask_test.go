package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/endpoint/endpointtest"
	"ostiole/internal/ai/propose"
	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/services"
	"ostiole/internal/store"
)

// askPrivate are the values of the fixture router that the audit log and the
// daemon log never hold: names, addresses, MACs and domains, all invented or
// in documentation ranges. They do go to the endpoint.
var askPrivate = []string{
	"gatehouse", "printer-upstairs", "tablet-of-anna", "office_hosts",
	"00:00:5e:00:53:01", "00:00:5e:00:53:99",
	"home.example.org", "example.org",
	"192.0.2.1", "192.0.2.10", "192.0.2.50", "192.0.2.77",
	"eth1",
}

// askSecrets are planted in the draft where a password, a key or a list's
// credentials go, and never leave.
var askSecrets = []string{
	"hunter2-pppoe", "wg-private-secret", "wg-preshared-secret", "listpass-secret", "pathsecret", "apikey-secret", "fragsecret", "noschemesecret",
}

const askQuestion = "let tablet-of-anna and printer-upstairs reach 192.0.2.77 on port 631 for home.example.org"

func askFixture(t *testing.T) *model.Config {
	t.Helper()
	cfg := model.Starter(model.StarterOptions{Hostname: "gatehouse", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0", Services: true})
	cfg.Services.DNS.Domain = "home.example.org"
	cfg.Services.DHCP.StaticLeases = []model.StaticLease{
		{MAC: "00:00:5e:00:53:01", IP: "192.0.2.10", Hostname: "printer-upstairs", Description: "Anna's inkjet"},
	}
	cfg.Aliases = []model.Alias{{Name: "office_hosts", Type: model.AliasHosts, Entries: []string{"192.0.2.77"}}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the fixture is not valid: %v", err)
	}
	return cfg
}

// plantSecrets puts a secret in each place the draft keeps one that a name,
// an address or a description is not.
func plantSecrets(cfg *model.Config) {
	cfg.Interfaces = append(cfg.Interfaces,
		model.Interface{Name: "ppp0", Zone: "wan", Enabled: true, PPPoE: &model.PPPoE{Parent: "eth0", Username: "anna-isp", Password: "hunter2-pppoe"}},
		model.Interface{Name: "wg0", Zone: "lan", Enabled: true, WireGuard: &model.WireGuard{PrivateKey: "wg-private-secret",
			Peers: []model.WireGuardPeer{{Name: "phone", PresharedKey: "wg-preshared-secret", AllowedIPs: []string{"198.51.100.2/32"}, Endpoint: "vpn.example.net:51820"}}}})
	cfg.Aliases = append(cfg.Aliases, model.Alias{Name: "feeds", Type: model.AliasHosts, Entries: []string{
		"https://listuser:listpass-secret@lists.example.net/pathsecret/ips.txt?apikey=apikey-secret#fragsecret",
		"lists.example.net/noschemesecret",
	}})
}

// askHarness is a server with the assistant on, a key saved, a lease from a
// client that chose its own name, and the daemon log in a buffer.
type askHarness struct {
	*aiHarness
	cfg    *model.Config
	log    *safeBuffer
	leases string
}

func newAskHarness(t *testing.T) *askHarness {
	t.Helper()
	var buf safeBuffer
	leases := filepath.Join(t.TempDir(), "leases")
	if err := os.WriteFile(leases, []byte("1893456000 00:00:5e:00:53:99 192.0.2.50 tablet-of-anna *\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newAIHarness(t, func(d *Deps) {
		d.Services = &services.Dnsmasq{Leases: leases}
		d.AI.Log = slog.New(slog.NewTextHandler(&buf, nil))
	})
	h.setUp(t)
	return &askHarness{aiHarness: h, cfg: askFixture(t), log: &buf, leases: leases}
}

func (h *askHarness) ask(t *testing.T, question, hash string) (int, []byte) {
	t.Helper()
	return h.reply(t, http.MethodPost, "/api/v1/ai/ask", aiAskRequest{Question: question, Config: (*draftConfig)(h.cfg), PreviewHash: hash})
}

func (h *askHarness) preview(t *testing.T, question string) (int, []byte) {
	t.Helper()
	return h.reply(t, http.MethodPost, "/api/v1/ai/preview", aiPreviewRequest{Question: question, Config: (*draftConfig)(h.cfg)})
}

func (h *askHarness) previewReply(t *testing.T) aiPreviewReply {
	t.Helper()
	status, raw := h.preview(t, askQuestion)
	wantStatus(t, "preview", status, http.StatusOK, raw)
	var out aiPreviewReply
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// completion is a chat reply holding content.
func completion(content, finish string) string {
	raw, _ := json.Marshal(content)
	return `{"choices":[{"message":{"content":` + string(raw) + `},"finish_reason":"` + finish + `"}],"usage":{"prompt_tokens":1200,"completion_tokens":300}}`
}

// say makes the fake's chat answers hold content.
func (h *aiHarness) say(content string) {
	h.fake.Set(func(c *endpointtest.Config) { c.Reply = content })
}

// chatBodies are the chat requests the fake received.
func chatBodies(f *endpointtest.Server) [][]byte {
	var out [][]byte
	for _, r := range f.Requests() {
		if r.Path == aiChatPath {
			out = append(out, r.Body)
		}
	}
	return out
}

// rawEndpoint answers every chat request with the same completion, which
// the fake cannot: a finish reason other than stop, and its own usage. The
// settings are pointed at it.
func (h *aiHarness) rawEndpoint(t *testing.T, content, finish string) {
	t.Helper()
	raw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-Id", "req-1")
		_, _ = io.WriteString(w, completion(content, finish))
	}))
	t.Cleanup(raw.Close)
	s := h.ready()
	s.Endpoint = raw.URL + "/v1"
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
}

func j(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// ruleReply is a reply with one rule from a zone to an address, described by
// the name of the device that has it.
func ruleReply(t *testing.T, zone string, addrs []string, ports ...string) string {
	t.Helper()
	return j(t, map[string]any{
		"items": []any{map[string]any{
			"kind": "rule", "alias": nil, "portForward": nil, "outboundRule": nil,
			"rule": map[string]any{
				"zone": zone, "destZone": "", "action": "accept", "protocol": "tcp",
				"source":      map[string]any{},
				"destination": map[string]any{"addresses": addrs, "ports": ports},
				"schedule":    "", "log": false, "description": "print to printer-upstairs", "placeAfter": "top",
			},
		}},
		"warnings":    []string{"Check printer-upstairs first."},
		"explanation": "Lets the lan reach printer-upstairs.",
	})
}

// printerRule is a reply with one rule from the lan zone to the printer.
func printerRule(t *testing.T, ports ...string) string {
	t.Helper()
	return ruleReply(t, "lan", []string{"192.0.2.10"}, ports...)
}

func (h *askHarness) auditAsks(t *testing.T) []audit.Event {
	t.Helper()
	_, raw := h.reply(t, http.MethodGet, "/api/v1/audit", nil)
	var page struct {
		Entries []audit.Event `json:"entries"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, e := range page.Entries {
		if e.Action == audit.AIAsk {
			out = append(out, e)
		}
	}
	return out
}

func containsAny(text string, needles []string) string {
	lower := strings.ToLower(text)
	for _, n := range needles {
		if strings.Contains(lower, strings.ToLower(n)) {
			return n
		}
	}
	return ""
}

func TestAIPreviewShowsTheOutgoingTextAndSendsNothing(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	got := h.previewReply(t)
	sum := sha256.Sum256([]byte(got.Text))
	if got.Hash != hex.EncodeToString(sum[:]) {
		t.Errorf("hash %s is not the SHA-256 of the text", got.Hash)
	}
	if got.Truncated {
		t.Error("a small draft was reported as cut")
	}
	for _, want := range []string{"printer-upstairs", "tablet-of-anna", "192.0.2.10", "192.0.2.50", "00:00:5e:00:53:99", "office_hosts",
		"System:\n", "User:\n", "\n\nRequest:\n" + askQuestion} {
		if !strings.Contains(got.Text, want) {
			t.Errorf("the preview lacks %q:\n%s", want, got.Text)
		}
	}
	// The router's own name is no part of the context.
	if strings.Contains(got.Text, "gatehouse") {
		t.Error("the router's name is in the context")
	}
	for _, gone := range []string{"ZONE_", "HOST_", "ADDR_", "NAME_"} {
		if strings.Contains(got.Text, gone) {
			t.Errorf("the preview still has stand-ins: %q", gone)
		}
	}
	// The same draft and question give the same text and hash.
	if again := h.previewReply(t); again.Hash != got.Hash {
		t.Error("the hash changed between two previews of one question")
	}
	// A different draft gives another.
	h.cfg.Aliases = append(h.cfg.Aliases, model.Alias{Name: "extra", Type: model.AliasPorts, Entries: []string{"80"}})
	other := h.previewReply(t)
	if other.Hash == got.Hash || !strings.Contains(other.Text, `"name":"extra"`) {
		t.Error("a changed draft kept the hash")
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("a preview made %d calls to the endpoint", n)
	}
	if got := h.auditAsks(t); len(got) != 0 {
		t.Errorf("a preview wrote %+v", got)
	}
}

// The preview is three fields: the stand-in lists went with the stand-ins.
func TestAIPreviewReplyHasItsThreeFields(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	status, raw := h.preview(t, askQuestion)
	wantStatus(t, "preview", status, http.StatusOK, raw)
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	var got []string
	for k := range keys {
		got = append(got, k)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"hash", "text", "truncated"}) {
		t.Errorf("preview fields = %v", got)
	}
}

// A password, a key, a list's credentials and the rest of a list's address
// never leave, in the preview or in the request; the name of the host does.
func TestAIOutgoingTextHoldsNoSecret(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	plantSecrets(h.cfg)
	h.say(`{"items":[],"warnings":[],"explanation":"?"}`)
	pv := h.previewReply(t)
	if bad := containsAny(pv.Text, askSecrets); bad != "" {
		t.Errorf("the preview holds %q:\n%s", bad, pv.Text)
	}
	if !strings.Contains(pv.Text, `"listsFrom":["lists.example.net"]`) {
		t.Errorf("the list's host is not in the preview:\n%s", pv.Text)
	}
	if strings.Contains(pv.Text, "51820") || strings.Contains(pv.Text, "anna-isp") {
		t.Errorf("a peer's endpoint or a PPPoE user name is in the preview:\n%s", pv.Text)
	}
	if status, raw := h.ask(t, askQuestion, pv.Hash); status != http.StatusOK {
		t.Fatalf("ask = %d %s", status, raw)
	}
	bodies := chatBodies(h.fake)
	if len(bodies) != 1 {
		t.Fatalf("%d chat requests", len(bodies))
	}
	if bad := containsAny(string(bodies[0]), askSecrets); bad != "" {
		t.Errorf("the request holds %q:\n%s", bad, bodies[0])
	}
}

func TestAIPreviewRefusals(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	for _, tc := range []struct {
		name, question, want string
		noConfig             bool
	}{
		{"nothing", "   ", "1 to 1000 characters", false},
		{"too long", strings.Repeat("a", 1001), "1 to 1000 characters", false},
		{"no draft", "allow dns", "config is required", true},
	} {
		req := map[string]any{"question": tc.question}
		if !tc.noConfig {
			req["config"] = h.cfg
		}
		status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/preview", req)
		if status != http.StatusBadRequest || !strings.Contains(string(raw), tc.want) {
			t.Errorf("%s: %d %s, want 400 with %q", tc.name, status, raw, tc.want)
		}
	}
	// 1000 characters is the longest that goes, and what the scanner used to
	// refuse goes as typed.
	for _, q := range []string{strings.Repeat("a", 1000), "let ZONE_1 reach the printer", "block 192.168.1 now"} {
		status, raw := h.preview(t, q)
		if status != http.StatusOK {
			t.Errorf("%.30q = %d %s", q, status, raw)
		}
		var pv aiPreviewReply
		_ = json.Unmarshal(raw, &pv)
		if !strings.HasSuffix(pv.Text, "\n\nRequest:\n"+q) {
			t.Errorf("%.30q did not go as typed", q)
		}
	}
	if n := len(h.fake.Requests()); n != 0 {
		t.Errorf("%d calls to the endpoint", n)
	}
}

func TestAIPreviewIsLimitedAndForOperators(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	for i := range 30 {
		if status, raw := h.preview(t, "allow dns"); status != http.StatusOK {
			t.Fatalf("preview %d: %d %s", i+1, status, raw)
		}
	}
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/preview", aiPreviewRequest{Question: "allow dns", Config: (*draftConfig)(h.cfg)})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the 31st = %d %s, want 429", resp.StatusCode, raw)
	}
	if wait, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || wait < 1 || wait > 60 {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	body := aiPreviewRequest{Question: "allow dns", Config: (*draftConfig)(h.cfg)}
	viewer := signedInAs(t, h.as, "eyes", auth.RoleViewer)
	for _, path := range []string{"/api/v1/ai/preview", "/api/v1/ai/ask"} {
		if resp, raw := doAs(t, h.srv, viewer, http.MethodPost, path, body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("a viewer on %s = %d %s, want 403", path, resp.StatusCode, raw)
		}
	}
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	if resp, raw := doAs(t, h.srv, op, http.MethodPost, "/api/v1/ai/preview", body); resp.StatusCode != http.StatusOK {
		t.Errorf("an operator's preview = %d %s", resp.StatusCode, raw)
	}
}

// What leaves the box holds the question as typed and the fixture's names,
// addresses and MACs as they are, and none of its secrets; the audit entry is
// the actor and the time and the daemon log has the cost and no text.
func TestAIAskSendsTheQuestionAndConfigurationAsTheyAre(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	plantSecrets(h.cfg)
	h.say(printerRule(t, "631"))
	pv := h.previewReply(t)

	status, raw := h.ask(t, askQuestion, pv.Hash)
	wantStatus(t, "ask", status, http.StatusOK, raw)
	var got aiAskReply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != aiAskProposal || got.Model != aiModelA || got.Truncated || strings.Contains(string(raw), `"masked"`) {
		t.Fatalf("reply = %s", raw)
	}
	if got.Explanation != "Lets the lan reach printer-upstairs." || len(got.Warnings) != 1 || got.Warnings[0] != "Check printer-upstairs first." {
		t.Errorf("explanation = %q, warnings = %q", got.Explanation, got.Warnings)
	}
	if got.Usage == nil || got.Usage.In != 10 || got.Usage.Out != 5 {
		t.Errorf("usage = %+v", got.Usage)
	}
	if strings.Contains(string(raw), "costUsd") {
		t.Errorf("a cost in the reply: %s", raw)
	}
	if len(got.Items) != 1 || got.Items[0].Kind != "rule" || got.Items[0].Flags == nil || got.Items[0].Invented == nil || got.Items[0].PlaceAfter != "top" {
		t.Fatalf("items = %s", raw)
	}
	var item struct {
		Value model.Rule `json:"value"`
	}
	var whole struct {
		Items []json.RawMessage `json:"items"`
	}
	_ = json.Unmarshal(raw, &whole)
	if err := json.Unmarshal(whole.Items[0], &item); err != nil {
		t.Fatal(err)
	}
	r := item.Value
	if r.Zone != "lan" || r.Action != model.ActionAccept || r.Protocol != model.ProtocolTCP || !r.Enabled ||
		len(r.Destination.Addresses) != 1 || r.Destination.Addresses[0] != "192.0.2.10" || len(r.Destination.Ports) != 1 || r.Destination.Ports[0] != "631" ||
		r.Description != "print to printer-upstairs" {
		t.Errorf("rule = %+v", r)
	}

	// The request.
	bodies := chatBodies(h.fake)
	if len(bodies) != 1 {
		t.Fatalf("%d chat requests", len(bodies))
	}
	if bad := containsAny(string(bodies[0]), askSecrets); bad != "" {
		t.Errorf("the request holds %q:\n%s", bad, bodies[0])
	}
	var sent struct {
		Model    string `json:"model"`
		Messages []struct{ Role, Content string }
		Format   struct {
			Type       string `json:"type"`
			JSONSchema struct {
				Strict bool `json:"strict"`
			} `json:"json_schema"`
		} `json:"response_format"`
	}
	if err := json.Unmarshal(bodies[0], &sent); err != nil {
		t.Fatal(err)
	}
	if sent.Model != aiModelA || len(sent.Messages) != 2 || sent.Format.Type != "json_schema" || !sent.Format.JSONSchema.Strict {
		t.Errorf("request = %s", bodies[0])
	}
	// What was previewed is what was sent, and it holds the names and the question as they are.
	if "System:\n"+sent.Messages[0].Content+"\n\nUser:\n"+sent.Messages[1].Content != pv.Text {
		t.Error("the request is not the text the preview showed")
	}
	for _, want := range []string{"printer-upstairs", "tablet-of-anna", "192.0.2.10", "00:00:5e:00:53:99", "home.example.org", "\n\nRequest:\n" + askQuestion} {
		if !strings.Contains(sent.Messages[1].Content, want) {
			t.Errorf("the request lacks %q", want)
		}
	}
	if got := lastAuth(h.fake, aiChatPath); got != "Bearer "+aiKeyGood {
		t.Errorf("authorization = %q", got)
	}
	// An ask makes one chat call and nothing else: no probe, no model list.
	if status, raw := h.ask(t, askQuestion, ""); status != http.StatusOK {
		t.Fatalf("second ask: %d %s", status, raw)
	}
	if n, c := calls(h.fake, aiModelsPath), calls(h.fake, aiChatPath); n != 0 || c != 2 {
		t.Errorf("after two asks: %d model lists, %d chat calls", n, c)
	}

	// The audit entry is the actor and the time.
	asks := h.auditAsks(t)
	if len(asks) != 2 {
		t.Fatalf("audit = %+v, want two asks", asks)
	}
	for _, e := range asks {
		if e.Detail != "" || e.Target != "" || e.By.Name != "admin" || e.By.Role != "admin" || e.Time.IsZero() {
			t.Errorf("entry = %+v", e)
		}
	}
	file, err := os.ReadFile(filepath.Join(h.dir, audit.FileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range append([]string{askQuestion, aiKeyGood, aiModelA, h.fake.URL()}, askPrivate...) {
		if bytes.Contains(file, []byte(s)) {
			t.Errorf("the audit log holds %q", s)
		}
	}
	if askPort.Match(file) {
		t.Errorf("the audit log holds the port:\n%s", file)
	}

	// The daemon log has one line per ask with the host and none of the text.
	lines := strings.Split(strings.TrimSpace(h.log.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("log = %q, want two lines", h.log.String())
	}
	host := strings.TrimSuffix(strings.TrimPrefix(h.fake.URL(), "http://"), "/v1")
	for _, want := range []string{`msg="ai ask"`, "kind=ask", "user=admin", "host=" + host, "model=" + aiModelA, "in=10", "out=5", "latency_ms=", "outcome=proposal"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("log line %q lacks %q", lines[0], want)
		}
	}
	for _, s := range append([]string{askQuestion, aiKeyGood, "Request", "reason=", "status=", "/v1", "cost"}, askPrivate...) {
		if strings.Contains(h.log.String(), s) {
			t.Errorf("the log holds %q:\n%s", s, h.log.String())
		}
	}
	if askPort.MatchString(h.log.String()) {
		t.Errorf("the log holds the port:\n%s", h.log.String())
	}
}

// askPort finds the port as a value of its own, as in "port 631", "=631" or
// "\"631\"", never as digits of a timestamp or a "631ms" latency.
var askPort = regexp.MustCompile(`(^|[^0-9.])631([^0-9a-z.]|$)`)

func TestAIAskAnswers(t *testing.T) {
	t.Parallel()
	urlAlias := func(typ string) string {
		return j(t, map[string]any{
			"items": []any{map[string]any{
				"kind": "alias", "rule": nil, "portForward": nil, "outboundRule": nil,
				"alias": map[string]any{"ref": "NEW_1", "name": "listed", "type": typ, "entries": []string{"https://example.com/list.txt"}, "description": ""},
			}},
			"warnings": []string{}, "explanation": "From a list.",
		})
	}
	for _, tc := range []struct {
		name    string
		content string
		finish  string
		status  aiAskStatus
		reason  string
		check   func(t *testing.T, r aiAskReply)
	}{
		{"the model asks back", `{"items":[],"warnings":["Beware."],"explanation":"Which port do you mean?"}`, "stop", aiAskEmpty, "",
			func(t *testing.T, r aiAskReply) {
				if r.Explanation != "Which port do you mean?" || len(r.Items) != 0 || len(r.Warnings) != 0 {
					t.Errorf("reply = %+v", r)
				}
			}},
		{"validators refuse", printerRule(t, "99999"), "stop", aiAskInvalid, "",
			func(t *testing.T, r aiAskReply) {
				if len(r.Issues) == 0 || !strings.HasPrefix(r.Issues[0].Path, "items[0]") || len(r.Items) != 0 || r.Explanation != "" || len(r.Warnings) != 0 {
					t.Errorf("reply = %+v", r)
				}
			}},
		{"a zone that is not in the draft", ruleReply(t, "nowhere", []string{"192.0.2.10"}, "631"), "stop", aiAskFailed, "bad_reference", nil},
		{"a URL in a hosts alias", urlAlias("hosts"), "stop", aiAskInvalid, "",
			func(t *testing.T, r aiAskReply) {
				if len(r.Issues) == 0 || !strings.Contains(r.Issues[len(r.Issues)-1].Message, "does not add list URLs") || len(r.Items) != 0 {
					t.Errorf("reply = %+v", r)
				}
			}},
		{"a URL in a ports alias", urlAlias("ports"), "stop", aiAskInvalid, "",
			func(t *testing.T, r aiAskReply) {
				if len(r.Issues) == 0 || !strings.Contains(r.Issues[len(r.Issues)-1].Message, "does not add list URLs") {
					t.Errorf("reply = %+v", r)
				}
			}},
		{"not JSON", "I would open port 631.", "stop", aiAskFailed, "bad_reply", nil},
		{"the wrong shape", `{"items":"none"}`, "stop", aiAskFailed, "bad_reply", nil},
		{"a reply cut off", `{"items":[{"kind":"rule"`, "length", aiAskFailed, "truncated_reply", nil},
		{"the content filter", "", "content_filter", aiAskFailed, "refused", nil},
	} {
		h := newAskHarness(t)
		h.rawEndpoint(t, tc.content, tc.finish)
		status, raw := h.ask(t, askQuestion, "")
		if status != http.StatusOK {
			t.Errorf("%s: %d %s", tc.name, status, raw)
			continue
		}
		var got aiAskReply
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != tc.status || got.Reason != tc.reason {
			t.Errorf("%s: status %q reason %q, want %q %q: %s", tc.name, got.Status, got.Reason, tc.status, tc.reason, raw)
		}
		if tc.check != nil {
			tc.check(t, got)
		}
		// The asker sees what it cost, unless the filter ended the reply.
		if tc.finish != "content_filter" && (got.Usage == nil || got.Usage.In != 1200) {
			t.Errorf("%s: usage = %+v", tc.name, got.Usage)
		}
		// A failed reply is logged with its reason and no text.
		want := "outcome=" + string(tc.status)
		if tc.reason != "" {
			want += " reason=" + tc.reason
		}
		if !strings.Contains(h.log.String(), want) {
			t.Errorf("%s: the log lacks %q:\n%s", tc.name, want, h.log.String())
		}
	}
}

func TestAIAskFailuresAreBadGateways(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	for _, tc := range []struct {
		name   string
		cfg    endpointtest.Config
		code   string
		reason string
	}{
		{"a refused key", endpointtest.Config{Key: aiKeyWrong}, "auth", "reason=auth status=401 request_id=req-test"},
		{"a refused key that is echoed", endpointtest.Config{Key: aiKeyWrong, EchoKey: true}, "auth", "reason=auth status=401"},
		{"no credit", endpointtest.Config{ChatStatus: 402}, "quota", "reason=quota status=402"},
		{"an unknown model", endpointtest.Config{ChatStatus: 404}, "model_unavailable", "reason=model status=404"},
		{"too large for the model", endpointtest.Config{ContextRefusal: true}, "too_large", "reason=too_large status=400"},
		{"a refused request", endpointtest.Config{Modes: []string{"object"}}, "request_refused", "reason=request_refused status=400"},
		{"rate limited", endpointtest.Config{ChatStatus: 429}, "upstream", "reason=upstream status=429"},
		{"a failing server", endpointtest.Config{ChatStatus: 500}, "upstream", "reason=upstream status=500"},
	} {
		h.fake.Set(func(c *endpointtest.Config) { *c = tc.cfg })
		h.fake.Reset()
		h.resetLimits()
		status, raw := h.ask(t, askQuestion, "")
		if status != http.StatusBadGateway || fields(t, raw)["code"] != tc.code {
			t.Errorf("%s: %d %s, want 502 with code %q", tc.name, status, raw, tc.code)
		}
		// One call: nothing steps down or tries again by itself.
		if n := calls(h.fake, aiChatPath); n != 1 {
			t.Errorf("%s: %d chat calls, want 1", tc.name, n)
		}
		for _, s := range []string{aiKeyGood, "context length", "max_tokens", "vendor"} {
			if strings.Contains(string(raw), s) {
				t.Errorf("%s: %q reached the asker: %s", tc.name, s, raw)
			}
		}
		if !strings.Contains(h.log.String(), "outcome=failed "+tc.reason) {
			t.Errorf("%s: the log lacks %q:\n%s", tc.name, tc.reason, h.log.String())
		}
	}
	if s := h.settings.Get(); s.Mode != endpoint.ModeSchemaEffort || !s.Enabled {
		t.Errorf("a failed ask changed the settings: %v", s)
	}
	if bad := containsAny(h.log.String(), append([]string{askQuestion, aiKeyGood, "bad key"}, askPrivate...)); bad != "" {
		t.Errorf("the log holds %q", bad)
	}
}

// An ask uses the stored mode as it is: the reply format of the mode, the
// schema in the text when the mode sends none, and the hash a preview showed.
func TestAIAskUsesTheStoredMode(t *testing.T) {
	t.Parallel()
	for _, mode := range endpoint.Modes() {
		h := newAskHarness(t)
		s := h.ready()
		s.Mode = mode
		if err := h.settings.Set(s); err != nil {
			t.Fatal(err)
		}
		h.say(`{"items":[],"warnings":[],"explanation":"?"}`)
		pv := h.previewReply(t)
		if status, raw := h.ask(t, askQuestion, pv.Hash); status != http.StatusOK {
			t.Fatalf("%s: %d %s", mode, status, raw)
		}
		bodies := chatBodies(h.fake)
		if len(bodies) != 1 || endpointtest.ModeOf(bodies[0]) != string(mode) {
			t.Fatalf("%s: the request was %s", mode, bodies)
		}
		var sent struct {
			Messages []struct{ Role, Content string }
		}
		if err := json.Unmarshal(bodies[0], &sent); err != nil {
			t.Fatal(err)
		}
		if "System:\n"+sent.Messages[0].Content+"\n\nUser:\n"+sent.Messages[1].Content != pv.Text {
			t.Errorf("%s: the request is not the text the preview showed", mode)
		}
		if has := strings.Contains(pv.Text, `"additionalProperties":false`); has != mode.SchemaInText() {
			t.Errorf("%s: the schema is in the text = %t", mode, has)
		}
	}
}

// A Test that finds another mode between a preview and its ask makes the
// preview stale rather than sending one mode's text in another's shape.
func TestAIAskAfterAModeChangeIsAStalePreview(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	h.say(`{"items":[],"warnings":[],"explanation":"?"}`)
	pv := h.previewReply(t)
	h.fake.Set(func(c *endpointtest.Config) { c.Modes = []string{"object"} })
	if status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/test", nil); status != http.StatusOK || fields(t, raw)["mode"] != "object" {
		t.Fatalf("test = %d %s", status, raw)
	}
	h.fake.Reset()
	status, raw := h.ask(t, askQuestion, pv.Hash)
	if status != http.StatusConflict || fields(t, raw)["code"] != "stale_preview" {
		t.Fatalf("ask = %d %s", status, raw)
	}
	if n := calls(h.fake, aiChatPath); n != 0 {
		t.Errorf("%d chat calls for a stale preview", n)
	}
	var stale aiStaleReply
	_ = json.Unmarshal(raw, &stale)
	if status, raw := h.ask(t, askQuestion, stale.Preview.Hash); status != http.StatusOK {
		t.Fatalf("ask with the new preview = %d %s", status, raw)
	}
	if bodies := chatBodies(h.fake); len(bodies) != 1 || endpointtest.ModeOf(bodies[0]) != "object" {
		t.Errorf("the request was %s", bodies)
	}
}

func TestAIAskMakesNoCallWhenItShouldNot(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	h.say(`{"items":[],"warnings":[],"explanation":"?"}`)
	silent := func(what string, status int, want string) {
		t.Helper()
		got, raw := h.ask(t, askQuestion, "")
		if got != status || !strings.Contains(string(raw), want) {
			t.Errorf("%s: %d %s, want %d with %q", what, got, raw, status, want)
		}
		if n := len(h.fake.Requests()); n != 0 {
			t.Errorf("%s: %d calls to the endpoint", what, n)
		}
		if asks := h.auditAsks(t); len(asks) != 0 {
			t.Errorf("%s: wrote %+v", what, asks)
		}
		if h.log.String() != "" {
			t.Errorf("%s: logged %s", what, h.log.String())
		}
	}

	// A question that is empty or too long.
	for _, q := range []string{" ", strings.Repeat("a", 1001)} {
		got, raw := h.ask(t, q, "")
		if got != http.StatusBadRequest {
			t.Errorf("%.20q: %d %s, want 400", q, got, raw)
		}
	}
	if status, raw := h.reply(t, http.MethodPost, "/api/v1/ai/ask", map[string]any{"question": "allow dns"}); status != http.StatusBadRequest {
		t.Errorf("no draft: %d %s", status, raw)
	}
	if n := len(h.fake.Requests()); n != 0 || len(h.auditAsks(t)) != 0 || h.log.String() != "" {
		t.Errorf("a refused question: %d calls, audit %+v, log %q", n, h.auditAsks(t), h.log.String())
	}

	// A stale preview.
	stale := h.previewReply(t)
	h.cfg.Aliases = append(h.cfg.Aliases, model.Alias{Name: "moved", Type: model.AliasPorts, Entries: []string{"80"}})
	status, raw := h.ask(t, askQuestion, stale.Hash)
	if status != http.StatusConflict {
		t.Fatalf("a stale hash = %d %s, want 409", status, raw)
	}
	var conflict aiStaleReply
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatal(err)
	}
	if conflict.Code != "stale_preview" || conflict.Preview.Hash == stale.Hash || conflict.Preview.Hash != h.previewReply(t).Hash ||
		!strings.Contains(conflict.Preview.Text, `"name":"moved"`) {
		t.Errorf("409 body = %s", raw)
	}
	if strings.Contains(string(raw), `"masked"`) || strings.Contains(string(raw), `"ambiguous"`) || strings.Contains(string(raw), `"deviceOver"`) {
		t.Errorf("the 409's preview has a field that is gone: %s", raw)
	}
	if n := len(h.fake.Requests()); n != 0 || len(h.auditAsks(t)) != 0 || h.log.String() != "" {
		t.Errorf("a stale hash: %d calls, audit %+v, log %q", n, h.auditAsks(t), h.log.String())
	}

	// The feature off.
	off := h.ready()
	off.Enabled = false
	if err := h.settings.Set(off); err != nil {
		t.Fatal(err)
	}
	silent("the feature off", http.StatusConflict, "ai_off")
	// On with something missing is a file the store reads as not set up, so
	// it is off to an ask; a hand-written one that is whole but has no
	// stored mode never gets this far either.
	if err := os.WriteFile(filepath.Join(h.dir, ai.SettingsFile), []byte(`{"enabled":true,"endpoint":"`+h.fake.URL()+`","model":"`+aiModelA+`","mode":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	silent("no mode", http.StatusConflict, "ai_off")
}

// A key is optional: an endpoint that needs none is asked without one.
func TestAIAskWithoutAKeySendsNoAuthorization(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	s := h.ready()
	s.Key = ""
	if err := h.settings.Set(s); err != nil {
		t.Fatal(err)
	}
	h.say(`{"items":[],"warnings":[],"explanation":"?"}`)
	if status, raw := h.ask(t, askQuestion, ""); status != http.StatusOK {
		t.Fatalf("ask = %d %s", status, raw)
	}
	if got := lastAuth(h.fake, aiChatPath); got != "" {
		t.Errorf("Authorization = %q", got)
	}
}

// Two asks at once from one caller: the second is turned away with its own
// code, and the first is not disturbed.
func TestAIAskAllowsOneInFlight(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	h.say(`{"items":[],"warnings":[],"explanation":"done"}`)
	release := holdAt(t, h.fake)
	type result struct {
		status int
		raw    []byte
	}
	first := make(chan result, 1)
	go func() {
		status, raw := h.ask(t, askQuestion, "")
		first <- result{status, raw}
	}()
	endpointtest.Await(t, h.fake.Held(), 1)
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/ask", aiAskRequest{Question: "allow dns", Config: (*draftConfig)(h.cfg)})
	if got := fields(t, raw); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "5" || got["code"] != "ask_busy" {
		t.Errorf("the second ask = %d %s, Retry-After %q", resp.StatusCode, raw, resp.Header.Get("Retry-After"))
	}
	if n := len(chatBodies(h.fake)); n != 1 {
		t.Errorf("%d chat requests while one is in flight", n)
	}
	release()
	r := <-first
	wantStatus(t, "the first ask", r.status, http.StatusOK, r.raw)
	if status, raw := h.ask(t, askQuestion, ""); status != http.StatusOK {
		t.Errorf("after the first: %d %s", status, raw)
	}
	// The refused one was not an ask: two audit entries, not three.
	if got := len(h.auditAsks(t)); got != 2 {
		t.Errorf("%d audit entries, want 2", got)
	}
}

func TestAIAskIsLimitedPerCaller(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	h.say(`{"items":[],"warnings":[],"explanation":"?"}`)
	for i := range 6 {
		if status, raw := h.ask(t, "allow dns", ""); status != http.StatusOK {
			t.Fatalf("ask %d: %d %s", i+1, status, raw)
		}
	}
	resp, raw := do(t, h.srv, http.MethodPost, "/api/v1/ai/ask", aiAskRequest{Question: "allow dns", Config: (*draftConfig)(h.cfg)})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the seventh = %d %s, want 429", resp.StatusCode, raw)
	}
	if wait, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || wait < 1 || wait > 60 {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	if n := calls(h.fake, aiChatPath); n != 6 {
		t.Errorf("%d chat calls, want 6", n)
	}
	if got := len(h.auditAsks(t)); got != 6 {
		t.Errorf("%d audit entries, want 6: a limited ask is not one", got)
	}
	// An operator has a bucket of its own.
	op := signedInAs(t, h.as, "ops", auth.RoleOperator)
	resp2, raw2 := doAs(t, h.srv, op, http.MethodPost, "/api/v1/ai/ask", aiAskRequest{Question: "allow dns", Config: (*draftConfig)(h.cfg)})
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("another caller = %d %s", resp2.StatusCode, raw2)
	}
}

// The lease reader keeps only an expiry, so a device's last-seen time is the
// one the lease table shows, its expiry less its pool's lease time; the
// context cuts the oldest first. A dual-stack client's two leases are two
// devices: nothing joins them by MAC or DUID.
func TestAIDevicesCarryWhenTheirLeaseWasRenewedAndWhere(t *testing.T) {
	t.Parallel()
	cfg := askFixture(t)
	cfg.Zones = append(cfg.Zones, model.Zone{Name: "guest"})
	for i := range cfg.Interfaces {
		if cfg.Interfaces[i].Name == "eth1" {
			cfg.Interfaces[i].IPv6 = model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:1::1/64"}
		}
	}
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "eth2", Zone: "guest", Enabled: true,
		IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"},
		IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:2::1/64"}})
	cfg.Services.DHCP.V6 = []model.DHCPv6Server{
		{Interface: "eth1", Enabled: true, Mode: model.RASLAAC},
		{Interface: "eth2", Enabled: true, Mode: model.RASLAAC},
	}
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	if _, err := eng.Apply(t.Context(), cfg, engine.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	older, newer := now.Add(20*time.Hour).Unix(), now.Add(23*time.Hour).Unix()
	const duid = "00:01:00:01:2b:5c:9a:bb:00:00:5e:00:53:99"
	leases := filepath.Join(t.TempDir(), "leases")
	file := fmt.Sprintf("%d 00:00:5e:00:53:99 192.0.2.50 tablet-of-anna 01:00:00:5e:00:53:99\n"+
		"%d 00:00:5e:00:53:98 192.0.2.60 phone-of-anna *\n"+
		"%d 1234567 2001:db8:1::50 tablet-of-anna %s\n"+
		"%d 1234568 2001:db8:2::50 * %s\n",
		older, newer, older, duid, older, duid)
	if err := os.WriteFile(leases, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	links := func() ([]network.Link, error) {
		return []network.Link{
			{Name: "eth1", Addresses: []string{"2001:db8:1::1/64"}},
			{Name: "eth2", Addresses: []string{"2001:db8:2::1/64"}},
		}, nil
	}
	_, a := build(Deps{Engine: eng, Services: &services.Dnsmasq{Leases: leases, Links: links}})
	devs := a.aiDevices()
	if len(devs) != 4 {
		t.Fatalf("devices = %+v, want four leases", devs)
	}
	byAddr := map[string]propose.Device{}
	for _, d := range devs {
		byAddr[d.Addrs[0].String()] = d
	}
	near := func(got time.Time, want time.Duration) bool {
		return !got.IsZero() && got.Sub(now.Add(-want)).Abs() < 30*time.Second
	}
	if d := byAddr["192.0.2.50"]; !near(d.Seen, 4*time.Hour) || d.MAC != "00:00:5e:00:53:99" || d.Iface != "eth1" || d.Name != "tablet-of-anna" {
		t.Errorf("the older lease = %+v, want renewed about 4h ago on eth1", d)
	}
	if d := byAddr["192.0.2.60"]; !near(d.Seen, time.Hour) || d.Iface != "eth1" {
		t.Errorf("the newer lease = %+v, want renewed about 1h ago on eth1", d)
	}
	if d := byAddr["2001:db8:1::50"]; d.MAC != "" || d.Iface != "eth1" || d.Name != "tablet-of-anna" {
		t.Errorf("the IPv6 lease on eth1 = %+v", d)
	}
	if d := byAddr["2001:db8:2::50"]; d.Iface != "eth2" || d.Name != "" {
		t.Errorf("the IPv6 lease on eth2 = %+v", d)
	}
	// Four leases, four devices, and none of them is the DUID or the printer's static mapping.
	text, _, _ := propose.Context(cfg, devs)
	if n := strings.Count(text, `"source":"lease"`); n != 4 || strings.Contains(text, "01:00:00:5e:00:53:99") || strings.Contains(text, duid) {
		t.Errorf("want four lease devices and no DUID, got %d:\n%s", n, text)
	}
}

// Account and token names are not gathered any more: they are in the text
// only when the question has them, as typed and once.
func TestAIAskDoesNotGatherAccountAndTokenNames(t *testing.T) {
	t.Parallel()
	h := newAskHarness(t)
	signedInAs(t, h.as, "garden", auth.RoleViewer)
	mintToken(t, h.srv, "window", "operator")
	const question = "let garden and window reach the printer on port 631"
	h.say(`{"items":[],"warnings":[],"explanation":"?"}`)

	status, raw := h.preview(t, "allow dns")
	wantStatus(t, "preview", status, http.StatusOK, raw)
	if bad := containsAny(string(raw), []string{"garden", "window"}); bad != "" {
		t.Errorf("an account or token name is in the context: %q", bad)
	}
	status, raw = h.preview(t, question)
	wantStatus(t, "preview", status, http.StatusOK, raw)
	var pv aiPreviewReply
	if err := json.Unmarshal(raw, &pv); err != nil {
		t.Fatal(err)
	}
	if _, request, _ := strings.Cut(pv.Text, "Request:\n"); request != question {
		t.Errorf("the request reads %q", request)
	}
	if strings.Count(pv.Text, "garden") != 1 || strings.Count(pv.Text, "window") != 1 {
		t.Errorf("the names are in the text more than once:\n%s", pv.Text)
	}
	if status, raw = h.ask(t, question, pv.Hash); status != http.StatusOK {
		t.Fatalf("ask = %d %s", status, raw)
	}
	// The words stay out of the log and the audit log.
	asks := h.auditAsks(t)
	if len(asks) != 1 {
		t.Fatalf("audit = %+v, want one ask", asks)
	}
	entry, err := json.Marshal(asks[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{h.log.String(), string(entry)} {
		if bad := containsAny(s, []string{"garden", "window"}); bad != "" {
			t.Errorf("%q reached %s", bad, s)
		}
	}
}

// The flags read what the context held and the question as typed: an address
// the device leases is flagged unless it was typed, and an address the model
// made up is flagged.
func TestAIAskFlagsReadTheContextAndTheQuestion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, question string
		want           []string
		invented       []string
	}{
		{"the lease was not typed", askQuestion, []string{"dynamic_target", "self_named_device", "invented_literal"}, []string{"203.0.113.9"}},
		{"the lease was typed", "let the printer reach 192.0.2.50 and 192.0.2.77", []string{"dynamic_target", "invented_literal"}, []string{"203.0.113.9"}},
		{"the address was typed too", "let the printer reach 192.0.2.50, 203.0.113.9 and 192.0.2.77", []string{"dynamic_target"}, nil},
	} {
		h := newAskHarness(t)
		h.say(ruleReply(t, "lan", []string{"192.0.2.50", "192.0.2.77", "203.0.113.9"}, "631"))
		status, raw := h.ask(t, tc.question, "")
		wantStatus(t, tc.name, status, http.StatusOK, raw)
		var got aiAskReply
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != aiAskProposal || len(got.Items) != 1 {
			t.Fatalf("%s: reply = %s", tc.name, raw)
		}
		var codes []string
		for _, f := range got.Items[0].Flags {
			codes = append(codes, f.Code)
		}
		if !slices.Equal(codes, tc.want) {
			t.Errorf("%s: flags = %v, want %v", tc.name, codes, tc.want)
		}
		if !slices.Equal(got.Items[0].Invented, tc.invented) {
			t.Errorf("%s: invented = %v, want %v", tc.name, got.Items[0].Invented, tc.invented)
		}
	}
}

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/ai/propose"
	"ostiole/internal/ai/pseudo"
	"ostiole/internal/audit"
	"ostiole/internal/logging"
	"ostiole/internal/model"
	"ostiole/internal/network"
)

// maxAIQuestion is the longest question, in characters.
const maxAIQuestion = 1000

func (a *api) registerAIAsk(mux *router) {
	mux.HandleFunc("POST /api/v1/ai/preview", a.write(a.needAI(a.aiPreview)))
	mux.HandleFunc("POST /api/v1/ai/ask", a.write(a.needAI(a.aiAsk)))
}

// aiPlan is one question as it would go out: the map that stands for the
// draft, the two messages and the text and hash the preview shows.
type aiPlan struct {
	m            *pseudo.Map
	system, user string
	preview      aiPreviewReply
}

func aiInput(question string, draft *draftConfig) (string, *model.Config, error) {
	q := strings.TrimSpace(question)
	if n := utf8.RuneCountInString(q); n < 1 || n > maxAIQuestion {
		return "", nil, &badRequest{errors.New("the question must be 1 to 1000 characters")}
	}
	if draft == nil {
		return "", nil, &badRequest{errors.New("config is required")}
	}
	return q, draft.config(), nil
}

// aiDevices is the live DHCP leases, each with the name its client chose and
// when the lease was last renewed: its expiry less its pool's lease time, the
// time the lease table shows. The static leases and the host overrides are in
// the draft, which the map reads itself. An IPv6 lease carries the client's
// DUID, and the map joins it to the host that owns the MAC inside it when
// both were served on the same link.
func (a *api) aiDevices() []pseudo.Device {
	if a.services == nil {
		return nil
	}
	file, err := a.services.ReadLeases()
	if err != nil {
		return nil
	}
	var cfg *model.Config
	if a.engine != nil {
		cfg = a.engine.Effective()
	}
	discover := network.Discover
	if a.services.Links != nil {
		discover = a.services.Links
	}
	links, _ := discover()
	rows := leaseRows(cfg, file, links, nil, time.Now())
	devs := make([]pseudo.Device, 0, len(rows))
	for _, l := range rows {
		ip, err := netip.ParseAddr(l.IP)
		if err != nil {
			continue
		}
		d := pseudo.Device{Name: l.Hostname, Addrs: []netip.Addr{ip.Unmap()}, MAC: l.MAC, Source: pseudo.Lease, Iface: l.Interface, Seen: l.Renewed}
		if l.Family == 6 {
			d.DUID = l.ClientID
		}
		devs = append(devs, d)
	}
	return devs
}

// aiPrivateNames are the account names and the API token names: words that
// name somebody here but are in no draft. Only names, never the hashes.
func (a *api) aiPrivateNames() []string {
	var names []string
	if a.auth != nil {
		names = a.auth.Usernames()
	}
	if a.tokens != nil {
		for _, t := range a.tokens.List() {
			names = append(names, t.Name)
		}
	}
	return names
}

// planAI builds the stand-ins for the draft and the question and the text
// that would go out in the request shape mode. The same draft, devices,
// question and mode give the same text, which is what the hash relies on. A
// question the scanner will not send is a 400 with its message. It never
// reads the settings, so the text and the request shape of one ask come from
// one snapshot.
func (a *api) planAI(cfg *model.Config, question string, mode endpoint.Mode) (*aiPlan, error) {
	m := pseudo.Build(cfg, a.aiDevices())
	m.AddPrivate(a.aiPrivateNames()...)
	text, ambiguous, err := m.Question(question)
	if ref, ok := errors.AsType[*pseudo.Refusal](err); ok {
		return nil, &badRequest{errors.New(ref.Msg)}
	}
	if err != nil {
		return nil, err
	}
	background, truncated := m.Context()
	system, user := propose.Prompt(background, text, mode)
	outgoing := "System:\n" + system + "\n\nUser:\n" + user
	sum := sha256.Sum256([]byte(outgoing))
	if ambiguous == nil {
		ambiguous = []string{}
	}
	over := m.DeviceOver()
	if over == nil {
		over = []string{}
	}
	masked := []aiMasked{}
	for _, w := range m.Masked() {
		masked = append(masked, aiMasked{Word: w.Word, StandIn: w.StandIn})
	}
	return &aiPlan{m: m, system: system, user: user, preview: aiPreviewReply{
		Text: outgoing, Hash: hex.EncodeToString(sum[:]), Truncated: truncated, Ambiguous: ambiguous, DeviceOver: over, Masked: masked,
	}}, nil
}

// aiPreview sends nothing.
func (a *api) aiPreview(w http.ResponseWriter, r *http.Request) error {
	var req aiPreviewRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	question, cfg, err := aiInput(req.Question, req.Config)
	if err != nil {
		return err
	}
	if err := a.limits.take("preview", a.limiterKey(r)); err != nil {
		return err
	}
	plan, err := a.planAI(cfg, question, a.assistant.Store.Get().Mode)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, plan.preview)
	return nil
}

// aiAsk sends the pseudonymised question to the model and answers with the
// proposal the server checked, or why there is none. It calls the endpoint
// only for the feature that is on with an endpoint, a model and a probed mode
// saved, after every local check, and makes one call in the stored mode: a
// refusal of that shape fails the ask and changes nothing.
func (a *api) aiAsk(w http.ResponseWriter, r *http.Request) error {
	var req aiAskRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	question, cfg, err := aiInput(req.Question, req.Config)
	if err != nil {
		return err
	}
	s := a.assistant.Store.Get()
	switch {
	case !s.Enabled:
		return &aiRefusal{status: http.StatusConflict, code: "ai_off", msg: "the AI assistant is off"}
	case s.Endpoint == "" || s.Model == "" || s.Mode == "":
		return &aiRefusal{status: http.StatusConflict, code: "not_set_up", msg: "the AI assistant has no endpoint, model or tested request format saved"}
	}
	who := a.limiterKey(r)
	release, err := a.limits.hold(who)
	if err != nil {
		return err
	}
	defer release()
	plan, err := a.planAI(cfg, question, s.Mode)
	if err != nil {
		return err
	}
	if req.PreviewHash != "" && req.PreviewHash != plan.preview.Hash {
		writeJSON(w, http.StatusConflict, aiStaleReply{
			Error:   "what would be sent has changed since the preview",
			Code:    "stale_preview",
			Preview: plan.preview,
		})
		return nil
	}
	if err := a.limits.take("ask", who); err != nil {
		return err
	}
	a.record(r, audit.AIAsk, "", "")

	log := askLog{user: a.actor(r).Name, host: s.Host(), model: s.Model, start: time.Now()}
	defer func() { log.write(r.Context(), a.assistant.Log) }()
	ctx, cancel := a.aiContext(r, "ask")
	defer cancel()
	reply, err := a.aiClient(s.Endpoint).Chat(ctx, s.Key, endpoint.ChatRequest{
		Model: s.Model, System: plan.system, User: plan.user, Schema: propose.Schema(), Mode: s.Mode,
	})
	if err != nil {
		return log.fail(err)
	}
	log.in, log.out = reply.Usage.In, reply.Usage.Out
	out := aiAskReply{Model: s.Model, Truncated: plan.preview.Truncated, Masked: plan.preview.Masked, Usage: &aiUsage{In: reply.Usage.In, Out: reply.Usage.Out}}
	finish := func(status aiAskStatus, reason string) error {
		out.Status, out.Reason = status, reason
		log.outcome, log.reason = string(status), reason
		writeJSON(w, http.StatusOK, out)
		return nil
	}
	switch {
	case reply.Refused:
		return finish(aiAskFailed, "refused")
	case reply.Truncated:
		return finish(aiAskFailed, string(propose.ReasonTruncated))
	}
	p, err := propose.Decode([]byte(reply.Text), plan.m)
	if err != nil {
		reason := propose.ReasonBadReply
		if pe, ok := errors.AsType[*propose.Error](err); ok {
			reason = pe.Reason
		}
		return finish(aiAskFailed, string(reason))
	}
	if len(p.Items) == 0 {
		out.Explanation = p.Explanation
		return finish(aiAskEmpty, "")
	}
	if issues := propose.Check(cfg, p); len(issues) > 0 {
		out.Issues = issues
		return finish(aiAskInvalid, "")
	}
	out.Explanation, out.Warnings = p.Explanation, p.Warnings
	propose.Flags(cfg, p, plan.m)
	out.Items = make([]aiItem, len(p.Items))
	for i := range p.Items {
		it := &p.Items[i]
		item := aiItem{Kind: it.Kind, Value: it.Value(), PlaceAfter: it.PlaceAfter, Flags: it.Flags, Invented: it.Invented}
		if item.Flags == nil {
			item.Flags = []propose.Flag{}
		}
		if item.Invented == nil {
			item.Invented = []string{}
		}
		out.Items[i] = item
	}
	return finish(aiAskProposal, "")
}

// askLog is the daemon's line for one ask: who, which endpoint host and model,
// how many tokens it counted and how it ended. It never holds the question,
// the outgoing text, the reply, the map or the endpoint's path.
type askLog struct {
	user, host, model string
	start             time.Time
	in, out           int64
	outcome           string
	reason            string
	status            int
	requestID         string
}

func (l *askLog) fail(err error) error {
	l.outcome = "failed"
	e, ok := errors.AsType[*endpoint.Error](err)
	if !ok {
		l.reason = string(endpoint.ReasonUpstream)
		return &aiRefusal{status: http.StatusBadGateway, code: "upstream", msg: "the endpoint did not answer properly"}
	}
	l.reason, l.status, l.requestID = string(e.Reason), e.Status, e.RequestID
	refuse := func(code, msg string) error { return &aiRefusal{status: http.StatusBadGateway, code: code, msg: msg} }
	switch e.Reason {
	case endpoint.ReasonAuth:
		return refuse("auth", "the endpoint refused the API key")
	case endpoint.ReasonQuota:
		return refuse("quota", "the endpoint says the account is out of credit")
	case endpoint.ReasonTimeout:
		return refuse("timeout", "the endpoint did not answer within three minutes")
	case endpoint.ReasonModel:
		return refuse("model_unavailable", "the endpoint does not know this model")
	case endpoint.ReasonTooLarge:
		return refuse("too_large", "the request is larger than this model accepts")
	case endpoint.ReasonRequest:
		return refuse("request_refused", "the endpoint refused the request")
	case endpoint.ReasonEndpoint:
		return refuse("endpoint_refused", endpointRefusedText(e.Cause))
	case endpoint.ReasonCanceled:
		return refuse("canceled", "the request was cancelled")
	}
	if e.UnknownHost {
		return refuse("unknown_host", unknownHostText)
	}
	return refuse("upstream", "the endpoint did not answer properly")
}

// write logs the ask at every level, like a sign-in, since it is the record
// of what the feature cost. A nil logger is the default one.
func (l *askLog) write(ctx context.Context, lg *slog.Logger) {
	if lg == nil {
		lg = slog.Default()
	}
	if l.outcome == "" {
		l.outcome = "failed"
	}
	attrs := []any{
		"user", l.user, "host", l.host, "model", l.model, "in", l.in, "out", l.out,
		"latency_ms", time.Since(l.start).Milliseconds(), "outcome", l.outcome,
	}
	if l.reason != "" {
		attrs = append(attrs, "reason", l.reason)
	}
	if l.status != 0 {
		attrs = append(attrs, "status", l.status)
	}
	if l.requestID != "" {
		attrs = append(attrs, "request_id", l.requestID)
	}
	lg.InfoContext(logging.Always(ctx), "ai ask", attrs...)
}

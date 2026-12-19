package endpoint

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultUserAgent = "endpoint-client"
	defaultWait      = 2 * time.Second
	// A 48000-token answer with its reasoning stays under a megabyte.
	maxChatReply   = 1 << 20
	maxModelsReply = 4 << 20
	maxErrorBody   = 4 << 10
)

// Options tunes a Client. The zero value is usable.
type Options struct {
	// UserAgent is sent on every request; "endpoint-client" when empty.
	UserAgent string
	// RetryWait is the pause before the one retry; 2 s when zero.
	RetryWait time.Duration
	// Permanent says a failure is a refusal by the caller's own dial rule,
	// which is never retried and reads as ReasonEndpoint. Nil means none is.
	Permanent func(error) bool
}

// Client talks to one endpoint. It is safe for concurrent use.
type Client struct {
	hc   *http.Client
	base string
	o    Options
}

// New returns a client for the endpoint at base, a normal form from Parse.
// hc decides where a connection may go and should refuse redirects; New
// refuses them on its own copy as well, since a followed redirect would carry
// the key along.
func New(hc *http.Client, base string, o Options) *Client {
	cp := *hc
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if o.UserAgent == "" {
		o.UserAgent = defaultUserAgent
	}
	if o.RetryWait <= 0 {
		o.RetryWait = defaultWait
	}
	return &Client{hc: &cp, base: strings.TrimRight(base, "/"), o: o}
}

// ChatRequest is one question to a model.
type ChatRequest struct {
	Model  string
	System string
	User   string
	// Schema is the JSON Schema the reply must follow. It is sent as given in
	// the three schema modes, so its property order survives: the constrained
	// grammar emits properties in schema order, which a re-encoded map would
	// sort away. The other modes do not send it.
	Schema json.RawMessage
	// Mode picks the request shape; Probe finds it.
	Mode Mode
	// Effort is the reasoning effort; it sets the token cap too. Only the
	// modes that send an effort use it.
	Effort Effort
}

// Usage is what the endpoint counted for a call; zero when it sent none.
type Usage struct {
	In  int64
	Out int64
}

// ChatReply is a model's answer.
type ChatReply struct {
	// Text is the reply with a code fence around it taken off.
	Text string
	// Truncated says the model ran out of tokens, so Text may be cut off.
	Truncated bool
	// Refused says the endpoint's content filter ended the reply.
	Refused   bool
	Usage     Usage
	RequestID string
}

type chatBody struct {
	Model               string        `json:"model"`
	Messages            []chatMessage `json:"messages"`
	MaxTokens           int           `json:"max_tokens,omitempty"`
	MaxCompletionTokens int           `json:"max_completion_tokens,omitempty"`
	Stream              bool          `json:"stream"`
	ResponseFormat      *responseForm `json:"response_format,omitempty"`
	ReasoningEffort     string        `json:"reasoning_effort,omitempty"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type responseForm struct {
	Type       string      `json:"type"`
	JSONSchema *jsonSchema `json:"json_schema,omitempty"`
}

type jsonSchema struct {
	Name   string          `json:"name"`
	Strict bool            `json:"strict"`
	Schema json.RawMessage `json:"schema"`
}

func buildChat(r ChatRequest) ([]byte, error) {
	if !r.Mode.Valid() {
		return nil, &Error{Reason: ReasonConfig, Cause: errors.New("unknown reply mode")}
	}
	if r.Effort != "" && !r.Effort.Valid() {
		return nil, &Error{Reason: ReasonConfig, Cause: errors.New("unknown reasoning effort")}
	}
	if r.Mode == ModeSchemaCompletionEffort && r.Effort == EffortDefault {
		return nil, &Error{Reason: ReasonConfig, Cause: errors.New("no effort for this reply mode")}
	}
	req := chatBody{Model: r.Model, MaxTokens: EffortDefault.MaxTokens()}
	switch r.Mode {
	case ModeSchemaEffort, ModeSchemaCompletionEffort, ModeSchema:
		var top map[string]json.RawMessage
		if err := json.Unmarshal(r.Schema, &top); err != nil || top == nil {
			return nil, &Error{Reason: ReasonConfig, Cause: errors.New("the schema is not a JSON object")}
		}
		req.ResponseFormat = &responseForm{Type: "json_schema", JSONSchema: &jsonSchema{Name: "output", Strict: true, Schema: r.Schema}}
		switch r.Mode {
		case ModeSchemaEffort:
			req.MaxTokens, req.ReasoningEffort = r.Effort.MaxTokens(), r.Effort.Wire()
		case ModeSchemaCompletionEffort:
			req.MaxTokens, req.MaxCompletionTokens, req.ReasoningEffort = 0, r.Effort.MaxTokens(), r.Effort.Wire()
		default:
			req.MaxTokens, req.MaxCompletionTokens = 0, EffortDefault.MaxTokens()
		}
	case ModeObject:
		req.ResponseFormat = &responseForm{Type: "json_object"}
	}
	if r.System != "" {
		req.Messages = append(req.Messages, chatMessage{Role: "system", Content: r.System})
	}
	req.Messages = append(req.Messages, chatMessage{Role: "user", Content: r.User})
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(req); err != nil {
		return nil, &Error{Reason: ReasonConfig, Cause: errors.New("the request cannot be encoded")}
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Chat asks a model one question and waits for the whole answer. The caller's
// context bounds the call, the body read included. A failed dial and a
// temporary DNS failure are tried once more, since the request cannot have
// reached the endpoint; a 5xx, a timeout and a 429 never are, since the
// endpoint may have run and billed the generation. It errors with an *Error.
func (c *Client) Chat(ctx context.Context, key string, r ChatRequest) (ChatReply, error) {
	body, err := buildChat(r)
	if err != nil {
		return ChatReply{}, err
	}
	res, err := c.chat(ctx, key, body)
	if err != nil {
		return ChatReply{}, err
	}
	if res.status/100 != 2 {
		return ChatReply{}, classify(res)
	}
	return parseChat(res)
}

func (c *Client) chat(ctx context.Context, key string, body []byte) (wireResponse, error) {
	return c.send(ctx, wireRequest{
		method: http.MethodPost, path: "/chat/completions", key: key, payload: body, maxBody: maxChatReply,
	}, false)
}

type completion struct {
	Choices firstChoice `json:"choices"`
	// Usage is display only, so a shape this client does not know is not
	// worth losing a billed answer for.
	Usage usageField `json:"usage"`
}

type choice struct {
	Message struct {
		Content          textContent `json:"content"`
		ReasoningContent textContent `json:"reasoning_content"`
	} `json:"message"`
	FinishReason lenientString `json:"finish_reason"`
}

// textContent is a message's text: a string, or an array of parts of which
// the text parts are joined. Anything else reads as empty, and so does an
// array of more than maxParts parts.
type textContent string

const maxParts = 64

func (t *textContent) UnmarshalJSON(b []byte) error {
	*t = ""
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	switch b[0] {
	case '"':
		var s string
		if json.Unmarshal(b, &s) == nil {
			*t = textContent(s)
		}
	case '[':
		elems, more, ok := elements(b, maxParts)
		if !ok || more {
			return nil
		}
		var sb strings.Builder
		for _, e := range elems {
			var p struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}
			if json.Unmarshal(e, &p) != nil {
				return nil
			}
			if p.Type == "text" || p.Type == "" {
				sb.WriteString(p.Text)
			}
		}
		*t = textContent(sb.String())
	}
	return nil
}

// lenientString is a string that is empty when the JSON is anything else.
type lenientString string

func (l *lenientString) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*l = lenientString(s)
	}
	return nil
}

// tokenCount reads a token count that may come as an integer, a float or a
// numeric string. Anything else is zero, and so is a negative, an infinite or
// an absurd one. It reads nothing but a number or a short string, so a
// hostile array or object costs no allocation.
func tokenCount(raw json.RawMessage) int64 {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > 64 {
		return 0
	}
	var f float64
	switch c := raw[0]; {
	case c == '"':
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return 0
		}
		var err error
		if f, err = strconv.ParseFloat(strings.TrimSpace(s), 64); err != nil {
			return 0
		}
	case c == '-' || c >= '0' && c <= '9':
		if json.Unmarshal(raw, &f) != nil {
			return 0
		}
	default:
		return 0
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0
	}
	return int64(min(f, 1e15))
}

// usageField reads usage and nothing can fail it.
type usageField Usage

func (u *usageField) UnmarshalJSON(b []byte) error {
	var v struct {
		Prompt     tokens `json:"prompt_tokens"`
		Completion tokens `json:"completion_tokens"`
	}
	*u = usageField{}
	if json.Unmarshal(b, &v) == nil {
		*u = usageField{In: int64(v.Prompt), Out: int64(v.Completion)}
	}
	return nil
}

// tokens is a token count read by tokenCount from the bytes where they lie.
type tokens int64

func (t *tokens) UnmarshalJSON(b []byte) error {
	*t = tokens(tokenCount(b))
	return nil
}

// firstChoice holds the first element of the choices array and skips the
// rest, so a reply with a million empty choices costs what one does.
type firstChoice []choice

func (f *firstChoice) UnmarshalJSON(b []byte) error {
	*f = nil
	elems, _, ok := elements(b, 1)
	if !ok {
		return errors.New("choices is not an array")
	}
	if len(elems) == 0 {
		return nil
	}
	var c choice
	if err := json.Unmarshal(elems[0], &c); err != nil {
		return err
	}
	*f = firstChoice{c}
	return nil
}

// elements returns the raw first limit elements of a JSON array that json has
// already checked, and whether there are more. It reads the bytes where they
// lie, so what it costs does not follow the array's size. ok is false when b
// is not an array.
func elements(b []byte, limit int) (elems [][]byte, more, ok bool) {
	i := skipSpace(b, 0)
	if i >= len(b) || b[i] != '[' {
		return nil, false, false
	}
	for i++; ; {
		i = skipSpace(b, i)
		if i >= len(b) {
			return nil, false, false
		}
		switch b[i] {
		case ']':
			return elems, false, true
		case ',':
			i++
			continue
		}
		if len(elems) >= limit {
			return elems, true, true
		}
		end := valueEnd(b, i)
		if end <= i {
			return nil, false, false
		}
		elems = append(elems, b[i:end])
		i = end
	}
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// valueEnd returns the index just past the JSON value that starts at b[i], or
// -1 when it does not end.
func valueEnd(b []byte, i int) int {
	depth := 0
	for ; i < len(b); i++ {
		switch c := b[i]; c {
		case '"':
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
			if i >= len(b) {
				return -1
			}
			if depth == 0 {
				return i + 1
			}
		case '{', '[':
			depth++
		case '}', ']':
			if depth == 0 {
				return i
			}
			if depth--; depth == 0 {
				return i + 1
			}
		case ',', ' ', '\t', '\n', '\r':
			if depth == 0 {
				return i
			}
		}
	}
	if depth > 0 {
		return -1
	}
	return i
}

func parseChat(res wireResponse) (ChatReply, error) {
	var d completion
	if err := json.Unmarshal(res.body, &d); err != nil || len(d.Choices) == 0 {
		return ChatReply{}, &Error{Reason: ReasonUpstream, Status: res.status, RequestID: requestID(res), Cause: errors.New("unexpected response")}
	}
	ch := d.Choices[0]
	r := ChatReply{
		RequestID: requestID(res),
		Usage:     Usage(d.Usage),
	}
	switch ch.FinishReason {
	case "content_filter":
		r.Refused = true
		return r, nil
	case "length":
		r.Truncated = true
	}
	text := string(ch.Message.Content)
	// A reasoning model can put the constrained answer in reasoning_content
	// and leave content empty.
	if strings.TrimSpace(text) == "" && ch.FinishReason == "stop" {
		if rc := strings.TrimSpace(string(ch.Message.ReasoningContent)); strings.HasPrefix(rc, "{") && json.Valid([]byte(rc)) {
			text = rc
		}
	}
	r.Text = string(stripFence([]byte(text)))
	return r, nil
}

func stripFence(b []byte) []byte {
	b = bytes.TrimSpace(b)
	if !bytes.HasPrefix(b, []byte("```")) || !bytes.HasSuffix(b, []byte("```")) || len(b) < 6 {
		return b
	}
	b = b[3 : len(b)-3]
	if i := bytes.IndexByte(b, '\n'); i >= 0 && !bytes.ContainsAny(b[:i], "{[\"") {
		b = b[i+1:]
	}
	return bytes.TrimSpace(b)
}

type wireRequest struct {
	method, path, key string
	payload           []byte
	maxBody           int64
}

type wireResponse struct {
	status int
	header http.Header
	body   []byte
	// key is the key the request carried, for the checks on what comes back.
	key string
}

func requestID(res wireResponse) string {
	return cleanIdent(res.header.Get("X-Request-Id"), res.key, true)
}

// send makes a request that is tried again only once, and only when it
// cannot have reached the endpoint, or, for again5xx, when the endpoint
// answered with a 5xx other than 501.
func (c *Client) send(ctx context.Context, w wireRequest, again5xx bool) (wireResponse, error) {
	for attempt := 0; ; attempt++ {
		res, err := c.once(ctx, w)
		switch {
		case err != nil:
			if _, final := errors.AsType[*Error](err); final {
				return res, err
			}
			if attempt >= 1 || !c.retryableConn(ctx, err) {
				return res, c.classifyTransport(ctx, err)
			}
		case again5xx && res.status >= 500 && res.status != http.StatusNotImplemented && attempt < 1:
		default:
			return res, nil
		}
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= c.o.RetryWait {
			if err != nil {
				return res, c.classifyTransport(ctx, err)
			}
			return res, nil
		}
		t := time.NewTimer(c.o.RetryWait)
		select {
		case <-ctx.Done():
			t.Stop()
			return res, c.classifyTransport(ctx, ctx.Err())
		case <-t.C:
		}
	}
}

// once sends one request. A failure before a response comes back raw, for
// the caller to judge; one after the response started is a finished *Error.
func (c *Client) once(ctx context.Context, w wireRequest) (wireResponse, error) {
	var rd io.Reader
	if w.payload != nil {
		rd = bytes.NewReader(w.payload)
	}
	req, err := http.NewRequestWithContext(ctx, w.method, c.base+w.path, rd)
	if err != nil {
		return wireResponse{}, &Error{Reason: ReasonConfig, Cause: errors.New("bad request URL")}
	}
	if w.key != "" {
		req.Header.Set("Authorization", "Bearer "+w.key)
	}
	if w.payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", c.o.UserAgent)
	resp, err := c.hc.Do(req)
	if err != nil {
		return wireResponse{}, err
	}
	defer resp.Body.Close()
	res := wireResponse{status: resp.StatusCode, header: resp.Header, key: w.key}
	ok := resp.StatusCode/100 == 2
	limit := int64(maxErrorBody)
	if ok {
		limit = w.maxBody
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return res, c.classifyTransport(ctx, err)
	}
	if int64(len(data)) > limit {
		if ok {
			return res, &Error{Reason: ReasonUpstream, Status: res.status, RequestID: requestID(res), Cause: errors.New("response too large")}
		}
		data = data[:limit]
	}
	res.body = data
	return res, nil
}

// retryableConn is true only when the request cannot have reached the
// endpoint: a failed dial, or a DNS failure that may pass. A reset after the
// connection was up may follow a generation that ran and was billed.
func (c *Client) retryableConn(ctx context.Context, err error) bool {
	if ctx.Err() != nil || c.o.Permanent != nil && c.o.Permanent(err) {
		return false
	}
	// The dialer wraps a resolver failure in its own error: the resolver's
	// verdict comes first, and its timeout, which wraps DeadlineExceeded, is
	// not the endpoint's.
	if de, ok := errors.AsType[*net.DNSError](err); ok {
		return (de.IsTemporary || de.IsTimeout) && !de.IsNotFound
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return false
	}
	oe, ok := errors.AsType[*net.OpError](err)
	return ok && oe.Op == "dial"
}

// classifyTransport maps a failure that produced no API response. Anything it
// does not recognise is replaced by a fixed text.
func (c *Client) classifyTransport(ctx context.Context, err error) error {
	refused := c.o.Permanent != nil && c.o.Permanent(err)
	if ue, ok := errors.AsType[*url.Error](err); ok {
		err = ue.Err
	}
	if refused {
		return &Error{Reason: ReasonEndpoint, Cause: err}
	}
	// A resolver that gave up on its own is not the endpoint, nor the
	// caller's deadline.
	if de, dns := errors.AsType[*net.DNSError](err); dns && ctx.Err() == nil {
		return &Error{Reason: ReasonUpstream, Cause: err, UnknownHost: de.IsNotFound}
	}
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return &Error{Reason: ReasonCanceled, Cause: context.Canceled}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Reason: ReasonTimeout, Cause: context.DeadlineExceeded}
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return &Error{Reason: ReasonTimeout, Cause: err}
	}
	_, network := errors.AsType[net.Error](err)
	_, dial := errors.AsType[*net.OpError](err)
	_, cert := errors.AsType[*tls.CertificateVerificationError](err)
	if network || dial || cert {
		return &Error{Reason: ReasonUpstream, Cause: err}
	}
	return &Error{Reason: ReasonUpstream, Cause: errors.New("unexpected response")}
}

func classify(res wireResponse) *Error {
	code, msg := errorText(res.body)
	e := &Error{Status: res.status, Code: cleanIdent(code, res.key, false), RequestID: requestID(res)}
	switch res.status {
	case http.StatusUnauthorized, http.StatusForbidden:
		e.Reason = ReasonAuth
	case http.StatusPaymentRequired:
		e.Reason = ReasonQuota
	case http.StatusNotFound:
		e.Reason = ReasonModel
	case http.StatusRequestEntityTooLarge:
		e.Reason = ReasonTooLarge
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		switch {
		case mentionsContextLength(code + " " + msg):
			e.Reason = ReasonTooLarge
		case code == "model_not_found":
			e.Reason = ReasonModel
		default:
			e.Reason = ReasonRequest
		}
	case http.StatusTooManyRequests:
		e.Reason = ReasonUpstream
		if code == "insufficient_quota" {
			e.Reason = ReasonQuota
		}
		e.RetryAfter = retryAfter(res.header, time.Now())
	default:
		e.Reason = ReasonUpstream
	}
	return e
}

// errorText reads {"error":{"code","message"}} and the FastAPI shape
// {"detail":"..."}. The text only classifies; nothing keeps it.
func errorText(body []byte) (code, msg string) {
	var top struct {
		Error  json.RawMessage `json:"error"`
		Detail json.RawMessage `json:"detail"`
	}
	_ = json.Unmarshal(body, &top)
	var e struct {
		Message string          `json:"message"`
		Code    json.RawMessage `json:"code"`
	}
	if json.Unmarshal(top.Error, &e) != nil {
		_ = json.Unmarshal(top.Error, &msg)
	}
	_ = json.Unmarshal(e.Code, &code)
	if e.Message != "" {
		msg = e.Message
	}
	if msg == "" {
		_ = json.Unmarshal(top.Detail, &msg)
	}
	return code, msg
}

func mentionsContextLength(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "context length") || strings.Contains(s, "context_length") ||
		strings.Contains(s, "context window") || strings.Contains(s, "maximum context")
}

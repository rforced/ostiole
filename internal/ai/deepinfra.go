package ai

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ostiole/internal/fetch"
	"ostiole/internal/retry"
)

const (
	// BaseURL is DeepInfra's API.
	BaseURL = "https://api.deepinfra.com"
	// ChatTimeout bounds one ask, retry included.
	ChatTimeout = 60 * time.Second

	// A low effort and 16000 tokens: reasoning tokens count against the
	// cap, and anything above none needs room for them.
	chatEffort    = "low"
	chatMaxTokens = 16000

	userAgent    = "ostiole"
	maxReply     = 4 << 20
	maxErrorBody = 4 << 10
)

// Client is DeepInfra's OpenAI-compatible API over a caller-chosen
// http.Client. Requests carry Authorization, Content-Type and a fixed
// User-Agent, and a body with no user, store or metadata field.
type Client struct {
	hc   *http.Client
	base string
	// wait is the pause before a retry; retry.DefaultWait when zero.
	wait time.Duration
}

// NewClient returns a client for the API at baseURL. hc decides where a
// connection may go; it must refuse redirects, since a followed one would
// carry the key along.
func NewClient(hc *http.Client, baseURL string) *Client {
	return &Client{hc: hc, base: strings.TrimRight(baseURL, "/")}
}

// ChatRequest is one question to a model.
type ChatRequest struct {
	Model  string
	System string
	User   string
	// Schema is the JSON Schema the reply must follow. It is sent as given:
	// the constrained grammar emits properties in schema order, which a
	// re-encoded map would sort away.
	Schema json.RawMessage
}

// Usage is what DeepInfra counted for a call.
type Usage struct {
	In  int64
	Out int64
	// CostUSD is DeepInfra's own estimate, nil when it sent none.
	CostUSD *float64
}

// ChatReply is a model's answer.
type ChatReply struct {
	// Text is the reply with a code fence around it taken off.
	Text string
	// Truncated says the model ran out of tokens, so Text may be cut off.
	Truncated bool
	// Refused says the provider's content filter ended the reply.
	Refused   bool
	Usage     Usage
	RequestID string
}

type chatBody struct {
	Model           string        `json:"model"`
	Messages        []chatMessage `json:"messages"`
	MaxTokens       int           `json:"max_tokens"`
	Stream          bool          `json:"stream"`
	ResponseFormat  responseForm  `json:"response_format"`
	ReasoningEffort string        `json:"reasoning_effort"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type responseForm struct {
	Type       string `json:"type"`
	JSONSchema struct {
		Name   string          `json:"name"`
		Strict bool            `json:"strict"`
		Schema json.RawMessage `json:"schema"`
	} `json:"json_schema"`
}

func (c *Client) buildChat(r ChatRequest) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(r.Schema, &top); err != nil || top == nil {
		return nil, &Error{Reason: ReasonConfig, Cause: errors.New("the schema is not a JSON object")}
	}
	req := chatBody{Model: r.Model, MaxTokens: chatMaxTokens, ReasoningEffort: chatEffort}
	req.ResponseFormat.Type = "json_schema"
	req.ResponseFormat.JSONSchema.Name = "output"
	req.ResponseFormat.JSONSchema.Strict = true
	req.ResponseFormat.JSONSchema.Schema = r.Schema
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

// Chat asks a model one question and waits for the whole answer. A 5xx, a
// failed dial and a temporary DNS failure are tried once more, since none of
// them can have been billed twice; a timeout and a 429 never are. It errors
// with an *Error.
func (c *Client) Chat(ctx context.Context, key string, r ChatRequest) (ChatReply, error) {
	if key == "" {
		return ChatReply{}, &Error{Reason: ReasonAuth, Cause: errors.New("no API key")}
	}
	body, err := c.buildChat(r)
	if err != nil {
		return ChatReply{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, ChatTimeout)
	defer cancel()
	res, err := c.sendOnce(ctx, wireRequest{
		method: http.MethodPost, path: "/v1/openai/chat/completions", key: key, payload: body, maxBody: maxReply,
	})
	if err != nil {
		return ChatReply{}, err
	}
	if res.status/100 != 2 {
		return ChatReply{}, classify(res)
	}
	return parseChat(res)
}

// Verify asks DeepInfra whether key is one it knows, through /v1/me. The
// reply is account data and is discarded unread. A 401 or 403 is an *Error
// with ReasonAuth.
func (c *Client) Verify(ctx context.Context, key string) error {
	if key == "" {
		return &Error{Reason: ReasonAuth, Cause: errors.New("no API key")}
	}
	res, err := c.get(ctx, "/v1/me", key, 0)
	if err != nil {
		return err
	}
	if res.status/100 != 2 {
		return classify(res)
	}
	return nil
}

type completion struct {
	Choices []struct {
		Message struct {
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int64           `json:"prompt_tokens"`
		CompletionTokens int64           `json:"completion_tokens"`
		EstimatedCost    json.RawMessage `json:"estimated_cost"`
	} `json:"usage"`
}

func parseChat(res wireResponse) (ChatReply, error) {
	var d completion
	if err := json.Unmarshal(res.body, &d); err != nil || len(d.Choices) == 0 {
		return ChatReply{}, &Error{Reason: ReasonUpstream, Status: res.status, RequestID: requestID(res), Cause: errors.New("unexpected response")}
	}
	ch := d.Choices[0]
	r := ChatReply{
		RequestID: requestID(res),
		Usage:     Usage{In: max(d.Usage.PromptTokens, 0), Out: max(d.Usage.CompletionTokens, 0), CostUSD: cost(d.Usage.EstimatedCost)},
	}
	switch ch.FinishReason {
	case "content_filter":
		r.Refused = true
		return r, nil
	case "length":
		r.Truncated = true
	}
	text := ch.Message.Content
	// A reasoning model can put the constrained answer in reasoning_content
	// and leave content empty.
	if strings.TrimSpace(text) == "" && ch.FinishReason == "stop" {
		if rc := strings.TrimSpace(ch.Message.ReasoningContent); strings.HasPrefix(rc, "{") && json.Valid([]byte(rc)) {
			text = rc
		}
	}
	r.Text = string(stripFence([]byte(text)))
	return r, nil
}

// cost reads estimated_cost, a number or a numeric string.
func cost(raw json.RawMessage) *float64 {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var f float64
	if json.Unmarshal(raw, &f) != nil {
		var s json.Number
		if json.Unmarshal(raw, &s) != nil {
			return nil
		}
		v, err := s.Float64()
		if err != nil {
			return nil
		}
		f = v
	}
	if f < 0 || f > 1e6 {
		return nil
	}
	return &f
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
	// maxBody caps a successful reply; zero discards it unread.
	maxBody int64
}

type wireResponse struct {
	status int
	header http.Header
	body   []byte
}

func requestID(res wireResponse) string {
	return safeIdent(res.header.Get("X-Request-Id"), true)
}

// get is a GET asked again while DeepInfra errs or does not answer in time.
func (c *Client) get(ctx context.Context, path, key string, maxBody int64) (wireResponse, error) {
	var res wireResponse
	err := retry.Do(ctx, c.wait, retry.Transient, func() error {
		var err error
		if res, err = c.once(ctx, wireRequest{method: http.MethodGet, path: path, key: key, maxBody: maxBody}); err != nil {
			return err
		}
		if res.status >= 500 {
			return retry.StatusError(res.status)
		}
		return nil
	})
	if _, ok := errors.AsType[retry.StatusError](err); ok {
		return res, nil
	}
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			return res, err
		}
		return res, classifyTransport(ctx, err)
	}
	return res, nil
}

// sendOnce makes a request that is tried again only once, and only when it
// cannot have reached DeepInfra or DeepInfra answered 5xx.
func (c *Client) sendOnce(ctx context.Context, w wireRequest) (wireResponse, error) {
	for attempt := 0; ; attempt++ {
		res, err := c.once(ctx, w)
		switch {
		case err != nil:
			if _, final := errors.AsType[*Error](err); final {
				return res, err
			}
			if attempt >= 1 || !retryableConnError(ctx, err) {
				return res, classifyTransport(ctx, err)
			}
		case res.status >= 500 && attempt < 1:
		default:
			return res, nil
		}
		wait := c.wait
		if wait <= 0 {
			wait = retry.DefaultWait
		}
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= wait {
			if err != nil {
				return res, classifyTransport(ctx, err)
			}
			return res, nil
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return res, classifyTransport(ctx, ctx.Err())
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
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.hc.Do(req)
	if err != nil {
		return wireResponse{}, err
	}
	defer resp.Body.Close()
	res := wireResponse{status: resp.StatusCode, header: resp.Header}
	ok := resp.StatusCode/100 == 2
	if ok && w.maxBody == 0 {
		// Drained a little so the connection can be reused, none kept.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBody))
		return res, nil
	}
	limit := int64(maxErrorBody)
	if ok {
		limit = w.maxBody
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return res, classifyTransport(ctx, err)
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

// retryableConnError is true only when the request cannot have reached
// DeepInfra: a failed dial, or a temporary DNS failure. A reset after the
// connection was up may follow a generation that ran and was billed.
func retryableConnError(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, fetch.ErrNotAllowed) || errors.Is(err, fetch.ErrNotPublic) {
		return false
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return false
	}
	// The dialer wraps a resolver failure in its own error: the resolver's
	// verdict comes first.
	if de, ok := errors.AsType[*net.DNSError](err); ok {
		return de.IsTemporary && !de.IsNotFound
	}
	oe, ok := errors.AsType[*net.OpError](err)
	return ok && oe.Op == "dial"
}

// classifyTransport maps a failure that produced no API response. Anything
// it does not recognise is replaced by a fixed text.
func classifyTransport(ctx context.Context, err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		err = ue.Err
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
	if network || dial || cert || errors.Is(err, fetch.ErrNotAllowed) || errors.Is(err, fetch.ErrNotPublic) {
		return &Error{Reason: ReasonUpstream, Cause: err}
	}
	return &Error{Reason: ReasonUpstream, Cause: errors.New("unexpected response")}
}

func classify(res wireResponse) error {
	code, msg := errorText(res.body)
	e := &Error{Status: res.status, Code: safeIdent(code, false), RequestID: requestID(res)}
	switch res.status {
	case http.StatusUnauthorized, http.StatusForbidden:
		e.Reason = ReasonAuth
	case http.StatusPaymentRequired:
		e.Reason = ReasonQuota
	case http.StatusNotFound:
		e.Reason = ReasonConfig
	case http.StatusRequestEntityTooLarge:
		e.Reason = ReasonTooLarge
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		e.Reason = ReasonConfig
		if mentionsContextLength(code + " " + msg) {
			e.Reason = ReasonTooLarge
		}
	case http.StatusTooManyRequests:
		e.Reason = ReasonUpstream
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

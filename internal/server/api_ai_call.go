package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
)

// aiJob is one call to the endpoint, with the parts that differ between the
// features that make one.
type aiJob struct {
	// kind is the log line's kind, and picks the deadline.
	kind string
	// bucket is the rate bucket; empty is "ask".
	bucket string
	// who is the limiter key; a daemon job uses a fixed one such as
	// "system:report". user is the log line's user, "system" for a daemon job.
	who, user string
	// needs is a switch of the feature besides the assistant's own; nil for
	// none. It runs after the assistant is known to be on and set up.
	needs func(ai.Settings) *aiRefusal
	// plan builds the two messages from the same snapshot's mode, and the
	// hash of what goes out.
	plan   func(mode endpoint.Mode) (system, user, hash string, err error)
	schema json.RawMessage
	// previewHash is the hash the caller showed; empty when it showed none.
	// stale is the body of the 409 answer when it no longer matches.
	previewHash string
	stale       func() any
	// audit runs once, after every local check and before the call.
	audit func()
}

// aiStale is a preview hash that no longer matches. Body is what the job's
// stale returned; the caller writes it as the 409 answer.
type aiStale struct{ Body any }

func (*aiStale) Error() string { return "what would be sent has changed since the preview" }

// reasoned is a plan error that says why in a word, such as the report's
// outgoing guard.
type reasoned interface {
	error
	Reason() string
}

// aiReady is the assistant being on, with an endpoint, a model and a probed
// request format saved, which every call needs first; nil when it is.
func aiReady(s ai.Settings) *aiRefusal {
	switch {
	case !s.Enabled:
		return &aiRefusal{status: http.StatusConflict, code: "ai_off", msg: "the AI assistant is off"}
	case s.Endpoint == "" || s.Model == "" || s.Mode == "":
		return &aiRefusal{status: http.StatusConflict, code: "not_set_up", msg: "the AI assistant has no endpoint, model or tested request format saved"}
	}
	return nil
}

// aiCall runs job against one snapshot of the settings and returns the
// endpoint's reply and the log entry, which the caller finishes with its
// outcome and writes. A call that fails after the endpoint was reached, and a
// plan error that carries a reason, have their line written already; the
// refusals before that write none.
func (a *api) aiCall(ctx context.Context, job aiJob) (endpoint.ChatReply, *askLog, error) {
	var none endpoint.ChatReply
	deadline, ok := a.assistant.deadline(job.kind)
	if !ok {
		return none, nil, fmt.Errorf("the AI call kind %q has no deadline", job.kind)
	}
	if a.assistant.Store == nil {
		return none, nil, &unavailable{errors.New("the AI assistant is not available")}
	}
	s := a.assistant.Store.Get()
	if refusal := aiReady(s); refusal != nil {
		return none, nil, refusal
	}
	if job.needs != nil {
		if refusal := job.needs(s); refusal != nil {
			return none, nil, refusal
		}
	}
	release, err := a.limits.hold(job.who)
	if err != nil {
		return none, nil, err
	}
	defer release()
	system, user, hash, err := job.plan(s.Mode)
	if err != nil {
		return none, nil, a.planFailed(ctx, job, s, err)
	}
	if job.previewHash != "" && job.previewHash != hash {
		stale := &aiStale{}
		if job.stale != nil {
			stale.Body = job.stale()
		}
		return none, nil, stale
	}
	if err := a.limits.take(cmp.Or(job.bucket, "ask"), job.who); err != nil {
		return none, nil, err
	}
	if job.audit != nil {
		job.audit()
	}

	log := &askLog{kind: job.kind, user: job.user, host: s.Host(), model: s.Model, start: time.Now(), deadline: deadline}
	callCtx, cancel := a.aiCallContext(ctx, job.kind)
	defer cancel()
	reply, err := a.aiClient(s.Endpoint).Chat(callCtx, s.Key, endpoint.ChatRequest{
		Model: s.Model, System: system, User: user, Schema: job.schema, Mode: s.Mode,
	})
	if err != nil {
		refusal := log.fail(err)
		log.write(ctx, a.assistant.Log)
		return none, nil, refusal
	}
	log.in, log.out = reply.Usage.In, reply.Usage.Out
	return reply, log, nil
}

// planFailed is what a job's plan error answers. An error with a reason is a
// 502 refusal under that code, with the one log line a call that failed gets;
// any other error goes through as it is, so a plan that refuses a question
// says so in an error of its own.
func (a *api) planFailed(ctx context.Context, job aiJob, s ai.Settings, err error) error {
	why, ok := errors.AsType[reasoned](err)
	if !ok {
		return err
	}
	log := &askLog{kind: job.kind, user: job.user, host: s.Host(), model: s.Model, start: time.Now(), outcome: "failed", reason: why.Reason()}
	log.write(ctx, a.assistant.Log)
	return &aiRefusal{status: http.StatusBadGateway, code: why.Reason(), msg: why.Error(), model: s.Model}
}

var minuteWords = [...]string{"", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"}

// deadlineText is a deadline as the refusal that names it reads.
func deadlineText(d time.Duration) string {
	plural := func(n int, unit string) string {
		if n == 1 {
			return unit
		}
		return unit + "s"
	}
	switch {
	case d >= time.Minute && d%time.Minute == 0:
		n := int(d / time.Minute)
		word := strconv.Itoa(n)
		if n < len(minuteWords) {
			word = minuteWords[n]
		}
		return word + " " + plural(n, "minute")
	case d >= time.Second && d%time.Second == 0:
		n := int(d / time.Second)
		return strconv.Itoa(n) + " " + plural(n, "second")
	}
	return d.String()
}

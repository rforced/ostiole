package notify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/quotedprintable"
	"net/mail"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"ostiole/internal/model"
)

const closing = "Full report: Dashboard › Status report"

// fitted is a report text of about size bytes: lines of a section each, the
// closing line last.
func fitted(size int) string {
	var b strings.Builder
	for i := 0; b.Len()+len(closing)+80 < size; i++ {
		fmt.Fprintf(&b, "Uplink %d was down for 12 minutes and its default route was set aside\n", i)
	}
	b.WriteString(closing)
	return b.String()
}

// aReport is a report whose three texts are cut to their classes' budgets.
func aReport(title string) Event {
	return Event{
		Kind: KindReport, Level: LevelInfo, Title: title, Time: at,
		Fitted: map[string]string{ClassShort: fitted(1700), ClassMedium: fitted(3600), ClassLong: fitted(7800)},
		Detail: fitted(7800),
	}
}

func offConfig() *model.Config {
	cfg := config()
	cfg.Notifications.Enabled = false
	return cfg
}

func TestQueueReportSaysWhyItCouldNotQueue(t *testing.T) {
	t.Parallel()
	report := aReport("Daily report: all quiet")

	off := &Notifier{Config: offConfig}
	if err := off.QueueReport(report); !errors.Is(err, ErrOff) {
		t.Errorf("notifications off: err = %v, want ErrOff", err)
	}
	none := &Notifier{Config: func() *model.Config { return nil }}
	if err := none.QueueReport(report); !errors.Is(err, ErrOff) {
		t.Errorf("no configuration: err = %v, want ErrOff", err)
	}

	cfg := config()
	cfg.Notifications.Email.Enabled, cfg.Notifications.Webhook.Enabled = false, false
	bare := &Notifier{Config: func() *model.Config { return cfg }}
	if err := bare.QueueReport(report); !errors.Is(err, ErrNoTarget) {
		t.Errorf("no target on: err = %v, want ErrNoTarget", err)
	}
	if got := bare.Status().Waiting; got != 0 {
		t.Errorf("a refused report is waiting: %d", got)
	}

	full := &Notifier{Config: func() *model.Config { return config() }}
	for range queued + 50 {
		full.Notify(Event{Kind: "gateway-down", Title: "Gateway wan is down"})
	}
	if err := full.QueueReport(report); !errors.Is(err, ErrQueueFull) {
		t.Errorf("full queue: err = %v, want ErrQueueFull", err)
	}
	if got := full.Status().Waiting; got != queued {
		t.Errorf("waiting = %d, want the queue as it was (%d)", got, queued)
	}
	// Notify still drops the oldest without a word.
	full.Notify(Event{Kind: "gateway-down", Title: "one more"})
	if got := full.Status().Waiting; got != queued {
		t.Errorf("waiting after one more = %d", got)
	}

	ok := &Notifier{Config: func() *model.Config { return config() }}
	if err := ok.QueueReport(report); err != nil {
		t.Errorf("a report that could queue: %v", err)
	}
}

// The report has its own switch: a mute of its kind, which the validator
// accepts, does not hold it back.
func TestAReportIgnoresTheMuteList(t *testing.T) {
	t.Parallel()
	send := &fakeSender{}
	n, stop := notifier(t, config(KindReport, "waf"), send)
	defer stop()
	n.Notify(Event{Kind: KindReport, Title: "a notice that is muted"})
	if err := n.QueueReport(aReport("Daily report: all quiet")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(send.messages(TargetEmail)) == 1 })
	m := send.messages(TargetEmail)[0]
	if len(m.Events) != 1 || m.Events[0].Title != "Daily report: all quiet" || m.Events[0].Kind != KindReport {
		t.Errorf("message = %+v", m)
	}
}

// A quiet report is info, whatever level it came with: an ok notice reads
// as "Resolved: ".
func TestAReportIsInfoOrWarnNeverOK(t *testing.T) {
	t.Parallel()
	for level, want := range map[string]string{"": LevelInfo, LevelOK: LevelInfo, LevelInfo: LevelInfo, LevelWarn: LevelWarn} {
		n := &Notifier{Config: func() *model.Config { return config() }}
		e := aReport("Daily report: all quiet")
		e.Level = level
		if err := n.QueueReport(e); err != nil {
			t.Fatal(err)
		}
		n.mu.Lock()
		got := n.queue[0]
		n.mu.Unlock()
		if got.Level != want {
			t.Errorf("level %q queued as %q, want %q", level, got.Level, want)
		}
		if strings.HasPrefix(Message{Events: []Event{got}}.Subject(), "Resolved") || strings.Contains(got.Headline(), "Resolved") {
			t.Errorf("level %q reads as resolved: %q", level, got.Headline())
		}
	}
	n := &Notifier{Config: func() *model.Config { return config() }}
	e := aReport("Daily report: all quiet")
	e.Fitted, e.Detail = map[string]string{ClassLong: "the long text"}, ""
	if err := n.QueueReport(e); err != nil {
		t.Fatal(err)
	}
	if got := n.queue[0].Detail; got != "the long text" {
		t.Errorf("detail = %q, want the long text, which the JSON body carries", got)
	}
}

// batches runs the flushes one by one and says what each message held.
func batches(t *testing.T, n *Notifier, send *fakeSender) [][]string {
	t.Helper()
	var out [][]string
	for {
		more, _ := n.flush(context.Background())
		msgs := send.messages(TargetEmail)
		for _, m := range msgs[len(out):] {
			var titles []string
			for _, e := range m.Events {
				titles = append(titles, e.Title)
			}
			out = append(out, titles)
		}
		if !more {
			return out
		}
	}
}

func TestAReportTravelsAlone(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		queue []string
		want  [][]string
	}{
		"between notices":   {[]string{"a", "b", "R", "c"}, [][]string{{"a", "b"}, {"R"}, {"c"}}},
		"at the head":       {[]string{"R", "a", "b"}, [][]string{{"R"}, {"a", "b"}}},
		"at the end":        {[]string{"a", "R"}, [][]string{{"a"}, {"R"}}},
		"alone":             {[]string{"R"}, [][]string{{"R"}}},
		"two reports":       {[]string{"R", "S"}, [][]string{{"R"}, {"S"}}},
		"only notices":      {[]string{"a", "b", "c"}, [][]string{{"a", "b", "c"}}},
		"behind a full one": {append(slices.Repeat([]string{"n"}, perMessage), "R"), [][]string{slices.Repeat([]string{"n"}, perMessage), {"R"}}},
	} {
		send := &fakeSender{}
		n := &Notifier{Config: func() *model.Config { return config() }, Sender: send, Log: nopLog()}
		for _, title := range tc.queue {
			switch title {
			case "R", "S":
				if err := n.QueueReport(aReport(title)); err != nil {
					t.Fatal(err)
				}
			default:
				n.Notify(Event{Kind: "gateway-down", Title: title})
			}
		}
		if got := batches(t, n, send); !slices.EqualFunc(got, tc.want, slices.Equal[[]string]) {
			t.Errorf("%s: messages %v, want %v", name, got, tc.want)
		}
	}
}

// The hourly limit counts a report as one message.
func TestAReportCountsTowardsTheHourlyLimit(t *testing.T) {
	t.Parallel()
	send := &fakeSender{}
	n := &Notifier{Config: func() *model.Config { return config() }, Sender: send, Log: nopLog()}
	for range perHour {
		n.mu.Lock()
		n.sent = append(n.sent, time.Now())
		n.mu.Unlock()
	}
	if err := n.QueueReport(aReport("Daily report: all quiet")); err != nil {
		t.Fatal(err)
	}
	more, wait := n.flush(context.Background())
	if more || wait <= 0 || len(send.messages(TargetEmail)) != 0 {
		t.Errorf("flush = %v, %v; sent %d, want it held for the hour", more, wait, len(send.messages(TargetEmail)))
	}
}

// The page's list holds a copy with no detail and no fitted texts; the target
// is handed the whole event, and a retry gets it whole too.
func TestTheRecordHoldsACutCopyAndTheTargetTheWholeReport(t *testing.T) {
	t.Parallel()
	send := &fakeSender{fail: map[string]int{TargetEmail: 1}}
	n, stop := notifier(t, config(), send)
	defer stop()
	report := aReport("Daily report: all quiet")
	if err := n.QueueReport(report); err != nil {
		t.Fatal(err)
	}
	n.Notify(Event{Kind: "gateway-down", Title: "Gateway wan is down", Detail: strings.Repeat("x", 5000)})
	waitFor(t, func() bool { return len(n.Status().Recent) == 2 })

	var rec Record
	for _, r := range n.Status().Recent {
		if len(r.Events) == 1 && r.Events[0].Kind == KindReport {
			rec = r
		}
	}
	if len(rec.Events) != 1 {
		t.Fatalf("records = %+v", n.Status().Recent)
	}
	kept := rec.Events[0]
	if kept.Fitted != nil || kept.Detail != "" || kept.Title != report.Title || kept.Level != report.Level || kept.Time.IsZero() {
		t.Errorf("recorded report: %d bytes of detail, fitted %v, %q %q", len(kept.Detail), kept.Fitted, kept.Title, kept.Level)
	}
	if raw, _ := json.Marshal(rec); strings.Contains(string(raw), "Fitted") || strings.Contains(string(raw), "fitted") {
		t.Errorf("the record's JSON holds the fitted texts")
	}
	for _, target := range []string{TargetEmail, TargetWebhook} {
		got := send.messages(target)
		var m Message
		for _, c := range got {
			if len(c.Events) == 1 && c.Events[0].Kind == KindReport {
				m = c
			}
		}
		if len(m.Events) != 1 || m.Events[0].Detail != report.Detail ||
			m.Events[0].Fitted[ClassShort] != report.Fitted[ClassShort] || m.Events[0].Fitted[ClassLong] != report.Fitted[ClassLong] {
			t.Errorf("%s was not handed the whole report: %+v", target, m.Events)
		}
	}
	// What the caller passed is not the notifier's own copy.
	report.Fitted[ClassShort] = "changed"
	if send.messages(TargetEmail)[0].Events[0].Fitted[ClassShort] == "changed" {
		t.Error("the queued report shares the caller's map")
	}
	// A notice that is not a report is recorded as it always was.
	for _, r := range n.Status().Recent {
		if len(r.Events) == 1 && r.Events[0].Kind == "gateway-down" && len(r.Events[0].Detail) != 5000 {
			t.Errorf("a plain notice's record holds %d bytes of detail", len(r.Events[0].Detail))
		}
	}
}

func TestTextForIsTextForAnythingButOneReport(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("é", maxDetail)
	for name, m := range map[string]Message{
		"one notice":            {Router: "fw", Events: []Event{{Title: "Gateway wan is down", Detail: long, Time: at, Level: LevelWarn}}},
		"two notices":           {Router: "fw", Dropped: 2, Events: []Event{{Title: "a", Time: at}, {Title: "b", Time: at}}},
		"a report and a notice": {Router: "fw", Events: []Event{aReport("Daily report: all quiet"), {Title: "b", Time: at}}},
		"no events":             {Router: "fw"},
	} {
		for _, class := range []string{ClassShort, ClassMedium, ClassLong, "unknown"} {
			if got, want := m.TextFor(class), m.Text(); got != want {
				t.Errorf("%s, %s: TextFor = %q, want Text %q", name, class, got, want)
			}
		}
	}
	// Text's clip is as it was.
	m := Message{Router: "fw", Events: []Event{{Title: "t", Detail: long, Time: at}}}
	if detail := strings.Split(m.TextFor(ClassLong), "\n")[1]; len(detail) > maxDetail+len("…") || !strings.HasSuffix(detail, "…") {
		t.Errorf("the clip of one notice's detail is %d bytes", len(detail))
	}
}

func TestTextForAReportIsItsFittedTextWhole(t *testing.T) {
	t.Parallel()
	e := aReport("Daily report: 2 things need attention")
	m := Message{Router: "fw", Events: []Event{e}}
	for _, class := range []string{ClassShort, ClassMedium, ClassLong} {
		if got := m.TextFor(class); got != e.Fitted[class] {
			t.Errorf("%s: %d bytes, want the fitted text of %d bytes as it is", class, len(got), len(e.Fitted[class]))
		}
	}
	m.Dropped = 3
	got := m.TextFor(ClassShort)
	if want := e.Fitted[ClassShort] + "\n\nToo many notices came at once: 3 before these were dropped."; got != want {
		t.Errorf("with a dropped line: %q", got[len(got)-120:])
	}
	if strings.Contains(got, "2026-09-24") || strings.HasPrefix(got, e.Title) {
		t.Error("TextFor added the headline or the time line to a report")
	}
	// A class the report carries no text for reads as Text, which is clipped.
	bare := Message{Router: "fw", Events: []Event{{Kind: KindReport, Title: "t", Detail: strings.Repeat("y", 4000), Time: at}}}
	if got := bare.TextFor(ClassLong); got != bare.Text() || len(got) > maxDetail+200 {
		t.Errorf("a report with no fitted text reads as %d bytes", len(got))
	}
}

// Every target's whole body stays within its limit with the longest subject
// and a dropped line, the closing line last, and Discord's clip never cuts.
func TestEachTargetTakesAReportWithinItsLimit(t *testing.T) {
	t.Parallel()
	title := "Daily report: " + strings.Repeat("a", 114)
	e := aReport(title)
	m := Message{Router: strings.Repeat("r", 20), Dropped: 12, Location: time.UTC, Events: []Event{e}}
	if n := len(m.Subject()); n > 150 {
		t.Fatalf("the test subject is %d bytes", n)
	}
	dropped := "\n\nToo many notices came at once: 12 before these were dropped."
	for class, limit := range map[string]int{ClassShort: 1700, ClassMedium: 3600, ClassLong: 7800} {
		if n := len(e.Fitted[class]); n > limit || n < limit-200 {
			t.Fatalf("the %s text is %d bytes, want just under %d", class, n, limit)
		}
	}

	for _, format := range []string{model.WebhookJSON, model.WebhookSlack, model.WebhookDiscord, model.WebhookNtfy} {
		h, srv, d := receiver(t, 0)
		w := model.NotifyWebhook{Enabled: true, URL: srv.URL + "/hook", Format: format}
		if err := d.Send(context.Background(), TargetWebhook, model.Notifications{Webhook: w}, m); err != nil {
			t.Fatal(err)
		}
		got, bodies := h.seen()
		body := bodies[0]
		switch format {
		case model.WebhookJSON:
			var p payload
			if err := json.Unmarshal([]byte(body), &p); err != nil || len(p.Events) != 1 || p.Events[0].Detail != e.Fitted[ClassLong] {
				t.Errorf("json: %v, detail %d bytes", err, len(p.Events[0].Detail))
			}
			if strings.Contains(body, "Fitted") || strings.Contains(body, "fitted") || strings.Count(body, closing) != 1 {
				t.Error("json: the body carries the fitted texts, or the closing line twice")
			}
		case model.WebhookSlack:
			var p map[string]string
			if err := json.Unmarshal([]byte(body), &p); err != nil {
				t.Fatal(err)
			}
			want := slackEscape.Replace(m.Subject() + "\n\n" + e.Fitted[ClassLong] + dropped)
			if p["text"] != want || !strings.HasSuffix(p["text"], dropped) || !strings.Contains(p["text"], closing+dropped) {
				t.Errorf("slack: %d bytes, whole text %t", len(p["text"]), p["text"] == want)
			}
		case model.WebhookDiscord:
			var p struct {
				Content string `json:"content"`
			}
			if err := json.Unmarshal([]byte(body), &p); err != nil {
				t.Fatal(err)
			}
			want := "**" + m.Subject() + "**\n" + e.Fitted[ClassShort] + dropped
			if p.Content != want {
				t.Errorf("discord: content is %d bytes and was cut or changed (want %d)", len(p.Content), len(want))
			}
			if n := utf8.RuneCountInString(p.Content); n > discordLimit-10 || !strings.Contains(p.Content, closing+dropped) {
				t.Errorf("discord: %d characters, closing line kept %t", n, strings.Contains(p.Content, closing))
			}
		case model.WebhookNtfy:
			if body != e.Fitted[ClassMedium]+dropped {
				t.Errorf("ntfy: body is %d bytes and was cut or changed", len(body))
			}
			if len(body) > 4096 || got[0].Header.Get("Title") != m.Subject() {
				t.Errorf("ntfy: %d bytes, title %q", len(body), got[0].Header.Get("Title"))
			}
		}
	}

	srv, pool := newSMTP(t, false, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := Delivery{TLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	email := model.NotifyEmail{Enabled: true, Server: srv.addr, From: "Router <router@example.net>", To: []string{"a@example.net"}}
	if err := d.Send(ctx, TargetEmail, model.Notifications{Email: email}, m); err != nil {
		t.Fatal(err)
	}
	msg, err := mail.ReadMessage(strings.NewReader(srv.mails()[0].data))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
	body := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if want := e.Fitted[ClassLong] + dropped + "\n"; body != want {
		t.Errorf("mail body is %d bytes and was cut or changed (want %d)", len(body), len(want))
	}
}

func nopLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// A router's name can run to many labels. The subject clips it, so a report's
// subject stays within 150 bytes and Discord's clip never reaches the closing
// line.
func TestALongRouterNameKeepsADiscordReportWhole(t *testing.T) {
	t.Parallel()
	name := strings.TrimSuffix(strings.Repeat("a-long-label.", 20), ".")
	e := aReport("Daily report: 100 things need attention")
	m := Message{Router: name, Dropped: 12, Location: time.UTC, Events: []Event{e}}
	if n := len(m.Subject()); n > 150 {
		t.Fatalf("the subject is %d bytes", n)
	}
	if !strings.HasPrefix(m.Subject(), name[:maxRouterName]+"…: Daily report: 100") {
		t.Errorf("subject = %q", m.Subject())
	}

	h, srv, d := receiver(t, 0)
	w := model.NotifyWebhook{Enabled: true, URL: srv.URL + "/hook", Format: model.WebhookDiscord}
	if err := d.Send(context.Background(), TargetWebhook, model.Notifications{Webhook: w}, m); err != nil {
		t.Fatal(err)
	}
	_, bodies := h.seen()
	var p struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &p); err != nil {
		t.Fatal(err)
	}
	dropped := "\n\nToo many notices came at once: 12 before these were dropped."
	if want := "**" + m.Subject() + "**\n" + e.Fitted[ClassShort] + dropped; p.Content != want {
		t.Errorf("content is %d bytes and was cut or changed (want %d)", len(p.Content), len(want))
	}
	if !strings.Contains(p.Content, closing+dropped) {
		t.Error("the closing line is gone")
	}

	// A short name and several notices read as before.
	two := Message{Router: "fw", Events: []Event{{Title: "a"}, {Title: "b"}}}
	if two.Subject() != "fw: 2 notices" {
		t.Errorf("subject = %q", two.Subject())
	}
	long := Message{Router: name, Events: []Event{{Title: "a"}, {Title: "b"}}}
	if n := len(long.Subject()); n > maxRouterName+len("…")+len(": 2 notices") {
		t.Errorf("a long name in a batch's subject is %d bytes", n)
	}
}

// A Clear takes the report notices still waiting and leaves the others.
func TestDropReportsTakesTheWaitingReports(t *testing.T) {
	t.Parallel()
	n := &Notifier{Config: func() *model.Config { return config() }}
	n.Notify(Event{Kind: "gateway-down", Title: "Gateway wan is down"})
	if err := n.QueueReport(aReport("Daily report: all quiet")); err != nil {
		t.Fatal(err)
	}
	n.Notify(Event{Kind: "gateway-up", Title: "Gateway wan is up"})
	n.DropReports()
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.queue) != 2 || slices.ContainsFunc(n.queue, isReport) {
		t.Errorf("queue = %+v", n.queue)
	}
}

// A report taken from the queue and waiting to try again stops waiting at
// once when DropReports runs: it is not tried again, it leaves no entry in the
// history, a failure its target already had stays, and the notifier is free
// for the next notice.
func TestDropReportsEndsTheWaitAtOnce(t *testing.T) {
	t.Parallel()
	var tried atomic.Int32
	send := &fakeSender{
		fail:    map[string]int{TargetEmail: 10, TargetWebhook: 10},
		sending: func(string) { tried.Add(1) },
	}
	cfg := config()
	n := &Notifier{
		Config:  func() *model.Config { return cfg },
		Log:     slog.New(slog.DiscardHandler),
		Sender:  send,
		Gather:  time.Millisecond,
		Retries: []time.Duration{time.Hour, time.Hour},
	}
	n.init()
	n.mu.Lock()
	n.failing[TargetEmail] = failure{settings: targetKey(cfg.Notifications, TargetEmail), err: "535 bad credentials"}
	n.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		n.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	if err := n.QueueReport(aReport("Daily report: all quiet")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return tried.Load() == 2 })
	if n.Status().Waiting != 1 {
		t.Fatalf("waiting = %d while the report waits to try again", n.Status().Waiting)
	}
	n.DropReports()
	waitFor(t, func() bool { return n.Status().Waiting == 0 })
	if got := tried.Load(); got != 2 {
		t.Errorf("%d attempts, want the two before the drop", got)
	}
	if recent := n.Status().Recent; len(recent) != 0 {
		t.Errorf("a dropped report is in the history: %+v", recent)
	}
	if got := n.Failing(cfg.Notifications); len(got) != 1 || got[TargetEmail] != "535 bad credentials" {
		t.Errorf("failing = %v, want the email failure it had and none new", got)
	}

	send.mu.Lock()
	send.fail = nil
	send.mu.Unlock()
	n.Notify(Event{Kind: "gateway-down", Title: "Gateway wan is down"})
	waitFor(t, func() bool { return len(send.messages(TargetEmail)) == 1 })
	if m := send.messages(TargetEmail)[0]; len(m.Events) != 1 || m.Events[0].Kind != "gateway-down" {
		t.Errorf("message = %+v", m)
	}
	if recent := n.Status().Recent; len(recent) != 1 || recent[0].Events[0].Kind != "gateway-down" {
		t.Errorf("history = %+v", recent)
	}
}

// A drop before a report is taken from the queue, and one after it has gone,
// touch no other report.
func TestDropReportsLeavesALaterReport(t *testing.T) {
	t.Parallel()
	send := &fakeSender{}
	n, stop := notifier(t, config(), send)
	defer stop()
	if err := n.QueueReport(aReport("Daily report: first")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(send.messages(TargetEmail)) == 1 })
	n.DropReports()
	if err := n.QueueReport(aReport("Daily report: second")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(send.messages(TargetEmail)) == 2 && len(n.Status().Recent) == 2 })
}

package notify

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// maxDetail is how much of one notice's detail a message carries. An error
// passed on from a daemon can run to pages.
const maxDetail = 1000

// Headline is how a notice reads on its own line.
func (e Event) Headline() string {
	if e.Level == LevelOK {
		return "Resolved: " + e.Title
	}
	return e.Title
}

// maxRouterName is how much of the router's name a subject carries. A
// hostname may have many labels, and a report's subject has to leave a
// target's limit room for its text.
const maxRouterName = 100

// Subject is the one line a message is known by: the router, and the
// notice or how many there are.
func (m Message) Subject() string {
	router := clip(oneLine(m.Router), maxRouterName)
	if len(m.Events) == 1 {
		return oneLine(router + ": " + m.Events[0].Headline())
	}
	return fmt.Sprintf("%s: %d notices", router, len(m.Events))
}

// Text is the message as plain text: each notice's headline, what it said
// and when, and how many before them were dropped.
func (m Message) Text() string {
	loc := m.Location
	if loc == nil {
		loc = time.UTC
	}
	var b strings.Builder
	for i, e := range m.Events {
		if i > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(oneLine(e.Headline()))
		if e.Detail != "" {
			b.WriteString("\n" + clip(e.Detail, maxDetail))
		}
		b.WriteString("\n" + e.Time.In(loc).Format("2006-01-02 15:04 MST"))
	}
	b.WriteString(m.droppedLine())
	return b.String()
}

// droppedLine is the paragraph that says notices were lost, with its
// leading blank line, or nothing.
func (m Message) droppedLine() string {
	switch {
	case m.Dropped == 1:
		return "\n\nToo many notices came at once: one before these was dropped."
	case m.Dropped > 1:
		return fmt.Sprintf("\n\nToo many notices came at once: %d before these were dropped.", m.Dropped)
	}
	return ""
}

// TextFor is Text for a target of the given class. A message that is one
// report reads as that report's text cut for the class, whole and with the
// dropped line after it: the subject and the report's own header carry the
// headline and the time, and the clip of Text does not apply, since the
// text was cut to the target's limit already. Any other message reads as
// Text, which is also what a report that carries no text for the class
// falls back to.
func (m Message) TextFor(class string) string {
	if len(m.Events) == 1 && m.Events[0].Kind == KindReport {
		if text := m.Events[0].Fitted[class]; text != "" {
			return text + m.droppedLine()
		}
	}
	return m.Text()
}

// level is the worst level among the notices.
func (m Message) level() string {
	worst := LevelOK
	for _, e := range m.Events {
		switch e.Level {
		case LevelWarn:
			return LevelWarn
		case LevelInfo:
			worst = LevelInfo
		}
	}
	return worst
}

// oneLine keeps a title to one line, whatever went into it.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// clip cuts s to at most n bytes on a character boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

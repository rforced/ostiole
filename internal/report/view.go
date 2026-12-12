package report

import (
	"strconv"
	"strings"
)

// The byte budgets of the fitted texts of a notice, by the class of the target
// that sends them.
const (
	budgetShort  = 1700
	budgetMedium = 3600
	budgetLong   = 7800
	// maxLine is the longest line a notice carries.
	maxLine = 400
)

// View is a report rendered for one audience as lines of text, before it is
// cut to a budget.
type View struct {
	// Title is the code's title, which a notice carries beside its text.
	Title     string
	Header    string
	Attention []string
	// AI is the lines of the model's block, without its heading; empty when
	// there is no summary or nothing of it is left for a notice.
	AI       []string
	Sections []ViewSection
	// Quiet names the sections with nothing to say.
	Quiet   string
	Closing string
}

// ViewSection is one section's lines under its title.
type ViewSection struct {
	Title string
	Lines []string
}

const (
	closingLine = "Full report: Dashboard › Status report"
	aiHeading   = "AI summary (written by the model)"
)

// Notice renders the report the way email and webhooks get it: numbers and
// config names, personal names as counts or nouns, no detail text, and the
// model's words as it wrote them.
func (r *Report) Notice() View {
	c := rctx{view: vNotice, to: r.To}
	v := View{Title: r.Title}
	loc := r.To.Location()
	v.Header = r.From.In(loc).Format("2006-01-02 15:04") + " to " + r.To.In(loc).Format("2006-01-02 15:04") + " (" + r.Window + ")"
	byID := map[string]Item{}
	for _, s := range r.Sections {
		for _, it := range s.Items {
			byID[it.ID] = it
		}
	}
	line := func(it Item) (string, bool) {
		t, ok := it.t.text(c, it.args)
		if !ok || t == "" {
			return "", false
		}
		return clipBytes(t, maxLine), true
	}
	for _, id := range r.Attention {
		it, known := byID[id]
		if !known {
			continue
		}
		if t, ok := line(it); ok {
			v.Attention = append(v.Attention, "- "+t)
		}
	}
	if s := r.Summary; s != nil && s.State == SummaryOK {
		if s.Headline != "" {
			v.AI = append(v.AI, clipBytes(s.Headline, maxLine))
		}
		if s.Text != "" {
			v.AI = append(v.AI, clipBytes(s.Text, 2*maxLine))
		}
		for _, p := range s.Picks {
			it, ok := byID[p.Item]
			if !ok || p.Why == "" {
				continue
			}
			if t, ok := line(it); ok {
				v.AI = append(v.AI, "- "+t+": "+clipBytes(p.Why, maxLine))
			}
		}
	}
	var quiet []string
	for _, s := range r.Sections {
		var lines []string
		for _, it := range append(append([]Item{}, s.extra...), s.Items...) {
			if t, ok := line(it); ok {
				lines = append(lines, "- "+t)
			}
		}
		if s.moreNotice > 0 {
			lines = append(lines, "- and "+strconv.Itoa(s.moreNotice)+" more")
		}
		if s.Level == LevelOK || len(lines) == 0 {
			quiet = append(quiet, s.Title)
			continue
		}
		v.Sections = append(v.Sections, ViewSection{Title: s.Title, Lines: lines})
	}
	if len(quiet) > 0 {
		v.Quiet = "Nothing to report: " + strings.Join(quiet, ", ")
	}
	v.Closing = closingLine
	if r.address != "" {
		v.Closing += " " + r.address
	}
	return v
}

// Text is the whole view, not cut to any budget.
func (v View) Text() string { return v.cut(0) }

type vline struct {
	text string
	// kind is 'h' for a heading, 'b' for a blank line and 'c' for content.
	kind byte
}

func (v View) lines() []vline {
	var body []vline
	add := func(head string, ls ...string) {
		if len(ls) == 0 {
			return
		}
		if len(body) > 0 {
			body = append(body, vline{"", 'b'})
		}
		if head != "" {
			body = append(body, vline{head, 'h'})
		}
		for _, l := range ls {
			body = append(body, vline{l, 'c'})
		}
	}
	if v.Header != "" {
		body = append(body, vline{v.Header, 'c'})
	}
	add("Needs attention", v.Attention...)
	add(aiHeading, v.AI...)
	for _, s := range v.Sections {
		add(s.Title, s.Lines...)
	}
	return body
}

// cut renders the view without the last n content lines of its body: the
// sections' last, then the model's block, then the attention list, then the
// header. Headings and blank lines left with nothing under them go too. The
// quiet line and the closing line stay. When lines went, a line before them
// says how many.
func (v View) cut(n int) string {
	body := v.lines()
	content := 0
	for _, l := range body {
		if l.kind == 'c' {
			content++
		}
	}
	n = min(n, content)
	for left := n; left > 0; left-- {
		for body[len(body)-1].kind != 'c' {
			body = body[:len(body)-1]
		}
		body = body[:len(body)-1]
	}
	for len(body) > 0 && body[len(body)-1].kind != 'c' {
		body = body[:len(body)-1]
	}
	var out []string
	for _, l := range body {
		out = append(out, l.text)
	}
	if n > 0 {
		if len(out) > 0 {
			out = append(out, "")
		}
		out = append(out, "Cut to fit: "+strconv.Itoa(n)+" lines are left out.")
	}
	if len(out) > 0 {
		out = append(out, "")
	}
	if v.Quiet != "" {
		out = append(out, v.Quiet)
	}
	out = append(out, v.Closing)
	return strings.Join(out, "\n")
}

// Fit renders a notice view three times, to the budgets of the short, medium
// and long classes of target. Each is cut at a line end, the last section
// first, and always ends with the closing line.
func Fit(v View) map[string]string {
	return map[string]string{
		"short":  v.fit(budgetShort),
		"medium": v.fit(budgetMedium),
		"long":   v.fit(budgetLong),
	}
}

func (v View) fit(budget int) string {
	for n := 0; ; n++ {
		t := v.cut(n)
		if len(t) <= budget || t == v.cut(n+1) {
			return t
		}
	}
}

// proseBoundary are the characters a name in the model's prose may touch.
func proseBoundary(c byte) bool {
	return c == ' ' || c == ',' || c == ';' || c == ':' || c == '(' || c == ')' || c == '\'' || c == '-' || c == '.'
}

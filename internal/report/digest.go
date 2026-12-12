package report

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// maxDigest is the most characters the digest holds. Over it, lines below warn
// are dropped; a warn line never is. A variable so a test can lower it.
var maxDigest = 6000

// Digest is the user message of a summary request.
type Digest struct {
	Text string
}

// Hash is the SHA-256 of the two messages a request sends, in hex.
func Hash(system, user string) string {
	h := sha256.New()
	h.Write([]byte(system))
	h.Write([]byte{0})
	h.Write([]byte(user))
	return hex.EncodeToString(h.Sum(nil))
}

// Digest builds, once, the text a summary request sends and keeps the names it
// holds; later calls return the same.
func (r *Report) Digest() Digest {
	st := r.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.built {
		st.built = true
		st.text, st.labels, st.ids = r.buildDigest()
	}
	return Digest{Text: st.text}
}

type dline struct {
	text  string
	level Level
	names []labelKind
}

func (r *Report) buildDigest() (string, []labelKind, map[string]bool) {
	type dsec struct {
		id    string
		lines []dline
		ids   []string
		more  int
	}
	var secs []dsec
	for _, sec := range r.Sections {
		ds := dsec{id: sec.ID, more: sec.moreDigest}
		for _, it := range append(append([]Item{}, sec.Items...), sec.extra...) {
			// A reference to another section's warning is not sent: the model
			// sees and picks the section's own line.
			if it.ref {
				continue
			}
			var names []labelKind
			c := rctx{view: vDigest, to: r.To, seen: func(n nameArg) {
				names = append(names, labelKind{n.label, n.kind})
			}}
			text, ok := it.t.text(c, it.args)
			if !ok {
				continue
			}
			ds.lines = append(ds.lines, dline{text: "[" + it.ID + " " + string(it.Level) + "] " + text, level: it.Level, names: names})
			ds.ids = append(ds.ids, it.ID)
		}
		secs = append(secs, ds)
	}
	// moreLine is the room a section's "N more items left out" line takes.
	const moreLine = 40
	total := len("window: "+r.Window) + 1
	for _, ds := range secs {
		for _, l := range ds.lines {
			total += len(l.text) + 1
		}
		if ds.more > 0 {
			total += moreLine
		}
	}
	for total > maxDigest {
		dropped := false
		for i := range secs {
			if total <= maxDigest {
				break
			}
			ds := &secs[i]
			j := len(ds.lines) - 1
			for j >= 0 && ds.lines[j].level == LevelWarn {
				j--
			}
			if j < 0 {
				continue
			}
			total -= len(ds.lines[j].text) + 1
			if ds.more == 0 {
				total += moreLine
			}
			ds.lines = append(ds.lines[:j], ds.lines[j+1:]...)
			ds.ids = append(ds.ids[:j], ds.ids[j+1:]...)
			ds.more++
			dropped = true
		}
		if !dropped {
			break
		}
	}
	var b strings.Builder
	b.WriteString("window: " + r.Window + "\n")
	var labels []labelKind
	have := map[labelKind]bool{}
	ids := map[string]bool{}
	c := rctx{view: vDigest, to: r.To}
	for _, ds := range secs {
		for i, l := range ds.lines {
			b.WriteString(l.text + "\n")
			for _, n := range l.names {
				if !have[n] {
					have[n] = true
					labels = append(labels, n)
				}
			}
			ids[ds.ids[i]] = true
		}
		if ds.more > 0 {
			text, _ := mustTmpl("more").text(c, []arg{num(ds.more)})
			b.WriteString(ds.id + ": " + text + "\n")
		}
	}
	return b.String(), labels, ids
}

// Error is a refusal that names a reason and no text of what was refused.
type Error struct {
	Code string
}

func (e *Error) Error() string { return "report: " + e.Code }

// Reason is the code the server logs and returns.
func (e *Error) Reason() string { return e.Code }

// The reasons the package gives.
const (
	// ReasonBadReply is a reply with nothing valid in it.
	ReasonBadReply = "bad_reply"
	// ReasonTruncated is a reply that ends before its JSON does.
	ReasonTruncated = "truncated_reply"
	// ReasonRefused is a reply the endpoint's filter ended.
	ReasonRefused = "refused"
)

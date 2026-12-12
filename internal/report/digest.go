package report

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"ostiole/internal/ai/pseudo"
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

// Digest builds, once, the text a summary request sends and the table of
// stand-ins it uses; later calls return the same. It fails with an *Error of
// reason "guard" when the text holds anything the structural guard refuses.
// pm may be nil, which leaves every name to the report's own stand-ins.
func (r *Report) Digest(pm *pseudo.Map) (Digest, error) {
	st := r.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.built {
		st.built = true
		st.text, st.table, st.ids = r.buildDigest(pm)
		if err := checkDigest(st.text, st.table); err != nil {
			st.err = err
		}
	}
	if st.err != nil {
		return Digest{}, st.err
	}
	return Digest{Text: st.text}, nil
}

type standins struct {
	pm      *pseudo.Map
	entries map[string]entry
	// owners says which name each stand-in was first given to.
	owners map[string]string
	local  map[string]string
	count  map[string]int
}

// token is the stand-in of a name. The map's own comes first; a miss takes a
// report-local one of the kind's prefix. There is no clear fallback. A
// stand-in the map already gave to another name is a miss too, so a
// substitution never writes one name where another stood.
func (s *standins) token(n nameArg) (string, entry) {
	info := nameInfos[n.kind]
	who := info.prefix + "\x00" + n.label + "\x00" + n.mac + "\x00" + n.duid
	var tok string
	var hit bool
	switch {
	case n.kind == nDevice:
		tok, hit = s.pm.HostStandin(n.mac, n.duid, n.addrs...)
	case info.pseudo != 0:
		tok, hit = s.pm.Standin(info.pseudo, n.raw)
	}
	if owner, seen := s.owners[tok]; hit && seen && owner != who {
		hit = false
	}
	if !hit {
		if tok = s.local[who]; tok == "" {
			s.count[info.prefix]++
			tok = info.prefix + "_" + strconv.Itoa(s.count[info.prefix])
			s.local[who] = tok
		}
	}
	if _, seen := s.entries[tok]; !seen {
		s.entries[tok] = entry{class: n.class, full: n.label, notice: n.notice()}
		s.owners[tok] = who
	}
	return tok, s.entries[tok]
}

type dline struct {
	text  string
	level Level
	toks  []string
}

func (r *Report) buildDigest(pm *pseudo.Map) (string, map[string]entry, map[string]bool) {
	sd := &standins{pm: pm, entries: map[string]entry{}, owners: map[string]string{}, local: map[string]string{}, count: map[string]int{}}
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
			var toks []string
			c := rctx{view: vDigest, to: r.To, stand: func(n nameArg) string {
				tok, _ := sd.token(n)
				toks = append(toks, tok)
				return tok
			}}
			text, ok := it.t.text(c, it.args)
			if !ok {
				continue
			}
			ds.lines = append(ds.lines, dline{text: "[" + it.ID + " " + string(it.Level) + "] " + text, level: it.Level, toks: toks})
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
	table := map[string]entry{}
	ids := map[string]bool{}
	c := rctx{view: vDigest, to: r.To}
	for _, ds := range secs {
		for i, l := range ds.lines {
			b.WriteString(l.text + "\n")
			for _, t := range l.toks {
				table[t] = sd.entries[t]
			}
			ids[ds.ids[i]] = true
		}
		if ds.more > 0 {
			text, _ := mustTmpl("more").text(c, []arg{num(ds.more)})
			b.WriteString(ds.id + ": " + text + "\n")
		}
	}
	return b.String(), table, ids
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
	// ReasonGuard is a digest the outgoing guard refused.
	ReasonGuard = "guard"
	// ReasonBadReply is a reply with nothing valid in it.
	ReasonBadReply = "bad_reply"
	// ReasonTruncated is a reply that ends before its JSON does.
	ReasonTruncated = "truncated_reply"
	// ReasonRefused is a reply the endpoint's filter ended.
	ReasonRefused = "refused"
)

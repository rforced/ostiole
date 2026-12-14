package report

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// A template is one line's wording in three views. Slots in the text:
//
//	{N}          the Nth argument
//	{N#one|many} the argument and a noun that agrees with it: "3 times"
//	{N?text}     text, itself a template, when the argument is set
//	{N!text}     text when it is not
//
// An empty notice or digest text means the full text; "-" leaves the item out
// of that view.
type tmplSrc struct {
	id     string
	args   []argKind
	full   string
	notice string
	digest string
}

type tmpl struct {
	id     string
	args   []argKind
	full   []seg
	notice []seg
	digest []seg
	// inFull, inNotice and inDigest say which views show it.
	inFull, inNotice, inDigest bool
}

type segOp uint8

const (
	opLit segOp = iota
	opVal
	opNoun
	opIf
	opNot
)

type seg struct {
	op   segOp
	lit  string
	slot int
	one  string
	many string
	body []seg
}

func parseSegs(s string) ([]seg, error) {
	var out []seg
	lit := strings.Builder{}
	flush := func() {
		if lit.Len() > 0 {
			out = append(out, seg{op: opLit, lit: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '{' {
			lit.WriteByte(c)
			continue
		}
		depth, j := 1, i+1
		for ; j < len(s) && depth > 0; j++ {
			switch s[j] {
			case '{':
				depth++
			case '}':
				depth--
			}
		}
		if depth != 0 {
			return nil, fmt.Errorf("unclosed { in %q", s)
		}
		inner := s[i+1 : j-1]
		k := 0
		for k < len(inner) && inner[k] >= '0' && inner[k] <= '9' {
			k++
		}
		if k == 0 {
			return nil, fmt.Errorf("slot without a number in %q", s)
		}
		n, _ := strconv.Atoi(inner[:k])
		flush()
		rest := inner[k:]
		switch {
		case rest == "":
			out = append(out, seg{op: opVal, slot: n})
		case rest[0] == '#':
			one, many, ok := strings.Cut(rest[1:], "|")
			if !ok {
				return nil, fmt.Errorf("noun without a plural in %q", s)
			}
			out = append(out, seg{op: opNoun, slot: n, one: one, many: many})
		case rest[0] == '?' || rest[0] == '!':
			body, err := parseSegs(rest[1:])
			if err != nil {
				return nil, err
			}
			op := opIf
			if rest[0] == '!' {
				op = opNot
			}
			out = append(out, seg{op: op, slot: n, body: body})
		default:
			return nil, fmt.Errorf("bad slot %q in %q", inner, s)
		}
		i = j - 1
	}
	flush()
	return out, nil
}

func mustSegs(id, s string) []seg {
	segs, err := parseSegs(s)
	if err != nil {
		panic("report template " + id + ": " + err.Error())
	}
	return segs
}

func compile(src []tmplSrc) map[string]*tmpl {
	out := make(map[string]*tmpl, len(src))
	for _, s := range src {
		t := &tmpl{id: s.id, args: s.args, inFull: s.full != "-", inNotice: s.notice != "-", inDigest: s.digest != "-"}
		if t.inFull {
			t.full = mustSegs(s.id, s.full)
		}
		t.notice, t.digest = t.full, t.full
		if s.notice != "" && s.notice != "-" {
			t.notice = mustSegs(s.id, s.notice)
		}
		if s.digest != "" && s.digest != "-" {
			t.digest = mustSegs(s.id, s.digest)
		}
		for _, sg := range [][]seg{t.full, t.notice, t.digest} {
			if err := checkSlots(sg, s.args); err != nil {
				panic("report template " + s.id + ": " + err.Error())
			}
		}
		if _, dup := out[s.id]; dup {
			panic("report template " + s.id + " is listed twice")
		}
		out[s.id] = t
	}
	return out
}

func checkSlots(segs []seg, args []argKind) error {
	for _, sg := range segs {
		switch sg.op {
		case opLit:
			continue
		case opNoun:
			if sg.slot >= len(args) || args[sg.slot] != aNum {
				return fmt.Errorf("slot %d takes a noun but is not a number", sg.slot)
			}
		case opVal, opIf, opNot:
			if sg.slot >= len(args) {
				return fmt.Errorf("slot %d has no argument", sg.slot)
			}
		}
		if err := checkSlots(sg.body, args); err != nil {
			return err
		}
	}
	return nil
}

type view uint8

const (
	vFull view = iota
	vNotice
	vDigest
)

// rctx is what a render needs besides the arguments.
type rctx struct {
	view view
	to   time.Time
	// seen is told of each name a digest line shows.
	seen func(nameArg)
}

func (c rctx) value(a arg) string {
	switch a.kind {
	case aNum:
		return strconv.FormatInt(a.n, 10)
	case aDur:
		return fmtDur(time.Duration(a.n))
	case aClock:
		return fmtClock(a.t, c.to)
	case aWord:
		return a.s
	case aBytes:
		return fmtBytes(a.n)
	case aRatio:
		return fmtRatio(a.f)
	case aFlag:
		return ""
	case aTitle:
		if c.view == vDigest {
			return ""
		}
		return a.s
	case aName:
		switch c.view {
		case vDigest:
			if c.seen != nil {
				c.seen(a.name)
			}
		case vNotice:
			return a.name.notice()
		}
		return a.name.label
	}
	return ""
}

func (c rctx) render(segs []seg, args []arg, b *strings.Builder) {
	for _, sg := range segs {
		switch sg.op {
		case opLit:
			b.WriteString(sg.lit)
		case opVal:
			b.WriteString(c.value(args[sg.slot]))
		case opNoun:
			a := args[sg.slot]
			noun := sg.many
			if a.n == 1 {
				noun = sg.one
			}
			b.WriteString(c.value(a) + " " + noun)
		case opIf:
			if args[sg.slot].set() {
				c.render(sg.body, args, b)
			}
		case opNot:
			if !args[sg.slot].set() {
				c.render(sg.body, args, b)
			}
		}
	}
}

// text renders the template for a view; ok is false when the view leaves the
// item out.
func (t *tmpl) text(c rctx, args []arg) (string, bool) {
	var segs []seg
	switch c.view {
	case vFull:
		if !t.inFull {
			return "", false
		}
		segs = t.full
	case vNotice:
		if !t.inNotice {
			return "", false
		}
		segs = t.notice
	default:
		if !t.inDigest {
			return "", false
		}
		segs = t.digest
	}
	var b strings.Builder
	c.render(segs, args, &b)
	return strings.Join(strings.Fields(b.String()), " "), true
}

var templates = compile([]tmplSrc{
	// A warning's own title is the one free string, and only the full and
	// notice views show it; the digest has its kind.
	{id: "warning", args: []argKind{aTitle, aWord}, full: "{0}", digest: "warning of kind {1}"},
	{id: "warning.release", args: nil, full: "an Ostiole release is waiting to be installed", digest: "release waiting"},
	{id: "warning.install", args: nil, full: "package updates did not install", digest: "package install failed"},
	{id: "warning.feed", args: []argKind{aName}, full: "list {0} is not refreshing"},

	{id: "since", args: []argKind{aClock}, full: "this section counts only since {0}", digest: "counted only since {0}"},
	{id: "unavailable", args: nil, full: "this section could not be read", digest: "source unavailable"},

	{id: "uplinks.down", args: []argKind{aName, aNum, aDur, aFlag, aFlag},
		full: "gateway {0} {1?went down {1#time|times}, }{1!was }down {2} in the window{3?, down now}{4?, up now}"},
	{id: "uplinks.never", args: []argKind{aName}, full: "gateway {0} has never answered its probes"},
	{id: "uplinks.unknown", args: []argKind{aName}, full: "gateway {0} has not been probed yet"},
	{id: "uplinks.failover", args: []argKind{aName, aNum, aNum},
		full: "default route of {0} set aside {1#time|times} and put back {2#time|times}"},
	{id: "uplinks.slow", args: []argKind{aName, aNum, aFlag},
		full: "gateway {0} {2?is slow now{1?, and was slow {1#time|times} in the window}}{2!was slow {1#time|times}}"},
	{id: "uplinks.lossy", args: []argKind{aName, aNum, aFlag},
		full: "gateway {0} {2?is losing packets now{1?, and lost packets {1#time|times} in the window}}{2!lost packets {1#time|times}}"},
	{id: "uplinks.monitor", args: []argKind{aName, aNum}, full: "monitor of gateway {0} changed {1#time|times}"},
	{id: "uplinks.quiet", args: []argKind{aNum}, full: "{0#uplink|uplinks} up with no changes"},

	{id: "waf.none", args: []argKind{aFlag, aClock},
		full: "no requests blocked{1? since {1}}{0?, and the log had let go of some of the window}"},
	{id: "waf.blocked", args: []argKind{aNum, aRatio, aFlag, aClock},
		full: "blocked {2?at least }{0#request|requests}{1?, {1} times the window before}{3?, since {3}}"},
	{id: "waf.wouldblock", args: []argKind{aNum}, full: "{0#request|requests} would have been blocked, detection only"},
	{id: "waf.site", args: []argKind{aName, aNum}, full: "site {0} blocked {1#request|requests}"},
	{id: "waf.nosite", args: []argKind{aNum}, full: "{0#request|requests} blocked at no site"},
	{id: "waf.client.top", args: []argKind{aName, aNum, aNum},
		full: "client {0} made {1} of the {2} blocked requests", notice: "the busiest client made {1} of the {2} blocked requests"},
	{id: "waf.client", args: []argKind{aName, aNum, aNum},
		full: "client {0} made {1} of the {2} blocked requests", notice: "-"},
	{id: "waf.others", args: []argKind{aNum}, full: "blocked requests from {0#other client|other clients}"},
	{id: "waf.rule", args: []argKind{aNum, aNum}, full: "rule {0} matched {1#request|requests}"},

	{id: "devices.new", args: []argKind{aName, aName, aClock, aFlag},
		full: "new device {0}{1? in {1}}, first seen {2}{3?, private address}", notice: "-",
		digest: "new device {0}{1? in {1}}, seen since {2}{3?, private address}"},
	{id: "devices.count", args: []argKind{aNum}, full: "-", notice: "{0#new device|new devices}", digest: "-"},

	{id: "updates.release", args: []argKind{aFlag}, full: "{0?a security release of Ostiole is waiting}{0!an Ostiole release is waiting}",
		digest: "{0?security }release waiting"},
	{id: "updates.packages", args: []argKind{aNum, aNum}, full: "{0#package|packages} waiting{1?, {1} of them security fixes}"},
	{id: "updates.reboot", args: nil, full: "a reboot is wanted"},
	{id: "updates.failed", args: nil, full: "the last package install failed"},

	{id: "drives.drive", args: []argKind{aName, aWord, aClock}, full: "drive {0} {1}{2?, checked {2}}"},

	{id: "backups.remote.ok", args: []argKind{aClock}, full: "remote backup last succeeded {0}"},
	{id: "backups.remote.failed", args: []argKind{aClock}, full: "remote backup failed{0?, last success {0}}"},
	{id: "backups.remote.never", args: nil, full: "remote backup has not succeeded yet"},
	{id: "backups.remote.expiry", args: nil, full: "remote backup copies can expire between runs"},
	{id: "backups.local.ok", args: []argKind{aName, aClock}, full: "backup {0} last ran {1}"},
	{id: "backups.local.failed", args: []argKind{aName, aClock}, full: "backup {0} failed{1?, last ran {1}}"},
	{id: "backups.local.never", args: []argKind{aName}, full: "backup {0} has not run yet"},

	{id: "certs.expired", args: []argKind{aName}, full: "certificate {0} has expired"},
	{id: "certs.expiring", args: []argKind{aName, aNum, aFlag},
		full: "certificate {0} expires in {1#day|days}{2?, renewal is failing}"},
	{id: "certs.rest", args: []argKind{aNum, aNum}, full: "{0#other certificate|other certificates} valid for more than {1} days"},

	{id: "traffic.link", args: []argKind{aName, aBytes, aBytes}, full: "link {0} carried {1} down and {2} up"},

	{id: "more", args: []argKind{aNum}, full: "and {0} more", digest: "{0#more item|more items} left out"},
})

func mustTmpl(id string) *tmpl {
	t := templates[id]
	if t == nil {
		panic("report: no template " + id)
	}
	return t
}

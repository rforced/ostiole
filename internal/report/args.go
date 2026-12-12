package report

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ostiole/internal/ai/pseudo"
)

// argKind is the type of one template argument. A config, device or log
// string has no kind here except aTitle, the one carve-out, so it cannot
// travel into the digest.
type argKind uint8

const (
	aNum argKind = iota + 1
	aDur
	aClock
	aWord
	aBytes
	aRatio
	aFlag
	aName
	aTitle
)

type arg struct {
	kind argKind
	n    int64
	f    float64
	t    time.Time
	s    string
	name nameArg
}

func num(n int) arg                  { return arg{kind: aNum, n: int64(n)} }
func dur(d time.Duration) arg        { return arg{kind: aDur, n: int64(d)} }
func clock(t time.Time) arg          { return arg{kind: aClock, t: t} }
func ratio(f float64) arg            { return arg{kind: aRatio, f: f} }
func flag(b bool) arg                { return arg{kind: aFlag, n: b2i(b)} }
func bytesOf(n uint64) arg           { return arg{kind: aBytes, n: int64(min(n, 1<<62))} }
func title(s string) arg             { return arg{kind: aTitle, s: cleanLine(s)} }
func word(wl wordList, s string) arg { return arg{kind: aWord, s: wl.pick(s)} }

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// set reports whether a conditional in a template shows for this argument.
func (a arg) set() bool {
	switch a.kind {
	case aNum, aDur, aBytes, aFlag:
		return a.n != 0
	case aClock:
		return !a.t.IsZero()
	case aWord, aTitle:
		return a.s != ""
	case aRatio:
		return a.f != 0
	case aName:
		return a.name.label != ""
	}
	return false
}

// wordList is a closed list of words an enum argument may take. A value that
// is not on it becomes "other", so no string from a daemon reaches a word slot.
type wordList struct{ words map[string]bool }

func newWordList(ws ...string) wordList {
	m := make(map[string]bool, len(ws)+1)
	for _, w := range ws {
		m[w] = true
	}
	m["other"] = true
	return wordList{m}
}

func (l wordList) pick(s string) string {
	if l.words[s] {
		return s
	}
	return "other"
}

var (
	warnKinds = newWordList(
		"table-missing", "fallback-ruleset", "apply-undone", "logs", "ssh-settings", "kernel-settings", "foreign-tables",
		"conflicting-services", "service-down", "interface-missing", "dhcp-interface-off", "keepalive-no-endpoint",
		"enforce-exempt-outside", "anti-lockout-block-private", "management-public-no-mfa", "alias-empty", "gateway-down", "gateway-slow",
		"gateway-lossy", "forwarding-off", "tc-missing", "drive-failing", "remote-backup-failed", "remote-backup-expiry",
		"certificate", "certificate-names", "ddns", "challenges-limited", "update-rolled-back", "kernel-unsupported",
		"notify-failed", "log-files", "discovery-overrun", "clock-unsynchronised", "clock-unsigned", "os-updates",
		"update-available", "feed-stale",
	)
	verdicts = newWordList("passed", "failing", "skipped")
)

// nameKind is what a name names.
type nameKind uint8

const (
	nGateway nameKind = iota + 1
	nIface
	nZone
	nSite
	nDrive
	nCert
	nList
	nCron
	nClient
	nDevice
)

// class says whose a name is (section 3.1): the admin's or the kernel's, or a
// person's.
type class uint8

const (
	classConfig class = iota
	classPersonal
)

type nameInfo struct {
	// pseudo is the kind the pseudonymiser's map is asked for; zero for a kind
	// the map does not know.
	pseudo pseudo.Kind
	// prefix is the report-local stand-in's prefix, used when the map has none.
	prefix string
	class  class
	// noun stands for a personal name in a notice.
	noun string
}

var nameInfos = map[nameKind]nameInfo{
	nGateway: {pseudo.GW, "UPLINK", classConfig, ""},
	nIface:   {pseudo.Iface, "LINK", classConfig, ""},
	nZone:    {pseudo.Zone, "AREA", classConfig, ""},
	nSite:    {pseudo.Domain, "SITE", classConfig, ""},
	nDrive:   {0, "DRIVE", classConfig, ""},
	nCert:    {0, "CERT", classConfig, ""},
	nList:    {0, "LIST", classConfig, ""},
	nCron:    {0, "CRON", classConfig, ""},
	nClient:  {0, "CLIENT", classPersonal, "a client"},
	nDevice:  {0, "DEVICE", classPersonal, "a device"},
}

// nameArg is a name with its kind and class. label is what the full view shows,
// cleaned and never empty for a name that is there.
type nameArg struct {
	kind  nameKind
	class class
	label string

	// raw is the name as given, which a stand-in lookup matches.
	raw       string
	mac, duid string
	addrs     []netip.Addr
}

func nameOf(k nameKind, s string) arg {
	return arg{kind: aName, name: nameArg{kind: k, class: nameInfos[k].class, label: cleanName(s), raw: s}}
}

func gateway(s string) arg { return nameOf(nGateway, s) }
func iface(s string) arg   { return nameOf(nIface, s) }
func zone(s string) arg    { return nameOf(nZone, s) }
func site(s string) arg    { return nameOf(nSite, s) }
func drive(s string) arg   { return nameOf(nDrive, s) }
func cert(s string) arg    { return nameOf(nCert, s) }
func list(s string) arg    { return nameOf(nList, s) }
func cron(s string) arg    { return nameOf(nCron, s) }
func client(s string) arg  { return nameOf(nClient, s) }

// deviceArg's label is its name, else an address of either family, else its
// MAC, else its DUID, never empty.
func deviceArg(d Device) arg {
	label := cleanName(d.Name)
	if label == "" && len(d.Addrs) > 0 {
		label = pickAddr(d.Addrs).String()
	}
	if label == "" {
		label = cleanName(d.MAC)
	}
	if label == "" {
		label = cleanName(d.DUID)
	}
	if label == "" {
		label = "unnamed device"
	}
	return arg{kind: aName, name: nameArg{
		kind: nDevice, class: classPersonal, label: label, raw: d.Name, mac: d.MAC, duid: d.DUID, addrs: d.Addrs,
	}}
}

func pickAddr(as []netip.Addr) netip.Addr {
	for _, a := range as {
		if a.Unmap().Is4() {
			return a.Unmap()
		}
	}
	return as[0]
}

// notice is the value a notice shows: a config name as it is, a personal one
// as its noun.
func (n nameArg) notice() string {
	if n.class == classPersonal {
		return nameInfos[n.kind].noun
	}
	return n.label
}

// maxName is how many characters a displayed name keeps.
const maxName = 64

// cleanName removes control and format characters and line breaks from a name
// and cuts it at maxName characters.
func cleanName(s string) string {
	s = strings.TrimSpace(stripControls(s))
	if utf8.RuneCountInString(s) > maxName {
		r := []rune(s)
		s = strings.TrimSpace(string(r[:maxName]))
	}
	return s
}

// cleanLine is a title or a detail: controls and breaks removed, no cut.
func cleanLine(s string) string { return strings.TrimSpace(stripControls(s)) }

func stripControls(s string) string {
	s = strings.ToValidUTF8(s, "")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, s)
}

// cleanDetail keeps line breaks and tabs, which a detail may hold, and drops
// every other control character; it is cut at maxDetail bytes.
func cleanDetail(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == '\r':
			return -1
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029':
			return -1
		}
		return r
	}, s)
	return clipBytes(strings.TrimSpace(s), maxDetail)
}

const maxDetail = 1000

// clipBytes cuts s to at most n bytes on a character boundary.
func clipBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func fmtDur(d time.Duration) string {
	if d < time.Minute {
		return "under 1 min"
	}
	m := int64(d / time.Minute)
	days, hours, mins := m/1440, m%1440/60, m%60
	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%d d", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%d h", hours))
	}
	if mins > 0 && days == 0 {
		parts = append(parts, fmt.Sprintf("%d min", mins))
	}
	return strings.Join(parts, " ")
}

func fmtBytes(n int64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	if n < 1024 {
		return strconv.FormatInt(n, 10) + " B"
	}
	v, u := float64(n), 0
	for v >= 1024 && u < len(units)-1 {
		v /= 1024
		u++
	}
	return strconv.FormatFloat(v, 'f', 1, 64) + " " + units[u]
}

// fmtClock says when relative to the report's end: the clock time with today
// or yesterday, or the date and the time.
func fmtClock(t, to time.Time) string {
	loc := to.Location()
	t = t.In(loc)
	ty, tm, td := t.Date()
	y, m, d := to.Date()
	py, pm, pd := to.AddDate(0, 0, -1).Date()
	switch {
	case ty == y && tm == m && td == d:
		return t.Format("15:04") + " today"
	case ty == py && tm == pm && td == pd:
		return t.Format("15:04") + " yesterday"
	}
	return t.Format("2006-01-02 15:04")
}

func fmtRatio(f float64) string { return strconv.FormatFloat(f, 'f', 1, 64) }

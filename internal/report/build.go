package report

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// maxItems is how many items a section lists before "and N more".
	maxItems = 10
	// wafMaxItems is the WAF section's: its own bounds are five sites, three
	// clients and five rules.
	wafMaxItems = 16
	maxSites    = 5
	maxClients  = 3
	maxRules    = 5
	// certSoon is the days a certificate counts as expiring.
	certSoon = 30
)

// derived says which section lists a warning kind in full, so the warnings
// section holds its title only.
var derived = map[string]string{
	"gateway-down": SecUplinks, "gateway-slow": SecUplinks, "gateway-lossy": SecUplinks,
	"drive-failing":        SecDrives,
	"remote-backup-failed": SecBackups, "remote-backup-expiry": SecBackups,
	"certificate": SecCertificates,
	"os-updates":  SecUpdates, "update-available": SecUpdates,
}

type builder struct {
	in       Input
	from, to time.Time
	short    bool
}

type secb struct {
	id    string
	items []Item
	extra []Item
	cap   int
}

// add appends an item. An item the full view does not show goes to extra.
func (s *secb) add(tid string, level Level, args ...arg) *Item {
	t := mustTmpl(tid)
	if len(args) != len(t.args) {
		panic(fmt.Sprintf("report template %s takes %d arguments, got %d", tid, len(t.args), len(args)))
	}
	for i, a := range args {
		if a.kind != t.args[i] {
			panic(fmt.Sprintf("report template %s argument %d has the wrong type", tid, i))
		}
	}
	it := Item{Level: level, t: t, args: args}
	if !t.inFull {
		s.extra = append(s.extra, it)
		return &s.extra[len(s.extra)-1]
	}
	s.items = append(s.items, it)
	return &s.items[len(s.items)-1]
}

// Build makes the report of the window from to. It reads Input only.
func Build(in Input, from, to time.Time) Report {
	b := &builder{in: in, from: from, to: to, short: to.Sub(from) <= 48*time.Hour}
	r := Report{
		ID: NewID(), At: to, From: from, To: to, Window: windowLabel(from, to), Router: cleanName(in.Hostname),
		Trigger: in.Trigger, address: Address(in.Hostname, in.Domain, in.WebPort), st: &state{},
		Level: LevelOK, Attention: []string{}, Sections: []Section{},
	}
	if r.Trigger == "" {
		r.Trigger = Manual
	}
	for _, id := range sectionOrder {
		s, ok := b.section(id)
		if !ok {
			continue
		}
		sec := b.finish(s)
		r.Level = worse(r.Level, sec.Level)
		r.Sections = append(r.Sections, sec)
	}
	r.Attention = defaultAttention(r.Sections)
	r.Title = titleOf(r.Trigger, len(r.Attention))
	return r
}

func titleOf(trigger string, attention int) string {
	prefix := "Status report"
	if trigger == Daily {
		prefix = "Daily report"
	}
	switch attention {
	case 0:
		return prefix + ": all quiet"
	case 1:
		return prefix + ": 1 thing needs attention"
	}
	return prefix + ": " + strconv.Itoa(attention) + " things need attention"
}

func windowLabel(from, to time.Time) string {
	d := to.Sub(from)
	h := int(d.Round(time.Hour) / time.Hour)
	switch {
	case h >= 23 && h <= 25:
		return "24 hours"
	case h >= 167 && h <= 169:
		return "7 days"
	}
	return strconv.Itoa(h) + " hours"
}

func defaultAttention(secs []Section) []string {
	out := []string{}
	for _, s := range secs {
		for _, it := range s.Items {
			if it.Level == LevelWarn && !it.ref {
				out = append(out, it.ID)
			}
		}
	}
	return out
}

func (b *builder) section(id string) (*secb, bool) {
	s := &secb{id: id, cap: maxItems}
	if why, failed := b.in.Failed[id]; failed {
		s.add("unavailable", LevelInfo).Detail = cleanDetail(why)
		return s, true
	}
	switch id {
	case SecWarnings:
		b.warnings(s)
	case SecUplinks:
		b.uplinks(s)
	case SecWAF:
		if !b.in.WAF.Present {
			return nil, false
		}
		s.cap = wafMaxItems
		b.waf(s)
	case SecDevices:
		if !b.in.Devices.Present {
			return nil, false
		}
		b.devices(s)
	case SecUpdates:
		b.updates(s)
	case SecDrives:
		if !b.in.Drives.Present {
			return nil, false
		}
		b.drives(s)
	case SecBackups:
		b.backups(s)
	case SecCertificates:
		b.certs(s)
	case SecTraffic:
		if !b.in.Traffic.Present || !b.short {
			return nil, false
		}
		b.traffic(s)
	}
	return s, true
}

// finish sorts a section by level, applies the cap, numbers the items and
// renders their full text.
func (b *builder) finish(s *secb) Section {
	// By level; within a level the lines that stand for themselves come before
	// the references to another section, so a reference never pushes one out.
	slices.SortStableFunc(s.items, func(x, y Item) int {
		if c := x.Level.rank() - y.Level.rank(); c != 0 {
			return c
		}
		return int(b2i(x.ref) - b2i(y.ref))
	})
	sec := Section{ID: s.id, Title: sectionTitles[s.id], Level: LevelOK}
	items := s.items
	if len(items) > s.cap {
		for _, it := range items[s.cap:] {
			sec.More++
			if it.t.inNotice {
				sec.moreNotice++
			}
			if it.t.inDigest && !it.ref {
				sec.moreDigest++
			}
		}
		items = items[:s.cap]
	}
	c := rctx{view: vFull, to: b.to}
	n := 0
	for i := range items {
		n++
		items[i].ID = s.id + "." + strconv.Itoa(n)
		items[i].Text, _ = items[i].t.text(c, items[i].args)
		sec.Level = worse(sec.Level, items[i].Level)
	}
	for i := range s.extra {
		n++
		s.extra[i].ID = s.id + "." + strconv.Itoa(n)
	}
	sec.Items = items
	sec.extra = s.extra
	if sec.Items == nil {
		sec.Items = []Item{}
	}
	return sec
}

// levelIf is warn for a trouble that is going on now and info for one that ended.
func levelIf(now bool) Level {
	if now {
		return LevelWarn
	}
	return LevelInfo
}

func levelOf(s string) Level {
	if s == "info" {
		return LevelInfo
	}
	return LevelWarn
}

func (b *builder) warnings(s *secb) {
	held := map[string]bool{}
	for _, w := range b.in.Warnings {
		held[w.Kind] = true
		ref := b.derivedElsewhere(w.Kind)
		it := s.add("warning", levelOf(w.Level), title(w.Title), word(warnKinds, w.Kind))
		it.ref = ref
		if !ref {
			it.Detail = cleanDetail(w.Detail)
		}
	}
	if b.in.Release.Waiting && !held["update-available"] {
		s.add("warning.release", LevelInfo).ref = true
	}
	if b.in.Packages.InstallFail {
		s.add("warning.install", LevelWarn).ref = true
	}
	for _, f := range b.in.Feeds {
		s.add("warning.feed", LevelWarn, list(f.Name)).Detail = cleanDetail(f.Error)
	}
}

func (b *builder) derivedElsewhere(kind string) bool {
	sec, ok := derived[kind]
	if !ok {
		return false
	}
	_, failed := b.in.Failed[sec]
	return !failed
}

func (b *builder) uplinks(s *secb) {
	u := b.in.Uplinks
	state := map[string]Uplink{}
	var names []string
	for _, g := range u.List {
		if _, dup := state[g.Name]; !dup {
			names = append(names, g.Name)
		}
		state[g.Name] = g
	}
	events := map[string][]UplinkEvent{}
	for _, e := range u.Events {
		if e.At.Before(b.from) || e.At.After(b.to) {
			continue
		}
		if _, ok := state[e.Gateway]; !ok && !slices.Contains(names, e.Gateway) {
			names = append(names, e.Gateway)
		}
		events[e.Gateway] = append(events[e.Gateway], e)
	}
	slices.Sort(names)
	if !u.Since.IsZero() && laterMinute(u.Since, b.from) {
		s.add("since", LevelInfo, clock(u.Since))
	}
	quiet := 0
	for _, name := range names {
		st, known := state[name]
		var downs, slows, lossies, monitors, demoted, restored int
		for _, e := range events[name] {
			switch e.Kind {
			case EvDown:
				downs++
			case EvSlow:
				slows++
			case EvLossy:
				lossies++
			case EvMonitor:
				monitors++
			case EvDemoted:
				demoted++
			case EvRestored:
				restored++
			}
		}
		still := known && !st.Online && !st.Unknown && !st.Quiet
		upNow := known && st.Online
		down := b.downTime(events[name], still, st.Since)
		said := false
		switch {
		case downs > 0 || down > 0 || still:
			level := LevelInfo
			if still {
				level = LevelWarn
			}
			s.add("uplinks.down", level, gateway(name), num(downs), dur(down), flag(still), flag(upNow))
			said = true
		case known && st.Unknown:
			s.add("uplinks.unknown", LevelInfo, gateway(name))
			said = true
		}
		if known && st.Quiet {
			s.add("uplinks.never", LevelInfo, gateway(name))
			said = true
		}
		if demoted+restored > 0 {
			s.add("uplinks.failover", LevelInfo, gateway(name), num(demoted), num(restored))
			said = true
		}
		if slows > 0 || st.Slow {
			s.add("uplinks.slow", levelIf(st.Slow), gateway(name), num(slows), flag(st.Slow))
			said = true
		}
		if lossies > 0 || st.Lossy {
			s.add("uplinks.lossy", levelIf(st.Lossy), gateway(name), num(lossies), flag(st.Lossy))
			said = true
		}
		if monitors > 0 {
			s.add("uplinks.monitor", LevelInfo, gateway(name), num(monitors))
			said = true
		}
		if !said && known && st.Online {
			quiet++
		}
	}
	if quiet > 0 {
		s.add("uplinks.quiet", LevelOK, num(quiet))
	}
}

// downTime is the time a gateway was down inside the window. An outage that
// began before it counts from its start, and one still going counts to its end.
func (b *builder) downTime(evs []UplinkEvent, still bool, since time.Time) time.Duration {
	type span struct{ a, z time.Time }
	var spans []span
	for _, e := range evs {
		if e.Kind == EvUp && e.For > 0 {
			spans = append(spans, span{e.At.Add(-e.For), e.At})
		}
	}
	if still {
		a := since
		if a.IsZero() || a.Before(b.from) {
			a = b.from
		}
		spans = append(spans, span{a, b.to})
	}
	for i := range spans {
		if spans[i].a.Before(b.from) {
			spans[i].a = b.from
		}
		if spans[i].z.After(b.to) {
			spans[i].z = b.to
		}
	}
	spans = slices.DeleteFunc(spans, func(x span) bool { return !x.z.After(x.a) })
	slices.SortFunc(spans, func(x, y span) int { return x.a.Compare(y.a) })
	var total time.Duration
	var cur span
	for i, sp := range spans {
		switch {
		case i == 0:
			cur = sp
		case sp.a.After(cur.z):
			total += cur.z.Sub(cur.a)
			cur = sp
		case sp.z.After(cur.z):
			cur.z = sp.z
		}
	}
	if len(spans) > 0 {
		total += cur.z.Sub(cur.a)
	}
	return total
}

func (b *builder) waf(s *secb) {
	w := b.in.WAF
	// The counts are of whole hours, so the first counted hour can be before
	// the window's start as well as after it. Either way it is named; only a
	// start inside the window makes a zero short of exact.
	since := time.Time{}
	if !w.TallySince.IsZero() && !sameMinute(w.TallySince, b.from) {
		since = w.TallySince
	}
	if w.Blocked == 0 {
		// A zero that does not cover the window, or that the log may have
		// lost lines of, is not an exact zero and does not read as quiet.
		level := LevelOK
		if w.Capped || laterMinute(since, b.from) {
			level = LevelInfo
		}
		s.add("waf.none", level, flag(w.Capped), clock(since))
	} else {
		var r float64
		if b.short && w.HasBefore && w.BlockedBefore > 0 {
			r = float64(w.Blocked) / float64(w.BlockedBefore)
		}
		s.add("waf.blocked", LevelInfo, num(w.Blocked), ratio(r), flag(w.Capped), clock(since))
	}
	if w.WouldBlock > 0 {
		s.add("waf.wouldblock", LevelInfo, num(w.WouldBlock))
	}
	sites := slices.Clone(w.Sites)
	slices.SortFunc(sites, func(x, y WAFSite) int {
		return cmp.Or(y.Blocked-x.Blocked, strings.Compare(x.Site, y.Site))
	})
	for _, st := range firstN(sites, maxSites) {
		if st.Blocked == 0 {
			continue
		}
		if st.Site == "" {
			s.add("waf.nosite", LevelInfo, num(st.Blocked))
			continue
		}
		s.add("waf.site", LevelInfo, site(st.Site), num(st.Blocked))
	}
	clients := slices.Clone(w.Clients)
	clients = slices.DeleteFunc(clients, func(c WAFClient) bool { return c.Count <= 0 })
	slices.SortFunc(clients, func(x, y WAFClient) int { return cmp.Or(y.Count-x.Count, strings.Compare(x.Addr, y.Addr)) })
	shown := firstN(clients, maxClients)
	for i, c := range shown {
		id := "waf.client"
		if i == 0 {
			id = "waf.client.top"
		}
		s.add(id, LevelInfo, client(c.Addr), num(c.Count), num(w.Blocked))
	}
	if others := max(w.ClientsTotal, len(clients)) - len(shown); others > 0 && len(shown) > 0 {
		s.add("waf.others", LevelInfo, num(others))
	}
	rules := slices.Clone(w.Rules)
	slices.SortFunc(rules, func(x, y WAFRule) int { return cmp.Or(y.Count-x.Count, x.ID-y.ID) })
	for _, ru := range firstN(rules, maxRules) {
		if ru.Count > 0 {
			s.add("waf.rule", LevelInfo, num(ru.ID), num(ru.Count))
		}
	}
	// The log's own start is only worth a line when it says more than the
	// tally's: later than the window's start and than the tally's.
	if !w.LogSince.IsZero() && laterMinute(w.LogSince, b.from) && (w.TallySince.IsZero() || laterMinute(w.LogSince, w.TallySince)) &&
		(len(shown) > 0 || len(rules) > 0) {
		s.add("since", LevelInfo, clock(w.LogSince))
	}
}

// laterMinute and sameMinute compare as the clock shows them, to the minute: a
// start in the minute the window starts adds no line of its own.
func laterMinute(a, b time.Time) bool { return a.Truncate(time.Minute).After(b.Truncate(time.Minute)) }

func sameMinute(a, b time.Time) bool { return a.Truncate(time.Minute).Equal(b.Truncate(time.Minute)) }

func firstN[T any](s []T, n int) []T {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (b *builder) devices(s *secb) {
	d := b.in.Devices
	if !d.Since.IsZero() && laterMinute(d.Since, b.from) {
		s.add("since", LevelInfo, clock(d.Since))
	}
	var fresh []Device
	for _, dv := range d.List {
		if !dv.First.IsZero() && !dv.First.Before(b.from) && dv.First.Before(b.to) {
			fresh = append(fresh, dv)
		}
	}
	slices.SortStableFunc(fresh, func(x, y Device) int { return x.First.Compare(y.First) })
	if len(fresh) > 0 {
		s.add("devices.count", LevelInfo, num(len(fresh)))
	}
	for _, dv := range fresh {
		s.add("devices.new", LevelInfo, deviceArg(dv), zone(dv.Zone), clock(dv.First), flag(private(dv)))
	}
}

// private says the device's MAC is locally administered, so a phone using a
// random address per network shows as one.
func private(d Device) bool {
	hx := macHex(d.MAC, d.DUID)
	if len(hx) < 2 {
		return false
	}
	v, err := strconv.ParseUint(hx[:2], 16, 8)
	return err == nil && v&0x02 != 0
}

// macHex is the MAC as 12 lower-case hex digits, from the MAC itself or from
// the link-layer address inside an Ethernet DUID-LLT or DUID-LL; "" when
// there is none.
func macHex(mac, duid string) string {
	if h, ok := hexOnly(mac); ok && len(h) == 12 {
		return h
	}
	h, ok := hexOnly(duid)
	switch {
	case !ok:
	case len(h) == 28 && strings.HasPrefix(h, "00010001"):
		return h[16:]
	case len(h) == 20 && strings.HasPrefix(h, "00030001"):
		return h[8:]
	}
	return ""
}

func hexOnly(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == ':' || c == '-' || c == '.':
		case c >= '0' && c <= '9' || c >= 'a' && c <= 'f':
			b.WriteByte(c)
		case c >= 'A' && c <= 'F':
			b.WriteByte(c | 0x20)
		default:
			return "", false
		}
	}
	return b.String(), b.Len() > 0
}

func (b *builder) updates(s *secb) {
	r, p := b.in.Release, b.in.Packages
	if r.Waiting {
		level := LevelInfo
		if r.Security {
			level = LevelWarn
		}
		s.add("updates.release", level, flag(r.Security)).Detail = cleanDetail(r.Note)
	}
	if p.Waiting > 0 {
		level := LevelInfo
		if p.Security > 0 {
			level = LevelWarn
		}
		s.add("updates.packages", level, num(p.Waiting), num(p.Security))
	}
	if p.Reboot {
		s.add("updates.reboot", LevelWarn)
	}
	if p.InstallFail {
		s.add("updates.failed", LevelWarn).Detail = cleanDetail(p.InstallError)
	}
}

func (b *builder) drives(s *secb) {
	list := slices.Clone(b.in.Drives.List)
	slices.SortFunc(list, func(x, y Drive) int { return strings.Compare(x.Name, y.Name) })
	for _, d := range list {
		verdict, level := "passed", LevelOK
		switch {
		case d.Skipped:
			verdict, level = "skipped", LevelInfo
		case !d.Passed:
			verdict, level = "failing", LevelWarn
		}
		s.add("drives.drive", level, drive(d.Name), word(verdicts, verdict), clock(d.Checked))
	}
}

func (b *builder) backups(s *secb) {
	r := b.in.Backups.Remote
	if r.Enabled {
		switch {
		case r.Failed:
			s.add("backups.remote.failed", LevelWarn, clock(r.LastSuccess)).Detail = cleanDetail(r.Error)
		case r.LastSuccess.IsZero():
			s.add("backups.remote.never", LevelInfo)
		default:
			s.add("backups.remote.ok", LevelOK, clock(r.LastSuccess))
		}
		if r.ExpiryShort {
			s.add("backups.remote.expiry", LevelWarn)
		}
	}
	local := slices.Clone(b.in.Backups.Local)
	slices.SortFunc(local, func(x, y LocalBackup) int { return strings.Compare(x.ID, y.ID) })
	for _, l := range local {
		switch {
		case l.Failed:
			s.add("backups.local.failed", LevelWarn, cron(l.ID), clock(l.LastRun)).Detail = cleanDetail(l.Error)
		case l.LastRun.IsZero():
			s.add("backups.local.never", LevelInfo, cron(l.ID))
		default:
			s.add("backups.local.ok", LevelOK, cron(l.ID), clock(l.LastRun))
		}
	}
}

func (b *builder) certs(s *secb) {
	list := slices.Clone(b.in.Certs.List)
	slices.SortFunc(list, func(x, y Cert) int { return strings.Compare(x.ID, y.ID) })
	rest := 0
	for _, c := range list {
		switch {
		case c.Expired:
			s.add("certs.expired", LevelWarn, cert(c.ID)).Detail = cleanDetail(c.Error)
		case c.Soon:
			level := LevelInfo
			if c.RenewFailing {
				level = LevelWarn
			}
			s.add("certs.expiring", level, cert(c.ID), num(max(c.DaysLeft, 0)), flag(c.RenewFailing)).Detail = cleanDetail(c.Error)
		default:
			rest++
		}
	}
	if rest > 0 {
		s.add("certs.rest", LevelOK, num(rest), num(certSoon))
	}
}

func (b *builder) traffic(s *secb) {
	t := b.in.Traffic
	if !t.Since.IsZero() && laterMinute(t.Since, b.from) {
		s.add("since", LevelInfo, clock(t.Since))
	}
	links := slices.Clone(t.Links)
	slices.SortFunc(links, func(x, y TrafficLink) int { return strings.Compare(x.Name, y.Name) })
	for _, l := range links {
		s.add("traffic.link", LevelInfo, iface(l.Name), bytesOf(l.Down), bytesOf(l.Up))
	}
}

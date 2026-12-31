package server

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"ostiole/internal/backup"
	"ostiole/internal/cron"
	"ostiole/internal/feeds"
	"ostiole/internal/gateway"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/panics"
	"ostiole/internal/report"
	"ostiole/internal/services"
	"ostiole/internal/traffic"
	"ostiole/internal/wafevent"
	"ostiole/internal/waflog"
)

// reportSourcesTimeout bounds the reading of every source together.
const reportSourcesTimeout = 30 * time.Second

// certSoonDays is how near an expiry is to be listed.
const certSoonDays = 30

// reportFailure is what a section says of a source that could not be read:
// the cause stays in the daemon's log.
const reportFailure = "this part could not be read"

// reportInput reads every source the report is built from. A source that
// fails, or panics, leaves its section saying so and the rest stands. snap
// says the window is a scheduled day's, whose WAF counts go by whole hours so
// that two days meet exactly.
func (a *api) reportInput(ctx context.Context, cfg *model.Config, trigger string, from, to time.Time, snap bool) report.Input {
	ctx, cancel := context.WithTimeout(ctx, reportSourcesTimeout)
	defer cancel()
	in := report.Input{
		Trigger: trigger, Hostname: cfg.System.Hostname, Domain: cfg.Services.DNS.Domain,
		WebPort: int(cfg.System.Management.WebPort), Failed: map[string]string{},
	}
	read := func(section string, fn func() error) {
		var err error
		func() {
			defer panics.Into(&err, slog.Default(), "status report "+section)
			err = fn()
		}()
		if err != nil {
			slog.Warn("a status report could not read a source", "section", section, "err", err)
			in.Failed[section] = reportFailure
		}
	}
	read(report.SecWarnings, func() error { return a.reportWarnings(ctx, cfg, &in) })
	read(report.SecUplinks, func() error { a.reportUplinks(&in); return nil })
	read(report.SecWAF, func() error { a.reportWAF(cfg, &in, from, to, snap); return nil })
	read(report.SecDevices, func() error { return a.reportDevices(cfg, &in, from, to) })
	read(report.SecUpdates, func() error { a.reportUpdates(cfg, &in); return nil })
	read(report.SecDrives, func() error { a.reportDrives(&in); return nil })
	read(report.SecBackups, func() error { a.reportBackups(cfg, &in); return nil })
	read(report.SecCertificates, func() error { a.reportCerts(to, &in); return nil })
	read(report.SecTraffic, func() error { a.reportTraffic(cfg, &in, from, to); return nil })
	return in
}

// reportWarnings are the dashboard's warnings in force now, of any level,
// read the way the notifier reads them but without dropping the info ones.
func (a *api) reportWarnings(ctx context.Context, cfg *model.Config, in *report.Input) error {
	st, err := a.engine.Status(ctx)
	if err != nil {
		return err
	}
	links, err := network.Discover()
	if err != nil {
		return err
	}
	units := a.readUnits(ctx, cfg)
	tsLink := a.tailscaleLink()
	for _, w := range a.warnings(ctx, cfg, st, a.serviceStates(ctx, cfg, units, tsLink), summarizeLinks(cfg, links), units, tsLink) {
		in.Warnings = append(in.Warnings, report.Warning{Kind: w.Kind, Level: w.Level, Title: w.Title, Detail: w.Detail})
	}
	return nil
}

// reportUpdates are the release and the packages waiting, and the lists that
// stopped refreshing, which the report counts under warnings as the notice does.
func (a *api) reportUpdates(cfg *model.Config, in *report.Input) {
	if s, ok := a.ostioleCheck(cfg); ok && s.Available && s.Latest != "" {
		in.Release = report.Release{
			Waiting: true, Security: s.Security,
			Note: "Ostiole " + s.Latest + " is waiting; this router runs " + s.Current + ".",
		}
	}
	if a.packages != nil && a.packages.Available() && cfg.Updates.SystemMode() != model.UpdateDisabled {
		st := a.packages.Status()
		in.Packages = report.Packages{
			Waiting: len(st.Pending.Packages), Security: st.Pending.Security, Reboot: st.RebootRequired,
			InstallFail: st.LastError != "", InstallError: st.LastError,
		}
	}
	if a.feedCache != nil {
		for _, f := range a.feedCache.Statuses(cfg) {
			if f.Stale && f.LastError != "" {
				name := f.Alias
				if f.Alias == feeds.BogonAlias {
					name = "bogon list"
				}
				in.Feeds = append(in.Feeds, report.Feed{Name: name, Error: f.LastError})
			}
		}
	}
	if a.blockCache != nil {
		for _, l := range a.blockCache.Statuses(cfg) {
			if l.Enabled && l.Stale && l.LastError != "" {
				in.Feeds = append(in.Feeds, report.Feed{Name: l.Name, Error: l.LastError})
			}
		}
	}
}

// reportCrossingSpan is how far apart the events of one crossing of a limit may
// be: they are noted in one pass, and the monitor's passes are a minute apart.
const reportCrossingSpan = 10 * time.Second

// reportUplinkKinds are the gateway events a report reads, and what it calls them.
var reportUplinkKinds = map[string]string{
	gateway.EventDown: report.EvDown, gateway.EventNever: report.EvNever, gateway.EventUp: report.EvUp,
	gateway.EventAnswered: report.EvAnswered, gateway.EventSlow: report.EvSlow, gateway.EventLossy: report.EvLossy,
	gateway.EventMonitor: report.EvMonitor, gateway.EventDemoted: report.EvDemoted, gateway.EventRestored: report.EvRestored,
}

// reportUplinks are the gateways as they are and what the monitor noted of
// them. The events begin where the daemon's memory of them does.
func (a *api) reportUplinks(in *report.Input) {
	for _, g := range a.gatewayStatuses() {
		in.Uplinks.List = append(in.Uplinks.List, report.Uplink{
			Name: g.Name, Online: g.Online, Unknown: g.Unknown, Quiet: g.QuietNever,
			Since: g.Since, Slow: len(g.Slow) > 0, Lossy: len(g.Lossy) > 0,
		})
	}
	if a.gatewayHistory == nil || a.gatewayHistory.Events == nil {
		return
	}
	events := a.gatewayHistory.Events
	// The monitor notes each family of a gateway that crosses a limit, or
	// whose default route moves, in the same pass, a moment apart and each
	// with its own stamp. One crossing is the events of different families
	// within a few seconds of the newest.
	type crossing struct {
		at       time.Time
		families map[string]bool
	}
	crossed := map[string]*crossing{}
	for _, e := range events.Recent(0) {
		kind, ok := reportUplinkKinds[e.Kind]
		if !ok {
			continue
		}
		switch {
		case e.Kind == gateway.EventSlow || e.Kind == gateway.EventLossy ||
			e.Kind == gateway.EventDemoted || e.Kind == gateway.EventRestored:
			key := e.Gateway + "\x00" + kind
			if c := crossed[key]; c != nil && c.at.Sub(e.Time).Abs() < reportCrossingSpan && !c.families[e.Family] {
				c.families[e.Family] = true
				continue
			}
			crossed[key] = &crossing{at: e.Time, families: map[string]bool{e.Family: true}}
		case e.Family != "":
			continue
		}
		in.Uplinks.Events = append(in.Uplinks.Events, report.UplinkEvent{
			Gateway: e.Gateway, Kind: kind, At: e.Time, For: time.Duration(e.For) * time.Second,
		})
	}
	in.Uplinks.Since = a.began
	if n, oldest := events.Held(); n > 0 && (n >= gateway.EventsKept || oldest.Before(a.began)) {
		in.Uplinks.Since = oldest
	}
}

// hourFloor is t at the start of its UTC hour, which is where the tally's
// hours begin.
func hourFloor(t time.Time) time.Time { return t.Truncate(time.Hour) }

// reportWAF reads the totals from the tally and the clients and rules from the
// log itself, over the same stretch, so a client's count is never more than
// the total. The count is of whole hours: it starts at the hour that holds
// from, a scheduled day ends at the hour that holds to, and any other keeps the
// open hour up to now.
func (a *api) reportWAF(cfg *model.Config, in *report.Input, from, to time.Time, snap bool) {
	if a.waf == nil || !wafOn(cfg) {
		return
	}
	lo, hi := hourFloor(from), to
	if snap {
		hi = hourFloor(to)
	}
	w := a.waf.window(lo, hi)
	out := report.WAF{Present: true, Capped: w.Capped, TallySince: w.Since}
	sites := map[string]*report.WAFSite{}
	site := func(name string) *report.WAFSite {
		if name == wafNoSite {
			name = ""
		}
		if sites[name] == nil {
			sites[name] = &report.WAFSite{Site: name}
		}
		return sites[name]
	}
	for name, n := range w.Blocked {
		site(name).Blocked = n
		out.Blocked += n
	}
	for name, n := range w.WouldBlock {
		site(name).WouldBlock = n
		out.WouldBlock += n
	}
	for _, s := range sites {
		out.Sites = append(out.Sites, *s)
	}
	slices.SortFunc(out.Sites, func(x, y report.WAFSite) int { return cmp.Or(y.Blocked-x.Blocked, strings.Compare(x.Site, y.Site)) })

	// The window before is as many whole hours as this one is long, to the
	// nearest hour, just ahead of it. An open hour that is part gone is part of
	// the count and part of the rounding, so the two are of a length to within
	// half an hour.
	if hours := int((hi.Sub(lo) + time.Hour/2) / time.Hour); hours > 0 && hours <= 48 {
		if before := a.waf.window(lo.Add(-time.Duration(hours)*time.Hour), lo); !before.Short && !before.Capped {
			out.HasBefore = true
			for _, n := range before.Blocked {
				out.BlockedBefore += n
			}
		}
	}
	if !w.Since.Before(hi) {
		// The tally began at or after the end of the whole hours: none was
		// counted, and the figures say nothing of the time since.
		out.TallySince = to
	}
	if out.Blocked > 0 {
		a.reportWAFLog(&out, w.Since, hi, w)
	}
	in.WAF = out
}

// reportWAFLog reads the busiest clients and rules of what was blocked, from
// the entries the counts hold: those the tally had read when w was made.
func (a *api) reportWAFLog(out *report.WAF, lo, hi time.Time, w wafWindow) {
	if a.waflog == nil {
		return
	}
	clients := map[string]int{}
	rules := map[int]int{}
	whole := a.waflog.Between(lo, hi, func(e *waflog.Entry) {
		if e.Verdict != wafevent.VerdictBlocked || e.Seq > w.Last {
			return
		}
		if e.Client != "" {
			clients[e.Client]++
		}
		var seen []int
		for _, h := range e.Rules {
			if !slices.Contains(seen, h.ID) {
				seen = append(seen, h.ID)
				rules[h.ID]++
			}
		}
	})
	out.ClientsTotal = len(clients)
	for _, addr := range slices.SortedFunc(maps.Keys(clients), func(x, y string) int {
		return cmp.Or(clients[y]-clients[x], strings.Compare(x, y))
	})[:min(len(clients), 3)] {
		out.Clients = append(out.Clients, report.WAFClient{Addr: addr, Count: clients[addr]})
	}
	for _, id := range slices.SortedFunc(maps.Keys(rules), func(x, y int) int { return cmp.Or(rules[y]-rules[x], x-y) })[:min(len(rules), 5)] {
		out.Rules = append(out.Rules, report.WAFRule{ID: id, Count: rules[id]})
	}
	// The tally's own line says where the counts begin. This one is for a log
	// that begins later, and then never before the counts do.
	if !whole {
		if n, oldest := a.waflog.Held(); n > 0 {
			out.LogSince = oldest
		}
		if w.Since.After(out.LogSince) {
			out.LogSince = w.Since
		}
	}
}

// reportDevices are the devices first seen in the window, named by the lease
// they hold now. One whose lease is gone is listed by its key alone.
func (a *api) reportDevices(cfg *model.Config, in *report.Input, from, to time.Time) error {
	if a.seen == nil || len(cfg.ActiveDHCP())+len(cfg.ActiveDHCPv6()) == 0 {
		return nil
	}
	in.Devices.Present = true
	list, since, short := a.seen.sightings(from, to)
	if short {
		in.Devices.Since = since
	}
	if len(list) == 0 {
		return nil
	}
	var leases []services.Lease
	if a.services != nil {
		var err error
		if leases, err = a.services.ReadLeases(); err != nil {
			return err
		}
	}
	var links []network.Link
	if a.services != nil && slices.ContainsFunc(leases, func(l services.Lease) bool { return l.Family == 6 }) {
		discover := network.Discover
		if a.services.Links != nil {
			discover = a.services.Links
		}
		links, _ = discover()
	}
	byKey := map[string][]services.Lease{}
	for i, key := range leaseDeviceKeys(cfg, leases, links) {
		if key != "" {
			byKey[key] = append(byKey[key], leases[i])
		}
	}
	for _, s := range list {
		d := report.Device{First: s.First}
		iface, client := splitDeviceKey(s.Key)
		if len(client) == 12 {
			d.MAC = macText(client)
		} else {
			d.DUID = client
		}
		if i, ok := cfg.Interface(iface); ok {
			d.Zone = i.Zone
		}
		for _, l := range byKey[s.Key] {
			if d.Name == "" {
				d.Name = l.Hostname
			}
			if l.Family == 6 && l.ClientID != "" {
				d.DUID = l.ClientID
			}
			if l.Family == 4 && l.MAC != "" {
				d.MAC = l.MAC
			}
			if ip, err := netip.ParseAddr(l.IP); err == nil {
				ip = ip.Unmap()
				d.Addrs = append(d.Addrs, ip)
				if d.Zone == "" {
					if name, ok := cfg.InterfaceFor(ip); ok {
						if i, ok := cfg.Interface(name); ok {
							d.Zone = i.Zone
						}
					}
				}
			}
		}
		in.Devices.List = append(in.Devices.List, d)
	}
	return nil
}

func macText(hx string) string {
	var b strings.Builder
	for i := 0; i < len(hx); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hx[i : i+2])
	}
	return b.String()
}

func (a *api) reportDrives(in *report.Input) {
	if a.driveHealth == nil {
		return
	}
	in.Drives.Present = true
	for _, h := range a.driveHealth.Latest() {
		in.Drives.List = append(in.Drives.List, report.Drive{Name: h.Name, Passed: h.Passed, Skipped: h.Skipped, Checked: h.Checked})
	}
}

// reportBackups are the time of the last copy to the bucket, never its key or
// digest, and what the backup crons last did.
func (a *api) reportBackups(cfg *model.Config, in *report.Input) {
	remote := &in.Backups.Remote
	remote.Enabled = cfg.Backup.Remote.Enabled
	if remote.Enabled && a.engine != nil {
		if last, ok := backup.ReadLast(a.engine.Store()); ok {
			remote.LastSuccess = last.At
		}
		_, remote.ExpiryShort = a.remoteExpiryWarning(cfg)
	}
	if a.crons == nil {
		return
	}
	for _, st := range a.crons.Statuses() {
		switch {
		case st.ID == model.CronIDRemoteBackup && remote.Enabled:
			remote.Failed, remote.Error = st.LastError != "", st.LastError
		case st.Kind == string(model.CronBackup) && st.Origin != cron.OriginSystem:
			b := report.LocalBackup{ID: st.ID, Failed: st.LastError != "", Error: st.LastError}
			if st.LastRun != nil {
				b.LastRun = *st.LastRun
			}
			in.Backups.Local = append(in.Backups.Local, b)
		}
	}
}

func (a *api) reportCerts(now time.Time, in *report.Input) {
	for _, c := range a.certificateStatus() {
		if !c.Issued {
			continue
		}
		days := int(c.NotAfter.Sub(now) / (24 * time.Hour))
		in.Certs.List = append(in.Certs.List, report.Cert{
			ID: c.ID, Expired: c.Expired, DaysLeft: days, Soon: !c.Expired && days <= certSoonDays,
			RenewFailing: c.LastError != "", Error: c.LastError,
		})
	}
}

// reportTraffic is the bytes over each link that faces the internet, for a
// day: the counter reads 5 minutes, 24 hours or 30 days.
func (a *api) reportTraffic(cfg *model.Config, in *report.Input, from, to time.Time) {
	if a.traffic == nil || to.Sub(from) > 48*time.Hour {
		return
	}
	wan := map[string]bool{}
	for _, i := range cfg.Interfaces {
		if z, ok := cfg.Zone(i.Zone); ok && z.External {
			wan[i.Name] = true
		}
	}
	in.Traffic.Present = true
	for _, l := range a.traffic.LinkReports(traffic.Window24h) {
		if !wan[l.Name] {
			continue
		}
		in.Traffic.Links = append(in.Traffic.Links, report.TrafficLink{Name: l.Name, Down: l.Totals.Down, Up: l.Totals.Up})
		if l.Since.After(in.Traffic.Since) {
			in.Traffic.Since = l.Since
		}
	}
}

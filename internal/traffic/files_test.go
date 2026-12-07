package traffic

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"ostiole/internal/logfile"
	"ostiole/internal/model"
	"ostiole/internal/netlink"
)

// lines is what waits in a record ring, oldest first.
func lines[T any](r *records[T]) []T {
	buf := make([]record[T], recordsKept)
	n, _ := r.after(0, buf)
	out := make([]T, 0, n)
	for _, rec := range buf[:n] {
		out = append(out, rec.v)
	}
	return out
}

// A minute goes to the files once it is over, for every link and device
// that moved something in it, and not again; a minute of nothing writes
// nothing.
func TestAMinuteIsWrittenOnceItIsOver(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.now = time.Date(2026, 9, 27, 12, 0, 10, 0, time.UTC)
	r.c.follow(r.now)
	set := func(rx uint64) {
		r.mu.Lock()
		r.links[1].RXBytes = rx
		r.mu.Unlock()
	}
	set(1000)
	r.c.Tick(r.now)
	set(3000)
	r.now = r.now.Add(5 * time.Second)
	r.flows = nil
	r.c.Tick(r.now)
	r.c.dump(r.now)
	r.flows = []netlink.Flow{tcp(1, "10.0.0.5", "198.51.100.7", 443, 10, 20)}
	r.now = r.now.Add(5 * time.Second)
	r.c.Tick(r.now)
	if got := lines(&r.c.linkRecs); len(got) != 0 {
		t.Fatalf("written before the minute was over: %+v", got)
	}
	r.now = r.now.Add(time.Minute)
	r.c.Tick(r.now)
	r.c.Tick(r.now.Add(time.Second))
	links := lines(&r.c.linkRecs)
	if len(links) != 1 || links[0].ID != "eth0" || links[0].Down != 2000 ||
		!links[0].Time.Equal(time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("link minutes = %+v", links)
	}
	if devices := lines(&r.c.deviceRecs); len(devices) != 1 || devices[0].ID != "10.0.0.5" || devices[0].Up != 10 {
		t.Errorf("device minutes = %+v", devices)
	}
}

// Written through the writer and read back into a fresh counter, a link's
// and a device's day and month are what they were, the destinations too;
// the five minutes start empty.
func TestTrafficComesBackFromItsFiles(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true}
	r.cfg.System.Logging.Files = model.LogFiles{Enabled: true}
	r.now = time.Date(2026, 9, 27, 11, 58, 0, 0, time.UTC)
	w := &logfile.Writer{Dir: t.TempDir(), Source: func() *model.Config { return r.cfg },
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return r.now },
		Statfs: func(string) (uint64, uint64, error) { return 50, 100, nil }}
	for _, l := range r.c.FileLogs() {
		w.Add(l, logfile.ReadStats{})
	}
	r.c.follow(r.now)
	r.step(0)
	r.c.Names().Answered(netip.MustParseAddr("10.0.0.5"), "example.com", []netip.Addr{netip.MustParseAddr("198.51.100.7")}, r.now)
	for i := range 5 {
		r.mu.Lock()
		r.links[1].RXBytes = uint64(i) * 60000
		r.mu.Unlock()
		r.step(time.Minute, tcp(1, "10.0.0.5", "198.51.100.7", 443, uint64(i+1)*100, uint64(i+1)*1000))
	}
	r.c.Tick(r.now.Add(time.Minute))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w.Run(ctx)

	fresh := newRouter(t)
	fresh.cfg = r.cfg
	fresh.now = r.now.Add(10 * time.Minute)
	fresh.c.BeginRestore(fresh.now)
	for _, name := range []string{LinksFile, DevicesFile} {
		if _, err := logfile.Stream(w.Dir, name, FileVersion, math.MaxInt, fresh.now.Add(-30*24*time.Hour), ParseMinute,
			func(m MinuteLine) { fresh.c.RestoreMinute(name, m, fresh.now) }); err != nil {
			t.Fatal(err)
		}
	}
	var hours []HourLine
	if _, err := logfile.Stream(w.Dir, DestinationsFile, FileVersion, 100, fresh.now.Add(-7*24*time.Hour), ParseHour,
		func(h HourLine) {
			hours = append(hours, h)
			fresh.c.RestoreHour(h)
		}); err != nil {
		t.Fatal(err)
	}
	fresh.c.EndRestore(fresh.now)

	want := r.c.LinkReports(Window24h)
	got := fresh.c.LinkReports(Window24h)
	if len(got) == 0 || got[0].Totals != want[0].Totals || got[0].Totals.Down == 0 {
		t.Errorf("eth0 over a day = %+v, was %+v", got[0].Totals, want[0].Totals)
	}
	if pts, _ := fresh.c.LinkReports(Window5m)[0], 0; len(pts.Points) != 0 {
		t.Errorf("five minutes came back: %v", pts.Points)
	}
	d, ok := fresh.c.DeviceReport("10.0.0.5", Window30d)
	if !ok || d.Totals.Up != 500 || d.Totals.Down != 5000 || !slices.Equal(d.Addresses, []string{"10.0.0.5"}) {
		t.Errorf("device over a month = %+v, %v", d, ok)
	}
	// The hour of the destination was still open, so it is not in the
	// files yet; a closed one is.
	if len(hours) != 1 || hours[0].Destination != "example.com" || hours[0].Up != 100 {
		t.Errorf("hours = %+v", hours)
	}
	if rows, _, _ := fresh.c.Destinations(24*time.Hour, ""); len(rows) != 1 || rows[0].Port != 443 {
		t.Errorf("destinations = %+v", rows)
	}
}

// What the files hold older than a month is left, and a device that only
// the files know comes back as far as they can say.
func TestTheRestoreSkipsWhatIsTooOld(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	now := r.now
	r.c.BeginRestore(now)
	r.c.RestoreMinute(LinksFile, MinuteLine{Time: now.Add(-40 * 24 * time.Hour), ID: "eth0", Down: 1, Up: 1}, now)
	r.c.RestoreMinute(LinksFile, MinuteLine{Time: now.Add(-2 * time.Hour).Truncate(time.Minute), ID: "eth0", Down: 7, Up: 8}, now)
	r.c.RestoreMinute(DevicesFile, MinuteLine{Time: now.Add(-3 * 24 * time.Hour), ID: "a8:bb:cc:00:00:05", Down: 5, Up: 6}, now)
	r.c.EndRestore(now)
	l := r.c.LinkReports(Window30d)
	if len(l) != 1 || l[0].Totals != (Totals{Down: 7, Up: 8}) {
		t.Errorf("link = %+v", l)
	}
	if day := r.c.LinkReports(Window24h); day[0].Totals != (Totals{Down: 7, Up: 8}) {
		t.Errorf("a day = %+v", day[0].Totals)
	}
	d, ok := r.c.DeviceReport("a8:bb:cc:00:00:05", Window30d)
	if !ok || d.MAC != "a8:bb:cc:00:00:05" || d.Totals != (Totals{Down: 5, Up: 6}) {
		t.Errorf("device only the files knew = %+v, %v", d, ok)
	}
	if day, _ := r.c.DeviceReport("a8:bb:cc:00:00:05", Window24h); day.Totals != (Totals{}) {
		t.Errorf("three days ago counted in a day: %+v", day.Totals)
	}
	// Lines that do not say whose they are are refused.
	if _, _, err := ParseMinute([]byte(`{"time":"2026-09-27T12:00:00Z","down":1}`)); err == nil {
		t.Error("a minute without its id was read")
	}
}

// A link's errors go to the files on its minute's line, a minute with
// errors and nothing moved included, and come back into a fresh counter's
// 72 hours. A line older than those does not, and a line written before
// errors were kept still brings its bytes.
func TestAMinuteOfErrorsIsWrittenAndReadBack(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.now = time.Date(2026, 9, 27, 12, 0, 10, 0, time.UTC)
	r.c.follow(r.now)
	set := func(rxBytes, rxErr, txErr uint64) {
		r.mu.Lock()
		r.links[1].RXBytes, r.links[1].RXErrors, r.links[1].TXErrors = rxBytes, rxErr, txErr
		r.mu.Unlock()
	}
	set(1000, 0, 0)
	r.c.Tick(r.now)
	set(3000, 3, 0)
	r.now = r.now.Add(5 * time.Second)
	r.c.Tick(r.now)
	set(3000, 3, 2)
	r.now = r.now.Add(time.Minute)
	r.c.Tick(r.now)
	r.now = r.now.Add(time.Minute)
	r.c.Tick(r.now)
	got := lines(&r.c.linkRecs)
	noon := time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)
	if len(got) != 2 ||
		got[0].ID != "eth0" || !got[0].Time.Equal(noon) || got[0].Down != 2000 || got[0].RXErrors != 3 || got[0].TXErrors != 0 ||
		got[1].ID != "eth0" || !got[1].Time.Equal(noon.Add(time.Minute)) || got[1].Down != 0 || got[1].TXErrors != 2 {
		t.Fatalf("link minutes = %+v", got)
	}

	fresh := newRouter(t)
	fresh.now = r.now.Add(10 * time.Minute)
	fresh.c.BeginRestore(fresh.now)
	for _, m := range got {
		fresh.c.RestoreMinute(LinksFile, m, fresh.now)
	}
	fresh.c.RestoreMinute(LinksFile, MinuteLine{Time: fresh.now.Add(-74 * time.Hour).Truncate(time.Minute), ID: "eth1", RXErrors: 5}, fresh.now)
	old, _, err := ParseMinute([]byte(`{"time":"2026-09-27T11:00:00Z","id":"eth2","down":7,"up":8}`))
	if err != nil {
		t.Fatal(err)
	}
	fresh.c.RestoreMinute(LinksFile, old, fresh.now)
	fresh.c.EndRestore(fresh.now)
	if errs := fresh.c.LinkErrors(); len(errs) != 1 || errs["eth0"] != (Errors{RX: 3, TX: 2}) {
		t.Errorf("errors read back = %+v", errs)
	}
	// eth2 faces hosts, so what it sent is read as its down.
	reports := fresh.c.LinkReports(Window24h)
	if i := slices.IndexFunc(reports, func(l LinkReport) bool { return l.Name == "eth2" }); i < 0 ||
		reports[i].Totals != (Totals{Down: 8, Up: 7}) {
		t.Errorf("eth2 from a line without errors = %+v", reports)
	}
}

// A ring forgets its lines and lets go of its array, and the numbers go on.
func TestAResetRingKeepsItsNumbers(t *testing.T) {
	t.Parallel()
	var r records[MinuteLine]
	at := time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)
	for range 300 {
		r.push(at, MinuteLine{ID: "eth0"})
	}
	r.reset()
	if r.buf != nil || r.n != 0 || r.newest() != 300 || len(lines(&r)) != 0 {
		t.Fatalf("after the reset: buf %d, n %d, newest %d", len(r.buf), r.n, r.newest())
	}
	r.push(at, MinuteLine{ID: "eth1"})
	buf := make([]record[MinuteLine], 4)
	if n, more := r.after(300, buf); n != 1 || more || buf[0].seq != 301 || buf[0].v.ID != "eth1" {
		t.Errorf("after the push: %d lines, %+v", n, buf[0])
	}
}

// filesOff is a router that has counted five minutes of one device with
// its files off, and the writer that will write them once they go on.
func filesOff(t *testing.T) (*router, *logfile.Writer) {
	t.Helper()
	r := newRouter(t)
	r.cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true}
	r.now = time.Date(2026, 9, 27, 11, 58, 0, 0, time.UTC)
	w := &logfile.Writer{Dir: t.TempDir(), Source: func() *model.Config { return r.cfg },
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return r.now },
		Statfs: func(string) (uint64, uint64, error) { return 50, 100, nil }}
	for _, l := range r.c.FileLogs() {
		w.Add(l, logfile.ReadStats{})
	}
	r.c.follow(r.now)
	r.step(0)
	r.counted(5)
	if got := [4]int{len(lines(&r.c.linkRecs)), len(lines(&r.c.deviceRecs)), len(lines(&r.c.destRecs)), len(lines(&r.c.seenRecs))}; slices.Contains(got[:], 0) {
		t.Fatalf("lines waiting for the files: links %d, devices %d, destinations %d, first contacts %d", got[0], got[1], got[2], got[3])
	}
	return r, w
}

// counted moves one device's traffic for n more minutes, then lets the
// last minute end.
func (r *router) counted(n int) {
	for i := range n {
		r.mu.Lock()
		r.links[1].RXBytes += 60000
		r.mu.Unlock()
		r.step(time.Minute, tcp(1, "10.0.0.5", "198.51.100.7", 443, uint64(i+1)*100, uint64(i+1)*1000))
	}
	r.c.Tick(r.now.Add(time.Minute))
}

// fileLines is how many lines each log's files hold, and what a fresh
// counter restores from them.
type fileLines struct {
	links, devices, hours, seen int
	linkBytes                   uint64
	device                      bool
	rows, pairs                 int
}

// writeFiles switches the files on, has the writer write what the logs
// hold, and reads the files back into a fresh counter.
func writeFiles(t *testing.T, r *router, w *logfile.Writer) fileLines {
	t.Helper()
	r.cfg.System.Logging.Files = model.LogFiles{Enabled: true}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w.Run(ctx)

	fresh := newRouter(t)
	fresh.cfg = r.cfg
	fresh.now = r.now.Add(10 * time.Minute)
	fresh.c.BeginRestore(fresh.now)
	var got fileLines
	for _, name := range []string{LinksFile, DevicesFile} {
		if _, err := logfile.Stream(w.Dir, name, FileVersion, math.MaxInt, time.Time{}, ParseMinute,
			func(m MinuteLine) {
				if name == LinksFile {
					got.links++
				} else {
					got.devices++
				}
				fresh.c.RestoreMinute(name, m, fresh.now)
			}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := logfile.Stream(w.Dir, DestinationsFile, FileVersion, math.MaxInt, time.Time{}, ParseHour,
		func(h HourLine) {
			got.hours++
			fresh.c.RestoreHour(h)
		}); err != nil {
		t.Fatal(err)
	}
	if _, err := logfile.Stream(w.Dir, SeenFile, SeenFileVersion, math.MaxInt, time.Time{}, ParseSeen,
		func(l SeenLine) {
			got.seen++
			fresh.c.RestoreSeen(l, fresh.now)
		}); err != nil {
		t.Fatal(err)
	}
	fresh.c.EndRestore(fresh.now)
	got.pairs = fresh.c.contacts.n
	for _, l := range fresh.c.LinkReports(Window24h) {
		got.linkBytes += l.Totals.Down
	}
	_, got.device = fresh.c.DeviceReport("10.0.0.5", Window30d)
	rows, _, _ := fresh.c.Destinations(24*time.Hour, "")
	got.rows = len(rows)
	return got
}

// What a clear forgot is not written when the files go on, and is not
// restored; what it left is, and so is everything when nothing was cleared.
func TestAClearedLogIsNotWrittenWhenTheFilesGoOn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                               string
		clear                              func(*Counter)
		links, devices, destinations, seen bool
	}{
		{"nothing cleared", func(*Counter) {}, true, true, true, true},
		{"Clear", (*Counter).Clear, true, false, false, false},
		{"ClearDestinations", (*Counter).ClearDestinations, true, true, false, false},
		{"ClearSeen", (*Counter).ClearSeen, true, true, true, false},
		{"ClearLinks", (*Counter).ClearLinks, false, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, w := filesOff(t)
			tc.clear(r.c)
			got := writeFiles(t, r, w)
			if (got.links > 0) != tc.links || (got.linkBytes > 0) != tc.links {
				t.Errorf("link minutes: %d lines, %d bytes restored; want some: %v", got.links, got.linkBytes, tc.links)
			}
			if (got.devices > 0) != tc.devices || got.device != tc.devices {
				t.Errorf("device minutes: %d lines, restored %v; want some: %v", got.devices, got.device, tc.devices)
			}
			if (got.hours > 0) != tc.destinations || (got.rows > 0) != tc.destinations {
				t.Errorf("destination hours: %d lines, %d rows restored; want some: %v", got.hours, got.rows, tc.destinations)
			}
			if (got.seen > 0) != tc.seen || (got.pairs > 0) != tc.seen {
				t.Errorf("first contacts: %d lines, %d pairs restored; want some: %v", got.seen, got.pairs, tc.seen)
			}
		})
	}
}

// With the files on, destinations switched off and on again write nothing
// of what they held before the switch-off, and what they count after.
func TestSwitchingDestinationsOffForgetsTheirLinesWaitingForTheFiles(t *testing.T) {
	t.Parallel()
	r, w := filesOff(t)
	r.cfg.System.Logging.Files = model.LogFiles{Enabled: true}
	before := len(lines(&r.c.destRecs))

	r.cfg.Traffic.Destinations.Enabled = false
	r.c.follow(r.now)
	if got := len(lines(&r.c.destRecs)); got != 0 {
		t.Fatalf("lines waiting while off = %d, were %d", got, before)
	}
	if got, pairs := len(lines(&r.c.seenRecs)), r.c.contacts.n; got != 0 || pairs != 0 {
		t.Fatalf("first contacts while off: %d lines waiting, %d pairs held", got, pairs)
	}
	r.cfg.Traffic.Destinations.Enabled = true
	r.c.follow(r.now)
	r.step(time.Minute+10*time.Second, tcp(1, "10.0.0.5", "198.51.100.7", 443, 900, 9000))
	r.step(time.Hour, tcp(1, "10.0.0.5", "198.51.100.7", 443, 1000, 10000))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w.Run(ctx)
	var hours []time.Time
	if _, err := logfile.Stream(w.Dir, DestinationsFile, FileVersion, math.MaxInt, time.Time{}, ParseHour,
		func(h HourLine) { hours = append(hours, h.Time) }); err != nil {
		t.Fatal(err)
	}
	if len(hours) == 0 {
		t.Fatal("the hour counted after the switch-on was not written")
	}
	for _, h := range hours {
		if h.Before(time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)) {
			t.Errorf("an hour from before the switch-off was written: %v", h)
		}
	}
	var seen []SeenLine
	if _, err := logfile.Stream(w.Dir, SeenFile, SeenFileVersion, math.MaxInt, time.Time{}, ParseSeen,
		func(l SeenLine) { seen = append(seen, l) }); err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 {
		t.Fatal("the contact after the switch-on was not written")
	}
	for _, l := range seen {
		if l.Time.Before(time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)) {
			t.Errorf("a first contact from before the switch-off was written: %+v", l)
		}
	}
}

// Switching the devices off forgets their minutes and the destinations'
// hours waiting for the files, and leaves the links'.
func TestSwitchingDevicesOffForgetsTheirLinesWaitingForTheFiles(t *testing.T) {
	t.Parallel()
	r, _ := filesOff(t)
	r.cfg.Traffic.Devices = false
	r.c.follow(r.now)
	if d, h, l := len(lines(&r.c.deviceRecs)), len(lines(&r.c.destRecs)), len(lines(&r.c.linkRecs)); d != 0 || h != 0 || l == 0 {
		t.Errorf("lines waiting: devices %d, destinations %d, links %d", d, h, l)
	}
	if got, pairs := len(lines(&r.c.seenRecs)), r.c.contacts.n; got != 0 || pairs != 0 {
		t.Errorf("first contacts: %d lines waiting, %d pairs held", got, pairs)
	}
}

// Each Clear empties the lines waiting for its own log's files and no other's,
// so a caller with files empties each ring while holding that log's lock.
func TestEachClearEmptiesOnlyItsOwnRing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		clear func(*Counter)
		gone  [3]bool // devices, destinations, first contacts
	}{
		{"ClearDevices", (*Counter).ClearDevices, [3]bool{true, false, false}},
		{"ClearRows", (*Counter).ClearRows, [3]bool{false, true, false}},
		{"ClearSeen", (*Counter).ClearSeen, [3]bool{false, false, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, _ := filesOff(t)
			held := func() [3]bool {
				return [3]bool{len(lines(&r.c.deviceRecs)) == 0, len(lines(&r.c.destRecs)) == 0, len(lines(&r.c.seenRecs)) == 0}
			}
			pairs := r.c.contacts.n
			rows, _, _ := r.c.Destinations(24*time.Hour, "")
			tc.clear(r.c)
			if got := held(); got != tc.gone {
				t.Errorf("emptied rings (devices, destinations, first contacts) = %v, want %v", got, tc.gone)
			}
			if got, want := r.c.contacts.n == 0, tc.gone[2]; got != want || (!want && r.c.contacts.n != pairs) {
				t.Errorf("pairs held = %d, were %d", r.c.contacts.n, pairs)
			}
			after, _, _ := r.c.Destinations(24*time.Hour, "")
			if (len(after) == 0) != tc.gone[1] || (!tc.gone[1] && len(after) != len(rows)) {
				t.Errorf("rows = %d, were %d", len(after), len(rows))
			}
			if got := len(r.c.DeviceReports(Window24h)) == 0; got != tc.gone[0] {
				t.Errorf("devices cleared = %v, want %v", got, tc.gone[0])
			}
		})
	}
}

// A ring emptied outside the writer's own Clear, as a Clear of another log or a
// switch-off does, leaves nothing the writer counts as unwritten.
func TestAResetRingLeavesNothingUnwritten(t *testing.T) {
	t.Parallel()
	r, w := filesOff(t)
	unwritten := func() map[string]uint64 {
		out := map[string]uint64{}
		for _, l := range w.Status().Logs {
			out[l.Name] = l.Unwritten
		}
		return out
	}
	before := unwritten()
	for _, name := range []string{LinksFile, DevicesFile, DestinationsFile, SeenFile} {
		if before[name] == 0 {
			t.Fatalf("%s has nothing waiting to begin with: %v", name, before)
		}
	}
	r.c.ClearLinks()
	r.c.Clear()
	for name, n := range unwritten() {
		if n != 0 {
			t.Errorf("%s has %d unwritten after its ring was reset", name, n)
		}
	}
}

// Clears of each log, the counter's writes and the writer's own reads all
// run at once without a data race or a broken record, and what is counted
// after the last Clear is written.
func TestClearsRaceWithTheCounterAndTheWriter(t *testing.T) {
	t.Parallel()
	r, w := filesOff(t)
	clock := func() time.Time {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.now
	}
	r.c.Now, w.Now = clock, clock
	r.cfg.System.Logging.Files = model.LogFiles{Enabled: true}
	clearAll := func() {
		_ = w.Clear(DevicesFile, r.c.ClearDevices)
		_ = w.Clear(DestinationsFile, r.c.ClearRows)
		_ = w.Clear(SeenFile, r.c.ClearSeen)
		_ = w.Clear(LinksFile, r.c.ClearLinks)
	}
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { w.Run(ctx) })
	for range 2 {
		wg.Go(func() {
			for ctx.Err() == nil {
				clearAll()
				_ = w.Status()
			}
		})
	}
	for i := range 200 {
		src := fmt.Sprintf("10.0.0.%d", 5+i%3)
		r.step(30*time.Minute, tcp(uint32(i+1), src, "198.51.100.7", 443, 100, 1000), tcp(uint32(i+1000), src, "203.0.113.9", 22, 10, 10))
	}
	stop()
	wg.Wait()
	r.c.mu.Lock()
	r.c.contacts.verify(t)
	r.c.mu.Unlock()

	clearAll()
	for i := range 3 {
		r.step(time.Hour, tcp(uint32(5000+i), "10.0.0.5", "198.51.100.7", 443, 100, 1000))
	}
	ctx, stop = context.WithCancel(t.Context())
	stop()
	w.Run(ctx)
	var hours, firsts int
	if _, err := logfile.Stream(w.Dir, DestinationsFile, FileVersion, math.MaxInt, time.Time{}, ParseHour, func(HourLine) { hours++ }); err != nil {
		t.Fatal(err)
	}
	if _, err := logfile.Stream(w.Dir, SeenFile, SeenFileVersion, math.MaxInt, time.Time{}, ParseSeen, func(SeenLine) { firsts++ }); err != nil {
		t.Fatal(err)
	}
	if hours == 0 || firsts == 0 {
		t.Errorf("after the last Clear the files hold %d hours and %d first contacts", hours, firsts)
	}
}

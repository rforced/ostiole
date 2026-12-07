package traffic

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
)

// verify checks what the record promises: the counts sum to n, most is the
// largest count and each ring holds the devices of its count, and both
// lists are as long as the pairs held, each by last contact.
func (k *contacts) verify(t *testing.T) {
	t.Helper()
	sum, largest := 0, 0
	for id, d := range k.devs {
		n := len(d.m)
		if n == 0 || d.id != id {
			t.Fatalf("device %q holds %d pairs, id %q", id, n, d.id)
		}
		sum += n
		largest = max(largest, n)
		listed := 0
		var last *contact
		for p := d.head; p != nil; p = p.next {
			if p.dev != d || d.m[p.dest] != p || p.prev != last {
				t.Fatalf("device %q's list is broken at %q", id, p.dest)
			}
			listed++
			last = p
		}
		if listed != n || d.tail != last {
			t.Fatalf("device %q lists %d of %d pairs", id, listed, n)
		}
	}
	if sum != k.n || largest != k.most {
		t.Fatalf("n = %d, most = %d; the devices hold %d, the largest %d", k.n, k.most, sum, largest)
	}
	listed, prev := 0, int64(0)
	var last *contact
	for p := k.oldest; p != nil; p = p.newer {
		if p.older != last || p.last < prev || p.first > p.last {
			t.Fatalf("the list of every pair is broken at %q (first %d, last %d)", p.dest, p.first, p.last)
		}
		listed++
		prev, last = p.last, p
	}
	if listed != k.n || k.newest != last {
		t.Fatalf("the list of every pair holds %d of %d", listed, k.n)
	}
	rung := 0
	for n, head := range k.byCount {
		ring := 0
		for d := head; ; d = d.cnext {
			if len(d.m) != n || d.cnext.cprev != d {
				t.Fatalf("the ring of %d pairs holds a device with %d", n, len(d.m))
			}
			ring++
			if d.cnext == head {
				break
			}
		}
		rung += ring
	}
	if rung != len(k.devs) {
		t.Fatalf("the rings hold %d devices of %d", rung, len(k.devs))
	}
}

func (k *contacts) held() []string {
	var out []string
	for _, d := range k.devs {
		for dest := range d.m {
			out = append(out, d.id+"/"+dest)
		}
	}
	slices.Sort(out)
	return out
}

// touches makes each contact in turn, a second apart, and checks the record
// after every one.
func touches(t *testing.T, k *contacts, now *int64, pairs ...string) {
	t.Helper()
	for _, p := range pairs {
		*now++
		dev, dest, _ := strings.Cut(p, "/")
		k.touch(dev, dest, *now, 0)
		k.verify(t)
	}
}

// At the bound the device holding the most pairs loses its least recently
// contacted, whoever is busy; of two holding as many, the one that got there first.
func TestTheBoundEvictsFromTheDeviceHoldingTheMost(t *testing.T) {
	t.Parallel()
	k := &contacts{size: 5}
	now := int64(1000)
	touches(t, k, &now, "a/1", "a/2", "a/3", "b/1", "c/1")
	touches(t, k, &now, "a/1")
	touches(t, k, &now, "b/2")
	if got, want := k.held(), []string{"a/1", "a/3", "b/1", "b/2", "c/1"}; !slices.Equal(got, want) {
		t.Fatalf("the largest device, idle, keeps %v, want %v", got, want)
	}
	touches(t, k, &now, "c/2")
	if got, want := k.held(), []string{"a/1", "b/1", "b/2", "c/1", "c/2"}; !slices.Equal(got, want) {
		t.Fatalf("a and b hold two, a got there first: %v, want %v", got, want)
	}
	touches(t, k, &now, "d/1")
	if got, want := k.held(), []string{"a/1", "b/2", "c/1", "c/2", "d/1"}; !slices.Equal(got, want) {
		t.Fatalf("b now got there first: %v, want %v", got, want)
	}
	if k.n != 5 {
		t.Errorf("n = %d", k.n)
	}
}

// A device that keeps contacting new destinations evicts its own, and
// another device's pairs stay.
func TestAScanningDeviceEvictsItsOwn(t *testing.T) {
	t.Parallel()
	k := &contacts{size: 6}
	now := int64(1000)
	touches(t, k, &now, "h/1", "h/2", "i/1")
	for i := range 50 {
		touches(t, k, &now, fmt.Sprintf("s/%d", i))
	}
	got := k.held()
	for _, want := range []string{"h/1", "h/2", "i/1"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s was evicted: %v", want, got)
		}
	}
	if len(got) != 6 {
		t.Errorf("holds %v", got)
	}
}

// A week of contacts every hour leaves each list as long as the pairs held,
// and what is not contacted for the memory days goes as the others stay.
func TestAWeekOfHourlyContactsLeavesTheListsTheLengthOfThePairs(t *testing.T) {
	t.Parallel()
	k := &contacts{size: 100}
	const hour, day = int64(3600), int64(86400)
	start := int64(1_000_000)
	k.touch("gone", "x", start, 0)
	for h := range int64(8 * 24) {
		now := start + h*hour
		for _, p := range []string{"a/1", "a/2", "b/1"} {
			k.touch(p[:1], p[2:], now, now-7*day)
		}
		k.expire(now - 7*day)
		k.verify(t)
		want := 3
		if now-start <= 7*day {
			want = 4
		}
		if k.n != want {
			t.Fatalf("hour %d: n = %d, want %d", h, k.n, want)
		}
	}
	if got, want := k.held(), []string{"a/1", "a/2", "b/1"}; !slices.Equal(got, want) {
		t.Fatalf("held %v, want %v", got, want)
	}
	if k.devs["gone"] != nil {
		t.Error("a device that stopped contacting is still held")
	}
	for _, p := range k.devs["a"].m {
		if p.first != start+(8*24-1)*hour-7*day {
			t.Errorf("a pair in use for 8 days has first %d", p.first)
		}
	}
}

// With no room the record keeps nothing, and a contact says nothing.
func TestARecordWithNoRoomHoldsNothing(t *testing.T) {
	t.Parallel()
	k := &contacts{}
	if p, _, fresh := k.touch("a", "1", 1000, 0); p != nil || fresh || k.n != 0 {
		t.Errorf("touch with no size: %v, %v, %d held", p, fresh, k.n)
	}
	k.restore("a", "1", 900, 1000, 0, 1000)
	k.verify(t)
	if k.n != 0 {
		t.Errorf("restore with no size: %d held", k.n)
	}
	k.limit(2)
	touches(t, k, new(int64), "a/1", "a/2", "a/3")
	k.limit(-1)
	k.verify(t)
	if k.n != 0 || k.size != 0 {
		t.Errorf("after a bound of -1: %d held, size %d", k.n, k.size)
	}
	if p, _, _ := k.touch("a", "1", 1000, 0); p != nil || k.n != 0 {
		t.Errorf("touch after it: %v, %d held", p, k.n)
	}
}

func TestLoweringTheBoundEvictsDownToIt(t *testing.T) {
	t.Parallel()
	k := &contacts{size: 10}
	now := int64(1000)
	touches(t, k, &now, "a/1", "a/2", "a/3", "b/1", "b/2", "c/1")
	k.limit(3)
	k.verify(t)
	if k.n != 3 || k.size != 3 {
		t.Fatalf("n = %d, size = %d", k.n, k.size)
	}
	k.limit(0)
	k.verify(t)
	if k.n != 0 || len(k.devs) != 0 || k.most != 0 {
		t.Errorf("after a bound of 0: n %d, devices %d, most %d", k.n, len(k.devs), k.most)
	}
}

func TestParseSeenRefusesWhatItCannotUse(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"no device":      `{"time":"2026-09-27T12:00:00Z","destination":"example.com","first":"2026-09-27T12:00:00Z"}`,
		"no destination": `{"time":"2026-09-27T12:00:00Z","device":"a","first":"2026-09-27T12:00:00Z"}`,
		"no time":        `{"device":"a","destination":"example.com","first":"2026-09-27T12:00:00Z"}`,
		"no first":       `{"time":"2026-09-27T12:00:00Z","device":"a","destination":"example.com"}`,
		"a zero first":   `{"time":"2026-09-27T12:00:00Z","device":"a","destination":"example.com","first":"0001-01-01T00:00:00Z"}`,
		"first after":    `{"time":"2026-09-27T12:00:00Z","device":"a","destination":"example.com","first":"2026-09-27T12:00:01Z"}`,
		"not json":       `{`,
	} {
		if _, _, err := ParseSeen([]byte(line)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	l, at, err := ParseSeen([]byte(`{"time":"2026-09-27T12:00:00Z","device":"a","destination":"example.com","first":"2026-09-26T12:00:00Z"}`))
	if err != nil || !at.Equal(l.Time) || l.Device != "a" || l.Destination != "example.com" {
		t.Errorf("a good line: %+v, %v, %v", l, at, err)
	}
}

// seenRow is the row of the one destination the tests reach, over the longest window.
func seenRow(t *testing.T, r *router) Destination {
	const dest = "198.51.100.7"
	t.Helper()
	rows, _, _ := r.c.Destinations(7*24*time.Hour, "")
	for _, d := range rows {
		if d.Destination == dest {
			return d
		}
	}
	t.Fatalf("no row for %s in %+v", dest, rows)
	return Destination{}
}

// A destination is new to a device for 24 hours from its first contact,
// and every first contact is, a Clear's included.
func TestAFirstContactIsNewForADay(t *testing.T) {
	t.Parallel()
	r := destRouter(t)
	first := r.now.Add(5 * time.Second)
	r.step(5*time.Second, tcp(1, "10.0.0.5", "198.51.100.7", 443, 100, 1000))
	if d := seenRow(t, r); !d.New || !d.FirstSeen.Equal(first) {
		t.Fatalf("at first: %+v", d)
	}
	r.now = first.Add(NewFor - time.Second)
	if d := seenRow(t, r); !d.New {
		t.Errorf("a second short of a day: %+v", d)
	}
	r.now = first.Add(NewFor)
	if d := seenRow(t, r); d.New || !d.FirstSeen.Equal(first) {
		t.Errorf("a day: %+v", d)
	}
	r.c.Clear()
	if rows, _, _ := r.c.Destinations(7*24*time.Hour, ""); len(rows) != 0 {
		t.Fatalf("rows after the Clear: %+v", rows)
	}
	r.step(10*time.Second, tcp(1, "10.0.0.5", "198.51.100.7", 443, 200, 2000))
	if d := seenRow(t, r); !d.New || !d.FirstSeen.Equal(r.now) {
		t.Errorf("right after a Clear: %+v, now %v", d, r.now)
	}
}

// A destination is new for one device and not another, and a new port at a
// known destination is not new.
func TestNewIsPerDeviceAndNotPerPort(t *testing.T) {
	t.Parallel()
	r := destRouter(t)
	first := r.now.Add(5 * time.Second)
	one := tcp(1, "10.0.0.5", "198.51.100.7", 443, 100, 1000)
	r.step(5*time.Second, one)
	r.step(30*time.Hour, one,
		tcp(2, "10.0.0.6", "198.51.100.7", 443, 50, 60),
		tcp(3, "10.0.0.5", "198.51.100.7", 8443, 5, 5))
	rows, _, _ := r.c.Destinations(7*24*time.Hour, "")
	got := map[string]Destination{}
	for _, d := range rows {
		got[fmt.Sprintf("%s %d", d.Device, d.Port)] = d
	}
	if len(got) != 3 {
		t.Fatalf("rows = %+v", rows)
	}
	if d := got["10.0.0.5 443"]; d.New || !d.FirstSeen.Equal(first) {
		t.Errorf("the first device, first port: %+v", d)
	}
	if d := got["10.0.0.5 8443"]; d.New || !d.FirstSeen.Equal(first) {
		t.Errorf("the first device, a new port: %+v", d)
	}
	if d := got["10.0.0.6 443"]; !d.New || !d.FirstSeen.Equal(r.now) {
		t.Errorf("another device, the same destination: %+v", d)
	}
}

// A connection a device did not open is a peer, not a destination it reached.
func TestAnInboundPeerIsNotRecorded(t *testing.T) {
	t.Parallel()
	r := destRouter(t)
	r.step(5*time.Second, flow(1, "198.51.100.7", "203.0.113.2", "10.0.0.5", 100, 1000))
	d := seenRow(t, r)
	if d.New || !d.FirstSeen.IsZero() || r.c.contacts.n != 0 {
		t.Errorf("an inbound peer: %+v, %d pairs", d, r.c.contacts.n)
	}
	if got := lines(&r.c.seenRecs); len(got) != 0 {
		t.Errorf("lines for it: %+v", got)
	}
}

// With the memory days at one, a pair in use every hour is not new, as its
// first contact is never older than the day it can be seen for.
func TestAPairInUseEveryHourIsNotNewWithADayOfMemory(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true}
	r.cfg.System.Logging.Days = 1
	r.c.follow(r.now)
	r.step(0)
	bytes := uint64(100)
	for range 30 {
		bytes += 100
		r.step(time.Hour, tcp(1, "10.0.0.5", "198.51.100.7", 443, bytes, bytes*10))
	}
	d := seenRow(t, r)
	if d.New || !d.FirstSeen.Equal(r.now.Add(-24*time.Hour)) {
		t.Errorf("in use for 30 hours with a day of memory: %+v, now %v", d, r.now)
	}
}

// A pair in use for longer than the memory days is reported, written and
// restored with a first no older than the horizon.
func TestFirstIsNeverOlderThanTheMemoryDays(t *testing.T) {
	t.Parallel()
	r := destRouter(t)
	keep := r.cfg.System.Logging.MemoryKeep()
	start := r.now
	bytes := uint64(100)
	for range 9 * 24 {
		bytes += 100
		r.step(time.Hour, tcp(1, "10.0.0.5", "198.51.100.7", 443, bytes, bytes*10))
	}
	d := seenRow(t, r)
	if d.New || d.FirstSeen.Before(r.now.Add(-keep)) || !d.FirstSeen.After(start) {
		t.Errorf("reported: %+v, now %v", d, r.now)
	}
	written := lines(&r.c.seenRecs)
	if len(written) < 9 {
		t.Fatalf("a line a day for 9 days, got %d", len(written))
	}
	for _, l := range written {
		if l.First.Before(l.Time.Add(-keep)) || l.First.After(l.Time) {
			t.Errorf("line at %v has first %v", l.Time, l.First)
		}
	}

	fresh := destRouter(t)
	fresh.now = r.now
	fresh.c.BeginRestore(fresh.now)
	for _, l := range written {
		l.First = start
		fresh.c.RestoreSeen(l, fresh.now)
	}
	fresh.c.EndRestore(fresh.now)
	p := fresh.c.contacts.get("10.0.0.5", "198.51.100.7")
	if p == nil || p.first < fresh.now.Add(-keep).Unix() {
		t.Fatalf("restored %+v", p)
	}
}

// A restore from lines rebuilds first and last, keeps the earliest first
// and the latest last, and holds the bound.
func TestRestoreSeenRebuildsFirstAndLast(t *testing.T) {
	t.Parallel()
	r := destRouter(t)
	r.cfg.Traffic.Destinations.Entries = 3
	day := 24 * time.Hour
	at := func(d time.Duration) time.Time { return r.now.Add(-d) }
	r.c.BeginRestore(r.now)
	for _, l := range []SeenLine{
		{Time: at(3 * day), Device: "a", Destination: "x", First: at(3 * day)},
		{Time: at(60 * time.Hour), Device: "b", Destination: "y", First: at(60 * time.Hour)},
		{Time: at(2 * day), Device: "a", Destination: "x", First: at(4 * day)},
		{Time: at(36 * time.Hour), Device: "b", Destination: "z", First: at(36 * time.Hour)},
		{Time: at(1 * day), Device: "a", Destination: "x", First: at(3 * day)},
		{Time: at(12 * time.Hour), Device: "b", Destination: "w", First: at(12 * time.Hour)},
	} {
		r.c.RestoreSeen(l, r.now)
		r.c.contacts.verify(t)
	}
	r.c.EndRestore(r.now)
	if got, want := r.c.contacts.held(), []string{"a/x", "b/w", "b/z"}; !slices.Equal(got, want) {
		t.Fatalf("held %v, want %v", got, want)
	}
	p := r.c.contacts.get("a", "x")
	if p.first != at(4*day).Unix() || p.last != at(1*day).Unix() {
		t.Errorf("a/x first %v last %v", time.Unix(p.first, 0), time.Unix(p.last, 0))
	}
	if got := lines(&r.c.seenRecs); len(got) != 0 {
		t.Errorf("a restore wrote %d lines", len(got))
	}
}

// One line at first contact, none for the rest of the day, one at the
// first contact of each later UTC day.
func TestALineIsWrittenAtFirstContactAndOnceADayAfter(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true}
	r.now = time.Date(2026, 9, 27, 22, 0, 0, 0, time.UTC)
	r.c.follow(r.now)
	r.step(0)
	bytes := uint64(0)
	moved := func(d time.Duration) {
		bytes += 100
		r.step(d, tcp(1, "10.0.0.5", "198.51.100.7", 443, bytes, bytes))
	}
	moved(5 * time.Second)
	moved(30 * time.Minute)
	if got := lines(&r.c.seenRecs); len(got) != 1 || got[0].Device != "10.0.0.5" || got[0].Destination != "198.51.100.7" ||
		!got[0].First.Equal(got[0].Time) {
		t.Fatalf("the first day: %+v", got)
	}
	moved(90 * time.Minute)
	moved(time.Hour)
	if got := lines(&r.c.seenRecs); len(got) != 2 || got[1].Time.Day() != 28 {
		t.Fatalf("the second day: %+v", got)
	}
	moved(5 * time.Hour)
	moved(24 * time.Hour)
	if got := lines(&r.c.seenRecs); len(got) != 3 || got[2].Time.Day() != 29 || !got[2].First.Equal(got[0].First) {
		t.Fatalf("the third day: %+v", got)
	}
}

// A device that stops contacting is gone after the memory days on a router
// that counts nothing more, as follow sweeps it.
func TestAnIdlePairGoesAfterTheMemoryDaysEvenWhenNothingIsCounted(t *testing.T) {
	t.Parallel()
	r := destRouter(t)
	r.step(5*time.Second, tcp(1, "10.0.0.5", "198.51.100.7", 443, 100, 1000))
	keep := r.cfg.System.Logging.MemoryKeep()
	r.now = r.now.Add(keep - time.Hour)
	r.c.follow(r.now)
	if r.c.contacts.n != 1 {
		t.Fatalf("a pair idle for less than the days: %d held", r.c.contacts.n)
	}
	r.now = r.now.Add(2 * time.Hour)
	r.c.follow(r.now)
	r.c.contacts.verify(t)
	if r.c.contacts.n != 0 || len(r.c.contacts.devs) != 0 {
		t.Errorf("an idle pair is held: %v", r.c.contacts.held())
	}
}

// Lowering entries evicts at the next follow.
func TestLoweringEntriesEvictsAtTheNextFollow(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true, Entries: 5}
	r.c.follow(r.now)
	r.step(0)
	r.step(5*time.Second,
		tcp(1, "10.0.0.5", "198.51.100.1", 443, 1, 1), tcp(2, "10.0.0.5", "198.51.100.2", 443, 1, 1),
		tcp(3, "10.0.0.5", "198.51.100.3", 443, 1, 1), tcp(4, "10.0.0.6", "198.51.100.4", 443, 1, 1),
		tcp(5, "10.0.0.7", "198.51.100.5", 443, 1, 1))
	if r.c.contacts.n != 5 {
		t.Fatalf("held %v", r.c.contacts.held())
	}
	r.cfg.Traffic.Destinations.Entries = 2
	r.c.follow(r.now)
	r.c.contacts.verify(t)
	if r.c.contacts.n != 2 {
		t.Errorf("held %v after lowering to 2", r.c.contacts.held())
	}
}

// A connection open while destinations go off and on again within the hour is
// counted afresh: it is a first contact, and it is named by the DNS answers
// of the new run, not the name it had before.
func TestSwitchingDestinationsOffAndOnCountsOpenConnectionsAgain(t *testing.T) {
	t.Parallel()
	r := destRouter(t)
	r.c.Names().Answered(netip.MustParseAddr("10.0.0.5"), "example.com", []netip.Addr{netip.MustParseAddr("198.51.100.7")}, r.now)
	r.step(5*time.Second, tcp(1, "10.0.0.5", "198.51.100.7", 443, 100, 1000))
	if d := rowsOf(r, time.Hour, "")["10.0.0.5 example.com"]; d.Connections != 1 {
		t.Fatalf("before: %+v", d)
	}

	r.cfg.Traffic.Destinations.Enabled = false
	r.c.follow(r.now)
	for id, s := range r.c.flows {
		if s.dest != [2]*destKey{} || s.hour != [2]int64{} {
			t.Errorf("flow %d keeps %+v while destinations are off", id, s)
		}
	}
	r.cfg.Traffic.Destinations.Enabled = true
	r.c.follow(r.now)
	r.step(10*time.Second, tcp(1, "10.0.0.5", "198.51.100.7", 443, 200, 2000))
	d := seenRow(t, r)
	if d.Connections != 1 || !d.New || !d.FirstSeen.Equal(r.now) || d.Up != 100 {
		t.Errorf("after: %+v, now %v", d, r.now)
	}
	if got := lines(&r.c.seenRecs); len(got) != 1 {
		t.Errorf("lines for the contact: %+v", got)
	}
}

// A clock set back leaves pairs from the future; they are pulled back to
// now, so the list stays in order and what is idle still expires.
func TestAClockSetBackDoesNotStallTheExpiry(t *testing.T) {
	t.Parallel()
	k := &contacts{size: 10}
	k.touch("a", "1", 10_000, 0)
	k.touch("b", "1", 10_100, 0)
	k.verify(t)
	k.touch("c", "1", 100, 0)
	k.verify(t)
	if a, b := k.get("a", "1"), k.get("b", "1"); a.last != 100 || b.last != 100 || a.first > 100 || b.first > 100 {
		t.Errorf("a %+v, b %+v", a, b)
	}
	k.expire(101)
	k.verify(t)
	if k.n != 0 {
		t.Errorf("held %v", k.held())
	}
	k.touch("a", "1", 10_000, 0)
	k.rewind(500)
	k.verify(t)
	if p := k.get("a", "1"); p.last != 500 || p.first != 500 {
		t.Errorf("rewound to %+v", p)
	}
}

// After the clock is set back a line never has a first after its time, and a
// pair from the future is first seen now. A connection that ends is counted
// whatever the clock says, which is how a contact can arrive out of order.
func TestAClockSetBackWritesLinesTheRestoreAccepts(t *testing.T) {
	t.Parallel()
	r := destRouter(t)
	r.step(5*time.Second, tcp(1, "10.0.0.5", "198.51.100.7", 443, 100, 100))
	r.step(30*time.Hour, tcp(1, "10.0.0.5", "198.51.100.7", 443, 200, 200))
	r.now = r.now.Add(-48 * time.Hour)
	r.c.end(tcp(9, "10.0.0.5", "198.51.100.7", 443, 10, 10))
	written := lines(&r.c.seenRecs)
	if len(written) < 2 {
		t.Fatalf("lines = %+v", written)
	}
	for _, l := range written {
		raw, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ParseSeen(raw); err != nil {
			t.Errorf("line %s: %v", raw, err)
		}
	}
	if d := seenRow(t, r); !d.New || d.FirstSeen.After(r.now) {
		t.Errorf("after the clock was set back: %+v, now %v", d, r.now)
	}
	r.c.contacts.verify(t)
}

// A restore counts from when it began, however long it takes: a line at the
// edge of the memory days is kept with a first no later than its time, one
// from the future is taken as now, and lines out of order keep the list in order.
func TestRestoreSeenCountsFromWhenTheRestoreBegan(t *testing.T) {
	t.Parallel()
	r := destRouter(t)
	keep := r.cfg.System.Logging.MemoryKeep()
	started := r.now
	r.c.BeginRestore(started)
	r.now = started.Add(10 * time.Second)
	edge := started.Add(-keep + 5*time.Second)
	r.c.RestoreSeen(SeenLine{Time: edge, Device: "a", Destination: "x", First: started.Add(-keep - time.Hour)}, started)
	r.c.RestoreSeen(SeenLine{Time: started.Add(-keep - time.Second), Device: "a", Destination: "old", First: started.Add(-keep - time.Hour)}, started)
	r.c.RestoreSeen(SeenLine{Time: started.Add(time.Hour), Device: "b", Destination: "y", First: started.Add(time.Hour)}, started)
	r.c.RestoreSeen(SeenLine{Time: started.Add(-time.Hour), Device: "c", Destination: "z", First: started.Add(-2 * time.Hour)}, started)
	r.c.contacts.verify(t)
	if got, want := r.c.contacts.held(), []string{"a/x", "b/y", "c/z"}; !slices.Equal(got, want) {
		t.Fatalf("held %v, want %v", got, want)
	}
	if p := r.c.contacts.get("a", "x"); p.first != started.Add(-keep).Unix() || p.last != edge.Unix() {
		t.Errorf("a/x first %v last %v", time.Unix(p.first, 0), time.Unix(p.last, 0))
	}
	if p := r.c.contacts.get("b", "y"); p.first != started.Unix() || p.last != started.Unix() {
		t.Errorf("b/y first %v last %v", time.Unix(p.first, 0), time.Unix(p.last, 0))
	}
	if p := r.c.contacts.get("c", "z"); p.last != started.Unix() {
		t.Errorf("c/z, restored out of order, last %v", time.Unix(p.last, 0))
	}
	r.c.EndRestore(started)
	r.c.contacts.verify(t)
}

// A pair that crossed the memory days since the last sweep is not reported
// with a first contact: it is about to be forgotten.
func TestAPairPastTheMemoryDaysIsNotReported(t *testing.T) {
	t.Parallel()
	r := destRouter(t)
	r.step(5*time.Second, tcp(1, "10.0.0.5", "198.51.100.7", 443, 100, 1000))
	seen := r.now
	r.now = seen.Add(r.cfg.System.Logging.MemoryKeep() - time.Second)
	if d := seenRow(t, r); d.FirstSeen.IsZero() {
		t.Fatalf("a second before the horizon: %+v", d)
	}
	r.now = seen.Add(r.cfg.System.Logging.MemoryKeep() + time.Second)
	if d := seenRow(t, r); !d.FirstSeen.IsZero() || d.New {
		t.Errorf("a second after: %+v", d)
	}
}

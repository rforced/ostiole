package traffic

import (
	"encoding/json"
	"errors"
	"time"
)

const (
	// SeenFile is the log of first contacts in the files.
	SeenFile = "destinations-seen"
	// SeenFileVersion is the format of its lines.
	SeenFileVersion = 1
	// NewFor is how long a destination is new to a device after its first contact.
	NewFor = 24 * time.Hour
)

// SeenLine is a pair of device and destination as the files keep it: the
// pair's first contact of a UTC day, and when it first made contact, never
// more than the memory days before the line.
type SeenLine struct {
	Time        time.Time `json:"time"`
	Device      string    `json:"device"`
	Destination string    `json:"destination"`
	First       time.Time `json:"first"`
}

// ParseSeen reads a line for logfile.Stream. It refuses one without its
// device, destination or time, with a zero first, or with a first after its time.
func ParseSeen(line []byte) (SeenLine, time.Time, error) {
	var l SeenLine
	if err := json.Unmarshal(line, &l); err != nil {
		return SeenLine{}, time.Time{}, err
	}
	if l.Device == "" || l.Destination == "" || l.Time.IsZero() {
		return SeenLine{}, time.Time{}, errors.New("a first contact line without its device, destination or time")
	}
	if l.First.IsZero() || l.First.After(l.Time) {
		return SeenLine{}, time.Time{}, errors.New("a first contact line with no first contact, or one after its time")
	}
	return l, l.Time, nil
}

// contacts is the record of which destination each device has reached and
// since when, bounded to size pairs. Every pair is in two lists, its
// device's and the one of all pairs, each by last contact, so a contact,
// an eviction and an expiry are pointer moves. The devices are in rings by
// how many pairs they hold, so the one with the most is found without a scan.
type contacts struct {
	devs           map[string]*contactDevice
	n, size        int
	oldest, newest *contact
	byCount        map[int]*contactDevice
	most           int
}

type contactDevice struct {
	id           string
	m            map[string]*contact
	head, tail   *contact
	cprev, cnext *contactDevice
}

type contact struct {
	dev          *contactDevice
	dest         string
	first, last  int64
	prev, next   *contact
	older, newer *contact
}

func (k *contacts) get(dev, dest string) *contact {
	if d := k.devs[dev]; d != nil {
		return d.m[dest]
	}
	return nil
}

// touch records a contact of dev with dest at now, a pair's first contact
// kept no further back than cut. It says when the pair was last contacted
// before, and whether it is new to the record.
func (k *contacts) touch(dev, dest string, now, cut int64) (p *contact, prev int64, fresh bool) {
	k.rewind(now)
	if p = k.get(dev, dest); p != nil {
		prev = p.last
		p.first, p.last = max(p.first, cut), now
		k.raise(p)
		return p, prev, false
	}
	p = k.add(dev, dest, now, now)
	return p, 0, p != nil
}

// restore takes a pair from the files at now: its first contact the earliest
// the files and memory know, no further back than cut, and its last the
// latest, no later than now. A line from before cut is not taken.
func (k *contacts) restore(dev, dest string, first, last, cut, now int64) {
	k.rewind(now)
	last = min(last, now)
	if last < cut {
		return
	}
	first = min(first, last)
	if p := k.get(dev, dest); p != nil {
		if last > p.last {
			p.last = k.ordered(last)
			k.raise(p)
		}
		p.first = max(min(p.first, first), cut)
		return
	}
	k.add(dev, dest, max(first, cut), k.ordered(last))
}

// rewind sets back every pair last contacted after now, which is what a
// clock set back leaves, so the lists stay in the order of last contact and
// expire never waits behind a pair from the future.
func (k *contacts) rewind(now int64) {
	for p := k.newest; p != nil && p.last > now; p = p.older {
		p.last = now
		p.first = min(p.first, now)
	}
}

// ordered is t, or the last contact of the newest pair when that is later,
// for a line restored out of order.
func (k *contacts) ordered(t int64) int64 {
	if k.newest != nil && k.newest.last > t {
		return k.newest.last
	}
	return t
}

// add makes room for a pair, evicting from the device holding the most,
// and puts the pair at the back of both lists. With no room at all it
// keeps nothing and gives nil.
func (k *contacts) add(dev, dest string, first, last int64) *contact {
	if k.size <= 0 {
		return nil
	}
	for k.n > 0 && k.n >= k.size {
		k.remove(k.byCount[k.most].head)
	}
	d := k.devs[dev]
	n := 0
	if d == nil {
		if k.devs == nil {
			k.devs, k.byCount = map[string]*contactDevice{}, map[int]*contactDevice{}
		}
		d = &contactDevice{id: dev, m: map[string]*contact{}}
		k.devs[dev] = d
	} else {
		n = len(d.m)
		k.leave(d, n)
	}
	p := &contact{dev: d, dest: dest, first: first, last: last}
	d.m[dest] = p
	k.link(p)
	k.n++
	k.join(d, n+1)
	return p
}

// remove drops a pair: for an eviction, an expiry and a lowered bound alike.
func (k *contacts) remove(p *contact) {
	d := p.dev
	n := len(d.m)
	k.unlink(p)
	delete(d.m, p.dest)
	k.n--
	k.leave(d, n)
	if n == 1 {
		delete(k.devs, d.id)
		return
	}
	k.join(d, n-1)
}

// expire drops every pair not contacted since cut.
func (k *contacts) expire(cut int64) {
	for k.oldest != nil && k.oldest.last < cut {
		k.remove(k.oldest)
	}
}

// limit evicts down to size pairs.
func (k *contacts) limit(size int) {
	size = max(size, 0)
	k.size = size
	for k.n > size && k.n > 0 {
		k.remove(k.byCount[k.most].head)
	}
}

// raise moves a pair to the back of both lists.
func (k *contacts) raise(p *contact) {
	if k.newest == p {
		return
	}
	k.unlink(p)
	k.link(p)
}

func (k *contacts) link(p *contact) {
	d := p.dev
	p.prev, p.next = d.tail, nil
	if d.tail != nil {
		d.tail.next = p
	} else {
		d.head = p
	}
	d.tail = p
	p.older, p.newer = k.newest, nil
	if k.newest != nil {
		k.newest.newer = p
	} else {
		k.oldest = p
	}
	k.newest = p
}

func (k *contacts) unlink(p *contact) {
	d := p.dev
	if p.prev != nil {
		p.prev.next = p.next
	} else {
		d.head = p.next
	}
	if p.next != nil {
		p.next.prev = p.prev
	} else {
		d.tail = p.prev
	}
	if p.older != nil {
		p.older.newer = p.newer
	} else {
		k.oldest = p.newer
	}
	if p.newer != nil {
		p.newer.older = p.older
	} else {
		k.newest = p.older
	}
	p.prev, p.next, p.older, p.newer = nil, nil, nil, nil
}

// join puts d at the end of the ring of devices holding n pairs, which is
// the order they reached that count in.
func (k *contacts) join(d *contactDevice, n int) {
	if head := k.byCount[n]; head == nil {
		d.cprev, d.cnext = d, d
		k.byCount[n] = d
	} else {
		tail := head.cprev
		d.cprev, d.cnext = tail, head
		tail.cnext, head.cprev = d, d
	}
	k.most = max(k.most, n)
}

// leave takes d out of the ring of devices holding n pairs. The count is
// about to change by one, so when the ring was the largest and is now
// empty, most is the count below, where d goes next.
func (k *contacts) leave(d *contactDevice, n int) {
	if d.cnext == d {
		delete(k.byCount, n)
		if n == k.most {
			k.most = n - 1
		}
	} else {
		if k.byCount[n] == d {
			k.byCount[n] = d.cnext
		}
		d.cprev.cnext, d.cnext.cprev = d.cnext, d.cprev
	}
	d.cprev, d.cnext = nil, nil
}

// reset forgets every pair.
func (k *contacts) reset() { *k = contacts{size: k.size} }

// contact records that a device opened a connection to a destination,
// and has a line written the first time the pair is reached on a UTC day.
// The caller holds c.mu.
func (c *Counter) contact(dev, dest string, now time.Time) {
	t := now.Unix()
	p, prev, fresh := c.contacts.touch(dev, dest, t, now.Add(-c.destKeep).Unix())
	if p == nil {
		return
	}
	if fresh || prev/86400 != t/86400 {
		at := now.UTC()
		c.seenRecs.push(at, SeenLine{Time: at, Device: dev, Destination: dest, First: time.Unix(p.first, 0).UTC()})
	}
}

// ClearSeen forgets which destinations each device has reached, so every
// one is new on its next contact.
func (c *Counter) ClearSeen() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forgetSeen()
}

// forgetSeen drops the record and the lines waiting for the files. The
// caller holds c.mu.
func (c *Counter) forgetSeen() {
	c.contacts.reset()
	c.seenRecs.reset()
}

// RestoreSeen puts back a pair from its file, as of when the restore began.
// It is for a restore, after BeginRestore.
func (c *Counter) RestoreSeen(l SeenLine, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.destOn {
		return
	}
	c.contacts.restore(l.Device, l.Destination, l.First.Unix(), l.Time.Unix(), now.Add(-c.destKeep).Unix(), now.Unix())
}

package server

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ostiole/internal/logfile"
	"ostiole/internal/logring"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/services"
)

const (
	// DevicesSeenFile is the log of first sightings in the files.
	DevicesSeenFile = "devices-seen"
	// DevicesSeenVersion is the format of its lines.
	DevicesSeenVersion = 1
	// devicesSeenCap is the most devices remembered, and the most sightings kept.
	devicesSeenCap = 2000
	// devicesSeenEvery is how often the lease file is read.
	devicesSeenEvery = 5 * time.Minute
)

// DeviceSighting is the first time a device was seen: its key, and in the
// stamp the time and the number the files keep.
type DeviceSighting struct {
	logring.Stamp
	Key string `json:"key"`
}

// SightingLog is the sightings in memory.
type SightingLog = logring.Ring[DeviceSighting, *DeviceSighting]

// DevicesSeenSettings sizes the sightings in a configuration.
func DevicesSeenSettings(c *model.Config) (int, time.Duration) {
	return devicesSeenCap, c.System.Logging.MemoryKeep()
}

// DevicesSeen remembers which devices the lease file has held and when each
// was first seen, so a report can list the new ones. It is in memory; the
// sightings reach the log files only while the administrator has them on.
type DevicesSeen struct {
	// Config is the configuration the router runs, and Leases reads the lease
	// file. Links, when set, finds the interface of an IPv6 lease from the
	// addresses on the links. OnPass, when set, is called after each read.
	Config func() *model.Config
	Leases func() ([]services.Lease, error)
	Links  func() ([]network.Link, error)
	OnPass func()
	// Clock is time.Now when nil.
	Clock func() time.Time

	ring *SightingLog
	// cleared is the number of the newest sighting dropped on purpose.
	cleared atomic.Uint64

	mu sync.Mutex
	// known has every device the lease file held, by key. A device known from
	// the first read has no first time.
	known map[string]*knownDevice
	// loaded says the sightings read back from the files are in known, and
	// seeded that a lease file with a lease in it has been read since the start,
	// or since the set was last forgotten.
	loaded, seeded bool
	// begun is where the sightings are complete from: the oldest sighting the
	// files gave back, or else the read that seeded the set. Zero until then.
	begun time.Time
}

type knownDevice struct {
	// first is when it was first seen; zero when it was known at the first
	// read, or after a Clear.
	first time.Time
	// seen is when the lease file last held it.
	seen time.Time
}

// NewDevicesSeen returns an empty set that reads leases and the configuration
// from the given sources.
func NewDevicesSeen(config func() *model.Config, leases func() ([]services.Lease, error)) *DevicesSeen {
	return &DevicesSeen{
		Config: config, Leases: leases,
		ring:  logring.New[DeviceSighting, *DeviceSighting](devicesSeenCap, model.Logging{}.MemoryKeep()),
		known: map[string]*knownDevice{},
	}
}

// Ring is the sightings in memory, for the read-back of their files.
func (d *DevicesSeen) Ring() *SightingLog { return d.ring }

// Files describes the sightings to the writer: they are kept while the
// log-files switch is on and DHCP is served, and the files go when either
// stops. What forget and clear drop is no loss to the files.
func (d *DevicesSeen) Files() logfile.Log {
	l := d.ring.Files(DevicesSeenFile, DevicesSeenVersion, func(c *model.Config) bool {
		return c.System.Logging.Files.Enabled && len(c.ActiveDHCP())+len(c.ActiveDHCPv6()) > 0
	})
	l.Cleared = d.cleared.Load
	return l
}

func (d *DevicesSeen) now() time.Time {
	if d.Clock != nil {
		return d.Clock()
	}
	return time.Now()
}

// Run reads the lease file every five minutes while DHCP is served, until ctx
// ends.
func (d *DevicesSeen) Run(ctx context.Context) {
	tick := time.NewTicker(devicesSeenEvery)
	defer tick.Stop()
	for {
		d.pass()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (d *DevicesSeen) pass() {
	cfg := d.Config()
	if cfg == nil {
		return
	}
	if len(cfg.ActiveDHCP())+len(cfg.ActiveDHCPv6()) == 0 {
		d.forget()
		return
	}
	leases, err := d.Leases()
	if err != nil {
		return
	}
	var links []network.Link
	if d.Links != nil && slices.ContainsFunc(leases, func(l services.Lease) bool { return l.Family == 6 }) {
		// Without the links the IPv6 leases cannot be placed, and a read that
		// misplaced them would report devices that are not new.
		if links, err = d.Links(); err != nil {
			return
		}
	}
	d.ring.Configure(DevicesSeenSettings(cfg))
	d.observe(leaseDeviceKeys(cfg, leases, links), d.now(), cfg.System.Logging.MemoryKeep())
	if d.OnPass != nil {
		d.OnPass()
	}
}

// forget drops every device and sighting the set holds, as a Clear does: with
// no DHCP served the keys have nothing to be checked against and none should
// stay in memory, and when it is served again the next read seeds the set
// anew, so no device is sighted twice.
func (d *DevicesSeen) forget() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dropSightings()
	if len(d.known) > 0 || d.seeded {
		d.known, d.seeded, d.begun = map[string]*knownDevice{}, false, time.Time{}
	}
}

// deviceKey is the lease's client as one key: a MAC in lower case without
// separators. A DUID that holds a MAC is that MAC, so a client served over
// both families is one device; any other DUID is its own key. Empty when the
// lease names no client.
func deviceKey(l services.Lease) string {
	id := l.MAC
	if l.Family == 6 || id == "" {
		id = l.ClientID
	}
	hx := strings.Map(func(r rune) rune {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f':
			return r
		case r >= 'A' && r <= 'F':
			return r + 'a' - 'A'
		case r == ':' || r == '-':
			return -1
		}
		return '?'
	}, id)
	if hx == "" || strings.Contains(hx, "?") {
		return ""
	}
	switch {
	case len(hx) == 28 && strings.HasPrefix(hx, "00010001"):
		return hx[16:]
	case len(hx) == 20 && strings.HasPrefix(hx, "00030001"):
		return hx[8:]
	}
	return hx
}

// leaseDeviceKeys is the key of each lease, in the order of leases: the
// interface it was served on and a bar, then the client as deviceKey has it,
// so a MAC copied onto another VLAN is another device. An IPv4 lease whose
// interface cannot be told has the client alone. An IPv6 lease is placed only
// by the prefix of a link a DHCPv6 server runs on; one that no prefix holds is
// stale or foreign and has no key, so a key never changes with the lease of
// another family. A lease that names no client has an empty key.
func leaseDeviceKeys(cfg *model.Config, leases []services.Lease, links []network.Link) []string {
	var prefixes []namedPrefix
	if cfg != nil {
		served := map[string]bool{}
		for _, sc := range cfg.ActiveDHCPv6() {
			served[sc.Interface] = true
		}
		prefixes = v6Prefixes(links, served)
	}
	keys := make([]string, len(leases))
	for i, l := range leases {
		client := deviceKey(l)
		ip, err := netip.ParseAddr(l.IP)
		if client == "" || err != nil {
			continue
		}
		var iface string
		switch {
		case l.Family == 4 && cfg != nil:
			iface, _ = cfg.InterfaceFor(ip)
		case l.Family == 6:
			if iface = prefixOf(prefixes, ip.Unmap()); iface == "" {
				continue
			}
		}
		keys[i] = client
		if iface != "" {
			keys[i] = iface + "|" + client
		}
	}
	return keys
}

// splitDeviceKey is the interface and the client of a key; the interface is
// empty when the key has none.
func splitDeviceKey(key string) (iface, client string) {
	if iface, client, ok := strings.Cut(key, "|"); ok {
		return iface, client
	}
	return "", key
}

// load takes the sightings read back from the files, before the first read of
// the lease file. The caller holds d.mu.
func (d *DevicesSeen) load() {
	if d.loaded {
		return
	}
	d.loaded = true
	for _, s := range d.ring.Recent(0) {
		d.known[s.Key] = &knownDevice{first: s.Time, seen: s.Time}
		if d.begun.IsZero() || s.Time.Before(d.begun) {
			d.begun = s.Time
		}
	}
}

// observe is one read of the lease file, as the keys of its leases. The first
// read with a lease in it seeds the set and records nothing; a key met
// afterwards for the first time is a sighting.
func (d *DevicesSeen) observe(keys []string, now time.Time, keep time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.load()
	present := map[string]bool{}
	var uniq []string
	for _, key := range keys {
		if key != "" && !present[key] {
			present[key] = true
			uniq = append(uniq, key)
		}
	}
	if !d.seeded && len(uniq) == 0 {
		return
	}
	var fresh []string
	for _, key := range uniq {
		if k := d.known[key]; k != nil {
			k.seen = now
		} else {
			fresh = append(fresh, key)
		}
	}
	if !d.seeded {
		for _, key := range fresh {
			d.known[key] = &knownDevice{seen: now}
		}
		d.seeded = true
		if d.begun.IsZero() {
			d.begun = now
		}
		fresh = nil
	}
	for key, k := range d.known {
		if !present[key] && now.Sub(k.seen) > keep {
			delete(d.known, key)
		}
	}
	for _, key := range fresh {
		if len(d.known) >= devicesSeenCap && !d.evict(now) {
			continue
		}
		d.known[key] = &knownDevice{first: now, seen: now}
		d.ring.AddAt(now, DeviceSighting{Key: key})
	}
}

// evict drops the device the lease file has not held for the longest. One it
// holds now is never dropped, and then there is no room. The caller holds d.mu.
func (d *DevicesSeen) evict(now time.Time) bool {
	oldest, at := "", now
	for key, k := range d.known {
		if k.seen.Before(at) {
			oldest, at = key, k.seen
		}
	}
	if oldest == "" {
		return false
	}
	delete(d.known, oldest)
	return true
}

// seenSighting is a device first seen at a time.
type seenSighting struct {
	Key   string
	First time.Time
}

// sightings are the devices first seen in [from, to), oldest first, and from
// when the set knows them: later than from after a start, or a Clear, that
// came after it. Before the lease file has been read since then, the set has
// watched nothing and says so, as from now.
func (d *DevicesSeen) sightings(from, to time.Time) (list []seenSighting, since time.Time, short bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.seeded {
		return nil, d.now(), true
	}
	for _, s := range d.ring.Recent(0) {
		if !s.Time.Before(from) && s.Time.Before(to) {
			list = append(list, seenSighting{Key: s.Key, First: s.Time})
		}
	}
	slices.Reverse(list)
	since = from
	if d.begun.After(from) {
		since, short = d.begun, true
	}
	return list, since, short
}

// clear forgets every sighting, first time and device. The next read of the
// lease file seeds the set again from the leases of the day, so the devices
// that left are gone and the ones still here do not look new.
func (d *DevicesSeen) clear() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dropSightings()
	d.known, d.seeded, d.begun = map[string]*knownDevice{}, false, time.Time{}
}

// dropSightings empties the ring and says to the files' writer that what it
// held was let go on purpose. The caller holds d.mu.
func (d *DevicesSeen) dropSightings() {
	d.cleared.Store(d.ring.Newest())
	d.ring.Clear()
}

// clearDevicesSeen is the Clear of the first sightings: the set, and
// everything kept from it.
func (a *api) clearDevicesSeen() {
	if a.seen != nil {
		a.seen.clear()
	}
	a.clearReports()
}

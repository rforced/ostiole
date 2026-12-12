package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"ostiole/internal/logfile"
	"ostiole/internal/logring"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/services"
)

func v4Lease(mac string) services.Lease {
	return services.Lease{MAC: mac, IP: "192.0.2.10", Family: 4}
}

func v6Lease(duid string) services.Lease {
	return services.Lease{IP: "2001:db8::10", ClientID: duid, Family: 6}
}

func newSeen(now *time.Time) *DevicesSeen {
	d := NewDevicesSeen(nil, nil)
	d.Clock = func() time.Time { return *now }
	return d
}

const keepWeek = 7 * 24 * time.Hour

// see is one read of the lease file as the keys of leases that name no interface.
func (d *DevicesSeen) see(leases []services.Lease, now time.Time) {
	d.observe(leaseDeviceKeys(nil, leases, nil), now, keepWeek)
}

func sightedKeys(d *DevicesSeen) []string {
	list, _, _ := d.sightings(time.Time{}, time.Now().Add(100*365*24*time.Hour))
	keys := make([]string, len(list))
	for i, s := range list {
		keys[i] = s.Key
	}
	return keys
}

// A lease is one key: a MAC in lower case without separators, and a DUID that
// holds a MAC is that MAC, so a client served over both families is one device.
func TestDeviceKey(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		lease services.Lease
		want  string
	}{
		"v4":         {v4Lease("00:00:5E:00:53:99"), "00005e005399"},
		"v4 dashes":  {v4Lease("00-00-5e-00-53-99"), "00005e005399"},
		"duid-llt":   {v6Lease("00:01:00:01:2b:00:00:01:00:00:5e:00:53:99"), "00005e005399"},
		"duid-ll":    {v6Lease("00:03:00:01:00:00:5e:00:53:99"), "00005e005399"},
		"other duid": {v6Lease("00:02:00:00:ab:0d:41:42:43"), "00020000ab0d414243"},
		"no client":  {v6Lease(""), ""},
		"not hex":    {v4Lease("printer"), ""},
	} {
		if got := deviceKey(tc.lease); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// The first read with a lease in it seeds the set and records nothing; one
// without a lease is not the first read; a device met afterwards is a
// sighting once, a dual-stack client included.
func TestDevicesSeenSeedsAtTheFirstRead(t *testing.T) {
	t.Parallel()
	// A LAN that serves both families: the IPv4 leases are on eth1's network
	// and the IPv6 ones inside its prefix, so each client's two leases are one key.
	cfg := &model.Config{Interfaces: []model.Interface{
		{Name: "eth1", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/24"}},
	}}
	cfg.Services.DHCP = model.DHCPService{
		Enabled: true, Servers: []model.DHCPServer{{Interface: "eth1", Enabled: true}}, V6: []model.DHCPv6Server{{Interface: "eth1", Enabled: true}},
	}
	links := []network.Link{{Name: "eth1", Addresses: []string{"2001:db8::1/64"}}}
	keys := func(leases ...services.Lease) []string { return leaseDeviceKeys(cfg, leases, links) }

	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	d := newSeen(&now)
	d.observe(nil, now, keepWeek)
	if d.seeded {
		t.Fatal("an empty lease file seeded the set")
	}
	d.observe(keys(v4Lease("00:00:5e:00:53:01"), v4Lease("00:00:5e:00:53:02")), now, keepWeek)
	if keys := sightedKeys(d); len(keys) != 0 {
		t.Fatalf("the first read recorded %v", keys)
	}
	now = now.Add(5 * time.Minute)
	both := keys(
		v4Lease("00:00:5e:00:53:01"), v4Lease("00:00:5e:00:53:03"),
		v6Lease("00:01:00:01:2b:00:00:01:00:00:5e:00:53:03"), v6Lease("00:03:00:01:00:00:5e:00:53:01"),
	)
	if len(slices.Compact(slices.Sorted(slices.Values(both)))) != 2 || slices.Contains(both, "") {
		t.Fatalf("keys = %q, want each client's two leases as one key", both)
	}
	d.observe(both, now, keepWeek)
	d.observe(both, now.Add(5*time.Minute), keepWeek)
	list, since, short := d.sightings(now.Add(-time.Hour), now.Add(time.Hour))
	if len(list) != 1 || list[0].Key != "eth1|00005e005303" || !list[0].First.Equal(now) {
		t.Errorf("sightings = %+v", list)
	}
	if !short || !since.Equal(time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)) {
		t.Errorf("since %v short %v, want the start", since, short)
	}
	if list, _, _ := d.sightings(now.Add(time.Minute), now.Add(time.Hour)); len(list) != 0 {
		t.Errorf("a window after it: %+v", list)
	}
}

// A device the lease file has not held for longer than the logs' memory is
// forgotten, and is new when it comes back.
func TestDevicesSeenExpires(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	d := newSeen(&now)
	a, b := v4Lease("00:00:5e:00:53:01"), v4Lease("00:00:5e:00:53:02")
	d.see([]services.Lease{a, b}, now)
	now = now.Add(6 * 24 * time.Hour)
	d.see([]services.Lease{a}, now)
	now = now.Add(24*time.Hour + time.Minute)
	d.see([]services.Lease{a}, now)
	if len(d.known) != 1 {
		t.Fatalf("known = %d, want the one still held", len(d.known))
	}
	now = now.Add(time.Minute)
	d.see([]services.Lease{a, b}, now)
	if keys := sightedKeys(d); len(keys) != 1 || keys[0] != "00005e005302" {
		t.Errorf("a device back after a week = %v, want it new", keys)
	}
}

func seenMAC(i int) string {
	return fmt.Sprintf("00:00:5e:%02x:%02x:%02x", i>>16&0xff, i>>8&0xff, i&0xff)
}

// The set holds at most 2000 devices: the one absent longest makes room, and
// with every one held now a new device waits.
func TestDevicesSeenCap(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	d := newSeen(&now)
	var all []services.Lease
	for i := range devicesSeenCap {
		all = append(all, v4Lease(seenMAC(i)))
	}
	d.see(all, now)
	now = now.Add(5 * time.Minute)
	extra := v4Lease(seenMAC(devicesSeenCap))
	d.see(append(all[:len(all):len(all)], extra), now)
	if len(d.known) != devicesSeenCap || len(sightedKeys(d)) != 0 {
		t.Fatalf("known %d, sightings %v: a full set took a device", len(d.known), sightedKeys(d))
	}
	now = now.Add(5 * time.Minute)
	d.see(append(all[1:len(all):len(all)], extra), now)
	if len(d.known) != devicesSeenCap || len(sightedKeys(d)) != 1 {
		t.Fatalf("known %d, sightings %v, want the one absent longest to make room", len(d.known), sightedKeys(d))
	}
	if _, ok := d.known["00005e000000"]; ok {
		t.Error("the device absent was kept")
	}
}

// A Clear forgets the sightings and every device, the ones that left too. The
// next read of the lease file seeds the set again, so the devices still here do
// not look new, one that left is new when it comes back, and until that read
// the set says it has watched nothing.
func TestDevicesSeenClearForgetsTheKeys(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	d := newSeen(&now)
	here, gone := v4Lease("00:00:5e:00:53:01"), v4Lease("00:00:5e:00:53:03")
	leases := []services.Lease{here, gone}
	d.see(leases, now)
	now = now.Add(time.Minute)
	leases = append(leases, v4Lease("00:00:5e:00:53:02"))
	d.see(leases, now)
	if len(sightedKeys(d)) != 1 {
		t.Fatal("no sighting to clear")
	}
	now = now.Add(time.Minute)
	d.clear()
	if len(sightedKeys(d)) != 0 || len(d.known) != 0 || d.seeded {
		t.Fatalf("after the Clear: %v, %d known, seeded %v", sightedKeys(d), len(d.known), d.seeded)
	}
	if _, since, short := d.sightings(now.Add(-time.Hour), now.Add(time.Hour)); !short || !since.Equal(now) {
		t.Errorf("before the next read: since %v short %v, want nothing watched until now", since, short)
	}
	now = now.Add(5 * time.Minute)
	d.see([]services.Lease{here, v4Lease("00:00:5e:00:53:02")}, now)
	if len(sightedKeys(d)) != 0 {
		t.Errorf("the network looked new after a Clear: %v", sightedKeys(d))
	}
	if len(d.known) != 2 {
		t.Errorf("%d known after the reseed, want the two present", len(d.known))
	}
	if _, since, short := d.sightings(now.Add(-time.Hour), now.Add(time.Hour)); !short || !since.Equal(now) {
		t.Errorf("since %v short %v, want the read that reseeded", since, short)
	}
	now = now.Add(5 * time.Minute)
	d.see([]services.Lease{here, gone}, now)
	if keys := sightedKeys(d); len(keys) != 1 || keys[0] != "00005e005303" {
		t.Errorf("a device that left before the Clear = %v, want it new", keys)
	}
}

// Before the lease file is read, the set has watched nothing and says so,
// rather than answering that no device is new.
func TestDevicesSeenBeforeTheFirstRead(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	d := newSeen(&now)
	if list, since, short := d.sightings(now.Add(-24*time.Hour), now); len(list) != 0 || !short || !since.Equal(now) {
		t.Errorf("before any read: %v since %v short %v", list, since, short)
	}
	d.see(nil, now)
	if _, _, short := d.sightings(now.Add(-24*time.Hour), now); !short {
		t.Error("an empty lease file counted as a read")
	}
	d.see([]services.Lease{v4Lease("00:00:5e:00:53:01")}, now)
	if _, since, short := d.sightings(now.Add(-24*time.Hour), now); !short || !since.Equal(now) {
		t.Errorf("after the first read: since %v short %v, want from the read", since, short)
	}
	if _, _, short := d.sightings(now.Add(time.Minute), now.Add(time.Hour)); short {
		t.Error("a window after the first read is short")
	}
}

// With no DHCP served the set drops what it knew, so no key stays in memory;
// serving it again seeds the set anew.
func TestDevicesSeenForgetsWhenDHCPIsOff(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	cfg := &model.Config{}
	cfg.Services.DHCP = model.DHCPService{Enabled: true, Servers: []model.DHCPServer{{Interface: "eth1", Enabled: true}}}
	cfg.Interfaces = []model.Interface{{Name: "eth1", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/24"}}}
	leases := []services.Lease{v4Lease("00:00:5e:00:53:01")}
	d := NewDevicesSeen(func() *model.Config { return cfg }, func() ([]services.Lease, error) { return leases, nil })
	d.Clock = func() time.Time { return now }
	d.pass()
	if len(d.known) != 1 || !d.seeded {
		t.Fatalf("known %d seeded %v after a pass", len(d.known), d.seeded)
	}
	now = now.Add(5 * time.Minute)
	leases = append(leases, v4Lease("00:00:5e:00:53:02"))
	d.pass()
	if len(sightedKeys(d)) != 1 {
		t.Fatalf("no sighting before DHCP goes off: %v", sightedKeys(d))
	}
	cfg.Services.DHCP.Enabled = false
	d.pass()
	if len(d.known) != 0 || d.seeded || !d.begun.IsZero() || len(sightedKeys(d)) != 0 {
		t.Errorf("known %d seeded %v begun %v sighted %v with DHCP off", len(d.known), d.seeded, d.begun, sightedKeys(d))
	}
	cfg.Services.DHCP.Enabled = true
	now = now.Add(5 * time.Minute)
	d.pass()
	if len(sightedKeys(d)) != 0 || len(d.known) != 2 {
		t.Errorf("DHCP back on: %v sighted, %d known, want a silent reseed and no sighting twice", sightedKeys(d), len(d.known))
	}
}

// The same MAC on another interface is another device. An IPv6 lease is placed
// by the prefix of its link alone: one that no prefix holds has no key, and is
// not tied to an IPv4 lease of the same client.
func TestDevicesSeenKeysByInterface(t *testing.T) {
	t.Parallel()
	cfg := &model.Config{
		Interfaces: []model.Interface{
			{Name: "eth1", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/24"}},
			{Name: "eth2", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "198.51.100.1/24"}},
		},
	}
	cfg.Services.DHCP = model.DHCPService{Enabled: true, V6: []model.DHCPv6Server{{Interface: "eth2", Enabled: true}}}
	links := []network.Link{{Name: "eth2", Addresses: []string{"2001:db8:2::1/64", "fe80::1/64"}}}
	at := func(ip, mac string) services.Lease { return services.Lease{MAC: mac, IP: ip, Family: 4} }
	leases := []services.Lease{
		at("192.0.2.20", "00:00:5e:00:53:01"),
		at("198.51.100.20", "00:00:5e:00:53:01"),
		{IP: "2001:db8:2::40", ClientID: "00:03:00:01:00:00:5e:00:53:01", Family: 6},
		{IP: "2001:db8:9::40", ClientID: "00:03:00:01:00:00:5e:00:53:01", Family: 6},
		at("203.0.113.5", "00:00:5e:00:53:07"),
		{IP: "192.0.2.21", Family: 4},
	}
	got := leaseDeviceKeys(cfg, leases, links)
	want := []string{"eth1|00005e005301", "eth2|00005e005301", "eth2|00005e005301", "", "00005e005307", ""}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("keys = %q, want %q", got, want)
	}
	// With no links, no IPv6 lease can be placed.
	if got := leaseDeviceKeys(cfg, leases[2:3], nil); len(got) != 1 || got[0] != "" {
		t.Errorf("an IPv6 lease with no links = %q", got)
	}
	if iface, client := splitDeviceKey("eth1|00005e005301"); iface != "eth1" || client != "00005e005301" {
		t.Errorf("split = %q %q", iface, client)
	}
	if iface, client := splitDeviceKey("00005e005301"); iface != "" || client != "00005e005301" {
		t.Errorf("split without an interface = %q %q", iface, client)
	}

	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	d := newSeen(&now)
	d.observe(leaseDeviceKeys(cfg, leases[:1], nil), now, keepWeek)
	now = now.Add(5 * time.Minute)
	d.observe(leaseDeviceKeys(cfg, leases[:2], nil), now, keepWeek)
	if keys := sightedKeys(d); len(keys) != 1 || keys[0] != "eth2|00005e005301" {
		t.Errorf("a MAC copied to another interface = %v, want it new there", keys)
	}
}

// A device is not sighted anew when its IPv6 lease changes: a lease no prefix
// holds counts for nothing, and a pass without the links records nothing.
func TestDevicesSeenIPv6LeasesAndTheLinks(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	cfg := &model.Config{Interfaces: []model.Interface{{Name: "eth1", Enabled: true, IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.1/24"}}}}
	cfg.Services.DHCP = model.DHCPService{Enabled: true, V6: []model.DHCPv6Server{{Interface: "eth1", Enabled: true}}}
	prefix := "2001:db8:1::1/64"
	var linkErr error
	leases := []services.Lease{{IP: "2001:db8:1::40", ClientID: "00:02:00:00:ab:0d:41:42:43", Family: 6}}
	d := NewDevicesSeen(func() *model.Config { return cfg }, func() ([]services.Lease, error) { return leases, nil })
	d.Clock = func() time.Time { return now }
	d.Links = func() ([]network.Link, error) {
		return []network.Link{{Name: "eth1", Addresses: []string{prefix}}}, linkErr
	}
	d.pass()
	if len(d.known) != 1 || !d.seeded {
		t.Fatalf("known %d seeded %v after the first pass", len(d.known), d.seeded)
	}
	// The links cannot be read: the pass records nothing, and a device is not new.
	linkErr = errors.New("netlink is busy")
	now = now.Add(5 * time.Minute)
	d.pass()
	if len(d.known) != 1 || len(sightedKeys(d)) != 0 {
		t.Errorf("a pass without the links: %d known, sighted %v", len(d.known), sightedKeys(d))
	}
	// The prefix moves and the lease stays: it is placed by nothing, so it is
	// no key, and no sighting follows when the new lease comes.
	linkErr, prefix = nil, "2001:db8:7::1/64"
	now = now.Add(5 * time.Minute)
	d.pass()
	if len(sightedKeys(d)) != 0 {
		t.Errorf("a stale lease made a sighting: %v", sightedKeys(d))
	}
	leases = []services.Lease{{IP: "2001:db8:7::41", ClientID: "00:02:00:00:ab:0d:41:42:43", Family: 6}}
	now = now.Add(5 * time.Minute)
	d.pass()
	if keys := sightedKeys(d); len(keys) != 0 {
		t.Errorf("the same client on the new prefix = %v, want it known", keys)
	}
}

// What the files held is back before the first read of the lease file: its
// devices are known with their first times, and the window lists them.
func TestDevicesSeenReadBack(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	d := newSeen(&now)
	back := []DeviceSighting{
		{Stamp: logring.Stamp{Seq: 4, Time: now.Add(-30 * time.Hour)}, Key: "00005e005301"},
		{Stamp: logring.Stamp{Seq: 9, Time: now.Add(-3 * time.Hour)}, Key: "00005e005302"},
	}
	if err := d.ring.Restore(back, 9); err != nil {
		t.Fatal(err)
	}
	d.see([]services.Lease{v4Lease("00:00:5e:00:53:02"), v4Lease("00:00:5e:00:53:09")}, now)
	list, since, short := d.sightings(now.Add(-24*time.Hour), now.Add(time.Hour))
	if len(list) != 1 || list[0].Key != "00005e005302" || !list[0].First.Equal(back[1].Time) {
		t.Errorf("sightings = %+v, want the one restored in the day", list)
	}
	if short || !since.Equal(now.Add(-24*time.Hour)) {
		t.Errorf("since %v short %v: the files reach back past the window", since, short)
	}
	if k := d.known["00005e005302"]; k == nil || !k.first.Equal(back[1].Time) {
		t.Errorf("known = %+v", k)
	}
	if _, ok := d.known["00005e005309"]; !ok || len(sightedKeys(d)) != 2 {
		t.Errorf("a device in the first read was reported as new: %v", sightedKeys(d))
	}
}

// The files hold a sighting only while the log-files switch is on; what they
// hold reads back as the same sighting.
func TestDevicesSeenFiles(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	// served is a configuration that keeps the log files as asked, with DHCP
	// served or not.
	served := func(files, dhcp bool) *model.Config {
		c := &model.Config{Interfaces: []model.Interface{{Name: "eth1", Enabled: true}}}
		c.System.Logging.Files.Enabled = files
		c.Services.DHCP = model.DHCPService{Enabled: dhcp, Servers: []model.DHCPServer{{Interface: "eth1", Enabled: true}}}
		return c
	}
	sighted := func(cfg *model.Config) (*DevicesSeen, string) {
		now := start
		d := newSeen(&now)
		dir := t.TempDir()
		files := &logfile.Writer{
			Dir: dir, Log: slog.New(slog.DiscardHandler),
			Source: func() *model.Config { return cfg },
			Statfs: func(string) (uint64, uint64, error) { return 50, 100, nil },
		}
		files.Add(d.Files(), logfile.ReadStats{})
		d.see([]services.Lease{v4Lease("00:00:5e:00:53:01")}, now)
		now = now.Add(time.Minute)
		d.see([]services.Lease{v4Lease("00:00:5e:00:53:01"), v4Lease("00:00:5e:00:53:02")}, now)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		files.Run(ctx)
		return d, filepath.Join(dir, DevicesSeenFile)
	}
	exists := func(dir string) bool { _, err := os.Stat(dir); return err == nil }
	if _, dir := sighted(served(false, true)); exists(dir) {
		t.Error("the sightings were written with the log files off")
	}
	if _, dir := sighted(served(true, false)); exists(dir) {
		t.Error("the sightings were written with no DHCP served")
	}
	d, dir := sighted(served(true, true))
	if left, err := os.ReadDir(dir); err != nil || len(left) == 0 {
		t.Errorf("nothing written with the log files on: %v", err)
	}
	now := start.Add(time.Minute)

	log := d.Files()
	if log.Name != DevicesSeenFile || log.On(served(false, true)) || log.On(served(true, false)) || !log.On(served(true, true)) {
		t.Fatalf("log %q is on or off at the wrong times", log.Name)
	}

	var line []byte
	log.Lines(0, 10, func(_ uint64, _ time.Time, l []byte) { line = append([]byte(nil), l...) })
	got, at, err := logring.Parse[DeviceSighting, *DeviceSighting](line)
	if err != nil || got.Key != "00005e005302" || !at.Equal(now) {
		t.Errorf("line %s parsed to %+v at %v (%v)", line, got, at, err)
	}

	// What a Clear or a pass with no DHCP drops is let go on purpose, up to the
	// newest sighting, so the writer counts none of it as lost.
	if log.Cleared() != 0 {
		t.Errorf("cleared = %d before anything was dropped", log.Cleared())
	}
	d.clear()
	if log.Cleared() != log.Newest() || log.Newest() != 1 {
		t.Errorf("after a Clear: cleared %d, newest %d, want both 1", log.Cleared(), log.Newest())
	}
	d.see([]services.Lease{v4Lease("00:00:5e:00:53:05")}, now)
	d.see([]services.Lease{v4Lease("00:00:5e:00:53:05"), v4Lease("00:00:5e:00:53:06")}, now.Add(time.Minute))
	d.forget()
	if log.Cleared() != 2 || log.Newest() != 2 {
		t.Errorf("after the set was forgotten: cleared %d, newest %d, want both 2", log.Cleared(), log.Newest())
	}
}

// The watcher reads while DHCP is served, notes each pass, and reads nothing
// without a server.
func TestDevicesSeenPass(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	cfg := &model.Config{Interfaces: []model.Interface{{Name: "eth1", Zone: "lan", Enabled: true}}}
	reads, passes := 0, 0
	d := NewDevicesSeen(func() *model.Config { return cfg }, func() ([]services.Lease, error) {
		reads++
		return []services.Lease{v4Lease("00:00:5e:00:53:01")}, nil
	})
	d.Clock = func() time.Time { return now }
	d.OnPass = func() { passes++ }
	d.pass()
	if reads != 0 || passes != 0 {
		t.Fatalf("read %d times with no DHCP server", reads)
	}
	cfg.Services.DHCP = model.DHCPService{Enabled: true, Servers: []model.DHCPServer{{Interface: "eth1", Enabled: true}}}
	d.pass()
	if reads != 1 || passes != 1 || !d.seeded {
		t.Errorf("reads %d passes %d seeded %v", reads, passes, d.seeded)
	}
}

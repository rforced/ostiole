package traffic

import (
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	_ "time/tzdata"

	"golang.org/x/sys/unix"

	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/network"
)

// router is a test's router: eth0 on the internet at 203.0.113.2, eth1 a
// LAN at 10.0.0.1/24 and 2001:db8:1::1/64, eth2 a second LAN at
// 10.0.2.1/24, and what the kernel says about them.
type router struct {
	mu    sync.Mutex
	cfg   *model.Config
	now   time.Time
	links []network.Link
	flows []netlink.Flow
	neigh []netlink.Neighbour
	slow  time.Duration
	c     *Counter
}

func newRouter(t *testing.T) *router {
	t.Helper()
	r := &router{now: time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)}
	r.cfg = &model.Config{
		Zones: []model.Zone{{Name: "wan", External: true}, {Name: "lan"}},
		Interfaces: []model.Interface{
			{Name: "eth0", Zone: "wan", Enabled: true},
			{Name: "eth1", Zone: "lan", Enabled: true},
			{Name: "eth2", Zone: "lan", Enabled: true},
		},
		Traffic: model.Traffic{Devices: true},
	}
	r.links = []network.Link{
		{Name: "lo", Index: 1, Kind: "loopback", Addresses: []string{"127.0.0.1/8", "::1/128"}},
		{Name: "eth0", Index: 2, Kind: "ethernet", Addresses: []string{"203.0.113.2/24"}},
		{Name: "eth1", Index: 3, Kind: "ethernet", Addresses: []string{"10.0.0.1/24", "2001:db8:1::1/64", "fe80::1/64"}},
		{Name: "eth2", Index: 4, Kind: "ethernet", Addresses: []string{"10.0.2.1/24"}},
	}
	r.c = &Counter{
		Source: func() *model.Config { return r.cfg },
		Log:    slog.New(slog.DiscardHandler),
		Links: func() ([]network.Link, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			return slices.Clone(r.links), nil
		},
		Flows: func(fam int, fn func(netlink.Flow)) error {
			// Reading the table takes slow on the router's clock, which
			// is the one the counter times a dump by.
			r.mu.Lock()
			flows := slices.Clone(r.flows)
			r.now = r.now.Add(r.slow)
			r.mu.Unlock()
			for _, f := range flows {
				if (fam == unix.AF_INET) == (f.Forward.SrcIP.To4() != nil) {
					fn(f)
				}
			}
			return nil
		},
		Neighbours: func() ([]netlink.Neighbour, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			return slices.Clone(r.neigh), nil
		},
		Now: func() time.Time { return r.now },
	}
	return r
}

// flow is a connection from src to dst, answered by from, with what went
// each way so far.
func flow(id uint32, src, dst, from string, fwd, rev uint64) netlink.Flow {
	return netlink.Flow{
		ID:      id,
		Forward: netlink.Tuple{SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst), Bytes: fwd},
		Reverse: netlink.Tuple{SrcIP: net.ParseIP(from), DstIP: net.ParseIP(src), Bytes: rev},
	}
}

// tcp is a TCP connection to a port, answered by the far end.
func tcp(id uint32, src, dst string, port uint16, fwd, rev uint64) netlink.Flow {
	f := flow(id, src, dst, dst, fwd, rev)
	f.Forward.Protocol, f.Reverse.Protocol = 6, 6
	f.Forward.DstPort, f.Reverse.SrcPort = port, port
	return f
}

func neighbour(ip, mac string, link int) netlink.Neighbour {
	hw, _ := net.ParseMAC(mac)
	return netlink.Neighbour{LinkIndex: link, IP: net.ParseIP(ip), HardwareAddr: hw, State: unix.NUD_REACHABLE}
}

// step moves the clock and does what the second's tick would: read the
// links, and the connection table when it is due.
func (r *router) step(d time.Duration, flows ...netlink.Flow) {
	r.mu.Lock()
	r.now = r.now.Add(d)
	r.flows = flows
	now := r.now
	r.mu.Unlock()
	r.c.sampleLinks(now)
	if r.c.due(now) {
		r.c.dump(now)
	}
}

// totals is what each device moved in the last five minutes.
func (r *router) totals() map[string]Totals {
	out := map[string]Totals{}
	for _, d := range r.c.DeviceReports(Window5m) {
		out[d.ID] = d.Totals
	}
	return out
}

// The first dump after counting starts only notes where each connection
// stands; after it, a connection counts what it moved since the last, a
// new one all of it, an ended one its last bytes once, and one gone
// without an end nothing more.
func TestEachConnectionCountsWhatItMovedSinceTheLastDump(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.neigh = []netlink.Neighbour{neighbour("10.0.0.5", "aa:bb:cc:00:00:05", 3)}
	const dev = "aa:bb:cc:00:00:05"
	r.c.follow(r.now)
	r.step(0, flow(1, "10.0.0.5", "198.51.100.7", "198.51.100.7", 100, 1000))
	if got := r.totals(); len(got) != 0 {
		t.Fatalf("the baseline counted %v", got)
	}

	r.step(5*time.Second,
		flow(1, "10.0.0.5", "198.51.100.7", "198.51.100.7", 300, 5000),
		flow(2, "10.0.0.5", "198.51.100.8", "198.51.100.8", 50, 60))
	if got := r.totals()[dev]; got != (Totals{Up: 250, Down: 4060}) {
		t.Fatalf("second dump = %+v", got)
	}

	// 1 ends with its last bytes, 3 opens and ends between the dumps, 2's
	// counters go back as a reused entry's would, and 4 goes unseen.
	r.c.end(flow(1, "10.0.0.5", "198.51.100.7", "198.51.100.7", 400, 6000))
	r.c.end(flow(3, "10.0.0.5", "198.51.100.9", "198.51.100.9", 7, 9))
	r.step(5*time.Second,
		flow(1, "10.0.0.5", "198.51.100.7", "198.51.100.7", 400, 6000),
		flow(2, "10.0.0.5", "198.51.100.8", "198.51.100.8", 10, 10),
		flow(4, "10.0.0.5", "198.51.100.10", "198.51.100.10", 1, 1))
	if got := r.totals()[dev]; got != (Totals{Up: 250 + 100 + 7 + 10 + 1, Down: 4060 + 1000 + 9 + 10 + 1}) {
		t.Fatalf("third dump = %+v", got)
	}
	// Gone unannounced, 4 is forgotten: were it to come back it would
	// count in full as a new one.
	r.step(5*time.Second, flow(2, "10.0.0.5", "198.51.100.8", "198.51.100.8", 10, 10))
	r.step(5*time.Second,
		flow(2, "10.0.0.5", "198.51.100.8", "198.51.100.8", 10, 10),
		flow(4, "10.0.0.5", "198.51.100.10", "198.51.100.10", 1, 1))
	if got := r.totals()[dev]; got.Up != 250+100+7+10+1+1 {
		t.Errorf("after 4 came back = %+v", got)
	}
	// An end announced before the first dump belongs to the baseline.
	fresh := newRouter(t)
	fresh.c.follow(fresh.now)
	fresh.c.end(flow(9, "10.0.0.5", "198.51.100.7", "198.51.100.7", 5, 5))
	fresh.step(0)
	if got := fresh.totals(); len(got) != 0 {
		t.Errorf("an end before the baseline counted %v", got)
	}
}

// A device is its hardware address, both families under it; one the
// neighbour table does not know is its address. Behind a port forward the
// answering end is the device; between two devices both count; the
// router's own traffic is one row, and what never touches an inside
// address counts for nobody.
func TestConnectionsCountForTheDevicesAtTheirEnds(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.neigh = []netlink.Neighbour{
		neighbour("10.0.0.5", "aa:bb:cc:00:00:05", 3),
		neighbour("2001:db8:1::5", "aa:bb:cc:00:00:05", 3),
		// The ISP's router is a neighbour too, outside.
		neighbour("203.0.113.1", "aa:bb:cc:00:00:01", 2),
	}
	r.c.follow(r.now)
	r.step(0)
	r.step(5*time.Second,
		flow(1, "10.0.0.5", "198.51.100.7", "198.51.100.7", 10, 100),
		flow(2, "2001:db8:1::5", "2001:db8:ffff::7", "2001:db8:ffff::7", 20, 200),
		flow(3, "10.0.0.9", "198.51.100.7", "198.51.100.7", 30, 300),
		// A port forward: in from outside to the WAN address, answered
		// by 10.0.0.9.
		flow(4, "198.51.100.20", "203.0.113.2", "10.0.0.9", 40, 400),
		// One LAN to the other.
		flow(5, "10.0.0.5", "10.0.2.7", "10.0.2.7", 50, 500),
		// The router's own lookup, and a device asking the router.
		flow(6, "203.0.113.2", "9.9.9.9", "9.9.9.9", 60, 600),
		flow(7, "10.0.0.9", "10.0.0.1", "10.0.0.1", 70, 700),
		// The ISP's router asking the router's own address.
		flow(8, "203.0.113.1", "203.0.113.2", "203.0.113.2", 80, 800),
		// Nobody's: outside to outside, and the loopback.
		flow(10, "198.51.100.1", "198.51.100.2", "198.51.100.2", 85, 850),
		flow(9, "127.0.0.1", "127.0.0.53", "127.0.0.53", 90, 900),
	)
	want := map[string]Totals{
		"aa:bb:cc:00:00:05": {Up: 10 + 20 + 50, Down: 100 + 200 + 500},
		"10.0.0.9":          {Up: 30 + 400 + 70, Down: 300 + 40 + 700},
		"10.0.2.7":          {Up: 500, Down: 50},
		RouterID:            {Up: 60 + 700 + 800, Down: 600 + 70 + 80},
	}
	got := r.totals()
	if len(got) != len(want) {
		t.Errorf("rows = %v", got)
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s = %+v, want %+v", id, got[id], w)
		}
	}
	d, ok := r.c.DeviceReport("aa:bb:cc:00:00:05", Window5m)
	if !ok || d.MAC != "aa:bb:cc:00:00:05" || d.Interface != "eth1" || len(d.Addresses) != 2 {
		t.Errorf("device = %+v", d)
	}
	if d, _ := r.c.DeviceReport("10.0.2.7", Window5m); d.MAC != "" || d.Interface != "eth2" {
		t.Errorf("device by address = %+v", d)
	}
	if d, _ := r.c.DeviceReport(RouterID, Window5m); !d.Router {
		t.Errorf("router = %+v", d)
	}
}

// A network routed to a tunnel's peer is inside, and its devices count by
// address.
func TestAPeersNetworkIsInside(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Zones = append(r.cfg.Zones, model.Zone{Name: "wg0"})
	r.cfg.Interfaces = append(r.cfg.Interfaces, model.Interface{
		Name: "wg0", Zone: "wg0", Enabled: true,
		IPv4:      model.IPv4{Mode: model.AddrStatic, Address: "10.66.0.1/24"},
		WireGuard: &model.WireGuard{Peers: []model.WireGuardPeer{{Name: "site", Enabled: true, AllowedIPs: []string{"10.66.0.2/32", "192.168.99.0/24"}}}},
	})
	r.links = append(r.links, network.Link{Name: "wg0", Index: 5, Kind: "wireguard", Addresses: []string{"10.66.0.1/24"}})
	r.c.follow(r.now)
	r.step(0)
	r.step(5*time.Second, flow(1, "192.168.99.4", "198.51.100.7", "198.51.100.7", 1, 2))
	if d, ok := r.c.DeviceReport("192.168.99.4", Window5m); !ok || d.Interface != "wg0" || d.Totals != (Totals{Up: 1, Down: 2}) {
		t.Errorf("peer's device = %+v, %v", d, ok)
	}
}

// A dump that takes long waits fifty times as long before the next, so
// reading a big table never takes more than 2% of a core.
func TestABigTableStretchesTheInterval(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.c.follow(r.now)
	if r.c.Interval() != DumpEvery {
		t.Errorf("interval = %v", r.c.Interval())
	}
	r.slow = 100 * time.Millisecond
	r.step(0)
	if got := r.c.Interval(); got < 50*2*r.slow {
		t.Fatalf("interval = %v after a dump of two families of %v each", got, r.slow)
	}
	r.slow = 0
	r.step(5 * time.Second)
	if r.c.due(r.now) {
		t.Error("read again after five seconds")
	}
	if st := r.c.Status(); !st.Counting || st.Interval < 10 || st.Error != "" {
		t.Errorf("status = %+v", st)
	}
	// A table it may not read is said, and why.
	r.c.Flows = func(int, func(netlink.Flow)) error { return unix.EPERM }
	r.c.dump(r.now)
	if st := r.c.Status(); !strings.Contains(st.Error, "not running as root") {
		t.Errorf("status = %+v", st)
	}
}

// Links are read every second whatever the configuration says. A counter
// that goes back belongs to a link made again, and starts over.
func TestLinksCountEverySecond(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Devices = false
	ch, cancel := r.c.Subscribe(8)
	defer cancel()
	set := func(rx, tx uint64) {
		r.mu.Lock()
		r.links[1].RXBytes, r.links[1].TXBytes = rx, tx
		r.mu.Unlock()
	}
	set(1000, 2000)
	r.step(0)
	set(126000, 2000+12500)
	r.step(time.Second)
	<-ch
	ev := <-ch
	if ev.Kind != "links" || len(ev.Links) != 3 {
		t.Fatalf("event = %+v", ev)
	}
	for _, l := range ev.Links {
		if l.ID == "eth0" && (l.Down != 1_000_000 || l.Up != 100_000) {
			t.Errorf("eth0 = %+v", l)
		}
	}
	set(10, 10)
	r.step(time.Second)
	reports := r.c.LinkReports(Window5m)
	if len(reports) != 3 || reports[0].Name != "eth0" {
		t.Fatalf("reports = %+v", reports)
	}
	if eth0 := reports[0]; eth0.Down != 0 || eth0.Totals != (Totals{Down: 125000, Up: 12500}) || len(eth0.Points) != 1 {
		t.Errorf("eth0 after it was made again = %+v", eth0)
	}
	if devices := r.c.DeviceReports(Window5m); len(devices) != 0 {
		t.Errorf("devices counted while off: %+v", devices)
	}
}

// A link facing hosts is read from their side: what it sends is what they
// receive, so it is its down. A bridge's port takes the bridge's side. One
// facing the internet, a VPN tunnel or Tailscale even in an internal zone,
// an unzoned interface, and one the configuration does not know keep what
// the kernel calls received.
func TestALinkFacingHostsIsReadFromTheirSide(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Devices = false
	r.cfg.Zones = append(r.cfg.Zones, model.Zone{Name: "vpn"})
	// eth3 is a port of a LAN bridge, named nowhere else.
	r.cfg.Interfaces = append(r.cfg.Interfaces,
		model.Interface{Name: "br1", Zone: "lan", Enabled: true, Bridge: &model.Bridge{Members: []string{"eth3"}}},
		model.Interface{Name: "ap0", Zone: "lan", Enabled: true, Wireless: &model.WirelessNetwork{SSID: "home", Radio: "wlan0"}},
		model.Interface{Name: "eth4", Enabled: true},
		model.Interface{Name: "tailscale0", Zone: "vpn", Enabled: true, Tailscale: &model.Tailscale{Port: 41641}},
		model.Interface{Name: "wg0", Zone: "vpn", Enabled: true, WireGuard: &model.WireGuard{}},
		model.Interface{Name: "ovpn0", Zone: "vpn", Enabled: true, OpenVPN: &model.OpenVPN{}},
	)
	r.links = append(r.links,
		network.Link{Name: "eth3", Index: 5, Kind: "ethernet"},
		network.Link{Name: "docker0", Index: 6, Kind: "bridge"},
		network.Link{Name: "ap0", Index: 7, Kind: "ethernet", Wireless: true},
		network.Link{Name: "eth4", Index: 8, Kind: "ethernet"},
		network.Link{Name: "tailscale0", Index: 9, Kind: "tun"},
		network.Link{Name: "wg0", Index: 10, Kind: "wireguard"},
		network.Link{Name: "ovpn0", Index: 11, Kind: "ovpn"},
	)
	r.c.follow(r.now)
	ch, cancel := r.c.Subscribe(8)
	defer cancel()
	set := func(rx, tx uint64) {
		r.mu.Lock()
		for i := range r.links {
			r.links[i].RXBytes, r.links[i].TXBytes = rx, tx
		}
		r.mu.Unlock()
	}
	set(0, 0)
	r.step(0)
	set(125_000, 12_500)
	r.step(time.Second)
	<-ch
	ev := <-ch
	want := map[string]Rate{
		"eth0":       {ID: "eth0", Down: 1_000_000, Up: 100_000},
		"eth1":       {ID: "eth1", Down: 100_000, Up: 1_000_000},
		"eth3":       {ID: "eth3", Down: 100_000, Up: 1_000_000},
		"ap0":        {ID: "ap0", Down: 100_000, Up: 1_000_000},
		"eth4":       {ID: "eth4", Down: 1_000_000, Up: 100_000},
		"tailscale0": {ID: "tailscale0", Down: 1_000_000, Up: 100_000},
		"wg0":        {ID: "wg0", Down: 1_000_000, Up: 100_000},
		"ovpn0":      {ID: "ovpn0", Down: 1_000_000, Up: 100_000},
		"docker0":    {ID: "docker0", Down: 1_000_000, Up: 100_000},
	}
	for _, l := range ev.Links {
		if w, ok := want[l.ID]; ok && l != w {
			t.Errorf("event %s = %+v, want %+v", l.ID, l, w)
		}
	}
	for _, l := range r.c.LinkReports(Window5m) {
		w, ok := want[l.Name]
		if !ok {
			continue
		}
		if l.Down != w.Down || l.Up != w.Up || len(l.Points) != 1 || l.Points[0][1] != w.Down || l.Points[0][2] != w.Up {
			t.Errorf("report %s = %+v, want down %v and up %v", l.Name, l, w.Down, w.Up)
		}
		if tot := (Totals{Down: uint64(w.Down / 8), Up: uint64(w.Up / 8)}); l.Totals != tot {
			t.Errorf("%s totals = %+v, want %+v", l.Name, l.Totals, tot)
		}
	}
}

// Switched off, what was counted per device goes; on again, it starts
// from a new baseline.
func TestSwitchingOffForgetsTheDevices(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.c.follow(r.now)
	r.step(0)
	r.step(5*time.Second, flow(1, "10.0.0.5", "198.51.100.7", "198.51.100.7", 10, 10))
	if len(r.totals()) != 1 {
		t.Fatal("nothing counted")
	}
	r.cfg.Traffic.Devices = false
	r.c.follow(r.now)
	if len(r.totals()) != 0 || r.c.Status().Counting {
		t.Error("kept what it counted")
	}
	r.cfg.Traffic.Devices = true
	r.c.follow(r.now)
	r.step(5*time.Second, flow(1, "10.0.0.5", "198.51.100.7", "198.51.100.7", 20, 20))
	if len(r.totals()) != 0 {
		t.Error("counted before a new baseline")
	}
	// Clear forgets the devices and keeps counting from where each
	// connection stands.
	r.step(5*time.Second, flow(1, "10.0.0.5", "198.51.100.7", "198.51.100.7", 30, 30))
	r.c.Clear()
	if len(r.totals()) != 0 {
		t.Error("clear kept devices")
	}
	r.step(5*time.Second, flow(1, "10.0.0.5", "198.51.100.7", "198.51.100.7", 31, 30))
	if got := r.totals()["10.0.0.5"]; got != (Totals{Up: 1}) {
		t.Errorf("after clear = %+v", got)
	}
}

// Past the bound the longest idle devices go first.
func TestTheLongestIdleDevicesGoFirst(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Interfaces[1].Name = "eth1"
	r.links[2].Addresses = []string{"10.0.0.1/16"}
	r.c.follow(r.now)
	r.step(0)
	var flows []netlink.Flow
	for i := range MaxDevices {
		flows = append(flows, flow(uint32(i+1), fmt.Sprintf("10.0.%d.%d", 10+i/200, 1+i%200), "198.51.100.7", "198.51.100.7", 1, 1))
	}
	r.step(5*time.Second, flows...)
	r.step(5*time.Second, flow(5000, "10.0.200.1", "198.51.100.7", "198.51.100.7", 1, 1))
	all := r.c.DeviceReports(Window5m)
	if len(all) != MaxDevices {
		t.Fatalf("%d devices", len(all))
	}
	if _, ok := r.c.DeviceReport("10.0.200.1", Window5m); !ok {
		t.Error("the newest device went")
	}
}

// The stream carries every device that moved in the last five minutes
// after each dump.
func TestDevicesAreStreamedAfterEachDump(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.c.follow(r.now)
	r.step(0)
	ch, cancel := r.c.Subscribe(16)
	defer cancel()
	r.step(5*time.Second, flow(1, "10.0.0.5", "198.51.100.7", "198.51.100.7", 1000, 5000))
	var got Event
	for ev := range len(ch) {
		_ = ev
		if e := <-ch; e.Kind == "devices" {
			got = e
		}
	}
	if len(got.Devices) != 1 || got.Devices[0].ID != "10.0.0.5" || got.Devices[0].Up != 1600 || got.Interval != 5 {
		t.Errorf("event = %+v", got)
	}
}

// A minute and an hour hold what moved in them, a day of minutes and a
// month of hours are kept, and a window's points are dense from its start
// or the series', whichever is later.
func TestBucketsRollOverAndAgeOut(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("UTC+5:30", 5*3600+1800)
	start := time.Date(2026, 9, 1, 0, 0, 30, 0, time.UTC)
	s := newSeries(start)
	s.add(start, 30*time.Second, 600, 60, loc)
	s.add(start.Add(40*time.Second), 40*time.Second, 1200, 0, loc)
	s.add(start.Add(40*time.Second+time.Hour), time.Minute, 0, 0, loc)
	if len(s.minutes) != 2 || s.minutes[0].down != 600 || s.minutes[1].down != 1200 {
		t.Fatalf("minutes = %+v", s.minutes)
	}
	// The hour starts at the zone's half past.
	if len(s.hours) != 1 || s.hours[0].start != time.Date(2026, 9, 1, 5, 0, 0, 0, loc).Unix() {
		t.Fatalf("hours = %+v", s.hours)
	}
	now := start.Add(2 * time.Minute)
	pts, tot := s.read(Window24h, now, loc)
	if len(pts) != 3 || pts[1][1] != 1200*8/60.0 || tot != (Totals{Down: 1800, Up: 60}) {
		t.Errorf("a day = %v, %+v", pts, tot)
	}
	// Later on, the minutes are gone and the hours stay a month.
	later := start.Add(25 * time.Hour)
	s.add(later, time.Minute, 1, 1, loc)
	if len(s.minutes) != 1 || len(s.hours) != 2 {
		t.Errorf("after a day: %d minutes, %d hours", len(s.minutes), len(s.hours))
	}
	pts, tot = s.read(Window30d, later, loc)
	if tot != (Totals{Down: 1801, Up: 61}) || len(pts) != 26 {
		t.Errorf("a month = %d points, %+v", len(pts), tot)
	}
	s.add(start.Add(33*24*time.Hour), time.Minute, 1, 1, loc)
	if len(s.hours) != 1 {
		t.Errorf("hours after a month = %+v", s.hours)
	}
	// Five minutes of samples, as they were taken.
	if pts, _ := s.read(Window5m, start.Add(33*24*time.Hour), loc); len(pts) != 1 {
		t.Errorf("five minutes = %v", pts)
	}
}

func TestAMonthReadsAcrossAHalfHourZoneChange(t *testing.T) {
	t.Parallel()
	before := time.FixedZone("UTC+5:30", 5*3600+1800)
	after := time.FixedZone("UTC+5", 5*3600)
	start := time.Date(2026, 9, 1, 0, 10, 0, 0, time.UTC)
	s := newSeries(start.Add(-3 * time.Hour))
	s.add(start, time.Minute, 100, 10, before)
	s.add(start.Add(3*time.Hour), time.Minute, 200, 20, after)
	s.add(start.Add(5*time.Hour), time.Minute, 300, 30, after)
	now := start.Add(5*time.Hour + time.Minute)
	pts, tot := s.read(Window30d, now, after)
	if tot != (Totals{Down: 600, Up: 60}) {
		t.Errorf("a month = %+v", tot)
	}
	if n := len(pts); n == 0 || int64(pts[n-1][0]) != hourStart(now, after).Unix() {
		t.Fatalf("points = %v", pts)
	}
	// 00:10 UTC was 05:40 in the old zone, so its hour began at 23:30 UTC
	// the day before, which counts toward the 23:00 UTC slot.
	if at := 2; int64(pts[at][0]) != start.Add(-70*time.Minute).Unix() || pts[at][1] != bits(100, 3600) {
		t.Errorf("the hour from the old zone = %v", pts)
	}
}

func TestADayReadsMinutesAClockSteppedBackLeftOutOfOrder(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 9, 1, 0, 0, 30, 0, time.UTC)
	s := newSeries(start)
	s.add(start.Add(5*time.Minute), time.Minute, 1, 0, time.UTC)
	s.add(start.Add(2*time.Minute), time.Minute, 2, 0, time.UTC)
	s.add(start.Add(3*time.Minute), time.Minute, 4, 0, time.UTC)
	s.add(start.Add(2*time.Minute+10*time.Second), time.Minute, 8, 0, time.UTC)
	s.add(start.Add(6*time.Minute), time.Minute, 16, 0, time.UTC)
	now := start.Add(6 * time.Minute)
	pts, tot := s.read(Window24h, now, time.UTC)
	if tot.Down != 31 {
		t.Errorf("a day = %+v, %v", tot, pts)
	}
	if len(pts) != 7 || pts[2][1] != bits(10, 60) {
		t.Errorf("points = %v", pts)
	}
}

func TestAMonthReadsAcrossTheClocksChanging(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		zone string
		at   time.Time
	}{
		{"America/New_York", time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)},
		{"Europe/Berlin", time.Date(2026, 10, 25, 1, 0, 0, 0, time.UTC)},
		{"Australia/Lord_Howe", time.Date(2026, 4, 4, 15, 0, 0, 0, time.UTC)},
		{"Australia/Lord_Howe", time.Date(2026, 10, 3, 15, 30, 0, 0, time.UTC)},
	} {
		loc, err := time.LoadLocation(tc.zone)
		if err != nil {
			t.Fatal(err)
		}
		from := tc.at.Add(-2 * time.Hour)
		_, before := from.In(loc).Zone()
		if _, after := tc.at.Add(2 * time.Hour).In(loc).Zone(); before == after {
			t.Fatalf("%s: no change of clocks around %v", tc.zone, tc.at)
		}
		s := newSeries(from)
		var moved uint64
		prev := hourStart(from, loc)
		for end := from.Add(time.Minute); end.Before(tc.at.Add(2 * time.Hour)); end = end.Add(10 * time.Minute) {
			s.add(end, time.Minute, 1, 0, loc)
			moved++
			h := hourStart(end, loc)
			if d := end.Sub(h); d < 0 || d >= time.Hour || h.Before(prev) {
				t.Fatalf("%s: the hour of %v starts at %v", tc.zone, end, h)
			}
			prev = h
			pts, tot := s.read(Window30d, end, loc)
			if n := len(pts); n == 0 || pts[n-1][0] > float64(end.Unix()) || tot.Down != moved {
				t.Fatalf("%s at %v: %d moved, read %+v over %v", tc.zone, end, moved, tot, pts)
			}
		}
	}
}

func TestADayReadsAfterTheClockSteppedBackBeforeCountingBegan(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	s := newSeries(start)
	back := start.Add(-2 * time.Hour)
	s.add(back, time.Second, 5, 0, time.UTC)
	idle := newSeries(start)
	idle.add(back, time.Second, 0, 0, time.UTC)
	for _, w := range []string{Window24h, Window30d} {
		if _, tot := s.read(w, back.Add(time.Second), time.UTC); tot.Down != 5 {
			t.Errorf("%s = %+v", w, tot)
		}
		if pts, _ := idle.read(w, back.Add(time.Second), time.UTC); len(pts) != 1 {
			t.Errorf("%s of an idle link = %v", w, pts)
		}
	}
}

func TestASeriesKeepsNoMonotonicReading(t *testing.T) {
	t.Parallel()
	s := newSeries(time.Now())
	if strings.Contains(s.since.String(), "m=") {
		t.Fatalf("since = %v", s.since)
	}
	back := time.Now().Add(-2 * time.Hour)
	s.add(back, time.Second, 0, 0, nil)
	if strings.Contains(s.since.String(), "m=") || !s.since.Equal(back) {
		t.Errorf("since after the clock stepped back = %v", s.since)
	}
}

func TestAFullWindowHasEverySlotAndNoMore(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	s := newSeries(now.Add(-40 * 24 * time.Hour))
	// A clock that ran ahead counted into a slot still to come.
	s.add(now.Add(time.Hour), time.Minute, 1000, 0, nil)
	for i, end := range []time.Time{now.Add(-hourKept), now.Add(-hourKept + time.Hour), now.Add(-minuteKept), now.Add(-minuteKept + time.Minute), now} {
		s.add(end, time.Minute, 1<<i, 0, nil)
	}
	pts, tot := s.read(Window30d, now, nil)
	if len(pts) != 720 {
		t.Fatalf("a month = %d points", len(pts))
	}
	if tot.Down != 2+4+8+16 || pts[0][1] != bits(2, 3600) || pts[719][1] != bits(16, 1) {
		t.Errorf("a month from %v, %+v", pts[0], tot)
	}
	pts, tot = s.read(Window24h, now, nil)
	if len(pts) != 1440 {
		t.Fatalf("a day = %d points", len(pts))
	}
	if tot.Down != 8+16 || pts[0][1] != bits(8, 60) {
		t.Errorf("a day from %v, %+v", pts[0], tot)
	}
}

// setErrors sets what the kernel says eth0 counted as errors.
func (r *router) setErrors(rx, tx uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.links[1].RXErrors, r.links[1].TXErrors = rx, tx
}

// Errors the kernel counted before the first read are not counted: only
// those found after it are.
func TestErrorsBeforeTheFirstReadAreNotCounted(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.setErrors(147, 0)
	r.step(0)
	if got := r.c.LinkErrors(); len(got) != 0 {
		t.Fatalf("errors from before the first read = %+v", got)
	}
	r.setErrors(150, 2)
	r.step(time.Second)
	if got := r.c.LinkErrors(); len(got) != 1 || got["eth0"] != (Errors{RX: 3, TX: 2}) {
		t.Errorf("errors = %+v", got)
	}
}

// A link's errors show for 72 hours, to the hour, then go.
func TestErrorsGoAfter72Hours(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.step(0)
	r.setErrors(0, 1)
	r.step(time.Second)
	r.step(ErrorsKept)
	if got := r.c.LinkErrors(); got["eth0"] != (Errors{TX: 1}) {
		t.Errorf("72 hours on = %+v", got)
	}
	r.step(time.Hour)
	if got := r.c.LinkErrors(); len(got) != 0 {
		t.Errorf("73 hours on = %+v", got)
	}
}

// A counter that went back belongs to a link made again, which starts
// over without counting; so does a link that went away and came back.
func TestALinkMadeAgainStartsItsErrorsOver(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.setErrors(5, 0)
	r.step(0)
	r.setErrors(0, 0)
	r.step(time.Second)
	r.setErrors(2, 0)
	r.step(time.Second)
	if got := r.c.LinkErrors(); got["eth0"] != (Errors{RX: 2}) {
		t.Fatalf("after the link was made again = %+v", got)
	}
	r.mu.Lock()
	gone := r.links[1]
	r.links = slices.Delete(slices.Clone(r.links), 1, 2)
	r.mu.Unlock()
	r.step(time.Second)
	gone.RXErrors = 9
	r.mu.Lock()
	r.links = slices.Insert(r.links, 1, gone)
	r.mu.Unlock()
	r.step(time.Second)
	if got := r.c.LinkErrors(); got["eth0"] != (Errors{RX: 2}) {
		t.Errorf("after the link came back = %+v", got)
	}
}

// Clearing traffic per link forgets what each link moved and its errors,
// and counting goes on from where each counter stands.
func TestClearingTheLinksKeepsCounting(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.c.follow(r.now)
	r.step(0)
	r.links[1].RXBytes, r.links[1].RXErrors = 1000, 2
	r.step(time.Second)
	if e := r.c.LinkErrors(); e["eth0"].RX != 2 {
		t.Fatalf("errors = %+v", e)
	}
	r.c.ClearLinks()
	if e := r.c.LinkErrors(); len(e) != 0 {
		t.Errorf("errors after the clear = %+v", e)
	}
	for _, l := range r.c.LinkReports(Window24h) {
		if l.Totals != (Totals{}) {
			t.Errorf("%s after the clear = %+v", l.Name, l)
		}
	}
	r.links[1].RXBytes = 1500
	r.step(time.Second)
	for _, l := range r.c.LinkReports(Window5m) {
		if l.Name == "eth0" && l.Totals.Down != 500 {
			t.Errorf("after the clear eth0 moved %+v, want 500 down", l.Totals)
		}
	}
}

// flush hands every minute that is over to the files, as Tick does, and
// returns the lines each link has had written.
func (r *router) flush() map[string][]MinuteLine {
	r.c.mu.Lock()
	r.c.closeMinutes(r.now)
	r.c.mu.Unlock()
	buf := make([]record[MinuteLine], recordsSize())
	n, _ := r.c.linkRecs.after(0, buf)
	out := map[string][]MinuteLine{}
	for _, rec := range buf[:n] {
		out[rec.v.ID] = append(out[rec.v.ID], rec.v)
	}
	return out
}

// find is a link over the longest window, if the counter still has it.
func (r *router) find(name string) (LinkReport, bool) {
	for _, l := range r.c.LinkReports(Window30d) {
		if l.Name == name {
			return l, true
		}
	}
	return LinkReport{}, false
}

// drop takes a link away from the router.
func (r *router) drop(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.links = slices.DeleteFunc(slices.Clone(r.links), func(l network.Link) bool { return l.Name == name })
}

// A link that went away is marked gone and keeps what it moved until
// nothing of it is left in the longest window; then it is forgotten. The
// minute it went away in still reaches the files.
func TestALinkThatWentAwayIsForgottenOnceIdle(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Devices = false
	r.cfg.Interfaces = r.cfg.Interfaces[:2]
	r.c.follow(r.now)
	r.step(0)
	r.mu.Lock()
	r.links[3].RXBytes = 1000
	r.mu.Unlock()
	r.step(time.Second)
	r.drop("eth2")
	r.drop("eth1")
	r.step(time.Second)
	if eth2, ok := r.find("eth2"); !ok || !eth2.Gone || eth2.Totals == (Totals{}) || eth2.Down != 0 || eth2.Up != 0 {
		t.Fatalf("eth2 just after it went = %v %v %v %v, %v", eth2.Gone, eth2.Totals, eth2.Down, eth2.Up, ok)
	}
	if eth0, _ := r.find("eth0"); eth0.Gone {
		t.Errorf("eth0 is still there: %+v", eth0.Totals)
	}
	r.step(29 * 24 * time.Hour)
	if lines := r.flush()["eth2"]; len(lines) != 1 || lines[0].Down+lines[0].Up != 1000 {
		t.Errorf("eth2's lines = %+v", lines)
	}
	if _, ok := r.find("eth2"); !ok {
		t.Error("eth2 forgotten while its month still shows it")
	}
	r.step(2 * 24 * time.Hour)
	if eth2, ok := r.find("eth2"); ok {
		t.Errorf("eth2 kept a month after it moved anything: %v", eth2.Totals)
	}
	// The configuration still names eth1, so it stays, missing.
	if eth1, ok := r.find("eth1"); !ok || !eth1.Gone {
		t.Errorf("configured eth1 = %v, %v", eth1.Gone, ok)
	}
}

// A link that went away with errors and no bytes is kept while its errors
// are, and its minute reaches the files before it is forgotten.
func TestALinkThatWentAwayIsKeptForItsErrors(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Devices = false
	r.cfg.Interfaces = r.cfg.Interfaces[1:]
	r.c.follow(r.now)
	r.step(0)
	r.setErrors(3, 0)
	r.step(time.Second)
	r.drop("eth0")
	r.step(time.Second)
	if _, ok := r.find("eth0"); !ok {
		t.Fatal("eth0 forgotten with an error minute still to write")
	}
	r.step(time.Minute)
	if lines := r.flush()["eth0"]; len(lines) != 1 || lines[0].RXErrors != 3 {
		t.Errorf("eth0's lines = %+v", lines)
	}
	r.step(time.Second)
	if _, ok := r.find("eth0"); !ok {
		t.Error("eth0 forgotten while its errors are kept")
	}
	r.step(ErrorsKept + time.Hour)
	if _, ok := r.find("eth0"); ok {
		t.Error("eth0 kept after its errors aged out")
	}
}

// Clearing the links forgets at once every link the router no longer has
// and does not configure.
func TestClearingTheLinksForgetsTheOnesThatWentAway(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Devices = false
	r.cfg.Interfaces = r.cfg.Interfaces[:2]
	r.c.follow(r.now)
	r.step(0)
	r.mu.Lock()
	r.links[3].RXBytes = 1000
	r.mu.Unlock()
	r.step(time.Second)
	r.drop("eth2")
	r.drop("eth1")
	r.step(time.Second)
	r.c.ClearLinks()
	names := []string{}
	for _, l := range r.c.LinkReports(Window30d) {
		names = append(names, l.Name)
	}
	if !slices.Equal(names, []string{"eth0", "eth1"}) {
		t.Errorf("links after the clear = %v", names)
	}
}

// A link that went away having moved nothing is forgotten at the next
// read, and so is a disabled one; an enabled configured one is kept.
func TestAnIdleLinkThatWentAwayIsForgottenAtOnce(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Devices = false
	r.cfg.Interfaces = r.cfg.Interfaces[:2]
	r.cfg.Interfaces[1].Enabled = false
	r.c.follow(r.now)
	r.step(0)
	r.drop("eth2")
	r.drop("eth1")
	r.drop("eth0")
	r.step(time.Second)
	if _, ok := r.find("eth2"); ok {
		t.Error("unconfigured eth2 kept")
	}
	if _, ok := r.find("eth1"); ok {
		t.Error("disabled eth1 kept")
	}
	if eth0, ok := r.find("eth0"); !ok || !eth0.Gone {
		t.Errorf("configured eth0 = %v, %v", eth0.Gone, ok)
	}
}

// A clock stepped back leaves a link's hours out of order. A link that went
// away is kept while any of them still shows.
func TestALinkThatWentAwayKeepsHoursOutOfOrder(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Devices = false
	r.cfg.Interfaces = r.cfg.Interfaces[:2]
	r.c.follow(r.now)
	set := func(rx uint64) {
		r.mu.Lock()
		r.links[3].RXBytes = rx
		r.mu.Unlock()
	}
	r.step(0)
	set(1000)
	r.step(time.Second) // 12:00:01, the 12:00 hour
	r.step(-2 * time.Hour)
	set(2000)
	r.step(time.Second) // 10:00:02, the 10:00 hour after it
	r.drop("eth2")
	r.step(time.Second)
	r.step(2*time.Hour + time.Minute)
	r.flush()
	// The 10:00 hour is past the month, the 12:00 one is not.
	r.step(30*24*time.Hour - 30*time.Second)
	if _, ok := r.find("eth2"); !ok {
		t.Fatal("eth2 forgotten while its 12:00 hour still shows")
	}
	r.step(2 * time.Hour)
	if _, ok := r.find("eth2"); ok {
		t.Error("eth2 kept after both hours aged out")
	}
}

// A clock stepped forward past every kept hour keeps a link that went away
// until its last minute is handed to the files.
func TestALinkThatWentAwayKeepsItsLastMinuteAcrossAClockStep(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	r.cfg.Traffic.Devices = false
	r.cfg.Interfaces = r.cfg.Interfaces[:2]
	r.c.follow(r.now)
	r.step(0)
	r.mu.Lock()
	r.links[3].RXBytes = 1000
	r.mu.Unlock()
	r.step(time.Second)
	r.drop("eth2")
	r.step(time.Second)
	r.step(31 * 24 * time.Hour)
	if _, ok := r.find("eth2"); !ok {
		t.Fatal("eth2 forgotten with its minute unwritten")
	}
	if lines := r.flush()["eth2"]; len(lines) != 1 || lines[0].Down+lines[0].Up != 1000 {
		t.Errorf("eth2's lines = %+v", lines)
	}
	r.step(time.Second)
	if _, ok := r.find("eth2"); ok {
		t.Error("eth2 kept after its minute was written")
	}
}

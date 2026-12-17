package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ostiole/internal/auth"
	"ostiole/internal/feeds"
	"ostiole/internal/logfile"
	"ostiole/internal/model"
	"ostiole/internal/netlink"
	"ostiole/internal/network"
	"ostiole/internal/store"
	"ostiole/internal/traffic"
)

// countingRouter is a counter over a router with one LAN device busy on
// eth1 and eth0 on the internet, stepped by hand.
func countingRouter(t *testing.T, adjust ...func(*model.Config)) (*traffic.Counter, func(time.Duration, uint64)) {
	t.Helper()
	return countingRouterFlows(t, func(bytes uint64) []netlink.Flow {
		return []netlink.Flow{{ID: 1,
			Forward: netlink.Tuple{Protocol: 6, SrcIP: net.ParseIP("10.0.0.5"), DstIP: net.ParseIP("198.51.100.7"), DstPort: 443, Bytes: bytes / 10},
			Reverse: netlink.Tuple{Protocol: 6, SrcIP: net.ParseIP("198.51.100.7"), DstIP: net.ParseIP("10.0.0.5"), SrcPort: 443, Bytes: bytes}}}
	}, adjust...)
}

// countingRouterFlows is countingRouter over the IPv4 flows flows makes for the bytes counted so far.
func countingRouterFlows(t *testing.T, flows func(bytes uint64) []netlink.Flow, adjust ...func(*model.Config)) (*traffic.Counter, func(time.Duration, uint64)) {
	t.Helper()
	var mu sync.Mutex
	now := time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)
	var bytes uint64
	cfg := &model.Config{
		Zones:      []model.Zone{{Name: "wan", External: true}, {Name: "lan"}},
		Interfaces: []model.Interface{{Name: "eth1", Zone: "lan"}, {Name: "eth0", Zone: "wan", Description: "Fibre"}},
		Traffic:    model.Traffic{Devices: true},
	}
	for _, f := range adjust {
		f(cfg)
	}
	c := &traffic.Counter{
		Source: func() *model.Config { return cfg },
		Log:    slog.New(slog.DiscardHandler),
		Links: func() ([]network.Link, error) {
			mu.Lock()
			defer mu.Unlock()
			return []network.Link{
				{Name: "eth0", Index: 2, Addresses: []string{"203.0.113.2/24"}, RXBytes: bytes, TXBytes: bytes / 10},
				{Name: "eth1", Index: 3, Addresses: []string{"10.0.0.1/24"}},
				{Name: "wlan9", Index: 4},
			}, nil
		},
		Flows: func(fam int, fn func(netlink.Flow)) error {
			mu.Lock()
			bytes := bytes
			mu.Unlock()
			if fam == unix.AF_INET {
				for _, f := range flows(bytes) {
					fn(f)
				}
			}
			return nil
		},
		Neighbours: func() ([]netlink.Neighbour, error) {
			hw, _ := net.ParseMAC("aa:bb:cc:00:00:05")
			return []netlink.Neighbour{{LinkIndex: 3, IP: net.ParseIP("10.0.0.5"), HardwareAddr: hw, State: unix.NUD_REACHABLE}}, nil
		},
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	}
	step := func(d time.Duration, total uint64) {
		mu.Lock()
		now = now.Add(d)
		bytes = total
		at := now
		mu.Unlock()
		c.Tick(at)
	}
	return c, step
}

// The Traffic page's reads: links in the configuration's order with what
// it says of them, devices named as the leases page names them, one
// device's points, and the windows it knows.
func TestTrafficReads(t *testing.T) {
	t.Parallel()
	c, step := countingRouter(t)
	step(0, 1000)
	step(5*time.Second, 51000)
	srv := newTestServerWith(t, func(d *Deps) {
		d.Traffic = c
		d.Engine.Store()
	})

	resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/interfaces", nil)
	var links trafficLinks
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &links) != nil {
		t.Fatalf("interfaces: %d %s", resp.StatusCode, raw)
	}
	if links.Window != "5m" || len(links.Links) != 3 || links.Links[2].Name != "wlan9" || links.Links[2].Configured {
		t.Errorf("links = %s", raw)
	}
	resp, raw = do(t, srv, http.MethodGet, "/api/v1/traffic/devices?window=24h", nil)
	var devices trafficDevices
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &devices) != nil {
		t.Fatalf("devices: %d %s", resp.StatusCode, raw)
	}
	if !devices.Counting || devices.Interval != 5 || len(devices.Devices) != 1 ||
		devices.Devices[0].ID != "aa:bb:cc:00:00:05" || devices.Devices[0].Totals.Down != 50000 {
		t.Errorf("devices = %s", raw)
	}
	resp, raw = do(t, srv, http.MethodGet, "/api/v1/traffic/devices/aa:bb:cc:00:00:05?window=30d", nil)
	var one trafficDevice
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &one) != nil || len(one.Points) == 0 {
		t.Errorf("one device: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/devices/nobody", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("nobody: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/interfaces?window=1y", nil); resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(raw), "5m, 24h, 30d") {
		t.Errorf("a year: %d %s", resp.StatusCode, raw)
	}
}

// A viewer reads traffic, and only an admin may clear it.
func TestClearingTrafficTakesAnAdmin(t *testing.T) {
	t.Parallel()
	c, step := countingRouter(t)
	step(0, 1000)
	step(5*time.Second, 51000)
	srv := newTestServerWith(t, func(d *Deps) {
		tokens, err := auth.NewTokens(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		d.Tokens, d.Traffic = tokens, c
	})
	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleOperator} {
		token := mintToken(t, srv, string(role), string(role))
		for _, path := range []string{"/api/v1/traffic", "/api/v1/traffic/destinations"} {
			if resp, raw := withToken(t, srv, http.MethodDelete, path, token); resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s cleared %s: %d %s", role, path, resp.StatusCode, raw)
			}
		}
	}
	if got := c.DeviceReports(traffic.Window24h); len(got) != 1 {
		t.Fatalf("devices before clear = %+v", got)
	}
	admin := mintToken(t, srv, "own", string(auth.RoleAdmin))
	if resp, raw := withToken(t, srv, http.MethodDelete, "/api/v1/traffic", admin); resp.StatusCode != http.StatusOK {
		t.Errorf("admin: %d %s", resp.StatusCode, raw)
	}
	if got := c.DeviceReports(traffic.Window24h); len(got) != 0 {
		t.Errorf("devices after clear = %+v", got)
	}
}

// Clear takes the devices' and the destinations' files with them; the
// links' stay, as they are always counted. Clearing the destinations
// leaves the devices and their files.
func TestClearingTrafficDeletesItsFiles(t *testing.T) {
	t.Parallel()
	c, step := countingRouter(t, func(cfg *model.Config) {
		cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true}
	})
	step(0, 1000)
	step(5*time.Second, 51000)
	dir := t.TempDir()
	mkdirs := func() {
		for _, name := range []string{traffic.LinksFile, traffic.DevicesFile, traffic.DestinationsFile} {
			if err := os.MkdirAll(filepath.Join(dir, name), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	kept := func(want map[string]bool) {
		t.Helper()
		for name, keep := range want {
			if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != keep {
				t.Errorf("%s kept = %v, want %v", name, err == nil, keep)
			}
		}
	}
	mkdirs()
	files := &logfile.Writer{Dir: dir, Source: func() *model.Config { return nil }, Log: slog.New(slog.DiscardHandler)}
	srv := newTestServerWith(t, func(d *Deps) { d.Traffic, d.LogFiles = c, files })
	if rows, held, _ := c.Destinations(time.Hour, ""); len(rows) == 0 || held == 0 {
		t.Fatal("no destinations to clear")
	}
	if resp, raw := do(t, srv, http.MethodDelete, "/api/v1/traffic/destinations", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("clear destinations: %d %s", resp.StatusCode, raw)
	}
	kept(map[string]bool{traffic.LinksFile: true, traffic.DevicesFile: true, traffic.DestinationsFile: false})
	if rows, held, _ := c.Destinations(time.Hour, ""); len(rows) != 0 || held != 0 {
		t.Errorf("destinations after their clear = %+v", rows)
	}
	if got := c.DeviceReports(traffic.Window24h); len(got) != 1 {
		t.Errorf("devices after the destinations' clear = %+v", got)
	}
	mkdirs()
	if resp, raw := do(t, srv, http.MethodDelete, "/api/v1/traffic", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("clear: %d %s", resp.StatusCode, raw)
	}
	kept(map[string]bool{traffic.LinksFile: true, traffic.DevicesFile: false, traffic.DestinationsFile: false})
}

// The stream carries the links each second.
func TestTrafficStream(t *testing.T) {
	t.Parallel()
	c, step := countingRouter(t)
	srv := newTestServerWith(t, func(d *Deps) { d.Traffic = c })
	stream := openStream(t, srv, "/api/v1/traffic/stream", "")
	readUntil(t, stream, ": connected")
	go func() {
		for range 50 {
			step(time.Second, 1000)
			time.Sleep(20 * time.Millisecond)
		}
	}()
	if data := nextData(t, stream); !strings.Contains(data, `"kind":"links"`) || !strings.Contains(data, `"id":"eth0"`) {
		t.Errorf("event = %s", data)
	}
}

// Destinations read as the name the device asked for, with the service
// its port is, the most first, searched and paged.
func TestTrafficDestinations(t *testing.T) {
	t.Parallel()
	c, step := countingRouter(t, func(cfg *model.Config) {
		cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true}
	})
	step(0, 1000)
	c.Names().Answered(netip.MustParseAddr("10.0.0.5"), "example.com",
		[]netip.Addr{netip.MustParseAddr("198.51.100.7")}, time.Now())
	step(5*time.Second, 51000)
	srv := newTestServerWith(t, func(d *Deps) { d.Traffic = c })

	read := func(query string) trafficDestinations {
		t.Helper()
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations"+query, nil)
		var out trafficDestinations
		if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("%s: %d %s", query, resp.StatusCode, raw)
		}
		return out
	}
	got := read("")
	if !got.Enabled || got.Window != "24h" || got.Held != 1 || len(got.Entries) != 1 {
		t.Fatalf("destinations = %+v", got)
	}
	if e := got.Entries[0]; e.Destination != "example.com" || e.Service != "HTTPS" || e.Down != 50000 ||
		e.Device != "aa:bb:cc:00:00:05" || e.Connections != 1 || e.Address != "198.51.100.7" {
		t.Errorf("row = %+v", e)
	}
	if n := len(read("?q=https+example").Entries); n != 1 {
		t.Errorf("a search for what it shows found %d", n)
	}
	if n := len(read("?q=nothing").Entries); n != 0 {
		t.Errorf("a search for nothing found %d", n)
	}
	if n := len(read("?device=10.0.0.9").Entries); n != 0 {
		t.Errorf("another device's rows = %d", n)
	}
	if got := read("?window=1h&limit=1&offset=1"); len(got.Entries) != 0 || got.More {
		t.Errorf("past the end = %+v", got)
	}
	if resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations?window=5m", nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("5m: %d %s", resp.StatusCode, raw)
	}
}

// Rows with the same bytes, name and device read in one order on every
// read and across pages, whatever order the counter hands them over in.
func TestTrafficDestinationsTieBreak(t *testing.T) {
	t.Parallel()
	ports := []struct {
		proto uint8
		port  uint16
	}{{6, 443}, {6, 80}, {17, 443}, {6, 8080}, {17, 53}, {6, 22}, {17, 80}, {6, 8443}}
	c, step := countingRouterFlows(t, func(bytes uint64) []netlink.Flow {
		out := make([]netlink.Flow, 0, len(ports))
		for i, p := range ports {
			out = append(out, netlink.Flow{ID: uint32(i + 1),
				Forward: netlink.Tuple{Protocol: p.proto, SrcIP: net.ParseIP("10.0.0.5"), DstIP: net.ParseIP("198.51.100.7"), DstPort: p.port, Bytes: bytes / 10},
				Reverse: netlink.Tuple{Protocol: p.proto, SrcIP: net.ParseIP("198.51.100.7"), DstIP: net.ParseIP("10.0.0.5"), SrcPort: p.port, Bytes: bytes}})
		}
		return out
	}, func(cfg *model.Config) {
		cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true}
	})
	step(0, 1000)
	step(5*time.Second, 51000)
	srv := newTestServerWith(t, func(d *Deps) { d.Traffic = c })

	read := func(query string) []string {
		t.Helper()
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations"+query, nil)
		var out trafficDestinations
		if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("%s: %d %s", query, resp.StatusCode, raw)
		}
		rows := make([]string, 0, len(out.Entries))
		for _, e := range out.Entries {
			rows = append(rows, fmt.Sprintf("%s/%d", e.Protocol, e.Port))
		}
		return rows
	}
	want := []string{"tcp/22", "tcp/80", "tcp/443", "tcp/8080", "tcp/8443", "udp/53", "udp/80", "udp/443"}
	if got := read(""); !slices.Equal(got, want) {
		t.Fatalf("rows = %v, want %v", got, want)
	}
	for i := range 50 {
		if got := read(""); !slices.Equal(got, want) {
			t.Fatalf("read %d: rows = %v, want %v", i, got, want)
		}
	}
	var paged []string
	for offset := range len(want) {
		paged = append(paged, read(fmt.Sprintf("?limit=1&offset=%d", offset))...)
	}
	if !slices.Equal(paged, want) {
		t.Errorf("one row a page = %v, want %v", paged, want)
	}
}

// sortFixture is four rows that differ in every column, told apart by port:
//
//	port  device     destination        up   down  connections  last seen
//	443   aa:bb:..05 beta.example.com   50   500   1            newest
//	53    10.0.0.6   203.0.113.9        240  80    2
//	8080  10.0.0.7   Alpha.example.com  90   360   3
//	9999  10.0.0.8   203.0.113.10       320  40    4            oldest
//
// Ports 443 and 53 are named services, 8080 and 9999 are not.
func sortFixture(t *testing.T, adjust ...func(*model.Config)) *traffic.Counter {
	t.Helper()
	type row struct {
		device string
		dst    string
		proto  uint8
		port   uint16
		flows  uint32
		stop   uint64
		up     uint64
		down   uint64
	}
	rows := []row{
		{"10.0.0.5", "198.51.100.7", 6, 443, 1, 5, 10, 100},
		{"10.0.0.6", "203.0.113.9", 17, 53, 2, 4, 30, 10},
		{"10.0.0.7", "198.51.100.8", 6, 8080, 3, 3, 10, 40},
		{"10.0.0.8", "203.0.113.10", 17, 9999, 4, 2, 40, 5},
	}
	c, step := countingRouterFlows(t, func(phase uint64) []netlink.Flow {
		var out []netlink.Flow
		id := uint32(0)
		for _, r := range rows {
			n := min(phase, r.stop)
			for i := range r.flows {
				id++
				out = append(out, netlink.Flow{ID: id,
					Forward: netlink.Tuple{Protocol: r.proto, SrcIP: net.ParseIP(r.device), DstIP: net.ParseIP(r.dst), SrcPort: 40000 + uint16(i), DstPort: r.port, Bytes: n * r.up},
					Reverse: netlink.Tuple{Protocol: r.proto, SrcIP: net.ParseIP(r.dst), DstIP: net.ParseIP(r.device), SrcPort: r.port, DstPort: 40000 + uint16(i), Bytes: n * r.down}})
			}
		}
		return out
	}, append([]func(*model.Config){func(cfg *model.Config) {
		cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true}
	}}, adjust...)...)
	step(0, 0)
	c.Names().Answered(netip.MustParseAddr("10.0.0.5"), "beta.example.com", []netip.Addr{netip.MustParseAddr("198.51.100.7")}, time.Now())
	c.Names().Answered(netip.MustParseAddr("10.0.0.7"), "Alpha.example.com", []netip.Addr{netip.MustParseAddr("198.51.100.8")}, time.Now())
	for phase := uint64(1); phase <= 5; phase++ {
		step(5*time.Second, phase)
	}
	return c
}

// Each key orders the rows its own way first and the other way second, the
// order is the same on every page, and the key and direction come back.
func TestTrafficDestinationsSort(t *testing.T) {
	t.Parallel()
	srv := newTestServerWith(t, func(d *Deps) { d.Traffic = sortFixture(t) })
	read := func(query string) trafficDestinations {
		t.Helper()
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations"+query, nil)
		var out trafficDestinations
		if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("%s: %d %s", query, resp.StatusCode, raw)
		}
		return out
	}
	ports := func(out trafficDestinations) []uint16 {
		var p []uint16
		for _, e := range out.Entries {
			p = append(p, e.Port)
		}
		return p
	}
	for _, tc := range []struct {
		key, first string
		asc, desc  []uint16
	}{
		{"total", "desc", []uint16{53, 9999, 8080, 443}, []uint16{443, 8080, 9999, 53}},
		{"down", "desc", []uint16{9999, 53, 8080, 443}, []uint16{443, 8080, 53, 9999}},
		{"up", "desc", []uint16{443, 8080, 53, 9999}, []uint16{9999, 53, 8080, 443}},
		{"connections", "desc", []uint16{443, 53, 8080, 9999}, []uint16{9999, 8080, 53, 443}},
		{"lastSeen", "desc", []uint16{9999, 8080, 53, 443}, []uint16{443, 53, 8080, 9999}},
		{"destination", "asc", []uint16{8080, 443, 53, 9999}, []uint16{9999, 53, 443, 8080}},
		{"device", "asc", []uint16{53, 8080, 9999, 443}, []uint16{443, 9999, 8080, 53}},
		{"service", "asc", []uint16{53, 443, 8080, 9999}, []uint16{9999, 8080, 443, 53}},
	} {
		first, second := tc.desc, tc.asc
		if tc.first == "asc" {
			first, second = tc.asc, tc.desc
		}
		other := map[string]string{"asc": "desc", "desc": "asc"}[tc.first]
		for _, c := range []struct {
			query, dir string
			want       []uint16
		}{
			{"?sort=" + tc.key, tc.first, first},
			{"?sort=" + tc.key + "&dir=" + tc.first, tc.first, first},
			{"?sort=" + tc.key + "&dir=" + other, other, second},
		} {
			got := read(c.query)
			if got.Sort != tc.key || got.Dir != c.dir || !slices.Equal(ports(got), c.want) {
				t.Errorf("%s: sort %s %s, ports %v; want %s %s, %v", c.query, got.Sort, got.Dir, ports(got), tc.key, c.dir, c.want)
			}
		}
	}

	if got, want := read(""), read("?sort=total&dir=desc"); got.Sort != "total" || got.Dir != "desc" || !slices.Equal(ports(got), ports(want)) {
		t.Errorf("no parameters: %s %s %v, want total desc %v", got.Sort, got.Dir, ports(got), ports(want))
	}
	if got := read("?dir=asc"); got.Sort != "total" || got.Dir != "asc" || !slices.Equal(ports(got), []uint16{53, 9999, 8080, 443}) {
		t.Errorf("dir alone: %s %s %v", got.Sort, got.Dir, ports(got))
	}

	var paged []uint16
	for offset := range 4 {
		page := read(fmt.Sprintf("?sort=down&limit=1&offset=%d", offset))
		if page.Sort != "down" || (offset < 3) != page.More || (page.More && page.Next != offset+1) {
			t.Errorf("page %d = %+v", offset, page)
		}
		paged = append(paged, ports(page)...)
	}
	if want := []uint16{443, 8080, 53, 9999}; !slices.Equal(paged, want) {
		t.Errorf("one row a page, by down = %v, want %v", paged, want)
	}

	keys := make([]string, len(destinationOrders))
	for i, o := range destinationOrders {
		keys[i] = o.key
	}
	for query, mention := range map[string][]string{
		"?sort=speed":           keys,
		"?sort=Total":           keys,
		"?dir=up":               {"asc", "desc"},
		"?sort=down&dir=newest": {"asc", "desc"},
	} {
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations"+query, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", query, resp.StatusCode, raw)
		}
		for _, word := range mention {
			if !strings.Contains(string(raw), word) {
				t.Errorf("%s: the error does not name %q: %s", query, word, raw)
			}
		}
	}
}

// The columns a request cannot set up cheaply: device names in any case and
// the router's own row, names before addresses, addresses in numeric order,
// and the ports without a service name.
func TestDestinationOrders(t *testing.T) {
	t.Parallel()
	row := func(device, deviceName, destination, protocol string, port uint16) destinationRow {
		return destinationRow{
			DestinationRow: traffic.DestinationRow{Device: device, Destination: destination, Protocol: protocol, Port: port},
			DeviceName:     deviceName,
			Service:        serviceName(protocol, port),
		}
	}
	order := func(key, dir string, rows ...destinationRow) []int {
		t.Helper()
		o, dir, err := parseDestinationOrder(key, dir)
		if err != nil {
			t.Fatal(err)
		}
		tagged := slices.Clone(rows)
		for i := range tagged {
			tagged[i].Connections = i
		}
		sortDestinations(tagged, o, dir)
		var got []int
		for _, r := range tagged {
			got = append(got, r.Connections)
		}
		return got
	}

	devices := []destinationRow{
		row("aa:bb:cc:00:00:01", "kitchen", "x", "tcp", 1),
		row("router", "", "x", "tcp", 1),
		row("aa:bb:cc:00:00:02", "Attic", "x", "tcp", 1),
		row("10.0.0.9", "", "x", "tcp", 1),
		row("aa:bb:cc:00:00:03", "", "x", "tcp", 1),
	}
	if got, want := order("device", "", devices...), []int{3, 4, 2, 0, 1}; !slices.Equal(got, want) {
		t.Errorf("devices = %v, want %v", got, want)
	}
	if got, want := order("device", "desc", devices...), []int{1, 0, 2, 4, 3}; !slices.Equal(got, want) {
		t.Errorf("devices descending = %v, want %v", got, want)
	}

	dests := []destinationRow{
		row("d", "", "2001:db8::1", "tcp", 1),
		row("d", "", "Zulu.example.com", "tcp", 1),
		row("d", "", "192.0.2.10", "tcp", 1),
		row("d", "", "alpha.example.com", "tcp", 1),
		row("d", "", "192.0.2.9", "tcp", 1),
		row("d", "", "Bravo.example.com", "tcp", 1),
	}
	if got, want := order("destination", "", dests...), []int{3, 5, 1, 4, 2, 0}; !slices.Equal(got, want) {
		t.Errorf("destinations = %v, want %v", got, want)
	}
	if got, want := order("destination", "desc", dests...), []int{0, 2, 4, 1, 5, 3}; !slices.Equal(got, want) {
		t.Errorf("destinations descending = %v, want %v", got, want)
	}

	services := []destinationRow{
		row("d", "", "x", "udp", 8080),
		row("d", "", "x", "tcp", 443),
		row("d", "", "x", "tcp", 8080),
		row("d", "", "x", "icmp", 0),
		row("d", "", "x", "udp", 53),
		row("d", "", "x", "tcp", 22),
		row("d", "", "x", "tcp", 53),
	}
	if got, want := order("service", "", services...), []int{6, 4, 1, 5, 3, 2, 0}; !slices.Equal(got, want) {
		t.Errorf("services = %v, want %v", got, want)
	}
	if got, want := order("service", "desc", services...), []int{0, 2, 3, 5, 1, 4, 6}; !slices.Equal(got, want) {
		t.Errorf("services descending = %v, want %v", got, want)
	}
}

// fakeCountries is a country table of a few addresses.
type fakeCountries struct {
	codes  map[netip.Addr]string
	status feeds.CountriesStatus
}

func (f fakeCountries) View() CountryView {
	return CountryView{Lookup: func(a netip.Addr) string { return f.codes[a] }, Status: f.status}
}

// With countries on, each row says where its address is, the codes are
// those of the rows the other filters leave, the filter and the sort key
// work, and unknown countries sort last both ways. Off, nothing shows.
func TestTrafficDestinationsCountry(t *testing.T) {
	t.Parallel()
	var cfg *model.Config
	c := sortFixture(t, func(c *model.Config) {
		cfg = c
		c.Traffic.Destinations.Countries = true
	})
	table := fakeCountries{
		codes: map[netip.Addr]string{
			netip.MustParseAddr("198.51.100.7"): "de", // 443
			netip.MustParseAddr("203.0.113.9"):  "us", // 53
			netip.MustParseAddr("198.51.100.8"): "de", // 8080
		},
		status: feeds.CountriesStatus{Source: "registries", FetchedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Ranges: 3},
	}
	srv := newTestServerWith(t, func(d *Deps) { d.Traffic, d.Countries = c, table })
	bare := newTestServerWith(t, func(d *Deps) { d.Traffic = c })

	get := func(srv *httptest.Server, query string) (trafficDestinations, string) {
		t.Helper()
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations"+query, nil)
		var out trafficDestinations
		if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("%s: %d %s", query, resp.StatusCode, raw)
		}
		return out, string(raw)
	}
	ports := func(out trafficDestinations) []uint16 {
		var p []uint16
		for _, e := range out.Entries {
			p = append(p, e.Port)
		}
		return p
	}
	check := func(srv *httptest.Server, query string, wantPorts []uint16, wantCodes []string) {
		t.Helper()
		got, raw := get(srv, query)
		if !slices.Equal(ports(got), wantPorts) || !slices.Equal(got.CountryCodes, wantCodes) {
			t.Errorf("%s: ports %v, codes %v; want %v, %v (%s)", query, ports(got), got.CountryCodes, wantPorts, wantCodes, raw)
		}
	}

	got, _ := get(srv, "")
	byPort := map[uint16]string{}
	for _, e := range got.Entries {
		byPort[e.Port] = e.Country
	}
	if want := map[uint16]string{443: "de", 53: "us", 8080: "de", 9999: ""}; !maps.Equal(byPort, want) {
		t.Errorf("countries = %v, want %v", byPort, want)
	}
	if !got.Geo.Enabled || got.Geo.CountriesStatus == nil || got.Geo.Source != "registries" || got.Geo.Ranges != 3 || !got.Geo.FetchedAt.Equal(table.status.FetchedAt) {
		t.Errorf("geo = %+v", got.Geo)
	}

	all := []uint16{443, 8080, 9999, 53}
	check(srv, "", all, []string{"de", "us"})
	check(srv, "?country=de", []uint16{443, 8080}, []string{"de", "us"})
	check(srv, "?country=us", []uint16{53}, []string{"de", "us"})
	check(srv, "?country=fr", nil, []string{"de", "us"})
	check(srv, "?country=de&q=https", []uint16{443}, []string{"de"})
	check(srv, "?country=us&q=https", nil, []string{"de"})
	check(srv, "?country=de&device=10.0.0.6", nil, []string{"us"})
	check(srv, "?sort=country", []uint16{443, 8080, 53, 9999}, []string{"de", "us"})
	check(srv, "?sort=country&dir=desc", []uint16{53, 443, 8080, 9999}, []string{"de", "us"})
	check(srv, "?sort=country&country=de", []uint16{443, 8080}, []string{"de", "us"})
	if got, _ := get(srv, "?sort=country"); got.Sort != "country" || got.Dir != "asc" {
		t.Errorf("sort = %s %s", got.Sort, got.Dir)
	}
	for _, query := range []string{"?country=DE", "?country=deu", "?country=1"} {
		if resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations"+query, nil); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s", query, resp.StatusCode, raw)
		}
	}

	off := func(label string, srv *httptest.Server) {
		t.Helper()
		for _, query := range []string{"", "?country=de", "?sort=country"} {
			got, raw := get(srv, query)
			if !slices.Equal(ports(got), all) || len(got.CountryCodes) != 0 || got.Geo.Enabled || got.Geo.CountriesStatus != nil {
				t.Errorf("%s %s: ports %v, codes %v, geo %+v", label, query, ports(got), got.CountryCodes, got.Geo)
			}
			if !strings.Contains(raw, `"geo":{"enabled":false}`) || strings.Contains(raw, `"country":`) || strings.Contains(raw, `"countryCodes"`) {
				t.Errorf("%s %s: %s", label, query, raw)
			}
		}
	}
	off("no table", bare)
	cfg.Traffic.Destinations.Countries = false
	off("switched off", srv)
}

// newFixture is four rows, told apart by port, that each device reached for
// the first time at a different moment: 443 a day and a half before the rest,
// then 53, 8080 and 9999 five seconds apart.
func newFixture(t *testing.T) *traffic.Counter {
	t.Helper()
	rows := []struct {
		device, dst string
		port        uint16
		start       uint64
	}{
		{"10.0.0.5", "198.51.100.7", 443, 1},
		{"10.0.0.6", "198.51.100.8", 53, 2},
		{"10.0.0.7", "198.51.100.9", 8080, 3},
		{"10.0.0.8", "198.51.100.10", 9999, 4},
	}
	c, step := countingRouterFlows(t, func(phase uint64) []netlink.Flow {
		var out []netlink.Flow
		for i, r := range rows {
			if phase < r.start {
				continue
			}
			out = append(out, netlink.Flow{ID: uint32(i + 1),
				Forward: netlink.Tuple{Protocol: 6, SrcIP: net.ParseIP(r.device), DstIP: net.ParseIP(r.dst), SrcPort: 40000, DstPort: r.port, Bytes: 100},
				Reverse: netlink.Tuple{Protocol: 6, SrcIP: net.ParseIP(r.dst), DstIP: net.ParseIP(r.device), SrcPort: r.port, DstPort: 40000, Bytes: 1000}})
		}
		return out
	}, func(cfg *model.Config) {
		cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true}
	})
	step(0, 0)
	step(5*time.Second, 1)
	step(30*time.Hour, 2)
	step(5*time.Second, 3)
	step(5*time.Second, 4)
	return c
}

// A row is new while its device's first contact with the destination is
// less than a day old; new rows sort by that contact, the others last both
// ways, and the filter keeps the new ones.
func TestTrafficDestinationsNew(t *testing.T) {
	t.Parallel()
	srv := newTestServerWith(t, func(d *Deps) { d.Traffic = newFixture(t) })
	read := func(query string) trafficDestinations {
		t.Helper()
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations?window=7d"+query, nil)
		var out trafficDestinations
		if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("%s: %d %s", query, resp.StatusCode, raw)
		}
		return out
	}
	ports := func(out trafficDestinations) []uint16 {
		var p []uint16
		for _, e := range out.Entries {
			p = append(p, e.Port)
		}
		return p
	}
	for query, want := range map[string][]uint16{
		"&sort=new":                          {9999, 8080, 53, 443},
		"&sort=new&dir=desc":                 {9999, 8080, 53, 443},
		"&sort=new&dir=asc":                  {53, 8080, 9999, 443},
		"&new=1&sort=new":                    {9999, 8080, 53},
		"&new=1&sort=new&dir=asc":            {53, 8080, 9999},
		"&new=1&sort=new&limit=1":            {9999},
		"&new=1&sort=new&offset=2":           {53},
		"&new=1&q=8080":                      {8080},
		"&new=1&device=aa:bb:cc:00:00:05":    nil,
		"&sort=new&device=aa:bb:cc:00:00:05": {443},
		"&sort=new&limit=1&offset=3":         {443},
	} {
		if got := ports(read(query)); !slices.Equal(got, want) {
			t.Errorf("%s: ports %v, want %v", query, got, want)
		}
	}

	got := read("&sort=new")
	if got.Sort != "new" || got.Dir != "desc" {
		t.Errorf("sort = %s %s", got.Sort, got.Dir)
	}
	times := map[uint16]time.Time{}
	for _, e := range got.Entries {
		times[e.Port] = e.FirstSeen
		if e.FirstSeen.IsZero() || e.New != (e.Port != 443) {
			t.Errorf("port %d: new %v, first seen %v", e.Port, e.New, e.FirstSeen)
		}
	}
	if !times[9999].After(times[8080]) || !times[8080].After(times[53]) || !times[53].After(times[443]) ||
		times[53].Sub(times[443]) < 29*time.Hour {
		t.Errorf("first contacts = %v", times)
	}
	for _, query := range []string{"&new=0", "&new=true", "&new=2"} {
		if resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations?window=7d"+query, nil); resp.StatusCode != http.StatusBadRequest ||
			!strings.Contains(string(raw), "new") {
			t.Errorf("%s: %d %s", query, resp.StatusCode, raw)
		}
	}
}

// The destinations route's description names every key the table can be
// ordered by, and the parameters that narrow it.
func TestTheDestinationsRouteIsDocumentedWithItsParameters(t *testing.T) {
	t.Parallel()
	doc := routeDocs["GET /api/v1/traffic/destinations"].summary
	words := []string{"sort", "dir", "new=1", "country", "q", "offset"}
	for _, o := range destinationOrders {
		words = append(words, o.key)
	}
	for _, w := range words {
		if !strings.Contains(doc, w) {
			t.Errorf("the description does not mention %q: %s", w, doc)
		}
	}
}

// shiftingCountries is a table that is another every time it is viewed, as a
// table rebuilt or switched off between two rows' lookups would be: the
// number of the view is the country of every address in it and its range count.
type shiftingCountries struct{ views atomic.Int32 }

// countryOfView is the code every address has in the nth view.
func countryOfView(n int32) string { return string([]rune{'a' + n, 'x'}) }

func (f *shiftingCountries) View() CountryView {
	n := f.views.Add(1)
	code := countryOfView(n)
	return CountryView{
		Lookup: func(netip.Addr) string { return code },
		Status: feeds.CountriesStatus{Source: "registries", Ranges: int(n)},
	}
}

// A page is looked up against one table, the one its geo describes, however
// the table changes while it is built.
func TestTrafficDestinationsLooksEveryRowUpInOneView(t *testing.T) {
	t.Parallel()
	c := sortFixture(t, func(c *model.Config) { c.Traffic.Destinations.Countries = true })
	table := &shiftingCountries{}
	srv := newTestServerWith(t, func(d *Deps) { d.Traffic, d.Countries = c, table })
	for i := range 3 {
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations", nil)
		var out trafficDestinations
		if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("%d: %d %s", i, resp.StatusCode, raw)
		}
		if got := table.views.Load(); got != int32(i+1) {
			t.Fatalf("%d requests viewed the table %d times", i+1, got)
		}
		code := countryOfView(int32(i + 1))
		if len(out.Entries) != 4 || !out.Geo.Enabled || out.Geo.CountriesStatus == nil || out.Geo.Ranges != i+1 {
			t.Fatalf("%d: geo %+v, %d rows", i, out.Geo, len(out.Entries))
		}
		for _, e := range out.Entries {
			if e.Country != code {
				t.Errorf("%d: port %d is in %q, want %q from the page's one view", i, e.Port, e.Country, code)
			}
		}
		if !slices.Equal(out.CountryCodes, []string{code}) {
			t.Errorf("%d: codes %v, want [%s]", i, out.CountryCodes, code)
		}
	}
}

// The rows a page says are recorded and the countries it says are on never
// disagree: until the counter follows a configuration that switched
// destinations on, there are no rows and no geo, whatever the table says.
func TestTrafficDestinationsGeoFollowsTheRowsBeingOn(t *testing.T) {
	t.Parallel()
	var cfg *model.Config
	c, step := countingRouter(t, func(c *model.Config) { cfg = c })
	step(0, 1000)
	step(5*time.Second, 2000)
	table := &shiftingCountries{}
	srv := newTestServerWith(t, func(d *Deps) { d.Traffic, d.Countries = c, table })
	read := func() trafficDestinations {
		t.Helper()
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/destinations?country=de", nil)
		var out trafficDestinations
		if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("%d %s", resp.StatusCode, raw)
		}
		return out
	}
	cfg.Traffic.Destinations = model.TrafficDestinations{Enabled: true, Countries: true}
	if out := read(); out.Enabled || out.Geo.Enabled || out.Geo.CountriesStatus != nil || out.CountryCodes != nil || table.views.Load() != 0 {
		t.Errorf("before the counter follows: enabled %v, geo %+v, %d views", out.Enabled, out.Geo, table.views.Load())
	}
	step(time.Minute, 3000)
	if out := read(); !out.Enabled || !out.Geo.Enabled || table.views.Load() != 1 {
		t.Errorf("after: enabled %v, geo %+v, %d views", out.Enabled, out.Geo, table.views.Load())
	}
}

// A link the router no longer has and does not configure, or configures
// disabled, shows, marked gone, only while it moved something in the
// window; an enabled configured one that went away stays.
func TestTrafficLeavesOutARemovedLinkThatMovedNothing(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	now := time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)
	links := []network.Link{{Name: "eth0", Index: 2}, {Name: "eth1", Index: 3}, {Name: "wg9", Index: 4}, {Name: "wg8", Index: 5}}
	cfg := starter()
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{Name: "wg8", Zone: "lan", IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}})
	c := &traffic.Counter{
		Source: func() *model.Config { return cfg },
		Log:    slog.New(slog.DiscardHandler),
		Links: func() ([]network.Link, error) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(links), nil
		},
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	}
	step := func(d time.Duration, change func()) {
		mu.Lock()
		now = now.Add(d)
		if change != nil {
			change()
		}
		at := now
		mu.Unlock()
		c.Tick(at)
	}
	step(0, nil)
	step(time.Second, func() { links[2].RXBytes, links[3].RXBytes = 1000, 1000 })
	step(time.Second, func() { links = links[:1] })
	step(10*time.Minute, nil)
	srv := newTestServerWith(t, func(d *Deps) {
		d.Traffic = c
		if _, err := d.Engine.Store().Save(cfg, "", store.Author{}); err != nil {
			t.Fatal(err)
		}
	})
	read := func(window string) map[string]trafficLink {
		t.Helper()
		resp, raw := do(t, srv, http.MethodGet, "/api/v1/traffic/interfaces?window="+window, nil)
		var got trafficLinks
		if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &got) != nil {
			t.Fatalf("interfaces: %d %s", resp.StatusCode, raw)
		}
		out := map[string]trafficLink{}
		for _, l := range got.Links {
			out[l.Name] = l
		}
		return out
	}
	five := read("5m")
	if _, ok := five["wg9"]; ok {
		t.Errorf("wg9 shown in a window it moved nothing in: %+v", five["wg9"])
	}
	if eth1, ok := five["eth1"]; !ok || !eth1.Gone || !eth1.Configured {
		t.Errorf("eth1 = %+v, %v", eth1, ok)
	}
	if _, ok := five["wg8"]; ok {
		t.Errorf("disabled wg8 shown in a window it moved nothing in: %+v", five["wg8"])
	}
	day := read("24h")
	if wg9, ok := day["wg9"]; !ok || !wg9.Gone || wg9.Configured {
		t.Errorf("wg9 over a day = %+v, %v", wg9, ok)
	}
	if wg8, ok := day["wg8"]; !ok || !wg8.Gone || !wg8.Disabled {
		t.Errorf("wg8 over a day = %+v, %v", wg8, ok)
	}
}

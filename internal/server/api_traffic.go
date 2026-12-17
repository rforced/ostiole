package server

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"ostiole/internal/feeds"
	"ostiole/internal/logsearch"
	"ostiole/internal/model"
	"ostiole/internal/traffic"
)

func (a *api) registerTraffic(mux *router) {
	mux.HandleFunc("GET /api/v1/traffic/interfaces", a.readNoEngine(a.trafficInterfaces))
	mux.HandleFunc("GET /api/v1/traffic/devices", a.readNoEngine(a.trafficDevices))
	mux.HandleFunc("GET /api/v1/traffic/devices/{id}", a.readNoEngine(a.trafficDevice))
	mux.HandleFunc("GET /api/v1/traffic/stream", a.readNoEngine(a.trafficStream))
	mux.HandleFunc("GET /api/v1/traffic/destinations", a.readNoEngine(a.trafficDestinations))
	mux.HandleFunc("DELETE /api/v1/traffic", a.admin(a.trafficClear))
	mux.HandleFunc("DELETE /api/v1/traffic/destinations", a.admin(a.destinationsClear))
	mux.HandleFunc("DELETE /api/v1/traffic/interfaces", a.admin(a.clearOne(traffic.LinksFile)))
}

var errNoTraffic = errors.New("traffic is not counted by this daemon")

// trafficWindow reads the window asked for, five minutes when none is.
func trafficWindow(r *http.Request) (string, error) {
	w := r.URL.Query().Get("window")
	if w == "" {
		return traffic.Window5m, nil
	}
	if !slices.Contains(traffic.Windows, w) {
		return "", &badRequest{fmt.Errorf("window %q must be one of %s", w, strings.Join(traffic.Windows, ", "))}
	}
	return w, nil
}

// trafficLink is a link over a window, and what the configuration says of
// it.
type trafficLink struct {
	traffic.LinkReport
	Description string `json:"description,omitempty"`
	Zone        string `json:"zone,omitempty"`
	External    bool   `json:"external,omitempty"`
	Configured  bool   `json:"configured"`
	Disabled    bool   `json:"disabled,omitempty"`
}

type trafficLinks struct {
	Window string `json:"window"`
	// Now is the router's clock, which a window ends at.
	Now   time.Time     `json:"now"`
	Links []trafficLink `json:"links"`
}

// trafficInterfaces is every link over a window: the configured ones in
// the order the configuration has them, then the rest by name. A link the
// router no longer has and does not configure and enable shows only while
// it moved something in the window.
func (a *api) trafficInterfaces(w http.ResponseWriter, r *http.Request) error {
	if a.traffic == nil {
		return &unavailable{errNoTraffic}
	}
	window, err := trafficWindow(r)
	if err != nil {
		return err
	}
	order := map[string]int{}
	out := trafficLinks{Window: window, Now: time.Now(), Links: []trafficLink{}}
	var cfg *model.Config
	if a.engine != nil {
		cfg = a.engine.Effective()
	}
	byName := map[string]trafficLink{}
	for _, l := range a.traffic.LinkReports(window) {
		byName[l.Name] = trafficLink{LinkReport: l}
	}
	if cfg != nil {
		for i, in := range cfg.Interfaces {
			l, ok := byName[in.Name]
			if !ok {
				continue
			}
			l.Configured, l.Disabled, l.Description, l.Zone = true, !in.Enabled, in.Description, in.Zone
			if z, ok := cfg.Zone(in.Zone); ok {
				l.External = z.External
			}
			byName[in.Name] = l
			order[in.Name] = i + 1
		}
	}
	for _, l := range byName {
		if l.Gone && (!l.Configured || l.Disabled) && l.Totals == (traffic.Totals{}) {
			continue
		}
		out.Links = append(out.Links, l)
	}
	sort.Slice(out.Links, func(i, j int) bool {
		oi, oj := order[out.Links[i].Name], order[out.Links[j].Name]
		switch {
		case oi != 0 && oj != 0:
			return oi < oj
		case oi != 0 || oj != 0:
			return oi != 0
		}
		return out.Links[i].Name < out.Links[j].Name
	})
	writeJSON(w, http.StatusOK, out)
	return nil
}

// trafficDevice is a device over a window, and what the router calls it.
type trafficDevice struct {
	traffic.DeviceReport
	Name string `json:"name,omitempty"`
}

type trafficDevices struct {
	Window  string          `json:"window"`
	Now     time.Time       `json:"now"`
	Devices []trafficDevice `json:"devices"`
	traffic.Status
}

// trafficDevices is every device that moved something in the window, the
// busiest first, named as the leases page would name it.
func (a *api) trafficDevices(w http.ResponseWriter, r *http.Request) error {
	if a.traffic == nil {
		return &unavailable{errNoTraffic}
	}
	window, err := trafficWindow(r)
	if err != nil {
		return err
	}
	out := trafficDevices{Window: window, Now: time.Now(), Devices: []trafficDevice{}, Status: a.traffic.Status()}
	n := a.namer()
	for _, d := range a.traffic.DeviceReports(window) {
		out.Devices = append(out.Devices, trafficDevice{DeviceReport: d, Name: deviceTrafficName(n, d)})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// trafficDevice is one device over a window, with its points.
func (a *api) trafficDevice(w http.ResponseWriter, r *http.Request) error {
	if a.traffic == nil {
		return &unavailable{errNoTraffic}
	}
	window, err := trafficWindow(r)
	if err != nil {
		return err
	}
	d, ok := a.traffic.DeviceReport(r.PathValue("id"), window)
	if !ok {
		return &notFound{fmt.Errorf("no device %q has moved anything lately", r.PathValue("id"))}
	}
	writeJSON(w, http.StatusOK, trafficDevice{DeviceReport: d, Name: deviceTrafficName(a.namer(), d)})
	return nil
}

// deviceTrafficName is what a lease, a static lease or a host override
// calls the device: by its hardware address, else by any of its
// addresses. The router's own row is named by the page.
func deviceTrafficName(n *namer, d traffic.DeviceReport) string {
	if d.Router {
		return ""
	}
	if d.MAC != "" {
		if name := n.ByMAC(d.MAC); name != "" {
			return name
		}
	}
	for _, raw := range d.Addresses {
		if addr, err := netip.ParseAddr(raw); err == nil {
			if name := n.Name(addr); name != "" {
				return name
			}
		}
	}
	return ""
}

// trafficStream sends every link's rate each second and every device's
// after each read of the connection table (server-sent events).
func (a *api) trafficStream(w http.ResponseWriter, r *http.Request) error {
	if a.traffic == nil {
		return &unavailable{errNoTraffic}
	}
	ch, cancel := a.traffic.Subscribe(64)
	defer cancel()
	return streamEvents(a, w, r, ch, func(e traffic.Event) any { return e }, nil)
}

type trafficClearReply struct {
	Cleared bool      `json:"cleared"`
	At      time.Time `json:"at"`
}

// trafficClear forgets every device and what it moved, and every
// destination, their files included.
func (a *api) trafficClear(w http.ResponseWriter, r *http.Request) error {
	if a.traffic == nil {
		return &unavailable{errNoTraffic}
	}
	err := errors.Join(a.clearLog(traffic.DevicesFile, a.traffic.ClearDevices),
		a.clearLog(traffic.DestinationsFile, a.traffic.ClearRows),
		a.clearLog(traffic.SeenFile, a.traffic.ClearSeen))
	a.noteCleared(r, traffic.DevicesFile)
	a.noteCleared(r, traffic.DestinationsFile)
	if err != nil {
		return errFilesStay(err)
	}
	writeJSON(w, http.StatusOK, trafficClearReply{Cleared: true, At: time.Now()})
	return nil
}

// destinationsClear forgets every destination and which of them each
// device has reached, files included. The devices stay.
func (a *api) destinationsClear(w http.ResponseWriter, r *http.Request) error {
	if a.traffic == nil {
		return &unavailable{fmt.Errorf("the %s is not kept by this daemon", logFileNames[traffic.DestinationsFile])}
	}
	err := errors.Join(a.clearLog(traffic.SeenFile, a.traffic.ClearSeen),
		a.clearLog(traffic.DestinationsFile, a.traffic.ClearRows))
	a.noteCleared(r, traffic.DestinationsFile)
	if err != nil {
		return errFilesStay(err)
	}
	writeJSON(w, http.StatusOK, clearedReply{Cleared: true})
	return nil
}

// destinationWindows are the windows destinations are read over.
var destinationWindows = map[string]time.Duration{
	"1h":  time.Hour,
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

// serviceNames names the ports a destination row most often shows. Anything
// else shows its number.
var serviceNames = map[string]string{
	"tcp/443": "HTTPS",
	"udp/443": "QUIC",
	"udp/53":  "DNS",
	"tcp/53":  "DNS",
	"udp/123": "NTP",
	"tcp/22":  "SSH",
}

// serviceName is what a destination row calls its port.
func serviceName(proto string, port uint16) string {
	return serviceNames[proto+"/"+strconv.Itoa(int(port))]
}

// destinationRow is a destination as the page shows it: what the router
// calls the device, and the service its port is.
type destinationRow struct {
	traffic.DestinationRow
	DeviceName string `json:"deviceName,omitempty"`
	Service    string `json:"service,omitempty"`
	// FirstSeen is when the device first reached the destination, at the
	// oldest the memory days back, and New whether that was within a day.
	// Both are absent for a pair the record does not hold.
	FirstSeen time.Time `json:"firstSeen,omitzero"`
	New       bool      `json:"new,omitempty"`
	// Country is the lower-case ISO code of where the address is used;
	// absent when unknown or while countries are off.
	Country string `json:"country,omitempty"`
}

// Countries is the country table the destinations are looked up in.
type Countries interface {
	// View is the table as it is now, with its status read in the same step,
	// so that a page is looked up against one table.
	View() CountryView
}

// CountryView is one table, and what it is built from.
type CountryView struct {
	// Lookup is a lower-case ISO code, or "" when the address is not in the table.
	Lookup func(addr netip.Addr) string
	Status feeds.CountriesStatus
}

// FeedCountries is the country table the feeds package keeps, as Deps takes it.
type FeedCountries struct{ *feeds.Countries }

// View is the table and its status as they are now.
func (f FeedCountries) View() CountryView {
	v := f.Countries.View()
	return CountryView{Lookup: v.Lookup, Status: v.Status}
}

// destinationGeo is the country table as the destinations page reads it:
// nothing but Enabled while countries are off.
type destinationGeo struct {
	Enabled bool `json:"enabled"`
	*feeds.CountriesStatus
}

// countriesOn reports whether destinations carry a country: the daemon has
// a table and the configuration it runs asks for it.
func (a *api) countriesOn() bool {
	if a.countries == nil || a.traffic == nil || a.traffic.Source == nil {
		return false
	}
	cfg := a.traffic.Source()
	return cfg != nil && cfg.Traffic.CountriesOn()
}

// validCountry is a two-letter lower-case code.
func validCountry(s string) bool {
	return len(s) == 2 && s[0] >= 'a' && s[0] <= 'z' && s[1] >= 'a' && s[1] <= 'z'
}

// destinationOrder is a way to order the destinations table. compare puts
// two rows in the key's own first direction; the other reverses it.
type destinationOrder struct {
	key     string
	first   string
	compare func(a, b *destinationRow) int
	// empty, when set, says a row has no value for the key; those rows
	// go last whichever way it runs.
	empty func(r *destinationRow) bool
}

var destinationOrders = []destinationOrder{
	{key: "total", first: "desc", compare: func(a, b *destinationRow) int { return cmp.Compare(b.Down+b.Up, a.Down+a.Up) }},
	{key: "destination", first: "asc", compare: compareDestinationNames},
	{key: "device", first: "asc", compare: func(a, b *destinationRow) int { return foldCompare(deviceSortName(a), deviceSortName(b)) }},
	{key: "service", first: "asc", compare: compareServices},
	{key: "down", first: "desc", compare: func(a, b *destinationRow) int { return cmp.Compare(b.Down, a.Down) }},
	{key: "up", first: "desc", compare: func(a, b *destinationRow) int { return cmp.Compare(b.Up, a.Up) }},
	{key: "connections", first: "desc", compare: func(a, b *destinationRow) int { return cmp.Compare(b.Connections, a.Connections) }},
	{key: "lastSeen", first: "desc", compare: func(a, b *destinationRow) int { return b.LastSeen.Compare(a.LastSeen) }},
	{
		key: "country", first: "asc",
		compare: func(a, b *destinationRow) int { return strings.Compare(a.Country, b.Country) },
		empty:   func(r *destinationRow) bool { return r.Country == "" },
	},
	{
		key: "new", first: "desc",
		compare: func(a, b *destinationRow) int {
			if !a.New || !b.New {
				return 0
			}
			return b.FirstSeen.Compare(a.FirstSeen)
		},
		empty: func(r *destinationRow) bool { return !r.New },
	},
}

// parseDestinationOrder is the key and direction a request asks for, the
// key's own first direction when it names none.
func parseDestinationOrder(key, dir string) (destinationOrder, string, error) {
	key = cmp.Or(key, "total")
	i := slices.IndexFunc(destinationOrders, func(o destinationOrder) bool { return o.key == key })
	if i < 0 {
		keys := make([]string, len(destinationOrders))
		for i, o := range destinationOrders {
			keys[i] = o.key
		}
		return destinationOrder{}, "", &badRequest{fmt.Errorf("sort %q must be %s or %s", key, strings.Join(keys[:len(keys)-1], ", "), keys[len(keys)-1])}
	}
	o := destinationOrders[i]
	switch dir {
	case "":
		dir = o.first
	case "asc", "desc":
	default:
		return destinationOrder{}, "", &badRequest{fmt.Errorf("dir %q must be asc or desc", dir)}
	}
	return o, dir, nil
}

// sortDestinations orders rows by o in dir, equal rows by the most traffic
// first, then by what names them, which makes the order total.
func sortDestinations(rows []destinationRow, o destinationOrder, dir string) {
	sign := 1
	if dir != o.first {
		sign = -1
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := &rows[i], &rows[j]
		if o.empty != nil {
			if x, y := o.empty(a), o.empty(b); x != y {
				return y
			}
		}
		if c := sign * o.compare(a, b); c != 0 {
			return c < 0
		}
		return cmp.Or(
			cmp.Compare(b.Down+b.Up, a.Down+a.Up),
			strings.Compare(a.Destination, b.Destination),
			strings.Compare(a.Device, b.Device),
			strings.Compare(a.Protocol, b.Protocol),
			cmp.Compare(a.Port, b.Port),
		) < 0
	})
}

func foldCompare(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) }

// compareDestinationNames puts names A to Z before addresses in numeric order.
func compareDestinationNames(a, b *destinationRow) int {
	x, xerr := netip.ParseAddr(a.Destination)
	y, yerr := netip.ParseAddr(b.Destination)
	switch {
	case xerr != nil && yerr != nil:
		return foldCompare(a.Destination, b.Destination)
	case xerr != nil:
		return -1
	case yerr != nil:
		return 1
	}
	return x.Compare(y)
}

// deviceSortName is what the page calls the device.
func deviceSortName(r *destinationRow) string {
	switch {
	case r.DeviceName != "":
		return r.DeviceName
	case r.Device == traffic.RouterID:
		return "This router"
	}
	return r.Device
}

// compareServices puts named services A to Z before the ports without a
// name, which go by number, then protocol.
func compareServices(a, b *destinationRow) int {
	if (a.Service == "") != (b.Service == "") {
		if a.Service == "" {
			return 1
		}
		return -1
	}
	return cmp.Or(foldCompare(a.Service, b.Service), cmp.Compare(a.Port, b.Port), strings.Compare(a.Protocol, b.Protocol))
}

type trafficDestinations struct {
	Window  string           `json:"window"`
	Sort    string           `json:"sort"`
	Dir     string           `json:"dir"`
	Enabled bool             `json:"enabled"`
	Entries []destinationRow `json:"entries"`
	// CountryCodes are the countries among the rows before the country
	// filter; absent while countries are off.
	CountryCodes []string       `json:"countryCodes,omitempty"`
	Geo          destinationGeo `json:"geo"`
	// Next is the offset of the page after, when More says there is one.
	Next   int        `json:"next,omitempty"`
	More   bool       `json:"more"`
	Held   int        `json:"held"`
	Oldest *time.Time `json:"oldest,omitempty"`
}

// trafficDestinations is what each device moved with each destination
// over a window, the most first unless sort and dir say otherwise,
// searched with q and paged with offset.
func (a *api) trafficDestinations(w http.ResponseWriter, r *http.Request) error {
	if a.traffic == nil {
		return &unavailable{errNoTraffic}
	}
	v := r.URL.Query()
	window := v.Get("window")
	if window == "" {
		window = "24h"
	}
	span, ok := destinationWindows[window]
	if !ok {
		return &badRequest{fmt.Errorf("window %q must be 1h, 24h or 7d", window)}
	}
	offset, err := strconv.Atoi(cmp.Or(v.Get("offset"), "0"))
	if err != nil || offset < 0 {
		return &badRequest{fmt.Errorf("offset %q is not a row", v.Get("offset"))}
	}
	limit, err := strconv.Atoi(cmp.Or(v.Get("limit"), strconv.Itoa(logPageRows)))
	if err != nil || limit < 1 || limit > maxLogPageRows {
		return &badRequest{fmt.Errorf("limit must be 1-%d", maxLogPageRows)}
	}
	order, dir, err := parseDestinationOrder(v.Get("sort"), v.Get("dir"))
	if err != nil {
		return err
	}
	country := v.Get("country")
	if country != "" && !validCountry(country) {
		return &badRequest{fmt.Errorf("country %q must be two lower-case letters", country)}
	}
	newOnly := false
	switch v.Get("new") {
	case "":
	case "1":
		newOnly = true
	default:
		return &badRequest{fmt.Errorf("new %q must be 1", v.Get("new"))}
	}
	rows, held, oldest := a.traffic.Destinations(span, v.Get("device"))
	out := trafficDestinations{Window: window, Sort: order.key, Dir: dir, Enabled: a.traffic.DestinationsOn(), Entries: []destinationRow{}, Held: held}
	if !oldest.IsZero() {
		out.Oldest = &oldest
	}
	n := a.namer()
	q := logsearch.Parse(v.Get("q"))
	row := q.Row()
	found := make([]destinationRow, 0, len(rows))
	byCountry := out.Enabled && a.countriesOn()
	var table CountryView
	if byCountry {
		table = a.countries.View()
	}
	codes := map[string]struct{}{}
	for _, d := range rows {
		dr := destinationRow{DestinationRow: d.DestinationRow, FirstSeen: d.FirstSeen, New: d.New, Service: serviceName(d.Protocol, d.Port)}
		dr.DeviceName = deviceTrafficName(n, traffic.DeviceReport{
			ID: d.Device, MAC: macOf(d.Device), Router: d.Device == traffic.RouterID, Addresses: []string{d.Device},
		})
		if !q.Empty() {
			row.Reset()
			for _, s := range []string{dr.Destination, dr.Address, dr.Service, dr.DeviceName, dr.Device, dr.Protocol, strconv.Itoa(int(dr.Port))} {
				row.Add(s)
			}
			if !row.Match() {
				continue
			}
		}
		if newOnly && !dr.New {
			continue
		}
		if byCountry {
			if addr, err := netip.ParseAddr(d.Address); err == nil && table.Lookup != nil {
				dr.Country = table.Lookup(addr)
			}
			if dr.Country != "" {
				codes[dr.Country] = struct{}{}
			}
			if country != "" && dr.Country != country {
				continue
			}
		}
		found = append(found, dr)
	}
	if byCountry {
		out.Geo = destinationGeo{Enabled: true, CountriesStatus: &table.Status}
		out.CountryCodes = slices.Sorted(maps.Keys(codes))
	}
	sortDestinations(found, order, dir)
	if offset < len(found) {
		end := min(offset+limit, len(found))
		out.Entries = found[offset:end]
		if end < len(found) {
			out.Next, out.More = end, true
		}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// macOf is a device id that is a hardware address, or "".
func macOf(id string) string {
	if _, err := net.ParseMAC(id); err == nil && strings.Count(id, ":") == 5 {
		return id
	}
	return ""
}

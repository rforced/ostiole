package model

// Traffic counts what crosses the router per device. Links are always
// counted: they count links, not people.
type Traffic struct {
	// Devices counts traffic per device, from the bytes each connection
	// carried. Off by default: it records when each device is busy.
	Devices bool `json:"devices,omitempty"`
	// Destinations records what each device talks to. It needs Devices.
	Destinations TrafficDestinations `json:"destinations,omitzero"`
}

// TrafficDestinations records what each device talks to: a row an hour
// for each device, destination, protocol and port. Off by default, as
// the query log is.
type TrafficDestinations struct {
	Enabled bool `json:"enabled,omitempty"`
	// Entries is the most rows kept; zero keeps DefaultDestinationEntries.
	Entries int `json:"entries,omitempty"`
	// Countries shows the country of each destination. Off by default: it
	// downloads the registries' address tables, or MaxMind's, once a month.
	Countries bool `json:"countries,omitempty"`
}

// Destination defaults and bounds. A row costs DestinationBytes with its
// names counted, and the rows grow towards the ceiling as they are made.
const (
	DefaultDestinationEntries = 100_000
	MaxDestinationEntries     = 10_000_000
	DestinationBytes          = 200
	// MaxContacts is the most pairs of device and destination the record of
	// first contacts keeps, and ContactBytes what a pair costs.
	MaxContacts  = 200_000
	ContactBytes = 150
	// What the country table is counted at: two tables at their cap, since
	// a rebuild holds the old one beside the new.
	CountryRegistryBytes = 16_000_000
	CountryMaxMindBytes  = 64_000_000
)

// DestinationsOn reports whether destinations are recorded: switched on, with the
// devices counted that they belong to.
func (t Traffic) DestinationsOn() bool { return t.Devices && t.Destinations.Enabled }

// Contacts is the most pairs the record of first contacts keeps: the rows' bound, at most MaxContacts.
func (d TrafficDestinations) Contacts() int { return min(d.Size(), MaxContacts) }

// CountriesOn reports whether destinations carry a country: destinations
// recorded, with the switch on.
func (t Traffic) CountriesOn() bool { return t.DestinationsOn() && t.Destinations.Countries }

// CountryTableBytes is what the country table costs: nothing unless
// CountriesOn, MaxMind's with a licence key, else the registries'.
func (c *Config) CountryTableBytes() int64 {
	switch {
	case !c.Traffic.CountriesOn():
		return 0
	case c.System.MaxMindLicenceKey != "":
		return CountryMaxMindBytes
	}
	return CountryRegistryBytes
}

// Size is how many rows are kept, filling in the default.
func (d TrafficDestinations) Size() int {
	if d.Entries > 0 {
		return d.Entries
	}
	return DefaultDestinationEntries
}

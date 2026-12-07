package model

import (
	"fmt"
	"slices"
	"testing"
)

const oneGB = 950_000_000

func memoryStarter() *Config {
	return Starter(StarterOptions{LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", Services: true})
}

func serving() Proxy {
	return Proxy{Enabled: true, Sites: []ProxySite{{ID: "shop", Enabled: true}}}
}

func TestReserve(t *testing.T) {
	t.Parallel()
	var b MemoryBudget
	bare := &Config{}
	if got := b.Reserve(bare); got != 525_000_000 {
		t.Errorf("bare: %d", got)
	}

	blocking := memoryStarter()
	blocking.Blocking.Enabled = true
	if got := b.Reserve(blocking); got != 525_000_000+115*DefaultBlockedDomains {
		t.Errorf("blocking at the default ceiling: %d", got)
	}
	blocking.Blocking.MaxDomains = 2_000_000
	if got := b.Reserve(blocking); got != 525_000_000+230_000_000 {
		t.Errorf("blocking at 2,000,000: %d", got)
	}
	blocking.Services.DNS.Enabled = false
	if got := b.Reserve(blocking); got != 525_000_000 {
		t.Errorf("blocking without the DNS server: %d", got)
	}

	proxy := &Config{}
	proxy.Services.Proxy = serving()
	if got := b.Reserve(proxy); got != 525_000_000+100_000_000+22_000_000 {
		t.Errorf("proxy: %d", got)
	}

	dhcp := &Config{}
	dhcp.Services.DHCP.Enabled = true
	if got := b.Reserve(dhcp); got != 525_000_000 {
		t.Errorf("DHCP without records: %d", got)
	}
	dhcp.System.Logging.Level = LogInfo
	if got := b.Reserve(dhcp); got != 525_000_000+22_000_000 {
		t.Errorf("DHCP with records: %d", got)
	}
}

func TestLogsFloorsAtZero(t *testing.T) {
	t.Parallel()
	if got := (MemoryBudget{Total: 100_000_000}).Logs(&Config{}); got != 0 {
		t.Errorf("tiny: %d", got)
	}
	if got := (MemoryBudget{Total: oneGB}).Logs(&Config{}); got != 425_000_000 {
		t.Errorf("1 GB: %d", got)
	}
}

func TestCeiling(t *testing.T) {
	t.Parallel()
	c := &Config{}
	if got := (MemoryBudget{Total: 100_000_000}).Ceiling(c, QueryLogBytes, MaxQueryLogEntries); got != MinLogCeiling {
		t.Errorf("tiny: %d", got)
	}
	if got := (MemoryBudget{Total: 100_000_000}).Ceiling(c, QueryLogBytes, 10); got != 10 {
		t.Errorf("below the floor: %d", got)
	}
	if got := (MemoryBudget{Total: 1 << 50}).Ceiling(c, QueryLogBytes, MaxQueryLogEntries); got != MaxQueryLogEntries {
		t.Errorf("huge: %d", got)
	}
	if got := (MemoryBudget{}).Ceiling(c, QueryLogBytes, MaxQueryLogEntries); got != MaxQueryLogEntries {
		t.Errorf("unknown: %d", got)
	}
	if got := (MemoryBudget{Total: oneGB}).Ceiling(c, QueryLogBytes, MaxQueryLogEntries); got != 1_888_888 {
		t.Errorf("1 GB: %d", got)
	}
}

func TestCeilings(t *testing.T) {
	t.Parallel()
	got := MemoryBudget{Total: oneGB}.Ceilings(memoryStarter())
	if got.QueryLog != 1_888_888 || got.FirewallLog != 809_523 || got.PeerLog != MaxPeerLogEntries {
		t.Errorf("1 GB: %+v", got)
	}
}

func TestMemoryCheckRefusesALogAboveItsCeiling(t *testing.T) {
	t.Parallel()
	c := memoryStarter()
	c.Blocking.Enabled = true
	c.Services.Proxy = serving()
	c.Services.DNS.QueryLog = QueryLog{Enabled: true, Entries: 1_000_000}
	issues := MemoryBudget{Total: oneGB}.Check(c)
	want := Issue{Path: "services.dns.queryLog.entries", Message: "this router allows up to 835555"}
	if !slices.Contains(issues, want) {
		t.Errorf("issues = %v", issues)
	}
	if issues := (MemoryBudget{}).Check(c); issues != nil {
		t.Errorf("unknown memory: %v", issues)
	}
}

func TestMemoryCheckRefusesTheLogsTogether(t *testing.T) {
	t.Parallel()
	c := memoryStarter()
	c.Services.DNS.QueryLog = QueryLog{Enabled: true, Entries: 1_000_000}
	c.System.Management.FirewallLog.Entries = 400_000
	b := MemoryBudget{Total: oneGB}
	msg := "the logs come to 435 MB at their largest; this router has 425 MB for them"
	want := []Issue{{Path: "system.management.firewallLog.entries", Message: msg}, {Path: "services.dns.queryLog.entries", Message: msg}}
	if got := b.Check(c); !slices.Equal(got, want) {
		t.Errorf("issues = %v", got)
	}
	c.System.Management.FirewallLog.Entries = 300_000
	if got := b.Check(c); got != nil {
		t.Errorf("fitting: %v", got)
	}
}

func TestMemoryCheckLeavesTheDefaultsAlone(t *testing.T) {
	t.Parallel()
	c := &Config{}
	c.System.Management.FirewallLog.Entries = 40_000
	if got := (MemoryBudget{Total: 530_000_000}).Check(c); got != nil {
		t.Errorf("a setting under its default: %v", got)
	}
	c.System.Management.FirewallLog.Entries = 60_000
	want := []Issue{
		{Path: "system.management.firewallLog.entries", Message: "this router allows up to 9523"},
		{Path: "system.management.firewallLog.entries", Message: "the logs come to 31.5 MB at their largest; this router has 5.0 MB for them"},
	}
	if got := (MemoryBudget{Total: 530_000_000}).Check(c); !slices.Equal(got, want) {
		t.Errorf("issues = %v", got)
	}
}

func TestLogsFullBytesCountsTheQueryLogReadBack(t *testing.T) {
	t.Parallel()
	c := &Config{}
	c.Services.DNS.QueryLog = QueryLog{Enabled: true, Entries: 2000}
	fw := int64(DefaultFirewallLogEntries * FirewallLogBytes)
	if got := c.LogsFullBytes(); got != fw {
		t.Errorf("DNS and files off: %d", got)
	}
	c.System.Logging.Files.Enabled = true
	if got := c.LogsFullBytes(); got != fw+2000*QueryLogBytes {
		t.Errorf("files on: %d", got)
	}
}

func countriesConfig() *Config {
	c := memoryStarter()
	c.Traffic = Traffic{Devices: true, Destinations: TrafficDestinations{Enabled: true}}
	return c
}

func TestLogsFullBytesCountsTheCountryTable(t *testing.T) {
	t.Parallel()
	c := countriesConfig()
	b := MemoryBudget{Total: oneGB}
	off := b.LogsFullBytes(c)
	c.Traffic.Destinations.Countries = true
	if got := b.LogsFullBytes(c); got != off+CountryRegistryBytes {
		t.Errorf("registries: %d, want %d", got, off+CountryRegistryBytes)
	}
	c.System.MaxMindLicenceKey = "abcdefghijklmnop"
	if got := b.LogsFullBytes(c); got != off+CountryMaxMindBytes {
		t.Errorf("MaxMind: %d, want %d", got, off+CountryMaxMindBytes)
	}
	c.Traffic.Destinations.Countries = false
	if got := b.LogsFullBytes(c); got != off {
		t.Errorf("switch off: %d, want %d", got, off)
	}
	c.Traffic.Destinations.Countries = true
	c.Traffic.Devices = false
	if got := c.CountryTableBytes(); got != 0 {
		t.Errorf("destinations not recorded: table %d", got)
	}
}

func TestLogsFullBytesCountsTheRecordOfFirstContacts(t *testing.T) {
	t.Parallel()
	b := MemoryBudget{}
	c := countriesConfig()
	c.Traffic.Destinations.Enabled = false
	off := b.LogsFullBytes(c)
	c.Traffic.Destinations.Enabled = true
	for _, tc := range []struct{ entries, pairs int }{
		{0, DefaultDestinationEntries},
		{500, 500},
		{MaxContacts, MaxContacts},
		{MaxContacts + 1, MaxContacts},
		{MaxDestinationEntries, MaxContacts},
	} {
		c.Traffic.Destinations.Entries = tc.entries
		if got := c.Traffic.Destinations.Contacts(); got != tc.pairs {
			t.Errorf("entries %d keep %d pairs, want %d", tc.entries, got, tc.pairs)
		}
		want := off + int64(c.Traffic.Destinations.Size())*DestinationBytes + int64(tc.pairs)*ContactBytes
		if got := b.LogsFullBytes(c); got != want {
			t.Errorf("entries %d: %d, want %d", tc.entries, got, want)
		}
	}
	c.Traffic.Destinations.Entries = 0
	c.Traffic.Devices = false
	if got := b.LogsFullBytes(c); got != off {
		t.Errorf("without the devices counted: %d, want %d", got, off)
	}
}

// The contacts are counted at the entries this machine keeps, not the ones asked for.
func TestLogsFullBytesCountsTheContactsAtTheClampedEntries(t *testing.T) {
	t.Parallel()
	c := countriesConfig()
	b := MemoryBudget{Total: 560_000_000}
	ceiling := b.Ceiling(c, DestinationBytes, MaxDestinationEntries)
	if ceiling >= MaxContacts-1000 {
		t.Fatalf("the fixture's ceiling %d does not clamp", ceiling)
	}
	c.Traffic.Destinations.Entries = ceiling + 50_000
	off := c.Traffic.Destinations
	off.Enabled = false
	c2 := *c
	c2.Traffic.Destinations = off
	rows := int64(ceiling) * DestinationBytes
	if got, want := b.LogsFullBytes(c)-b.LogsFullBytes(&c2), rows+int64(ceiling)*ContactBytes; got != want {
		t.Errorf("destinations cost %d, want %d: the rows and the contacts at %d entries", got, want, ceiling)
	}
}

// Switching on the country table, or the record of first contacts beside the
// rows, never refuses an alias limit set before, whatever they take of the memory.
func TestCheckKeepsAnAliasLimitWhenTheRecordOrTheTableIsSwitchedOn(t *testing.T) {
	t.Parallel()
	b := MemoryBudget{Total: oneGB}
	c := countriesConfig()
	checked := b.aliasEntryCeiling(c, b.logsBytes(c))
	if checked >= AliasEntriesCeiling {
		t.Fatalf("the fixture's alias ceiling is %d", checked)
	}
	c.System.MaxAliasEntries = checked
	rowsOnly := b.AliasEntryCeiling(c)
	if rowsOnly >= checked {
		t.Fatalf("the record left the ceiling at %d, checked at %d", rowsOnly, checked)
	}
	refused := func() bool {
		return slices.ContainsFunc(b.Check(c), func(i Issue) bool { return i.Path == "system.maxAliasEntries" })
	}
	if refused() {
		t.Error("an alias limit at the ceiling the logs leave was refused")
	}
	c.Traffic.Destinations.Countries = true
	c.System.MaxMindLicenceKey = "abcdefghijklmnop"
	if lowered := b.AliasEntryCeiling(c); lowered >= rowsOnly {
		t.Fatalf("the table left the ceiling at %d, was %d", lowered, rowsOnly)
	}
	if refused() {
		t.Error("switching on the country table refused the alias limit")
	}
	if got := b.AliasEntries(c); got >= checked {
		t.Errorf("the limit in force is %d, want it lowered to what is left", got)
	}
	c.System.MaxAliasEntries = checked + 1
	if !refused() {
		t.Error("a limit above what the logs leave was not refused")
	}
}

func TestCheckIgnoresTheCountryTable(t *testing.T) {
	t.Parallel()
	b := MemoryBudget{Total: oneGB}
	c := countriesConfig()
	before := b.Check(c)
	c.Traffic.Destinations.Countries = true
	if got := b.Check(c); !slices.Equal(got, before) {
		t.Errorf("issues = %v, want %v", got, before)
	}
	c.System.MaxMindLicenceKey = "abcdefghijklmnop"
	if got := b.Check(c); !slices.Equal(got, before) {
		t.Errorf("issues with a key = %v, want %v", got, before)
	}
}

func TestSizesClampToTheCeilings(t *testing.T) {
	t.Parallel()
	c := memoryStarter()
	c.Services.DNS.QueryLog = QueryLog{Enabled: true, Entries: 5_000_000}
	c.System.Management.FirewallLog.Entries = 20_000
	b := MemoryBudget{Total: oneGB}
	got := b.Sizes(c)
	if want := b.Ceilings(c).QueryLog; got.QueryLog != want || got.QueryLog >= 5_000_000 {
		t.Errorf("query log %d, want the ceiling %d", got.QueryLog, want)
	}
	if got.FirewallLog != 20_000 || got.Requests != DefaultRequestEntries || got.TailscaleLog != DefaultPeerLogEntries {
		t.Errorf("sizes = %+v", got)
	}
	if full, unclamped := b.LogsFullBytes(c), c.LogsFullBytes(); full >= unclamped {
		t.Errorf("clamped cost %d, unclamped %d", full, unclamped)
	}
	if got := (MemoryBudget{}).Sizes(c).QueryLog; got != 5_000_000 {
		t.Errorf("unknown memory clamps to %d", got)
	}
}

func TestReserveCountsTheWirelessReader(t *testing.T) {
	t.Parallel()
	c := memoryStarter()
	c.System.Logging.Level = LogInfo
	before := (MemoryBudget{}).Reserve(c)
	c.Wireless.Radios = []Radio{{Enabled: true}}
	if !c.WirelessEnabled() {
		t.Skip("a radio alone does not turn wireless on; adjust the fixture")
	}
	if got := (MemoryBudget{}).Reserve(c); got != before+ReserveJournalReader {
		t.Errorf("reserve %d, want %d", got, before+ReserveJournalReader)
	}
}

func TestFormatBytes(t *testing.T) {
	t.Parallel()
	for n, want := range map[float64]string{0: "0 B", 999: "999 B", 1536: "1.5 kB", 150_000: "150 kB", 2_500_000_000: "2.5 GB"} {
		if got := FormatBytes(n); got != want {
			t.Errorf("FormatBytes(%.0f) = %q, want %q", n, got, want)
		}
	}
}

// The alias limit is what the memory beside the reserve loads: a set
// limit above it is refused, and the default is lowered to it.
func TestAliasEntryCeiling(t *testing.T) {
	t.Parallel()
	c := memoryStarter()
	b := MemoryBudget{Total: oneGB}
	most := int((b.Logs(c) - b.LogsFullBytes(c)) / AliasEntryBytes)
	if got := b.AliasEntryCeiling(c); got != most || most >= DefaultMaxAliasEntries {
		t.Fatalf("ceiling = %d, want %d", got, most)
	}
	if got := b.AliasEntries(c); got != most {
		t.Errorf("default here = %d, want the ceiling %d", got, most)
	}
	if issues := b.Check(c); len(issues) != 0 {
		t.Errorf("the default was refused: %v", issues)
	}
	c.System.MaxAliasEntries = most + 1
	want := Issue{Path: "system.maxAliasEntries", Message: fmt.Sprintf("this router allows up to %d", most)}
	if issues := b.Check(c); !slices.Contains(issues, want) {
		t.Errorf("issues = %v", issues)
	}
	if got := (MemoryBudget{Total: ReserveSystem}).AliasEntryCeiling(c); got != MinAliasEntryCeiling {
		t.Errorf("a router with nothing left: %d", got)
	}
	if got := (MemoryBudget{}).AliasEntries(c); got != most+1 {
		t.Errorf("unknown memory: %d", got)
	}
	if got := (MemoryBudget{Total: 64_000_000_000}).AliasEntryCeiling(c); got != AliasEntriesCeiling {
		t.Errorf("a large router: %d", got)
	}
}

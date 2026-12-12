// Package report builds the router's status report from values the server
// gathers, renders it for the dashboard, for a notice and for an AI endpoint,
// and reads the endpoint's reply back. It reads no source and keeps no clock:
// every time comes in as an argument.
package report

import (
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Level is how much an item matters.
type Level string

// The levels, worst first.
const (
	LevelWarn Level = "warn"
	LevelInfo Level = "info"
	LevelOK   Level = "ok"
)

func (l Level) rank() int {
	switch l {
	case LevelWarn:
		return 0
	case LevelInfo:
		return 1
	}
	return 2
}

func worse(a, b Level) Level {
	if b.rank() < a.rank() {
		return b
	}
	return a
}

// What started a report.
const (
	// Daily is the scheduled run.
	Daily = "daily"
	// RunNow is a run of the cron by hand.
	RunNow = "run-now"
	// Manual is a report asked for from the dashboard.
	Manual = "manual"
)

// Section ids, in the order a report lists them.
const (
	SecWarnings     = "warnings"
	SecUplinks      = "uplinks"
	SecWAF          = "waf"
	SecDevices      = "devices"
	SecUpdates      = "updates"
	SecDrives       = "drives"
	SecBackups      = "backups"
	SecCertificates = "certificates"
	SecTraffic      = "traffic"
)

var sectionOrder = []string{SecWarnings, SecUplinks, SecWAF, SecDevices, SecUpdates, SecDrives, SecBackups, SecCertificates, SecTraffic}

var sectionTitles = map[string]string{
	SecWarnings: "Warnings", SecUplinks: "Uplinks", SecWAF: "Web application firewall", SecDevices: "New devices",
	SecUpdates: "Updates", SecDrives: "Drives", SecBackups: "Backups", SecCertificates: "Certificates", SecTraffic: "Traffic",
}

// Report is one status report. Its lines are rendered for the full view; the
// unexported parts keep what the notice and the digest are made from.
type Report struct {
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Window  string    `json:"window"`
	Router  string    `json:"router,omitempty"`
	Trigger string    `json:"trigger"`
	// By is the caller who asked; the server sends it to admins only.
	By    string `json:"by,omitempty"`
	Title string `json:"title"`
	Level Level  `json:"level"`
	// Attention lists item ids: the model's picks in its order when there is a
	// summary, then every warn item it left out, in code's order.
	Attention []string  `json:"attention"`
	Sections  []Section `json:"sections"`
	Summary   *Summary  `json:"summary,omitempty"`

	address string
	st      *state
}

// Section is one part of a report.
type Section struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Level Level  `json:"level"`
	Items []Item `json:"items"`
	// More counts the items left out after the cap.
	More int `json:"more,omitempty"`

	// extra holds items only the notice shows, such as a count in place of
	// personal lines.
	extra      []Item
	moreNotice int
	moreDigest int
}

// Item is one line of a report.
type Item struct {
	ID    string `json:"id"`
	Level Level  `json:"level"`
	Text  string `json:"text"`
	// Detail is an error string or note, shown in the full view only.
	Detail string `json:"detail,omitempty"`

	t    *tmpl
	args []arg
	// ref marks a warning that another section lists in full; only its title
	// shows here and it does not count as a thing needing attention.
	ref bool
}

// Summary is what the model wrote, or why it did not.
type Summary struct {
	// State is "ok" or "failed".
	State string `json:"state"`
	// Reason says why a summary failed.
	Reason   string    `json:"reason,omitempty"`
	Model    string    `json:"model,omitempty"`
	Headline string    `json:"headline,omitempty"`
	Text     string    `json:"text,omitempty"`
	Picks    []Pick    `json:"picks,omitempty"`
	At       time.Time `json:"at"`

	// raw is the prose with its stand-ins, which the notice fills in its own way.
	raw rawSummary
}

// Pick is an item the model thought matters, with one sentence why.
type Pick struct {
	Item string `json:"item"`
	Why  string `json:"why,omitempty"`
}

type rawSummary struct {
	headline, text string
	picks          []Pick
}

// The two states of a Summary.
const (
	SummaryOK     = "ok"
	SummaryFailed = "failed"
)

// entry is what a stand-in stands for: its class and the two display values.
type entry struct {
	class  class
	full   string
	notice string
}

// state is what a report freezes when its digest is built, so the preview and
// the summary are of the same facts. The table is what a notice fills a
// summary's stand-ins from.
type state struct {
	mu    sync.Mutex
	table map[string]entry

	// What the digest keeps: whether it was built, its text or the guard's
	// refusal, and the item ids a pick may name.
	built bool
	text  string
	err   error
	ids   map[string]bool
}

// Failed is a summary that did not come about.
func Failed(reason, model string, at time.Time) *Summary {
	return &Summary{State: SummaryFailed, Reason: reason, Model: model, At: at}
}

// NewID is a fresh report id: 16 random hex characters.
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("report: no random source: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// Input is everything a report is built from. The server fills it from its
// sources; a source that could not be read is named in Failed and left empty.
type Input struct {
	// Trigger is Daily, RunNow or Manual.
	Trigger string
	// Hostname, Domain and WebPort make the address a notice ends with. The
	// hostname is also the router's name in the full view.
	Hostname string
	Domain   string
	WebPort  int
	// Failed maps a section id to why its source could not be read.
	Failed map[string]string

	// Warnings are the dashboard's warnings in force now, of any level.
	Warnings []Warning
	Release  Release
	Packages Packages
	Feeds    []Feed
	Uplinks  Uplinks
	WAF      WAF
	Devices  Devices
	Drives   Drives
	Backups  Backups
	Certs    Certs
	Traffic  Traffic
}

// Warning is a dashboard warning. Its title is built by code from config
// names and shows as it is in the full and notice views.
type Warning struct {
	Kind   string
	Level  string
	Title  string
	Detail string
}

// Release is a release of Ostiole waiting to be installed.
type Release struct {
	Waiting  bool
	Security bool
	// Note is the detail for the full view: the versions.
	Note string
}

// Packages is the operating system's updates.
type Packages struct {
	Waiting     int
	Security    int
	Reboot      bool
	InstallFail bool
	// InstallError is why the last install failed.
	InstallError string
}

// Feed is an address list or blocklist that stopped refreshing.
type Feed struct {
	Name  string
	Error string
}

// Uplinks are the gateways and what the monitor saw of them.
type Uplinks struct {
	List   []Uplink
	Events []UplinkEvent
	// Since is when the events begin when the log holds less than the window.
	Since time.Time
}

// Uplink is a gateway's state now.
type Uplink struct {
	Name    string
	Online  bool
	Unknown bool
	// Slow and Lossy say the gateway is over its latency or loss limit now,
	// even when it crossed the limit before the window began.
	Slow  bool
	Lossy bool
	// Since is when the state began.
	Since time.Time
}

// The kinds of gateway event a report reads.
const (
	EvDown     = "down"
	EvNever    = "never"
	EvUp       = "up"
	EvAnswered = "answered"
	EvSlow     = "slow"
	EvLossy    = "lossy"
	EvMonitor  = "monitor"
	EvDemoted  = "demoted"
	EvRestored = "restored"
)

// UplinkEvent is something that changed on a gateway. For is how long the
// state that ended lasted.
type UplinkEvent struct {
	Gateway string
	Kind    string
	At      time.Time
	For     time.Duration
}

// WAF is what the web application firewall did.
type WAF struct {
	// Present is false when no site is inspected; the section is left out.
	Present    bool
	Blocked    int
	WouldBlock int
	// Sites are the counts per proxy site; an empty site is "no site".
	Sites []WAFSite
	// HasBefore says BlockedBefore holds the window before.
	HasBefore     bool
	BlockedBefore int
	// Capped says the log had let go of some of what the counts cover.
	Capped bool
	// TallySince is when the counts begin when they do not cover the window.
	TallySince time.Time
	// Clients are the remote addresses with blocked requests, any order.
	Clients []WAFClient
	// ClientsTotal is how many distinct clients there were.
	ClientsTotal int
	Rules        []WAFRule
	// LogSince is when the log begins when it holds less than the window.
	LogSince time.Time
}

// WAFSite is a proxy site's counts.
type WAFSite struct {
	Site       string
	Blocked    int
	WouldBlock int
}

// WAFClient is a remote address and the requests it made that were blocked.
type WAFClient struct {
	Addr  string
	Count int
}

// WAFRule is a rule id and the requests it matched.
type WAFRule struct {
	ID    int
	Count int
}

// Devices are the clients first seen in the window.
type Devices struct {
	// Present is false when no DHCP is served; the section is left out.
	Present bool
	List    []Device
	// Since is when the set began counting when that is after the window starts.
	Since time.Time
}

// Device is a client the router had not seen before.
type Device struct {
	Name  string
	MAC   string
	DUID  string
	Addrs []netip.Addr
	Zone  string
	First time.Time
}

// Drives are the disks' health verdicts.
type Drives struct {
	// Present is false when no drive is watched; the section is left out.
	Present bool
	List    []Drive
}

// Drive is one drive's last verdict, by its device name.
type Drive struct {
	Name    string
	Passed  bool
	Skipped bool
	Checked time.Time
}

// Backups are the remote backup and the local backup crons.
type Backups struct {
	Remote RemoteBackup
	Local  []LocalBackup
}

// RemoteBackup is the bucket copy's state.
type RemoteBackup struct {
	Enabled     bool
	LastSuccess time.Time
	Failed      bool
	Error       string
	// ExpiryShort says copies can expire between runs.
	ExpiryShort bool
}

// LocalBackup is a backup cron.
type LocalBackup struct {
	ID      string
	LastRun time.Time
	Failed  bool
	Error   string
}

// Certs are the certificates the router holds.
type Certs struct {
	List []Cert
}

// Cert is one certificate.
type Cert struct {
	ID       string
	Expired  bool
	DaysLeft int
	// Soon says it expires within the next 30 days.
	Soon         bool
	RenewFailing bool
	Error        string
}

// Traffic is the byte counters of the WAN links.
type Traffic struct {
	// Present is false when there is no counter; the section is left out.
	Present bool
	Links   []TrafficLink
	// Since is when counting began when that is after the window starts.
	Since time.Time
}

// TrafficLink is the bytes over one link in the window.
type TrafficLink struct {
	Name string
	Down uint64
	Up   uint64
}

// maxAddress is the longest address a notice carries. A longer one is left
// out, so the closing line stays short enough for the smallest target to keep.
const maxAddress = 120

// Address is the web UI's address for a notice, or "" when the
// configuration does not state one or the address is over maxAddress bytes:
// https://hostname.domain, with the port unless it is 443. A hostname that
// already holds a dot is a full name and takes no domain.
func Address(hostname, domain string, port int) string {
	hostname, domain = strings.Trim(strings.TrimSpace(hostname), "."), strings.Trim(strings.TrimSpace(domain), ".")
	if hostname == "" || domain == "" {
		return ""
	}
	a := "https://" + hostname
	if !strings.Contains(hostname, ".") {
		a += "." + domain
	}
	if port != 0 && port != 443 {
		a += ":" + strconv.Itoa(port)
	}
	if len(a) > maxAddress {
		return ""
	}
	return a
}

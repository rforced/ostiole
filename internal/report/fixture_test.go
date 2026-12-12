package report

import (
	"net/netip"
	"time"
)

var zoneLA = time.FixedZone("TST", 2*3600)

// at is a time on the fixture's day, 2026-12-12, in the fixture zone.
func at(h, m int) time.Time { return time.Date(2026, 12, 12, h, m, 0, 0, zoneLA) }

func ago(d time.Duration) time.Time { return at(9, 0).Add(-d) }

// full is a router with something in every section. Names are invented and
// addresses are from documentation ranges.
func full() Input {
	return Input{
		Trigger:  Daily,
		Hostname: "gate",
		Domain:   "example.com",
		WebPort:  8443,
		Warnings: []Warning{
			{Kind: "gateway-down", Level: "warn", Title: "Gateway backup-line is down", Detail: "no answer from 192.0.2.9"},
			{Kind: "certificate", Level: "warn", Title: "Certificate site-cert expires 3 January", Detail: "renewal failed"},
			{Kind: "clock-unsigned", Level: "info", Title: "The time source is not signed", Detail: "details"},
			{Kind: "something-new", Level: "warn", Title: "A new kind of warning", Detail: "unknown"},
		},
		Release:  Release{Waiting: true, Note: "v9.9.9 is out"},
		Packages: Packages{Waiting: 12, Security: 3, Reboot: true, InstallFail: true, InstallError: "dnf exited 1"},
		Feeds:    []Feed{{Name: "bad-hosts", Error: "fetch failed"}},
		Uplinks: Uplinks{
			List: []Uplink{
				{Name: "main-line", Online: true, Since: ago(30 * time.Hour)},
				{Name: "backup-line", Online: false, Since: ago(2 * time.Hour)},
				{Name: "lte", Online: true, Since: ago(30 * time.Hour)},
			},
			Events: []UplinkEvent{
				{Gateway: "main-line", Kind: EvDown, At: ago(10 * time.Hour)},
				{Gateway: "main-line", Kind: EvUp, At: ago(9*time.Hour + 46*time.Minute), For: 14 * time.Minute},
				{Gateway: "main-line", Kind: EvDemoted, At: ago(10 * time.Hour)},
				{Gateway: "main-line", Kind: EvRestored, At: ago(9*time.Hour + 46*time.Minute)},
				{Gateway: "main-line", Kind: EvSlow, At: ago(5 * time.Hour)},
				{Gateway: "backup-line", Kind: EvDown, At: ago(2 * time.Hour)},
			},
		},
		WAF: WAF{
			Present: true, Blocked: 1240, WouldBlock: 7, HasBefore: true, BlockedBefore: 400,
			Sites: []WAFSite{{Site: "shop.example.com", Blocked: 900}, {Site: "", Blocked: 340}},
			Clients: []WAFClient{
				{Addr: "198.51.100.7", Count: 810}, {Addr: "203.0.113.5", Count: 200}, {Addr: "198.51.100.8", Count: 100}, {Addr: "198.51.100.9", Count: 50},
			},
			ClientsTotal: 9,
			Rules:        []WAFRule{{ID: 942100, Count: 600}, {ID: 941100, Count: 300}},
		},
		Devices: Devices{Present: true, List: []Device{
			{Name: "annas-phone", MAC: "02:00:5e:00:53:01", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.50")}, Zone: "lan", First: at(3, 12)},
			{MAC: "00:00:5e:00:53:02", Zone: "guest", First: at(6, 0)},
			{Name: "old-device", MAC: "00:00:5e:00:53:03", Zone: "lan", First: ago(40 * time.Hour)},
		}},
		Drives: Drives{Present: true, List: []Drive{
			{Name: "sda", Passed: true, Checked: ago(3 * time.Hour)},
			{Name: "sdb", Passed: false, Checked: ago(3 * time.Hour)},
		}},
		Backups: Backups{
			Remote: RemoteBackup{Enabled: true, LastSuccess: ago(30 * time.Hour), Failed: true, Error: "access denied", ExpiryShort: true},
			Local:  []LocalBackup{{ID: "nightly", LastRun: ago(8 * time.Hour)}},
		},
		Certs: Certs{List: []Cert{
			{ID: "site-cert", Soon: true, DaysLeft: 22, RenewFailing: true, Error: "renewal failed"},
			{ID: "old-cert", Expired: true},
			{ID: "fine-cert"},
		}},
		Traffic: Traffic{Present: true, Links: []TrafficLink{{Name: "eth0", Down: 3 << 30, Up: 512 << 20}}},
	}
}

func buildFull() Report { return Build(full(), ago(24*time.Hour), at(9, 0)) }

func addrsOf(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

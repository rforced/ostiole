package report

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The canaries are unique markers in every slot a config, device, log or
// error string can reach. No error one may be in the digest; none of the
// personal or error ones may be in the lines code writes for a notice.
var (
	canaryPersonal = []string{"203.0.113.77", "198.51.100.66", "00:00:5e:00:53:99", "cnrylease1", "cnrylease2", "2001:db8:ab::5", "00:03:00:01:00:00:5e:00:53:98"}
	canaryErrors   = []string{"cnryerr1", "cnryerr2", "cnryerr3", "cnryerr4", "cnryerr5", "cnryerr6", "cnryver1", "cnrytitle1", "cnryfail1"}
)

func canaryInput() Input {
	return Input{
		Trigger: Daily, Hostname: "cnryhost1", Domain: "cnrydom1.example.net", WebPort: 8443,
		Warnings: []Warning{
			{Kind: "cnrykind1", Level: "warn", Title: "Gateway cnrygw1 cnrytitle1 is down", Detail: "cnryerr1"},
			{Kind: "gateway-down", Level: "warn", Title: "Gateway cnrygw2 is down", Detail: "cnryerr2"},
		},
		Release:  Release{Waiting: true, Note: "cnryver1 is out"},
		Packages: Packages{Waiting: 2, InstallFail: true, InstallError: "cnryerr3"},
		Feeds:    []Feed{{Name: "cnrylist1", Error: "cnryerr4"}},
		Uplinks: Uplinks{
			List:   []Uplink{{Name: "cnrygw1"}, {Name: "cnrygw2", Online: true}, {Name: "cnryremoved"}},
			Events: []UplinkEvent{{Gateway: "cnrygw2", Kind: EvDown, At: at(1, 0)}, {Gateway: "cnrygw2", Kind: EvUp, At: at(2, 0), For: time.Hour}},
		},
		WAF: WAF{
			Present: true, Blocked: 10, ClientsTotal: 2,
			Sites:   []WAFSite{{Site: "cnrysite1", Blocked: 5}, {Site: "cnrysite2", Blocked: 5}},
			Clients: []WAFClient{{Addr: "203.0.113.77", Count: 6}, {Addr: "2001:db8:ab::5", Count: 4}},
			Rules:   []WAFRule{{ID: 942100, Count: 3}},
		},
		Devices: Devices{Present: true, List: []Device{
			{Name: "cnrylease1", MAC: "00:00:5e:00:53:99", Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.66")}, Zone: "cnryzone1", First: at(2, 0)},
			{DUID: "00:03:00:01:00:00:5e:00:53:98", Addrs: []netip.Addr{netip.MustParseAddr("2001:db8:ab::5")}, First: at(3, 0)},
			{Name: "cnrylease2", First: at(4, 0)},
		}},
		Drives:  Drives{Present: true, List: []Drive{{Name: "cnrydrv1", Checked: at(1, 0)}}},
		Backups: Backups{Remote: RemoteBackup{Enabled: true, Failed: true, Error: "cnryerr5"}, Local: []LocalBackup{{ID: "cnrycron1", Failed: true, Error: "cnryerr6"}}},
		Certs:   Certs{List: []Cert{{ID: "cnrycert1", Soon: true, DaysLeft: 3, Error: "cnryerr1"}}},
		Traffic: Traffic{Present: true, Links: []TrafficLink{{Name: "cnrylink1", Down: 1, Up: 2}}},
	}
}

func TestNoticeHoldsNoPersonalValueOrErrorString(t *testing.T) {
	r := Build(canaryInput(), ago(24*time.Hour), at(9, 0))
	views := map[string]string{"text": r.Notice().Text()}
	for k, v := range Fit(r.Notice()) {
		views["fit "+k] = v
	}
	for name, tx := range views {
		for _, c := range append(append([]string{}, canaryPersonal...), canaryErrors...) {
			// A title built from config names is shown as it is, and its marker is deliberate.
			if c == "cnrytitle1" {
				continue
			}
			if strings.Contains(tx, c) {
				t.Errorf("%s: the notice holds %q:\n%s", name, c, tx)
			}
		}
		for _, c := range []string{"cnrygw2", "cnrysite1", "cnrycert1", "cnrydrv1", "cnrycron1"} {
			if !strings.Contains(tx, c) {
				t.Errorf("%s: the notice lacks the config name %q", name, c)
			}
		}
	}
	if tx := views["text"]; !strings.Contains(tx, "2 new devices") && !strings.Contains(tx, "3 new devices") {
		t.Errorf("new devices are not a count:\n%s", tx)
	}
}

func TestFullViewShowsWhatTheNoticeHides(t *testing.T) {
	r := Build(canaryInput(), ago(24*time.Hour), at(9, 0))
	var b strings.Builder
	for _, s := range r.Sections {
		b.WriteString(texts(s))
	}
	full := b.String()
	for _, want := range []string{"203.0.113.77", "2001:db8:ab::5", "cnrylease1"} {
		if !strings.Contains(full, want) {
			t.Errorf("the full view lacks %q:\n%s", want, full)
		}
	}
	var details []string
	for _, s := range r.Sections {
		for _, it := range s.Items {
			details = append(details, it.Detail)
		}
	}
	if !strings.Contains(strings.Join(details, "|"), "cnryerr3") {
		t.Errorf("the full view lacks the error strings: %v", details)
	}
}

func TestNoticeCarriesTheSummaryAsWritten(t *testing.T) {
	r := reportWithDigest(t)
	s, err := Decode(reply("backup_line is down", "Look at backup_line and 198.51.100.7, then annas-phone.", Pick{"uplinks.1", "It is down."}, Pick{"waf.6", "A noisy client."}), &r)
	if err != nil {
		t.Fatal(err)
	}
	r.Merge(s)
	for k, v := range Fit(r.Notice()) {
		for _, want := range []string{"AI summary (written by the model)", "backup_line is down\n", "Look at backup_line and 198.51.100.7, then annas-phone."} {
			if !strings.Contains(v, want) {
				t.Errorf("%s lacks %q:\n%s", k, want, v)
			}
		}
		if strings.Index(v, "Needs attention") > strings.Index(v, "AI summary") {
			t.Errorf("%s: the attention list comes after the AI block", k)
		}
		// waf.6 is a client the notice does not list, so its sentence stays out.
		if strings.Contains(v, "A noisy client.") {
			t.Errorf("%s: a pick on a line the notice hides:\n%s", k, v)
		}
	}
	// The lines code writes keep leaving device names and client addresses out.
	v := r.Notice()
	v.AI = nil
	for _, banned := range []string{"198.51.100.7", "203.0.113.5", "198.51.100.8", "annas-phone", "00:00:5e:00:53:02"} {
		if strings.Contains(v.Text(), banned) {
			t.Errorf("a line written by code holds %q:\n%s", banned, v.Text())
		}
	}
}

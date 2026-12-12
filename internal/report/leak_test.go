package report

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"ostiole/internal/ai/pseudo"
	"ostiole/internal/model"
)

func canaryMap() *pseudo.Map {
	cfg := &model.Config{
		Zones:      []model.Zone{{Name: "cnryzone1"}},
		Interfaces: []model.Interface{{Name: "cnrylink1", Zone: "cnryzone1", Enabled: true}},
		Gateways:   []model.Gateway{{Name: "cnrygw1", Enabled: true, Interface: "cnrylink1"}},
		Services:   model.Services{DNS: model.DNSServer{Domain: "cnrydom1.example.net"}},
	}
	devs := []pseudo.Device{
		{Name: "cnrylease1", MAC: "00:00:5e:00:53:99", Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.66")}, Source: pseudo.Lease},
	}
	return pseudo.Build(cfg, devs)
}

func TestDigestHoldsNoCanary(t *testing.T) {
	for name, pm := range map[string]*pseudo.Map{"no map": nil, "a map that knows some names": canaryMap()} {
		r := Build(canaryInput(), ago(24*time.Hour), at(9, 0))
		d, err := r.Digest(pm)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		all := append(append(append([]string{}, canaryConfig...), canaryPersonal...), canaryErrors...)
		all = append(all, "cnryremoved", "cnrykind1", "example.net", "example.com")
		for _, c := range all {
			if strings.Contains(strings.ToLower(d.Text), strings.ToLower(c)) {
				t.Errorf("%s: the digest holds %q:\n%s", name, c, d.Text)
			}
		}
	}
}

// canaryConfig are the config names of the canary input, which only the
// outgoing text may not hold.
var canaryConfig = []string{
	"cnrygw1", "cnrygw2", "cnrysite1", "cnrysite2", "cnrycert1", "cnrydrv1", "cnrycron1", "cnrylink1", "cnryzone1",
	"cnrylist1", "cnryhost1", "cnrydom1.example.net",
}

var standinRe = regexp.MustCompile(`\b[A-Z]+_[0-9]+\b`)

func TestEveryNameSlotIsAStandIn(t *testing.T) {
	r := Build(canaryInput(), ago(24*time.Hour), at(9, 0))
	d, err := r.Digest(nil)
	if err != nil {
		t.Fatal(err)
	}
	for prefix, line := range map[string]string{
		"UPLINK": "gateway UPLINK_", "SITE": "site SITE_", "CLIENT": "client CLIENT_", "DEVICE": "new device DEVICE_",
		"DRIVE": "drive DRIVE_", "CERT": "certificate CERT_", "CRON": "backup CRON_", "LINK": "link LINK_", "LIST": "list LIST_", "AREA": " in AREA_",
	} {
		if !strings.Contains(d.Text, line) {
			t.Errorf("no %s stand-in in a name slot (%q):\n%s", prefix, line, d.Text)
		}
	}
	// A map that knows a name gives its own stand-in, and a lookup miss falls back.
	r = Build(canaryInput(), ago(24*time.Hour), at(9, 0))
	d, err = r.Digest(canaryMap())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"gateway GW_1", "gateway UPLINK_1", "new device HOST_", "in ZONE_1", "link IFACE_1", "client CLIENT_1"} {
		if !strings.Contains(d.Text, want) {
			t.Errorf("the digest lacks %q:\n%s", want, d.Text)
		}
	}
	if got := standinRe.FindAllString(d.Text, -1); len(got) == 0 {
		t.Error("no stand-ins at all")
	}
}

func TestSiteTakesTheMapsDomainStandIn(t *testing.T) {
	in := Input{WAF: WAF{Present: true, Blocked: 3, Sites: []WAFSite{{Site: "cnrydom1.example.net", Blocked: 3}, {Site: "other.example.org", Blocked: 1}}}}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	d, err := r.Digest(canaryMap())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Text, "site DOMAIN_") || !strings.Contains(d.Text, "site SITE_1") {
		t.Errorf("sites: %s", d.Text)
	}
}

func TestReportJSONHoldsNoStandIn(t *testing.T) {
	r := Build(canaryInput(), ago(24*time.Hour), at(9, 0))
	if _, err := r.Digest(canaryMap()); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if loc := standinRe.FindAllString(string(b), -1); len(loc) > 0 {
		t.Errorf("the report's JSON holds stand-ins %v", loc)
	}
	if strings.Contains(string(b), "new device") && strings.Contains(string(b), "devices.count") {
		t.Error("a notice-only item is in the JSON")
	}
}

func TestAFailedSourcesReasonStaysOnTheRouter(t *testing.T) {
	in := canaryInput()
	in.Failed = map[string]string{SecTraffic: "cnryfail1", SecDrives: "cnryfail1"}
	r := Build(in, ago(24*time.Hour), at(9, 0))
	d, err := r.Digest(nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(d.Text, "cnryfail1") || strings.Contains(r.Notice().Text(), "cnryfail1") {
		t.Error("a source's error text left the full view")
	}
	if it, _ := find(r, "traffic.1"); it.Detail != "cnryfail1" {
		t.Errorf("the full view lacks the reason: %+v", it)
	}
}

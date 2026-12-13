package rulecheck

import (
	"slices"
	"testing"

	"ostiole/internal/model"
)

// servicesSaved is a router whose DNS and NTP answer on the inside only: both
// are on, DNS with no list and NTP with the lan interface named.
func servicesSaved() *model.Config {
	cfg := base()
	cfg.Services.DNS.Enabled = true
	cfg.Services.NTP = model.NTP{Serve: true, Interfaces: []string{"eth1"}}
	return cfg
}

func TestServicesAnsweringOnAnOutsideInterface(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		want []string
	}{
		{"an outside interface added to the DNS list", func(c *model.Config) { c.Services.DNS.Interfaces = []string{"eth1", "eth0"} }, []string{"service/dns:opens_wan"}},
		{"an outside interface added to the NTP list", func(c *model.Config) { c.Services.NTP.Interfaces = []string{"eth1", "eth0"} }, []string{"service/ntp:opens_wan"}},
		{"an outside interface added to both lists", func(c *model.Config) {
			c.Services.DNS.Interfaces = []string{"eth0"}
			c.Services.NTP.Interfaces = []string{"eth0"}
		}, []string{"service/dns:opens_wan", "service/ntp:opens_wan"}},
		{"a listed interface whose zone turned external", func(c *model.Config) {
			c.Services.DNS.Interfaces = []string{"eth1"}
			c.Zones[1].External = true
		}, []string{"service/dns:opens_wan", "service/ntp:opens_wan"}},
	} {
		saved := servicesSaved()
		draft := draftOf(t, saved, tc.edit)
		got := DraftRisks(saved, draft)
		var services []string
		for _, r := range got {
			if r.Kind == KindService {
				services = append(services, summary([]Risk{r})[0])
			}
		}
		if !slices.Equal(services, tc.want) {
			t.Errorf("%s: services = %v, want %v (%v)", tc.name, services, tc.want, summary(got))
		}
	}

	// Switching the service on is what opens it when the list already named the interface.
	saved := servicesSaved()
	saved.Services.DNS.Enabled = false
	saved.Services.DNS.Interfaces = []string{"eth0"}
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Services.DNS.Enabled = true }))
	wantCodes(t, "DNS switched on", got, KindService, "dns", CodeOpensWAN)

	saved = servicesSaved()
	saved.Services.NTP.Serve = false
	saved.Services.NTP.Interfaces = []string{"eth0"}
	got = DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Services.NTP.Serve = true }))
	wantCodes(t, "NTP switched to serve", got, KindService, "ntp", CodeOpensWAN)
}

func TestServicesTextNamesTheServiceAndTheInterfaces(t *testing.T) {
	t.Parallel()
	saved := servicesSaved()
	saved.Interfaces = append(saved.Interfaces, model.Interface{Name: "eth2", Zone: "wan", Enabled: true,
		IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}})
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Services.DNS.Interfaces = []string{"eth0", "eth2"} }))
	if len(got) != 1 || got[0].Zone != "wan" ||
		got[0].Text != "The DNS service now answers on interfaces in an external zone: eth0, eth2." {
		t.Errorf("risks = %+v", got)
	}
}

func TestServicesTextOfOneInterfaceNamedTwice(t *testing.T) {
	t.Parallel()
	saved := servicesSaved()
	got := DraftRisks(saved, draftOf(t, saved, func(c *model.Config) { c.Services.DNS.Interfaces = []string{"eth0", "eth0"} }))
	if len(got) != 1 || got[0].Text != "The DNS service now answers on an interface in an external zone: eth0." {
		t.Errorf("risks = %+v", got)
	}
}

func TestServicesThatStayInsideRaiseNothing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*model.Config)
	}{
		{"an inside interface added to the DNS list", func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, model.Interface{Name: "eth2", Zone: "ops", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}})
			c.Services.DNS.Interfaces = []string{"eth1", "eth2"}
		}},
		{"an inside interface added to the NTP list", func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, model.Interface{Name: "eth2", Zone: "ops", Enabled: true,
				IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone}})
			c.Services.NTP.Interfaces = []string{"eth1", "eth2"}
		}},
		{"no list, which is every inside interface", func(c *model.Config) { c.Services.NTP.Interfaces = nil }},
		{"a list that names an outside interface and the service is off", func(c *model.Config) {
			c.Services.DNS.Enabled, c.Services.NTP.Serve = false, false
			c.Services.DNS.Interfaces, c.Services.NTP.Interfaces = []string{"eth0"}, []string{"eth0"}
		}},
		{"an outside interface that is off", func(c *model.Config) {
			c.Interfaces[1].Enabled = false
			c.Services.DNS.Interfaces = []string{"eth0"}
		}},
		{"an outside interface moved inside, which has the interface's own risk", func(c *model.Config) { c.Interfaces[1].Zone = "ops" }},
	} {
		saved := servicesSaved()
		got := DraftRisks(saved, draftOf(t, saved, tc.edit))
		for _, r := range got {
			if r.Kind == KindService {
				t.Errorf("%s: %s/%s raised %v", tc.name, r.Kind, r.ID, r.Codes)
			}
		}
	}

	// What already answered outside stays as it is.
	outside := servicesSaved()
	outside.Services.DNS.Interfaces = []string{"eth1", "eth0"}
	wantNothing(t, "a list left alone", DraftRisks(outside, draftOf(t, outside, nil)))
	wantNothing(t, "an inside interface added beside an outside one", DraftRisks(outside, draftOf(t, outside, func(c *model.Config) {
		c.Services.DNS.Interfaces = []string{"eth1", "eth0", "eth1"}
	})))
}

package rulecheck

import (
	"slices"

	"ostiole/internal/model"
)

// serviceHits are the LAN services that newly answer on an interface in an
// external zone, one risk for each service, opens_wan. DNS answers on the
// interfaces its list names, and NTP, when it is set to serve, on those of its
// own list; with no list each answers on every interface outside an external
// zone, so it is a named interface, or the zone of a named one turning external,
// that puts a service outside (model.InsideInterfaces and the input chain's
// accepts read it so).
func serviceHits(saved, draft *model.Config) []hit {
	var out []hit
	for _, s := range []struct {
		id    string
		faces func(*model.Config) []string
	}{{"dns", dnsFacing}, {"ntp", ntpFacing}} {
		was := s.faces(saved)
		added := slices.DeleteFunc(s.faces(draft), func(name string) bool { return slices.Contains(was, name) })
		if len(added) == 0 {
			continue
		}
		zone := ""
		if in, ok := draft.Interface(added[0]); ok {
			zone = in.Zone
		}
		out = append(out, hit{KindService, s.id, zone, CodeOpensWAN, textServiceOutside(s.id, added)})
	}
	return out
}

// dnsFacing are the interfaces in external zones the DNS service answers on.
func dnsFacing(cfg *model.Config) []string {
	if !cfg.Services.DNS.Enabled {
		return nil
	}
	return outsideOf(cfg, cfg.Services.DNS.Interfaces)
}

// ntpFacing are the interfaces in external zones the router answers time
// requests on.
func ntpFacing(cfg *model.Config) []string {
	if !cfg.Services.NTP.Serve {
		return nil
	}
	return outsideOf(cfg, cfg.Services.NTP.Interfaces)
}

// outsideOf are the interfaces a service with this list answers on that sit in
// an external zone.
func outsideOf(cfg *model.Config, named []string) []string {
	var out []string
	for _, name := range cfg.InsideInterfaces(named) {
		if in, ok := cfg.Interface(name); ok && zoneExternal(cfg, in.Zone) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

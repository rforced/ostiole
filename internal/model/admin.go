package model

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
)

// AdminChanges names what in the change from old to next only an
// administrator may make: what runs as root, what carries the accounts or
// word of the router off it, and who gets in to manage it. An operator
// changes and applies everything else. old is nil for a router with no
// configuration.
func AdminChanges(old, next *Config) []string {
	if old == nil {
		old = &Config{}
	}
	var out []string
	if !sameJSON(adminCrons(old), adminCrons(next)) {
		out = append(out, "cron jobs that run a command or back up accounts")
	}
	if !sameJSON(programProviders(old), programProviders(next)) {
		// The program runs as root at the next order that uses it.
		out = append(out, "DNS providers that run a program")
	}
	if !sameJSON(providerCredentials(old), providerCredentials(next)) {
		out = append(out, "DNS provider credentials")
	}
	if !sameJSON(old.ACME.Accounts, next.ACME.Accounts) {
		out = append(out, "certificate authority accounts")
	}
	if !sameJSON(old.Updates, next.Updates) {
		out = append(out, "updates")
	}
	if old.TailscaleEnabled() != next.TailscaleEnabled() {
		// Turning it on adds a package source and runs a root job; turning
		// it off logs out and deletes the node key.
		out = append(out, "Tailscale on or off")
	}
	if old.Backup.Remote != next.Backup.Remote {
		// A remote backup carries the accounts, password hashes included.
		out = append(out, "remote backup")
	}
	if !sameJSON(old.Notifications, next.Notifications) {
		// What the router says about itself, and to whom, leaves it.
		out = append(out, "notifications")
	}
	om, nm := old.System.Management, next.System.Management
	if om.WebPort != nm.WebPort || om.SSHPort != nm.SSHPort || om.SSHPasswords != nm.SSHPasswords ||
		om.Certificate != nm.Certificate {
		out = append(out, "management access")
	}
	if !maps.EqualFunc(antiLockout(old), antiLockout(next), slices.Equal) {
		out = append(out, "anti-lockout")
	}
	return out
}

// AdminOnly reports whether a cron is the administrator's to change: one
// that runs a command runs it as root, and one that backs up the accounts
// writes their password hashes out.
func (c Cron) AdminOnly() bool {
	return c.Kind == CronCommand || c.WithUsers
}

// adminCrons keys the crons only an administrator may change by ID.
func adminCrons(cfg *Config) map[string]Cron {
	out := map[string]Cron{}
	for _, c := range cfg.Crons {
		if c.AdminOnly() {
			out[c.ID] = c
		}
	}
	return out
}

// programProviders keys the DNS providers that run a program by ID.
func programProviders(cfg *Config) map[string]DNSProvider {
	out := map[string]DNSProvider{}
	for _, p := range cfg.DNSProviders {
		if p.Kind == ProviderExec {
			out[p.ID] = p
		}
	}
	return out
}

// providerCredentials keys every other DNS provider's kind and settings
// by ID.
func providerCredentials(cfg *Config) map[string]DNSProvider {
	out := map[string]DNSProvider{}
	for _, p := range cfg.DNSProviders {
		if p.Kind != ProviderExec {
			out[p.ID] = DNSProvider{Kind: p.Kind, Settings: p.Settings}
		}
	}
	return out
}

// antiLockout keys the interfaces the management ports stay open on by
// their zone, with the sources the zone limits them to: the zones with
// anti-lockout, which interfaces are in them and who may come in on them
// decide alike who reaches the router to manage it.
func antiLockout(cfg *Config) map[string][]string {
	out := map[string][]string{}
	for _, z := range cfg.Zones {
		if z.AntiLockout.Enabled {
			key := slices.Sorted(slices.Values(cfg.ZoneInterfaces(z.Name)))
			out[z.Name] = append(key, "sources:"+strings.Join(slices.Sorted(slices.Values(z.AntiLockout.Sources)), ","))
		}
	}
	return out
}

// sameJSON compares two values the way the store keeps them, so a list
// that is empty on one side and missing on the other is no change.
func sameJSON(a, b any) bool {
	ra, errA := json.Marshal(a)
	rb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ra) == string(rb)
}

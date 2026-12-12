package model

import (
	"slices"
	"testing"
)

func TestAdminChanges(t *testing.T) {
	t.Parallel()
	base := func() *Config {
		cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "10.0.0.1/24", WAN: "eth0"})
		cfg.Crons = []Cron{
			{ID: "nightly", Enabled: true, Schedule: "0 3 * * *", Kind: CronBackup},
			{ID: "kick", Enabled: true, Schedule: "0 4 * * *", Kind: CronRestartService, Service: "dnsmasq"},
			{ID: "hook", Enabled: true, Schedule: "0 5 * * *", Kind: CronCommand, Command: "/usr/local/bin/hook", Args: []string{}},
		}
		cfg.DNSProviders = []DNSProvider{
			{ID: "cf", Kind: "cloudflare", Settings: map[string]string{"token": "t"}},
			{ID: "hook", Kind: ProviderExec, Settings: map[string]string{"program": "/usr/local/bin/dns-hook"}},
		}
		return cfg
	}
	for _, tc := range []struct {
		name   string
		change func(*Config)
		want   []string
	}{
		{"nothing", func(*Config) {}, nil},
		// What an operator is for.
		{"rules and a restart cron", func(c *Config) {
			c.Rules = nil
			c.Crons[1].Schedule = "0 6 * * *"
			c.System.Management.LogDefaultDrops = true
			c.Zones = append(c.Zones, Zone{Name: "dmz"})
		}, nil},
		{"a backup without accounts", func(c *Config) { c.Crons[0].Keep = 3 }, nil},
		{"args written out empty", func(c *Config) { c.Crons[2].Args = nil }, nil},
		// What runs as root, or carries the accounts away.
		{"a new command", func(c *Config) {
			c.Crons = append(c.Crons, Cron{ID: "shell", Kind: CronCommand, Command: "/bin/sh", Args: []string{"-c", "id"}})
		}, []string{"cron jobs that run a command or back up accounts"}},
		{"an existing command", func(c *Config) { c.Crons[2].Args = []string{"--now"} }, []string{"cron jobs that run a command or back up accounts"}},
		{"a restart cron turned into a command", func(c *Config) {
			c.Crons[1].Kind, c.Crons[1].Command = CronCommand, "/bin/sh"
		}, []string{"cron jobs that run a command or back up accounts"}},
		{"a backup that takes the accounts", func(c *Config) { c.Crons[0].WithUsers = true }, []string{"cron jobs that run a command or back up accounts"}},
		{"a provider's domains", func(c *Config) { c.DNSProviders[0].Domains = []string{"example.com"} }, nil},
		{"a provider's token", func(c *Config) { c.DNSProviders[0].Settings["token"] = "u" }, []string{"DNS provider credentials"}},
		{"a new provider", func(c *Config) {
			c.DNSProviders = append(c.DNSProviders, DNSProvider{ID: "r53", Kind: "route53", Settings: map[string]string{"accessKeyId": "a"}})
		}, []string{"DNS provider credentials"}},
		{"a new program provider", func(c *Config) {
			c.DNSProviders = append(c.DNSProviders, DNSProvider{ID: "sh", Kind: ProviderExec, Settings: map[string]string{"program": "/bin/sh"}})
		}, []string{"DNS providers that run a program"}},
		{"an existing program", func(c *Config) { c.DNSProviders[1].Settings["program"] = "/bin/sh" }, []string{"DNS providers that run a program"}},
		{"a program provider removed", func(c *Config) { c.DNSProviders = c.DNSProviders[:1] }, []string{"DNS providers that run a program"}},
		{"a provider turned into a program", func(c *Config) {
			c.DNSProviders[0].Kind, c.DNSProviders[0].Settings = ProviderExec, map[string]string{"program": "/bin/sh"}
		}, []string{"DNS providers that run a program", "DNS provider credentials"}},
		{"a new CA account", func(c *Config) {
			c.ACME.Accounts = append(c.ACME.Accounts, ACMEAccount{ID: "le", Directory: "https://acme.example.org/directory", PrivateKey: "k"})
		}, []string{"certificate authority accounts"}},
		{"updates", func(c *Config) { c.Updates.Ostiole.Mode = "all" }, []string{"updates"}},
		{"the remote backup", func(c *Config) { c.Backup.Remote.Bucket = "elsewhere" }, []string{"remote backup"}},
		// Who gets in.
		{"ssh passwords", func(c *Config) { c.System.Management.SSHPasswords = !c.System.Management.SSHPasswords }, []string{"management access"}},
		{"the web port", func(c *Config) { c.System.Management.WebPort = 8443 }, []string{"management access"}},
		{"anti-lockout on the wan", func(c *Config) { c.Zones[0].AntiLockout.Enabled = true }, []string{"anti-lockout"}},
		{"anti-lockout off the lan", func(c *Config) { c.Zones[1].AntiLockout.Enabled = false }, []string{"anti-lockout"}},
		{"a source added to the lan's anti-lockout", func(c *Config) {
			c.Zones[1].AntiLockout.Sources = []string{"192.0.2.0/24"}
		}, []string{"anti-lockout"}},
		{"the wan moved into the anti-lockout zone", func(c *Config) { c.Interfaces[1].Zone = "lan" }, []string{"anti-lockout"}},
		{"a new interface in the anti-lockout zone", func(c *Config) {
			c.Interfaces = append(c.Interfaces, Interface{Name: "eth2", Zone: "lan", Enabled: true})
		}, []string{"anti-lockout"}},
		{"the lan switched off", func(c *Config) { c.Interfaces[0].Enabled = false }, []string{"anti-lockout"}},
		{"a new interface switched off in it", func(c *Config) {
			c.Interfaces = append(c.Interfaces, Interface{Name: "eth2", Zone: "lan"})
		}, nil},
		{"a new interface elsewhere", func(c *Config) {
			c.Zones = append(c.Zones, Zone{Name: "dmz"})
			c.Interfaces = append(c.Interfaces, Interface{Name: "eth2", Zone: "dmz", Enabled: true})
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			next := base()
			tc.change(next)
			if got := AdminChanges(base(), next); !slices.Equal(got, tc.want) {
				t.Errorf("AdminChanges = %q, want %q", got, tc.want)
			}
		})
	}
	// A first configuration decides who gets in.
	if got := AdminChanges(nil, base()); !slices.Contains(got, "management access") || !slices.Contains(got, "anti-lockout") {
		t.Errorf("first configuration: %q", got)
	}
}

func TestAdminChangesTailscale(t *testing.T) {
	t.Parallel()
	// state: nil has no Tailscale interface, else the interface's Enabled.
	cfg := func(state *bool, ts *Tailscale) *Config {
		c := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "10.0.0.1/24", WAN: "eth0"})
		if state != nil {
			c.Zones = append(c.Zones, Zone{Name: "tailnet"})
			c.Interfaces = append(c.Interfaces, Interface{Name: TailscaleDevice, Zone: "tailnet", Enabled: *state, Tailscale: ts})
		}
		return c
	}
	yes, no := true, false
	on, none := []string{"Tailscale on or off"}, []string(nil)
	for _, tc := range []struct {
		name      string
		old, next *Config
		want      []string
	}{
		{"the switch turned on", cfg(&no, &Tailscale{}), cfg(&yes, &Tailscale{}), on},
		{"the switch turned off", cfg(&yes, &Tailscale{}), cfg(&no, &Tailscale{}), on},
		{"an enabled interface added", cfg(nil, nil), cfg(&yes, &Tailscale{}), on},
		{"a disabled interface added", cfg(nil, nil), cfg(&no, &Tailscale{}), none},
		{"the interface deleted while on", cfg(&yes, &Tailscale{}), cfg(nil, nil), on},
		{"the interface deleted while off", cfg(&no, &Tailscale{}), cfg(nil, nil), none},
		{"routes and an exit node", cfg(&yes, &Tailscale{}), cfg(&yes, &Tailscale{
			Port: 41641, AdvertiseRoutes: []string{"192.0.2.0/24"}, AdvertiseExitNode: true, AcceptRoutes: true,
		}), none},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := AdminChanges(tc.old, tc.next); !slices.Equal(got, tc.want) {
				t.Errorf("AdminChanges = %q, want %q", got, tc.want)
			}
		})
	}
	if got := AdminChanges(nil, cfg(&yes, &Tailscale{})); !slices.Contains(got, "Tailscale on or off") {
		t.Errorf("first configuration with it on: %q", got)
	}
	if got := AdminChanges(nil, cfg(&no, &Tailscale{})); slices.Contains(got, "Tailscale on or off") {
		t.Errorf("first configuration with it off: %q", got)
	}
}

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
	"ostiole/internal/server"
	"ostiole/internal/sshd"
	"ostiole/internal/store"
)

// seedWith has init read this link instead of the router's, and run as in an
// SSH login with no variable of its own. The link has a default route in each
// family it has an address in. Tests that use it cannot run in parallel. The
// names asked about are collected in asked.
func seedWith(t *testing.T, in model.Interface, gws []model.Gateway, err error) *[]string {
	t.Helper()
	addressed := func(m model.AddrMode) bool { return m != "" && m != model.AddrNone }
	return seedRouted(t, in, gws, model.RoutedFamilies{IPv4: addressed(in.IPv4.Mode), IPv6: addressed(in.IPv6.Mode)}, err)
}

// seedRouted is seedWith for a link whose default routes are the ones given.
func seedRouted(t *testing.T, in model.Interface, gws []model.Gateway, routed model.RoutedFamilies, err error) *[]string {
	t.Helper()
	t.Setenv("SSH_CONNECTION", "")
	procWith(t, loginAbove())
	asked := new([]string)
	old := singleSeed
	singleSeed = func(name string) (server.SingleSeed, error) {
		*asked = append(*asked, name)
		if err != nil {
			return server.SingleSeed{}, err
		}
		return server.SingleSeed{Interface: &in, Gateways: gws, Routed: routed}, nil
	}
	t.Cleanup(func() { singleSeed = old })
	return asked
}

func cloudLink() (model.Interface, []model.Gateway) {
	return model.Interface{
			Name: "eth0", Enabled: true,
			IPv4: model.IPv4{Mode: model.AddrStatic, Address: "192.0.2.10/24"},
			IPv6: model.IPv6{Mode: model.AddrSLAAC, Token: "eui64"},
		},
		[]model.Gateway{{Name: "gw_eth0_v4", Enabled: true, Interface: "eth0", Address: "192.0.2.1"}}
}

// runInit runs ostiole init in dir. ssh-passwords and ssh-port are given so
// the router the test runs on is not asked how it lets people in.
func runInit(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append([]string{"--config-dir", dir, "init", "--ssh-passwords=true", "--ssh-port=22"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func mustLoad(t *testing.T, dir string) *model.Config {
	t.Helper()
	cfg, err := store.New(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestInitWithOneInterfaceKeepsTheLink(t *testing.T) {
	in, gws := cloudLink()
	asked := seedWith(t, in, gws, nil)
	dir := t.TempDir()
	out, err := runInit(t, dir, "--wan", "eth0")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if !slices.Equal(*asked, []string{"eth0"}) {
		t.Errorf("the seed was asked about %v", *asked)
	}
	for _, want := range []string{
		"kept on eth0: IPv4 static 192.0.2.10/24, gateway 192.0.2.1; IPv6 router advertisements (SLAAC), keeping the host part",
		"the web UI (port ", ") and SSH (port 22) answer on eth0 from any address",
		"the router's own lookups go to Quad9 (9.9.9.9, 149.112.112.112), unencrypted",
		"next: ostiole check && ostiole apply",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	cfg := mustLoad(t, dir)
	if len(cfg.Zones) != 1 || cfg.Zones[0].Name != "wan" || !cfg.Zones[0].AntiLockout.Enabled || len(cfg.Interfaces) != 1 || len(cfg.Rules) != 0 {
		t.Errorf("config = %d zones %+v, %d interfaces, %d rules", len(cfg.Zones), cfg.Zones, len(cfg.Interfaces), len(cfg.Rules))
	}
	if want := listenPortOf(installedListen()); cfg.System.Management.WebPort != want {
		t.Errorf("webPort = %d, want the installed daemon's %d", cfg.System.Management.WebPort, want)
	}
	if !cfg.System.Management.SSHPasswords {
		t.Error("sshPasswords was not carried from the flag")
	}
}

func TestInitWithOneInterfaceTakesServersAndSources(t *testing.T) {
	in, gws := cloudLink()
	seedWith(t, in, gws, nil)
	dir := t.TempDir()
	out, err := runInit(t, dir, "--wan", "eth0", "--hostname", "edge", "--management-from-wan",
		"--dns-server", "192.0.2.53", "--dns-server", "192.0.2.54",
		"--management-source", "203.0.113.0/24", "--management-source", "2001:db8:ffff::/48")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	for _, want := range []string{
		"answer on eth0 only from 203.0.113.0/24, 2001:db8:ffff::/48 (if your address changes, the provider's console is the way back)",
		"the router's own lookups go to 192.0.2.53, 192.0.2.54, unencrypted",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	cfg := mustLoad(t, dir)
	if got := cfg.Zones[0].AntiLockout.Sources; !slices.Equal(got, []string{"203.0.113.0/24", "2001:db8:ffff::/48"}) {
		t.Errorf("sources = %v", got)
	}
	if !slices.Equal(cfg.System.DNSServers, []string{"192.0.2.53", "192.0.2.54"}) || cfg.System.Hostname != "edge" {
		t.Errorf("dnsServers %v hostname %q", cfg.System.DNSServers, cfg.System.Hostname)
	}
}

func TestInitWithOneInterfaceOnAnIPv6OnlyLink(t *testing.T) {
	seedWith(t, model.Interface{
		Name: "eth0", Enabled: true,
		IPv4: model.IPv4{Mode: model.AddrNone},
		IPv6: model.IPv6{Mode: model.AddrStatic, Address: "2001:db8:2::10/64"},
	}, []model.Gateway{{Name: "gw_eth0_v6", Enabled: true, Interface: "eth0", Address: "2001:db8:2::1"}}, nil)
	out, err := runInit(t, t.TempDir(), "--wan", "eth0")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	for _, want := range []string{"IPv4 none; IPv6 static 2001:db8:2::10/64, gateway 2001:db8:2::1", "Quad9 (2620:fe::fe, 2620:fe::9), unencrypted"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// Every refusal leaves the directory without a configuration and never reads
// the link.
func TestInitRefusals(t *testing.T) {
	in, gws := cloudLink()
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"neither interface", nil, "--lan or --wan is required"},
		{"a lan without its address", []string{"--lan", "eth1", "--wan", "eth0"}, "--lan needs --lan-address"},
		{"a lan address without a lan", []string{"--wan", "eth0", "--lan-address", "192.0.2.1/24"}, "--lan-address needs --lan"},
		{"one interface with management from the wan off", []string{"--wan", "eth0", "--management-from-wan=false"}, "--management-from-wan cannot be off"},
		{"one interface with services", []string{"--wan", "eth0", "--services"}, "--services needs --lan"},
		{"one interface with a DNS service upstream", []string{"--wan", "eth0", "--dns-upstream", "192.0.2.53"}, "--dns-upstream is for the DNS service"},
		{"servers with a lan", []string{"--lan", "eth1", "--lan-address", "192.0.2.1/24", "--dns-server", "192.0.2.53"}, "--dns-server and --management-source are for a router with one interface"},
		{"sources with a lan", []string{"--lan", "eth1", "--lan-address", "192.0.2.1/24", "--management-source", "203.0.113.7"}, "--dns-server and --management-source are for a router with one interface"},
		{"an everywhere source", []string{"--wan", "eth0", "--management-source", "0.0.0.0/0"}, "antiLockout"},
		{"a resolver that is no address", []string{"--wan", "eth0", "--dns-server", "resolver.example.com"}, "dnsServers"},
		{"ssh port zero", []string{"--wan", "eth0", "--ssh-port", "0"}, "--ssh-port must be 1-65535"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked := seedWith(t, in, gws, nil)
			dir := t.TempDir()
			out, err := runInit(t, dir, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}
			if store.New(dir).Exists() {
				t.Error("a refused init wrote a configuration")
			}
			if strings.HasPrefix(tc.want, "--") && len(*asked) != 0 {
				t.Errorf("a flag refusal read the link %v", *asked)
			}
		})
	}
}

// The resolvers follow the families the seed saw routed, not the addressing
// alone: a lease that came with no router does not make the IPv4 resolvers
// reachable.
func TestInitWithOneInterfacePicksResolversByTheRoutesTheSeedSaw(t *testing.T) {
	in := model.Interface{
		Name: "eth0", Enabled: true,
		IPv4: model.IPv4{Mode: model.AddrDHCP},
		IPv6: model.IPv6{Mode: model.AddrSLAAC},
	}
	seedRouted(t, in, nil, model.RoutedFamilies{IPv6: true}, nil)
	out, err := runInit(t, t.TempDir(), "--wan", "eth0")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if want := "Quad9 (2620:fe::fe, 2620:fe::9), unencrypted"; !strings.Contains(out, want) {
		t.Errorf("output lacks %q:\n%s", want, out)
	}
}

func TestInitWithOneInterfaceNamesALinkThatCannotBeUsed(t *testing.T) {
	seedWith(t, model.Interface{}, nil, errors.New("eth0 has no default route"))
	dir := t.TempDir()
	if out, err := runInit(t, dir, "--wan", "eth0"); err == nil || !strings.Contains(err.Error(), "eth0 has no default route") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if store.New(dir).Exists() {
		t.Error("a refused init wrote a configuration")
	}
}

func TestInitKeepsAnExistingConfiguration(t *testing.T) {
	in, gws := cloudLink()
	seedWith(t, in, gws, nil)
	dir := t.TempDir()
	if out, err := runInit(t, dir, "--wan", "eth0"); err != nil {
		t.Fatalf("first init: %v\n%s", err, out)
	}
	if _, err := runInit(t, dir, "--wan", "eth0"); err == nil || !strings.Contains(err.Error(), "already has a configuration") {
		t.Errorf("second init: %v, want a refusal", err)
	}
	if out, err := runInit(t, dir, "--wan", "eth0", "--force"); err != nil {
		t.Errorf("init --force: %v\n%s", err, out)
	}
}

// wanWith has init read this WAN instead of the router's, and collects the
// names asked about.
func wanWith(t *testing.T, seed *model.WANSeed, err error) *[]string {
	t.Helper()
	asked := new([]string)
	old := wanSeed
	wanSeed = func(name string) (*model.WANSeed, error) {
		*asked = append(*asked, name)
		return seed, err
	}
	t.Cleanup(func() { wanSeed = old })
	return asked
}

func TestInitWithALanKeepsAStaticWAN(t *testing.T) {
	in, gws := cloudLink()
	asked := wanWith(t, &model.WANSeed{Interface: in, Gateways: gws, Routed: model.RoutedFamilies{IPv4: true, IPv6: true}}, nil)
	dir := t.TempDir()
	out, err := runInit(t, dir, "--lan", "eth1", "--lan-address", "192.168.1.1/24", "--wan", "eth0", "--services")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if !slices.Equal(*asked, []string{"eth0"}) {
		t.Errorf("the seed was asked about %v, want eth0", *asked)
	}
	if !strings.Contains(out, "kept on eth0: IPv4 static 192.0.2.10/24, gateway 192.0.2.1") {
		t.Errorf("init did not say what the WAN keeps:\n%s", out)
	}
	cfg := mustLoad(t, dir)
	wan := cfg.Interfaces[1]
	if wan.Name != "eth0" || wan.IPv4.Mode != model.AddrStatic || wan.IPv4.Address != "192.0.2.10/24" || wan.IPv6.Mode != model.AddrSLAAC {
		t.Errorf("wan = %+v, want the static address and SLAAC", wan)
	}
	if len(cfg.Gateways) != 1 || cfg.Gateways[0].Address != "192.0.2.1" {
		t.Errorf("gateways = %+v, want the one it routes through", cfg.Gateways)
	}
	if len(cfg.Zones) != 2 || !cfg.Services.DHCP.Enabled {
		t.Errorf("config = %d zones, dhcp %v", len(cfg.Zones), cfg.Services.DHCP.Enabled)
	}
}

func TestInitWithALanStartsAnUnseededWANOnDHCP(t *testing.T) {
	wanWith(t, nil, nil)
	dir := t.TempDir()
	out, err := runInit(t, dir, "--lan", "eth1", "--lan-address", "192.168.1.1/24", "--wan", "eth0")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if strings.Contains(out, "kept on") {
		t.Errorf("init said it kept addressing on a WAN it did not read:\n%s", out)
	}
	if wan := mustLoad(t, dir).Interfaces[1]; wan.IPv4.Mode != model.AddrDHCP || wan.IPv6.Mode != model.AddrSLAAC {
		t.Errorf("wan = %+v, want DHCP and SLAAC", wan)
	}
}

func TestInitWithALanRefusesAWANItCannotKeep(t *testing.T) {
	wanWith(t, nil, errors.New("eth0 has a static IPv4 address and a default route with no gateway"))
	dir := t.TempDir()
	out, err := runInit(t, dir, "--lan", "eth1", "--lan-address", "192.168.1.1/24", "--wan", "eth0")
	if err == nil || !strings.Contains(err.Error(), "no gateway") {
		t.Fatalf("init = %v, want the seed's refusal\n%s", err, out)
	}
	if store.New(dir).Exists() {
		t.Error("init wrote a configuration after the refusal")
	}
}

type fakeSSHDRun struct {
	out   string
	fail  bool
	calls int
}

func (f *fakeSSHDRun) Run(_ context.Context, _ string, _ ...string) ([]byte, error) {
	f.calls++
	if f.fail {
		return nil, errors.New("failed")
	}
	return []byte(f.out), nil
}

func sshdWith(t *testing.T, out string, fail bool) *fakeSSHDRun {
	t.Helper()
	root := t.TempDir()
	p := filepath.Join(root, "usr/sbin/sshd")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	run := &fakeSSHDRun{out: out, fail: fail}
	old := hostSSHD
	hostSSHD = sshd.System{Run: run, FS: root}
	t.Cleanup(func() { hostSSHD = old })
	return run
}

func runInitRaw(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append([]string{"--config-dir", dir, "init"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func TestInitSSHPortFlagAndDetection(t *testing.T) {
	t.Run("flag skips sshd and writes port", func(t *testing.T) {
		in, gws := cloudLink()
		seedWith(t, in, gws, nil)
		run := sshdWith(t, "port 22\n", false)
		dir := t.TempDir()
		out, err := runInit(t, dir, "--wan", "eth0", "--ssh-port", "2222")
		if err != nil {
			t.Fatalf("init: %v\n%s", err, out)
		}
		if run.calls != 0 {
			t.Errorf("sshd was called %d times when --ssh-port was given", run.calls)
		}
		if got := mustLoad(t, dir).System.Management.SSHPort; got != 2222 {
			t.Errorf("sshPort = %d, want 2222", got)
		}
	})

	t.Run("multi-port keeps SSH session port and names closed ports", func(t *testing.T) {
		in, gws := cloudLink()
		seedWith(t, in, gws, nil)
		t.Setenv("SSH_CONNECTION", "203.0.113.9 50000 192.0.2.10 2222")
		sshdWith(t, "port 22\nport 2222\nport 2200\npasswordauthentication no\n", false)
		dir := t.TempDir()
		out, err := runInitRaw(t, dir, "--wan", "eth0")
		if err != nil {
			t.Fatalf("init: %v\n%s", err, out)
		}
		cfg := mustLoad(t, dir)
		if cfg.System.Management.SSHPort != 2222 || cfg.System.Management.SSHPasswords {
			t.Errorf("management = %+v, want sshPort 2222 and sshPasswords false", cfg.System.Management)
		}
		if want := "SSH stays open on 2222 only; the next apply or a reboot closes sshd's other ports (22, 2200)"; !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	})

	t.Run("multi-port without session prefers 22 then first", func(t *testing.T) {
		in, gws := cloudLink()
		seedWith(t, in, gws, nil)
		sshdWith(t, "port 2222\nport 22\npasswordauthentication yes\n", false)
		dir := t.TempDir()
		out, err := runInitRaw(t, dir, "--wan", "eth0")
		if err != nil {
			t.Fatalf("init: %v\n%s", err, out)
		}
		if got := mustLoad(t, dir).System.Management.SSHPort; got != 22 {
			t.Errorf("sshPort = %d, want 22", got)
		}
		if want := "SSH stays open on 22 only; the next apply or a reboot closes sshd's other ports (2222)"; !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	})

	t.Run("unreadable sshd keeps the session's port", func(t *testing.T) {
		in, gws := cloudLink()
		seedWith(t, in, gws, nil)
		t.Setenv("SSH_CONNECTION", "203.0.113.9 50000 192.0.2.10 2222")
		sshdWith(t, "", true)
		dir := t.TempDir()
		out, err := runInitRaw(t, dir, "--wan", "eth0")
		if err != nil {
			t.Fatalf("init: %v\n%s", err, out)
		}
		if got := mustLoad(t, dir).System.Management.SSHPort; got != 2222 {
			t.Errorf("sshPort = %d, want 2222", got)
		}
		if strings.Contains(out, "assuming") {
			t.Errorf("init assumed a port although the session named one:\n%s", out)
		}
	})

	t.Run("a session port sshd does not list is named, not kept", func(t *testing.T) {
		in, gws := cloudLink()
		seedWith(t, in, gws, nil)
		t.Setenv("SSH_CONNECTION", "203.0.113.9 50000 192.0.2.10 2222")
		sshdWith(t, "port 22\n", false)
		dir := t.TempDir()
		out, err := runInitRaw(t, dir, "--wan", "eth0")
		if err != nil {
			t.Fatalf("init: %v\n%s", err, out)
		}
		if got := mustLoad(t, dir).System.Management.SSHPort; got != 22 {
			t.Errorf("sshPort = %d, want 22", got)
		}
		if want := "pass --ssh-port 2222 to keep the session's port"; !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	})

	t.Run("bootstrap opens sshd's ports and the session's", func(t *testing.T) {
		seedWith(t, model.Interface{}, nil, nil)
		t.Setenv("SSH_CONNECTION", "203.0.113.9 50000 192.0.2.10 2200")
		sshdWith(t, "port 22\n", false)
		if got, assumed := bootstrapSSHPorts(t.Context(), false, 0); !slices.Equal(got, []uint16{22, 2200}) || assumed {
			t.Errorf("ports = %v, assumed %v; want [22 2200], false", got, assumed)
		}
		if got, _ := bootstrapSSHPorts(t.Context(), true, 2222); !slices.Equal(got, []uint16{2222, 2200}) {
			t.Errorf("flagged ports = %v, want [2222 2200]", got)
		}
		sshdWith(t, "", true)
		if got, assumed := bootstrapSSHPorts(t.Context(), false, 0); !slices.Equal(got, []uint16{22, 2200}) || !assumed {
			t.Errorf("unreadable ports = %v, assumed %v; want [22 2200], true", got, assumed)
		}
	})

	t.Run("unreadable sshd assumes 22 and warns", func(t *testing.T) {
		in, gws := cloudLink()
		seedWith(t, in, gws, nil)
		sshdWith(t, "", true)
		dir := t.TempDir()
		out, err := runInitRaw(t, dir, "--wan", "eth0")
		if err != nil {
			t.Fatalf("init: %v\n%s", err, out)
		}
		if got := mustLoad(t, dir).System.Management.SSHPort; got != 22 {
			t.Errorf("sshPort = %d, want 22", got)
		}
		if want := "could not read sshd's ports; assuming 22 (use --ssh-port to set it)"; !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	})
}

func TestInitRefusesWhileAnApplyIsPending(t *testing.T) {
	in, gws := cloudLink()
	seedWith(t, in, gws, nil)
	dir := t.TempDir()
	st := store.New(dir)
	committed := model.Starter(model.StarterOptions{Hostname: "committed", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	if _, err := st.Save(committed, "table inet ostiole {}\n", store.Author{}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"active", `{"id":"p1","pid":1,"boot":"now","config":"c1"}`},
		{"dead-owner", `{"id":"p2","pid":999999,"boot":"old","config":"c2"}`},
		{"unsettled-committed", `{"id":"p3","pid":999999,"boot":"old","config":"c3","confirmed":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := st.WriteState(store.PendingFile, []byte(tc.raw)); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.RemoveState(store.PendingFile) })
			_, err := runInit(t, dir, "--wan", "eth0", "--force")
			if err == nil || !strings.Contains(err.Error(), "pending") || !strings.Contains(err.Error(), "daemon") {
				t.Fatalf("init --force with %s pending = %v, want refusal naming pending and daemon", tc.name, err)
			}
			if got := savedConfig(st); got == nil || got.System.Hostname != "committed" {
				t.Errorf("the store changed under a pending apply: %v", got)
			}
		})
	}
}

func TestInitForceMarksTheStoreUnapplied(t *testing.T) {
	in, gws := cloudLink()
	seedWith(t, in, gws, nil)
	dir := t.TempDir()
	st := store.New(dir)
	committed := model.Starter(model.StarterOptions{Hostname: "committed", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	if _, err := st.Save(committed, "table inet ostiole {}\n", store.Author{}); err != nil {
		t.Fatal(err)
	}
	if got := savedConfig(st); got == nil || got.System.Hostname != "committed" {
		t.Fatalf("savedConfig before init --force = %v, want committed", got)
	}
	out, err := runInit(t, dir, "--wan", "eth0", "--force")
	if err != nil {
		t.Fatalf("init --force: %v\n%s", err, out)
	}
	if !strings.Contains(out, "running firewall is unchanged") || !strings.Contains(out, "reboot will load the new ruleset") {
		t.Errorf("init --force output lacks unapplied/reboot line:\n%s", out)
	}
	a, err := st.Applied()
	if err != nil || a == nil || !a.Unapplied || a.Outside {
		t.Fatalf("Applied after init --force = %+v, %v; want Unapplied=true", a, err)
	}
	if got := savedConfig(st); got != nil {
		t.Errorf("savedConfig after init --force = %+v, want nil", got)
	}

	// With a verified confirmed copy, init --force tells the admin a reboot keeps the confirmed configuration.
	dirCopy := t.TempDir()
	stCopy := store.New(dirCopy)
	if _, err := stCopy.Save(committed, "table inet ostiole {}\n", store.Author{}); err != nil {
		t.Fatal(err)
	}
	if err := stCopy.RefreshConfirmed(); err != nil {
		t.Fatal(err)
	}
	outCopy, err := runInit(t, dirCopy, "--wan", "eth0", "--force")
	if err != nil {
		t.Fatalf("init --force with copy: %v\n%s", err, outCopy)
	}
	if !strings.Contains(outCopy, "running configuration is unchanged") || !strings.Contains(outCopy, "reboot keeps the last confirmed configuration") {
		t.Errorf("init --force with copy output lacks confirmed-reboot line:\n%s", outCopy)
	}
}

// lanWith has init read this LAN shape instead of the router's.
func lanWith(t *testing.T, seed *model.LANSeed, err error) {
	t.Helper()
	old := lanSeed
	lanSeed = func(string) (*model.LANSeed, error) { return seed, err }
	t.Cleanup(func() { lanSeed = old })
}

func TestInitKeepsAVirtualLANAndWAN(t *testing.T) {
	none := func(in model.Interface) model.Interface {
		in.Enabled, in.IPv4, in.IPv6 = true, model.IPv4{Mode: model.AddrNone}, model.IPv6{Mode: model.AddrNone}
		return in
	}
	br0 := none(model.Interface{Name: "br0", Bridge: &model.Bridge{Members: []string{"eth1", "eth2"}}})
	lanWith(t, &model.LANSeed{Interface: br0}, nil)
	wanWith(t, &model.WANSeed{Interface: none(model.Interface{Name: "br0.10", VLAN: &model.VLAN{Parent: "br0", ID: 10}}),
		Supporting: []model.Interface{br0}}, nil)
	dir := t.TempDir()
	out, err := runInit(t, dir, "--lan", "br0", "--lan-address", "192.168.1.1/24", "--wan", "br0.10")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	for _, want := range []string{"br0 stays a bridge of eth1, eth2\n", "br0.10 stays VLAN 10 on br0\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("init did not say %q:\n%s", want, out)
		}
	}
	cfg := mustLoad(t, dir)
	if len(cfg.Interfaces) != 2 || cfg.Interfaces[0].Bridge == nil || cfg.Interfaces[1].VLAN == nil {
		t.Errorf("interfaces = %+v", cfg.Interfaces)
	}
}

func TestInitRefusesALANShapeItCannotKeep(t *testing.T) {
	lanWith(t, nil, errors.New("br0 has VLAN filtering on"))
	out, err := runInit(t, t.TempDir(), "--lan", "br0", "--lan-address", "192.168.1.1/24")
	if err == nil || !strings.Contains(err.Error(), "VLAN filtering") {
		t.Fatalf("init = %v, want the seed's refusal\n%s", err, out)
	}
}

func TestInitWithOneInterfaceKeepsTheLinksUnderIt(t *testing.T) {
	in, gws := cloudLink()
	in.Name, in.VLAN = "bond0.10", &model.VLAN{Parent: "bond0", ID: 10}
	gws[0].Interface, gws[0].Name = "bond0.10", "gw_bond0_10_v4"
	seedWith(t, in, gws, nil)
	old := singleSeed
	singleSeed = func(name string) (server.SingleSeed, error) {
		seed, err := old(name)
		seed.Supporting = []model.Interface{{Name: "bond0", Enabled: true, IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone},
			Bond: &model.Bond{Members: []string{"eth0"}, Mode: model.BondActiveBackup}}}
		return seed, err
	}
	t.Cleanup(func() { singleSeed = old })
	dir := t.TempDir()
	out, err := runInit(t, dir, "--wan", "bond0.10")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if !strings.Contains(out, "bond0.10 stays VLAN 10 on bond0\n") {
		t.Errorf("init did not say what the link stays:\n%s", out)
	}
	if cfg := mustLoad(t, dir); len(cfg.Interfaces) != 2 || cfg.Interfaces[1].Name != "bond0" || cfg.Interfaces[1].Bond == nil {
		t.Errorf("interfaces = %+v, want bond0 under bond0.10", cfg.Interfaces)
	}
}

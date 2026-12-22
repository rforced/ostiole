package install

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/network"
	"ostiole/internal/store"
	"ostiole/internal/sysupdate"
)

type fakeSystemctl struct {
	calls   [][]string
	enabled map[string]string
	active  map[string]string
	fail    map[string]error
}

// fakeRoutes stands in for the kernel's routing table, which a unit test
// on a workstation has no business reading.
type fakeRoutes struct{ swept bool }

func (f *fakeRoutes) Defaults() ([]network.DefaultRoute, error) { return nil, nil }

func (f *fakeRoutes) SweepStale(context.Context, []network.DefaultRoute, time.Duration) ([]network.DefaultRoute, error) {
	f.swept = true
	return nil, nil
}

func (f *fakeSystemctl) Run(_ context.Context, args ...string) (string, error) {
	f.calls = append(f.calls, args)
	if err := f.fail[strings.Join(args, " ")]; err != nil {
		return "failed", err
	}
	// Both take many units, as systemd does: list-unit-files leaves out a
	// unit with no file, and is-active answers a line for every unit.
	if len(args) > 3 && args[0] == "list-unit-files" {
		var lines []string
		for _, u := range args[3:] {
			if v, ok := f.enabled[u]; ok {
				lines = append(lines, u+" "+v+" enabled")
			}
		}
		if len(lines) == 0 {
			return "", errors.New("exit status 1")
		}
		return strings.Join(lines, "\n"), nil
	}
	if len(args) > 2 && args[0] == "is-active" {
		var lines []string
		for _, u := range args[1:] {
			lines = append(lines, cmp.Or(f.active[u], "inactive"))
		}
		return strings.Join(lines, "\n"), nil
	}
	if len(args) == 2 {
		switch args[0] {
		case "cat":
			switch f.enabled[args[1]] {
			case "":
				return "No files found for " + args[1], os.ErrNotExist
			case "masked":
				return "# Unit " + args[1] + " is masked.", nil
			}
			return "[Unit]", nil
		case "is-enabled":
			v, ok := f.enabled[args[1]]
			if !ok {
				return "not-found", os.ErrNotExist
			}
			return v, nil
		case "is-active":
			return cmp.Or(f.active[args[1]], "inactive"), nil
		}
	}
	return "", nil
}

func (f *fakeSystemctl) has(args ...string) bool {
	for _, c := range f.calls {
		if strings.Join(c, " ") == strings.Join(args, " ") {
			return true
		}
	}
	return false
}

func tempLayout(t *testing.T) Layout {
	t.Helper()
	root := t.TempDir()
	return Layout{BinDir: filepath.Join(root, "bin"), UnitDir: filepath.Join(root, "units"), ConfigDir: filepath.Join(root, "etc"),
		BackupDir: filepath.Join(root, "backups"), LogDir: filepath.Join(root, "log"),
		NetworkdConfDir: filepath.Join(root, "networkd.conf.d")}
}

func TestInstallAndUninstall(t *testing.T) {
	t.Parallel()
	lay := tempLayout(t)
	src := filepath.Join(t.TempDir(), "ostiole-src")
	if err := os.WriteFile(src, []byte("#!/bin/sh\necho fake\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	sc := &fakeSystemctl{
		enabled: map[string]string{"firewalld.service": "enabled", "NetworkManager.service": "enabled", "ufw.service": "masked",
			resolvedUnit: "disabled", "systemd-timesyncd.service": "disabled", "chronyd.service": "disabled"},
		active: map[string]string{"firewalld.service": "active", "NetworkManager.service": "active", "ufw.service": "inactive"},
	}
	log := slog.New(slog.DiscardHandler)

	run := &fakeRunner{}
	sysctlFile := filepath.Join(t.TempDir(), "99-ostiole.conf")
	btFile := filepath.Join(t.TempDir(), "ostiole-bluetooth.conf")
	protoFile := filepath.Join(t.TempDir(), "modprobe.d", "ostiole-protocols.conf")
	coreFile := filepath.Join(t.TempDir(), "coredump.conf.d", "ostiole.conf")
	rep, err := Install(context.Background(), sc, lay,
		Options{Source: src, Listen: ":8443", Run: run, SysctlFile: sysctlFile, BluetoothFile: btFile,
			ProtocolsFile: protoFile, CoredumpFile: coreFile}, log)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(sysctlFile); err != nil || !strings.Contains(string(raw), "ip_forward = 1") {
		t.Errorf("sysctl file = %q, %v", raw, err)
	}
	// A router has no use for Bluetooth, wireless or not.
	if raw, err := os.ReadFile(btFile); err != nil || !strings.Contains(string(raw), "install bluetooth /bin/false") {
		t.Errorf("bluetooth file = %q, %v", raw, err)
	}
	if rep.Bluetooth != btFile || !run.ran("modprobe", "-r") {
		t.Errorf("Bluetooth = %q, ran %v", rep.Bluetooth, run.calls)
	}
	// Nor for the socket families nobody routes, or for keeping a crashed
	// program's memory.
	if raw, err := os.ReadFile(protoFile); err != nil || !strings.Contains(string(raw), "install sctp /bin/false") {
		t.Errorf("protocols file = %q, %v", raw, err)
	}
	if raw, err := os.ReadFile(coreFile); err != nil || !strings.Contains(string(raw), "Storage=none") {
		t.Errorf("core dump file = %q, %v", raw, err)
	}
	// An install takes the clock to UTC along with everything else it
	// takes over, and runs nothing else on the router.
	if rep.Timezone != "UTC" {
		t.Errorf("Timezone = %q, want UTC", rep.Timezone)
	}
	if !run.ran("timedatectl", "--no-ask-password", "set-timezone", "UTC") {
		t.Errorf("commands run = %v", run.calls)
	}
	// networkd would drop policy routing's rules on every reconfigure.
	if raw, err := os.ReadFile(filepath.Join(lay.NetworkdConfDir, NetworkdConfFile)); err != nil ||
		!strings.Contains(string(raw), "ManageForeignRoutingPolicyRules=no") {
		t.Errorf("networkd drop-in = %q, %v", raw, err)
	}
	if info, err := os.Stat(lay.Binary()); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("binary = %v, %v", info, err)
	}
	if info, err := os.Stat(lay.ConfigDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("config dir = %v, %v", info, err)
	}
	if info, err := os.Stat(lay.BackupDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("backup dir = %v, %v", info, err)
	}
	for _, u := range []string{FirewallUnit, DaemonUnit} {
		raw, err := os.ReadFile(filepath.Join(lay.UnitDir, u))
		if err != nil {
			t.Fatalf("%s missing: %v", u, err)
		}
		if !strings.Contains(string(raw), lay.Binary()) || !strings.Contains(string(raw), lay.ConfigDir) {
			t.Errorf("%s does not reference layout:\n%s", u, raw)
		}
	}
	daemon, _ := os.ReadFile(filepath.Join(lay.UnitDir, DaemonUnit))
	if !strings.Contains(string(daemon), "--network-backend auto") || !strings.Contains(string(daemon), "--listen :8443") {
		t.Errorf("daemon unit flags wrong:\n%s", daemon)
	}
	if !sc.has("daemon-reload") || !sc.has("enable", FirewallUnit) || !sc.has("enable", "--now", DaemonUnit) {
		t.Errorf("systemctl calls = %v", sc.calls)
	}
	comp, err := Competitors(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	conflicting := 0
	for _, c := range comp {
		if c.Conflicts() {
			conflicting++
		}
	}
	if len(comp) != 3 || conflicting != 2 {
		t.Errorf("competitors = %+v, want 3 with 2 conflicting (firewalld, NetworkManager)", comp)
	}

	// Re-install from the installed path is a no-op copy.
	if _, err := Install(context.Background(), sc, lay, Options{Source: lay.Binary(), Run: &fakeRunner{}, SysctlFile: "-", Timezone: "-", BluetoothFile: "-",
		ProtocolsFile: "-", CoredumpFile: "-"}, log); err != nil {
		t.Fatal(err)
	}

	// systemd makes the log directory, and the daemon writes it.
	if err := os.MkdirAll(filepath.Join(lay.LogDir, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	lay.Leftovers.Resolv = filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(lay.Leftovers.Resolv, []byte("nameserver 127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(context.Background(), sc, &fakeRunner{}, lay, UninstallOptions{Purge: true}, log); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(lay.UnitDir, DaemonUnit), filepath.Join(lay.UnitDir, FirewallUnit), lay.Binary(), lay.ConfigDir, lay.LogDir,
		filepath.Join(lay.NetworkdConfDir, NetworkdConfFile)} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s still exists after purge", p)
		}
	}
	// The backups are what a rebuilt router is restored from.
	if _, err := os.Stat(lay.BackupDir); err != nil {
		t.Errorf("purge removed the backups: %v", err)
	}
	if !sc.has("disable", "--now", DaemonUnit) {
		t.Errorf("daemon not disabled: %v", sc.calls)
	}
	// A purged box still resolves names and keeps time: systemd-resolved
	// behind resolv.conf, and timesyncd ahead of chrony.
	if !sc.has("enable", "--now", resolvedUnit) || !sc.has("enable", "--now", "systemd-timesyncd.service") ||
		sc.has("enable", "--now", "chronyd.service") {
		t.Errorf("systemctl calls = %v", sc.calls)
	}
	if target, err := os.Readlink(lay.Leftovers.Resolv); err != nil || target != "../run/systemd/resolve/stub-resolv.conf" {
		t.Errorf("resolv.conf links to %q, %v", target, err)
	}
}

// The registry sits at a literal path whatever the configuration directory
// is, and a purge takes it with its directory unless something else lives
// there. A router with no registry is no error.
func TestPurgeRemovesTheRegistryOutsideTheConfigDir(t *testing.T) {
	t.Parallel()
	purge := func(t *testing.T, lay Layout) {
		t.Helper()
		lay.Leftovers = Leftovers{}
		sc := &fakeSystemctl{}
		if err := Uninstall(context.Background(), sc, &fakeRunner{}, lay, UninstallOptions{Purge: true}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
	}
	write := func(t *testing.T, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("elrepo\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gone := func(t *testing.T, paths ...string) {
		t.Helper()
		for _, p := range paths {
			if _, err := os.Lstat(p); err == nil {
				t.Errorf("%s is still there", p)
			}
		}
	}

	t.Run("a configuration directory of its own", func(t *testing.T) {
		t.Parallel()
		lay := tempLayout(t)
		lay.Registry = filepath.Join(t.TempDir(), "etc-ostiole", "added-repos")
		write(t, lay.Registry)
		purge(t, lay)
		gone(t, lay.Registry, filepath.Dir(lay.Registry), lay.ConfigDir)
	})
	t.Run("the registry inside the configuration directory", func(t *testing.T) {
		t.Parallel()
		lay := tempLayout(t)
		lay.Registry = filepath.Join(lay.ConfigDir, "added-repos")
		write(t, lay.Registry)
		purge(t, lay)
		gone(t, lay.Registry, lay.ConfigDir)
	})
	t.Run("a directory with something else in it stays", func(t *testing.T) {
		t.Parallel()
		lay := tempLayout(t)
		lay.Registry = filepath.Join(t.TempDir(), "etc-ostiole", "added-repos")
		other := filepath.Join(filepath.Dir(lay.Registry), "other")
		write(t, lay.Registry)
		write(t, other)
		purge(t, lay)
		gone(t, lay.Registry)
		if _, err := os.Stat(other); err != nil {
			t.Errorf("a file that is not the registry went: %v", err)
		}
	})
	t.Run("no registry", func(t *testing.T) {
		t.Parallel()
		lay := tempLayout(t)
		lay.Registry = filepath.Join(t.TempDir(), "etc-ostiole", "added-repos")
		purge(t, lay)
	})
	t.Run("a layout that names none leaves it alone", func(t *testing.T) {
		t.Parallel()
		lay := tempLayout(t)
		kept := filepath.Join(t.TempDir(), "added-repos")
		write(t, kept)
		purge(t, lay)
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("the registry went: %v", err)
		}
	})
}

// A purge leaves the packages, and the deb of Tailscale enables its own unit
// when it installs, so a purge that lifted the mask would let the next boot
// run a stock tailscaled. The mask stays while the unit file is on the host,
// and only a mask that is there: a unit nobody masked is not said to stay.
func TestPurgeKeepsAPackagesUnitMasked(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		stock string // the unit file that is on the host, "" for none
		link  string // what the unit's name in the unit directory links to, "" for no link
		kept  bool
	}{
		{"a unit file in the first place", "usr-lib", "/dev/null", true},
		{"a unit file in the second place", "lib", "/dev/null", true},
		{"no unit file", "", "/dev/null", false},
		{"a unit file and nobody masked it", "usr-lib", "", false},
		{"a unit file and a link that is no mask", "usr-lib", "/usr/lib/systemd/system/alias.service", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lay := tempLayout(t)
			host := t.TempDir()
			places := map[string]string{"usr-lib": filepath.Join(host, "usr-lib", "quokkad.service"), "lib": filepath.Join(host, "lib", "quokkad.service")}
			if place := places[tc.stock]; place != "" {
				if err := os.MkdirAll(filepath.Dir(place), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(place, []byte("[Unit]\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.link != "" {
				if err := os.MkdirAll(lay.UnitDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(tc.link, filepath.Join(lay.UnitDir, "quokkad.service")); err != nil {
					t.Fatal(err)
				}
			}
			lay.Leftovers = Leftovers{
				Unmask:     []string{"quokkad.service", "numbat.service"},
				StockUnits: map[string][]string{"quokkad.service": {places["usr-lib"], places["lib"]}},
			}
			sc := &fakeSystemctl{}
			var logged strings.Builder
			opts := UninstallOptions{Purge: true}
			if err := Uninstall(context.Background(), sc, &fakeRunner{}, lay, opts, slog.New(slog.NewTextHandler(&logged, nil))); err != nil {
				t.Fatal(err)
			}
			if !sc.has("unmask", "numbat.service") {
				t.Errorf("a unit with no package was not unmasked: %v", sc.calls)
			}
			if got := sc.has("unmask", "quokkad.service"); got == tc.kept {
				t.Errorf("unmasked = %v with the unit kept = %v: %v", got, tc.kept, sc.calls)
			}
			var want []string
			if tc.kept {
				want = []string{"quokkad.service"}
			}
			if got := lay.Leftovers.StaysMasked(lay.UnitDir); !slices.Equal(got, want) {
				t.Errorf("StaysMasked() = %v, want %v", got, want)
			}
			if got := strings.Contains(logged.String(), "stay masked"); got != tc.kept {
				t.Errorf("the log says they stay masked: %v, want %v:\n%s", got, tc.kept, logged.String())
			}
			// The line that lists what was unmasked leaves out the unit that stays.
			if unmasked := strings.Contains(logged.String(), `units="quokkad.service numbat.service"`); unmasked == tc.kept {
				t.Errorf("the log lists quokkad.service as unmasked: %v\n%s", unmasked, logged.String())
			}
		})
	}
}

func TestDefaultLayoutNamesTheRegistryTheScriptWrites(t *testing.T) {
	t.Parallel()
	if got := DefaultLayout().Registry; got != sysupdate.AddedReposFile {
		t.Errorf("Registry = %q, the updater reads %q", got, sysupdate.AddedReposFile)
	}
}

func TestUninstallLeftovers(t *testing.T) {
	t.Parallel()
	for _, purge := range []bool{false, true} {
		lay := tempLayout(t)
		host := t.TempDir()
		at := func(p ...string) string { return filepath.Join(append([]string{host}, p...)...) }
		cfg := func(name string) string { return filepath.Join(lay.ConfigDir, name) }
		lay.Leftovers = Leftovers{
			Units:    []string{"ostiole-quokka.service", "ostiole-wombat@.service"},
			Files:    []string{at("quokka.d", "ostiole.*"), at("sysctl.d", "99-ostiole.conf")},
			Unmask:   []string{"quokka.service", "numbat-timesyncd.service"},
			Resolv:   at("resolv.conf"),
			State:    []string{at("lib", "ostiole-wombat"), at("lib", "quokka", "ostiole.leases")},
			Binaries: []string{"ostiole-wombat"},
			User:     "ostiole-wombat",
		}
		// The script keeps it at a literal path, apart from the configuration directory.
		lay.Registry = at("etc-ostiole", "added-repos")
		resolv := "nameserver 127.0.0.1\nnameserver ::1\n"
		if err := os.WriteFile(at("resolv.conf"), []byte(resolv), 0o600); err != nil {
			t.Fatal(err)
		}
		files := []string{at("quokka.d", "ostiole.conf"), at("quokka.d", "ostiole.hosts"), at("sysctl.d", "99-ostiole.conf"),
			filepath.Join(lay.NetworkdConfDir, NetworkdConfFile)}
		state := []string{at("lib", "ostiole-wombat", "certificates", "site.example.crt"), at("lib", "quokka", "ostiole.leases"),
			filepath.Join(lay.BinDir, "ostiole-wombat"), cfg("ruleset.nft"), cfg("audit.jsonl")}
		var units []string
		for _, u := range []string{"ostiole-quokka.service", "ostiole-wombat@.service", "ostiole-quokka.service.d/10-level.conf",
			"ostiole-wombat@.service.d/10-level.conf", "multi-user.target.wants/ostiole-quokka.service",
			"multi-user.target.wants/ostiole-wombat@radio0.service"} {
			units = append(units, filepath.Join(lay.UnitDir, u))
		}
		daemon := []string{lay.Binary(), cfg("config.json"), cfg("sessions.json"), cfg("setup-code.json"), filepath.Join(lay.UnitDir, DaemonUnit),
			filepath.Join(lay.UnitDir, DaemonUnit+".d", "10-level.conf"), filepath.Join(lay.UnitDir, "multi-user.target.wants", DaemonUnit)}
		firewall := filepath.Join(lay.UnitDir, FirewallUnit)
		nft := at("sbin", "nft")
		kept := []string{at("quokka.d", "distro.conf"), at("lib", "quokka", "distro.leases"),
			filepath.Join(lay.BinDir, "other-tool"), filepath.Join(lay.UnitDir, "multi-user.target.wants", "other.service")}
		// Each file holds its own path, so a renamed one shows where it came from.
		for _, p := range slices.Concat(files, state, units, daemon, kept, []string{firewall, nft, cfg("users.json"), cfg("users.json.bak"), lay.Registry}) {
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(p+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		// Debian names chrony's unit chrony.service, with chronyd.service an alias.
		sc := &fakeSystemctl{enabled: map[string]string{"chronyd.service": "alias", "chrony.service": "disabled"}}
		run := &fakeRunner{}
		var logged strings.Builder
		opts := UninstallOptions{Purge: purge, Nft: nft}
		if err := Uninstall(context.Background(), sc, run, lay, opts, slog.New(slog.NewTextHandler(&logged, nil))); err != nil {
			t.Fatal(err)
		}
		if warned := strings.Contains(logged.String(), "resolv.conf points at the removed dnsmasq"); warned != purge {
			t.Errorf("purge=%v: resolv.conf warning is %v in %q", purge, warned, logged.String())
		}
		gone := slices.Concat(daemon, []string{filepath.Join(lay.UnitDir, DaemonUnit+".d")})
		if purge {
			gone = slices.Concat(gone, files, units, state, []string{firewall, lay.ConfigDir, at("lib", "ostiole-wombat"),
				filepath.Join(lay.UnitDir, "ostiole-quokka.service.d"), lay.Registry, filepath.Dir(lay.Registry)})
		} else {
			kept = slices.Concat(kept, files, units, state, []string{firewall, lay.Registry})
		}
		for _, p := range gone {
			if _, err := os.Lstat(p); err == nil {
				t.Errorf("purge=%v: %s is still there", purge, p)
			}
		}
		for _, p := range kept {
			if _, err := os.Stat(p); err != nil {
				t.Errorf("purge=%v: %s went: %v", purge, p, err)
			}
		}
		if !purge {
			// The daemon goes and nothing else stops or comes back.
			if want := [][]string{{"disable", "--now", DaemonUnit}, {"daemon-reload"}}; !slices.EqualFunc(sc.calls, want, slices.Equal) {
				t.Errorf("systemctl calls = %q, want %q", sc.calls, want)
			}
			if len(run.calls) > 0 {
				t.Errorf("commands run = %v", run.calls)
			}
			if raw, _ := os.ReadFile(firewall); string(raw) != FirewallUnitUnmanaged(nft, lay.ConfigDir) ||
				!strings.Contains(string(raw), "\nExecStart="+nft+" -f "+cfg("ruleset.nft")+"\n") {
				t.Errorf("firewall unit:\n%s", raw)
			}
			// An older .bak gives way, and a file that is not there leaves none.
			for bak, was := range map[string]string{"config.json.bak": cfg("config.json"), "users.json.bak": cfg("users.json")} {
				if raw, err := os.ReadFile(cfg(bak)); err != nil || string(raw) != was+"\n" {
					t.Errorf("%s = %q, %v, want the bytes of %s", bak, raw, err, was)
				}
			}
			if _, err := os.Stat(cfg("tokens.json.bak")); err == nil {
				t.Error("a missing tokens.json left a .bak")
			}
			if raw, _ := os.ReadFile(at("resolv.conf")); string(raw) != resolv {
				t.Errorf("resolv.conf = %q", raw)
			}
			continue
		}
		for _, want := range [][]string{{"disable", "--now", DaemonUnit}, {"disable", "--now", "ostiole-quokka.service"},
			{"disable", "ostiole-wombat@.service"}, {"stop", "ostiole-wombat@*.service"},
			{"disable", "--now", FirewallUnit}, {"daemon-reload"}, {"unmask", "quokka.service"}, {"unmask", "numbat-timesyncd.service"},
			{"enable", "--now", "chrony.service"}} {
			if !sc.has(want...) {
				t.Errorf("no systemctl %v in %v", want, sc.calls)
			}
		}
		if sc.has("enable", "--now", "chronyd.service") || sc.has("enable", "--now", resolvedUnit) {
			t.Errorf("started a unit the host has no file for: %v", sc.calls)
		}
		reload := slices.IndexFunc(sc.calls, func(c []string) bool { return c[0] == "daemon-reload" })
		unmask := slices.IndexFunc(sc.calls, func(c []string) bool { return c[0] == "unmask" })
		if unmask < reload {
			t.Errorf("unmasked before the units were gone: %v", sc.calls)
		}
		// A masked unit lists a file even on a host that has none.
		unmasked := slices.IndexFunc(sc.calls, func(c []string) bool { return slices.Equal(c, []string{"unmask", "numbat-timesyncd.service"}) })
		looked := slices.IndexFunc(sc.calls, func(c []string) bool { return c[0] == "list-unit-files" })
		if looked < unmasked {
			t.Errorf("looked for a resolver and a clock before the unmask: %v", sc.calls)
		}
		daemonCall := slices.IndexFunc(sc.calls, func(c []string) bool { return slices.Contains(c, DaemonUnit) })
		service := slices.IndexFunc(sc.calls, func(c []string) bool { return slices.Contains(c, "ostiole-quokka.service") })
		if daemonCall < 0 || service < daemonCall {
			t.Errorf("the daemon is not stopped first: %v", sc.calls)
		}
		if !run.ran("userdel", "ostiole-wombat") {
			t.Errorf("commands run = %v", run.calls)
		}
	}
}

// Once the daemon is gone the firewall unit loads the saved ruleset with
// nft, in the same place in the boot, and needs no Ostiole binary.
func TestFirewallUnitUnmanaged(t *testing.T) {
	t.Parallel()
	lay := DefaultLayout()
	managed := Units(lay, Options{Listen: ":443"})[FirewallUnit]
	u := FirewallUnitUnmanaged("/usr/sbin/nft", lay.ConfigDir)
	for _, want := range []string{"\nType=oneshot\n", "\nRemainAfterExit=yes\n",
		"\nExecStart=/usr/sbin/nft -f /etc/ostiole/ruleset.nft\n", "\nExecReload=/usr/sbin/nft -f /etc/ostiole/ruleset.nft\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", strings.TrimSpace(want), u)
		}
	}
	if strings.Contains(u, lay.Binary()) {
		t.Errorf("unit still runs the binary:\n%s", u)
	}
	unit := func(s string) string { head, _, _ := strings.Cut(s, "[Service]"); return head }
	wanted := func(s string) string { _, foot, _ := strings.Cut(s, "[Install]"); return foot }
	if unit(u) != unit(managed) || wanted(u) != wanted(managed) {
		t.Errorf("[Unit] or [Install] differs from the managed unit:\n%s\nmanaged:\n%s", u, managed)
	}
	if got := nftPath("ostiole-no-such-nft"); got != "/usr/sbin/nft" {
		t.Errorf("nftPath of a missing name = %q", got)
	}
	exe := filepath.Join(t.TempDir(), "nft")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := nftPath(exe); got != exe {
		t.Errorf("nftPath(%q) = %q", exe, got)
	}
}

func TestDefaultLeftovers(t *testing.T) {
	t.Parallel()
	left := DefaultLayout().Leftovers
	for _, f := range []string{"/etc/sysctl.d/99-ostiole.conf", BluetoothConfFile, ProtocolsConfFile, CoredumpConfFile,
		"/etc/sysusers.d/ostiole-proxy.conf"} {
		if !slices.Contains(left.Files, f) {
			t.Errorf("Files lacks %s: %v", f, left.Files)
		}
	}
	for _, u := range []string{"ostiole-hostapd@.service", "ostiole-pppoe@.service", "ostiole-tailscaled.service", "ostiole-proxy.service"} {
		if !slices.Contains(left.Units, u) {
			t.Errorf("Units lacks %s: %v", u, left.Units)
		}
	}
	for _, s := range []string{"/var/lib/ostiole-proxy", "/var/lib/tailscale"} {
		if slices.Contains(left.Files, s) || !slices.Contains(left.State, s) {
			t.Errorf("%s is not state alone: files %v, state %v", s, left.Files, left.State)
		}
	}
	for _, u := range []string{"systemd-resolved.service", "chronyd.service", "systemd-timesyncd.service", "bluetooth.service",
		"apt-daily.timer", "dnf-makecache.timer", "smartd.service", "smartmontools.service"} {
		if !slices.Contains(left.Unmask, u) {
			t.Errorf("Unmask lacks %s: %v", u, left.Unmask)
		}
	}
	if left.Resolv != "/etc/resolv.conf" {
		t.Errorf("Resolv = %q", left.Resolv)
	}
	for unit, files := range left.StockUnits {
		if !slices.Contains(left.Unmask, unit) {
			t.Errorf("StockUnits names %s, which Unmask lacks", unit)
		}
		if len(files) == 0 {
			t.Errorf("StockUnits has no file for %s", unit)
		}
	}
	// What stock tailscaled would do at boot is why this one stays masked.
	if got, want := left.StockUnits["tailscaled.service"], []string{"/usr/lib/systemd/system/tailscaled.service", "/lib/systemd/system/tailscaled.service"}; !slices.Equal(got, want) {
		t.Errorf("StockUnits[tailscaled.service] = %v, want %v", got, want)
	}
}

func TestScriptMaskOnly(t *testing.T) {
	t.Parallel()
	units := ScriptMaskOnly()
	if len(units) < 3 || !slices.Contains(units, "apt-daily.timer") || !slices.Contains(units, "smartd.service") {
		t.Errorf("ScriptMaskOnly() = %v", units)
	}
	if len(slices.Compact(slices.Sorted(slices.Values(units)))) != len(units) {
		t.Errorf("repeats in %v", units)
	}
}

func TestLoopbackOnly(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{
		"nameserver 127.0.0.1\nnameserver ::1\n":     true,
		"# by Ostiole\nnameserver 127.0.0.53\n":      true,
		"nameserver 127.0.0.1\nnameserver 9.9.9.9\n": false,
		"search lan.example\n":                       false,
		"nameserver fe80::1%eth0\n":                  false,
		"":                                           false,
	} {
		if got := loopbackOnly(in); got != want {
			t.Errorf("loopbackOnly(%q) = %v", in, got)
		}
	}
}

func TestUnits(t *testing.T) {
	t.Parallel()
	units := Units(DefaultLayout(), Options{Listen: ":443"})
	d := units[DaemonUnit]
	// The firewall unit must not wait for sysinit.target: cloud-init's
	// network stage runs before sysinit and waits for networkd, which
	// waits for network-pre.target, which waits for this unit.
	for _, want := range []string{"DefaultDependencies=no", "Before=network-pre.target shutdown.target", "RequiresMountsFor=/etc/ostiole"} {
		if !strings.Contains(units[FirewallUnit], want) {
			t.Errorf("firewall unit lacks %q:\n%s", want, units[FirewallUnit])
		}
	}
	if !strings.Contains(d, "--network-backend auto") || !strings.Contains(d, "ReadWritePaths=/etc/ostiole /etc/systemd/network /usr/local/bin -/etc/dnsmasq.d -/etc/unbound -/etc/resolv.conf -/etc/ppp -/etc/miniupnpd -/etc/chrony -/etc/ssh/sshd_config.d -/etc/cloud/cloud.cfg.d -/etc/systemd/journald.conf.d") {
		t.Errorf("daemon unit:\n%s", d)
	}
	// Backup crons write here, and nowhere else outside /etc.
	if !strings.Contains(d, " -/var/backups/ostiole\n") {
		t.Errorf("daemon unit does not open the backup directory:\n%s", d)
	}
	// systemd makes the log files' directory and opens it in the sandbox,
	// where a ReadWritePaths entry would bind only if it already existed.
	if !strings.Contains(d, "\nLogsDirectory=ostiole\nLogsDirectoryMode=0700\n") {
		t.Errorf("daemon unit has no log directory:\n%s", d)
	}
	// What the sandbox takes away, which systemd-analyze security scores.
	// Captures and Wake on LAN need raw frames, and nft, routes and nflog
	// need netlink; the filter is a deny list, so a call it misses fails.
	for _, want := range []string{
		"\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET\n",
		"\nRestrictNamespaces=yes\n", "\nMemoryDenyWriteExecute=yes\n", "\nProtectKernelLogs=yes\n", "\nProtectHostname=yes\n",
		"\nSystemCallFilter=~@obsolete @cpu-emulation @debug @swap @reboot @raw-io @mount\n", "\nSystemCallErrorNumber=EPERM\n",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("daemon unit lacks %q:\n%s", strings.TrimSpace(want), d)
		}
	}
	// sysctls, the kernel's time zone offset, the disks and the module
	// directory are the daemon's to reach.
	for _, never := range []string{"ProtectKernelTunables=", "ProtectClock=", "PrivateDevices=", "ProtectKernelModules="} {
		if strings.Contains(d, never) {
			t.Errorf("daemon unit has %s, which takes what the daemon needs:\n%s", never, d)
		}
	}
	f := units[FirewallUnit]
	// A missing ruleset must not skip the unit: `load` puts the fallback in.
	if !strings.Contains(f, "Before=network-pre.target") || strings.Contains(f, "ConditionPathExists") {
		t.Errorf("firewall unit:\n%s", f)
	}
}

func TestTakeover(t *testing.T) {
	t.Parallel()
	sc := &fakeSystemctl{}
	if err := Takeover(context.Background(), sc, []string{"firewalld", "ufw"}, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	// Masked and stopped first, in one call that goes through systemd
	// itself; the disable is the tidy-up that can fail on a unit with an
	// init script, and it comes after.
	want := [][]string{
		{"mask", "--now", "firewalld.service"}, {"disable", "firewalld.service"},
		{"mask", "--now", "ufw.service"}, {"disable", "ufw.service"},
	}
	for i, w := range want {
		if strings.Join(sc.calls[i], " ") != strings.Join(w, " ") {
			t.Fatalf("call %d = %v, want %v (all: %v)", i, sc.calls[i], w, sc.calls)
		}
	}
	// A socket or a timer is named with its suffix and taken as it is.
	sc = &fakeSystemctl{}
	if err := Takeover(context.Background(), sc, []string{"snapd.socket", "apt-daily.timer"}, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if !sc.has("mask", "--now", "snapd.socket") || !sc.has("mask", "--now", "apt-daily.timer") {
		t.Errorf("calls = %v", sc.calls)
	}
}

type fakeRunner struct {
	calls [][]string
	after func()
}

func (f *fakeRunner) ran(parts ...string) bool {
	for _, c := range f.calls {
		if len(c) >= len(parts) && strings.Join(c[:len(parts)], " ") == strings.Join(parts, " ") {
			return true
		}
	}
	return false
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if f.after != nil {
		f.after()
	}
	return nil, nil
}

func TestNetworkTakeover(t *testing.T) {
	t.Parallel()
	sc := &fakeSystemctl{}
	if err := NetworkTakeover(context.Background(), sc, []string{"NetworkManager", "NetworkManager-wait-online"}, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"mask", "--now", "NetworkManager.service"}, {"disable", "NetworkManager.service"},
		{"mask", "--now", "NetworkManager-wait-online.service"}, {"disable", "NetworkManager-wait-online.service"},
		{"enable", "--now", NetworkdSocket, NetworkdUnit},
	}
	for i, w := range want {
		if strings.Join(sc.calls[i], " ") != strings.Join(w, " ") {
			t.Fatalf("call %d = %v, want %v (all: %v)", i, sc.calls[i], w, sc.calls)
		}
	}
}

// The install script removes the old manager after the handover, so a
// revert that fires late has nothing to bring back and must not take
// networkd down with it.
func TestNetworkRevertKeepsNetworkdWhenTheOldManagerIsGone(t *testing.T) {
	t.Parallel()
	sc := &fakeSystemctl{}
	sweeper := &fakeRoutes{}
	err := NetworkRevert(context.Background(), sc, sweeper, []string{"NetworkManager"}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if sc.has("disable", "--now", NetworkdSocket, NetworkdUnit) || sweeper.swept {
		t.Errorf("networkd was stopped with nothing to replace it: %v", sc.calls)
	}
	if got := Restorable(context.Background(), sc, nil); len(got) != 0 {
		t.Errorf("Restorable(nil) = %v", got)
	}
}

func TestRestorableChecksMaskedUnitsOnDisk(t *testing.T) {
	saved := SystemUnitDirs
	t.Cleanup(func() { SystemUnitDirs = saved })

	t.Run("unmasked unit counts", func(t *testing.T) {
		SystemUnitDirs = []string{t.TempDir()}
		sc := &fakeSystemctl{enabled: map[string]string{"NetworkManager.service": "enabled"}}
		if got := Restorable(t.Context(), sc, []string{"NetworkManager"}); !slices.Equal(got, []string{"NetworkManager"}) {
			t.Errorf("Restorable = %v, want [NetworkManager]", got)
		}
	})

	t.Run("masked with a regular unit file in a vendor dir counts", func(t *testing.T) {
		vendorDir := t.TempDir()
		etcDir := t.TempDir()
		SystemUnitDirs = []string{vendorDir, etcDir}
		if err := os.WriteFile(filepath.Join(vendorDir, "NetworkManager.service"), []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/null", filepath.Join(etcDir, "NetworkManager.service")); err != nil {
			t.Fatal(err)
		}
		sc := &fakeSystemctl{enabled: map[string]string{"NetworkManager.service": "masked"}}
		if got := Restorable(t.Context(), sc, []string{"NetworkManager"}); !slices.Equal(got, []string{"NetworkManager"}) {
			t.Errorf("Restorable = %v, want [NetworkManager]", got)
		}
	})

	t.Run("masked with no unit file anywhere does not count", func(t *testing.T) {
		SystemUnitDirs = []string{t.TempDir(), t.TempDir()}
		sc := &fakeSystemctl{enabled: map[string]string{"NetworkManager.service": "masked"}}
		if got := Restorable(t.Context(), sc, []string{"NetworkManager"}); len(got) != 0 {
			t.Errorf("Restorable = %v, want empty", got)
		}
	})

	t.Run("masked with only a /dev/null link does not count", func(t *testing.T) {
		vendorDir := t.TempDir()
		etcDir := t.TempDir()
		SystemUnitDirs = []string{vendorDir, etcDir}
		if err := os.Symlink("/dev/null", filepath.Join(etcDir, "NetworkManager.service")); err != nil {
			t.Fatal(err)
		}
		sc := &fakeSystemctl{enabled: map[string]string{"NetworkManager.service": "masked"}}
		if got := Restorable(t.Context(), sc, []string{"NetworkManager"}); len(got) != 0 {
			t.Errorf("Restorable = %v, want empty", got)
		}
	})

	t.Run("cat failure does not count", func(t *testing.T) {
		vendorDir := t.TempDir()
		SystemUnitDirs = []string{vendorDir}
		if err := os.WriteFile(filepath.Join(vendorDir, "NetworkManager.service"), []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		sc := &fakeSystemctl{}
		if got := Restorable(t.Context(), sc, []string{"NetworkManager"}); len(got) != 0 {
			t.Errorf("Restorable = %v, want empty", got)
		}
	})
}

func TestNetworkRevertKeepsNetworkdWithoutAnAddressingManager(t *testing.T) {
	t.Parallel()
	sc := &fakeSystemctl{enabled: map[string]string{
		"cockpit.socket":                     "enabled",
		"NetworkManager-wait-online.service": "enabled",
	}}
	sweeper := &fakeRoutes{}
	var logged strings.Builder
	err := NetworkRevert(t.Context(), sc, sweeper, []string{"cockpit.socket", "NetworkManager-wait-online"},
		slog.New(slog.NewTextHandler(&logged, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if sc.has("disable", "--now", NetworkdSocket, NetworkdUnit) || sweeper.swept {
		t.Errorf("networkd was stopped with no addressing manager to restore: %v", sc.calls)
	}
	if !strings.Contains(logged.String(), "systemd-networkd stays in charge") {
		t.Errorf("log = %q, want warning that networkd stays in charge", logged.String())
	}
}

func tempCloudInitDropIn(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "cloud.cfg.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "99-ostiole-network.cfg")
	saved := CloudInitDropIn
	CloudInitDropIn = p
	t.Cleanup(func() { CloudInitDropIn = saved })
	return p
}

func TestNetworkRevertAndRecord(t *testing.T) {
	tempCloudInitDropIn(t)
	dir := t.TempDir()
	if rec, err := LoadTakeoverRecord(dir); err != nil || rec != nil {
		t.Fatalf("empty record = %v, %v", rec, err)
	}
	if err := SaveTakeoverRecord(dir, TakeoverRecord{Managers: []string{"NetworkManager", "NetworkManager-wait-online"}}); err != nil {
		t.Fatal(err)
	}
	rec, err := LoadTakeoverRecord(dir)
	if err != nil || rec == nil || len(rec.Managers) != 2 {
		t.Fatalf("record = %v, %v", rec, err)
	}
	sc := &fakeSystemctl{enabled: map[string]string{
		"NetworkManager.service": "enabled", "NetworkManager-wait-online.service": "enabled",
	}}
	sweeper := &fakeRoutes{}
	if err := NetworkRevert(context.Background(), sc, sweeper, rec.Managers, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if !sweeper.swept {
		t.Error("the revert never swept the routes networkd left behind")
	}
	want := [][]string{
		{"cat", "NetworkManager.service"}, {"cat", "NetworkManager-wait-online.service"},
		{"disable", "--now", NetworkdSocket, NetworkdUnit},
		{"unmask", "NetworkManager.service"}, {"enable", "--now", "NetworkManager.service"},
		{"unmask", "NetworkManager-wait-online.service"}, {"enable", "NetworkManager-wait-online.service"},
	}
	for i, w := range want {
		if strings.Join(sc.calls[i], " ") != strings.Join(w, " ") {
			t.Fatalf("call %d = %v, want %v", i, sc.calls[i], w)
		}
	}
	run := &fakeRunner{}
	if err := ScheduleNetworkRevert(context.Background(), run, "/usr/local/bin/ostiole", "/etc/ostiole", 3*time.Minute); err != nil {
		t.Fatal(err)
	}
	last := strings.Join(run.calls[len(run.calls)-1], " ")
	if !strings.Contains(last, "systemd-run") || !strings.Contains(last, "--on-active=180") || !strings.Contains(last, "AccuracySec=1s") || !strings.HasSuffix(last, "takeover --network --revert --in-unit") {
		t.Errorf("systemd-run call = %q", last)
	}
	if CancelNetworkRevert(context.Background(), &fakeRunner{}) {
		t.Error("cancel reported an armed timer on a fake that never arms one")
	}
}

func TestNetworkRevertRestartsNetworkdWhenRestoreFails(t *testing.T) {
	dropIn := tempCloudInitDropIn(t)
	if err := os.WriteFile(dropIn, []byte("seeded\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sc := &fakeSystemctl{
		enabled: map[string]string{
			"NetworkManager.service":             "enabled",
			"NetworkManager-wait-online.service": "enabled",
		},
		fail: map[string]error{
			"enable --now NetworkManager.service": errors.New("start failed"),
		},
	}
	sweeper := &fakeRoutes{}
	var logged strings.Builder
	err := NetworkRevert(t.Context(), sc, sweeper, []string{"NetworkManager", "NetworkManager-wait-online"},
		slog.New(slog.NewTextHandler(&logged, nil)))
	if err == nil || !strings.Contains(err.Error(), "enable --now NetworkManager.service") {
		t.Fatalf("err = %v, want the enable error", err)
	}
	want := [][]string{
		{"cat", "NetworkManager.service"},
		{"cat", "NetworkManager-wait-online.service"},
		{"disable", "--now", NetworkdSocket, NetworkdUnit},
		{"unmask", "NetworkManager.service"},
		{"enable", "--now", "NetworkManager.service"},
		{"unmask", "NetworkManager-wait-online.service"},
		{"enable", "NetworkManager-wait-online.service"},
		{"mask", "--now", "NetworkManager.service"},
		{"disable", "NetworkManager.service"},
		{"mask", "--now", "NetworkManager-wait-online.service"},
		{"disable", "NetworkManager-wait-online.service"},
		{"enable", "--now", NetworkdSocket, NetworkdUnit},
	}
	if !slices.EqualFunc(sc.calls, want, slices.Equal) {
		t.Errorf("calls = %v, want %v", sc.calls, want)
	}
	if raw, err := os.ReadFile(dropIn); err != nil || !strings.Contains(string(raw), "Written by ostiole") {
		t.Errorf("cloud-init drop-in was not put back: %q, %v", raw, err)
	}
	if sweeper.swept {
		t.Error("routes were swept even though networkd was restarted")
	}
	if !strings.Contains(logged.String(), "systemd-networkd enabled and started again") {
		t.Errorf("log = %q, want warning that networkd was restarted", logged.String())
	}
}

func TestNetworkRevertRestartsNetworkdEvenIfRemaskFails(t *testing.T) {
	tempCloudInitDropIn(t)
	sc := &fakeSystemctl{
		enabled: map[string]string{"NetworkManager.service": "enabled"},
		fail: map[string]error{
			"enable --now NetworkManager.service": errors.New("start failed"),
			"mask --now NetworkManager.service":   errors.New("mask failed"),
		},
	}
	sweeper := &fakeRoutes{}
	err := NetworkRevert(t.Context(), sc, sweeper, []string{"NetworkManager"}, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "start failed") || !strings.Contains(err.Error(), "mask failed") {
		t.Fatalf("err = %v, want both start and mask errors", err)
	}
	if !slices.Equal(sc.calls[len(sc.calls)-1], []string{"enable", "--now", NetworkdSocket, NetworkdUnit}) {
		t.Errorf("networkd was not enabled and started again: %v", sc.calls)
	}
}

func TestNetworkRevertKeepsNetworkdStoppedWhenOneAddressingManagerReturns(t *testing.T) {
	dropIn := tempCloudInitDropIn(t)
	if err := os.WriteFile(dropIn, []byte("network: {config: disabled}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sc := &fakeSystemctl{
		enabled: map[string]string{
			"NetworkManager.service": "enabled",
			"dhcpcd.service":         "enabled",
		},
		fail: map[string]error{
			"enable --now dhcpcd.service": errors.New("start failed"),
		},
	}
	sweeper := &fakeRoutes{}
	err := NetworkRevert(t.Context(), sc, sweeper, []string{"NetworkManager", "dhcpcd"}, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "enable --now dhcpcd.service") {
		t.Fatalf("err = %v, want the dhcpcd error", err)
	}
	if sc.has("enable", "--now", NetworkdSocket, NetworkdUnit) {
		t.Errorf("networkd was restarted even though NetworkManager came back: %v", sc.calls)
	}
	if !sweeper.swept {
		t.Error("routes were not swept after NetworkManager came back")
	}
	if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
		t.Errorf("cloud-init drop-in still exists (%v)", err)
	}
}

func TestServiceBinaryPrefersInstalled(t *testing.T) {
	// Not parallel, and it empties the list of system bin directories:
	// this test is about a router with no installed copy, and on one that
	// has Ostiole in /usr/local/bin the real list would answer for it.
	saved := SystemBinDirs
	SystemBinDirs = nil
	t.Cleanup(func() { SystemBinDirs = saved })

	lay := tempLayout(t)
	self, _ := os.Executable()
	if got, err := ServiceBinary(lay); err != nil || got != self {
		t.Fatalf("without install: %q, %v; want the running executable %q", got, err, self)
	}
	if err := os.MkdirAll(lay.BinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lay.Binary(), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := ServiceBinary(lay); err != nil || got != lay.Binary() {
		t.Fatalf("with install: %q, %v; want %q", got, err, lay.Binary())
	}
}

func TestInSystemBinDir(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]bool{"/usr/bin/ostiole": true, "/usr/local/bin/ostiole": true, "/root/ostiole": false, "/tmp/x/ostiole": false} {
		if got := InSystemBinDir(path); got != want {
			t.Errorf("InSystemBinDir(%q) = %v", path, got)
		}
	}
}

// An install that is not told where to listen keeps the unit's address:
// the updater runs `ostiole install` with no flags, and moving the UI under
// its operator would lock them out. With no unit yet, it takes the default.
func TestInstallKeepsWhereTheUIListens(t *testing.T) {
	t.Parallel()
	lay := tempLayout(t)
	src := filepath.Join(t.TempDir(), "ostiole-src")
	if err := os.WriteFile(src, []byte("#!/bin/sh\necho fake\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	opts := func(listen string) Options {
		return Options{Source: src, Listen: listen, Run: &fakeRunner{}, SysctlFile: "-", Timezone: "-", BluetoothFile: "-",
			ProtocolsFile: "-", CoredumpFile: "-"}
	}
	install := func(o Options) {
		t.Helper()
		if _, err := Install(context.Background(), &fakeSystemctl{}, lay, o, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
	}
	install(opts(""))
	if got := Listen(lay); got != DefaultListen || got != ":9443" {
		t.Errorf("a first install listens on %q, want :9443", got)
	}
	install(opts(":8443"))
	install(opts(""))
	if got := Listen(lay); got != ":8443" {
		t.Errorf("a reinstall moved the UI to %q, want :8443", got)
	}
}

// scriptedSystemctl answers each call with what a router's systemctl said.
type scriptedSystemctl struct {
	calls  [][]string
	answer func(args []string) (string, error)
}

func (s *scriptedSystemctl) Run(_ context.Context, args ...string) (string, error) {
	s.calls = append(s.calls, args)
	return s.answer(args)
}

// The dashboard asks about some thirty units. Two calls answer them all,
// in the shapes systemd 259 gave on the router; a template is only looked
// for on disk, since is-active refuses the whole call over one.
func TestReadUnitsAsksAboutEveryUnitInTwoCalls(t *testing.T) {
	t.Parallel()
	sc := &scriptedSystemctl{answer: func(args []string) (string, error) {
		switch args[0] {
		case "list-unit-files":
			return "firewalld.service          masked   enabled\n" +
				"ostiole-dnsmasq.service    enabled  disabled\n" +
				"ostiole-hostapd@.service   disabled disabled", nil
		case "is-active":
			return "active\ninactive\ninactive", errors.New("exit status 3")
		}
		return "", errors.New("unexpected call")
	}}
	u := ReadUnits(t.Context(), sc, "ostiole-dnsmasq.service", "firewalld.service", "ufw.service",
		"ostiole-hostapd@.service", "firewalld.service")
	want := [][]string{
		{"list-unit-files", "--no-legend", "--plain", "ostiole-dnsmasq.service", "firewalld.service", "ufw.service", "ostiole-hostapd@.service"},
		{"is-active", "ostiole-dnsmasq.service", "firewalld.service", "ufw.service"},
	}
	if !slices.EqualFunc(sc.calls, want, slices.Equal) {
		t.Fatalf("calls = %q, want %q", sc.calls, want)
	}
	if !u.Read() {
		t.Error("the answer was not taken as read")
	}
	for unit, file := range map[string]string{"ostiole-dnsmasq.service": "enabled", "firewalld.service": "masked", "ostiole-hostapd@.service": "disabled"} {
		if got, ok := u.File(unit); !ok || got != file {
			t.Errorf("File(%s) = %q, %v, want %q", unit, got, ok, file)
		}
	}
	if _, ok := u.File("ufw.service"); ok {
		t.Error("ufw has a file")
	}
	if u.Active("ostiole-dnsmasq.service") != "active" || u.Active("firewalld.service") != "inactive" || u.Active("ostiole-hostapd@.service") != "" {
		t.Errorf("active = %v", u.active)
	}
}

// Anything besides a state in is-active's answer, a warning say, and the
// units are asked one at a time. A systemctl that cannot reach systemd
// leaves the states unread, where no unit file must not read as missing.
func TestReadUnitsFallsBackAndSaysWhenItCouldNotRead(t *testing.T) {
	t.Parallel()
	sc := &scriptedSystemctl{answer: func(args []string) (string, error) {
		switch {
		case args[0] == "list-unit-files":
			return "", errors.New("exit status 1")
		case args[0] == "is-active" && len(args) > 2:
			return "Warning: the unit file changed on disk\nactive\nfailed", errors.New("exit status 3")
		case args[0] == "is-active" && args[1] == "a.service":
			return "active", nil
		}
		return "failed", errors.New("exit status 3")
	}}
	u := ReadUnits(t.Context(), sc, "a.service", "b.service")
	if len(sc.calls) != 4 || u.Active("a.service") != "active" || u.Active("b.service") != "failed" {
		t.Errorf("calls = %q, active = %v", sc.calls, u.active)
	}
	if !u.Read() {
		t.Error("no unit with a file was taken for no answer")
	}

	down := &scriptedSystemctl{answer: func([]string) (string, error) {
		return "System has not been booted with systemd as init system (PID 1). Can't operate.", errors.New("exit status 1")
	}}
	if u := ReadUnits(t.Context(), down, "a.service"); u.Read() {
		t.Error("a systemctl that could not reach systemd was taken as an answer")
	}
}

// A configuration directory that was there before is closed to everybody
// else, and so is each directory in it, whatever mode it had; the way
// through that the proxy's group has stays, and nothing past a link moves.
func TestInstallClosesTheConfigurationToOthers(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "ostiole")
	outside := t.TempDir()
	for path, mode := range map[string]os.FileMode{dir: 0o755, filepath.Join(dir, "wireless"): 0o755,
		filepath.Join(dir, "proxy"): 0o750, filepath.Join(dir, "certs"): 0o700} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	if err := closeToOthers(dir); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o750, filepath.Join(dir, "wireless"): 0o750,
		filepath.Join(dir, "proxy"): 0o750, filepath.Join(dir, "certs"): 0o700, outside: 0o755} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s: %v, want %v", path, info.Mode().Perm(), want)
		}
	}
}

// Only a handover that holds lets the old managers' packages go: networkd
// running and none of the managers it replaced, as a revert leaves them.
func TestHandoverHoldsOnlyWithNetworkdAndNoOldManager(t *testing.T) {
	t.Parallel()
	managers := []string{"NetworkManager", "NetworkManager-wait-online"}
	for _, c := range []struct {
		name   string
		active map[string]string
		want   bool
	}{
		{"confirmed", map[string]string{NetworkdUnit: "active"}, true},
		{"reverted", map[string]string{NetworkdUnit: "inactive", "NetworkManager.service": "active"}, false},
		{"both running", map[string]string{NetworkdUnit: "active", "NetworkManager.service": "active"}, false},
		{"neither", map[string]string{}, false},
	} {
		if got := HandoverHolds(context.Background(), &fakeSystemctl{active: c.active}, managers); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// stateRunner answers is-active from a script and records what else ran.
type stateRunner struct {
	calls  [][]string
	states []string
}

func (s *stateRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	s.calls = append(s.calls, append([]string{name}, args...))
	if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
		state := s.states[0]
		if len(s.states) > 1 {
			s.states = s.states[1:]
		}
		return []byte(state + "\n"), nil
	}
	return nil, nil
}

func (s *stateRunner) started() bool {
	for _, c := range s.calls {
		if c[0] == "systemd-run" {
			return true
		}
	}
	return false
}

// The takeover's own confirm and a hand-run one once both started the
// finish unit, and the second failed on "already loaded".
func TestDetachedWaitsForAUnitAlreadyRunning(t *testing.T) {
	t.Parallel()
	run := &stateRunner{states: []string{"activating", "active", "inactive"}}
	if err := Detached(context.Background(), run, FinishUnit, "x"); err != nil {
		t.Fatal(err)
	}
	if run.started() {
		t.Errorf("a running unit was started again:\n%v", run.calls)
	}
	failed := &stateRunner{states: []string{"active", "failed"}}
	if err := Detached(context.Background(), failed, FinishUnit, "x"); err == nil {
		t.Error("a unit that failed while awaited was not reported")
	}
	idle := &stateRunner{states: []string{"failed"}}
	if err := Detached(context.Background(), idle, FinishUnit, "x"); err != nil || !idle.started() {
		t.Errorf("an idle unit should be started: err=%v calls=%v", err, idle.calls)
	}
}

// The apply watcher reads /proc/<pid>/stat of shell processes to tell whether
// an apply's owner is still alive. Hiding other processes' /proc entries would
// make the daemon read a live shell window as dead and undo it.
func TestDaemonUnitCanReadOtherProcessesProc(t *testing.T) {
	t.Parallel()
	unit := Units(DefaultLayout(), Options{Listen: DefaultListen})[DaemonUnit]
	for _, forbidden := range []string{"PrivatePIDs=", "ProtectProc=", "ProcSubset="} {
		if strings.Contains(unit, forbidden) {
			t.Errorf("%s sets %s:\n%s", DaemonUnit, forbidden, unit)
		}
	}
}

func TestUninstallMovesConfirmedWithConfig(t *testing.T) {
	t.Parallel()
	lay := tempLayout(t)
	if err := os.MkdirAll(lay.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(lay.BinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lay.Binary(), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		store.ConfigFile:    `{"version":1}`,
		store.ConfirmedFile: `{"version":1}`,
	} {
		if err := os.WriteFile(filepath.Join(lay.ConfigDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Uninstall(context.Background(), &fakeSystemctl{}, &fakeRunner{}, lay, UninstallOptions{}, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{store.ConfigFile, store.ConfirmedFile} {
		orig := filepath.Join(lay.ConfigDir, name)
		if _, err := os.Stat(orig); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still exists after uninstall: %v", name, err)
		}
		if _, err := os.Stat(orig + ".bak"); err != nil {
			t.Errorf("%s.bak missing after uninstall: %v", name, err)
		}
	}
}

func tempNetworkingUnit(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "networking.service"), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := SystemUnitDirs
	SystemUnitDirs = []string{dir}
	t.Cleanup(func() { SystemUnitDirs = saved })
}

func tempIfupStateFile(t *testing.T, content string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ifstate")
	if content != "" {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	saved := IfupStateFile
	IfupStateFile = p
	t.Cleanup(func() { IfupStateFile = saved })
}

func tempIfupInterfaces(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mainFile := filepath.Join(root, "interfaces")
	saved := IfupInterfacesFile
	IfupInterfacesFile = mainFile
	t.Cleanup(func() { IfupInterfacesFile = saved })
	return mainFile
}

func tempIfupdown2Dir(t *testing.T, present bool) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ifupdown2")
	if present {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	saved := Ifupdown2Dir
	Ifupdown2Dir = dir
	t.Cleanup(func() { Ifupdown2Dir = saved })
}

func TestIfupdownInterfacesParser(t *testing.T) {
	t.Run("missing root file is not a manager", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "interfaces")
		cfg := readIfupInterfaces(p)
		if cfg.hasLinks() || cfg.uncertain {
			t.Errorf("cfg = %+v, want empty non-uncertain", cfg)
		}
	})

	t.Run("lo only is not a manager", func(t *testing.T) {
		p := tempIfupInterfaces(t, map[string]string{
			"interfaces": "# loopback only\nauto lo\niface lo inet loopback\nsource interfaces.d/*\n",
		})
		cfg := readIfupInterfaces(p)
		if cfg.hasLinks() || cfg.uncertain {
			t.Errorf("cfg = %+v, want no non-lo links", cfg)
		}
	})

	t.Run("stanzas aliases comments and line continuations", func(t *testing.T) {
		p := tempIfupInterfaces(t, map[string]string{
			"interfaces": "# comment \\\n" +
				"auto lo dum0 \\\n" +
				"  dum1\n" +
				"allow-auto wan0\n" +
				"allow-hotplug vc lan0:0\n" +
				"allow-ovs br0\n" +
				"iface opt0 inet static\n" +
				"  address 192.0.2.10/24\n",
		})
		cfg := readIfupInterfaces(p)
		if cfg.uncertain {
			t.Errorf("cfg = %+v, want uncertain=false", cfg)
		}
		wantUp := []string{"dum0", "dum1", "wan0", "vc", "lan0"}
		if !slices.Equal(cfg.up, wantUp) {
			t.Errorf("up = %v, want %v", cfg.up, wantUp)
		}
		wantHotplug := []string{"vc", "lan0"}
		if !slices.Equal(cfg.hotplug, wantHotplug) {
			t.Errorf("hotplug = %v, want %v", cfg.hotplug, wantHotplug)
		}
	})

	t.Run("iface-only and other allow classes do not count as links", func(t *testing.T) {
		p := tempIfupInterfaces(t, map[string]string{
			"interfaces": "allow-ovs br0\niface opt0 inet manual\n",
		})
		cfg := readIfupInterfaces(p)
		if cfg.hasLinks() || len(cfg.up) != 0 || cfg.uncertain {
			t.Errorf("cfg = %+v, want hasLinks=false up=[] uncertain=false", cfg)
		}
	})

	t.Run("source glob source-dir prefix wildcard dirs and run-parts filtering", func(t *testing.T) {
		p := tempIfupInterfaces(t, map[string]string{
			"interfaces":             "source interfaces.d/*\nsource empty.d/*\nsource-dir dirs.d\nsource-directory conf.d/*\n",
			"interfaces.d/10-lan":    "auto dum0\n",
			"interfaces.d/.lan.swp":  "auto swp0\n",
			"dirs.d/20-wan":          "allow-hotplug vc\n",
			"dirs.d/skip.bak":        "auto bad0\n",
			"dirs.d/.hidden":         "auto bad1\n",
			"conf.d/sub1/30-dmz":     "auto dum1\n",
			"conf.d/.hidden/40-skip": "auto bad3\n",
			"conf.d/readme":          "auto bad2\n",
		})
		cfg := readIfupInterfaces(p)
		if cfg.uncertain {
			t.Errorf("unexpected uncertain: %+v", cfg)
		}
		if want := []string{"dum0", "vc", "dum1"}; !slices.Equal(cfg.up, want) {
			t.Errorf("up = %v, want %v", cfg.up, want)
		}
		if want := []string{"vc"}; !slices.Equal(cfg.hotplug, want) {
			t.Errorf("hotplug = %v, want %v", cfg.hotplug, want)
		}
	})

	t.Run("source globs skip dotfiles unless pattern segment starts with dot", func(t *testing.T) {
		p := tempIfupInterfaces(t, map[string]string{
			"interfaces":             "source wild.d/*/*\nsource interfaces.d/[.]*\nsource q.d/?*\nsource explicit.d/.*\nsource named.d/.keep\nsource-directory dirs.d/.*\n",
			"wild.d/.dotdir/10-skip": "auto bad0\n",
			"wild.d/sub/.hidden":     "auto bad1\n",
			"wild.d/sub/10-lan":      "auto dum0\n",
			"interfaces.d/.bracket":  "auto bad2\n",
			"q.d/.a":                 "auto bad3\n",
			"q.d/a":                  "auto dum3\n",
			"explicit.d/.20-wan":     "auto dum1\n",
			"named.d/.keep":          "allow-hotplug dum2\n",
			"dirs.d/.dotconf/30-dmz": "auto dum4\n",
		})
		cfg := readIfupInterfaces(p)
		if cfg.uncertain {
			t.Errorf("unexpected uncertain: %+v", cfg)
		}
		if want := []string{"dum0", "dum3", "dum1", "dum2", "dum4"}; !slices.Equal(cfg.up, want) {
			t.Errorf("up = %v, want %v", cfg.up, want)
		}
		if want := []string{"dum2"}; !slices.Equal(cfg.hotplug, want) {
			t.Errorf("hotplug = %v, want %v", cfg.hotplug, want)
		}

		// A hidden parent directory in the root path must not cause non-hidden
		// glob matches underneath it to be skipped.
		hiddenRoot := filepath.Join(t.TempDir(), ".hidden-parent")
		if err := os.MkdirAll(filepath.Join(hiddenRoot, "interfaces.d"), 0o755); err != nil {
			t.Fatal(err)
		}
		for rel, body := range map[string]string{
			"interfaces":            "source interfaces.d/*\n",
			"interfaces.d/10-lan":   "auto dum0\n",
			"interfaces.d/.lan.swp": "auto bad0\n",
		} {
			if err := os.WriteFile(filepath.Join(hiddenRoot, rel), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cfgParent := readIfupInterfaces(filepath.Join(hiddenRoot, "interfaces"))
		if cfgParent.uncertain || !slices.Equal(cfgParent.up, []string{"dum0"}) {
			t.Errorf("hidden parent cfg = %+v, want up=[dum0] uncertain=false", cfgParent)
		}

		// Malformed glob syntax propagates ErrBadPattern as uncertain.
		badPat := tempIfupInterfaces(t, map[string]string{
			"interfaces": "source interfaces.d/[\n",
		})
		if cfgBad := readIfupInterfaces(badPat); !cfgBad.uncertain || !cfgBad.hasLinks() {
			t.Errorf("malformed glob cfg = %+v, want uncertain=true", cfgBad)
		}
	})

	t.Run("shell expansions quotes and escapes in source and source-dir paths mark uncertain", func(t *testing.T) {
		for _, line := range []string{
			"source $IFUP_DIR/lan\n",
			"source-dir ~/ifaces.d\n",
			"source interfaces.d/{a,b}\n",
			"source \"/etc/network/a b\"\n",
			"source 'interfaces.d/lan'\n",
			"source /etc/net\\ work/x\n",
		} {
			p := tempIfupInterfaces(t, map[string]string{"interfaces": line})
			cfg := readIfupInterfaces(p)
			if !cfg.uncertain || !cfg.hasLinks() {
				t.Errorf("%q -> cfg = %+v, want uncertain=true", line, cfg)
			}
		}
	})

	t.Run("include cycle terminates cleanly", func(t *testing.T) {
		p := tempIfupInterfaces(t, map[string]string{
			"interfaces": "source b.cfg\nauto dum0\n",
			"b.cfg":      "source interfaces\nallow-hotplug dum1\n",
		})
		cfg := readIfupInterfaces(p)
		if cfg.uncertain || !slices.Equal(cfg.up, []string{"dum1", "dum0"}) {
			t.Errorf("cfg = %+v", cfg)
		}
	})

	t.Run("depth limit marks uncertain", func(t *testing.T) {
		files := map[string]string{}
		for i := range ifupMaxDepth + 2 {
			name := "f" + string(rune('a'+i))
			if i == 0 {
				name = "interfaces"
			}
			next := "f" + string(rune('a'+i+1))
			files[name] = "source " + next + "\n"
		}
		p := tempIfupInterfaces(t, files)
		cfg := readIfupInterfaces(p)
		if !cfg.uncertain || !cfg.hasLinks() {
			t.Errorf("cfg = %+v, want uncertain=true", cfg)
		}
	})

	t.Run("unreadable file marks uncertain", func(t *testing.T) {
		dirPath := filepath.Join(t.TempDir(), "interfaces")
		if err := os.MkdirAll(dirPath, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := readIfupInterfaces(dirPath)
		if !cfg.uncertain || !cfg.hasLinks() {
			t.Errorf("cfg = %+v, want uncertain=true", cfg)
		}
	})

	t.Run("mapping and glob or unsafe tokens mark uncertain without recording raw names", func(t *testing.T) {
		p := tempIfupInterfaces(t, map[string]string{
			"interfaces": "mapping eth*\nauto eth[0-3] -bad dum0\n",
		})
		cfg := readIfupInterfaces(p)
		if !cfg.uncertain || !cfg.hasLinks() {
			t.Errorf("cfg = %+v, want uncertain=true", cfg)
		}
		if !slices.Equal(cfg.up, []string{"dum0"}) {
			t.Errorf("up = %v, want [dum0]", cfg.up)
		}
	})
}

func TestNetworkTakeoverTargetsIfupdown(t *testing.T) {
	t.Run("detects networking when interfaces configures a non-lo link", func(t *testing.T) {
		tempIfupInterfaces(t, map[string]string{
			"interfaces": "auto lo dum0\niface dum0 inet static\n  address 192.0.2.10/24\n",
		})
		sc := &fakeSystemctl{
			enabled: map[string]string{
				"networking.service":           "enabled",
				"ifupdown-wait-online.service": "disabled",
			},
			active: map[string]string{
				"networking.service":           "active",
				"ifupdown-wait-online.service": "inactive",
			},
		}
		comp, err := Competitors(t.Context(), sc)
		if err != nil {
			t.Fatal(err)
		}
		if len(comp) != 1 || comp[0].Name != IfupManager || comp[0].Kind != "network" {
			t.Errorf("Competitors = %+v, want networking", comp)
		}
		if got := NetworkTakeoverTargets(t.Context(), sc); !slices.Equal(got, []string{IfupManager}) {
			t.Errorf("NetworkTakeoverTargets = %v, want [networking]", got)
		}
	})

	t.Run("includes enabled ifupdown-wait-online beside a non-lo link", func(t *testing.T) {
		tempIfupInterfaces(t, map[string]string{
			"interfaces": "allow-hotplug vc\niface vc inet dhcp\n",
		})
		sc := &fakeSystemctl{
			enabled: map[string]string{
				"networking.service":           "enabled",
				"ifupdown-wait-online.service": "enabled",
			},
			active: map[string]string{"networking.service": "active"},
		}
		want := []string{IfupManager, ifupWaitOnline}
		if got := NetworkTakeoverTargets(t.Context(), sc); !slices.Equal(got, want) {
			t.Errorf("NetworkTakeoverTargets = %v, want %v", got, want)
		}
	})

	t.Run("skips networking and wait-online when interfaces is lo-only iface-only or missing", func(t *testing.T) {
		sc := &fakeSystemctl{
			enabled: map[string]string{
				"networking.service":           "enabled",
				"ifupdown-wait-online.service": "enabled",
			},
			active: map[string]string{"networking.service": "active"},
		}
		for _, tc := range []struct {
			name  string
			files map[string]string
		}{
			{"lo-only", map[string]string{"interfaces": "auto lo\niface lo inet loopback\n"}},
			{"iface-only", map[string]string{"interfaces": "allow-ovs br0\niface opt0 inet manual\n"}},
			{"missing-file", nil},
		} {
			tempIfupInterfaces(t, tc.files)
			if got := NetworkTakeoverTargets(t.Context(), sc); len(got) != 0 {
				t.Errorf("%s targets = %v, want empty", tc.name, got)
			}
			comp, err := Competitors(t.Context(), sc)
			if err != nil {
				t.Fatal(err)
			}
			if len(comp) != 0 {
				t.Errorf("%s Competitors = %+v, want empty", tc.name, comp)
			}
		}
		tempIfupInterfaces(t, map[string]string{
			"interfaces": "auto lo\niface lo inet loopback\n",
		})
		both := &fakeSystemctl{
			enabled: map[string]string{
				"networking.service":     "enabled",
				"NetworkManager.service": "enabled",
			},
			active: map[string]string{
				"networking.service":     "active",
				"NetworkManager.service": "active",
			},
		}
		comp, err := Competitors(t.Context(), both)
		if err != nil {
			t.Fatal(err)
		}
		if len(comp) != 1 || comp[0].Name != "NetworkManager" {
			t.Errorf("lo-only with NetworkManager Competitors = %+v, want [NetworkManager]", comp)
		}
	})

	t.Run("treats unparseable interfaces conservatively as a target", func(t *testing.T) {
		tempIfupInterfaces(t, map[string]string{
			"interfaces": "mapping eth*\n",
		})
		sc := &fakeSystemctl{
			enabled: map[string]string{"networking.service": "enabled"},
			active:  map[string]string{"networking.service": "active"},
		}
		if got := NetworkTakeoverTargets(t.Context(), sc); !slices.Equal(got, []string{IfupManager}) {
			t.Errorf("NetworkTakeoverTargets = %v, want [networking]", got)
		}
		comp, err := Competitors(t.Context(), sc)
		if err != nil {
			t.Fatal(err)
		}
		if len(comp) != 1 || comp[0].Name != IfupManager {
			t.Errorf("Competitors = %+v, want [networking]", comp)
		}
	})
}

func TestNetworkTakeoverIfupdownMasksTemplate(t *testing.T) {
	t.Parallel()

	t.Run("masks template beside networking without stop", func(t *testing.T) {
		t.Parallel()
		sc := &fakeSystemctl{
			enabled: map[string]string{ifupTemplate: "static"},
		}
		if err := NetworkTakeover(t.Context(), sc, []string{IfupManager}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		want := [][]string{
			{"mask", "--now", "networking.service"},
			{"disable", "networking.service"},
			{"list-unit-files", "--no-legend", "--plain", ifupTemplate},
			{"mask", "--now", ifupTemplate},
			{"enable", "--now", NetworkdSocket, NetworkdUnit},
		}
		if !slices.EqualFunc(sc.calls, want, slices.Equal) {
			t.Errorf("calls = %v, want %v", sc.calls, want)
		}
		if sc.has("stop", "networking.service") || sc.has("disable", ifupTemplate) {
			t.Errorf("unexpected stop or template disable in %v", sc.calls)
		}
	})

	t.Run("skips template when absent", func(t *testing.T) {
		t.Parallel()
		sc := &fakeSystemctl{}
		if err := NetworkTakeover(t.Context(), sc, []string{IfupManager}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		if sc.has("mask", "--now", ifupTemplate) {
			t.Errorf("masked absent template: %v", sc.calls)
		}
		if !sc.has("enable", "--now", NetworkdSocket, NetworkdUnit) {
			t.Errorf("networkd was not started: %v", sc.calls)
		}
	})

	t.Run("warns and starts networkd when template probe or mask fails", func(t *testing.T) {
		t.Parallel()
		for _, c := range []struct {
			name    string
			enabled map[string]string
			fail    map[string]error
			wantLog string
		}{
			{
				name:    "probe failure",
				fail:    map[string]error{"list-unit-files --no-legend --plain ifup@.service": errors.New("dbus error")},
				wantLog: "could not check for ifup@.service",
			},
			{
				name:    "mask failure",
				enabled: map[string]string{ifupTemplate: "static"},
				fail:    map[string]error{"mask --now ifup@.service": errors.New("mask failed")},
				wantLog: "could not mask ifup@.service",
			},
		} {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				sc := &fakeSystemctl{enabled: c.enabled, fail: c.fail}
				var logged strings.Builder
				err := NetworkTakeover(t.Context(), sc, []string{IfupManager}, slog.New(slog.NewTextHandler(&logged, nil)))
				if err != nil {
					t.Fatalf("NetworkTakeover returned error: %v", err)
				}
				if !sc.has("enable", "--now", NetworkdSocket, NetworkdUnit) {
					t.Errorf("networkd was not started: %v", sc.calls)
				}
				if !strings.Contains(logged.String(), c.wantLog) {
					t.Errorf("log = %q, want %q", logged.String(), c.wantLog)
				}
			})
		}
	})
}

func TestIfupdownAutoRevertibleAndManualCommand(t *testing.T) {
	t.Run("auto-revertible check", func(t *testing.T) {
		tempIfupdown2Dir(t, false)
		tempIfupStateFile(t, "lo=lo\ndum0=dum0\n")
		if !IfupdownCanAutoRevert() {
			t.Error("expected plain ifupdown with dum0 in ifstate to be auto-revertible")
		}
		if got := AutoRevertible([]string{IfupManager}); !slices.Equal(got, []string{IfupManager}) {
			t.Errorf("AutoRevertible = %v, want [networking]", got)
		}

		tempIfupStateFile(t, "lo=lo\n")
		if IfupdownCanAutoRevert() {
			t.Error("lo-only ifstate must not be auto-revertible")
		}
		if got := AutoRevertible([]string{IfupManager, ifupWaitOnline}); len(got) != 0 {
			t.Errorf("AutoRevertible(lo-only) = %v, want empty", got)
		}

		tempIfupStateFile(t, "")
		if IfupdownCanAutoRevert() {
			t.Error("missing ifstate must not be auto-revertible")
		}
		if got := AutoRevertible([]string{"NetworkManager", IfupManager}); !slices.Equal(got, []string{"NetworkManager"}) {
			t.Errorf("AutoRevertible(mixed) = %v, want [NetworkManager]", got)
		}

		tempIfupStateFile(t, "lo=lo\ndum0=dum0\n")
		tempIfupdown2Dir(t, true)
		if IfupdownCanAutoRevert() {
			t.Error("ifupdown2 must not be auto-revertible even with an ifstate file")
		}
	})

	t.Run("manual command with static and hotplug links", func(t *testing.T) {
		tempIfupdown2Dir(t, false)
		tempIfupInterfaces(t, map[string]string{
			"interfaces": "auto lo dum0 eth0:0\nallow-hotplug dum1 vc\nallow-ovs br0\niface opt0 inet static\nauto eth[0-3]\n",
		})
		cmd := IfupdownManualRevertCommand([]string{IfupManager, ifupWaitOnline})
		for _, want := range []string{
			"systemd-run --unit=ifupdown-restore --collect /bin/sh -c '",
			"systemctl disable --now systemd-networkd.socket systemd-networkd.service",
			"ip addr flush dev dum0 scope global",
			"ip -4 route flush dev dum0",
			"ip addr flush dev eth0 scope global",
			"ip addr flush dev dum1 scope global",
			"ip addr flush dev vc scope global",
			"systemctl unmask networking.service ifup@.service ifupdown-wait-online.service",
			"mkdir -p /run/network && touch /run/network/restart-hotplug",
			"systemctl enable --now networking.service",
			"systemctl start --no-block \"ifup@dum1.service\"",
			"systemctl start --no-block \"ifup@vc.service\"",
			"systemctl enable ifupdown-wait-online.service",
		} {
			if !strings.Contains(cmd, want) {
				t.Errorf("cmd = %q, missing %q", cmd, want)
			}
		}
		enableIdx := strings.Index(cmd, "systemctl enable --now networking.service")
		if strings.Index(cmd, "restart-hotplug") > enableIdx {
			t.Errorf("restart-hotplug must come before enable --now networking.service: %q", cmd)
		}
		if strings.Index(cmd, "systemctl start --no-block \"ifup@dum1.service\"") < enableIdx ||
			strings.Index(cmd, "systemctl start --no-block \"ifup@vc.service\"") < enableIdx {
			t.Errorf("ifup@ starts must come after enable --now networking.service: %q", cmd)
		}
		for _, forbidden := range []string{"ifup -a --allow=hotplug", "eth[0-3]", "dev lo", "dev br0", "dev opt0", "ifup@dum0.service"} {
			if strings.Contains(cmd, forbidden) {
				t.Errorf("cmd unexpectedly contained %q: %q", forbidden, cmd)
			}
		}
		notice, hasCmd := IfupdownManualRevertNotice([]string{IfupManager})
		if !hasCmd {
			t.Errorf("hasCmd = false, want true when interface names are known")
		}
		if !strings.Contains(notice, "drops your SSH session") || !strings.Contains(notice, "could not be parsed") {
			t.Errorf("notice = %q, want SSH drop warning and partial-parse note", notice)
		}
	})

	t.Run("manual command omits hotplug steps for static-only and ifupdown2", func(t *testing.T) {
		tempIfupdown2Dir(t, false)
		tempIfupInterfaces(t, map[string]string{
			"interfaces": "auto dum0\niface dum0 inet static\n",
		})
		if cmd := IfupdownManualRevertCommand([]string{IfupManager}); strings.Contains(cmd, "restart-hotplug") || strings.Contains(cmd, "systemctl start ifup@") {
			t.Errorf("static-only cmd included hotplug step: %q", cmd)
		}

		tempIfupdown2Dir(t, true)
		tempIfupInterfaces(t, map[string]string{
			"interfaces": "allow-hotplug dum1\n",
		})
		if cmd := IfupdownManualRevertCommand([]string{IfupManager}); strings.Contains(cmd, "restart-hotplug") || strings.Contains(cmd, "systemctl start ifup@") {
			t.Errorf("ifupdown2 cmd included hotplug step: %q", cmd)
		}
	})

	t.Run("manual notice prints plain steps with no runnable command when no names are known", func(t *testing.T) {
		tempIfupdown2Dir(t, false)
		tempIfupInterfaces(t, map[string]string{
			"interfaces": "mapping eth*\n",
		})
		if cmd := IfupdownManualRevertCommand([]string{IfupManager}); cmd != "" {
			t.Errorf("cmd = %q, want empty when no interface names are known", cmd)
		}
		notice, hasCmd := IfupdownManualRevertNotice([]string{IfupManager})
		if hasCmd {
			t.Errorf("hasCmd = true, want false when no interface names are known")
		}
		if strings.Contains(notice, "systemd-run") {
			t.Errorf("notice printed runnable systemd-run without interface names: %q", notice)
		}
		for _, want := range []string{
			"could not read interface names",
			"drops your session",
			"systemctl disable --now systemd-networkd.socket systemd-networkd.service",
			"ip addr flush dev IFACE scope global",
			"systemctl enable --now networking.service",
			"systemctl start --no-block ifup@IFACE.service",
		} {
			if !strings.Contains(notice, want) {
				t.Errorf("notice = %q, missing %q", notice, want)
			}
		}

		tempIfupdown2Dir(t, true)
		notice2, hasCmd2 := IfupdownManualRevertNotice([]string{IfupManager})
		if hasCmd2 || strings.Contains(notice2, "systemd-run") || strings.Contains(notice2, "restart-hotplug") || strings.Contains(notice2, "ifup@IFACE") {
			t.Errorf("ifupdown2 plain notice = (%q, %v)", notice2, hasCmd2)
		}

		// Clean file with no auto or allow-hotplug stanza says so instead of claiming a parse error.
		tempIfupdown2Dir(t, false)
		tempIfupInterfaces(t, map[string]string{
			"interfaces": "auto lo\niface lo inet loopback\niface opt0 inet manual\n",
		})
		notice3, hasCmd3 := IfupdownManualRevertNotice([]string{IfupManager})
		if hasCmd3 {
			t.Errorf("hasCmd3 = true, want false when no auto/hotplug stanzas exist")
		}
		if !strings.Contains(notice3, "no auto or allow-hotplug interfaces found") {
			t.Errorf("notice3 = %q, want no auto/hotplug lead-in", notice3)
		}
		if strings.Contains(notice3, "could not read interface names") {
			t.Errorf("notice3 = %q, should not say could not read interface names", notice3)
		}

		// Missing interfaces file still reports that interface names could not be read.
		tempIfupInterfaces(t, nil)
		notice4, hasCmd4 := IfupdownManualRevertNotice([]string{IfupManager})
		if hasCmd4 || !strings.Contains(notice4, "could not read interface names") {
			t.Errorf("missing interfaces notice = (%q, %v), want could not read interface names", notice4, hasCmd4)
		}
	})
}

func TestNetworkRevertIfupdownSameBootRestartsAndUnmasksTemplate(t *testing.T) {
	tempNetworkingUnit(t)
	tempCloudInitDropIn(t)
	tempIfupdown2Dir(t, false)
	tempIfupStateFile(t, "lo=lo\ndum0=dum0\n")

	t.Run("networking alone", func(t *testing.T) {
		sc := &fakeSystemctl{
			enabled: map[string]string{
				"networking.service": "masked",
				ifupTemplate:         "masked",
			},
			active: map[string]string{"networking.service": "inactive"},
		}
		sweeper := &fakeRoutes{}
		if err := NetworkRevert(t.Context(), sc, sweeper, []string{IfupManager}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		want := [][]string{
			{"cat", "networking.service"},
			{"list-unit-files", "--no-legend", "--plain", "networking.service"},
			{"is-active", "networking.service"},
			{"disable", "--now", NetworkdSocket, NetworkdUnit},
			{"unmask", "networking.service"},
			{"enable", "--now", "networking.service"},
			{"restart", "networking.service"},
			{"list-unit-files", "--no-legend", "--plain", ifupTemplate},
			{"unmask", ifupTemplate},
		}
		if !slices.EqualFunc(sc.calls, want, slices.Equal) {
			t.Errorf("calls = %v, want %v", sc.calls, want)
		}
		if !sweeper.swept {
			t.Error("routes were not swept after same-boot ifupdown revert")
		}
	})

	t.Run("with enabled ifupdown-wait-online", func(t *testing.T) {
		sc := &fakeSystemctl{
			enabled: map[string]string{
				"networking.service":           "masked",
				"ifupdown-wait-online.service": "enabled",
				ifupTemplate:                   "masked",
			},
			active: map[string]string{"networking.service": "inactive"},
		}
		sweeper := &fakeRoutes{}
		if err := NetworkRevert(t.Context(), sc, sweeper, []string{IfupManager, ifupWaitOnline}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		if !sc.has("enable", "ifupdown-wait-online.service") || sc.has("enable", "--now", "ifupdown-wait-online.service") {
			t.Errorf("wait-online calls wrong: %v", sc.calls)
		}
	})
}

func TestNetworkRevertIfupdownSameBootRollsBackWhenRestartFails(t *testing.T) {
	tempNetworkingUnit(t)
	dropIn := tempCloudInitDropIn(t)
	if err := os.WriteFile(dropIn, []byte("seeded\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tempIfupdown2Dir(t, false)
	tempIfupStateFile(t, "lo=lo\ndum0=dum0\n")

	sc := &fakeSystemctl{
		enabled: map[string]string{
			"networking.service": "masked",
			ifupTemplate:         "masked",
		},
		active: map[string]string{"networking.service": "inactive"},
		fail: map[string]error{
			"restart networking.service": errors.New("ifup failed"),
		},
	}
	sweeper := &fakeRoutes{}
	err := NetworkRevert(t.Context(), sc, sweeper, []string{IfupManager}, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "restart networking.service") {
		t.Fatalf("err = %v, want restart error", err)
	}
	if sc.has("unmask", ifupTemplate) {
		t.Errorf("unmasked template despite failed restart: %v", sc.calls)
	}
	if !sc.has("mask", "--now", "networking.service") || !sc.has("enable", "--now", NetworkdSocket, NetworkdUnit) {
		t.Errorf("rollback did not re-mask networking and restart networkd: %v", sc.calls)
	}
	if raw, err := os.ReadFile(dropIn); err != nil || !strings.Contains(string(raw), "Written by ostiole") {
		t.Errorf("cloud-init drop-in not restored: %q, %v", raw, err)
	}
	if sweeper.swept {
		t.Error("routes were swept after rollback")
	}
}

func TestNetworkRevertIfupdownManualPathLeavesNetworkdAlone(t *testing.T) {
	tempNetworkingUnit(t)
	dropIn := tempCloudInitDropIn(t)
	if err := os.WriteFile(dropIn, []byte("seeded\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tempIfupInterfaces(t, map[string]string{
		"interfaces": "auto dum0\nallow-hotplug vc\n",
	})

	for _, c := range []struct {
		name      string
		ifstate   string
		ifupdown2 bool
	}{
		{"missing ifstate", "", false},
		{"lo-only ifstate", "lo=lo\n", false},
		{"ifupdown2", "lo=lo\ndum0=dum0\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tempIfupStateFile(t, c.ifstate)
			tempIfupdown2Dir(t, c.ifupdown2)
			sc := &fakeSystemctl{
				enabled: map[string]string{
					"networking.service":           "masked",
					"ifupdown-wait-online.service": "enabled",
				},
				active: map[string]string{"networking.service": "inactive"},
			}
			auto, manual := SplitManualRevert(t.Context(), sc, []string{IfupManager, ifupWaitOnline})
			if len(auto) != 0 || !slices.Equal(manual, []string{IfupManager, ifupWaitOnline}) {
				t.Fatalf("SplitManualRevert = (%v, %v)", auto, manual)
			}
			sweeper := &fakeRoutes{}
			var logged strings.Builder
			err := NetworkRevert(t.Context(), sc, sweeper, []string{IfupManager, ifupWaitOnline},
				slog.New(slog.NewTextHandler(&logged, nil)))
			if err != nil {
				t.Fatal(err)
			}
			if sc.has("disable", "--now", NetworkdSocket, NetworkdUnit) || sc.has("unmask", "networking.service") || sweeper.swept {
				t.Errorf("touched networkd or unmasked networking on manual path: %v", sc.calls)
			}
			if _, err := os.Stat(dropIn); err != nil {
				t.Errorf("cloud-init drop-in removed on manual path: %v", err)
			}
			if !strings.Contains(logged.String(), "systemd-run --unit=ifupdown-restore") {
				t.Errorf("log = %q, want detached manual command", logged.String())
			}
		})
	}

	t.Run("mixed managers revert auto and keep networking masked", func(t *testing.T) {
		tempIfupStateFile(t, "")
		tempIfupdown2Dir(t, false)
		sc := &fakeSystemctl{
			enabled: map[string]string{
				"NetworkManager.service": "enabled",
				"networking.service":     "masked",
			},
			active: map[string]string{"networking.service": "inactive"},
		}
		sweeper := &fakeRoutes{}
		if err := NetworkRevert(t.Context(), sc, sweeper, []string{"NetworkManager", IfupManager}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		if !sc.has("enable", "--now", "NetworkManager.service") || sc.has("unmask", "networking.service") || !sweeper.swept {
			t.Errorf("calls = %v, swept = %v", sc.calls, sweeper.swept)
		}
	})
}

func TestNetworkRevertIfupdownAlreadyRestoredIsNoOp(t *testing.T) {
	tempCloudInitDropIn(t)
	tempIfupdown2Dir(t, false)
	tempIfupStateFile(t, "")

	for _, active := range []string{"active", "failed"} {
		t.Run("enabled and "+active, func(t *testing.T) {
			sc := &fakeSystemctl{
				enabled: map[string]string{
					"networking.service": "enabled",
					ifupTemplate:         "masked",
				},
				active: map[string]string{"networking.service": active},
			}
			sweeper := &fakeRoutes{}
			if err := NetworkRevert(t.Context(), sc, sweeper, []string{IfupManager}, slog.New(slog.DiscardHandler)); err != nil {
				t.Fatal(err)
			}
			if sc.has("unmask", "networking.service") || sc.has("enable", "--now", "networking.service") || sc.has("restart", "networking.service") {
				t.Errorf("touched already-restored networking.service: %v", sc.calls)
			}
			if sc.has("mask", "--now", "networking.service") || sc.has("enable", "--now", NetworkdSocket, NetworkdUnit) {
				t.Errorf("rolled back already-restored networking.service: %v", sc.calls)
			}
			if !sc.has("unmask", ifupTemplate) {
				t.Errorf("did not unmask still-masked template: %v", sc.calls)
			}
			if sweeper.swept {
				t.Error("swept routes on already-restored no-op")
			}
		})
	}
}

func TestNetworkRevertIfupdownUnmaskedInactiveIsNotRestored(t *testing.T) {
	tempCloudInitDropIn(t)
	tempIfupdown2Dir(t, false)
	tempIfupInterfaces(t, map[string]string{
		"interfaces": "auto dum0\n",
	})

	for _, active := range []string{"inactive", "activating"} {
		t.Run("same boot with "+active+" takes Case A", func(t *testing.T) {
			tempIfupStateFile(t, "lo=lo\ndum0=dum0\n")
			sc := &fakeSystemctl{
				enabled: map[string]string{
					"networking.service": "enabled",
					ifupTemplate:         "static",
				},
				active: map[string]string{"networking.service": active},
			}
			sweeper := &fakeRoutes{}
			if err := NetworkRevert(t.Context(), sc, sweeper, []string{IfupManager}, slog.New(slog.DiscardHandler)); err != nil {
				t.Fatal(err)
			}
			if !sc.has("enable", "--now", "networking.service") || !sc.has("restart", "networking.service") || !sweeper.swept {
				t.Errorf("unmasked %s unit did not take Case A: calls=%v swept=%v", active, sc.calls, sweeper.swept)
			}
		})

		t.Run("missing ifstate with "+active+" takes Case B", func(t *testing.T) {
			tempIfupStateFile(t, "")
			sc := &fakeSystemctl{
				enabled: map[string]string{"networking.service": "enabled"},
				active:  map[string]string{"networking.service": active},
			}
			auto, manual := SplitManualRevert(t.Context(), sc, []string{IfupManager})
			if len(auto) != 0 || !slices.Equal(manual, []string{IfupManager}) {
				t.Fatalf("SplitManualRevert = (%v, %v), want manual=[networking]", auto, manual)
			}
			sweeper := &fakeRoutes{}
			if err := NetworkRevert(t.Context(), sc, sweeper, []string{IfupManager}, slog.New(slog.DiscardHandler)); err != nil {
				t.Fatal(err)
			}
			if sc.has("disable", "--now", NetworkdSocket, NetworkdUnit) || sc.has("restart", "networking.service") || sweeper.swept {
				t.Errorf("unmasked %s unit without ifstate touched networkd: %v", active, sc.calls)
			}
		})
	}
}

func TestIfupUnitEscapesLikeSystemdEscape(t *testing.T) {
	for in, want := range map[string]string{
		"eth0":    "ifup@eth0.service",
		"lan-1":   `ifup@lan\x2d1.service`,
		".hidden": `ifup@\x2ehidden.service`,
		"br.10":   "ifup@br.10.service",
	} {
		if got := ifupUnit(in); got != want {
			t.Errorf("ifupUnit(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUnmaskPurgedManagers(t *testing.T) {
	saved := SystemUnitDirs
	t.Cleanup(func() { SystemUnitDirs = saved })

	t.Run("unmasks purged managers and keeps still-installed masked units", func(t *testing.T) {
		vendorDir := t.TempDir()
		etcDir := t.TempDir()
		SystemUnitDirs = []string{vendorDir, etcDir}
		if err := os.WriteFile(filepath.Join(vendorDir, "cockpit.socket"), []byte("[Socket]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, unit := range []string{
			"NetworkManager.service",
			"NetworkManager-wait-online.service",
			"networking.service",
			ifupTemplate,
			"ifupdown-wait-online.service",
			"cockpit.socket",
		} {
			if err := os.Symlink("/dev/null", filepath.Join(etcDir, unit)); err != nil {
				t.Fatal(err)
			}
		}
		// A 0-byte regular file is also a systemd mask and has no real unit file.
		if err := os.WriteFile(filepath.Join(etcDir, "connman.service"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		sc := &fakeSystemctl{
			enabled: map[string]string{
				"NetworkManager.service":             "masked",
				"NetworkManager-wait-online.service": "masked",
				"networking.service":                 "masked",
				ifupTemplate:                         "masked",
				"ifupdown-wait-online.service":       "masked",
				"connman.service":                    "masked",
				"netplan.service":                    "masked-runtime",
				"cockpit.socket":                     "masked",
				"dhcpcd.service":                     "disabled",
			},
		}
		var logged strings.Builder
		err := UnmaskPurgedManagers(t.Context(), sc, []string{"NetworkManager", "NetworkManager-wait-online", UnitName(IfupManager), ifupWaitOnline, "cockpit.socket"},
			slog.New(slog.NewTextHandler(&logged, nil)))
		if err != nil {
			t.Fatalf("UnmaskPurgedManagers returned error: %v", err)
		}
		for _, want := range []string{
			"NetworkManager.service",
			"NetworkManager-wait-online.service",
			"networking.service",
			ifupTemplate,
			"ifupdown-wait-online.service",
			"connman.service",
		} {
			if !sc.has("unmask", want) {
				t.Errorf("did not unmask purged %s; calls = %v", want, sc.calls)
			}
		}
		for _, keep := range []string{"cockpit.socket", "dhcpcd.service", "netplan.service"} {
			if sc.has("unmask", keep) {
				t.Errorf("unexpectedly unmasked %s; calls = %v", keep, sc.calls)
			}
		}
		for _, call := range sc.calls {
			if len(call) > 0 && call[0] == "is-active" {
				t.Errorf("unexpected is-active call: %v", call)
			}
		}
		if !strings.Contains(logged.String(), "unmasked purged network manager units") {
			t.Errorf("log = %q, want unmask log line", logged.String())
		}
	})

	t.Run("unmasks purged managers even when takeover record list is empty", func(t *testing.T) {
		SystemUnitDirs = []string{t.TempDir()}
		sc := &fakeSystemctl{
			enabled: map[string]string{
				"NetworkManager.service": "masked",
				"networking.service":     "masked",
				ifupTemplate:             "masked",
			},
		}
		if err := UnmaskPurgedManagers(t.Context(), sc, nil, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatalf("UnmaskPurgedManagers(nil) returned error: %v", err)
		}
		for _, want := range []string{"NetworkManager.service", "networking.service", ifupTemplate} {
			if !sc.has("unmask", want) {
				t.Errorf("did not unmask %s; calls = %v", want, sc.calls)
			}
		}
	})

	t.Run("returns nil when no queried unit files exist", func(t *testing.T) {
		SystemUnitDirs = []string{t.TempDir()}
		sc := &fakeSystemctl{}
		if err := UnmaskPurgedManagers(t.Context(), sc, nil, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatalf("UnmaskPurgedManagers(empty) = %v, want nil", err)
		}
		if len(sc.calls) != 1 || sc.calls[0][0] != "list-unit-files" {
			t.Errorf("calls = %v, want single list-unit-files call", sc.calls)
		}
	})

	t.Run("reports list-unit-files errors and cancelled context", func(t *testing.T) {
		SystemUnitDirs = []string{t.TempDir()}
		var units []string
		for _, name := range NetworkManagers {
			units = append(units, UnitName(name))
			if name == IfupManager {
				units = append(units, ifupTemplate)
			}
		}
		key := strings.Join(append([]string{"list-unit-files", "--no-legend", "--plain"}, units...), " ")
		sc := &fakeSystemctl{
			fail: map[string]error{key: errors.New("dbus unavailable")},
		}
		if err := UnmaskPurgedManagers(t.Context(), sc, nil, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "list unit files") {
			t.Errorf("err = %v, want list unit files error", err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := UnmaskPurgedManagers(ctx, &fakeSystemctl{}, nil, slog.New(slog.DiscardHandler)); !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled err = %v, want context.Canceled", err)
		}
	})

	t.Run("continues after an unmask error and returns it", func(t *testing.T) {
		SystemUnitDirs = []string{t.TempDir()}
		sc := &fakeSystemctl{
			enabled: map[string]string{
				"NetworkManager.service": "masked",
				"networking.service":     "masked",
			},
			fail: map[string]error{
				"unmask NetworkManager.service": errors.New("permission denied"),
			},
		}
		err := UnmaskPurgedManagers(t.Context(), sc, []string{"NetworkManager", IfupManager}, slog.New(slog.DiscardHandler))
		if err == nil || !strings.Contains(err.Error(), "unmask NetworkManager.service") {
			t.Fatalf("err = %v, want unmask NetworkManager.service error", err)
		}
		if !sc.has("unmask", "networking.service") {
			t.Errorf("did not continue to unmask networking.service after error; calls = %v", sc.calls)
		}
	})
}

type fakeNetworkdCmd struct {
	calls []string
}

func (f *fakeNetworkdCmd) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	return nil, nil
}

func TestQuarantineRestoreAndNetworkRevertForeign(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	netDir := filepath.Join(root, "etc-network")
	backupDir := filepath.Join(root, "backup")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Owned units, dotfile, .link, and /dev/null mask stay untouched.
	for name, content := range map[string]string{
		"00-ostiole-eth0.network":      "[Match]\nName=eth0\n",
		network.NetworkdCatchAll:       "[Match]\nName=*\n\n[Link]\nUnmanaged=yes\n",
		".05-eth0.network.linode-last": "linode state",
		"10-rename.link":               "[Match]\n",
		"05-eth0.network":              "[Match]\nName=eth0\n# original\n",
		"10-br0.netdev":                "[NetDev]\nName=br0\n",
	} {
		if err := os.WriteFile(filepath.Join(netDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/dev/null", filepath.Join(netDir, "80-masked.network")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/some/external/unit.network", filepath.Join(netDir, "06-link.network")); err != nil {
		t.Fatal(err)
	}

	got, err := QuarantineForeignNetworkd(netDir, backupDir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("QuarantineForeignNetworkd: %v", err)
	}
	want := []string{"05-eth0.network", "06-link.network", "10-br0.netdev"}
	if !slices.Equal(got, want) {
		t.Fatalf("quarantined = %v, want %v", got, want)
	}
	info, err := os.Stat(backupDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("backupDir mode = %v, err=%v, want 0700", info, err)
	}
	// Symlink target preserved verbatim without following.
	if target, err := os.Readlink(filepath.Join(backupDir, "06-link.network")); err != nil || target != "/some/external/unit.network" {
		t.Errorf("symlink target in backup = %q, %v", target, err)
	}
	// Dotfile, .link, owned units, and /dev/null mask remain in netDir.
	for _, kept := range []string{"00-ostiole-eth0.network", network.NetworkdCatchAll, ".05-eth0.network.linode-last", "10-rename.link", "80-masked.network"} {
		if _, err := os.Lstat(filepath.Join(netDir, kept)); err != nil {
			t.Errorf("expected %s to remain in netDir: %v", kept, err)
		}
	}

	// Simulate provider boot helper rewriting 05-eth0.network and re-running quarantine:
	// the original pre-handover backup must NOT be overwritten.
	if err := os.WriteFile(filepath.Join(netDir, "05-eth0.network"), []byte("# rewritten at boot\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := QuarantineForeignNetworkd(netDir, backupDir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("second QuarantineForeignNetworkd: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(netDir, "05-eth0.network")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("rewritten 05-eth0.network still in netDir: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(backupDir, "05-eth0.network"))
	if err != nil || !strings.Contains(string(raw), "# original") {
		t.Errorf("backup overwritten on re-takeover: %q, %v", string(raw), err)
	}

	// NetworkRevertForeign removes owned units, restores foreign units, enables networkd, and reloads.
	sc := &fakeSystemctl{}
	cmd := &fakeNetworkdCmd{}
	nd := &network.Networkd{Dir: netDir, Cmd: cmd}
	restored, err := NetworkRevertForeign(t.Context(), sc, nd, netDir, backupDir, append(want, "../evil.network"), []string{"eth0", "eth1"}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NetworkRevertForeign: %v", err)
	}
	if !slices.Equal(restored, want) {
		t.Errorf("restored = %v, want %v", restored, want)
	}
	for _, gone := range []string{"00-ostiole-eth0.network", network.NetworkdCatchAll} {
		if _, err := os.Lstat(filepath.Join(netDir, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("owned unit %s still present after revert: %v", gone, err)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(netDir, "05-eth0.network")); err != nil || !strings.Contains(string(raw), "# original") {
		t.Errorf("restored 05-eth0.network = %q, %v", string(raw), err)
	}
	if _, err := os.Stat(backupDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("empty backupDir was not removed: %v", err)
	}
	if !sc.has("enable", "--now", NetworkdSocket, NetworkdUnit) {
		t.Errorf("systemctl calls = %v, want enable --now networkd", sc.calls)
	}
	if !slices.Contains(cmd.calls, "networkctl reload") || !slices.Contains(cmd.calls, "networkctl reconfigure eth0 eth1") {
		t.Errorf("networkctl calls = %v", cmd.calls)
	}
}

func TestRemoveOwnedNetworkdUnitsRemovesBothPrefixAndCatchAll(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, f := range []string{"00-ostiole-eth0.network", network.NetworkdCatchAll, "05-eth1.network"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	n, err := RemoveOwnedNetworkdUnits(dir)
	if err != nil || n != 2 {
		t.Fatalf("RemoveOwnedNetworkdUnits = (%d, %v), want (2, nil)", n, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "05-eth1.network")); err != nil {
		t.Errorf("foreign unit removed: %v", err)
	}
}

func TestCopyRegularUnitFilePreservesModeOwnerAndRefusesSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := filepath.Join(dir, "05-src.netdev")
	dst := filepath.Join(dir, "05-dst.netdev")
	wantBody := "[NetDev]\nName=vx0\nKind=dummy\n"
	if err := os.WriteFile(src, []byte(wantBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src, 0o640); err != nil {
		t.Fatal(err)
	}
	// If the test can change uid or gid (root or a supplementary group), verify
	// that copyRegularUnitFile preserves the non-default ownership.
	if os.Geteuid() == 0 {
		_ = os.Chown(src, 1, 1)
	} else if groups, err := os.Getgroups(); err == nil {
		egid := os.Getegid()
		for _, g := range groups {
			if g != egid {
				if os.Chown(src, -1, g) == nil {
					break
				}
			}
		}
	}
	srcInfo, err := os.Lstat(src)
	if err != nil {
		t.Fatal(err)
	}
	srcStat := srcInfo.Sys().(*syscall.Stat_t)

	if err := copyRegularUnitFile(src, dst); err != nil {
		t.Fatalf("copyRegularUnitFile: %v", err)
	}
	if _, err := os.Lstat(src); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("source still present after copy: %v", err)
	}
	dstInfo, err := os.Lstat(dst)
	if err != nil {
		t.Fatalf("stat dst: %v", err)
	}
	if dstInfo.Mode().Perm() != 0o640 {
		t.Errorf("dst mode = %04o, want 0640", dstInfo.Mode().Perm())
	}
	dstStat := dstInfo.Sys().(*syscall.Stat_t)
	if dstStat.Uid != srcStat.Uid || dstStat.Gid != srcStat.Gid {
		t.Errorf("dst owner = %d:%d, want %d:%d", dstStat.Uid, dstStat.Gid, srcStat.Uid, srcStat.Gid)
	}
	gotBody, err := os.ReadFile(dst)
	if err != nil || string(gotBody) != wantBody {
		t.Errorf("dst content = %q, %v", string(gotBody), err)
	}

	// A source that has become a symlink by the time it is opened must be refused.
	target := filepath.Join(dir, "real.network")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "06-swapped.network")
	if err := os.Symlink(target, sym); err != nil {
		t.Fatal(err)
	}
	symDst := filepath.Join(dir, "06-dst.network")
	if err := copyRegularUnitFile(sym, symDst); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("copyRegularUnitFile(symlink) = %v, want ELOOP", err)
	}
	if _, err := os.Lstat(symDst); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("symlink copy created dst: %v", err)
	}
	if _, err := os.Lstat(sym); err != nil {
		t.Errorf("refused symlink source removed: %v", err)
	}

	// A non-regular file (FIFO) does not block and is refused.
	fifo := filepath.Join(dir, "07-fifo.network")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	fifoDst := filepath.Join(dir, "07-dst.network")
	if err := copyRegularUnitFile(fifo, fifoDst); err == nil {
		t.Fatal("copyRegularUnitFile(fifo) succeeded, want error")
	}
	if _, err := os.Lstat(fifo); err != nil {
		t.Errorf("refused fifo source removed: %v", err)
	}
}

func TestRemoveForeignNetworkd(t *testing.T) {
	t.Parallel()
	netDir := t.TempDir()
	removedDir := filepath.Join(t.TempDir(), NetworkdRemovedDir)

	// Missing source returns os.ErrNotExist without creating removedDir.
	if err := RemoveForeignNetworkd(netDir, removedDir, "05-missing.network"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing source err = %v, want os.ErrNotExist", err)
	}
	if _, err := os.Lstat(removedDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("removedDir created for missing source: %v", err)
	}

	// Invalid names, dotfiles and Ostiole's own units are refused.
	for _, bad := range []string{
		"", ".", "..", "../05-a.network", "sub/05-a.network", `sub\05-a.network`,
		".05-dot.network", "00-ostiole-eth0.network", network.NetworkdCatchAll, "10-nic.link",
	} {
		if err := RemoveForeignNetworkd(netDir, removedDir, bad); err == nil {
			t.Errorf("RemoveForeignNetworkd(%q) = nil, want error", bad)
		}
	}

	// Regular file moves to 0700 removedDir and a newer copy replaces an older one.
	if err := os.WriteFile(filepath.Join(netDir, "05-eth0.network"), []byte("first"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := RemoveForeignNetworkd(netDir, removedDir, "05-eth0.network"); err != nil {
		t.Fatalf("first RemoveForeignNetworkd: %v", err)
	}
	dirInfo, err := os.Stat(removedDir)
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Errorf("removedDir mode = %v, %v, want 0700", dirInfo, err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "05-eth0.network"), []byte("second"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := RemoveForeignNetworkd(netDir, removedDir, "05-eth0.network"); err != nil {
		t.Fatalf("second RemoveForeignNetworkd: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(removedDir, "05-eth0.network"))
	if err != nil || string(raw) != "second" {
		t.Errorf("replaced copy = %q, %v, want second", string(raw), err)
	}

	// Symlink moves as a symlink without following.
	if err := os.Symlink("/some/target.network", filepath.Join(netDir, "06-link.network")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveForeignNetworkd(netDir, removedDir, "06-link.network"); err != nil {
		t.Fatalf("symlink RemoveForeignNetworkd: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(removedDir, "06-link.network")); err != nil || target != "/some/target.network" {
		t.Errorf("moved symlink target = %q, %v", target, err)
	}
}

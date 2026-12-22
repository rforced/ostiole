// Package install puts Ostiole on a systemd host: binary, units, config
// directory, competitor detection, the takeover that makes Ostiole the
// only firewall, and the handover that gives systemd-networkd the
// addresses. It also carries the shell installer the documentation tells
// people to pipe into sh.
package install

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ostiole/internal/atomicfile"
	"ostiole/internal/auth"
	"ostiole/internal/backup"
	"ostiole/internal/journald"
	"ostiole/internal/logfile"
	"ostiole/internal/logging"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/procgroup"
	"ostiole/internal/store"
	"ostiole/internal/sysctl"
	"ostiole/internal/timezone"
)

// LogDropInDirs are the unit drop-in directories the level cap is
// written into, in the form ReadWritePaths= takes: the leading dash means
// "only if it exists", though `ostiole install` creates every one of
// them.
func LogDropInDirs() []string {
	out := make([]string, 0, len(logging.Units))
	for _, u := range logging.Units {
		out = append(out, "-"+u.Dir(""))
	}
	return out
}

// Layout says where things go. Tests point it at temp directories.
type Layout struct {
	BinDir    string
	UnitDir   string
	ConfigDir string
	// BackupDir is where backup crons write; empty makes none.
	BackupDir string
	// LogDir holds the log files, which the unit's LogsDirectory makes.
	LogDir string
	// NetworkdConfDir takes the drop-in that keeps networkd off the policy
	// routing rules; empty writes none.
	NetworkdConfDir string
	// NetworkdDir overrides NetworkdUnitDir in tests.
	NetworkdDir string
	// Registry lists the repositories the install script added. The script
	// writes it under this literal path whatever the configuration
	// directory is, so a purge removes it on its own; empty leaves it.
	Registry  string
	Leftovers Leftovers
}

// Leftovers is what Ostiole puts on the host outside its own directories.
// Only a purge removes it; a plain uninstall leaves all of it running.
// Units are the services' units, a template ending in "@.service"; Files
// are globs of the files they read; Unmask are the distribution's units
// Ostiole masked to run its own; Resolv is the resolv.conf dnsmasq took
// over. State, Binaries beside the ostiole binary and User are the
// services' state, programs and account.
type Leftovers struct {
	Units  []string
	Files  []string
	Unmask []string
	// StockUnits names, for a unit in Unmask, the files its package puts it
	// in. A purge leaves the package, so while one of them is on the host
	// the unit stays masked.
	StockUnits map[string][]string
	Resolv     string
	State      []string
	Binaries   []string
	User       string
}

// StaysMasked lists the units of Unmask that a purge leaves masked: those
// that are masked in unitDir, a link to /dev/null, and whose package still
// has their unit file on the host. A unit nobody masked is not one.
func (l Leftovers) StaysMasked(unitDir string) []string {
	var out []string
	for _, unit := range l.Unmask {
		if target, err := os.Readlink(filepath.Join(unitDir, unit)); err == nil && target == "/dev/null" &&
			slices.ContainsFunc(l.StockUnits[unit], exists) {
			out = append(out, unit)
		}
	}
	return out
}

// DefaultLeftovers names them on a router.
func DefaultLeftovers() Leftovers {
	return Leftovers{
		Units: []string{"ostiole-dnsmasq.service", "ostiole-unbound.service", "ostiole-chronyd.service",
			"ostiole-miniupnpd.service", "ostiole-proxy.service", "ostiole-hostapd@.service",
			"ostiole-pppoe@.service", "ostiole-tailscaled.service", "ostiole-openvpn@.service"},
		Files: []string{"/etc/dnsmasq.d/ostiole.*", "/etc/unbound/ostiole.conf", "/etc/chrony/ostiole.conf",
			"/etc/chrony/.ostiole-check.conf", "/etc/miniupnpd/ostiole.conf", "/etc/ppp/peers/ostiole-*",
			"/etc/sysusers.d/ostiole-proxy.conf", sysctl.ConfFile, BluetoothConfFile, ProtocolsConfFile,
			CoredumpConfFile, journald.ConfFile},
		Unmask: slices.Concat([]string{"dnsmasq.service", "systemd-resolved.service", "unbound.service",
			"miniupnpd.service", "tailscaled.service", "hostapd.service", "bluetooth.service",
			"chronyd.service", "chrony.service", "chronyd-restricted.service", "systemd-timesyncd.service",
			"ntpd.service", "ntpsec.service", "openntpd.service", "ntpd-rs.service"}, KdumpUnits, ScriptMaskOnly()),
		// The package enables its unit when it installs on Debian and Ubuntu,
		// and the next boot would run a stock tailscaled that talks to Tailscale.
		StockUnits: map[string][]string{"tailscaled.service": {"/usr/lib/systemd/system/tailscaled.service", "/lib/systemd/system/tailscaled.service"}},
		Resolv:     "/etc/resolv.conf",
		State: []string{"/var/lib/ostiole-proxy", "/var/lib/tailscale", "/var/cache/tailscale",
			"/var/lib/dnsmasq/ostiole.leases", "/run/ostiole-openvpn"},
		Binaries: []string{"ostiole-proxy"},
		User:     "ostiole-proxy",
	}
}

// ScriptMaskOnly lists the units install.sh masks for Ostiole's own
// updates and drive checks, every package manager's line together.
func ScriptMaskOnly() []string {
	var out []string
	for line := range strings.SplitSeq(Script, "\n") {
		_, rest, ok := strings.Cut(line, `MASK_ONLY="`)
		if !ok {
			continue
		}
		units, _, _ := strings.Cut(rest, `"`)
		for u := range strings.FieldsSeq(units) {
			if !slices.Contains(out, u) {
				out = append(out, u)
			}
		}
	}
	return out
}

// DefaultLayout is the production layout.
func DefaultLayout() Layout {
	return Layout{BinDir: "/usr/local/bin", UnitDir: "/etc/systemd/system", ConfigDir: "/etc/ostiole",
		BackupDir: backup.Dir, LogDir: logfile.Dir, NetworkdConfDir: "/etc/systemd/networkd.conf.d",
		Registry: "/etc/ostiole/added-repos", Leftovers: DefaultLeftovers()}
}

// NetworkdConfFile is the drop-in's name in NetworkdConfDir.
const NetworkdConfFile = "ostiole.conf"

// NetworkdConf keeps networkd from deleting ip rules it did not make.
// Policy routing's are Ostiole's, and networkd drops every one of them
// whenever it reconfigures any link, which an apply does: rules sent
// through a gateway would take the main table until the next probe.
// networkd reads it when it starts.
const NetworkdConf = `# Ostiole: policy routing's ip rules are Ostiole's to keep.
[Network]
ManageForeignRoutingPolicyRules=no
`

// Binary is the installed executable path.
func (l Layout) Binary() string { return filepath.Join(l.BinDir, "ostiole") }

// DefaultListen is where the web UI listens unless told otherwise.
var DefaultListen = ":" + strconv.Itoa(model.DefaultWebPort)

// Listen reads the address the installed daemon unit serves the UI on, or
// "" when there is no unit or it names none. An install that is not told
// where to listen keeps this, so an update or a repair never moves the UI.
func Listen(lay Layout) string {
	raw, err := os.ReadFile(filepath.Join(lay.UnitDir, DaemonUnit))
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "--listen" && i+1 < len(fields) {
				return fields[i+1]
			}
			if v, ok := strings.CutPrefix(f, "--listen="); ok {
				return v
			}
		}
	}
	return ""
}

// Installed reports whether the daemon's unit is on disk.
func Installed(lay Layout) bool {
	_, err := os.Stat(filepath.Join(lay.UnitDir, DaemonUnit))
	return err == nil
}

// Unit names.
const (
	FirewallUnit = "ostiole-firewall.service"
	DaemonUnit   = "ostiole.service"
)

// NetworkdUnitDir is where Ostiole writes its networkd units.
const NetworkdUnitDir = "/etc/systemd/network"

// NetworkdUnit is the service Ostiole hands networking to; NetworkdSocket
// activates it on demand.
const (
	NetworkdUnit   = "systemd-networkd.service"
	NetworkdSocket = "systemd-networkd.socket"
)

// Systemctl runs systemctl; swapped for a fake in tests.
type Systemctl interface {
	Run(ctx context.Context, args ...string) (string, error)
}

// ExecSystemctl runs the real systemctl.
type ExecSystemctl struct{}

// Run implements Systemctl.
//
// SYSTEMCTL_SKIP_SYSV stops systemctl syncing a unit that also has an
// init.d script with update-rc.d or chkconfig. That sync runs in the
// caller's own mount namespace, and the daemon's is read-only under
// ProtectSystem=strict, so disabling ufw on Ubuntu failed with
// "update-rc.d: error: Read-only file system" before anything was
// disabled at all. The rc symlinks it would have removed do nothing on a
// systemd router: a native unit exists for every one of them, and the
// ones Ostiole touches are masked as well as disabled.
func (ExecSystemctl) Run(ctx context.Context, args ...string) (string, error) {
	out, err := systemctlCmd(ctx, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func systemctlCmd(ctx context.Context, args ...string) *exec.Cmd {
	cmd := procgroup.Command(ctx, "systemctl", args...)
	cmd.Env = append(os.Environ(), "SYSTEMCTL_SKIP_SYSV=1")
	return cmd
}

// Options tunes the installation.
type Options struct {
	// Source is the executable to install; empty means the running one.
	Source string
	// Listen is the daemon's listen address, e.g. ":9443". Empty keeps
	// what the installed unit has, else DefaultListen.
	Listen string
	// Run executes helper commands (timedatectl); nil means real ones.
	Run Runner
	// SysctlFile is where router sysctls are persisted; empty means the
	// default, "-" skips it (tests).
	SysctlFile string
	// Timezone is the zone the router is set to; empty means UTC, "-" leaves
	// the clock alone (tests).
	Timezone string
	// BluetoothFile is where the modprobe drop-in that blocks Bluetooth is
	// written; empty means the default, "-" skips it (tests).
	BluetoothFile string
	// ProtocolsFile and CoredumpFile are where the drop-ins that block
	// unused socket families and stored core dumps are written; empty
	// means the default, "-" skips one (tests).
	ProtocolsFile string
	CoredumpFile  string
}

// Report describes what Install did.
type Report struct {
	Binary string
	Units  []string
	// Sysctl is the persisted sysctl file, or "".
	Sysctl string
	// Timezone is the zone the clock was set to, or "".
	Timezone string
	// Bluetooth is the drop-in that blocks it, or "".
	Bluetooth string
}

// WriteUnits writes the firewall's and the daemon's units and the
// directories the daemon's unit opens, then reloads systemd. It enables,
// starts and restarts nothing: a self-update runs it before restarting
// into the new binary, so the new version starts under its own units.
func WriteUnits(ctx context.Context, sc Systemctl, lay Layout, opts Options) ([]string, error) {
	if opts.Listen == "" {
		opts.Listen = Listen(lay)
	}
	if opts.Listen == "" {
		opts.Listen = DefaultListen
	}
	if err := os.MkdirAll(lay.UnitDir, 0o755); err != nil { //nolint:gosec // systemd unit dir must be world-readable
		return nil, err
	}
	// A directory that appears after the daemon started is not in its
	// mount namespace, so it would stay read-only until a restart. The
	// level caps go in each unit's drop-in directory.
	for _, u := range logging.Units {
		dir := filepath.Join(lay.UnitDir, u.Name+".d")
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // systemd reads these
			return nil, err
		}
	}
	// 0700: a backup holds tunnel keys, and possibly password hashes.
	if lay.BackupDir != "" {
		if err := os.MkdirAll(lay.BackupDir, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", lay.BackupDir, err)
		}
		if err := os.Chmod(lay.BackupDir, 0o700); err != nil { //nolint:gosec // a directory needs its search bit
			return nil, err
		}
	}
	if lay.NetworkdConfDir != "" {
		if err := os.MkdirAll(lay.NetworkdConfDir, 0o755); err != nil { //nolint:gosec // networkd reads this
			return nil, err
		}
		path := filepath.Join(lay.NetworkdConfDir, NetworkdConfFile)
		if err := atomicfile.Write(path, []byte(NetworkdConf), 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", path, err)
		}
	}
	var names []string
	for name, content := range Units(lay, opts) {
		if err := atomicfile.Write(filepath.Join(lay.UnitDir, name), []byte(content), 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", name, err)
		}
		names = append(names, name)
	}
	slices.Sort(names)
	if _, err := sc.Run(ctx, "daemon-reload"); err != nil {
		return nil, fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	return names, nil
}

// Install copies the binary, writes the units, and enables them. It never
// touches competing firewalls; that is Takeover's job, once a ruleset is
// in the kernel.
func Install(ctx context.Context, sc Systemctl, lay Layout, opts Options, log *slog.Logger) (*Report, error) {
	src := opts.Source
	if src == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		src = exe
	}
	rep := &Report{Binary: lay.Binary()}

	if err := os.MkdirAll(lay.ConfigDir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", lay.ConfigDir, err)
	}
	if err := closeToOthers(lay.ConfigDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(lay.BinDir, 0o755); err != nil { //nolint:gosec // system bin dir must be world-readable
		return nil, err
	}
	// A binary already in a system bin directory — where the install
	// script puts it before running this — is used where it is; anything
	// else (a downloaded copy in $HOME, say) is copied into place so
	// systemd and SELinux accept it.
	if InSystemBinDir(src) {
		lay.BinDir = filepath.Dir(src)
		rep.Binary = lay.Binary()
		log.Info("using the binary where it is", "path", src)
	} else if same, err := sameFile(src, lay.Binary()); err != nil {
		return nil, err
	} else if !same {
		if err := copyFile(src, lay.Binary(), 0o755); err != nil {
			return nil, fmt.Errorf("install binary: %w", err)
		}
		log.Info("installed binary", "path", lay.Binary())
	}

	run := opts.Run
	if run == nil {
		run = ExecRunner{}
	}
	units, err := WriteUnits(ctx, sc, lay, opts)
	if err != nil {
		return nil, err
	}
	rep.Units = units
	if opts.SysctlFile != "-" {
		if err := sysctl.Persist(opts.SysctlFile); err != nil {
			log.Warn("could not persist router sysctls", "err", err)
		} else {
			rep.Sysctl = opts.SysctlFile
			if rep.Sysctl == "" {
				rep.Sysctl = sysctl.ConfFile
			}
		}
		// Persisted only. They take effect when the firewall unit, started
		// below, has loaded a ruleset: `ostiole load` turns them on after
		// it, so this router never forwards before it filters.
	}
	// A router has no use for Bluetooth, and a wifi card usually carries a
	// controller for it on the same chip.
	if opts.BluetoothFile != "-" {
		if err := BlockBluetooth(ctx, run, opts.BluetoothFile); err != nil {
			log.Warn("could not block Bluetooth", "err", err)
		} else {
			rep.Bluetooth = opts.BluetoothFile
			if rep.Bluetooth == "" {
				rep.Bluetooth = BluetoothConfFile
			}
			log.Info("Bluetooth blocked", "file", rep.Bluetooth)
		}
	}
	if err := writeDropIns(opts); err != nil {
		log.Warn("could not block unused socket families and stored core dumps", "err", err)
	}
	if err := MaskKdump(ctx, sc); err != nil {
		log.Warn("could not mask kdump", "err", err)
	}
	// A firewall's output is timestamps, and they are read next to other
	// machines' timestamps, so Ostiole takes the clock to UTC along with
	// everything else it takes over. The configuration can move it later.
	if opts.Timezone != "-" {
		zone := opts.Timezone
		if zone == "" {
			zone = timezone.Default
		}
		if err := (timezone.System{Run: run}).Apply(ctx, zone); err != nil {
			log.Warn("could not set the timezone; the clock reads as it did before", "zone", zone, "err", err)
		} else {
			rep.Timezone = zone
			log.Info("timezone set", "zone", zone)
		}
	}
	if out, err := sc.Run(ctx, "enable", FirewallUnit); err != nil {
		return nil, fmt.Errorf("enable %s: %w: %s", FirewallUnit, err, out)
	}
	if out, err := sc.Run(ctx, "enable", "--now", DaemonUnit); err != nil {
		return nil, fmt.Errorf("enable %s: %w: %s", DaemonUnit, err, out)
	}
	log.Info("services enabled", "units", rep.Units)
	return rep, nil
}

// closeToOthers takes everybody else's access off dir and the
// directories in it. MkdirAll leaves one that was there at the mode it
// found, and the configuration holds keys. The proxy's group keeps the
// way through that services.Setup gives it.
func closeToOthers(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	paths := []string{dir}
	for _, e := range entries {
		if e.IsDir() {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	for _, p := range paths {
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if perm := info.Mode().Perm(); perm&0o007 != 0 {
			if err := os.Chmod(p, perm&^0o007); err != nil {
				return err
			}
		}
	}
	return nil
}

// Units renders the systemd units.
func Units(lay Layout, opts Options) map[string]string {
	bin := lay.Binary()
	cfg := lay.ConfigDir
	backend := "auto"
	rw := cfg + " " + NetworkdUnitDir + " " + lay.BinDir +
		" -/etc/dnsmasq.d -/etc/unbound -/etc/resolv.conf -/etc/ppp -/etc/miniupnpd -/etc/chrony" +
		" -/etc/ssh/sshd_config.d -/etc/cloud/cloud.cfg.d -/etc/systemd/journald.conf.d" +
		" " + strings.Join(LogDropInDirs(), " ")
	if lay.BackupDir != "" {
		rw += " -" + lay.BackupDir
	}
	firewall := firewallUnit(cfg, bin+" --config-dir "+cfg+" load")

	daemon := fmt.Sprintf(`[Unit]
Description=Ostiole firewall management UI and API
Documentation=https://github.com/rforced/ostiole
After=network.target %s
Wants=%s

[Service]
Type=simple
ExecStart=%s --config-dir %s --network-backend %s serve --tls --listen %s
Restart=on-failure
RestartSec=2

ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=%s
LogsDirectory=ostiole
LogsDirectoryMode=0700
PrivateTmp=yes
ProtectControlGroups=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
NoNewPrivileges=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
ProtectKernelLogs=yes
ProtectHostname=yes
SystemCallFilter=~@obsolete @cpu-emulation @debug @swap @reboot @raw-io @mount
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
`, FirewallUnit, FirewallUnit, bin, cfg, backend, opts.Listen, rw)

	return map[string]string{FirewallUnit: firewall, DaemonUnit: daemon}
}

// FirewallUnitUnmanaged is the firewall's unit once the daemon is gone. It
// loads the saved ruleset with nft, an absolute path, and needs no
// Ostiole binary.
func FirewallUnitUnmanaged(nft, configDir string) string {
	return firewallUnit(configDir, nft+" -f "+filepath.Join(configDir, store.RulesetFile))
}

func firewallUnit(configDir, load string) string {
	return fmt.Sprintf(`[Unit]
Description=Ostiole firewall ruleset (loaded before networking)
Documentation=https://github.com/rforced/ostiole
DefaultDependencies=no
RequiresMountsFor=%s
After=local-fs.target systemd-sysctl.service
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s
ExecReload=%s

[Install]
WantedBy=multi-user.target
`, configDir, load, load)
}

// Service is the state of a systemd unit that competes with Ostiole.
type Service struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // firewall or network
	Active  string `json:"active"`
	Enabled string `json:"enabled"`
}

// Conflicts reports whether the service is running or would start at boot.
func (s Service) Conflicts() bool {
	return s.Active == "active" || s.Active == "activating" || s.Enabled == "enabled"
}

// Known competitors. Network managers are reported only; Ostiole does not
// disable them until its own network backend is in place on the host.
var (
	FirewallServices = []string{"firewalld", "ufw", "nftables", "iptables", "ip6tables", "netfilter-persistent", "shorewall", "shorewall6"}
	NetworkServices  = []string{"NetworkManager", "netplan", "dhcpcd", "connman", "networking"}
)

// CompetitorUnits are the units Competitors asks about.
func CompetitorUnits() []string {
	var out []string
	for _, name := range slices.Concat(FirewallServices, NetworkServices) {
		out = append(out, UnitName(name))
	}
	return out
}

// Competitors lists installed competing services and their state.
func Competitors(ctx context.Context, sc Systemctl) ([]Service, error) {
	return CompetitorsIn(ReadUnits(ctx, sc, CompetitorUnits()...)), nil
}

// CompetitorsIn lists the competing services in states ReadUnits was asked
// for along with other units. Debian's networking service is omitted when
// IfupInterfacesFile configures no non-lo links, matching NetworkTakeoverTargets.
func CompetitorsIn(u UnitStates) []Service {
	var out []Service
	for _, group := range []struct {
		kind  string
		names []string
	}{{"firewall", FirewallServices}, {"network", NetworkServices}} {
		for _, name := range group.names {
			unit := UnitName(name)
			if enabled, ok := u.File(unit); ok {
				if name == IfupManager && !readIfupInterfaces(IfupInterfacesFile).hasLinks() {
					continue
				}
				out = append(out, Service{Name: name, Kind: group.kind, Active: u.Active(unit), Enabled: enabled})
			}
		}
	}
	return out
}

// UnitStates is what systemd says about a set of units.
type UnitStates struct {
	read   bool
	files  map[string]string
	active map[string]string
}

// ReadUnits asks systemctl about units in two calls however many there
// are: a call per unit cost the dashboard about a quarter of a second on a
// router. is-enabled takes many units too, but systemd 252 stops at the
// first it has no file for, where list-unit-files leaves it out. is-active
// refuses the whole call over a template (name@.service), so a template
// is only looked for on disk.
func ReadUnits(ctx context.Context, sc Systemctl, units ...string) UnitStates {
	u := UnitStates{files: map[string]string{}, active: map[string]string{}}
	var names, running []string
	for _, n := range units {
		if n == "" || slices.Contains(names, n) {
			continue
		}
		names = append(names, n)
		if !strings.Contains(n, "@.") {
			running = append(running, n)
		}
	}
	if len(names) == 0 {
		return u
	}
	out, err := sc.Run(ctx, append([]string{"list-unit-files", "--no-legend", "--plain"}, names...)...)
	for line := range strings.SplitSeq(out, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && slices.Contains(names, f[0]) {
			u.files[f[0]] = f[1]
		}
	}
	// It exits 1 with nothing to say when none of the units has a file.
	u.read = err == nil || out == "" || len(u.files) > 0
	if len(running) == 0 {
		return u
	}
	out, _ = sc.Run(ctx, append([]string{"is-active"}, running...)...)
	states := strings.Split(strings.TrimSpace(out), "\n")
	if len(states) == len(running) && !slices.ContainsFunc(states, notAState) {
		for i, n := range running {
			u.active[n] = states[i]
		}
		return u
	}
	// Something besides the answers came back: ask each unit on its own.
	for _, n := range running {
		u.active[n] = ActiveState(ctx, sc, n)
	}
	return u
}

// notAState reports whether a line of is-active's answer is anything but
// a state such as active, inactive or deactivating.
func notAState(s string) bool {
	return s == "" || strings.ContainsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && r != '-' })
}

// Read reports whether systemctl answered. When it did not, a unit with no
// file may still be there.
func (u UnitStates) Read() bool { return u.read }

// File is the state of the unit's file (enabled, disabled, static,
// masked…), and false when it has none.
func (u UnitStates) File(unit string) (string, bool) {
	s, ok := u.files[unit]
	return s, ok
}

// Active is what is-active said about the unit, "" when it was not asked.
func (u UnitStates) Active(unit string) string { return u.active[unit] }

// Running reports whether the unit runs, a reload in progress included.
func (u UnitStates) Running(unit string) bool {
	switch u.active[unit] {
	case "active", "reloading":
		return true
	}
	return false
}

// Takeover stops, masks, and disables the named units. A name with no
// suffix is a service.
//
// The mask comes first, and with --now, because it is the half that
// matters and the half that always works: stopping and masking go
// through systemd itself, so they succeed from inside the daemon's
// sandbox and leave a unit that cannot start whatever else happens.
// Disabling only tidies the wants links, and it is the step that can fail
// on a unit with an init script (see ExecSystemctl), so a failure there
// is logged rather than returned once the unit is masked.
func Takeover(ctx context.Context, sc Systemctl, names []string, log *slog.Logger) error {
	var errs []error
	for _, name := range names {
		unit := UnitName(name)
		if out, err := sc.Run(ctx, "mask", "--now", unit); err != nil {
			errs = append(errs, fmt.Errorf("mask %s: %w: %s", unit, err, out))
			continue
		}
		if out, err := sc.Run(ctx, "disable", unit); err != nil {
			log.Warn("unit is masked and stopped but could not be disabled", "unit", unit, "err", err, "out", out)
		}
		log.Info("service masked and stopped", "unit", unit)
	}
	return errors.Join(errs...)
}

// UnitName is name as a systemd unit: a bare name is a service, and a
// name with a suffix (snapd.socket, apt-daily.timer) is left alone.
func UnitName(name string) string {
	if strings.Contains(name, ".") {
		return name
	}
	return name + ".service"
}

// UninstallOptions tunes Uninstall.
type UninstallOptions struct {
	// Purge removes everything Ostiole put on the host, not only its
	// management.
	Purge bool
	// Nft is the nft binary the firewall unit runs once the daemon is
	// gone: a name looked up in PATH, or a path. Empty means "nft".
	Nft string
}

// StopsWithoutDaemon is what a plain uninstall ends, a line each.
var StopsWithoutDaemon = []string{
	"policy routing: multi-WAN failover, gateway groups, per-rule gateways, reply lines, the kill switch and DNS via a gateway stay in the kernel until the next reboot, then are gone",
	"traffic shaping: the queues stay until the next reboot",
	"DNS blocklists and URL, GeoIP and ASN feeds stay as they were at the last apply",
	"certificate renewals stop (sites and the UI's certificate lapse within 90 days) and dynamic DNS stops",
	"OS updates stop (the install removed the distribution's updater)",
	"gateway monitoring, notifications, logs, backups and crons stop",
	"schedules by weekday fall back to UTC after a reboot",
}

// ResumeHint says how to bring the management back.
const ResumeHint = "to resume, run the install script again; it offers the kept configuration"

// Uninstall takes Ostiole off the host. Without a purge only the
// management goes and the router runs on as it was configured: the daemon
// stops and its unit goes, the firewall unit loads the saved ruleset with
// nft, config.json, users.json and tokens.json become .bak files, the
// sessions go and so does the ostiole binary. StopsWithoutDaemon is what
// that ends. A purge stops and removes the daemon's, the firewall's and
// the services' units with the files they read outside the configuration
// directory, that directory, the log files, the binaries, the services'
// state and the proxy's account, then starts systemd-resolved and a time
// service where the host has them. The backups stay, and neither restores
// competitors.
func Uninstall(ctx context.Context, sc Systemctl, run Runner, lay Layout, opts UninstallOptions, log *slog.Logger) error {
	if opts.Purge {
		return purge(ctx, sc, run, lay, log)
	}
	_, _ = sc.Run(ctx, "disable", "--now", DaemonUnit)
	if err := removeUnits(lay.UnitDir, DaemonUnit); err != nil {
		return err
	}
	log.Info("daemon stopped and its unit removed", "unit", DaemonUnit)
	// The firewall unit is rewritten before the binary goes, so a failure
	// here leaves a unit that still loads.
	if fw := filepath.Join(lay.UnitDir, FirewallUnit); exists(fw) {
		nft := nftPath(opts.Nft)
		if err := atomicfile.Write(fw, []byte(FirewallUnitUnmanaged(nft, lay.ConfigDir)), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", FirewallUnit, err)
		}
		log.Info("the firewall unit loads the saved ruleset with nft from now on", "unit", FirewallUnit, "nft", nft)
	}
	if _, err := sc.Run(ctx, "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	var kept []string
	for _, name := range []string{store.ConfigFile, store.ConfirmedFile, auth.UsersFile, auth.TokensFile} {
		path := filepath.Join(lay.ConfigDir, name)
		if err := os.Rename(path, path+".bak"); err == nil {
			kept = append(kept, name+".bak")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// The accounts are kept as .bak, so a setup code made before would open
	// setup on the next install.
	for _, name := range []string{auth.SessionsFile, auth.SetupCodeFile} {
		if err := os.Remove(filepath.Join(lay.ConfigDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	log.Info("configuration kept for a later install, sessions and setup code removed", "dir", lay.ConfigDir, "kept", strings.Join(kept, " "))
	if err := os.Remove(lay.Binary()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	log.Info("binary removed", "path", lay.Binary())
	return nil
}

func purge(ctx context.Context, sc Systemctl, run Runner, lay Layout, log *slog.Logger) error {
	if run == nil {
		run = ExecRunner{}
	}
	left := lay.Leftovers
	_, _ = sc.Run(ctx, "disable", "--now", DaemonUnit)
	for _, unit := range left.Units {
		if pattern := instances(unit); pattern != unit {
			_, _ = sc.Run(ctx, "disable", unit)
			_, _ = sc.Run(ctx, "stop", pattern)
			continue
		}
		_, _ = sc.Run(ctx, "disable", "--now", unit)
	}
	_, _ = sc.Run(ctx, "disable", "--now", FirewallUnit)
	if err := removeUnits(lay.UnitDir, slices.Concat([]string{DaemonUnit, FirewallUnit}, left.Units)...); err != nil {
		return err
	}
	if err := removeGlobs(left.Files); err != nil {
		return err
	}
	if _, err := sc.Run(ctx, "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	log.Info("units removed")
	stays := left.StaysMasked(lay.UnitDir)
	var unmasked []string
	for _, unit := range left.Unmask {
		if slices.Contains(stays, unit) {
			continue
		}
		_, _ = sc.Run(ctx, "unmask", unit)
		unmasked = append(unmasked, unit)
	}
	if len(unmasked) > 0 {
		log.Info("the distribution's units Ostiole had masked are unmasked", "units", strings.Join(unmasked, " "))
	}
	if len(stays) > 0 {
		log.Info("these units stay masked, since the package that ships them is still installed", "units", strings.Join(stays, " "))
	}
	if !startResolverAndClock(ctx, sc, left.Resolv, log) && left.Resolv != "" {
		if raw, err := os.ReadFile(left.Resolv); err == nil && loopbackOnly(string(raw)) {
			log.Warn("resolv.conf points at the removed dnsmasq; enable a resolver, systemd-resolved for example", "path", left.Resolv)
		}
	}
	if removed, err := RemoveOwnedNetworkdUnits(cmp.Or(lay.NetworkdDir, NetworkdUnitDir)); err != nil {
		return err
	} else if removed > 0 {
		log.Info("removed Ostiole networkd units", "count", removed)
	}
	if lay.NetworkdConfDir != "" {
		if err := os.Remove(filepath.Join(lay.NetworkdConfDir, NetworkdConfFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.RemoveAll(lay.ConfigDir); err != nil {
		return err
	}
	if lay.Registry != "" {
		if err := os.Remove(lay.Registry); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// The script made the directory for it. This fails, and is meant
		// to, while anything else is in it.
		_ = os.Remove(filepath.Dir(lay.Registry))
	}
	if lay.LogDir != "" {
		if err := os.RemoveAll(lay.LogDir); err != nil {
			return err
		}
	}
	if err := removeGlobs(left.State); err != nil {
		return err
	}
	for _, bin := range slices.Concat([]string{lay.Binary()}, binariesIn(lay.BinDir, left.Binaries)) {
		if err := os.Remove(bin); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if left.User != "" {
		if _, err := run.Run(ctx, "getent", "passwd", left.User); err == nil {
			if out, err := run.Run(ctx, "userdel", left.User); err != nil {
				log.Warn("could not remove the account", "user", left.User, "err", err, "out", tail(out))
			}
		}
	}
	log.Info("configuration, log files, state, binaries and the proxy's account removed")
	return nil
}

// The resolver and the time services a purge starts in place of Ostiole's,
// the first clock with a unit file winning.
const resolvedUnit = "systemd-resolved.service"

var clockUnits = []string{"systemd-timesyncd.service", "chronyd.service", "chrony.service"}

// stubResolv is systemd-resolved's resolv.conf as /etc/resolv.conf links
// to it.
const stubResolv = "../run/systemd/resolve/stub-resolv.conf"

// startResolverAndClock starts systemd-resolved, pointing resolv at it,
// and a time service, each where the host has a unit file. It reports
// whether the resolver started. It runs after the unmask: a masked unit
// lists a file even on a host that has none.
func startResolverAndClock(ctx context.Context, sc Systemctl, resolv string, log *slog.Logger) bool {
	u := ReadUnits(ctx, sc, slices.Concat([]string{resolvedUnit}, clockUnits)...)
	started := false
	if _, ok := u.File(resolvedUnit); ok {
		if out, err := sc.Run(ctx, "enable", "--now", resolvedUnit); err != nil {
			log.Warn("could not start the resolver", "unit", resolvedUnit, "err", err, "out", out)
		} else {
			started = true
			log.Info("resolver enabled and started", "unit", resolvedUnit)
		}
	}
	if started && resolv != "" {
		if err := linkStubResolv(resolv); err != nil {
			log.Warn("could not point resolv.conf at systemd-resolved", "path", resolv, "err", err)
		} else {
			log.Info("resolv.conf points at systemd-resolved", "path", resolv, "target", stubResolv)
		}
	}
	for _, unit := range clockUnits {
		// Debian's chronyd.service is an alias, and systemctl will not
		// enable a unit by an alias.
		if state, ok := u.File(unit); !ok || state == "alias" {
			continue
		}
		if out, err := sc.Run(ctx, "enable", "--now", unit); err != nil {
			log.Warn("could not start the time service", "unit", unit, "err", err, "out", out)
		} else {
			log.Info("time service enabled and started", "unit", unit)
		}
		break
	}
	return started
}

func linkStubResolv(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Symlink(stubResolv, path)
}

// removeUnits removes the units' files, drop-in directories and wants
// links.
func removeUnits(dir string, units ...string) error {
	for _, unit := range units {
		links, _ := filepath.Glob(filepath.Join(dir, "*.wants", instances(unit)))
		for _, path := range slices.Concat([]string{filepath.Join(dir, unit), filepath.Join(dir, unit+".d")}, links) {
			if err := os.RemoveAll(path); err != nil {
				return err
			}
		}
	}
	return nil
}

// nftPath is the nft binary as the absolute path a unit needs.
func nftPath(name string) string {
	if p, err := exec.LookPath(cmp.Or(name, "nft")); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
	}
	return "/usr/sbin/nft"
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func instances(unit string) string {
	return strings.Replace(unit, "@.", "@*.", 1)
}

func loopbackOnly(resolv string) bool {
	found := false
	for line := range strings.SplitSeq(resolv, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil || !addr.IsLoopback() {
			return false
		}
		found = true
	}
	return found
}

func binariesIn(dir string, names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, filepath.Join(dir, n))
	}
	return out
}

func removeGlobs(patterns []string) error {
	for _, pattern := range patterns {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			return err
		}
		for _, path := range paths {
			if err := os.RemoveAll(path); err != nil {
				return err
			}
		}
	}
	return nil
}

func sameFile(a, b string) (bool, error) {
	ia, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	ib, err := os.Stat(b)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(ia, ib), nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	return atomicfile.Write(dst, data, mode)
}

// PackageManager identifies the host's package manager, or "".
func PackageManager() string {
	for _, pm := range []string{"dnf", "apt-get", "pacman"} {
		if _, err := exec.LookPath(pm); err == nil {
			return pm
		}
	}
	return ""
}

// Runner runs an arbitrary command; swapped for a fake in tests.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs real commands.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return procgroup.Command(ctx, name, args...).CombinedOutput()
}

// HasNetworkd reports whether the systemd-networkd unit exists.
func HasNetworkd(ctx context.Context, sc Systemctl) bool {
	_, err := sc.Run(ctx, "cat", NetworkdUnit)
	return err == nil
}

// IfupManager is the systemd service name Debian's ifupdown and ifupdown2 use.
const IfupManager = "networking"

const (
	ifupTemplate     = "ifup@.service"
	ifupWaitOnline   = "ifupdown-wait-online"
	ifupMaxDepth     = 8
	linuxIfaceMaxLen = 15
)

// IfupInterfacesFile is the ifupdown configuration file; swapped in tests.
var IfupInterfacesFile = "/etc/network/interfaces"

// IfupStateFile is plain ifupdown's runtime link state; swapped in tests.
var IfupStateFile = "/run/network/ifstate"

// Ifupdown2Dir is the directory ifupdown2 installs; swapped in tests.
var Ifupdown2Dir = "/usr/share/ifupdown2"

type ifupConfig struct {
	up        []string
	hotplug   []string
	uncertain bool
	missing   bool
}

func (c ifupConfig) hasLinks() bool {
	return len(c.up) > 0 || c.uncertain
}

func (c *ifupConfig) addUp(tok string, hotplug bool) {
	base, _, _ := strings.Cut(tok, ":")
	if base == "lo" {
		return
	}
	if !isSafeIfaceName(base) {
		c.uncertain = true
		return
	}
	if !slices.Contains(c.up, base) {
		c.up = append(c.up, base)
	}
	if hotplug && !slices.Contains(c.hotplug, base) {
		c.hotplug = append(c.hotplug, base)
	}
}

func hasShellExpand(s string) bool {
	return strings.ContainsAny(s, "$~{`\"'\\")
}

func isSafeIfaceName(name string) bool {
	if name == "" || len(name) > linuxIfaceMaxLen || name == "lo" || name == "." || name == ".." || name[0] == '-' {
		return false
	}
	for i := range len(name) {
		b := name[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isRunPartsName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		b := name[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
		if !ok {
			return false
		}
	}
	return true
}

func joinIfupLines(content string) []string {
	var lines []string
	var cur strings.Builder
	for raw := range strings.SplitSeq(content, "\n") {
		raw = strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(raw)
		if cur.Len() == 0 && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if before, ok := strings.CutSuffix(raw, `\`); ok {
			cur.WriteString(before)
			continue
		}
		cur.WriteString(raw)
		if line := strings.TrimSpace(cur.String()); line != "" {
			lines = append(lines, line)
		}
		cur.Reset()
	}
	if line := strings.TrimSpace(cur.String()); line != "" {
		lines = append(lines, line)
	}
	return lines
}

func readIfupInterfaces(root string) ifupConfig {
	var cfg ifupConfig
	visited := map[string]bool{}
	parseIfupFile(root, 0, visited, &cfg)
	return cfg
}

func parseIfupFile(path string, depth int, visited map[string]bool, cfg *ifupConfig) {
	if depth > ifupMaxDepth {
		cfg.uncertain = true
		return
	}
	clean := filepath.Clean(path)
	if visited[clean] {
		return
	}
	visited[clean] = true

	raw, err := os.ReadFile(clean)
	if err != nil {
		if depth == 0 && errors.Is(err, os.ErrNotExist) {
			cfg.missing = true
			return
		}
		cfg.uncertain = true
		return
	}

	dir := filepath.Dir(clean)
	for _, line := range joinIfupLines(string(raw)) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		kw := fields[0]
		switch {
		case kw == "auto" || kw == "allow-auto":
			for _, tok := range fields[1:] {
				cfg.addUp(tok, false)
			}
		case kw == "allow-hotplug":
			for _, tok := range fields[1:] {
				cfg.addUp(tok, true)
			}
		case kw == "mapping":
			for _, tok := range fields[1:] {
				if tok != "lo" {
					cfg.uncertain = true
				}
			}
		case kw == "source":
			for _, pat := range fields[1:] {
				if hasShellExpand(pat) {
					cfg.uncertain = true
					continue
				}
				if !filepath.IsAbs(pat) {
					pat = filepath.Join(dir, pat)
				}
				matches, err := ifupGlob(pat)
				if err != nil {
					cfg.uncertain = true
					continue
				}
				for _, m := range matches {
					info, err := os.Stat(m)
					if err != nil {
						if !errors.Is(err, os.ErrNotExist) {
							cfg.uncertain = true
						}
						continue
					}
					if !info.Mode().IsRegular() {
						continue
					}
					parseIfupFile(m, depth+1, visited, cfg)
				}
			}
		case strings.HasPrefix(kw, "source-dir"):
			for _, pat := range fields[1:] {
				if hasShellExpand(pat) {
					cfg.uncertain = true
					continue
				}
				if !filepath.IsAbs(pat) {
					pat = filepath.Join(dir, pat)
				}
				dirs, err := ifupGlob(pat)
				if err != nil {
					cfg.uncertain = true
					continue
				}
				for _, sub := range dirs {
					subInfo, err := os.Stat(sub)
					if err != nil {
						if !errors.Is(err, os.ErrNotExist) {
							cfg.uncertain = true
						}
						continue
					}
					if !subInfo.IsDir() {
						continue
					}
					entries, err := os.ReadDir(sub)
					if err != nil {
						if !errors.Is(err, os.ErrNotExist) {
							cfg.uncertain = true
						}
						continue
					}
					for _, e := range entries {
						if !isRunPartsName(e.Name()) {
							continue
						}
						full := filepath.Join(sub, e.Name())
						info, err := os.Stat(full)
						if err != nil {
							if !errors.Is(err, os.ErrNotExist) {
								cfg.uncertain = true
							}
							continue
						}
						if !info.Mode().IsRegular() {
							continue
						}
						parseIfupFile(full, depth+1, visited, cfg)
					}
				}
			}
		}
	}
}

func ifupGlob(pat string) ([]string, error) {
	matches, err := filepath.Glob(pat)
	if err != nil || len(matches) == 0 {
		return matches, err
	}
	patParts := strings.Split(filepath.Clean(pat), string(filepath.Separator))
	var out []string
	for _, m := range matches {
		if globMatchesHidden(patParts, m) {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

func globMatchesHidden(patParts []string, match string) bool {
	parts := strings.Split(filepath.Clean(match), string(filepath.Separator))
	if len(parts) != len(patParts) {
		return strings.HasPrefix(filepath.Base(match), ".") && !strings.HasPrefix(patParts[len(patParts)-1], ".")
	}
	for i, seg := range parts {
		if strings.HasPrefix(seg, ".") && !strings.HasPrefix(patParts[i], ".") {
			return true
		}
	}
	return false
}

// IsIfupdown2 reports whether the ifupdown2 package is installed on this host.
func IsIfupdown2() bool {
	info, err := os.Stat(Ifupdown2Dir)
	return err == nil && info.IsDir()
}

func ifupStateHasLinks() bool {
	raw, err := os.ReadFile(IfupStateFile)
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		iface, logical, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && iface != "" && logical != "" && iface != "lo" {
			return true
		}
	}
	return false
}

// IfupdownCanAutoRevert reports whether networking.service can be reverted
// automatically in this boot.
func IfupdownCanAutoRevert() bool {
	return !IsIfupdown2() && ifupStateHasLinks()
}

// AutoRevertible returns the subset of managers a revert timer can restore
// automatically.
func AutoRevertible(managers []string) []string {
	if !slices.Contains(managers, IfupManager) || IfupdownCanAutoRevert() {
		return managers
	}
	var out []string
	for _, m := range managers {
		if m == IfupManager || m == ifupWaitOnline {
			continue
		}
		out = append(out, m)
	}
	return out
}

// IfupdownAlreadyRestored reports whether networking.service is unmasked and
// in active or failed state, meaning ifupdown has already been restored.
func IfupdownAlreadyRestored(ctx context.Context, sc Systemctl) bool {
	unit := UnitName(IfupManager)
	u := ReadUnits(ctx, sc, unit)
	state, ok := u.File(unit)
	if !ok || state == "masked" {
		return false
	}
	active := u.Active(unit)
	return active == "active" || active == "failed"
}

// SplitManualRevert separates managers that can be reverted automatically
// from ifupdown units that require manual restoration.
func SplitManualRevert(ctx context.Context, sc Systemctl, managers []string) (auto, manual []string) {
	auto, manual, _ = splitManualRevert(ctx, sc, managers)
	return auto, manual
}

func splitManualRevert(ctx context.Context, sc Systemctl, managers []string) (auto, manual []string, ifupRestored bool) {
	if !slices.Contains(managers, IfupManager) {
		return managers, nil, false
	}
	if IfupdownAlreadyRestored(ctx, sc) {
		return managers, nil, true
	}
	if IfupdownCanAutoRevert() {
		return managers, nil, false
	}
	for _, m := range managers {
		if m == IfupManager || m == ifupWaitOnline {
			manual = append(manual, m)
		} else {
			auto = append(auto, m)
		}
	}
	return auto, manual, false
}

func ifupdownManualRevertCommand(cfg ifupConfig, manual []string) string {
	if len(cfg.up) == 0 {
		return ""
	}
	hasWaitOnline := slices.Contains(manual, ifupWaitOnline)
	ifup2 := IsIfupdown2()
	steps := []string{
		"systemctl disable --now " + NetworkdSocket + " " + NetworkdUnit,
	}
	for _, iface := range cfg.up {
		steps = append(steps,
			"ip addr flush dev "+iface+" scope global",
			"ip -4 route flush dev "+iface,
		)
	}
	unmask := "systemctl unmask " + UnitName(IfupManager) + " " + ifupTemplate
	if hasWaitOnline {
		unmask += " " + UnitName(ifupWaitOnline)
	}
	steps = append(steps, unmask)
	// Running ifup --allow=hotplug inside systemd-run's transient unit leaves
	// dhcpcd in that unit's cgroup, where systemd kills it when sh exits.
	// Touching restart-hotplug lets networking.service's second ExecStart
	// raise hotplug links inside its own cgroup; starting ifup@<iface> after
	// enable --now still raises them if one auto stanza fails.
	if len(cfg.hotplug) > 0 && !ifup2 {
		steps = append(steps, "mkdir -p /run/network && touch /run/network/restart-hotplug")
	}
	steps = append(steps, "systemctl enable --now "+UnitName(IfupManager))
	if !ifup2 {
		for _, iface := range cfg.hotplug {
			steps = append(steps, "systemctl start --no-block \""+ifupUnit(iface)+"\"")
		}
	}
	if hasWaitOnline {
		steps = append(steps, "systemctl enable "+UnitName(ifupWaitOnline))
	}
	return "systemd-run --unit=ifupdown-restore --collect /bin/sh -c '" + strings.Join(steps, "; ") + "'"
}

// ifupUnit escapes a validated interface name the way systemd-escape
// --template does, as Debian's udev hotplug helper names the unit.
func ifupUnit(iface string) string {
	var b strings.Builder
	for i := 0; i < len(iface); i++ {
		c := iface[i]
		if c == '-' || (c == '.' && i == 0) {
			fmt.Fprintf(&b, `\x%02x`, c)
			continue
		}
		b.WriteByte(c)
	}
	return "ifup@" + b.String() + ".service"
}

func ifupdownManualRevertSteps(cfg ifupConfig, manual []string) string {
	hasWaitOnline := slices.Contains(manual, ifupWaitOnline)
	ifup2 := IsIfupdown2()
	unmask := "systemctl unmask " + UnitName(IfupManager) + " " + ifupTemplate
	if hasWaitOnline {
		unmask += " " + UnitName(ifupWaitOnline)
	}
	var b strings.Builder
	if cfg.uncertain || cfg.missing {
		b.WriteString("could not read interface names from " + IfupInterfacesFile + "; inspect it and run these steps from the local console:\n")
	} else {
		b.WriteString("no auto or allow-hotplug interfaces found in " + IfupInterfacesFile + "; inspect it and run these steps from the local console:\n")
	}
	b.WriteString("warning: running these over SSH drops your session at the flush and the remaining steps will not run\n")
	b.WriteString("  systemctl disable --now " + NetworkdSocket + " " + NetworkdUnit + "\n")
	b.WriteString("  # for each auto or allow-hotplug interface (never lo):\n")
	b.WriteString("  ip addr flush dev IFACE scope global\n")
	b.WriteString("  ip -4 route flush dev IFACE\n")
	b.WriteString("  " + unmask + "\n")
	if !ifup2 {
		b.WriteString("  mkdir -p /run/network && touch /run/network/restart-hotplug\n")
	}
	b.WriteString("  systemctl enable --now " + UnitName(IfupManager) + "\n")
	if !ifup2 {
		b.WriteString("  # for each allow-hotplug interface:\n")
		b.WriteString("  systemctl start --no-block ifup@IFACE.service\n")
	}
	if hasWaitOnline {
		b.WriteString("  systemctl enable " + UnitName(ifupWaitOnline) + "\n")
	}
	return b.String()
}

// IfupdownManualRevertCommand returns one detached systemd-run command that
// stops systemd-networkd, flushes ifupdown's links, and restores
// networking.service, or "" when no auto or allow-hotplug interfaces are known.
func IfupdownManualRevertCommand(manual []string) string {
	return ifupdownManualRevertCommand(readIfupInterfaces(IfupInterfacesFile), manual)
}

// IfupdownManualRevertNotice formats the warning and detached command for
// restoring ifupdown by hand, or plain console steps when no auto or
// allow-hotplug interfaces are known. The boolean reports whether the notice
// contains a single runnable command.
func IfupdownManualRevertNotice(manual []string) (string, bool) {
	cfg := readIfupInterfaces(IfupInterfacesFile)
	cmd := ifupdownManualRevertCommand(cfg, manual)
	if cmd == "" {
		return ifupdownManualRevertSteps(cfg, manual), false
	}
	var b strings.Builder
	if cfg.uncertain {
		b.WriteString("note: some entries in " + IfupInterfacesFile + " could not be parsed; check that every link is listed before running\n")
	}
	b.WriteString("warning: this command drops your SSH session briefly while interfaces are flushed and reconfigured; systemd-run keeps it running to completion\n")
	b.WriteString("  " + cmd + "\n")
	return b.String(), true
}

// NetworkManagers are the units the network takeover disables.
// cockpit.socket is not a network manager, but it answers on the same
// router and offers to reconfigure the network from a browser of its own.
var NetworkManagers = []string{"NetworkManager", "NetworkManager-wait-online", "netplan", "dhcpcd", "connman", "networking", "ifupdown-wait-online", "cockpit.socket"}

// NetworkTakeoverTargets are the managers on this router worth retiring:
// the ones that are running or would start at boot. A manager that is
// installed and disabled is left alone, so a revert puts back what was
// actually there.
func NetworkTakeoverTargets(ctx context.Context, sc Systemctl) []string {
	var units []string
	for _, name := range NetworkManagers {
		units = append(units, UnitName(name))
	}
	u := ReadUnits(ctx, sc, units...)
	hasIfupLinks := false
	if enabled, ok := u.File(UnitName(IfupManager)); ok && (Service{Active: u.Active(UnitName(IfupManager)), Enabled: enabled}).Conflicts() {
		hasIfupLinks = readIfupInterfaces(IfupInterfacesFile).hasLinks()
	}
	var out []string
	for _, name := range NetworkManagers {
		if (name == IfupManager || name == ifupWaitOnline) && !hasIfupLinks {
			continue
		}
		unit := UnitName(name)
		if enabled, ok := u.File(unit); ok && (Service{Active: u.Active(unit), Enabled: enabled}).Conflicts() {
			out = append(out, name)
		}
	}
	return out
}

// NetworkTakeover hands networking to systemd-networkd: stops, disables,
// and masks the listed managers, then enables and starts networkd. The
// caller must have written the networkd units first.
func NetworkTakeover(ctx context.Context, sc Systemctl, managers []string, log *slog.Logger) error {
	for _, name := range managers {
		unit := UnitName(name)
		if out, err := sc.Run(ctx, "mask", "--now", unit); err != nil {
			return fmt.Errorf("mask %s: %w: %s", unit, err, out)
		}
		if out, err := sc.Run(ctx, "disable", unit); err != nil {
			log.Warn("network manager is masked and stopped but could not be disabled", "unit", unit, "err", err, "out", out)
		}
		log.Info("network manager masked and stopped", "unit", unit)
		if name == IfupManager {
			maskIfupTemplate(ctx, sc, log)
		}
	}
	if out, err := sc.Run(ctx, "enable", "--now", NetworkdSocket, NetworkdUnit); err != nil {
		return fmt.Errorf("enable %s: %w: %s", NetworkdUnit, err, out)
	}
	log.Info("systemd-networkd enabled and started")
	return nil
}

func maskIfupTemplate(ctx context.Context, sc Systemctl, log *slog.Logger) {
	u := ReadUnits(ctx, sc, ifupTemplate)
	if !u.Read() {
		log.Warn("could not check for ifup@.service; hotplug instances may still start", "unit", ifupTemplate)
		return
	}
	if _, ok := u.File(ifupTemplate); !ok {
		return
	}
	if out, err := sc.Run(ctx, "mask", "--now", ifupTemplate); err != nil {
		log.Warn("could not mask ifup@.service; hotplug instances may still start", "unit", ifupTemplate, "err", err, "out", out)
		return
	}
	log.Info("hotplug template masked and stopped", "unit", ifupTemplate)
}

func tail(out []byte) string {
	s := strings.TrimSpace(string(out))
	if len(s) > 400 {
		s = "…" + s[len(s)-400:]
	}
	return s
}

// RevertTimerUnit is the transient timer that undoes a network takeover
// unless it is confirmed in time.
const RevertTimerUnit = "ostiole-network-revert"

// The transient units the detached switch and the detached revert run in.
const (
	TakeoverUnit  = "ostiole-network-takeover"
	RevertNowUnit = "ostiole-network-revert-now"
)

// NetworkdBackupDir is the directory inside the config directory holding
// foreign systemd-networkd units quarantined during network takeover.
const NetworkdBackupDir = "networkd-backup"

// NetworkdRemovedDir is the directory inside the config directory holding
// foreign systemd-networkd units removed by the operator.
const NetworkdRemovedDir = "networkd-removed"

// TakeoverRecord remembers what the network takeover replaced so it can
// be undone. It lives in the config directory.
type TakeoverRecord struct {
	Managers []string  `json:"managers"`
	At       time.Time `json:"at"`
	// Remove is what the install script left on the router while the
	// handover could still bring it back: the old managers' packages,
	// which go once a handover is confirmed.
	Remove []string `json:"remove,omitempty"`
	// ForeignUnits lists foreign systemd-networkd unit basenames moved to
	// NetworkdBackupDir during takeover so a revert or purge can restore them.
	ForeignUnits []string `json:"foreignUnits,omitempty"`
}

// RemoveOwnedNetworkdUnits removes every Ostiole-owned unit file (00-ostiole-*
// and 01-ostiole-unmanaged.network) from networkdDir and returns how many were
// removed.
func RemoveOwnedNetworkdUnits(networkdDir string) (int, error) {
	entries, err := os.ReadDir(networkdDir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, e := range entries {
		if e.IsDir() || !network.IsOwnedUnit(e.Name()) {
			continue
		}
		if err := os.Remove(filepath.Join(networkdDir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// QuarantineForeignNetworkd moves foreign .network and .netdev files from
// networkdDir into backupDir (mode 0700). Existing files in backupDir are
// preserved so a re-takeover after a provider boot rewrite never clobbers the
// original pre-handover copy. Returns the sorted basenames quarantined.
func QuarantineForeignNetworkd(networkdDir, backupDir string, log *slog.Logger) ([]string, error) {
	names, err := network.ListForeignEtcUnits(networkdDir)
	if err != nil || len(names) == 0 {
		return nil, err
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return nil, fmt.Errorf("create networkd backup directory: %w", err)
	}
	var freshlyMoved []string
	rollback := func() {
		for _, name := range freshlyMoved {
			_ = moveUnitFile(filepath.Join(backupDir, name), filepath.Join(networkdDir, name))
		}
	}
	for _, name := range names {
		if !validUnitBasename(name) {
			continue
		}
		src := filepath.Join(networkdDir, name)
		dst := filepath.Join(backupDir, name)
		if _, err := os.Lstat(dst); err == nil {
			// Original backup already exists: drop the rewritten copy without
			// overwriting the pre-handover original.
			if err := os.Remove(src); err != nil && !errors.Is(err, os.ErrNotExist) {
				rollback()
				return nil, fmt.Errorf("remove rewritten foreign unit %s: %w", name, err)
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			rollback()
			return nil, err
		}
		if err := moveUnitFile(src, dst); err != nil {
			rollback()
			return nil, fmt.Errorf("quarantine foreign unit %s: %w", name, err)
		}
		freshlyMoved = append(freshlyMoved, name)
	}
	if log != nil && len(names) > 0 {
		log.Info("quarantined foreign systemd-networkd units", "count", len(names), "units", strings.Join(names, ", "))
	}
	return names, nil
}

// RestoreForeignNetworkd moves backed-up foreign unit files named in names from
// backupDir back into networkdDir and removes backupDir when empty.
func RestoreForeignNetworkd(networkdDir, backupDir string, names []string, log *slog.Logger) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	if err := os.MkdirAll(networkdDir, 0o755); err != nil { //nolint:gosec // systemd-networkd reads this dir
		return nil, err
	}
	var restored []string
	var errs []error
	for _, name := range names {
		if !validUnitBasename(name) {
			continue
		}
		src := filepath.Join(backupDir, name)
		if _, err := os.Lstat(src); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		dst := filepath.Join(networkdDir, name)
		if err := moveUnitFile(src, dst); err != nil {
			errs = append(errs, fmt.Errorf("restore foreign unit %s: %w", name, err))
			continue
		}
		restored = append(restored, name)
	}
	_ = os.Remove(backupDir)
	if log != nil && len(restored) > 0 {
		log.Info("restored foreign systemd-networkd units", "count", len(restored), "units", strings.Join(restored, ", "))
	}
	return restored, errors.Join(errs...)
}

// HasBackedUpForeignUnits reports whether backupDir currently holds at least
// one of the foreign unit basenames in names.
func HasBackedUpForeignUnits(backupDir string, names []string) bool {
	for _, name := range names {
		if !validUnitBasename(name) {
			continue
		}
		if _, err := os.Lstat(filepath.Join(backupDir, name)); err == nil {
			return true
		}
	}
	return false
}

// RemoveForeignNetworkd moves a foreign systemd-networkd unit named name from
// networkdDir into removedDir, replacing any older copy of that name.
func RemoveForeignNetworkd(networkdDir, removedDir, name string) error {
	if !validUnitBasename(name) {
		return fmt.Errorf("invalid networkd unit name %q", name)
	}
	src := filepath.Join(networkdDir, name)
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("refusing to move directory %s", src)
	}
	if err := os.MkdirAll(removedDir, 0o700); err != nil {
		return fmt.Errorf("create removed networkd directory: %w", err)
	}
	return moveUnitFile(src, filepath.Join(removedDir, name))
}

// NetworkRevertForeign undoes a handover on a host that already used
// systemd-networkd natively: removes Ostiole's networkd units, puts back the
// quarantined foreign units, removes the cloud-init drop-in, ensures
// systemd-networkd is active, and reloads/reconfigures existing links.
func NetworkRevertForeign(ctx context.Context, sc Systemctl, nd *network.Networkd, networkdDir, backupDir string, names, links []string, log *slog.Logger) ([]string, error) {
	if err := RestoreCloudInitNetwork(); err != nil && log != nil {
		log.Warn("could not remove the cloud-init drop-in", "err", err)
	}
	if _, err := RemoveOwnedNetworkdUnits(networkdDir); err != nil {
		return nil, fmt.Errorf("remove Ostiole networkd units: %w", err)
	}
	restored, err := RestoreForeignNetworkd(networkdDir, backupDir, names, log)
	if err != nil {
		return restored, err
	}
	if out, err := sc.Run(ctx, "enable", "--now", NetworkdSocket, NetworkdUnit); err != nil {
		return restored, fmt.Errorf("enable %s: %w: %s", NetworkdUnit, err, out)
	}
	if nd != nil {
		if err := nd.Reload(ctx, links); err != nil {
			return restored, err
		}
	}
	return restored, nil
}

func validUnitBasename(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") || strings.ContainsAny(name, "/\\") || network.IsOwnedUnit(name) {
		return false
	}
	return strings.HasSuffix(name, ".network") || strings.HasSuffix(name, ".netdev")
}

// moveUnitFile moves src to dst without following symlinks. On EXDEV it
// recreates symlinks verbatim via Readlink+Symlink, and copies regular files
// atomically preserving their mode, owner and group.
func moveUnitFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	} else if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		_ = os.Remove(dst)
		if err := os.Symlink(target, dst); err != nil {
			return err
		}
		return os.Remove(src)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to copy non-regular file %s", src)
	}
	return copyRegularUnitFile(src, dst)
}

// copyRegularUnitFile copies a regular file without following symlinks,
// keeping its mode, uid and gid from the open handle, then removes src.
func copyRegularUnitFile(src, dst string) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to copy non-regular file %s", src)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("read ownership of %s: unsupported stat", src)
	}
	out, err := atomicfile.Create(dst, info.Mode().Perm())
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	if err := out.Chown(int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	if err := out.Commit(); err != nil {
		return err
	}
	return os.Remove(src)
}

// FinishUnit is the transient unit that removes them.
const FinishUnit = "ostiole-install-finish"

// stateWord is the state in what systemctl is-active printed: the last
// non-empty line, since a warning about the unit can come before it. It is
// empty when systemctl printed nothing.
func stateWord(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// ActiveState is the state systemctl is-active gives a unit: active,
// activating, reloading, deactivating, inactive, failed, or empty when it
// said nothing.
func ActiveState(ctx context.Context, sc Systemctl, unit string) string {
	out, _ := sc.Run(ctx, "is-active", unit)
	return stateWord(out)
}

// EnabledState is the state systemctl is-enabled gives a unit, read as
// ActiveState reads is-active's.
func EnabledState(ctx context.Context, sc Systemctl, unit string) string {
	out, _ := sc.Run(ctx, "is-enabled", unit)
	return stateWord(out)
}

// busy reports whether any of the units is starting, running, reloading or
// stopping.
func busy(ctx context.Context, sc Systemctl, units ...string) bool {
	for _, unit := range units {
		switch ActiveState(ctx, sc, unit) {
		case "active", "activating", "reloading", "deactivating":
			return true
		}
	}
	return false
}

// HandoverHolds reports whether systemd-networkd has the network and none
// of the managers it replaced is running again: what a confirmed handover
// leaves, and a revert does not. Only then can their packages go, so a
// manager counts as running unless systemctl said it is inactive or failed:
// no answer, and a state this code has never heard of (systemd adds them),
// read as running.
func HandoverHolds(ctx context.Context, sc Systemctl, managers []string) bool {
	if state := ActiveState(ctx, sc, NetworkdUnit); state != "active" && state != "reloading" {
		return false
	}
	return len(RunningManagers(ctx, sc, managers)) == 0
}

// RunningManagers are the named managers that systemctl did not say are
// inactive or failed: the ones a handover that no longer holds went back to.
func RunningManagers(ctx context.Context, sc Systemctl, managers []string) []string {
	var out []string
	for _, m := range managers {
		if state := ActiveState(ctx, sc, UnitName(m)); state != "inactive" && state != "failed" {
			out = append(out, m)
		}
	}
	return out
}

// TakeoverRecordFile is the record's name inside the config directory.
const TakeoverRecordFile = "network-takeover.json"

// SaveTakeoverRecord writes the record.
func SaveTakeoverRecord(dir string, rec TakeoverRecord) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, TakeoverRecordFile), append(raw, '\n'), 0o600)
}

// LoadTakeoverRecord reads the record, or returns nil when none exists.
func LoadTakeoverRecord(dir string) (*TakeoverRecord, error) {
	raw, err := os.ReadFile(filepath.Join(dir, TakeoverRecordFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec TakeoverRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// RouteSweeper reads the kernel's default routes and takes away the ones
// a stopped systemd-networkd left behind. network.KernelRoutes is the
// implementation; tests pass one that touches no routing table.
type RouteSweeper interface {
	Defaults() ([]network.DefaultRoute, error)
	SweepStale(ctx context.Context, before []network.DefaultRoute, wait time.Duration) ([]network.DefaultRoute, error)
}

// SystemUnitDirs are the directories systemd searches for unit files; swapped in tests.
var SystemUnitDirs = []string{
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
	"/usr/local/lib/systemd/system",
	"/etc/systemd/system",
	"/run/systemd/system",
}

// IsAddressingManager reports whether name owns network addressing.
func IsAddressingManager(name string) bool {
	return name != "cockpit.socket" && !strings.Contains(name, "wait-online")
}

// Restorable is the subset of managers that still have a unit on this
// router. The install script removes the old manager once the handover is
// confirmed, so a revert that runs after that would stop networkd and bring
// back nothing: a router with no network at all.
func Restorable(ctx context.Context, sc Systemctl, managers []string) []string {
	var out []string
	for _, name := range managers {
		unit := UnitName(name)
		text, err := sc.Run(ctx, "cat", unit)
		if err != nil {
			continue
		}
		if isMaskedCat(text, unit) && !hasUnitFile(unit) {
			continue
		}
		out = append(out, name)
	}
	return out
}

func isMaskedCat(out, unit string) bool {
	want := "# Unit " + unit + " is masked."
	for line := range strings.SplitSeq(out, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

func hasUnitFile(unit string) bool {
	for _, dir := range SystemUnitDirs {
		info, err := os.Stat(filepath.Join(dir, unit))
		if err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			return true
		}
	}
	return false
}

// NetworkRevert undoes NetworkTakeover: stops networkd and brings the
// previous managers back. wait-online style units are only re-enabled,
// never started, because starting them blocks until the network is up.
//
// Stopping networkd does not always take its routes with it, so the
// routes it had are noted first and swept once the old manager has
// installed its own. A sweep that finds no replacement removes nothing.
func NetworkRevert(ctx context.Context, sc Systemctl, routes RouteSweeper, managers []string, log *slog.Logger) error {
	auto, manual, ifupRestored := splitManualRevert(ctx, sc, Restorable(ctx, sc, managers))
	if len(manual) > 0 {
		if cmd := IfupdownManualRevertCommand(manual); cmd != "" {
			log.Warn("networking.service cannot be reverted automatically; run this detached command to restore it",
				"managers", manual, "command", cmd)
		} else {
			log.Warn("networking.service cannot be reverted automatically; inspect "+IfupInterfacesFile+" and restore it from the console",
				"managers", manual)
		}
	}
	if !slices.ContainsFunc(auto, IsAddressingManager) {
		if len(manual) == 0 {
			log.Warn("no previous network manager is left on this router; systemd-networkd stays in charge")
		}
		return nil
	}
	// Taken while networkd still owns the addressing, so every default
	// route here is one it put in the kernel.
	before, err := routes.Defaults()
	if err != nil {
		log.Warn("could not read the default routes before reverting", "err", err)
	}
	if err := RestoreCloudInitNetwork(); err != nil {
		log.Warn("could not remove the cloud-init drop-in", "err", err)
	}
	// The socket unit would re-activate networkd on the next client
	// connection, so it has to go down with the service.
	if out, err := sc.Run(ctx, "disable", "--now", NetworkdSocket, NetworkdUnit); err != nil {
		log.Warn("stopping systemd-networkd failed", "err", err, "out", out)
	}
	var errs []error
	var unmasked []string
	restoredAddressing := false
	startedAny := false
	for _, name := range auto {
		unit := UnitName(name)
		if name == IfupManager {
			if ifupRestored {
				log.Info("network manager is already restored", "unit", unit)
				if err := unmaskIfupTemplate(ctx, sc); err != nil {
					errs = append(errs, err)
				}
				restoredAddressing = true
				continue
			}
			if out, err := sc.Run(ctx, "unmask", unit); err != nil {
				errs = append(errs, fmt.Errorf("unmask %s: %w: %s", unit, err, out))
				continue
			}
			unmasked = append(unmasked, unit)
			// enable --now moves networking.service from inactive to active
			// while ifup -a skips stale ifstate; restart then runs ExecStop
			// (ifdown -a), ExecStopPost (restart-hotplug), and both ExecStarts.
			if out, err := sc.Run(ctx, "enable", "--now", unit); err != nil {
				errs = append(errs, fmt.Errorf("enable --now %s: %w: %s", unit, err, out))
				continue
			}
			if out, err := sc.Run(ctx, "restart", unit); err != nil {
				errs = append(errs, fmt.Errorf("restart %s: %w: %s", unit, err, out))
				continue
			}
			restoredAddressing = true
			startedAny = true
			if err := unmaskIfupTemplate(ctx, sc); err != nil {
				errs = append(errs, err)
			}
			log.Info("network manager restored", "unit", unit)
			continue
		}
		if out, err := sc.Run(ctx, "unmask", unit); err != nil {
			errs = append(errs, fmt.Errorf("unmask %s: %w: %s", unit, err, out))
			continue
		}
		unmasked = append(unmasked, unit)
		args := []string{"enable", "--now", unit}
		if strings.Contains(name, "wait-online") {
			args = []string{"enable", unit}
		}
		if out, err := sc.Run(ctx, args...); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, out))
			continue
		}
		if IsAddressingManager(name) {
			restoredAddressing = true
			startedAny = true
		}
		log.Info("network manager restored", "unit", unit)
	}
	if !restoredAddressing {
		// No replacement owns addressing, so put the takeover state back before
		// restarting networkd, and skip the stale-route sweep (which waits for
		// another manager's routes).
		for _, unit := range unmasked {
			if out, err := sc.Run(ctx, "mask", "--now", unit); err != nil {
				log.Warn("could not re-mask network manager", "unit", unit, "err", err, "out", out)
				errs = append(errs, fmt.Errorf("mask %s: %w: %s", unit, err, out))
			}
			if out, err := sc.Run(ctx, "disable", unit); err != nil {
				log.Warn("network manager is masked again but could not be disabled", "unit", unit, "err", err, "out", out)
			}
		}
		if _, err := DisableCloudInitNetwork(log); err != nil {
			log.Warn("could not restore the cloud-init drop-in", "err", err)
			errs = append(errs, fmt.Errorf("disable cloud-init network: %w", err))
		}
		if out, err := sc.Run(ctx, "enable", "--now", NetworkdSocket, NetworkdUnit); err != nil {
			log.Warn("no previous network manager came back, and restarting systemd-networkd failed", "err", err, "out", out)
			errs = append(errs, fmt.Errorf("enable %s: %w: %s", NetworkdUnit, err, out))
		} else {
			log.Warn("no previous network manager came back; systemd-networkd enabled and started again")
		}
		return errors.Join(errs...)
	}
	if startedAny {
		removed, err := routes.SweepStale(ctx, before, network.StaleRouteWait)
		if err != nil {
			log.Warn("could not sweep the routes systemd-networkd left behind", "err", err)
		}
		for _, r := range removed {
			log.Info("removed a default route systemd-networkd left behind",
				"interface", r.Interface, "gateway", r.Gateway, "metric", r.Metric, "protocol", r.Protocol)
		}
	}
	return errors.Join(errs...)
}

func unmaskIfupTemplate(ctx context.Context, sc Systemctl) error {
	u := ReadUnits(ctx, sc, ifupTemplate)
	if state, ok := u.File(ifupTemplate); ok && state == "masked" {
		if out, err := sc.Run(ctx, "unmask", ifupTemplate); err != nil {
			return fmt.Errorf("unmask %s: %w: %s", ifupTemplate, err, out)
		}
	}
	return nil
}

// UnmaskPurgedManagers removes masks left behind by network managers whose
// package was purged, so reinstalling one later does not inherit a dead mask.
func UnmaskPurgedManagers(ctx context.Context, sc Systemctl, managers []string, log *slog.Logger) error {
	var units []string
	addUnit := func(unit string) {
		if unit != "" && !slices.Contains(units, unit) {
			units = append(units, unit)
		}
	}
	for _, name := range slices.Concat(managers, NetworkManagers) {
		if name == "" {
			continue
		}
		addUnit(UnitName(name))
		if name == IfupManager || name == UnitName(IfupManager) {
			addUnit(ifupTemplate)
		}
	}
	out, err := sc.Run(ctx, append([]string{"list-unit-files", "--no-legend", "--plain"}, units...)...)
	if ctx.Err() != nil {
		return fmt.Errorf("list unit files: %w", ctx.Err())
	}
	files := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && slices.Contains(units, f[0]) {
			files[f[0]] = f[1]
		}
	}
	if err != nil && len(files) == 0 {
		if msg := strings.TrimSpace(out); msg != "" {
			return fmt.Errorf("list unit files: %w: %s", err, msg)
		}
		// systemctl list-unit-files exits 1 with empty output when none of
		// the queried units has a file.
		return nil
	}
	var unmasked []string
	var errs []error
	for _, unit := range units {
		if files[unit] != "masked" {
			continue
		}
		if hasUnitFile(unit) {
			continue
		}
		if out, err := sc.Run(ctx, "unmask", unit); err != nil {
			errs = append(errs, fmt.Errorf("unmask %s: %w: %s", unit, err, strings.TrimSpace(out)))
			continue
		}
		unmasked = append(unmasked, unit)
	}
	if len(unmasked) > 0 && log != nil {
		log.Info("unmasked purged network manager units", "units", strings.Join(unmasked, " "))
	}
	return errors.Join(errs...)
}

// ScheduleNetworkRevert arms a transient systemd timer that runs
// `ostiole takeover --network --revert` after window unless cancelled.
func ScheduleNetworkRevert(ctx context.Context, run Runner, binary, configDir string, window time.Duration) error {
	_, _ = run.Run(ctx, "systemctl", "stop", RevertTimerUnit+".timer")
	// Timers default to one-minute accuracy; the admin is counting seconds.
	out, err := run.Run(ctx, "systemd-run", "--quiet", "--unit="+RevertTimerUnit,
		"--on-active="+fmt.Sprint(int(window.Seconds())), "--timer-property=AccuracySec=1s",
		binary, "--config-dir", configDir, "takeover", "--network", "--revert", "--in-unit")
	if err != nil {
		return fmt.Errorf("arm revert timer: %w: %s", err, tail(out))
	}
	return nil
}

// CancelNetworkRevert disarms the timer. It reports whether one was armed.
func CancelNetworkRevert(ctx context.Context, run Runner) bool {
	out, _ := run.Run(ctx, "systemctl", "is-active", RevertTimerUnit+".timer")
	armed := timerArmed(stateWord(string(out)))
	_, _ = run.Run(ctx, "systemctl", "stop", RevertTimerUnit+".timer")
	return armed
}

// AwaitRevert waits for a revert the timer started to end, and reports its
// failure. Detached waits only for a unit of its own name, so a manual revert
// would otherwise run beside the timer's.
func AwaitRevert(ctx context.Context, run Runner) error {
	_, err := awaitUnit(ctx, run, RevertTimerUnit)
	return err
}

// timerArmed reports whether a revert timer in this state will still fire.
func timerArmed(state string) bool { return state == "active" || state == "activating" }

// RevertInFlight reports whether a handover can still be undone or is being
// undone: the revert timer is armed, or the switch, the timer's revert or a
// manual revert is running or stopping. While it is true the replaced
// managers' packages stay.
func RevertInFlight(ctx context.Context, sc Systemctl) bool {
	return RevertArmed(ctx, sc) || RevertRunning(ctx, sc) || TakeoverRunning(ctx, sc)
}

// RevertArmed reports whether the revert timer will still fire: a handover
// is waiting to be confirmed. The revert's own first step stops the timer,
// so a revert that is running is not armed.
func RevertArmed(ctx context.Context, sc Systemctl) bool {
	return timerArmed(ActiveState(ctx, sc, RevertTimerUnit+".timer"))
}

// TakeoverRunning reports whether the detached switch to networkd is
// starting, running or stopping.
func TakeoverRunning(ctx context.Context, sc Systemctl) bool {
	return busy(ctx, sc, TakeoverUnit+".service")
}

// RevertRunning reports whether a revert, the timer's or a manual one, has
// started and not yet stopped: the previous manager is on its way back.
func RevertRunning(ctx context.Context, sc Systemctl) bool {
	return busy(ctx, sc, RevertTimerUnit+".service", RevertNowUnit+".service")
}

// CloudInitDropIn stops cloud-init from rendering network configuration
// on later boots, which would otherwise compete with Ostiole's units.
var CloudInitDropIn = "/etc/cloud/cloud.cfg.d/99-ostiole-network.cfg"

// DisableCloudInitNetwork writes the drop-in when cloud-init is present.
// It reports whether it did.
func DisableCloudInitNetwork(log *slog.Logger) (bool, error) {
	if _, err := os.Stat(filepath.Dir(CloudInitDropIn)); err != nil {
		return false, nil
	}
	content := "# Written by ostiole: networking is managed through systemd-networkd by Ostiole.\nnetwork: {config: disabled}\n"
	if err := atomicfile.Write(CloudInitDropIn, []byte(content), 0o644); err != nil {
		return false, err
	}
	log.Info("disabled cloud-init network rendering", "file", CloudInitDropIn)
	return true, nil
}

// RestoreCloudInitNetwork removes the drop-in.
func RestoreCloudInitNetwork() error {
	err := os.Remove(CloudInitDropIn)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Detached runs argv as a transient systemd unit and waits for it. The
// unit outlives the caller, so an operation that drops the caller's own
// SSH session (a network manager switch) still runs to completion. Output
// goes to the journal under the unit's name.
func Detached(ctx context.Context, run Runner, unit string, argv ...string) error {
	// The takeover's own confirm and a hand-run one race for the finish:
	// the second finds the unit running and waits for it instead.
	if waited, err := awaitUnit(ctx, run, unit); waited || err != nil {
		return err
	}
	_, _ = run.Run(ctx, "systemctl", "reset-failed", unit+".service")
	args := append([]string{"--unit=" + unit, "--wait", "--collect", "--quiet", "--"}, argv...)
	out, err := run.Run(ctx, "systemd-run", args...)
	if err != nil {
		return fmt.Errorf("%s failed: %w: %s (see journalctl -u %s)", unit, err, tail(out), unit)
	}
	return nil
}

// awaitUnit waits for a unit that is already running to stop, reporting
// whether it had to.
func awaitUnit(ctx context.Context, run Runner, unit string) (bool, error) {
	name := unit + ".service"
	running := func() string {
		out, _ := run.Run(ctx, "systemctl", "is-active", name)
		return stateWord(string(out))
	}
	waited := false
	for {
		switch running() {
		case "active", "activating", "deactivating":
			waited = true
		case "failed":
			if !waited {
				return false, nil
			}
			return true, fmt.Errorf("%s failed (see journalctl -u %s)", unit, unit)
		default:
			return waited, nil
		}
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// SystemBinDirs are the places the install script puts the binary.
var SystemBinDirs = []string{"/usr/local/bin", "/usr/bin", "/usr/local/sbin", "/usr/sbin"}

// InSystemBinDir reports whether path lives in a system bin directory.
func InSystemBinDir(path string) bool {
	dir := filepath.Dir(filepath.Clean(path))
	return slices.Contains(SystemBinDirs, dir)
}

// ServiceBinary returns the executable that units, timers, and the updater
// should use: the installed copy when one exists (systemd and SELinux will
// not run a binary sitting in a home directory), else the running one.
func ServiceBinary(lay Layout) (string, error) {
	candidates := []string{lay.Binary()}
	for _, d := range SystemBinDirs {
		candidates = append(candidates, filepath.Join(d, "ostiole"))
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.Mode().IsRegular() {
			return c, nil
		}
	}
	return os.Executable()
}

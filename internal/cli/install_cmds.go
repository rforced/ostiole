package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"ostiole/internal/atomicfile"
	"ostiole/internal/host"
	"ostiole/internal/install"
	"ostiole/internal/iptables"
	"ostiole/internal/journald"
	"ostiole/internal/kernel"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/policy"
	"ostiole/internal/services"
	"ostiole/internal/store"
	"ostiole/internal/sysctl"
	"ostiole/internal/timezone"
)

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("this command must run as root")
	}
	return nil
}

func newInstallCmd(g *globals) *cobra.Command {
	opts := install.Options{}
	var ignoreKernel, yes, dryRun, unitsOnly, networkLater bool
	var sshPort uint16
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Write Ostiole's units, load a ruleset, and take the network over",
		Long: `Writes ostiole-firewall.service and ostiole.service, writes the units
that point dnsmasq, unbound, pppd and miniupnpd at generated
configuration, persists the router sysctls and a ceiling on the journal,
sets the clock to UTC, masks the firewalls it replaces, clears what they
left in the kernel, and hands addressing to systemd-networkd with the
addresses this router has now.

Packages are the install script's job (ostiole repair re-runs it). Until
a configuration is applied and confirmed the router runs a bootstrap
ruleset: established connections, ICMP, its own DHCP replies and the
management ports get in, nothing is forwarded.

With --units-only it writes the units, the directories they open, the
sysctl file and the module and core dump drop-ins, and reloads systemd,
without asking: nothing is enabled, loaded or restarted. A
self-update runs it before restarting into the new binary. Releases up
to 1.7.2 run a bare install there instead, with nobody to ask, so on a
router that has its units that writes them too, and still fails for
want of --yes.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(); err != nil {
				return err
			}
			if cmd.Flags().Changed("ssh-port") && sshPort == 0 {
				return errors.New("--ssh-port must be 1-65535")
			}
			units := func() error {
				return writeUnitsOnly(cmd.Context(), cmd.OutOrStdout(), install.ExecSystemctl{}, unitsLayout(g.configDir), opts, dryRun,
					func(ctx context.Context) error { return writeServiceUnits(ctx, g.configDir) })
			}
			if unitsOnly {
				return units()
			}
			if oldUpdateRestart(yes, dryRun, opts, interactive(), unitsLayout(g.configDir)) {
				if err := units(); err != nil {
					return err
				}
				return errors.New("not interactive, so only the units were written; pass --yes for the rest")
			}
			// Refusing here is the last comfortable moment: once the units
			// are enabled, an unsupported kernel becomes a running firewall's
			// problem rather than an installer's.
			if err := kernel.Check(); err != nil {
				if !ignoreKernel {
					return fmt.Errorf("%w (pass --ignore-kernel-version to install anyway)", err)
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %v; continuing because --ignore-kernel-version was given\n", err)
			}
			ctx := cmd.Context()
			out := cmd.OutOrStdout()
			lay := install.DefaultLayout()
			lay.ConfigDir = g.configDir
			d := g.hostDeps()
			sc := install.ExecSystemctl{}

			bootstrap := !g.store().Exists() && !rulesetExists(g.configDir)
			firewalls := conflictingFirewalls(ctx, sc)
			// What this router has already decided. `ostiole repair` runs
			// this command again, so anything installed from a default here
			// would quietly undo a setting the configuration holds.
			cfg, _ := g.store().Load()
			maxUse, retention := journalLimits(cfg)
			opts.Timezone = installZone(opts.Timezone, cfg)
			// The same goes for the UI's address, which only the unit holds.
			if opts.Listen == "" {
				opts.Listen = install.Listen(lay)
			}
			if opts.Listen == "" {
				opts.Listen = install.DefaultListen
			}

			var bootPorts []uint16
			sshAssumed := false
			if bootstrap {
				bootPorts = []uint16{model.DefaultWebPort}
				if port := listenPortOf(opts.Listen); port != 0 {
					bootPorts = []uint16{port}
				}
				ssh, assumed := bootstrapSSHPorts(ctx, cmd.Flags().Changed("ssh-port"), sshPort)
				bootPorts, sshAssumed = append(bootPorts, ssh...), assumed
			} else if cmd.Flags().Changed("ssh-port") {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning: --ssh-port is ignored: a ruleset is already in place, and the configuration's SSH port decides what it opens")
			}

			fmt.Fprintln(out, "Ostiole will:")
			fmt.Fprintf(out, "  write and enable:     %s, %s\n", install.FirewallUnit, install.DaemonUnit)
			fmt.Fprintf(out, "  serve the web UI on:  %s\n", opts.Listen)
			fmt.Fprintf(out, "  write service units:  %s\n", strings.Join(serviceUnits(), ", "))
			fmt.Fprintf(out, "  persist:              router sysctls (%s), journal ceiling (%s)\n", sysctl.ConfFile, journald.ConfFile)
			fmt.Fprintf(out, "  block:                Bluetooth (%s), unused socket families (%s)\n",
				install.BluetoothConfFile, install.ProtocolsConfFile)
			fmt.Fprintf(out, "  keep no core dumps:   %s\n", install.CoredumpConfFile)
			if opts.Timezone != "-" {
				fmt.Fprintf(out, "  set the clock to:     %s\n", opts.Timezone)
			}
			fmt.Fprintf(out, "  bound the journal to: %dG, %d days\n", maxUse, retention)
			if bootstrap {
				fmt.Fprintf(out, "  write:                a bootstrap ruleset that forwards nothing and opens %s\n", joinPorts(bootPorts))
				if sshAssumed {
					fmt.Fprintf(out, "                        (sshd could not be read, so SSH is assumed on %d; pass --ssh-port, or `ostiole init --ssh-port` before the first apply)\n", model.DefaultSSHPort)
				}
			}
			if len(firewalls) > 0 {
				fmt.Fprintf(out, "  stop and mask:        %s\n", strings.Join(firewalls, ", "))
			}
			fmt.Fprintln(out, "  clear:                whatever an older firewall left in the kernel")
			fmt.Fprintln(out, addressingPlan(ctx, g, sc))
			if dryRun {
				return nil
			}
			if !yes {
				if err := confirmPrompt(cmd, "\nproceed?"); err != nil {
					return err
				}
			}

			if err := (journald.System{Run: install.ExecRunner{}}).Apply(ctx, maxUse, retention); err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not bound the system journal: %v\n", err)
			}
			// Before Install: starting the daemon starts the firewall unit,
			// which loads the fallback and fails when there is no ruleset.
			if bootstrap {
				if err := os.MkdirAll(g.configDir, 0o700); err != nil {
					return fmt.Errorf("create %s: %w", g.configDir, err)
				}
				if err := atomicfile.Write(filepath.Join(g.configDir, store.RulesetFile), []byte(nft.Bootstrap(bootPorts)), 0o600); err != nil {
					return fmt.Errorf("write the bootstrap ruleset: %w", err)
				}
				fmt.Fprintln(out, "wrote the bootstrap ruleset")
			}
			rep, err := install.Install(ctx, sc, lay, opts, slog.Default())
			if err != nil {
				return err
			}
			// The firewall unit was enabled; make sure what it loads is in
			// the kernel before the old firewall is retired.
			if o, err := sc.Run(ctx, "restart", install.FirewallUnit); err != nil {
				return fmt.Errorf("load the ruleset: %w: %s", err, o)
			}
			fmt.Fprintf(out, "installed %s and %s\n", rep.Binary, strings.Join(rep.Units, ", "))
			if rep.Timezone != "" {
				fmt.Fprintf(out, "clock set to %s\n", rep.Timezone)
			}
			if err := writeServiceUnits(ctx, lay.ConfigDir); err != nil {
				return err
			}
			if len(firewalls) > 0 {
				if err := install.Takeover(ctx, sc, firewalls, slog.Default()); err != nil {
					return err
				}
				fmt.Fprintf(out, "masked and stopped: %s\n", strings.Join(firewalls, ", "))
			}
			switch said, err := host.FlushLegacy(ctx, d, nil); {
			case err == nil:
				fmt.Fprintln(out, said)
			case !errors.Is(err, iptables.ErrNothingToFlush) && !errors.Is(err, iptables.ErrAllOwned):
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not clear what the old firewall left: %v\n", err)
			}
			// The install script hands over last, after its own cleanup, so
			// that a session the handover cuts off has nothing left to lose.
			if !networkLater {
				if err := installHandover(cmd, g, nil); err != nil {
					return err
				}
			}
			// The daemon's mount namespace is built when it starts, and a
			// ReadWritePaths entry written with a leading dash is skipped
			// while its path is missing. The service directories were made a
			// moment ago, so the daemon running now cannot write them.
			if install.ActiveState(ctx, sc, install.DaemonUnit) == "active" {
				if o, err := sc.Run(ctx, "restart", install.DaemonUnit); err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not restart %s: %v: %s\n", install.DaemonUnit, err, o)
				} else {
					fmt.Fprintf(out, "%s restarted\n", install.DaemonUnit)
				}
			}
			// The install script ends with `ostiole setup-code --closing`,
			// so the closing is printed once, after the handover.
			if networkLater {
				return nil
			}
			return setupClosing(cmd, g)
		},
	}
	cmd.Flags().StringVar(&opts.Listen, "listen", "", "address the web UI listens on (default: what the installed unit has, else "+install.DefaultListen+")")
	cmd.Flags().Uint16Var(&sshPort, "ssh-port", 0, "TCP port SSH listens on for the bootstrap ruleset (default: the ports sshd listens on, else 22, and this SSH session's port)")
	cmd.Flags().StringVar(&opts.Timezone, "timezone", "", `timezone to set, UTC by default; "-" leaves the clock alone`)
	cmd.Flags().BoolVar(&ignoreKernel, "ignore-kernel-version", false,
		fmt.Sprintf("install even if the kernel is older than %s", kernel.Minimum))
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the plan and change nothing")
	cmd.Flags().BoolVar(&unitsOnly, "units-only", false, "only write the units and reload systemd, as a self-update does")
	cmd.Flags().BoolVar(&networkLater, "network-later", false, "internal: leave the network handover to the install script's last step")
	_ = cmd.Flags().MarkHidden("network-later")
	return cmd
}

// writeUnitsOnly is `install --units-only`: the units, the directories
// they open and the host files, then a reload. A self-update runs it with
// nobody watching, so the rest of an install stays out: the prompt, the
// firewall's restart that loses UPnP mappings and counters, the sweep of
// other tables, a network handover nobody is there to confirm.
func writeUnitsOnly(ctx context.Context, out io.Writer, sc install.Systemctl, lay install.Layout, opts install.Options, dryRun bool, serviceUnits func(context.Context) error) error {
	rest := "the service units and the host files"
	if lay.NetworkdConfDir != "" {
		rest = "the networkd drop-in, " + rest
	}
	if dryRun {
		fmt.Fprintf(out, "would write %s, %s, mask %s, and reload systemd\n",
			strings.Join(slices.Sorted(maps.Keys(install.Units(lay, opts))), ", "), rest, strings.Join(install.KdumpUnits, " and "))
		return nil
	}
	names, err := install.WriteUnits(ctx, sc, lay, opts)
	if err != nil {
		return err
	}
	if err := serviceUnits(ctx); err != nil {
		return fmt.Errorf("write the service units: %w", err)
	}
	if err := install.WriteHostFiles(opts); err != nil {
		return fmt.Errorf("write the host files: %w", err)
	}
	if err := install.MaskKdump(ctx, sc); err != nil {
		slog.Warn("could not mask kdump", "err", err)
	}
	fmt.Fprintf(out, "wrote %s, %s\n", strings.Join(names, ", "), rest)
	return nil
}

// oldUpdateRestart reports whether a bare install is a release up to 1.7.2
// restarting into an update: it runs `install >/dev/null 2>&1` in a
// transient unit, where the prompt has nobody to ask, and means the units
// by it. Anything else with nobody to ask still wants --yes.
func oldUpdateRestart(yes, dryRun bool, opts install.Options, interactive bool, lay install.Layout) bool {
	return !yes && !dryRun && opts.Listen == "" && opts.Timezone == "" && !interactive && install.Installed(lay)
}

// unitsLayout is the installed layout, with the binary where this one
// runs when that is a system bin directory, as Install would find it.
func unitsLayout(configDir string) install.Layout {
	lay := install.DefaultLayout()
	lay.ConfigDir = configDir
	if exe, err := os.Executable(); err == nil && install.InSystemBinDir(exe) {
		lay.BinDir = filepath.Dir(exe)
	}
	return lay
}

// journalLimits are the bounds the install writes: the ones the
// configuration holds once this router has a configuration, and the
// defaults before it does.
func journalLimits(cfg *model.Config) (maxUseGB, retentionDays int) {
	if cfg == nil {
		return journald.DefaultMaxUseGB, journald.DefaultRetentionDays
	}
	return cfg.System.Logging.MaxUse(), cfg.System.Logging.Retention()
}

// installZone is the clock the install sets: what was asked for on the
// command line, else what the configuration says, else UTC. "-" leaves
// the clock alone and is passed through.
func installZone(flag string, cfg *model.Config) string {
	if flag != "" {
		return flag
	}
	if cfg != nil && cfg.System.Zone() != "" {
		return cfg.System.Zone()
	}
	return timezone.Default
}

// serviceUnits are the units written for the daemons a router drives.
func serviceUnits() []string {
	return []string{services.Unit, services.UnboundUnit, services.PPPoEUnit, services.UPnPUnit,
		services.TailscaleUnit, services.OpenVPNUnit, services.WirelessUnit, services.ProxyUnit, services.NTPUnit}
}

// writeServiceUnits points dnsmasq, unbound, pppd, miniupnpd, tailscaled,
// openvpn, hostapd, the reverse proxy and chronyd at Ostiole's generated
// configuration. One whose binary is not on the router is skipped; the
// install script is what puts them there.
func writeServiceUnits(ctx context.Context, configDir string) error {
	opts := services.SetupOptions{
		Dnsmasq: true, Resolver: true, PPPoE: true, UPnP: true, Tailscale: true, OpenVPN: true, Wireless: true,
		Proxy: true, NTP: true, ConfigDir: configDir, NoRestart: true,
	}
	return services.Setup(ctx, services.New(), opts, slog.Default())
}

// conflictingFirewalls names the firewall services that are running or
// would start at boot.
func conflictingFirewalls(ctx context.Context, sc install.Systemctl) []string {
	comp, err := install.Competitors(ctx, sc)
	if err != nil {
		return nil
	}
	var out []string
	for _, c := range comp {
		if c.Kind == "firewall" && c.Conflicts() {
			out = append(out, c.Name)
		}
	}
	return out
}

// addressingPlan is the plan's line about the router's addresses, saying
// what installHandover will do: hand them to networkd, leave them with it,
// leave a handover that is waiting, running its revert or reverted as it
// is, or stop because the record of one cannot be read.
func addressingPlan(ctx context.Context, g *globals, sc install.Systemctl) string {
	if g.netBackend == "none" {
		return "  leave alone:          addressing, with --network-backend none"
	}
	rec, err := install.LoadTakeoverRecord(g.configDir)
	switch {
	case err != nil:
		return fmt.Sprintf("  stop at the handover: the takeover record cannot be read: %v", err)
	case rec == nil:
		return "  hand to networkd:     this router's addresses, keeping the ones it has now, last"
	case install.RevertRunning(ctx, sc):
		return fmt.Sprintf("  leave alone:          addressing, while a revert gives it back to %s", previousManagers(rec))
	case install.TakeoverRunning(ctx, sc):
		return "  leave alone:          addressing, while the switch to networkd is still running (once it ends, ostiole host says whether a handover is waiting)"
	case install.RevertInFlight(ctx, sc) && !host.NetworkdRuns(ctx, sc):
		return "  leave alone:          addressing, with systemd-networkd stopped while a revert timer is armed (the previous manager comes back when it fires)"
	case install.RevertInFlight(ctx, sc):
		return "  leave alone:          addressing, with a handover waiting to be confirmed (ostiole takeover --network --confirm)"
	case !install.HandoverHolds(ctx, sc, addressingManagers(rec.Managers)):
		// A revert is what puts a manager back. Without one, networkd was
		// stopped by hand.
		if back := install.RunningManagers(ctx, sc, addressingManagers(rec.Managers)); len(back) > 0 {
			return fmt.Sprintf("  leave alone:          addressing, which %s has again after a revert (ostiole takeover --network hands it over)",
				strings.Join(back, ", "))
		}
		return "  leave alone:          addressing, with systemd-networkd stopped and no old manager back (ostiole takeover --network hands it over)"
	}
	return "  leave alone:          addressing, which systemd-networkd already has"
}

// previousManagers names the managers a handover replaced.
func previousManagers(rec *install.TakeoverRecord) string {
	if len(rec.Managers) == 0 {
		return "the previous network manager"
	}
	return strings.Join(rec.Managers, ", ")
}

// addressesKept polls until every global address that was there before is
// back and a default route exists. Twenty seconds is a DHCP round trip
// with room to spare; longer than that and the revert timer is the right
// answer rather than more waiting.
func addressesKept(before []network.Link) (bool, []string) {
	want := map[string]bool{}
	for _, l := range before {
		if l.Kind == "loopback" {
			continue
		}
		for _, a := range l.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().IsGlobalUnicast() {
				want[a] = true
			}
		}
	}
	var missing []string
	for range 20 {
		time.Sleep(time.Second)
		missing = missing[:0]
		have := map[string]bool{}
		links, err := network.Discover()
		if err != nil {
			continue
		}
		for _, l := range links {
			for _, a := range l.Addresses {
				have[a] = true
			}
		}
		for a := range want {
			if !have[a] {
				missing = append(missing, a)
			}
		}
		v4, v6, err := network.DefaultRoutes()
		if err != nil {
			continue
		}
		if len(missing) == 0 && (len(v4) > 0 || len(v6) > 0) {
			return true, nil
		}
	}
	return false, missing
}

// rulesetExists reports whether a ruleset is already on disk, in which
// case the bootstrap would only get in its way.
func rulesetExists(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, store.RulesetFile))
	return err == nil
}

// installedListen is where the installed daemon serves the UI.
func installedListen() string {
	if l := install.Listen(install.DefaultLayout()); l != "" {
		return l
	}
	return install.DefaultListen
}

// bootstrapSSHPorts is where the bootstrap ruleset opens SSH: the flag's
// port or every port sshd listens on (22 when it cannot be read), plus the
// one this session came in on. assumed is set when 22 is a guess.
func bootstrapSSHPorts(ctx context.Context, flagged bool, flag uint16) (ports []uint16, assumed bool) {
	switch {
	case flagged:
		ports = []uint16{flag}
	default:
		info := hostSSHD.Read(ctx)
		ports, assumed = info.Ports, !info.Readable
	}
	if s := findSSHSession(); s.found && s.port != 0 && !slices.Contains(ports, s.port) {
		ports = append(ports, s.port)
	}
	return ports, assumed
}

// listenPortOf reads the port of a listen address, 0 when it has none.
func listenPortOf(listen string) uint16 {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(n)
}

// uiURLs lists https URLs for every global address on the router.
func uiURLs(listen string) []string {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		port = strconv.Itoa(model.DefaultWebPort)
	}
	suffix := ""
	if port != "443" {
		suffix = ":" + port
	}
	var urls []string
	links, err := network.Discover()
	if err != nil {
		return []string{"https://<this-host>" + suffix + "/"}
	}
	for _, l := range links {
		if l.Kind == "loopback" {
			continue
		}
		for _, a := range l.Addresses {
			p, err := netip.ParsePrefix(a)
			if err != nil || !p.Addr().IsGlobalUnicast() {
				continue
			}
			addr := p.Addr().String()
			if p.Addr().Is6() {
				addr = "[" + addr + "]"
			}
			urls = append(urls, "https://"+addr+suffix+"/")
		}
	}
	if len(urls) == 0 {
		urls = []string{"https://<this-host>" + suffix + "/"}
	}
	return urls
}

func newTakeoverCmd(g *globals) *cobra.Command {
	var yes, dryRun, netFlag, confirm, revert, inUnit, finish, forInstall bool
	var window time.Duration
	var removeOnConfirm []string
	cmd := &cobra.Command{
		Use:   "takeover",
		Short: "Hand this router's addressing to systemd-networkd",
		Long: `Writes the networkd units rendered from the confirmed configuration —
or, on a router with none yet, from the addresses it has right now — stops
and masks NetworkManager and friends, and starts networkd. Existing
addresses persist across the switch; DHCP leases are re-acquired.

The switch runs in a transient unit and arms a timer that puts the
previous manager back unless --confirm runs in time, because losing the
session driving it is the expected case. --revert undoes it now. With no
other network manager to put back, no timer is armed.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(); err != nil {
				return err
			}
			if !netFlag {
				return errors.New("--network is the only mode; firewalls are retired by `ostiole install`")
			}
			o := networkTakeoverOptions{yes: yes, dryRun: dryRun, window: window, confirm: confirm, revert: revert,
				inUnit: inUnit, finish: finish, removeOnConfirm: removeOnConfirm}
			if !confirm && !revert && !finish {
				// A handover leaves the router filtering with whatever is in
				// the kernel, so there has to be something in it.
				eng, err := g.engine()
				if err != nil {
					return err
				}
				st, err := eng.Status(cmd.Context())
				if err != nil {
					return err
				}
				if !st.TableLoaded {
					return errors.New("refusing: load an Ostiole ruleset first (ostiole install, or ostiole load)")
				}
			}
			if forInstall {
				return installHandover(cmd, g, removeOnConfirm)
			}
			return networkTakeover(cmd, g, o)
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "only report what would change")
	cmd.Flags().BoolVar(&netFlag, "network", false, "hand addressing to systemd-networkd")
	cmd.Flags().DurationVar(&window, "confirm-window", 3*time.Minute, "restore the previous network manager unless --confirm runs within this time (0 disables)")
	cmd.Flags().BoolVar(&confirm, "confirm", false, "keep the handover and disarm the revert timer")
	cmd.Flags().BoolVar(&revert, "revert", false, "undo the handover and restore the previous network manager")
	cmd.Flags().BoolVar(&inUnit, "in-unit", false, "internal: already running inside the detached systemd unit")
	_ = cmd.Flags().MarkHidden("in-unit")
	// The install script hands over last, naming the old managers'
	// packages, which go once the handover holds.
	cmd.Flags().BoolVar(&forInstall, "for-install", false, "internal: the install script's handover, its last step")
	_ = cmd.Flags().MarkHidden("for-install")
	cmd.Flags().StringSliceVar(&removeOnConfirm, "remove-on-confirm", nil, "internal: packages a confirmed handover removes")
	_ = cmd.Flags().MarkHidden("remove-on-confirm")
	cmd.Flags().BoolVar(&finish, "finish", false, "internal: remove what the install left for the handover")
	_ = cmd.Flags().MarkHidden("finish")
	return cmd
}

type networkTakeoverOptions struct {
	yes, dryRun     bool
	window          time.Duration
	confirm, revert bool
	inUnit, finish  bool
	// removeOnConfirm goes into the handover's record as it is made, so a
	// confirm from another session at any moment finds it there.
	removeOnConfirm []string
}

// How the handover asks systemd, runs units and runs the install script.
// A test replaces them so nothing reaches the machine it runs on.
var (
	handoverSystemctl   install.Systemctl = install.ExecSystemctl{}
	handoverRunner      install.Runner    = install.ExecRunner{}
	handoverNetworkdDir                   = install.NetworkdUnitDir
	handoverNetworkdCmd network.Commander
	handoverDiscover    = network.Discover
	handoverScript      = runScript
	purgeTailscale      = purgeTailscaleRepoOnSignal
	uninstallHost       = install.Uninstall
	clearShaper         = func(ctx context.Context, g *globals) error { return g.shaper().Clear(ctx) }
	clearPolicy         = func() error { return policy.NewInstaller(slog.Default()).Clear() }
	clearNft            = func(ctx context.Context, nftBin string) error {
		return (&nft.Exec{Bin: nftBin}).Apply(ctx, nft.EmptyRuleset())
	}
)

// Transient unit names for the detached switch.
const (
	takeoverUnit = install.TakeoverUnit
	revertUnit   = install.RevertNowUnit
)

// detach re-runs this command inside a transient systemd unit so that
// losing the SSH session mid-switch cannot kill it.
func detach(ctx context.Context, g *globals, unit string, args ...string) error {
	exe, err := install.ServiceBinary(install.DefaultLayout())
	if err != nil {
		return err
	}
	argv := append([]string{exe, "--config-dir", g.configDir, "--nft", g.nftBin, "--network-backend", g.netBackend, "takeover", "--network", "--in-unit"}, args...)
	return install.Detached(ctx, handoverRunner, unit, argv...)
}

func confirmPrompt(cmd *cobra.Command, question string) error {
	in, err := promptReader()
	if err != nil {
		return err
	}
	defer in.Close()
	fmt.Fprint(cmd.OutOrStdout(), question+" [y/N] ")
	line, _ := bufio.NewReader(in).ReadString('\n')
	if strings.ToLower(strings.TrimSpace(line)) != "y" {
		return errors.New("aborted")
	}
	return nil
}

// promptReader is what the question is put to. Under the documented
// install — `curl … | sudo sh` — stdin is the pipe the script itself
// came down and is at its end, so asking there is asking nobody: the
// terminal is still attached, it is just not stdin, and /dev/tty is how
// to reach it. A router with no terminal at all, a cloud-init script or
// a container build, has to say --yes.
func promptReader() (io.ReadCloser, error) {
	if stdinIsTerminal() {
		return io.NopCloser(os.Stdin), nil
	}
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return nil, errors.New("not interactive; pass --yes to proceed (curl … | sudo sh -s -- --yes)")
	}
	return tty, nil
}

// interactive reports whether promptReader has somebody to ask.
func interactive() bool {
	in, err := promptReader()
	if err != nil {
		return false
	}
	_ = in.Close()
	return true
}

// seedOrStored is the configuration the handover renders from: the
// confirmed one when there is one, and otherwise the router's own live
// addressing, so a fresh install keeps every address it came up with.
func seedOrStored(g *globals) (*model.Config, error) {
	if g.store().Exists() {
		return g.store().Load()
	}
	return install.SeedNetwork()
}

func isAddressingManager(name string) bool {
	return install.IsAddressingManager(name)
}

func restoresAddressing(managers []string) bool {
	return slices.ContainsFunc(managers, install.IsAddressingManager)
}

func addressingManagers(managers []string) []string {
	var out []string
	for _, name := range managers {
		if install.IsAddressingManager(name) {
			out = append(out, name)
		}
	}
	return out
}

func printMaskedNonManagers(ctx context.Context, out io.Writer, managers []string) {
	var units []string
	for _, name := range managers {
		if !isAddressingManager(name) {
			units = append(units, install.UnitName(name))
		}
	}
	if len(units) == 0 {
		return
	}
	u := install.ReadUnits(ctx, handoverSystemctl, units...)
	for _, unit := range units {
		if state, _ := u.File(unit); state != "masked" {
			continue
		}
		fmt.Fprintf(out, "%s stays masked; to let it start, run: systemctl unmask %s\n", unit, unit)
	}
}

func takeoverRevertWindow(asked time.Duration, managers, foreign []string) time.Duration {
	if restoresAddressing(install.AutoRevertible(managers)) {
		return asked
	}
	if !restoresAddressing(managers) && len(foreign) > 0 {
		return asked
	}
	return 0
}

func carryOverForeignUnits(current, prev []string) []string {
	if len(prev) == 0 {
		return append([]string(nil), current...)
	}
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{prev, current} {
		for _, name := range list {
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func noTimerReason(managers []string) string {
	if slices.Contains(managers, install.IfupManager) && !install.IfupdownCanAutoRevert() {
		if install.IsIfupdown2() {
			return "networking (ifupdown2) has no automatic revert; confirm, or revert by hand"
		}
		return "networking has no active " + install.IfupStateFile + " for automatic revert; confirm, or revert by hand"
	}
	return "Ostiole found no other network manager to restore"
}

func confirmNoTimerReason() string {
	if install.IsIfupdown2() {
		return "ifupdown2 has no automatic revert"
	}
	return "networking has no active " + install.IfupStateFile
}

func withoutIfup(names []string) []string {
	var out []string
	for _, n := range names {
		if n != install.IfupManager {
			out = append(out, n)
		}
	}
	return out
}

// carryOverMaskedManagers preserves managers from an earlier takeover record
// whose unit files are still masked and restorable, so re-running takeover
// does not erase them from the record.
func carryOverMaskedManagers(ctx context.Context, sc install.Systemctl, current, prev []string) []string {
	out := append([]string(nil), current...)
	if len(prev) == 0 {
		return out
	}
	restorable := install.Restorable(ctx, sc, prev)
	if len(restorable) == 0 {
		return out
	}
	var units []string
	for _, name := range restorable {
		units = append(units, install.UnitName(name))
	}
	u := install.ReadUnits(ctx, sc, units...)
	for _, name := range restorable {
		if slices.Contains(out, name) {
			continue
		}
		if state, ok := u.File(install.UnitName(name)); ok && state == "masked" {
			out = append(out, name)
		}
	}
	return out
}

// saveTakeoverRecord writes the takeover record while carrying over packages,
// quarantined foreign networkd units, and still-masked managers from any
// earlier record.
func saveTakeoverRecord(ctx context.Context, sc install.Systemctl, configDir string, managers, remove, foreign []string) error {
	rec := install.TakeoverRecord{Managers: managers, At: time.Now(), Remove: remove, ForeignUnits: foreign}
	if prev, err := install.LoadTakeoverRecord(configDir); err == nil && prev != nil {
		if len(rec.Remove) == 0 {
			rec.Remove = prev.Remove
		}
		rec.Managers = carryOverMaskedManagers(ctx, sc, rec.Managers, prev.Managers)
		rec.ForeignUnits = carryOverForeignUnits(rec.ForeignUnits, prev.ForeignUnits)
	}
	return install.SaveTakeoverRecord(configDir, rec)
}

// ifupNeedsManualConfirm reports whether rec includes networking without an
// automatic revert, so package removal must wait for an explicit --confirm.
func ifupNeedsManualConfirm(rec *install.TakeoverRecord) bool {
	return rec != nil && slices.Contains(rec.Managers, install.IfupManager) && !install.IfupdownCanAutoRevert()
}

// holdIfupRemoval keeps rec.Remove pending until --confirm when networking has
// no automatic revert, so a manual revert stays possible.
func holdIfupRemoval(out io.Writer, rec *install.TakeoverRecord) bool {
	if !ifupNeedsManualConfirm(rec) {
		return false
	}
	if len(rec.Remove) > 0 {
		fmt.Fprintf(out, "%s stays until `ostiole takeover --network --confirm` runs (%s)\n",
			strings.Join(rec.Remove, " "), confirmNoTimerReason())
	}
	return true
}

func checkTakeoverClear(ctx context.Context, sc install.Systemctl) error {
	if install.RevertRunning(ctx, sc) {
		return errors.New("a revert is under way; wait for it to end, then run `ostiole takeover --network` again")
	}
	if install.RevertArmed(ctx, sc) && !host.NetworkdRuns(ctx, sc) {
		return errors.New("a revert timer is armed while systemd-networkd is stopped; run `ostiole takeover --network --revert` to bring the previous manager back now, or wait for the timer")
	}
	if install.RevertArmed(ctx, sc) {
		return errors.New("a handover is waiting to be confirmed; run `ostiole takeover --network --confirm` to keep it or `--revert` to undo it, then try again")
	}
	return nil
}

func networkTakeover(cmd *cobra.Command, g *globals, o networkTakeoverOptions) error {
	ctx := cmd.Context()
	out := cmd.OutOrStdout()
	sc := handoverSystemctl
	run := handoverRunner

	if o.confirm {
		return confirmHandover(cmd, g)
	}
	if o.finish {
		return finishInstall(cmd, g)
	}
	if o.revert {
		rec, err := install.LoadTakeoverRecord(g.configDir)
		if err != nil {
			return err
		}
		if rec == nil {
			return errors.New("no network takeover record found; nothing to revert")
		}
		backupDir := filepath.Join(g.configDir, install.NetworkdBackupDir)
		hasForeign := !restoresAddressing(rec.Managers) && install.HasBackedUpForeignUnits(backupDir, rec.ForeignUnits)
		if !o.inUnit {
			if !restoresAddressing(rec.Managers) && !hasForeign {
				fmt.Fprintln(out, "nothing to revert to: no other network manager was replaced; systemd-networkd stays in charge")
				printMaskedNonManagers(ctx, out, rec.Managers)
				return nil
			}
			restorable := install.Restorable(ctx, sc, rec.Managers)
			if !restoresAddressing(restorable) {
				if hasForeign {
					install.CancelNetworkRevert(ctx, run)
					if err := install.AwaitRevert(ctx, run); err != nil {
						return err
					}
					fmt.Fprintf(out, "reverting in unit %s; if this session drops, it still completes (journalctl -u %s)\n", revertUnit, revertUnit)
					if err := detach(ctx, g, revertUnit, "--revert"); err != nil {
						return err
					}
					fmt.Fprintln(out, "reverted: previous systemd-networkd units restored, systemd-networkd reloaded")
					printMaskedNonManagers(ctx, out, rec.Managers)
					return nil
				}
				fmt.Fprintln(out, "nothing to revert to: the previous network manager is gone from this router; systemd-networkd stays in charge")
				printMaskedNonManagers(ctx, out, rec.Managers)
				return nil
			}
			auto, manual := install.SplitManualRevert(ctx, sc, restorable)
			if !restoresAddressing(auto) && len(manual) > 0 {
				install.CancelNetworkRevert(ctx, run)
				fmt.Fprintln(out, "cannot revert networking.service automatically; systemd-networkd stays in charge")
				notice, _ := install.IfupdownManualRevertNotice(manual)
				fmt.Fprint(out, notice)
				printMaskedNonManagers(ctx, out, rec.Managers)
				return nil
			}
			ifupAlready := slices.Contains(auto, install.IfupManager) && install.IfupdownAlreadyRestored(ctx, sc)
			reverted := auto
			if ifupAlready {
				reverted = withoutIfup(auto)
			}
			install.CancelNetworkRevert(ctx, run)
			if err := install.AwaitRevert(ctx, run); err != nil {
				return err
			}
			if ifupAlready && !restoresAddressing(reverted) {
				if err := detach(ctx, g, revertUnit, "--revert"); err != nil {
					return err
				}
				fmt.Fprintln(out, "networking was already restored")
				return nil
			}
			fmt.Fprintf(out, "reverting in unit %s; if this session drops, it still completes (journalctl -u %s)\n", revertUnit, revertUnit)
			if err := detach(ctx, g, revertUnit, "--revert"); err != nil {
				return err
			}
			fmt.Fprintf(out, "reverted: %s restored, systemd-networkd stopped\n", strings.Join(reverted, ", "))
			if ifupAlready {
				fmt.Fprintln(out, "networking was already restored")
			}
			if len(manual) > 0 {
				notice, _ := install.IfupdownManualRevertNotice(manual)
				fmt.Fprint(out, notice)
			}
			return nil
		}
		install.CancelNetworkRevert(ctx, run)
		restorable := install.Restorable(ctx, sc, rec.Managers)
		if !restoresAddressing(restorable) {
			if hasForeign {
				var links []string
				if live, err := handoverDiscover(); err == nil {
					for _, l := range live {
						if l.Kind != "loopback" && l.Name != "lo" {
							links = append(links, l.Name)
						}
					}
					slices.Sort(links)
				}
				nd := &network.Networkd{Dir: handoverNetworkdDir, Cmd: handoverNetworkdCmd}
				restored, err := install.NetworkRevertForeign(ctx, sc, nd, handoverNetworkdDir, backupDir, rec.ForeignUnits, links, slog.Default())
				if err != nil {
					return err
				}
				if len(rec.Managers) == 0 {
					_ = os.Remove(filepath.Join(g.configDir, install.TakeoverRecordFile))
				}
				slog.Info("network takeover reverted", "restoredForeignUnits", restored)
				return nil
			}
			slog.Warn("no previous network manager that owns addresses is left on this router; systemd-networkd stays in charge", "recorded", rec.Managers)
			return nil
		}
		auto, _ := install.SplitManualRevert(ctx, sc, restorable)
		ifupAlready := slices.Contains(auto, install.IfupManager) && install.IfupdownAlreadyRestored(ctx, sc)
		reverted := auto
		if ifupAlready {
			reverted = withoutIfup(auto)
		}
		if err := install.NetworkRevert(ctx, sc, network.KernelRoutes{}, rec.Managers, slog.Default()); err != nil {
			return err
		}
		if len(rec.ForeignUnits) > 0 && restoresAddressing(auto) {
			if _, err := install.RemoveOwnedNetworkdUnits(handoverNetworkdDir); err != nil {
				slog.Warn("could not remove Ostiole networkd units during revert", "err", err)
			}
			if _, err := install.RestoreForeignNetworkd(handoverNetworkdDir, backupDir, rec.ForeignUnits, slog.Default()); err != nil {
				slog.Warn("could not restore quarantined foreign networkd units", "err", err)
			}
		}
		switch {
		case restoresAddressing(reverted):
			slog.Info("network takeover reverted", "restored", reverted)
		case ifupAlready:
			slog.Info("networking was already restored")
		}
		return nil
	}
	if err := checkTakeoverClear(ctx, sc); err != nil {
		if o.dryRun {
			fmt.Fprintf(out, "would be refused: %v\n", err)
			return nil
		}
		return err
	}

	cfg, err := seedOrStored(g)
	if err != nil {
		return err
	}
	nd := &network.Networkd{Dir: handoverNetworkdDir, Cmd: handoverNetworkdCmd}
	files, err := nd.Render(cfg)
	if err != nil {
		return fmt.Errorf("render network units: %w", err)
	}

	// Preflight: compare the configuration with what is live.
	live, err := handoverDiscover()
	if err != nil {
		return err
	}
	liveByName := map[string]network.Link{}
	for _, l := range live {
		liveByName[l.Name] = l
	}
	managed := map[string]bool{}
	fmt.Fprintln(out, "\nINTERFACE   CONFIGURED                      LIVE")
	for _, in := range cfg.Interfaces {
		managed[in.Name] = true
		l, ok := liveByName[in.Name]
		liveAddrs := "absent"
		if ok {
			liveAddrs = strings.Join(l.Addresses, " ")
		}
		conf := fmt.Sprintf("%s v4=%s", or(in.Zone, "-"), in.IPv4.Mode)
		if in.IPv4.Address != "" {
			conf += " " + in.IPv4.Address
		}
		conf += " v6=" + string(in.IPv6.Mode)
		if in.IPv6.Address != "" {
			conf += " " + in.IPv6.Address
		}
		if !in.Enabled {
			conf += " (disabled)"
		}
		fmt.Fprintf(out, "%-11s %-31s %s\n", in.Name, conf, liveAddrs)
		if in.Enabled && in.IPv4.Mode == model.AddrStatic && ok && !hasAddress(l, in.IPv4.Address) {
			fmt.Fprintf(out, "  warning: %s does not currently carry %s; the address will change on takeover\n", in.Name, in.IPv4.Address)
		}
		if in.Enabled && ok && in.MTU == 0 && l.MTU != 0 && l.MTU != 1500 {
			fmt.Fprintf(out, "  warning: %s currently has MTU %d but the configuration sets none; set mtu=%d on it to keep that after a reboot\n", in.Name, l.MTU, l.MTU)
		}
	}
	for _, l := range live {
		if l.Kind == "loopback" || managed[l.Name] || len(l.Addresses) == 0 {
			continue
		}
		fmt.Fprintf(out, "  warning: %s (%s) is not in the configuration; %s will mark it unmanaged and its DHCP lease, if any, will not be renewed\n", l.Name, strings.Join(l.Addresses, " "), network.NetworkdCatchAll)
	}

	managers := install.NetworkTakeoverTargets(ctx, sc)
	backupDir := filepath.Join(g.configDir, install.NetworkdBackupDir)
	foreign, _ := network.ListForeignEtcUnits(handoverNetworkdDir)
	carried := managers
	carriedForeign := foreign
	if prev, err := install.LoadTakeoverRecord(g.configDir); err == nil && prev != nil {
		carried = carryOverMaskedManagers(ctx, sc, managers, prev.Managers)
		carriedForeign = carryOverForeignUnits(foreign, prev.ForeignUnits)
	}
	revertibleForeign := foreign
	if len(revertibleForeign) == 0 && install.HasBackedUpForeignUnits(backupDir, carriedForeign) {
		revertibleForeign = carriedForeign
	}
	window := takeoverRevertWindow(o.window, managers, revertibleForeign)
	ifupFailed := slices.Contains(managers, install.IfupManager) &&
		install.ActiveState(ctx, sc, install.UnitName(install.IfupManager)) == "failed"
	if !o.inUnit && ifupFailed {
		fmt.Fprintln(out, "  warning: networking.service is failed (check `systemctl status networking`); an automatic revert will fail on the broken stanza and roll back to systemd-networkd")
	}
	fmt.Fprintf(out, "\nplan:\n")
	if len(foreign) > 0 {
		fmt.Fprintf(out, "  - move %d foreign networkd unit(s) to backup: %s\n", len(foreign), strings.Join(foreign, ", "))
	}
	fmt.Fprintf(out, "  - write %d unit(s) to %s: %s\n", len(files), handoverNetworkdDir, strings.Join(files.Names(), ", "))
	if _, err := os.Stat("/etc/cloud"); err == nil {
		fmt.Fprintf(out, "  - disable cloud-init network rendering (%s)\n", install.CloudInitDropIn)
	}
	if len(managers) > 0 {
		fmt.Fprintf(out, "  - stop, disable, and mask: %s\n", strings.Join(managers, ", "))
	}
	fmt.Fprintf(out, "  - enable and start systemd-networkd\n")
	switch {
	case window > 0 && restoresAddressing(install.AutoRevertible(managers)):
		fmt.Fprintf(out, "  - arm a timer that restores the old manager after %s unless `ostiole takeover --network --confirm` runs\n", window)
		if slices.Contains(managers, install.IfupManager) && !install.IfupdownCanAutoRevert() {
			fmt.Fprintf(out, "  - note: the timer will not restore networking (%s)\n", noTimerReason(managers))
		}
	case window > 0:
		fmt.Fprintf(out, "  - arm a timer that restores the backed-up networkd units after %s unless `ostiole takeover --network --confirm` runs\n", window)
	case o.window > 0 && len(managers) == 0 && restoresAddressing(carried):
		fmt.Fprintln(out, "  - no revert timer is armed: systemd-networkd already owns the network")
	case o.window > 0:
		fmt.Fprintf(out, "  - no revert timer is armed: %s\n", noTimerReason(managers))
	}
	if o.dryRun {
		return nil
	}
	if !o.yes {
		if err := confirmPrompt(cmd, "proceed? Established connections survive; new DHCP leases are re-acquired."); err != nil {
			return err
		}
	}

	if !install.HasNetworkd(ctx, sc) {
		return errors.New("systemd-networkd is not installed; run `ostiole repair` to put it back")
	}
	if !o.inUnit {
		// The switch itself runs detached: stopping networkd or a manager can
		// drop this session's address for a moment, and a hang-up must not
		// leave the router half-switched.
		if bin, err := install.ServiceBinary(install.DefaultLayout()); err == nil {
			if self, err := os.Executable(); err == nil && self != bin {
				fmt.Fprintf(out, "note: the unit runs the installed binary %s (re-run `install` after upgrading this copy)\n", bin)
			}
		}
		fmt.Fprintf(out, "switching in unit %s; if this session drops, it still completes (journalctl -u %s)\n", takeoverUnit, takeoverUnit)
		switch {
		case window > 0:
			fmt.Fprintf(out, "if this session drops, reconnect within %s and run `ostiole takeover --network --confirm`, or the previous network configuration comes back on its own\n", window)
		case len(o.removeOnConfirm) > 0:
			fmt.Fprintln(out, "if this session drops, `ostiole takeover --network --confirm` from the next session finishes the install")
		}
		args := []string{"--yes", "--confirm-window", o.window.String()}
		if len(o.removeOnConfirm) > 0 {
			args = append(args, "--remove-on-confirm", strings.Join(o.removeOnConfirm, ","))
		}
		// Another session may have armed a timer while this one waited at the prompt.
		if err := checkTakeoverClear(ctx, sc); err != nil {
			return err
		}
		if err := detach(ctx, g, takeoverUnit, args...); err != nil {
			return err
		}
	} else {
		quarantined, err := install.QuarantineForeignNetworkd(handoverNetworkdDir, backupDir, slog.Default())
		if err != nil {
			return fmt.Errorf("quarantine foreign networkd units: %w", err)
		}
		if _, err := nd.Write(files); err != nil {
			return fmt.Errorf("write network units: %w", err)
		}
		if _, err := install.DisableCloudInitNetwork(slog.Default()); err != nil {
			return err
		}
		if err := saveTakeoverRecord(ctx, sc, g.configDir, managers, o.removeOnConfirm, quarantined); err != nil {
			return err
		}
		if ifupFailed {
			slog.Warn("networking.service is failed; an automatic revert will roll back to systemd-networkd", "unit", install.UnitName(install.IfupManager))
		}
		inUnitForeign := quarantined
		if len(inUnitForeign) == 0 && install.HasBackedUpForeignUnits(backupDir, carriedForeign) {
			inUnitForeign = carriedForeign
		}
		inUnitWindow := takeoverRevertWindow(o.window, managers, inUnitForeign)
		if inUnitWindow > 0 {
			exe, err := install.ServiceBinary(install.DefaultLayout())
			if err != nil {
				return err
			}
			if err := install.ScheduleNetworkRevert(ctx, run, exe, g.configDir, inUnitWindow); err != nil {
				return err
			}
		} else if o.window > 0 && slices.Contains(managers, install.IfupManager) && !install.IfupdownCanAutoRevert() {
			slog.Warn("no revert timer armed: networking has no automatic revert on this router", "ifupdown2", install.IsIfupdown2())
		}
		if err := install.NetworkTakeover(ctx, sc, managers, slog.Default()); err != nil {
			return err
		}
		// Apply the units now even if networkd was already running (re-runs).
		return nd.Reload(ctx, nd.ExistingLinks(files))
	}
	time.Sleep(3 * time.Second)
	after, err := network.Discover()
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "\nafter:")
	for _, l := range after {
		if managed[l.Name] {
			fmt.Fprintf(out, "  %-11s %s\n", l.Name, strings.Join(l.Addresses, " "))
		}
	}
	switch {
	case install.RevertRunning(ctx, sc):
		fmt.Fprintln(out, "a revert has started: the previous network manager is coming back")
	case install.RevertArmed(ctx, sc):
		fmt.Fprintf(out, "done, pending: confirm within %s with `ostiole takeover --network --confirm`, or the previous manager is restored automatically\n", o.window)
	case !host.NetworkdRuns(ctx, sc):
		fmt.Fprintln(out, "systemd-networkd is not running; `ostiole host` says who has the network")
	default:
		fmt.Fprintln(out, "done: systemd-networkd manages addressing; interface changes in Ostiole now apply live")
	}
	return nil
}

// installHandover is the install's last step: the handover to networkd,
// and once it holds, the old managers' packages off the router. It comes
// last so a session it cuts off has nothing left to lose, and confirming
// it from the next one finishes the install.
func installHandover(cmd *cobra.Command, g *globals, remove []string) error {
	if g.netBackend == "none" {
		return nil
	}
	ctx := cmd.Context()
	out := cmd.OutOrStdout()
	rec, err := install.LoadTakeoverRecord(g.configDir)
	if err != nil {
		return err
	}
	if rec != nil {
		// Handed over before. A revert has put the old manager back since,
		// and then it stays, with its packages, until a handover holds.
		if len(remove) > 0 {
			rec.Remove = remove
			if err := install.SaveTakeoverRecord(g.configDir, *rec); err != nil {
				return err
			}
		}
		if install.RevertInFlight(ctx, handoverSystemctl) {
			handoverWaiting(ctx, out)
			return nil
		}
		if !install.HandoverHolds(ctx, handoverSystemctl, addressingManagers(rec.Managers)) {
			if back := install.RunningManagers(ctx, handoverSystemctl, addressingManagers(rec.Managers)); len(back) > 0 {
				fmt.Fprintf(out, "%s has the network again, as a revert left it; `ostiole takeover --network` hands it over\n",
					strings.Join(back, ", "))
				return nil
			}
			fmt.Fprintln(out, "systemd-networkd is stopped and no old manager is back; `ostiole takeover --network` hands the addresses over")
			return nil
		}
		fmt.Fprintln(out, "systemd-networkd already has this router's addresses")
		if holdIfupRemoval(out, rec) {
			return nil
		}
		return finishHandover(ctx, g, out)
	}
	before, err := network.Discover()
	if err != nil {
		return err
	}
	o := networkTakeoverOptions{yes: true, window: host.NetworkTakeoverWindow, removeOnConfirm: remove}
	if err := networkTakeover(cmd, g, o); err != nil {
		// The router has its units, its ruleset and its firewall; whoever
		// owns the addresses goes on owning them. `ostiole takeover
		// --network` is the retry.
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: addressing was left with its current manager: %v\n", err)
		return nil
	}
	kept, missing := addressesKept(before)
	return settleInstallHandover(ctx, g, out, kept, missing)
}

func settleInstallHandover(ctx context.Context, g *globals, out io.Writer, kept bool, missing []string) error {
	rec, err := install.LoadTakeoverRecord(g.configDir)
	if err != nil {
		return err
	}
	hasForeign := rec != nil && !restoresAddressing(rec.Managers) && len(rec.ForeignUnits) > 0
	if rec != nil && !restoresAddressing(rec.Managers) && !hasForeign {
		if kept {
			if !host.NetworkdRuns(ctx, handoverSystemctl) {
				fmt.Fprintln(out, "addresses kept, but systemd-networkd is stopped and no old manager is back")
				return nil
			}
			fmt.Fprintln(out, "addresses kept, systemd-networkd in charge")
			return finishHandover(ctx, g, out)
		}
		if len(missing) > 0 {
			fmt.Fprintf(out, "still missing: %s\n", strings.Join(missing, ", "))
		}
		fmt.Fprintln(out, "no revert timer was armed: Ostiole found no other network manager to restore")
		if len(rec.Remove) > 0 {
			fmt.Fprintln(out, "`ostiole takeover --network --confirm` finishes the install once the addresses are right")
		}
		return nil
	}
	// When networking has no automatic revert (ifupdown2 or no ifstate), keep
	// its packages pending until an explicit confirm so a manual revert stays
	// possible.
	if rec != nil && !restoresAddressing(install.AutoRevertible(rec.Managers)) && !hasForeign {
		if kept {
			if !host.NetworkdRuns(ctx, handoverSystemctl) {
				fmt.Fprintln(out, "addresses kept, but systemd-networkd is stopped and no old manager is back")
				return nil
			}
			fmt.Fprintln(out, "addresses kept, systemd-networkd in charge")
			fmt.Fprintf(out, "no revert timer was armed: %s\n", noTimerReason(rec.Managers))
			holdIfupRemoval(out, rec)
			return nil
		}
		if len(missing) > 0 {
			fmt.Fprintf(out, "still missing: %s\n", strings.Join(missing, ", "))
		}
		fmt.Fprintf(out, "no revert timer was armed: %s\n", noTimerReason(rec.Managers))
		if len(rec.Remove) > 0 {
			fmt.Fprintln(out, "`ostiole takeover --network --confirm` finishes the install once the addresses are right")
		}
		return nil
	}
	if kept {
		return keepHandover(ctx, g, out)
	}
	if len(missing) > 0 {
		fmt.Fprintf(out, "still missing: %s\n", strings.Join(missing, ", "))
	}
	fmt.Fprintf(out, "the previous network manager returns in %s unless `ostiole takeover --network --confirm` runs, which also finishes the install\n",
		host.NetworkTakeoverWindow)
	return nil
}

// settleRevert disarms the revert timer. It reports whether one was armed,
// and whether its revert had already begun, which a stopped timer does not
// undo: then the previous manager is coming back whatever is said next.
func settleRevert(ctx context.Context) (armed, reverting bool) {
	armed = install.CancelNetworkRevert(ctx, handoverRunner)
	return armed, install.RevertRunning(ctx, handoverSystemctl)
}

// keepHandover is what follows a handover whose addresses all came back: it
// disarms the revert and finishes the install, unless the timer got there
// first or another session confirmed in the meantime.
func keepHandover(ctx context.Context, g *globals, out io.Writer) error {
	armed, reverting := settleRevert(ctx)
	switch {
	case reverting:
		fmt.Fprintln(out, "addresses kept, but the revert had already started: the previous network manager is coming back")
		return nil
	case !armed:
		rec, err := install.LoadTakeoverRecord(g.configDir)
		if err != nil {
			return err
		}
		if rec == nil {
			fmt.Fprintln(out, "addresses kept, but no handover is recorded, so nothing was removed")
			return nil
		}
		if install.HandoverHolds(ctx, handoverSystemctl, addressingManagers(rec.Managers)) {
			// That confirm finishes the install.
			fmt.Fprintln(out, "addresses kept: another session confirmed the handover, systemd-networkd in charge")
			return nil
		}
		// A revert is what puts a manager back. Without one, networkd was
		// stopped by hand.
		if len(install.RunningManagers(ctx, handoverSystemctl, addressingManagers(rec.Managers))) > 0 {
			fmt.Fprintln(out, "addresses kept, but the revert had already run: the previous network manager has the addresses again")
			return nil
		}
		fmt.Fprintln(out, "addresses kept, but systemd-networkd is stopped and no old manager is back")
		return nil
	}
	fmt.Fprintln(out, "addresses kept, systemd-networkd in charge")
	rec, err := install.LoadTakeoverRecord(g.configDir)
	if err != nil {
		return err
	}
	if holdIfupRemoval(out, rec) {
		return nil
	}
	return finishHandover(ctx, g, out)
}

// confirmHandover keeps a handover that is waiting, and finishes the
// install with it. When no account exists yet it ends with the install's
// closing: the session that began the install may have dropped in the
// handover, and never saw it.
func confirmHandover(cmd *cobra.Command, g *globals) error {
	ctx, out := cmd.Context(), cmd.OutOrStdout()
	// Disarming the timer under a switch that has not ended would leave the
	// removal waiting on it, and the revert unarmed. Whether the switch arms
	// one (--confirm-window 0 does not) is not known from here.
	if install.TakeoverRunning(ctx, handoverSystemctl) && !install.RevertRunning(ctx, handoverSystemctl) {
		fmt.Fprintf(out, "the switch to networkd is still running, so nothing was confirmed; once it ends, `ostiole host` says whether a handover is waiting (journalctl -u %s)\n", install.TakeoverUnit)
		return nil
	}
	// Disarming the timer over a stopped networkd would leave the router with
	// no network manager at all.
	if !install.RevertRunning(ctx, handoverSystemctl) && install.RevertArmed(ctx, handoverSystemctl) && !host.NetworkdRuns(ctx, handoverSystemctl) {
		fmt.Fprintln(out, "the network service is stopped, so nothing was confirmed; the revert timer stays armed and puts the previous network manager back when it fires")
		fmt.Fprintf(out, "to keep the handover instead, run `systemctl start %s`, then `ostiole takeover --network --confirm` again\n", install.NetworkdUnit)
		return nil
	}
	armed, reverting := settleRevert(ctx)
	switch {
	// The revert's first step stops its own timer, so a revert that is
	// running reads as unarmed.
	case reverting:
		fmt.Fprintln(out, "the revert had already started: the previous network manager is coming back, and nothing was removed")
		return nil
	case !armed:
		rec, err := install.LoadTakeoverRecord(g.configDir)
		if err != nil {
			return err
		}
		switch {
		case rec == nil || len(rec.Remove) == 0:
			fmt.Fprintln(out, "no revert timer was armed; nothing to confirm")
			return nil
		case !restoresAddressing(rec.Managers):
			if !host.NetworkdRuns(ctx, handoverSystemctl) {
				fmt.Fprintf(out, "systemd-networkd does not have the network, so %s stays\n", strings.Join(rec.Remove, " "))
				return nil
			}
			fmt.Fprintln(out, "no revert timer was armed: no other network manager was replaced")
		case !install.HandoverHolds(ctx, handoverSystemctl, addressingManagers(rec.Managers)):
			if back := install.RunningManagers(ctx, handoverSystemctl, addressingManagers(rec.Managers)); len(back) > 0 {
				fmt.Fprintf(out, "%s is running again, so %s stays\n", strings.Join(back, ", "), strings.Join(rec.Remove, " "))
				return nil
			}
			fmt.Fprintf(out, "systemd-networkd does not have the network, so %s stays\n", strings.Join(rec.Remove, " "))
			return nil
		case ifupNeedsManualConfirm(rec):
			fmt.Fprintf(out, "no revert timer was armed (%s); systemd-networkd holds the network, so the handover is kept\n", confirmNoTimerReason())
		default:
			fmt.Fprintln(out, "no revert timer was armed (a reboot or a stop dropped it); systemd-networkd holds the network, so the handover is kept")
		}
	default:
		fmt.Fprintln(out, "confirmed: systemd-networkd stays in charge; revert timer disarmed")
	}
	if err := finishHandover(ctx, g, out); err != nil {
		return err
	}
	svc, err := g.accounts()
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not read the accounts: %v\n", err)
		return nil
	}
	if !svc.NeedsSetup() {
		return nil
	}
	return setupClosing(cmd, g)
}

// handoverWaiting says why nothing was removed while a revert can still
// run, is running, or has not stopped moving the addresses, when a confirm
// has nothing left to keep. A revert timer armed over a stopped networkd
// has nothing to confirm either.
func handoverWaiting(ctx context.Context, out io.Writer) {
	if install.RevertRunning(ctx, handoverSystemctl) {
		fmt.Fprintln(out, "a revert is under way: the previous network manager is coming back; nothing was removed")
		return
	}
	if install.TakeoverRunning(ctx, handoverSystemctl) {
		fmt.Fprintln(out, "the switch to networkd is still running; nothing was removed")
		fmt.Fprintln(out, "once it ends, `ostiole host` says whether a handover is waiting")
		return
	}
	if !host.NetworkdRuns(ctx, handoverSystemctl) {
		fmt.Fprintln(out, "a revert timer is armed while systemd-networkd is stopped; nothing was removed")
		fmt.Fprintln(out, "the previous network manager comes back when the timer fires")
		return
	}
	fmt.Fprintln(out, "a handover is waiting to be confirmed; nothing was removed")
	fmt.Fprintln(out, "`ostiole takeover --network --confirm` keeps it and finishes the install")
}

// finishHandover removes what the install left for the handover, once it
// holds, in a unit of its own: a package manager stopped halfway by a
// dropped session is worse than one never started.
func finishHandover(ctx context.Context, g *globals, out io.Writer) error {
	rec, err := install.LoadTakeoverRecord(g.configDir)
	if err != nil || rec == nil || len(rec.Remove) == 0 {
		return err
	}
	if install.RevertInFlight(ctx, handoverSystemctl) {
		handoverWaiting(ctx, out)
		return nil
	}
	left := strings.Join(rec.Remove, " ")
	if !install.HandoverHolds(ctx, handoverSystemctl, addressingManagers(rec.Managers)) {
		fmt.Fprintf(out, "systemd-networkd does not have the network, so %s stays\n", left)
		return nil
	}
	fmt.Fprintf(out, "removing %s, which the install left until now, in unit %s; if this session drops, it still completes (journalctl -u %s)\n",
		left, install.FinishUnit, install.FinishUnit)
	if err := detach(ctx, g, install.FinishUnit, "--finish"); err != nil {
		return err
	}
	fmt.Fprintf(out, "removed %s; the install is done\n", left)
	return nil
}

// finishInstall runs the install script's removal alone, for what the
// install left until the handover was confirmed, and clears the note.
func finishInstall(cmd *cobra.Command, g *globals) error {
	rec, err := install.LoadTakeoverRecord(g.configDir)
	if err != nil || rec == nil || len(rec.Remove) == 0 {
		return err
	}
	// The last gate: a confirm that lost a race with the timer reaches this
	// unit while the revert runs.
	if install.RevertInFlight(cmd.Context(), handoverSystemctl) {
		return errors.New("a handover is waiting to be confirmed or is being undone; nothing was removed")
	}
	if !install.HandoverHolds(cmd.Context(), handoverSystemctl, addressingManagers(rec.Managers)) {
		return errors.New("systemd-networkd does not have the network; nothing was removed")
	}
	if err := handoverScript(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(),
		[]string{"OSTIOLE_REMOVE=" + strings.Join(rec.Remove, " ")}); err != nil {
		return err
	}
	rec.Remove = nil
	return install.SaveTakeoverRecord(g.configDir, *rec)
}

func hasAddress(l network.Link, cidr string) bool {
	want, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	for _, a := range l.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr() == want.Addr() {
			return true
		}
	}
	return false
}

// printStaysMasked ends a purge with the units it left masked and how to
// unmask them.
func printStaysMasked(out io.Writer, units []string) {
	for _, unit := range units {
		fmt.Fprintf(out, "%s stays masked, since the package that ships it is still installed; to let it start, run: systemctl unmask %s\n", unit, unit)
	}
}

// checkPurgeManualRevert refuses a purge while a takeover record still has
// an ifupdown manager that cannot be reverted automatically, so networkd's
// units are not deleted out from under the router.
func checkPurgeManualRevert(ctx context.Context, sc install.Systemctl, configDir string, out io.Writer) error {
	rec, err := install.LoadTakeoverRecord(configDir)
	if err != nil || rec == nil {
		return nil
	}
	restorable := install.Restorable(ctx, sc, rec.Managers)
	_, manual := install.SplitManualRevert(ctx, sc, restorable)
	if len(manual) == 0 {
		return nil
	}
	notice, hasCmd := install.IfupdownManualRevertNotice(manual)
	fmt.Fprint(out, notice)
	if hasCmd {
		return errors.New("refusing to purge while networking.service cannot be reverted automatically; run the command above first (or revert in the same boot), then re-run `ostiole uninstall --purge`")
	}
	return errors.New("refusing to purge while networking.service cannot be reverted automatically; run the steps above from the local console first (or revert in the same boot), then re-run `ostiole uninstall --purge`")
}

// restoreRemovedForeignUnits puts back every valid foreign unit file in
// <configDir>/networkd-removed that is not already present in networkdDir.
func restoreRemovedForeignUnits(configDir, networkdDir string) error {
	removedDir := filepath.Join(configDir, install.NetworkdRemovedDir)
	entries, err := os.ReadDir(removedDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read removed networkd units: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		dst := filepath.Join(networkdDir, name)
		if _, err := os.Lstat(dst); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("check %s: %w", dst, err)
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil
	}
	if _, err := install.RestoreForeignNetworkd(networkdDir, removedDir, names, slog.Default()); err != nil {
		return fmt.Errorf("restore removed networkd units: %w", err)
	}
	return nil
}

// purgeRouter undoes a network takeover and removes Ostiole, refusing before
// any side effect when a masked ifupdown unit requires manual restoration.
func purgeRouter(ctx context.Context, g *globals, lay install.Layout, opts install.UninstallOptions, out, errOut io.Writer) error {
	if err := checkPurgeManualRevert(ctx, handoverSystemctl, g.configDir, out); err != nil {
		return err
	}
	if err := purgeTailscale(ctx, out, errOut); err != nil {
		return err
	}
	// Undo a network takeover first, detached, so the router keeps its
	// addressing even if this session drops during the switch.
	var maskedNonManagers []string
	var recManagers []string
	if rec, err := install.LoadTakeoverRecord(g.configDir); err == nil && rec != nil {
		recManagers = rec.Managers
		restorable := install.Restorable(ctx, handoverSystemctl, rec.Managers)
		backupDir := filepath.Join(g.configDir, install.NetworkdBackupDir)
		hasForeign := !restoresAddressing(rec.Managers) && install.HasBackedUpForeignUnits(backupDir, rec.ForeignUnits)
		if restoresAddressing(restorable) || hasForeign {
			install.CancelNetworkRevert(ctx, handoverRunner)
			if err := install.AwaitRevert(ctx, handoverRunner); err != nil {
				return err
			}
			if restoresAddressing(restorable) {
				fmt.Fprintf(out, "restoring %s in unit %s\n", strings.Join(restorable, ", "), revertUnit)
			} else {
				fmt.Fprintf(out, "restoring backed-up networkd units in unit %s\n", revertUnit)
			}
			if err := detach(ctx, g, revertUnit, "--revert"); err != nil {
				return err
			}
			if !restoresAddressing(restorable) {
				maskedNonManagers = rec.Managers
			}
		} else {
			maskedNonManagers = rec.Managers
			install.CancelNetworkRevert(ctx, handoverRunner)
			if err := install.RestoreCloudInitNetwork(); err != nil {
				fmt.Fprintf(errOut, "warning: could not remove the cloud-init drop-in: %v\n", err)
			}
		}
		_ = os.Remove(filepath.Join(g.configDir, install.TakeoverRecordFile))
	}
	if err := install.UnmaskPurgedManagers(ctx, handoverSystemctl, recManagers, slog.Default()); err != nil {
		fmt.Fprintf(errOut, "warning: could not unmask purged network manager units: %v\n", err)
	}
	if err := restoreRemovedForeignUnits(g.configDir, handoverNetworkdDir); err != nil {
		return err
	}
	stays := lay.Leftovers.StaysMasked(lay.UnitDir)
	if err := uninstallHost(ctx, handoverSystemctl, handoverRunner, lay, opts, slog.Default()); err != nil {
		return err
	}
	// The queues and ip rules come off before the table does: they
	// hang off the kernel rather than off anything the uninstall
	// removes, so nobody else would ever take them away.
	if err := clearShaper(ctx, g); err != nil {
		fmt.Fprintf(errOut, "warning: could not remove traffic shaping: %v\n", err)
	}
	if err := clearPolicy(); err != nil {
		fmt.Fprintf(errOut, "warning: could not remove policy routing: %v\n", err)
	}
	if err := clearNft(ctx, g.nftBin); err != nil {
		return fmt.Errorf("remove nftables table: %w", err)
	}
	fmt.Fprintln(out, "uninstalled")
	printStaysMasked(out, stays)
	printMaskedNonManagers(ctx, out, maskedNonManagers)
	return nil
}

func newUninstallCmd(g *globals) *cobra.Command {
	var purge, yes bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove Ostiole's daemon and leave the router running as configured, or with --purge remove everything",
		Long: `Without --purge, removes Ostiole's management and leaves the router
running as it was configured. ostiole.service stops and its unit goes,
ostiole-firewall.service is rewritten to load the saved ruleset with nft,
config.json, users.json and tokens.json in the configuration directory
become .bak files, the sessions go, and so does the ostiole binary. The
ruleset stays in the kernel, and the services the daemon runs, their
files, the networkd units, the logs, the state and the backups all stay.
What only the daemon does stops, and the command lists it. Running the
install script again offers the kept configuration.

With --purge, reverts the network takeover, puts back any foreign
networkd files moved away with "ostiole host remove-unit", and stops and
removes ostiole.service, ostiole-firewall.service and every service unit the
daemon writes, with their drop-ins and the configuration they read under
/etc, the sysctl, modprobe, journald and sysusers drop-ins and the
networkd units. It clears traffic shaping and policy routing, deletes the
Ostiole nftables table, unmasks the distribution's units Ostiole masked to
run its own (its resolver, unbound, miniupnpd, hostapd, time services,
bluetooth and update timers) and starts systemd-resolved and a time
service where the host has them. Ostiole's Tailscale repository and its
key are removed; the Tailscale package stays, and so does the mask on its
own tailscaled.service, which would start a stock tailscaled at boot. The
configuration directory, the log files, the services' state, the ostiole
and ostiole-proxy binaries and the ostiole-proxy account are removed too;
the backups in /var/backups/ostiole stay. Competitors the install removed or
masked are not restored; run for example
"systemctl unmask firewalld && systemctl enable --now firewalld".`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(); err != nil {
				return err
			}
			if purge && install.RevertRunning(cmd.Context(), install.ExecSystemctl{}) {
				return errors.New("a revert is under way; wait for it to end, then run `ostiole uninstall --purge` again")
			}
			question := "this removes Ostiole's daemon and leaves the router running as configured; proceed?"
			if purge {
				question = "this removes the Ostiole firewall from the kernel; proceed?"
			}
			if !yes {
				if err := confirmPrompt(cmd, question); err != nil {
					return err
				}
			}
			// A dropped session must not leave the removal half done, and
			// stopping tailscaled, pppoe or hostapd in a purge can drop it.
			signal.Ignore(syscall.SIGHUP)
			lay := install.DefaultLayout()
			lay.ConfigDir = g.configDir
			opts := install.UninstallOptions{Purge: purge, Nft: g.nftBin}
			out := cmd.OutOrStdout()
			if !purge {
				listen := install.Listen(lay)
				if err := install.Uninstall(cmd.Context(), install.ExecSystemctl{}, install.ExecRunner{}, lay, opts, slog.Default()); err != nil {
					return err
				}
				fmt.Fprintln(out, "uninstalled; the router runs on as configured")
				for _, line := range install.StopsWithoutDaemon {
					fmt.Fprintln(out, line)
				}
				fmt.Fprintln(out, install.ResumeHint)
				if listen != "" && listen != install.DefaultListen {
					fmt.Fprintf(out, "the UI listened on %s; pass --listen %s to the install script to keep that\n", listen, listen)
				}
				return nil
			}
			return purgeRouter(cmd.Context(), g, lay, opts, out, cmd.ErrOrStderr())
		},
	}
	cmd.Flags().BoolVar(&purge, "purge", false, "remove everything instead: the network takeover, the services, the nftables table, the configuration directory, the log files, the services' state, the binaries and the proxy's account, keeping the backups")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

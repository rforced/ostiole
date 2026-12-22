package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"ostiole/internal/arrival"
	"ostiole/internal/audit"
	"ostiole/internal/engine"
	"ostiole/internal/gateway"
	"ostiole/internal/install"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/policy"
	"ostiole/internal/server"
	"ostiole/internal/shaping"
	"ostiole/internal/sshd"
	"ostiole/internal/store"
)

// configSource selects where a command reads its configuration from.
type configSource struct {
	file     string
	revision string
}

func (s *configSource) addFlags(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&s.file, "file", "f", "", "read configuration from a JSON file instead of the store")
	cmd.Flags().StringVar(&s.revision, "revision", "", "read an archived revision from the store")
}

// load returns the configuration and, when it came from the store's
// current one, the sum an apply of it is based on.
func (s *configSource) load(st *store.Store) (*model.Config, string, error) {
	switch {
	case s.file != "" && s.revision != "":
		return nil, "", errors.New("--file and --revision are mutually exclusive")
	case s.file != "":
		cfg, err := readConfigFile(s.file)
		return cfg, "", err
	case s.revision != "":
		cfg, err := st.LoadRevision(s.revision)
		return cfg, "", err
	}
	cfg, sum, err := st.LoadSum()
	if errors.Is(err, store.ErrNotFound) {
		return nil, "", fmt.Errorf("no configuration in %s (run `ostiole init` first)", st.Dir)
	}
	return cfg, sum, err
}

func readConfigFile(path string) (*model.Config, error) {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(os.Stdin)
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	cfg, err := model.ParseConfig(raw)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return cfg, nil
}

// singleSeed reads the link a configuration without a LAN is built on. Tests
// replace it.
var singleSeed = server.SeedSingleLink

// wanSeed reads the WAN of a configuration with a LAN. Tests replace it.
var wanSeed = server.SeedWANLink

// lanSeed reads the shape of the LAN of a configuration. Tests replace it.
var lanSeed = server.SeedLANLink

// hostSSHD reads the router's sshd configuration. Tests replace it.
var hostSSHD = sshd.System{}

// allowLockoutHelp is what --allow-lockout says on each command that has it.
const allowLockoutHelp = "go on when the management sources may cut off your SSH session, or when this shell cannot tell where the session comes from"

// guardKernel is what the SSH source check reads of the router's links and
// routes. Tests replace it.
var guardKernel arrival.Kernel = arrival.System{}

// sshAncestors bounds the walk up the parent processes.
const sshAncestors = 32

// procParent is the parent of a process, or 0 when it cannot be read. Tests
// replace it.
var procParent = func(pid int) int {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "PPid:"); ok {
			ppid, _ := strconv.Atoi(strings.TrimSpace(v))
			return ppid
		}
	}
	return 0
}

// procComm is the name of a process, or "" when it cannot be read. Tests
// replace it.
var procComm = func(pid int) string {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// procTerminal is the controlling terminal of a process, as the device number
// /proc/<pid>/stat gives, or 0 when it has none or cannot be read. Tests
// replace it.
var procTerminal = func(pid int) int {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	return terminalInStat(string(raw))
}

// terminalInStat reads the controlling terminal out of a /proc/<pid>/stat
// line: the fifth field after the process name, which may itself hold spaces
// and brackets. It is 0 for none.
func terminalInStat(stat string) int {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 5 {
		return 0
	}
	dev, err := strconv.Atoi(f[4])
	if err != nil {
		return 0
	}
	return dev
}

// pseudoTerminal says whether a terminal is a Unix98 pseudo-terminal, major
// 136 to 143: what an SSH login, a tmux pane, a run0 shell and the terminal
// sudo makes for its command have, and a console on a tty or a serial line
// does not.
func pseudoTerminal(dev int) bool {
	major := dev >> 8 & 0xfff
	return major >= 136 && major <= 143
}

// atConsole says whether an ancestor of this process has a terminal that is
// not a pseudo-terminal: a console on a tty or a serial line, above the
// pseudo-terminal sudo has run its command on since 1.9.14, as sudo-rs does.
// A tmux server has no terminal, and run0 and machinectl start under PID 1.
func atConsole() bool {
	pid := os.Getpid()
	for range sshAncestors {
		if pid = procParent(pid); pid <= 1 {
			return false
		}
		if dev := procTerminal(pid); dev != 0 && !pseudoTerminal(dev) {
			return true
		}
	}
	return false
}

// sshdNames are the processes that hold an SSH login open, as the kernel
// names them.
var sshdNames = []string{"sshd", "sshd-session", "dropbear"}

// procEnvironMax bounds what is read of a process's environment. The kernel
// holds a process's arguments and environment to a quarter of its stack, which
// is 2 MiB at the usual 8 MiB.
const procEnvironMax = 4 << 20

// procVar is one variable of a process's environment, or "" when it has none
// or the environment cannot be read. Only the named entry is kept. Tests
// replace it.
var procVar = func(pid int, name string) string {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/environ")
	if err != nil {
		return ""
	}
	defer f.Close()
	raw, _ := io.ReadAll(io.LimitReader(f, procEnvironMax))
	return environValue(raw, name, len(raw) == procEnvironMax)
}

// environValue is the value of the first entry called name in an environment
// of NUL-ended NAME=value entries. truncated says the last entry may be cut
// short, so it is not read.
func environValue(raw []byte, name string, truncated bool) string {
	if truncated {
		raw = raw[:bytes.LastIndexByte(raw, 0)+1]
	}
	prefix := []byte(name + "=")
	for len(raw) > 0 {
		entry, rest, _ := bytes.Cut(raw, []byte{0})
		if v, ok := bytes.CutPrefix(entry, prefix); ok {
			return string(v)
		}
		raw = rest
	}
	return ""
}

// parseSSHConnection reads the client address, server address, and server port
// from the four fields of $SSH_CONNECTION: the client's address and port, the
// server's address and port. A link-local address keeps the zone sshd wrote,
// the interface the session came in on.
func parseSSHConnection(v string) (client, server netip.Addr, port uint16, ok bool) {
	f := strings.Fields(v)
	if len(f) != 4 {
		return netip.Addr{}, netip.Addr{}, 0, false
	}
	c, err := netip.ParseAddr(f[0])
	if err != nil {
		return netip.Addr{}, netip.Addr{}, 0, false
	}
	s, err := netip.ParseAddr(f[2])
	if err != nil {
		return netip.Addr{}, netip.Addr{}, 0, false
	}
	if n, err := strconv.ParseUint(f[3], 10, 16); err == nil && n > 0 {
		port = uint16(n)
	}
	return c.Unmap(), s.Unmap(), port, true
}

// sshFinding is what the shell can tell of the SSH session it runs in.
type sshFinding struct {
	// client, server and port are the session's addresses and server port when found.
	client, server netip.Addr
	port           uint16
	found          bool
	// unsure is why the shell cannot tell, when it may be in a session it
	// cannot name.
	unsure string
}

// findSSHSession reads the session from this process's own $SSH_CONNECTION
// or, when that is missing or does not read, from the nearest ancestor whose
// does: sudo resets the environment, and the login shell and sudo above it
// still hold the variable. The walk ends below PID 1 or after sshAncestors
// steps, and crosses a change of user, as sudo and su make.
//
// The variable is the environment its process was started with, so it is
// believed only when an sshd session is above the process that holds it. A
// tmux or screen that was attached again, mosh and a process whose parent
// went away keep a variable whose session is gone or is not the one the shell
// is in, and are unsure. So is a shell on a pseudo-terminal that has no value
// at all: tmux started at the console and attached over SSH, run0 and
// machinectl shell. A console on a tty or a serial line is not, even through
// sudo, which runs the command on a pseudo-terminal of its own.
func findSSHSession() sshFinding {
	holder := os.Getpid()
	client, server, port, ok := parseSSHConnection(os.Getenv("SSH_CONNECTION"))
	if !ok {
		pid := procParent(os.Getpid())
		for range sshAncestors {
			if pid <= 1 {
				break
			}
			if client, server, port, ok = parseSSHConnection(procVar(pid, "SSH_CONNECTION")); ok {
				holder = pid
				break
			}
			pid = procParent(pid)
		}
	}
	switch {
	case ok && underSSHD(holder):
		return sshFinding{client: client, server: server, port: port, found: true}
	case ok:
		return sshFinding{unsure: "the SSH_CONNECTION it can see has no SSH login above it, as in tmux, screen or mosh"}
	case pseudoTerminal(procTerminal(os.Getpid())) && !atConsole():
		return sshFinding{unsure: "it is on a pseudo-terminal and sees no SSH_CONNECTION, as in tmux, run0 or machinectl shell"}
	}
	return sshFinding{}
}

// underSSHD says whether an sshd session is an ancestor of the process.
func underSSHD(pid int) bool {
	for range sshAncestors {
		if pid = procParent(pid); pid <= 1 {
			return false
		}
		if slices.Contains(sshdNames, procComm(pid)) {
			return true
		}
	}
	return false
}

// limitsChange says whether next limits management to a list that running
// does not: a zone with anti-lockout and sources whose interfaces or list are
// not the ones a zone of the same name has in running, which is nil for a
// router with no configuration.
func limitsChange(running, next *model.Config) bool {
	key := func(c *model.Config, z *model.Zone) string {
		return strings.Join(slices.Sorted(slices.Values(c.ZoneInterfaces(z.Name))), ",") + "|" +
			strings.Join(slices.Sorted(slices.Values(z.AntiLockout.Sources)), ",")
	}
	for i := range next.Zones {
		z := &next.Zones[i]
		if !z.AntiLockout.Enabled || len(z.AntiLockout.Sources) == 0 {
			continue
		}
		if running == nil {
			return true
		}
		was, ok := running.Zone(z.Name)
		if !ok || !was.AntiLockout.Enabled || key(running, was) != key(next, z) {
			return true
		}
	}
	return false
}

// guardSSHSource refuses a configuration whose management source list would
// cut off the SSH session this command runs in, unless allow is set. It asks
// the web guard's questions with the same rules: the interface the session
// came in on, from its two addresses and the kernel's routes, and the zones
// that let it in under the running configuration and would not under next.
// running is what the router runs, nil when it runs none or that is not
// known. When the interface cannot be named, every zone is a candidate, and
// the message says so. fix says how to add the address. At the console it
// passes. When the shell may be in a session it cannot name, it refuses a
// change that limits management to a list the running configuration does
// not hold.
func guardSSHSource(running, next *model.Config, allow bool, fix func(client netip.Addr) string) error {
	if allow {
		return nil
	}
	limited := false
	for _, z := range next.Zones {
		limited = limited || (z.AntiLockout.Enabled && len(z.AntiLockout.Sources) > 0)
	}
	if !limited {
		return nil
	}
	session := findSSHSession()
	if session.unsure != "" {
		if !limitsChange(running, next) {
			return nil
		}
		return fmt.Errorf("this shell cannot tell where your SSH session comes from (%s), so it cannot check that this change to the management sources leaves you in the web UI and SSH; pass --allow-lockout to go on", session.unsure)
	}
	if !session.found {
		return nil
	}
	client := session.client
	conn := arrival.Conn{Client: client, Local: session.server}
	refusals := arrival.Judge(running, next, arrival.Resolve(guardKernel, conn), client)
	if len(refusals) == 0 {
		return nil
	}
	client = client.WithZone("")
	names := make([]string, len(refusals))
	for i, f := range refusals {
		names[i] = f.Zone
	}
	zones := "zone " + names[0]
	if len(names) > 1 {
		zones = "zones " + strings.Join(names, ", ")
	}
	unknown := ""
	if !refusals[0].Known {
		unknown = ", and this check could not tell which interface it came in on"
	}
	return fmt.Errorf("your SSH session comes from %s, which the management sources of %s do not admit%s, so this would lock you out of the web UI and SSH (%s, or pass --allow-lockout to go on)",
		client, zones, unknown, fix(client))
}

// savedConfig is the configuration the router runs: the saved one, while the
// ruleset saved beside it still names it and its record says the store wrote
// it. It is nil when there is none or it cannot be read, and when something
// else wrote it, as an edit by hand does, since what runs is then not known.
func savedConfig(st *store.Store) *model.Config {
	if err := st.RulesetMatchesConfig(); err != nil {
		return nil
	}
	cfg, sum, err := st.LoadSum()
	if err != nil {
		return nil
	}
	if a, err := st.Applied(); err != nil || a == nil || a.Outside || a.Unapplied || a.Sum != sum {
		return nil
	}
	return cfg
}

func newInitCmd(g *globals) *cobra.Command {
	var opts model.StarterOptions
	var force, allowLockout bool
	var dnsServers, sources []string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Write a starter configuration (does not apply it)",
		Long: `Writes a starter configuration with a lan zone (anti-lockout, allow all)
and an external wan zone with automatic outbound NAT. The WAN keeps a static
address it has a default route through now, with its gateway; otherwise it
takes its addresses by DHCP and SLAAC. A LAN or WAN that is a VLAN, bridge or
bond stays one, with the links it is made of. On a confirmed router a
reboot keeps the last confirmed configuration until you run "ostiole apply";
before the first apply the rendered ruleset is saved as the boot ruleset.

With --wan and no --lan it writes the configuration of a router with one
interface instead: one external wan zone that keeps the address, gateway and
IPv6 setting the link has now, with the web UI and SSH answering on it. It
needs a link that has a global address and a default route.

Over SSH it refuses a management source list that leaves out the address
you are connected from, since the next boot would lock you out. Add the
address with --management-source, or pass --allow-lockout. It follows the
session through sudo and su, and refuses a list when it cannot tell where the
session comes from (tmux, screen, mosh, run0), unless --allow-lockout is given.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			single, err := initIsSingle(cmd, opts, dnsServers, sources)
			if err != nil {
				return err
			}
			st := g.store()
			unlock, err := st.Lock()
			if err != nil {
				return err
			}
			defer unlock()
			if _, err := st.ReadState(store.PendingFile); err == nil {
				return errors.New("an apply is pending or unfinished; finish or revert it where it was started, or wait for the daemon to undo it before running init")
			} else if !errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("check pending apply: %w", err)
			}
			if st.Exists() && !force {
				return fmt.Errorf("%s already has a configuration (use --force to overwrite)", st.Dir)
			}
			// The anti-lockout rule opens the port the UI really listens on.
			opts.WebPort = listenPortOf(installedListen())
			// How sshd lets people in now is what a first configuration
			// keeps, unless the flags say otherwise.
			var closedSSHPorts []uint16
			var sshPortNote string
			readPass, readPort := !cmd.Flags().Changed("ssh-passwords"), !cmd.Flags().Changed("ssh-port")
			if readPass || readPort {
				info := hostSSHD.Read(cmd.Context())
				if readPass {
					opts.SSHPasswords = info.Passwords
				}
				if readPort {
					var session uint16
					if s := findSSHSession(); s.found {
						session = s.port
					}
					switch {
					case !info.Readable && session != 0:
						opts.SSHPort = session
						sshPortNote = fmt.Sprintf("could not read sshd's ports; keeping SSH on %d, the port this session came in on", session)
					case !info.Readable:
						opts.SSHPort = model.DefaultSSHPort
						sshPortNote = fmt.Sprintf("could not read sshd's ports; assuming %d (use --ssh-port to set it)", model.DefaultSSHPort)
					default:
						opts.SSHPort, closedSSHPorts = pickSSHPort(info.Ports, session)
						if session != 0 && !slices.Contains(info.Ports, session) {
							sshPortNote = fmt.Sprintf("this session came in on port %d, which sshd's configuration does not list; keeping %d (pass --ssh-port %d to keep the session's port)", session, opts.SSHPort, session)
						}
					}
				}
			}
			var cfg *model.Config
			if single {
				if cfg, err = initSingleConfig(opts, dnsServers, sources); err != nil {
					return err
				}
			} else {
				if opts.LANSeed, err = lanSeed(opts.LAN); err != nil {
					return err
				}
				if opts.WAN != "" {
					if opts.WANSeed, err = wanSeed(opts.WAN); err != nil {
						return err
					}
				}
				cfg = model.Starter(opts)
			}
			err = guardSSHSource(savedConfig(st), cfg, allowLockout, func(c netip.Addr) string { return "add --management-source " + c.String() })
			if err != nil {
				return err
			}
			ruleset, err := nft.Render(cfg)
			if err != nil {
				return err
			}
			by := audit.ShellActor()
			if _, err := st.Save(cfg, ruleset, store.Author{By: by, Unapplied: true}); err != nil {
				return err
			}
			g.audit().Add(audit.Event{Action: audit.Init, By: by})
			fmt.Fprintf(cmd.OutOrStdout(), "wrote %s\n", st.Dir)
			hasCopy := st.HasConfirmed()
			if force {
				if hasCopy {
					fmt.Fprintln(cmd.OutOrStdout(), "the running configuration is unchanged until you run ostiole apply; a reboot keeps the last confirmed configuration")
				} else {
					fmt.Fprintln(cmd.OutOrStdout(), "the running firewall is unchanged until you run ostiole apply; a reboot will load the new ruleset")
				}
			}
			if sshPortNote != "" {
				fmt.Fprintln(cmd.ErrOrStderr(), sshPortNote)
			}
			if len(closedSSHPorts) > 0 {
				if hasCopy {
					fmt.Fprintf(cmd.OutOrStdout(), "SSH stays open on %d only; the next apply closes sshd's other ports (%s)\n",
						opts.SSHPort, joinPorts(closedSSHPorts))
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "SSH stays open on %d only; the next apply or a reboot closes sshd's other ports (%s)\n",
						opts.SSHPort, joinPorts(closedSSHPorts))
				}
			}
			if single {
				fmt.Fprint(cmd.OutOrStdout(), singleKept(cfg, len(dnsServers) > 0))
			} else {
				fmt.Fprint(cmd.OutOrStdout(), lanKept(cfg, opts.LAN))
				if opts.WAN != "" {
					fmt.Fprint(cmd.OutOrStdout(), wanKept(cfg, opts.WAN))
				}
			}
			fmt.Fprint(cmd.OutOrStdout(), "next: ostiole check && ostiole apply\n")
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.LAN, "lan", "", "LAN interface name (--lan or --wan is required; --wan alone is a router with one interface)")
	f.StringVar(&opts.LANAddress, "lan-address", "", "LAN IPv4 address in CIDR form, e.g. 192.168.1.1/24 (required with --lan)")
	f.StringVar(&opts.WAN, "wan", "", "WAN interface name (with --lan it keeps a static address it has a default route through, else DHCP and SLAAC; without --lan it keeps the address, gateway and IPv6 setting the link has now)")
	f.StringVar(&opts.Hostname, "hostname", "", "hostname")
	f.BoolVar(&opts.ManagementFromWAN, "management-from-wan", false, "turn anti-lockout on for the wan zone, so the web UI and SSH answer on the public side (always on without --lan)")
	f.BoolVar(&opts.Services, "services", false, "enable DHCP and DNS on the LAN (pool derived from the LAN address; needs --lan)")
	f.BoolVar(&opts.SSHPasswords, "ssh-passwords", true, "allow password logins over SSH (default: as this router is set now)")
	f.Uint16Var(&opts.SSHPort, "ssh-port", 0, "TCP port SSH listens on (default: sshd's port this session came in on, else 22, else sshd's first)")
	f.StringSliceVar(&opts.DNSUpstreams, "dns-upstream", nil, "upstream resolvers for the DNS service (default Quad9, over IPv6 when the WAN routes only IPv6, unencrypted)")
	f.StringSliceVar(&dnsServers, "dns-server", nil, "where the router's own lookups go, repeatable; without --lan only (default Quad9 in the family the link has, unencrypted)")
	f.StringSliceVar(&sources, "management-source", nil, "limit the web UI and SSH to this address or network, repeatable; without --lan only (default any address; a list needs an address of yours that does not change)")
	f.BoolVar(&force, "force", false, "overwrite an existing configuration")
	f.BoolVar(&allowLockout, "allow-lockout", false, allowLockoutHelp)
	return cmd
}

// pickSSHPort keeps, of the ports sshd listens on, the one this session
// came in on, then 22, then the first.
func pickSSHPort(ports []uint16, sessionPort uint16) (kept uint16, closed []uint16) {
	switch {
	case sessionPort != 0 && slices.Contains(ports, sessionPort):
		kept = sessionPort
	case len(ports) == 0 || slices.Contains(ports, model.DefaultSSHPort):
		kept = model.DefaultSSHPort
	default:
		kept = ports[0]
	}
	for _, p := range ports {
		if p != kept {
			closed = append(closed, p)
		}
	}
	return kept, closed
}

func joinPorts(ports []uint16) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(int(p))
	}
	return strings.Join(s, ", ")
}

// initIsSingle checks the flags of init against each other and says whether
// they ask for a router with one interface.
func initIsSingle(cmd *cobra.Command, o model.StarterOptions, dnsServers, sources []string) (bool, error) {
	if cmd.Flags().Changed("ssh-port") && o.SSHPort == 0 {
		return false, errors.New("--ssh-port must be 1-65535")
	}
	switch {
	case o.LAN == "" && o.WAN == "":
		return false, errors.New("--lan or --wan is required")
	case o.LAN != "" && o.LANAddress == "":
		return false, errors.New("--lan needs --lan-address")
	case o.LAN == "" && o.LANAddress != "":
		return false, errors.New("--lan-address needs --lan")
	case o.LAN != "":
		if len(dnsServers) > 0 || len(sources) > 0 {
			return false, errors.New("--dns-server and --management-source are for a router with one interface, which has no --lan")
		}
		return false, nil
	case cmd.Flags().Changed("management-from-wan") && !o.ManagementFromWAN:
		return false, errors.New("--management-from-wan cannot be off without --lan: the web UI and SSH answer on the one interface")
	case o.Services:
		return false, errors.New("--services needs --lan: there is no network for it to serve")
	case cmd.Flags().Changed("dns-upstream"):
		return false, errors.New("--dns-upstream is for the DNS service, which needs --lan; --dns-server sets where the router's own lookups go")
	}
	return true, nil
}

// initSingleConfig is the configuration of a router with one interface, the
// way the link is addressed now.
func initSingleConfig(o model.StarterOptions, dnsServers, sources []string) (*model.Config, error) {
	seed, err := singleSeed(o.WAN)
	if err != nil {
		return nil, err
	}
	cfg, err := model.StarterSingle(model.SingleOptions{
		Hostname:          o.Hostname,
		Interface:         *seed.Interface,
		Supporting:        seed.Supporting,
		Gateways:          seed.Gateways,
		Routed:            &seed.Routed,
		WebPort:           o.WebPort,
		SSHPort:           o.SSHPort,
		SSHPasswords:      o.SSHPasswords,
		DNSServers:        dnsServers,
		ManagementSources: sources,
	})
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// singleKept says what a configuration of one interface keeps and opens, so
// what applying it does is not a surprise. dnsGiven is true when the
// resolvers came from --dns-server.
func singleKept(cfg *model.Config, dnsGiven bool) string {
	in := cfg.Interfaces[0]
	from := "from any address"
	for _, z := range cfg.Zones {
		if z.Name == in.Zone && len(z.AntiLockout.Sources) > 0 {
			from = "only from " + strings.Join(z.AntiLockout.Sources, ", ") + " (if your address changes, the provider's console is the way back)"
		}
	}
	dns := strings.Join(cfg.System.DNSServers, ", ")
	if !dnsGiven {
		dns = "Quad9 (" + dns + ")"
	}
	m := cfg.System.Management
	return shapeKept(in) + addressingKept(cfg, in) + fmt.Sprintf(`the web UI (port %d) and SSH (port %d) answer on %s %s
the router's own lookups go to %s, unencrypted
`, m.WebPort, m.SSHPort, in.Name, from, dns)
}

// wanKept says what a configuration with a LAN keeps of its WAN: its shape,
// and its addressing once a static address is kept on it.
func wanKept(cfg *model.Config, wan string) string {
	for _, in := range cfg.Interfaces {
		if in.Name != wan {
			continue
		}
		kept := shapeKept(in)
		if in.IPv4.Mode == model.AddrStatic || in.IPv6.Mode == model.AddrStatic {
			kept += addressingKept(cfg, in)
		}
		return kept
	}
	return ""
}

// lanKept says what a configuration keeps of its LAN's shape.
func lanKept(cfg *model.Config, lan string) string {
	for _, in := range cfg.Interfaces {
		if in.Name == lan {
			return shapeKept(in)
		}
	}
	return ""
}

// shapeKept says what a VLAN, bridge or bond is kept as, and is empty for
// any other interface.
func shapeKept(in model.Interface) string {
	switch {
	case in.VLAN != nil:
		return fmt.Sprintf("%s stays VLAN %d on %s\n", in.Name, in.VLAN.ID, in.VLAN.Parent)
	case in.Bridge != nil:
		return fmt.Sprintf("%s stays a bridge of %s\n", in.Name, strings.Join(in.Bridge.Members, ", "))
	case in.Bond != nil:
		return fmt.Sprintf("%s stays a bond of %s in mode %s\n", in.Name, strings.Join(in.Bond.Members, ", "), in.Bond.Mode)
	}
	return ""
}

// addressingKept says how an interface of a first configuration is addressed,
// in each family.
func addressingKept(cfg *model.Config, in model.Interface) string {
	gateway := func(v6 bool) string {
		for _, gw := range cfg.Gateways {
			if addr, err := netip.ParseAddr(gw.Address); err == nil && gw.Interface == in.Name && addr.Is6() == v6 {
				return ", gateway " + gw.Address
			}
		}
		return ""
	}
	v4 := string(in.IPv4.Mode)
	switch in.IPv4.Mode {
	case model.AddrStatic:
		v4 = "static " + in.IPv4.Address + gateway(false)
	case model.AddrDHCP:
		v4 = "DHCP"
	}
	v6 := string(in.IPv6.Mode)
	switch in.IPv6.Mode {
	case model.AddrStatic:
		v6 = "static " + in.IPv6.Address + gateway(true)
	case model.AddrSLAAC:
		v6 = "router advertisements (SLAAC)"
		if in.IPv6.Token != "" {
			v6 += ", keeping the host part the address has now"
		}
	case model.AddrDHCP:
		v6 = "DHCPv6"
	}
	return fmt.Sprintf("kept on %s: IPv4 %s; IPv6 %s\n", in.Name, v4, v6)
}

// checkFSRoot overrides the root filesystem path for foreign networkd checks in tests.
var checkFSRoot string

func newCheckCmd(g *globals) *cobra.Command {
	src := &configSource{}
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Validate the configuration and dry-run the ruleset with nft",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := src.load(g.store())
			if err != nil {
				return err
			}
			eng, err := g.engine()
			if err != nil {
				return err
			}
			plan, err := eng.Check(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "ok: %d zones, %d interfaces, %d rules, %d bytes of nftables, %d network units\n",
				len(cfg.Zones), len(cfg.Interfaces), len(cfg.Rules), len(plan.Ruleset), len(plan.Network))
			if g.netBackend != "none" {
				if foreign, err := network.InspectForeignUnits(checkFSRoot); err == nil {
					for _, u := range foreign {
						fmt.Fprintf(cmd.ErrOrStderr(), "warning: foreign networkd unit %s\n", formatForeignUnit(u))
					}
				}
			}
			return nil
		},
	}
	src.addFlags(cmd)
	return cmd
}

func formatForeignUnit(u network.ForeignUnit) string {
	detail := u.Severity
	if len(u.Links) > 0 {
		detail += ", links: " + strings.Join(u.Links, ", ")
	}
	return fmt.Sprintf("%s (%s)", u.Path, detail)
}

func newRenderCmd(g *globals) *cobra.Command {
	src := &configSource{}
	cmd := &cobra.Command{
		Use:   "render",
		Short: "Print the nftables ruleset for the configuration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := src.load(g.store())
			if err != nil {
				return err
			}
			ruleset, err := nft.Render(cfg)
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), ruleset)
			return err
		},
	}
	src.addFlags(cmd)
	return cmd
}

func newApplyCmd(g *globals) *cobra.Command {
	src := &configSource{}
	var timeout time.Duration
	var yes, allowLockout bool
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Load the configuration into the kernel with a confirmation window",
		Long: `Applies the ruleset, then waits for you to press Enter. If you do not confirm
within the timeout (for example because the change cut your session), the
previous ruleset is restored automatically. Use --yes to commit immediately.

Over SSH it refuses a configuration whose management source list leaves out
the address you are connected from, or changes it when the shell cannot tell
where the session comes from (tmux, screen, mosh, run0); --allow-lockout goes
on anyway.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, base, err := src.load(g.store())
			if err != nil {
				return err
			}
			// A list the guard cannot read would be refused as one that leaves
			// the session out, and hide what is wrong with it.
			if err := cfg.Validate(); err != nil {
				return err
			}
			err = guardSSHSource(savedConfig(g.store()), cfg, allowLockout, func(c netip.Addr) string {
				return "add " + c.String() + " to the zone's management sources"
			})
			if err != nil {
				return err
			}
			if yes {
				timeout = 0
			}
			if timeout > 0 && !stdinIsTerminal() {
				return errors.New("confirmation needs an interactive terminal; use --yes to commit immediately")
			}
			eng, err := g.engine()
			if err != nil {
				return err
			}
			defer g.pushIfRestored(cmd.Context())
			out := cmd.OutOrStdout()
			by := audit.ShellActor()
			ctx, stop := signalContext(cmd.Context())
			defer stop()
			res, err := eng.Apply(ctx, cfg, engine.ApplyOptions{ConfirmTimeout: timeout, Base: base, By: by})
			if err != nil {
				return err
			}
			if !res.Pending {
				fmt.Fprintln(out, "applied and committed")
				return nil
			}
			printWindowNotes(out, res)
			fmt.Fprintf(out, "applied; press Enter within %s to confirm, or it reverts\n", timeout.Truncate(time.Second))
			return waitForConfirm(ctx, eng, by, res.Deadline, res.NoFirewallRollback, cmd.InOrStdin(), out)
		},
	}
	src.addFlags(cmd)
	cmd.Flags().DurationVar(&timeout, "confirm-timeout", 60*time.Second, "how long to wait for confirmation before reverting")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "commit immediately without a confirmation window")
	cmd.Flags().BoolVar(&allowLockout, "allow-lockout", false, allowLockoutHelp)
	return cmd
}

// sessionSignals end a session. SIGHUP is what a dropped SSH session sends.
var sessionSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

// signalContext is cancelled by the signals that end a session, so a
// command in a confirm window reverts instead of dying with the apply
// unconfirmed. An apply whose context is cancelled before it has changed
// anything stops there; one that has begun finishes whatever the context
// does, and the commands it runs are in process groups of their own, out
// of reach of the terminal's signals. stop ends the watch. It cannot undo
// what goBack ignores, since os/signal has no way back from Ignore, which is
// fine for a command that exits as soon as the revert is over.
func signalContext(parent context.Context) (ctx context.Context, stop context.CancelFunc) {
	ctx, stopSignals := signal.NotifyContext(parent, sessionSignals...)
	// Watched and never read, which keeps their default action from
	// happening. SIGPIPE: a write to a closed pipe on stdout or stderr kills
	// a Go process unless it is watched, and that would end a revert half
	// way. SIGTSTP: a stopped process stops the timer that reverts the apply.
	// The signal package drops what does not fit in the channel.
	idle := make(chan os.Signal, 1)
	signal.Notify(idle, syscall.SIGPIPE, syscall.SIGTSTP)
	return ctx, func() {
		signal.Stop(idle)
		stopSignals()
	}
}

// hold ignores the signals that cut a session for what is left of the
// process, so a second Ctrl-C or the hangup that follows the first cannot
// end a revert, and the commands it starts inherit that. It then says what
// is going on. Nobody may be reading the terminal, so the line is best
// effort.
func hold(out io.Writer, line string) {
	signal.Ignore(sessionSignals...)
	fmt.Fprintln(out, line)
}

// goBack puts the router back now and returns once it has, with why as the
// line that tells the user to wait.
func goBack(eng *engine.Engine, by audit.Actor, out io.Writer, why string) error {
	hold(out, why+"; reverting...")
	err := eng.Revert(context.Background(), by)
	if errors.Is(err, engine.ErrNothingPending) {
		// The window's own timer undid it first. Lapse waits for that to
		// end and says how it went.
		err = eng.Lapse()
		if errors.Is(err, engine.ErrUndone) {
			return errors.New("it had already been undone, and another apply now holds the router")
		}
		if err != nil {
			return fmt.Errorf("going back failed: %w", err)
		}
		return nil
	}
	if errors.Is(err, engine.ErrUndone) {
		return errors.New("it had already been undone, and another apply now holds the router")
	}
	return err
}

// printWindowNotes writes any warning or note about rollback state before a
// confirmation window waits for Enter.
func printWindowNotes(out io.Writer, res *engine.ApplyResult) {
	switch {
	case res.NoFirewallRollback:
		fmt.Fprintln(out, "warning: no confirmed configuration is kept; if you do not confirm, this window puts back the network, services and shaping files, but not the firewall or the router's own settings")
	case res.StoreUnapplied:
		fmt.Fprintln(out, "note: saved configuration was not applied; reverting restores the last confirmed firewall, while the saved file stays on disk")
	}
}

// waitForConfirm blocks until Enter is pressed (confirm), the deadline passes
// (the engine goes back, and this waits until it has), or ctx is cancelled
// (revert now, and this waits until it has). A ctx that is already cancelled
// never confirms, whatever is waiting on the input.
func waitForConfirm(ctx context.Context, eng *engine.Engine, by audit.Actor, deadline time.Time, noFirewallRollback bool, in io.Reader, out io.Writer) error {
	interrupted := func() error {
		if err := goBack(eng, by, out, "interrupted"); err != nil {
			return err
		}
		if noFirewallRollback {
			return errors.New("interrupted; reverted the network, services and shaping files, but not the firewall or the router's own settings")
		}
		return errors.New("interrupted; reverted to the previous ruleset")
	}
	// lapsed is the window's own undo, which Lapse waits for.
	lapsed := func() error {
		if err := eng.Lapse(); err != nil {
			if errors.Is(err, engine.ErrUndone) {
				return errors.New("not confirmed in time; it had already been undone, and another apply now holds the router")
			}
			return fmt.Errorf("not confirmed in time, and going back failed: %w", err)
		}
		if noFirewallRollback {
			return errors.New("not confirmed in time; reverted the network, services and shaping files, but not the firewall or the router's own settings")
		}
		return errors.New("not confirmed in time; reverted to the previous ruleset")
	}
	if ctx.Err() != nil {
		return interrupted()
	}
	enter := make(chan error, 1)
	go func() {
		_, err := bufio.NewReader(in).ReadString('\n')
		enter <- err
	}()
	select {
	case err := <-enter:
		if err != nil {
			// stdin closed without a newline: the session is gone, revert.
			if rerr := goBack(eng, by, out, "input closed"); rerr != nil {
				return rerr
			}
			if noFirewallRollback {
				return errors.New("input closed before confirmation; reverted the network, services and shaping files, but not the firewall or the router's own settings")
			}
			return errors.New("input closed before confirmation; reverted")
		}
		if ctx.Err() != nil {
			return interrupted()
		}
		if _, err := eng.Confirm(ctx, by); err != nil {
			if errors.Is(err, engine.ErrNothingPending) {
				// Enter came after the window's timer had begun to undo.
				return lapsed()
			}
			return err
		}
		fmt.Fprintln(out, "confirmed and committed")
		return nil
	case <-time.After(time.Until(deadline)):
		hold(out, "not confirmed in time; reverting...")
		return lapsed()
	case <-ctx.Done():
		return interrupted()
	}
}

var stdinIsTerminal = func() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func newLoadCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "load",
		Short: "Load the last confirmed ruleset (used at boot)",
		Long: `Loads the last confirmed ruleset. While the saved configuration is unapplied
and a confirmed copy exists, loads that copy instead of the unapplied store.
When the ruleset is missing or nft refuses it, the configuration is rendered
again. When that will not load either, a fallback goes in that accepts only
the management ports and forwards nothing, and the command fails so the unit
shows it.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			eng, err := g.engine()
			if err != nil {
				return err
			}
			res, err := eng.Load(cmd.Context())
			if err != nil {
				return err
			}
			switch res.Source {
			case engine.LoadedSaved:
				fmt.Fprintln(cmd.OutOrStdout(), "loaded confirmed ruleset")
			case engine.LoadedConfirmed:
				if res.Reason != nil {
					fmt.Fprintf(cmd.OutOrStdout(), "loaded last confirmed configuration, rendered again (saved configuration is not applied; saved ruleset did not load: %v)\n", res.Reason)
				} else {
					fmt.Fprintln(cmd.OutOrStdout(), "loaded last confirmed configuration (saved configuration is not applied)")
				}
			case engine.LoadedRendered:
				fmt.Fprintf(cmd.OutOrStdout(), "loaded the confirmed configuration, rendered again: the saved ruleset did not load (%v)\n", res.Reason)
			default:
				return fmt.Errorf("loaded the fallback ruleset, which accepts only the management ports and forwards nothing: the saved ruleset did not load (%w)", res.Reason)
			}
			g.pushFeedSets(cmd.Context())
			return nil
		},
	}
}

func newStatusCmd(g *globals) *cobra.Command {
	var changes bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show configuration and kernel state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// The backend worth reporting is the running daemon's, not this
			// command's default.
			if args := daemonArgs(g.configDir, "/proc"); args != nil && !cmd.Flags().Changed("network-backend") {
				g.netBackend = flagValue(args, "network-backend", g.netBackend)
			}
			st := g.store()
			eng, err := g.engine()
			if err != nil {
				return err
			}
			status, err := eng.Status(cmd.Context())
			if err != nil {
				return err
			}
			revs, _ := st.Revisions()
			nftVersion := "unavailable"
			if v, err := (&nft.Exec{Bin: g.nftBin}).Version(cmd.Context()); err == nil {
				nftVersion = v
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintf(w, "config dir\t%s\n", st.Dir)
			fmt.Fprintf(w, "configured\t%v\n", status.Configured)
			fmt.Fprintf(w, "table loaded\t%v\n", status.TableLoaded)
			if f := status.Fallback; f != nil {
				fmt.Fprintf(w, "fallback ruleset\tsince %s: %s\n", f.Since.Local().Format("2006-01-02 15:04"), f.Reason)
			}
			if u := status.Unapplied; u != nil {
				how := "changed outside Ostiole"
				if u.Reason == "init" {
					how = "written by init"
				}
				state := "no confirmed copy; following saved"
				if u.HasConfirmed {
					state = "running last confirmed"
				}
				fmt.Fprintf(w, "saved configuration\t%s on %s, not yet applied (%s)\n", how, u.Time.Local().Format("2006-01-02 15:04"), state)
			}
			fmt.Fprintf(w, "network backend\t%s\n", status.Network)
			drift, driftErr := eng.Drift()
			switch {
			case driftErr != nil:
				fmt.Fprintf(w, "not applied with this version\tunknown: %v\n", driftErr)
			case drift == nil:
				fmt.Fprintf(w, "not applied with this version\tnothing\n")
			default:
				n := len(drift.Changes) + drift.More
				lines := "lines"
				if n == 1 {
					lines = "line"
				}
				fmt.Fprintf(w, "not applied with this version\t%s (%d %s)\n", strings.Join(drift.Parts, ", "), n, lines)
			}
			fmt.Fprintf(w, "revisions\t%d\n", len(revs))
			fmt.Fprintf(w, "nft\t%s\n", nftVersion)
			if tables, err := (&nft.Exec{Bin: g.nftBin}).ListTables(cmd.Context()); err == nil {
				var foreign []string
				for _, t := range tables {
					if t != nft.Table {
						foreign = append(foreign, t)
					}
				}
				fmt.Fprintf(w, "other nft tables\t%s\n", strings.Join(foreign, ", "))
			}
			if comp, err := install.Competitors(cmd.Context(), install.ExecSystemctl{}); err == nil {
				var names []string
				for _, c := range comp {
					if c.Conflicts() {
						names = append(names, fmt.Sprintf("%s (%s, %s)", c.Name, c.Active, c.Enabled))
					}
				}
				fmt.Fprintf(w, "conflicting services\t%s\n", strings.Join(names, ", "))
			}
			if g.netBackend != "none" {
				if foreign, err := network.InspectForeignUnits(checkFSRoot); err == nil && len(foreign) > 0 {
					items := make([]string, 0, len(foreign))
					for _, u := range foreign {
						items = append(items, formatForeignUnit(u))
					}
					fmt.Fprintf(w, "foreign networkd units\t%s\n", strings.Join(items, ", "))
				}
			}
			if err := w.Flush(); err != nil {
				return err
			}
			if changes && drift != nil {
				printDrift(cmd.OutOrStdout(), drift)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&changes, "changes", false, "also list the lines applying the configuration again would change")
	return cmd
}

// printDrift lists a drift's lines the way the apply bar does.
func printDrift(out io.Writer, d *engine.Drift) {
	fmt.Fprintln(out)
	for _, c := range d.Changes {
		if c.Kind == "removed" {
			fmt.Fprintf(out, "- %s: %s\n", c.Path, c.Before)
		} else {
			fmt.Fprintf(out, "+ %s: %s\n", c.Path, c.After)
		}
	}
	if d.More > 0 {
		fmt.Fprintf(out, "and %d more\n", d.More)
	}
}

func newRevisionsCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "revisions",
		Short: "List archived configuration revisions, newest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st := g.store()
			revs, err := st.Revisions()
			if err != nil {
				return err
			}
			cur, err := st.Applied()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch {
			case cur == nil:
			case cur.Outside:
				fmt.Fprintf(out, "changed outside Ostiole on %s\n\n", cur.Time.Local().Format(time.RFC3339))
			case cur.Unapplied:
				fmt.Fprintf(out, "written by init on %s, not yet applied\n\n", cur.Time.Local().Format(time.RFC3339))
			default:
				fmt.Fprintf(out, "in force since %s, applied by %s\n\n", cur.Time.Local().Format(time.RFC3339), appliedBy(cur))
			}
			w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tTIME\tSIZE\tAPPLIED BY")
			for _, r := range revs {
				by := "-"
				switch {
				case r.Applied == nil:
				case r.Applied.Outside:
					by = "changed outside Ostiole"
				case r.Applied.Unapplied:
					by = "written by init (not applied)"
				default:
					by = appliedBy(r.Applied)
				}
				fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", r.ID, r.Time.Local().Format(time.RFC3339), r.Size, by)
			}
			return w.Flush()
		},
	}
}

// appliedBy names who applied a configuration, where from, and who
// confirmed it when that was someone else.
func appliedBy(a *store.Applied) string {
	s := actorText(a.By)
	if a.By.Address != "" {
		s += " from " + a.By.Address
	}
	if a.ConfirmedBy != nil {
		s += ", confirmed by " + actorText(*a.ConfirmedBy)
	}
	return s
}

// actorText names an actor as the UI does: an account by its name, a
// token or a shell user marked as one.
func actorText(a audit.Actor) string {
	switch a.Kind {
	case audit.Token, audit.Shell:
		if a.Name != "" {
			return a.Name + " (" + a.Kind + ")"
		}
	}
	return a.Who()
}

func newCountersCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "counters",
		Short: "Show live packet and byte counters per rule",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			eng, err := g.engine()
			if err != nil {
				return err
			}
			counters, err := eng.Counters(cmd.Context())
			if err != nil {
				return err
			}
			keys := make([]string, 0, len(counters))
			for k := range counters {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "RULE\tPACKETS\tBYTES")
			for _, k := range keys {
				c := counters[k]
				fmt.Fprintf(w, "%s\t%d\t%d\n", k, c.Packets, c.Bytes)
			}
			return w.Flush()
		},
	}
}

// printDetected lists the default routes the kernel already has. Most
// routers get one from DHCP before anyone configures anything, and it is
// the one carrying the traffic.
func printDetected(cmd *cobra.Command, cfg *model.Config) {
	found, err := gateway.Detect(cfg)
	if err != nil || len(found) == 0 {
		return
	}
	writeDetected(cmd.OutOrStdout(), cfg, found)
}

func writeDetected(out io.Writer, cfg *model.Config, found []gateway.Detected) {
	fmt.Fprintln(out, "\ndefault routes this router already has:")
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "GATEWAY\tINTERFACE\tFAMILY\tMETRIC\tFROM\tCONFIGURED AS")
	suggested := gateway.SuggestAll(cfg, found)
	for i, d := range found {
		as := d.Configured
		switch {
		case as != "":
		case d.Disabled != "":
			as = d.Disabled + ", disabled"
		case gateway.Followable(cfg, d) && suggested[i] != nil:
			as = "not configured (" + suggested[i].Name + " would cover it)"
		case d.Interface != "":
			as = "not configured (no gateway on " + d.Interface + " can follow it)"
		default:
			as = "not configured"
		}
		addr := d.Address
		if addr == "" {
			if d.Interface != "" {
				addr = "dev " + d.Interface
			} else {
				addr = "-"
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", addr, d.Interface, d.Family, d.Metric, d.Protocol, as)
	}
	_ = w.Flush()
}

func newPolicyCmd(g *globals) *cobra.Command {
	var clearRules bool
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Show where rules that pick a gateway send their traffic",
		Long: `Lists every gateway and gateway group that firewall rules can route
through, with the packet mark the firewall sets, the routing table that
answers it, and what the kernel currently has in that table. With two
external interfaces or more it lists the replies too: the table each one
answers what came in on it through, and where that table sends them now.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if clearRules {
				return policy.NewInstaller(slog.Default()).Clear()
			}
			cfg, err := g.store().Load()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			targets := policy.Plan(cfg, policyHops(cmd.Context(), cfg))
			if len(targets) == 0 {
				fmt.Fprintln(out, "no gateways or gateway groups configured")
			} else {
				w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
				fmt.Fprintln(w, "NAME\tKIND\tMARK\tTABLE\tRULES\tNEXT HOP")
				for _, t := range targets {
					kind := "gateway"
					if t.Group {
						kind = "group"
					}
					rules := 0
					for _, r := range cfg.Rules {
						if r.Enabled && r.Gateway == t.Name {
							rules++
						}
					}
					fmt.Fprintf(w, "%s\t%s\t0x%x\t%d\t%d\t%s\n",
						t.Name, kind, t.Mark, t.Table, rules, policyNextHop(t))
				}
				if err := w.Flush(); err != nil {
					return err
				}
			}
			replies, err := policy.Replies(cfg)
			if err != nil || len(replies) == 0 {
				return err
			}
			fmt.Fprintln(out, "\nreplies:")
			w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "INTERFACE\tTABLE\tNEXT HOP")
			for _, r := range replies {
				hops := strings.Join(r.NextHops, ", ")
				if hops == "" {
					hops = "none (answers follow the default route)"
				}
				fmt.Fprintf(w, "%s\t%d\t%s\n", r.Interface, r.Table, hops)
			}
			return w.Flush()
		},
	}
	cmd.Flags().BoolVar(&clearRules, "clear", false, "remove every policy routing table and ip rule Ostiole owns")
	return cmd
}

// policyHops resolves each gateway's next hop without probing: the CLI
// reports what the kernel is doing, it does not decide anything. Gateways
// count as usable so the plan shows where traffic would go.
func policyHops(_ context.Context, cfg *model.Config) map[string]policy.Hop {
	router := gateway.ReadOnlyRouter{Router: gateway.NewNetlinkRouter()}
	hops := map[string]policy.Hop{}
	for _, gw := range cfg.Gateways {
		if !gw.Enabled {
			continue
		}
		if in, ok := cfg.Interface(gw.Interface); ok && !in.Enabled {
			continue
		}
		if cfg.TunnelGateway(gw) {
			hops[gw.Name] = policy.NewHop(cfg, gw, "", true)
			continue
		}
		v4, v6 := gateway.Resolve(router, cfg, gw)
		addr, addr6 := v4, v6
		if gw.Address != "" {
			if v4 == "" && v6 == "" {
				addr, addr6 = "", ""
			} else {
				addr, addr6 = model.FormatIP(gw.Address), ""
			}
		}
		hops[gw.Name] = policy.NewFamilyHop(cfg, gw, addr, addr6, true, true)
	}
	return hops
}

func policyNextHop(t policy.Target) string {
	if active := t.ActiveHops(); len(active) > 0 {
		hops := make([]string, 0, len(active))
		for _, ah := range active {
			if ah.Address != "" {
				hops = append(hops, ah.Address+" dev "+ah.Interface)
			} else {
				hops = append(hops, "dev "+ah.Interface)
			}
		}
		return strings.Join(hops, ", ")
	}
	if t.Block && !t.Group {
		return "blackhole (a tunnel gateway blocks)"
	}
	if t.Block {
		return "blackhole (group is set to block)"
	}
	return "none (traffic follows the default route)"
}

func newShapingCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "shaping",
		Short: "Show the speeds interfaces are held to and what the kernel has",
		Long: `Lists every interface that has been given a line speed, each shaped
direction, and whether the queue for it is in the kernel. Nothing here
changes anything: it reports what the last apply put in place.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := g.store().Load()
			if err != nil {
				return err
			}
			rep, err := g.shaper().Status(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if rep.Reason != "" {
				fmt.Fprintln(out, rep.Reason)
			}
			if len(rep.Interfaces) == 0 {
				fmt.Fprintln(out, "no interface has a speed set")
				return nil
			}
			w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "INTERFACE\tZONE\tLINK\tDIRECTION\tSPEED\tSTATE")
			for _, in := range rep.Interfaces {
				for _, d := range []struct {
					name  string
					state shaping.DirectionStatus
				}{{"download", in.Download}, {"upload", in.Upload}} {
					if d.state.Rate == 0 {
						continue
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
						in.Name, orDash(in.Zone), in.Link, d.name,
						formatBits(d.state.Rate), shapeState(in, d.state))
				}
			}
			return w.Flush()
		},
	}
}

// shapeState answers the only question worth asking of a row: is the
// queue there, and if not, whose fault is that.
func shapeState(in shaping.InterfaceStatus, d shaping.DirectionStatus) string {
	switch {
	case d.Installed:
		return "in place"
	case !in.Present:
		return "waiting for the link"
	}
	return "not installed"
}

// formatBits writes a rate the way a line is sold.
func formatBits(bits int64) string {
	switch {
	case bits >= 1_000_000_000 && bits%1_000_000_000 == 0:
		return fmt.Sprintf("%d Gbit/s", bits/1_000_000_000)
	case bits >= 1_000_000 && bits%1_000_000 == 0:
		return fmt.Sprintf("%d Mbit/s", bits/1_000_000)
	case bits%1000 == 0:
		return fmt.Sprintf("%d kbit/s", bits/1000)
	}
	return fmt.Sprintf("%d bit/s", bits)
}

// gatewayState names what the monitor made of a gateway.
func gatewayState(online, unknown, never bool) string {
	switch {
	case unknown:
		return "unknown"
	case online:
		return "up"
	case never:
		return "never answered"
	}
	return "down"
}

// gatewayProber, gatewayRouter and suggestGatewayMonitor let tests run the
// gateways commands without raw sockets or netlink.
var (
	gatewayProber         = func() gateway.Prober { return gateway.NewICMPProber() }
	gatewayRouter         = func() gateway.Router { return gateway.ReadOnlyRouter{Router: gateway.NewNetlinkRouter()} }
	suggestGatewayMonitor = gateway.SuggestMonitor
)

func newGatewaysCmd(g *globals) *cobra.Command {
	var count int
	cmd := &cobra.Command{
		Use:   "gateways",
		Short: "Probe the configured gateways and show the result",
		Long: `Probes each enabled gateway the same way the daemon's monitor does.
Needs root for the raw socket. The daemon keeps watching continuously and
moves the default route off a gateway that stops answering.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := g.store().Load()
			if err != nil {
				return err
			}
			defer printDetected(cmd, cfg)
			if len(cfg.Gateways) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no gateways configured")
				return nil
			}
			// Probing only: the CLI never moves routes out from under the
			// daemon.
			mon := gateway.New(gatewayProber(), gatewayRouter(), slog.Default())
			mon.Configure(cfg)
			for i := 0; i < count; i++ {
				mon.Tick(cmd.Context())
			}
			statuses := mon.Statuses()
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tINTERFACE\tFAMILY\tGATEWAY\tMONITOR\tSTATE\tRTT\tLOSS")
			for _, s := range statuses {
				families := s.Families
				if len(families) == 0 {
					families = []gateway.FamilyStatus{{
						Family: "-", Address: s.Address, Online: s.Online, Unknown: s.Unknown,
						NeverAnswered: s.NeverAnswered, LatencyMS: s.LatencyMS, LossPercent: s.LossPercent,
					}}
				}
				for _, f := range families {
					state := gatewayState(f.Online, f.Unknown, f.NeverAnswered)
					if s.Active {
						state += " (active)"
					}
					monitor := s.Monitor
					if len(s.Families) > 1 {
						monitor = f.Address
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%.1fms\t%.0f%%\n",
						s.Name, s.Interface, f.Family, f.Address, monitor, state, f.LatencyMS, f.LossPercent)
				}
			}
			if err := w.Flush(); err != nil {
				return err
			}
			if sole, ok := soleUnmonitoredGateway(cfg); ok {
				for _, s := range statuses {
					if s.Name == sole.Name && gatewayAllLost(s) {
						if s.LastError == "no gateway address yet" || s.LastError == "gateway address lost" {
							fmt.Fprintln(cmd.OutOrStdout(), "\nhint: no next hop yet; check the line or its lease.")
						} else {
							fmt.Fprintf(cmd.OutOrStdout(),
								"\nhint: next hop did not answer ping; run \"ostiole gateways suggest %s\" to look for a nearby monitor address, or set one on the gateway.\n",
								sole.Name)
						}
						break
					}
				}
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&count, "probes", gateway.RiseAfter,
		"how many probes to send before reporting; the daemon needs three losses, or the gateway's own count, to call it down")
	cmd.AddCommand(newGatewaysSuggestCmd(g))
	return cmd
}

func isTunnelOrTailscaleGateway(cfg *model.Config, gw model.Gateway) bool {
	if cfg == nil {
		return false
	}
	if cfg.TunnelGateway(gw) {
		return true
	}
	in, ok := cfg.Interface(gw.Interface)
	return ok && in.Tailscale != nil
}

func soleUnmonitoredGateway(cfg *model.Config) (model.Gateway, bool) {
	var sole model.Gateway
	count := 0
	for _, gw := range cfg.Gateways {
		if !gw.Enabled || isTunnelOrTailscaleGateway(cfg, gw) {
			continue
		}
		if in, ok := cfg.Interface(gw.Interface); ok && !in.Enabled {
			continue
		}
		count++
		sole = gw
	}
	if count != 1 || strings.TrimSpace(sole.Monitor) != "" {
		return model.Gateway{}, false
	}
	return sole, true
}

func gatewayAllLost(s gateway.Status) bool {
	if len(s.Families) == 0 {
		return s.LossPercent == 100
	}
	for _, f := range s.Families {
		if f.LossPercent == 100 {
			return true
		}
	}
	return false
}

func newGatewaysSuggestCmd(g *globals) *cobra.Command {
	var iface, family, target string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "suggest [name]",
		Short: "Find a nearby router hop that answers ping for a gateway's monitor address",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := g.store().Load()
			if err != nil {
				if iface == "" || len(args) > 0 || !errors.Is(err, store.ErrNotFound) {
					return err
				}
				cfg = nil
			}
			var gw *model.Gateway
			if len(args) == 1 {
				found, ok := cfg.Gateway(args[0])
				if !ok {
					return fmt.Errorf("no gateway named %q", args[0])
				}
				gw = found
			} else if iface == "" {
				var picked []model.Gateway
				for _, cand := range cfg.Gateways {
					if !cand.Enabled || isTunnelOrTailscaleGateway(cfg, cand) {
						continue
					}
					if in, ok := cfg.Interface(cand.Interface); ok && !in.Enabled {
						continue
					}
					picked = append(picked, cand)
				}
				if len(picked) != 1 {
					return errors.New("name a gateway or pass --interface")
				}
				gw = &picked[0]
			}

			var gwAddr string
			if gw != nil {
				if iface == "" || iface == gw.Interface {
					iface = gw.Interface
					gwAddr = gw.Address
				}
			}
			if isTunnelOrTailscaleGateway(cfg, model.Gateway{Interface: iface, Address: gwAddr}) {
				return errors.New("monitor address suggestion is not available for tunnel gateways")
			}
			if master, enslaved := cfg.PortMaster(iface); enslaved {
				return fmt.Errorf("monitor address suggestion is not available for %s, which is part of %s", iface, master)
			}

			famGW := gw
			if gw != nil && iface != gw.Interface {
				famGW = nil
			}
			fam, err := resolveSuggestFamily(cmd.Context(), cfg, famGW, iface, gwAddr, family)
			if err != nil {
				return err
			}
			tgt := strings.TrimSpace(target)
			if tgt == "" {
				tgt = gateway.DefaultSuggestTarget(cfg, fam)
			} else if err := gateway.ValidateSuggestTarget(tgt, fam); err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
			defer cancel()
			res, err := suggestGatewayMonitor(ctx, gateway.SuggestOptions{
				Interface:      iface,
				GatewayAddress: gwAddr,
				Family:         fam,
				Target:         tgt,
			})
			if err != nil {
				if errors.Is(err, syscall.EPERM) || strings.Contains(err.Error(), "operation not permitted") {
					return fmt.Errorf("%w (needs root for raw ICMP sockets)", err)
				}
				return err
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}
			out := cmd.OutOrStdout()
			if res.Suggested != nil {
				fmt.Fprintf(out, "suggested monitor address: %s (hop %d, %.1fms)\n%s\n",
					res.Suggested.Address, res.Suggested.TTL, res.Suggested.RTTMS, res.Note)
				return nil
			}
			if len(res.Hops) > 0 {
				w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
				fmt.Fprintln(w, "TTL\tADDRESS\tTRACE\tECHO\tNOTE")
				for _, h := range res.Hops {
					echo := "no"
					if h.EchoOK {
						echo = fmt.Sprintf("%.1fms", h.RTTMS)
					}
					fmt.Fprintf(w, "%d\t%s\t%.1fms\t%s\t%s\n", h.TTL, h.Address, h.TraceRTTMS, echo, h.SkipReason)
				}
				_ = w.Flush()
			}
			fmt.Fprintln(out, res.Note)
			return nil
		},
	}
	cmd.Flags().StringVar(&iface, "interface", "", "interface to probe from")
	cmd.Flags().StringVar(&family, "family", "", "address family to probe (IPv4 or IPv6)")
	cmd.Flags().StringVar(&target, "target", "", "literal IP address to trace toward")
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the result as JSON")
	return cmd
}

func resolveSuggestFamily(ctx context.Context, cfg *model.Config, gw *model.Gateway, iface, gwAddr, explicit string) (string, error) {
	fam := strings.TrimSpace(explicit)
	switch fam {
	case gateway.FamilyIPv4, gateway.FamilyIPv6:
		return fam, nil
	case "":
	default:
		return "", fmt.Errorf("invalid family %q (want IPv4 or IPv6)", explicit)
	}
	if gwAddr != "" {
		a, err := netip.ParseAddr(strings.TrimSpace(gwAddr))
		if err != nil {
			return "", fmt.Errorf("invalid gateway address %q", gwAddr)
		}
		if a.Is6() {
			return gateway.FamilyIPv6, nil
		}
		return gateway.FamilyIPv4, nil
	}
	if gw != nil && cfg != nil {
		mon := gateway.New(gatewayProber(), gatewayRouter(), slog.New(slog.DiscardHandler))
		mon.NeighbourAlive = func(string, string) bool { return false }
		mon.Configure(cfg)
		mon.Tick(ctx)
		for _, s := range mon.Statuses() {
			if s.Name != gw.Name {
				continue
			}
			var lost []string
			for _, f := range s.Families {
				if f.LossPercent == 100 {
					lost = append(lost, f.Family)
				}
			}
			if len(lost) == 1 {
				return lost[0], nil
			}
		}
	}
	if cfg != nil {
		if in, ok := cfg.Interface(iface); ok && in.IPv4.Mode == model.AddrNone && in.IPv6.Mode != model.AddrNone {
			return gateway.FamilyIPv6, nil
		}
	}
	return gateway.FamilyIPv4, nil
}

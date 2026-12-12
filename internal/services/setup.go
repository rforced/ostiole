package services

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"ostiole/internal/install"
	"ostiole/internal/model"
	"ostiole/internal/tailscale"
)

// Runner runs commands (systemctl); swapped for a fake in tests.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// SetupOptions tunes Setup.
type SetupOptions struct {
	// Dnsmasq sets up DHCP and DNS: masks the units that would fight
	// dnsmasq for port 53, and takes over resolv.conf. It is a choice of
	// its own because a router can want a dialled line or a shaped queue
	// and no name service at all, and masking systemd-resolved on that
	// router would be an act of vandalism.
	Dnsmasq bool
	// NoRestart leaves a running ostiole.service alone at the end. The
	// daemon's mount namespace is built once, at start, so it normally has
	// to be restarted to see the directories this creates; when the daemon
	// itself is driving Setup it restarts once it has answered, because a
	// restart from in here would kill the request that asked.
	NoRestart bool
	// UnitDir is where the unit is written; default /etc/systemd/system.
	UnitDir string
	// Run executes systemctl commands.
	Run Runner
	// Binary overrides the dnsmasq path (found on PATH otherwise).
	Binary string
	// Resolver writes unbound's unit, so the DNS service can validate
	// DNSSEC or speak DNS over TLS.
	Resolver bool
	// Unbound is the backend to set up when Resolver is set; nil means
	// production defaults.
	Unbound *Unbound
	// UnboundBinary overrides the unbound path (found on PATH otherwise).
	UnboundBinary string
	// PPPoE writes the templated unit that dials a session.
	PPPoE bool
	// PPPBinary overrides the pppd path (found on PATH otherwise).
	PPPBinary string
	// PPPoEBackend is set up when PPPoE is set; nil means production
	// defaults.
	PPPoEBackend *PPPoE
	// UPnP writes miniupnpd's unit, so clients can ask for their own port
	// mappings.
	UPnP bool
	// UPnPBinary overrides the miniupnpd path (found on PATH otherwise).
	UPnPBinary string
	// UPnPBackend is set up when UPnP is set; nil means production
	// defaults.
	UPnPBackend *UPnP
	// Tailscale writes tailscaled's unit, so the router can join a tailnet.
	Tailscale bool
	// TailscaleBinary overrides the tailscaled path (found on PATH
	// otherwise).
	TailscaleBinary string
	// OpenVPN writes the templated unit that dials a tunnel.
	OpenVPN bool
	// OpenVPNBinary overrides the openvpn path (found on PATH otherwise).
	OpenVPNBinary string
	// ConfigDir is where the Tailscale, OpenVPN and wireless backends'
	// files go; empty is the default configuration directory.
	ConfigDir string
	// Wireless writes the templated unit that serves a radio's networks.
	Wireless bool
	// HostapdBinary overrides the hostapd path (found on PATH otherwise).
	HostapdBinary string
	// Proxy writes the reverse proxy's user and unit.
	Proxy bool
	// ProxyBinary overrides the ostiole-proxy path (found on PATH
	// otherwise).
	ProxyBinary string
	// NTP writes the time service's unit and chrony's directory.
	NTP bool
	// ChronydBinary overrides the chronyd path (found on PATH otherwise).
	ChronydBinary string
	// NTPBackend is set up when NTP is set; nil means production
	// defaults.
	NTPBackend *NTP
}

// Setup makes the host able to run the services it is asked for. Each
// piece is a flag, and each writes a unit of Ostiole's that points a
// distribution's daemon at a generated configuration. With Dnsmasq it
// masks the distro dnsmasq and systemd-resolved (both would fight over
// port 53) and turns /etc/resolv.conf into a regular file Ostiole
// manages.
//
// Nothing here installs anything. The install script puts the daemons on
// the router; a piece whose binary is not there is skipped with a line in
// the log, because a router that never dials a line is not broken for
// having no pppd.
func Setup(ctx context.Context, d *Dnsmasq, o SetupOptions, log *slog.Logger) error {
	run := o.Run
	if run == nil {
		run = execRunner{}
	}
	unitDir := o.UnitDir
	if unitDir == "" {
		unitDir = "/etc/systemd/system"
	}
	if err := os.MkdirAll(unitDir, 0o755); err != nil { //nolint:gosec // systemd unit dir
		return err
	}
	bin := ""
	if o.Dnsmasq {
		var err error
		if bin, err = setupDnsmasq(ctx, d, o, run, unitDir, log); err != nil {
			return err
		}
	}
	if o.Resolver {
		if err := setupResolver(ctx, run, o, unitDir, log); err != nil {
			return err
		}
	}
	if o.PPPoE {
		if err := setupPPPoE(ctx, run, o, unitDir, log); err != nil {
			return err
		}
	}
	if o.UPnP {
		if err := setupUPnP(ctx, run, o, unitDir, log); err != nil {
			return err
		}
	}
	if o.Tailscale {
		if err := setupTailscale(ctx, run, o, unitDir, log); err != nil {
			return err
		}
	}
	if o.OpenVPN {
		if err := setupOpenVPN(o, unitDir, log); err != nil {
			return err
		}
	}
	if o.Wireless {
		if err := setupWireless(ctx, run, o, unitDir, log); err != nil {
			return err
		}
	}
	if o.Proxy {
		if err := setupProxy(ctx, run, o, unitDir, log); err != nil {
			return err
		}
	}
	if o.NTP {
		if err := setupNTP(o, unitDir, log); err != nil {
			return err
		}
	}
	if _, err := run.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if !o.NoRestart {
		restartDaemon(ctx, run, log)
	}
	if bin != "" {
		log.Info("services ready", "unit", Unit, "dnsmasq", bin)
	} else {
		log.Info("services ready")
	}
	return nil
}

// resolvedUpstreams is where systemd-resolved writes the resolvers it
// actually forwards to, as opposed to the stub it points resolv.conf at.
const resolvedUpstreams = "/run/systemd/resolve/resolv.conf"

// setupDnsmasq is the DHCP and DNS part: the units that have to stop
// fighting it for port 53, resolv.conf, and our own unit. It returns
// where dnsmasq is, or "" when this router has none.
func setupDnsmasq(ctx context.Context, d *Dnsmasq, o SetupOptions, run Runner, unitDir string, log *slog.Logger) (string, error) {
	bin := o.Binary
	if bin == "" {
		bin = lookPath("dnsmasq")
	}
	if bin == "" {
		log.Info("no dnsmasq on this router; DHCP and DNS are not set up")
		return "", nil
	}

	for _, unit := range []string{distroUnit, resolvedUnit} {
		if out, err := run.Run(ctx, "systemctl", "cat", unit); err != nil || len(out) == 0 {
			continue
		}
		_, _ = run.Run(ctx, "systemctl", "disable", "--now", unit)
		_, _ = run.Run(ctx, "systemctl", "mask", unit)
		log.Info("masked competing resolver", "unit", unit)
	}

	if d.Resolv != "" {
		if err := freezeResolv(d.Resolv, log); err != nil {
			return "", err
		}
	}

	if err := os.MkdirAll(filepath.Dir(d.leases()), 0o755); err != nil { //nolint:gosec // dnsmasq writes leases here
		return "", err
	}
	if err := os.MkdirAll(d.dir(), 0o755); err != nil { //nolint:gosec // dnsmasq reads these unprivileged
		return "", err
	}
	if err := writeFile(filepath.Join(unitDir, Unit), UnitContent(bin, filepath.Join(d.dir(), confName), d.leases())); err != nil {
		return "", err
	}
	return bin, nil
}

// freezeResolv turns /etc/resolv.conf into a regular file holding the
// resolvers the router is using now. Both managers that own the path
// point it at something under /run that goes away with them: resolved at
// its 127.0.0.53 stub, NetworkManager at a file in its own runtime
// directory. In a container the path is a bind-mounted regular file
// already, and is left as it is.
func freezeResolv(path string, log *slog.Logger) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return nil
	}
	raw, _ := os.ReadFile(path)
	target, _ := os.Readlink(path)
	// The stub is the one target whose contents are no use once resolved
	// is masked: "nameserver 127.0.0.53" would leave the router unable to
	// resolve anything until the DNS service is applied. resolved keeps
	// the real upstreams in a file of its own.
	if strings.Contains(string(raw), "127.0.0.53") {
		if upstream, err := os.ReadFile(resolvedUpstreams); err == nil && strings.Contains(string(upstream), "nameserver") {
			raw = upstream
			log.Info("kept systemd-resolved's upstream resolvers in resolv.conf", "from", resolvedUpstreams)
		}
	}
	_ = os.Remove(path)
	if err := writeFile(path, string(raw)); err != nil {
		return err
	}
	log.Info("replaced the resolv.conf symlink with a regular file", "was", target)
	return nil
}

// setupResolver bootstraps the DNSSEC trust anchor and writes the
// ostiole-unbound unit. The distro's own unbound is masked: it would bind
// port 53 and fight dnsmasq.
func setupResolver(ctx context.Context, run Runner, o SetupOptions, unitDir string, log *slog.Logger) error {
	u := o.Unbound
	if u == nil {
		u = NewUnbound()
	}
	bin := o.UnboundBinary
	if bin == "" {
		bin = lookPath("unbound")
	}
	if bin == "" {
		log.Info("no unbound on this router; the validating resolver is not set up")
		return nil
	}

	if out, err := run.Run(ctx, "systemctl", "cat", unboundDistroSvc); err == nil && len(out) > 0 {
		_, _ = run.Run(ctx, "systemctl", "disable", "--now", unboundDistroSvc)
		_, _ = run.Run(ctx, "systemctl", "mask", unboundDistroSvc)
		log.Info("masked competing resolver", "unit", unboundDistroSvc)
	}

	// The trust anchor lives outside our directories and belongs to
	// unbound, which updates it in place as the root keys roll over.
	anchorTool := lookPath("unbound-anchor")
	if err := os.MkdirAll(filepath.Dir(u.anchor()), 0o755); err != nil { //nolint:gosec // unbound reads and writes this
		return err
	}
	// unbound writes its copy of the root zone here too, so a directory
	// this created is handed over; the packages that ship one already own
	// it this way. Without it unbound cannot follow a root key rollover.
	if err := chownToUnbound(ctx, run, filepath.Dir(u.anchor())); err != nil {
		return err
	}
	if anchorTool != "" {
		if _, err := run.Run(ctx, anchorTool, "-a", u.anchor()); err != nil {
			// Exit code 1 means "anchor written but not verified yet",
			// which is normal on a first run.
			log.Debug("unbound-anchor reported a problem", "err", err)
		}
		if _, err := os.Stat(u.anchor()); err == nil {
			if err := chownToUnbound(ctx, run, u.anchor()); err != nil {
				return err
			}
		}
	}
	if err := os.MkdirAll(u.dir(), 0o755); err != nil { //nolint:gosec // unbound reads this unprivileged
		return err
	}
	unit := UnboundUnitContent(bin, lookPath("unbound-checkconf"), anchorTool, u.ConfPath(), u.anchor())
	if err := writeFile(filepath.Join(unitDir, UnboundUnit), unit); err != nil {
		return err
	}
	log.Info("validating resolver ready", "unit", UnboundUnit, "unbound", bin, "port", UnboundPort)
	return nil
}

func chownToUnbound(ctx context.Context, run Runner, path string) error {
	if out, err := run.Run(ctx, "chown", "unbound:unbound", path); err != nil {
		return fmt.Errorf("hand %s to unbound, which updates the DNSSEC trust anchor there: %w: %s",
			path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func lookPath(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	// Package managers put daemons in sbin, which is not always on PATH
	// for a service.
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin"} {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

// sandbox renders the confinement every unit Ostiole writes for a root
// daemon shares, beside its capabilities, address families and the paths
// it writes. With no devices the unit gets PrivateDevices; otherwise only
// the devices listed. NoNewPrivileges stays out: under SELinux it keeps the
// daemon in init_t, which may move only to unconfined_service_t under it,
// and the daemon loses its files. It broke PPPoE on Fedora and Rocky.
func sandbox(caps, families string, rw []string, devices ...string) string {
	var b strings.Builder
	b.WriteString(`ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=~@obsolete @cpu-emulation @debug @swap @reboot @raw-io @mount @clock @module
SystemCallErrorNumber=EPERM
`)
	fmt.Fprintf(&b, "CapabilityBoundingSet=%s\n", caps)
	fmt.Fprintf(&b, "RestrictAddressFamilies=%s\n", families)
	if len(devices) == 0 {
		b.WriteString("PrivateDevices=yes\n")
	} else {
		b.WriteString("DevicePolicy=closed\n")
		for _, d := range devices {
			fmt.Fprintf(&b, "DeviceAllow=%s\n", d)
		}
	}
	if len(rw) > 0 {
		fmt.Fprintf(&b, "ReadWritePaths=%s\n", strings.Join(rw, " "))
	}
	return b.String()
}

// UnitContent renders the ostiole-dnsmasq unit. dnsmasq starts as root
// and drops to the account its configuration names.
func UnitContent(binary, conf, leases string) string {
	return fmt.Sprintf(`[Unit]
Description=Ostiole DHCP and DNS (dnsmasq)
Documentation=https://github.com/rforced/ostiole
After=network.target ostiole-firewall.service
Wants=ostiole-firewall.service

[Service]
Type=simple
ExecStartPre=%[1]s --test --conf-file=%[2]s
ExecStart=%[1]s --keep-in-foreground --conf-file=%[2]s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2
%[3]s
[Install]
WantedBy=multi-user.target
`, binary, conf, sandbox("CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SETGID CAP_SETUID",
		"AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET", []string{filepath.Dir(leases)}))
}

// restartDaemon rebuilds the running daemon's mount namespace.
//
// systemd builds that namespace once, when the unit starts, and a
// ReadWritePaths entry written with a leading dash is skipped while its
// path is missing. Setting a service up is what creates the directory its
// daemon reads, so a daemon that was already running goes on seeing that
// directory under a read-only /etc however its unit reads now, and the
// next apply fails with "read-only file system" on a path the unit plainly
// lists. Restarting is the only thing that rebuilds it, and it costs
// nothing visible: sessions are kept on disk, so nobody is signed out.
func restartDaemon(ctx context.Context, run Runner, log *slog.Logger) {
	out, err := run.Run(ctx, "systemctl", "is-active", install.DaemonUnit)
	if err != nil || strings.TrimSpace(string(out)) != "active" {
		// Not running, so whenever it next starts it builds the namespace
		// it needs.
		return
	}
	if out, err := run.Run(ctx, "systemctl", "restart", install.DaemonUnit); err != nil {
		log.Warn("could not restart the daemon: restart it before applying",
			"unit", install.DaemonUnit, "err", err, "output", strings.TrimSpace(string(out)))
		return
	}
	log.Info("restarted the daemon so it can write the directories this added", "unit", install.DaemonUnit)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// setupPPPoE writes the templated unit that dials a session. The PPPoE
// plugin ships with pppd on every distribution that packages it, so
// finding pppd is enough.
func setupPPPoE(_ context.Context, _ Runner, o SetupOptions, unitDir string, log *slog.Logger) error {
	p := o.PPPoEBackend
	if p == nil {
		p = NewPPPoE()
	}
	bin := o.PPPBinary
	if bin == "" {
		bin = lookPath("pppd")
	}
	if bin == "" {
		log.Info("no pppd on this router; PPPoE is not set up")
		return nil
	}
	// Peer files carry the provider password, so the directory is
	// root-only too.
	if err := os.MkdirAll(p.dir(), 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(unitDir, PPPoEUnit), PPPoEUnitContent(bin)); err != nil {
		return err
	}
	log.Info("PPPoE ready", "unit", PPPoEUnit, "pppd", bin)
	return nil
}

// setupUPnP masks the distro's own unit and writes
// ostiole-miniupnpd.service. Nothing here decides whether the service
// runs: that is the Enabled switch, applied like everything else.
func setupUPnP(ctx context.Context, run Runner, o SetupOptions, unitDir string, log *slog.Logger) error {
	u := o.UPnPBackend
	if u == nil {
		u = NewUPnP()
	}
	bin := o.UPnPBinary
	if bin == "" {
		bin = lookPath("miniupnpd")
	}
	if bin == "" {
		log.Info("no miniupnpd on this router; port mapping is not set up")
		return nil
	}
	if err := nftablesBuild(bin); err != nil {
		return err
	}

	if out, err := run.Run(ctx, "systemctl", "cat", upnpDistroSvc); err == nil && len(out) > 0 {
		_, _ = run.Run(ctx, "systemctl", "disable", "--now", upnpDistroSvc)
		_, _ = run.Run(ctx, "systemctl", "mask", upnpDistroSvc)
		log.Info("masked the distribution's own mapping service", "unit", upnpDistroSvc)
	}

	if err := os.MkdirAll(u.dir(), 0o755); err != nil { //nolint:gosec // miniupnpd reads this
		return err
	}
	if err := writeFile(filepath.Join(unitDir, UPnPUnit), UPnPUnitContent(bin, u.ConfPath())); err != nil {
		return err
	}
	log.Info("mapping service ready", "unit", UPnPUnit, "miniupnpd", bin)
	return nil
}

// setupNTP writes ostiole-chronyd.service and makes chrony's directory,
// which the daemon writes the configuration into. Unlike the other
// services it masks nothing: the distribution's time service keeps the
// clock until ours is started, which the daemon does at its next start.
func setupNTP(o SetupOptions, unitDir string, log *slog.Logger) error {
	n := o.NTPBackend
	if n == nil {
		n = NewNTP()
	}
	bin := o.ChronydBinary
	if bin == "" {
		bin = lookPath("chronyd")
	}
	if bin == "" {
		log.Info("no chronyd on this router; the time service is not set up")
		return nil
	}
	if err := os.MkdirAll(n.dir(), 0o755); err != nil { //nolint:gosec // chronyd reads this
		return err
	}
	if err := writeFile(filepath.Join(unitDir, NTPUnit), NTPUnitContent(bin, n.ConfPath())); err != nil {
		return err
	}
	log.Info("time service ready", "unit", NTPUnit, "chronyd", bin)
	return nil
}

// setupTailscale masks the distribution's own unit — the package enables
// it — and writes ostiole-tailscaled.service. Nothing here joins a
// tailnet: that is the interface, applied like everything else.
func setupTailscale(ctx context.Context, run Runner, o SetupOptions, unitDir string, log *slog.Logger) error {
	bin := o.TailscaleBinary
	if bin == "" {
		bin = lookPath("tailscaled")
	}
	if bin == "" {
		log.Info("no tailscaled on this router; Tailscale is not set up")
		return nil
	}

	if out, err := run.Run(ctx, "systemctl", "cat", tailscaleDistroSvc); err == nil && len(out) > 0 {
		_, _ = run.Run(ctx, "systemctl", "disable", "--now", tailscaleDistroSvc)
		_, _ = run.Run(ctx, "systemctl", "mask", tailscaleDistroSvc)
		log.Info("masked the distribution's own Tailscale unit", "unit", tailscaleDistroSvc)
	}

	dir := TailscaleDir(o.ConfigDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(unitDir, TailscaleUnit), TailscaleUnitContent(bin, dir)); err != nil {
		return err
	}
	log.Info("Tailscale ready", "unit", TailscaleUnit, "tailscaled", bin)
	return nil
}

// stockTailscaleUnits are where a package puts tailscaled.service.
var stockTailscaleUnits = []string{
	"/usr/lib/systemd/system/" + tailscaleDistroSvc,
	"/lib/systemd/system/" + tailscaleDistroSvc,
}

// RemoveTailscale deletes ostiole-tailscaled.service, leaves its .service.d
// directory, unmasks tailscaled.service and reloads systemd. The mask stays
// while the package's own unit file is still on the router.
func RemoveTailscale(ctx context.Context, run Runner, unitDir string) error {
	// A wants symlink left to a deleted unit makes systemd complain; an
	// error here only means the unit was never enabled.
	_, _ = run.Run(ctx, "systemctl", "disable", TailscaleUnit)
	if err := os.Remove(filepath.Join(unitDir, TailscaleUnit)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stock := false
	for _, path := range stockTailscaleUnits {
		if _, err := os.Stat(path); err == nil {
			stock = true
		}
	}
	if !stock {
		if out, err := run.Run(ctx, "systemctl", "unmask", tailscaleDistroSvc); err != nil {
			return fmt.Errorf("unmask %s: %w: %s", tailscaleDistroSvc, err, strings.TrimSpace(string(out)))
		}
	}
	if out, err := run.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("daemon-reload: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// setupOpenVPN writes the templated unit, one instance of which dials
// each tunnel. The distribution's own units are templates nothing starts,
// so they are left alone.
func setupOpenVPN(o SetupOptions, unitDir string, log *slog.Logger) error {
	bin := o.OpenVPNBinary
	if bin == "" {
		bin = lookPath("openvpn")
	}
	if bin == "" {
		log.Info("no openvpn on this router; OpenVPN is not set up")
		return nil
	}
	dir := OpenVPNDir(o.ConfigDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(unitDir, OpenVPNUnit), OpenVPNUnitContent(bin, dir)); err != nil {
		return err
	}
	log.Info("OpenVPN ready", "unit", OpenVPNUnit, "openvpn", bin)
	return nil
}

// OpenVPNUnitContent renders the templated OpenVPN unit. The instance name
// is the tunnel's interface, which is also its configuration's name. The
// management sockets share the runtime directory, so it outlives any one
// instance.
func OpenVPNUnitContent(binary, dir string) string {
	return fmt.Sprintf(`[Unit]
Description=Ostiole OpenVPN tunnel %%i
Documentation=https://github.com/rforced/ostiole
After=network-online.target ostiole-firewall.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=%[1]s --suppress-timestamps --nobind --config %[2]s/%%i.conf
Restart=on-failure
RestartSec=2
RuntimeDirectory=ostiole-openvpn
RuntimeDirectoryPreserve=yes
%[3]s
[Install]
WantedBy=multi-user.target
`, binary, dir, sandbox("CAP_NET_ADMIN CAP_NET_RAW CAP_SETPCAP",
		"AF_UNIX AF_INET AF_INET6 AF_NETLINK", nil, "/dev/net/tun rw"))
}

// setupProxy creates the account the sidecar runs as and writes its unit.
// Nothing is started: the proxy comes up on the apply that gives it a
// site to serve.
func setupProxy(ctx context.Context, run Runner, o SetupOptions, unitDir string, log *slog.Logger) error {
	bin := o.ProxyBinary
	if bin == "" {
		bin = lookPath(ProxyBinaryName)
	}
	if bin == "" {
		log.Info("no ostiole-proxy on this router; the reverse proxy is not set up")
		return nil
	}
	// A router that has never had a sysusers drop-in has no directory for
	// one, and systemd does not create it on demand.
	const sysusers = "/etc/sysusers.d/ostiole-proxy.conf"
	if err := os.MkdirAll(filepath.Dir(sysusers), 0o755); err != nil { //nolint:gosec // systemd reads this
		return err
	}
	if err := writeFile(sysusers, fmt.Sprintf("u %s - \"Ostiole reverse proxy\" -\n", ProxyUser)); err != nil {
		return err
	}
	if out, err := run.Run(ctx, "systemd-sysusers", sysusers); err != nil {
		return fmt.Errorf("create the %s account: %w: %s", ProxyUser, err, strings.TrimSpace(string(out)))
	}
	dir := ProxyDir(o.ConfigDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// The proxy runs unprivileged under a configuration directory that
	// is root's alone, and has to get through it to reach its own.
	if gid, err := proxyGroup(); err == nil && gid >= 0 {
		if err := grantTraversal(filepath.Dir(dir), gid); err != nil {
			return err
		}
		if err := os.Chown(dir, 0, gid); err != nil {
			return err
		}
	}
	// systemd leaves a state directory that exists at the mode it found,
	// and releases before StateDirectoryMode had it readable by all.
	if err := os.Chmod(ProxyStateDir, 0o700); err != nil && !errors.Is(err, os.ErrNotExist) { //nolint:gosec // a directory needs its search bit
		return err
	}
	if err := writeFile(filepath.Join(unitDir, ProxyUnit), ProxyUnitContent(bin, dir)); err != nil {
		return err
	}
	log.Info("reverse proxy ready", "unit", ProxyUnit, "binary", bin)
	return nil
}

// grantTraversal lets the proxy's group through a directory that is
// root's: execute without read, so what is inside stays root's business.
// The owner is left alone, which is what lets a test do this as itself.
func grantTraversal(path string, gid int) error {
	if err := os.Chown(path, -1, gid); err != nil {
		return err
	}
	return os.Chmod(path, 0o710) //nolint:gosec // traversal for one group, no read
}

// ProxyUnitContent renders the ostiole-proxy unit. A reload goes through the
// admin socket: on SIGUSR1 Caddy only logs a configuration it refuses, where
// `reload` exits non-zero and fails the apply. --force, because an apply that
// only placed a certificate leaves the file as it was. Caddy tells systemd
// when it is ready, so Type=notify holds an apply until the listeners are up.
// journald does not rate-limit the proxy: its lines are the WAF events and,
// at Info, the requests, and a flood of requests must not take the events
// down with it. The journal's ceiling bounds what a flood costs. systemd
// never hands journald an interval of 0, the same as none set, so the burst
// is set past anything a flood reaches instead. What the rest of the router
// keeps about the network and who is on it, leases and static addresses
// and every other process's command line, is not the proxy's to read.
func ProxyUnitContent(binary, dir string) string {
	return fmt.Sprintf(`[Unit]
Description=Ostiole reverse proxy
Documentation=https://github.com/rforced/ostiole
After=network.target ostiole-firewall.service
Wants=ostiole-firewall.service

[Service]
Type=notify
User=%[3]s
Group=%[3]s
Environment=XDG_DATA_HOME=%[4]s XDG_CONFIG_HOME=%[4]s XDG_CACHE_HOME=%[4]s
ExecStartPre=%[1]s validate --config %[2]s/caddy.json
ExecStart=%[1]s run --config %[2]s/caddy.json
ExecReload=%[1]s reload --config %[2]s/caddy.json --address unix/%[5]s --force
Restart=on-failure
RestartSec=2
StateDirectory=ostiole-proxy
StateDirectoryMode=0700
RuntimeDirectory=ostiole-proxy
RuntimeDirectoryMode=0750
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectProc=invisible
InaccessiblePaths=-/etc/dnsmasq.d -/var/lib/dnsmasq -/etc/systemd/network -/run/systemd/netif -/etc/unbound -/etc/chrony -/etc/miniupnpd -/etc/ppp
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LimitNOFILE=1048576
LogRateLimitIntervalSec=30s
LogRateLimitBurst=1000000

[Install]
WantedBy=multi-user.target
`, binary, dir, ProxyUser, ProxyStateDir, ProxyAdminSocket)
}

// setupWireless masks the distribution's own hostapd unit and writes the
// templated one, one instance of which serves each radio. Nothing here
// brings a network up: that is an interface, applied like everything else.
func setupWireless(ctx context.Context, run Runner, o SetupOptions, unitDir string, log *slog.Logger) error {
	bin := o.HostapdBinary
	if bin == "" {
		bin = lookPath("hostapd")
	}
	iw, ipCmd := lookPath("iw"), lookPath("ip")
	if bin == "" || iw == "" || ipCmd == "" {
		log.Info("no hostapd on this router; wireless is not set up")
		return nil
	}

	if out, err := run.Run(ctx, "systemctl", "cat", hostapdDistroSvc); err == nil && len(out) > 0 {
		_, _ = run.Run(ctx, "systemctl", "disable", "--now", hostapdDistroSvc)
		_, _ = run.Run(ctx, "systemctl", "mask", hostapdDistroSvc)
		log.Info("masked the distribution's own hostapd unit", "unit", hostapdDistroSvc)
	}

	dir := WirelessDir(o.ConfigDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(unitDir, WirelessUnit), WirelessUnitContent(bin, iw, ipCmd, dir)); err != nil {
		return err
	}
	log.Info("wireless ready", "unit", WirelessUnit, "hostapd", bin)
	return nil
}

// WirelessUnitContent renders the templated hostapd unit. The instance
// name is the radio, which is also the name of both its files, so one
// template covers however many cards a router has.
func WirelessUnitContent(binary, iw, ipCmd, dir string) string {
	return fmt.Sprintf(`[Unit]
Description=Ostiole wireless networks on %%i (hostapd)
Documentation=https://github.com/rforced/ostiole
After=network-pre.target ostiole-firewall.service sys-subsystem-net-devices-%%i.device
Wants=network-pre.target ostiole-firewall.service
BindsTo=sys-subsystem-net-devices-%%i.device

[Service]
Type=exec
EnvironmentFile=%[4]s/%%i.env
ExecStartPre=%[3]s link set %%i up
# Some radios learn their country from the networks around them and forget
# it when the firmware restarts. A scan first is what lets them use 5 GHz.
ExecStartPre=-%[2]s dev %%i scan
ExecStartPre=-%[2]s phy ${PHY} set txpower $TXPOWER
ExecStartPre=-%[2]s dev %%i interface add ${AP} type __ap
ExecStart=%[1]s %[4]s/%%i.conf
ExecStopPost=-%[2]s dev ${AP} del
Restart=on-failure
RestartSec=5
RuntimeDirectory=hostapd/%%i
%[5]s
[Install]
WantedBy=multi-user.target
`, binary, iw, ipCmd, dir, sandbox("CAP_NET_ADMIN CAP_NET_RAW",
		"AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET", nil, "/dev/rfkill r"))
}

// TailscaleUnitContent renders the ostiole-tailscaled unit. The daemon
// starts before the firewall's rules would matter and cleans its own
// interface up on the way out; the port and the log flag come from the
// environment file an apply writes.
func TailscaleUnitContent(binary, dir string) string {
	return fmt.Sprintf(`[Unit]
Description=Ostiole Tailscale node (tailscaled)
Documentation=https://github.com/rforced/ostiole
After=network-pre.target ostiole-firewall.service
Wants=network-pre.target ostiole-firewall.service

[Service]
Type=notify
Environment=PORT=%[3]d
EnvironmentFile=-%[2]s/env
ExecStartPre=%[1]s --cleanup
ExecStart=%[1]s --state=/var/lib/tailscale/tailscaled.state --socket=/run/tailscale/tailscaled.sock --tun=%[4]s --port=${PORT} $FLAGS
ExecStopPost=%[1]s --cleanup
Restart=on-failure
RestartSec=2
RuntimeDirectory=tailscale
RuntimeDirectoryMode=0755
StateDirectory=tailscale
StateDirectoryMode=0700
CacheDirectory=tailscale
CacheDirectoryMode=0750
%[5]s
[Install]
WantedBy=multi-user.target
`, binary, dir, tailscale.DefaultPort, model.TailscaleDevice, sandbox("CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE",
		"AF_UNIX AF_INET AF_INET6 AF_NETLINK", nil, "/dev/net/tun rw"))
}

// nftablesBuild checks that the binary is the one that writes nftables.
// miniupnpd picks its firewall at compile time, and the iptables build
// would make mappings in tables Ostiole's chains never see: every request
// would be answered and no packet would pass. The linked libraries say
// which build it is without running it.
func nftablesBuild(bin string) error {
	f, err := elf.Open(bin)
	if err != nil {
		// Not an ELF we can read, so take it on trust rather than refuse to
		// set up a router over a file format.
		return nil
	}
	defer func() { _ = f.Close() }()
	libs, err := f.ImportedLibraries()
	if err != nil || len(libs) == 0 {
		return nil
	}
	for _, lib := range libs {
		if strings.HasPrefix(lib, "libnftnl.so") {
			return nil
		}
	}
	return fmt.Errorf("%s is the iptables build of miniupnpd and cannot write Ostiole's chains; "+
		"install the nftables build (Debian calls it miniupnpd-nftables)", bin)
}

// UPnPUnitContent renders the ostiole-miniupnpd unit. -d is what keeps
// the daemon in the foreground, and it is the flag that does so whether
// or not the build was configured to fork at all. It writes a pid file
// even so, and /run is read-only to it but for its own directory.
func UPnPUnitContent(binary, conf string) string {
	return fmt.Sprintf(`[Unit]
Description=Ostiole UPnP IGD, PCP and NAT-PMP (miniupnpd)
Documentation=https://github.com/rforced/ostiole
After=network.target ostiole-firewall.service
Wants=ostiole-firewall.service

[Service]
Type=simple
ExecStart=%[1]s -d -f %[2]s -P /run/miniupnpd/miniupnpd.pid
Restart=on-failure
RestartSec=2
RuntimeDirectory=miniupnpd
%[3]s
[Install]
WantedBy=multi-user.target
`, binary, conf, sandbox("CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE",
		"AF_UNIX AF_INET AF_INET6 AF_NETLINK", nil))
}

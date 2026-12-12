package tspkg

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"ostiole/internal/install"
	"ostiole/internal/procgroup"
	"ostiole/internal/services"
	"ostiole/internal/tailscale"
)

// restartTimeout bounds one look at the daemon and its restart.
const restartTimeout = time.Minute

// Daemon is the running tailscaled and the binary on disk, as Restart reads
// them.
type Daemon interface {
	// Running is the version of the daemon that answers; empty when none does.
	Running(ctx context.Context) string
	// OnDisk is the version of the tailscaled binary; empty when it cannot be
	// read.
	OnDisk(ctx context.Context) string
	// TryRestart restarts the unit when it is running.
	TryRestart(ctx context.Context) error
}

// SystemDaemon is the real tailscaled.
type SystemDaemon struct {
	Client    *tailscale.Client
	Systemctl install.Systemctl
	// Binary is where tailscaled is; empty when it is not on the router.
	Binary func() string
}

// NewSystemDaemon returns the daemon on this router.
func NewSystemDaemon() *SystemDaemon {
	return &SystemDaemon{Client: tailscale.New(), Systemctl: install.ExecSystemctl{}, Binary: tailscaledPath}
}

// Running implements Daemon.
func (d *SystemDaemon) Running(ctx context.Context) string {
	st, err := d.Client.Status(ctx)
	if err != nil {
		return ""
	}
	return st.Version
}

// OnDisk implements Daemon.
func (d *SystemDaemon) OnDisk(ctx context.Context) string {
	bin := d.Binary()
	if bin == "" {
		return ""
	}
	out, err := procgroup.Command(ctx, bin, "--version").Output()
	if err != nil {
		return ""
	}
	return string(out)
}

// TryRestart implements Daemon. The package restarts only its own, masked
// unit, so a new binary is not run until this does.
func (d *SystemDaemon) TryRestart(ctx context.Context) error {
	_, err := d.Systemctl.Run(ctx, "try-restart", services.TailscaleUnit)
	return err
}

// tailscaledPath finds the daemon, which package managers put in sbin, not
// always on a service's PATH.
func tailscaledPath() string {
	if p, err := exec.LookPath("tailscaled"); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin"} {
		p := filepath.Join(dir, "tailscaled")
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

// short is the release a version names. The running daemon reports it with
// the commits it was built from ("1.76.6-t0ef3dd64a-g3f3a9f0b4"), the binary
// prints it first and the commits on the lines after.
func short(v string) string {
	v, _, _ = strings.Cut(strings.TrimSpace(v), "\n")
	v = strings.TrimSpace(v)
	if i := strings.Index(v, "-t"); i > 0 && isHex(strings.SplitN(v[i+2:], "-", 2)[0]) {
		v = v[:i]
	}
	return v
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Restart restarts tailscaled when the binary on disk is not the one that is
// running: an OS update replaced it, and the package restarts only its own,
// masked unit. It runs after every OS update and once at daemon start. A
// daemon that is not running, or whose version cannot be read, is left alone,
// and so is a runner with no Daemon.
func (r *Runner) Restart(ctx context.Context) {
	if r == nil || r.Daemon == nil || !r.Host.Available() || !r.Backend.Active(ctx) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, restartTimeout)
	defer cancel()
	running, disk := short(r.Daemon.Running(ctx)), short(r.Daemon.OnDisk(ctx))
	if running == "" || disk == "" || running == disk {
		return
	}
	r.log().Info("restarting tailscaled, whose package was updated", "running", running, "installed", disk)
	if err := r.Daemon.TryRestart(ctx); err != nil {
		r.log().Warn("could not restart tailscaled for its updated package", "err", err)
	}
}

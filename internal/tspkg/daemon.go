package tspkg

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ostiole/internal/install"
	"ostiole/internal/services"
)

// restartTimeout bounds one look at the daemon and its restart.
const restartTimeout = time.Minute

// Daemon is the running tailscaled, as Restart reads it.
type Daemon interface {
	// Replaced says whether the tailscaled that is running is a binary that
	// has since been replaced on disk.
	Replaced(ctx context.Context) bool
	// TryRestart restarts the unit when it is running.
	TryRestart(ctx context.Context) error
}

// SystemDaemon is the real tailscaled.
type SystemDaemon struct {
	Systemctl install.Systemctl
	// Proc is where the kernel lists the processes.
	Proc string
}

// NewSystemDaemon returns the daemon on this router.
func NewSystemDaemon() *SystemDaemon {
	return &SystemDaemon{Systemctl: install.ExecSystemctl{}, Proc: "/proc"}
}

// Replaced implements Daemon. Whichever way a package manager puts a new
// binary in place, the file the running process was started from is unlinked,
// and the kernel then reads its path back with " (deleted)" after it. That is
// the same for every packager and every version scheme, and it also tells a
// rebuild that kept the version.
func (d *SystemDaemon) Replaced(ctx context.Context) bool {
	out, err := d.Systemctl.Run(ctx, "show", "-p", "MainPID", services.TailscaleUnit)
	if err != nil {
		return false
	}
	var pid int
	for line := range strings.SplitSeq(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "MainPID="); ok {
			pid, _ = strconv.Atoi(v)
		}
	}
	if pid <= 0 {
		return false
	}
	exe, err := os.Readlink(filepath.Join(d.Proc, strconv.Itoa(pid), "exe"))
	return err == nil && strings.HasSuffix(exe, " (deleted)")
}

// TryRestart implements Daemon. The package restarts only its own, masked
// unit, so a new binary is not run until this does.
func (d *SystemDaemon) TryRestart(ctx context.Context) error {
	_, err := d.Systemctl.Run(ctx, "try-restart", services.TailscaleUnit)
	return err
}

// Restart restarts tailscaled when the binary it runs has been replaced: an
// OS update put a new one in place, and the package restarts only its own,
// masked unit. It runs after every OS update and once at daemon start. A
// daemon that is not running is left alone, and so is a runner with no Daemon.
func (r *Runner) Restart(ctx context.Context) {
	if r == nil || r.Daemon == nil || !r.Host.Available() || !r.Backend.Active(ctx) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, restartTimeout)
	defer cancel()
	if !r.Daemon.Replaced(ctx) {
		return
	}
	r.log().Info("restarting tailscaled, whose package was updated")
	if err := r.Daemon.TryRestart(ctx); err != nil {
		r.log().Warn("could not restart tailscaled for its updated package", "err", err)
	}
}

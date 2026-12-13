package tspkg

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ostiole/internal/engine"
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

// restarting keeps two restarts apart: one from the daemon's start and one
// from an update that ends as it starts can both find the old binary, and
// each would drop the tailnet. The second looks after the first is done, and
// finds the new binary running. The unit is one per process, so one lock.
var restarting sync.Mutex

// Restart restarts tailscaled when the binary it runs has been replaced: an
// OS update put a new one in place, and the package restarts only its own,
// masked unit. It runs after every OS update and once at daemon start.
//
// It leaves tailscaled alone while Tailscale is not applied on, the unit is
// not running, or a runner with no Daemon asks. A restart that is due while a
// package job runs, or an apply is being made or waits to be confirmed, is
// not made: a restart in the middle of an apply fails its `tailscale set` and
// has the apply undone, and one beside a package job drops the node under it.
// It is not tried again by itself. The next OS update or daemon start does it,
// and the binary is still found replaced then.
func (r *Runner) Restart(ctx context.Context) {
	if r == nil || r.Daemon == nil || !r.Host.Available() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, restartTimeout)
	defer cancel()
	restarting.Lock()
	defer restarting.Unlock()
	if !r.Backend.Applied() || !r.Backend.Active(ctx) || !r.Daemon.Replaced(ctx) {
		return
	}
	if why := r.restartHeld(ctx); why != "" {
		r.log().Info("not restarting tailscaled for its updated package now", "why", why)
		return
	}
	r.log().Info("restarting tailscaled, whose package was updated")
	if err := r.Daemon.TryRestart(ctx); err != nil {
		r.log().Warn("could not restart tailscaled for its updated package", "err", err)
	}
}

// restartHeld says what keeps a restart from being made now, if anything. The
// shell's runner has no Engine, and its Look reads the apply's record from
// disk: an apply the daemon is making or holds pending shows, one whose
// process is gone does not. Nothing is locked, so an apply that begins right
// after the look still meets the restart.
func (r *Runner) restartHeld(ctx context.Context) string {
	if r.tracking() || r.Backend.JobActive(ctx) {
		return "a package job is running"
	}
	if look := r.looker(); look != nil {
		if g := look.Glance(); g.Busy || g.Idle != engine.IdleRan {
			return "an apply is being made or waits to be confirmed"
		}
	}
	return ""
}

// looker is the Look, or else the Engine, or nil.
func (r *Runner) looker() Looker {
	if r.Look != nil {
		return r.Look
	}
	if r.Engine != nil {
		return r.Engine
	}
	return nil
}

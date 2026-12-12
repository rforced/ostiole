// Package procgroup starts the commands the engine drives in a process
// group of their own.
//
// Only a command that installs a signal context, such as `ostiole apply`,
// is meant to go on through a Ctrl-C. For the rest (install, check, load)
// a child already running when the terminal sends one is left to finish,
// since the signal no longer reaches it: it is a systemctl or an nft run
// that is short and does its job whether or not ostiole is there to see it.
package procgroup

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// waitDelay bounds how long Wait lingers for a child's output once the child
// is gone or has been killed, so a grandchild that kept a pipe open cannot
// hold the caller.
const waitDelay = 5 * time.Second

// Command is exec.CommandContext with the child in its own process group.
// The terminal sends Ctrl-C, Ctrl-\ and a hangup to its foreground group,
// so a child in the CLI's group dies from a signal meant for a session that
// is gone, halfway through loading a ruleset or undoing one. Use it for
// commands whose output is captured: a child in a background group that
// reads or writes the terminal is stopped by it. A cancelled context kills
// the whole group, not only the child.
func Command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = waitDelay
	return cmd
}

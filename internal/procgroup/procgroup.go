// Package procgroup starts the commands the engine drives in a process
// group of their own.
package procgroup

import (
	"context"
	"os/exec"
	"syscall"
)

// Command is exec.CommandContext with the child in its own process group.
// The terminal sends Ctrl-C, Ctrl-\ and a hangup to its foreground group,
// so a child in the CLI's group dies from a signal meant for a session that
// is gone, halfway through loading a ruleset or undoing one. Use it for
// commands whose output is captured: a child in a background group that
// reads or writes the terminal is stopped by it.
func Command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

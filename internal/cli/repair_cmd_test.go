package cli

import (
	"io"
	"strings"
	"testing"
)

// Cobra parses flags before RunE, so an old provisioning line that still
// passes --tailscale is refused before the script is written or run.
func TestRepairRefusesTheTailscaleFlag(t *testing.T) {
	root := newRootCmd()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"repair", "--tailscale", "--yes"})
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "unknown flag: --tailscale") {
		t.Fatalf("err = %v, want unknown flag", err)
	}

	cmd := newRepairCmd(&globals{})
	if help := cmd.Long + cmd.UsageString(); strings.Contains(help, "--tailscale") {
		t.Errorf("the help still names the flag:\n%s", help)
	}
}

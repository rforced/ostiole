package cli

import (
	"io"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/version"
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

// Only the Go caller picks a mode of the script. One in the environment of
// whoever ran the command would end a purge's repository removal, a package
// job or a repair with a different mode's exit status and nothing done.
func TestScriptEnvDropsTheModesItInherits(t *testing.T) {
	environ := []string{"PATH=/usr/bin", "OSTIOLE_REMOVE=network-manager", "OSTIOLE_TAILSCALE=remove",
		"OSTIOLE_NO_INSTALL=1", "OSTIOLE_VERSION=0.0.1", "OSTIOLE_UPNP_FORCE=1", "OSTIOLE_REMOVER=kept"}
	got := scriptEnv(environ, "/opt/ostiole/ostiole", []string{"OSTIOLE_TAILSCALE=repo-remove", "OSTIOLE_IGNORE_KERNEL=1"})
	for _, name := range []string{"OSTIOLE_REMOVE=", "OSTIOLE_NO_INSTALL="} {
		if slices.ContainsFunc(got, func(kv string) bool { return strings.HasPrefix(kv, name) }) {
			t.Errorf("%s reached the script: %v", name, got)
		}
	}
	for _, want := range []string{"PATH=/usr/bin", "OSTIOLE_UPNP_FORCE=1", "OSTIOLE_REMOVER=kept",
		"OSTIOLE_NO_DOWNLOAD=1", "OSTIOLE_BIN_DIR=/opt/ostiole", "OSTIOLE_VERSION=" + version.Version,
		"OSTIOLE_TAILSCALE=repo-remove", "OSTIOLE_IGNORE_KERNEL=1"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s missing: %v", want, got)
		}
	}
	// The caller's choice is the only mode left, and the last word on a name.
	modes := 0
	for _, kv := range got {
		if strings.HasPrefix(kv, "OSTIOLE_TAILSCALE=") {
			modes++
			if kv != "OSTIOLE_TAILSCALE=repo-remove" {
				t.Errorf("mode = %s", kv)
			}
		}
	}
	if modes != 1 {
		t.Errorf("%d OSTIOLE_TAILSCALE entries in %v", modes, got)
	}

	if got := scriptEnv([]string{"OSTIOLE_REMOVE=x"}, "/bin/ostiole", nil); slices.ContainsFunc(got, func(kv string) bool {
		return strings.HasPrefix(kv, "OSTIOLE_REMOVE")
	}) {
		t.Errorf("a repair inherited a removal: %v", got)
	}
}

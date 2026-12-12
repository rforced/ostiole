package install

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// closingOf is the script's last step, the handover and the setup pointer,
// as a function body.
func closingOf(t *testing.T) string {
	t.Helper()
	_, rest, ok := strings.Cut(Script, "### the network, last\n")
	if !ok {
		t.Fatal("the script has no last step for the network")
	}
	body, _, ok := strings.Cut(rest, "\n}\n\nmain \"$@\"")
	if !ok {
		t.Fatal("the script does not end by running main")
	}
	return body
}

// The setup pointer is printed whatever the handover did, and the script's
// own status stays the handover's.
func TestTheClosingRunsAfterAFailedHandover(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		takeover int
		pkgs     string
		want     int
	}{
		{"the handover holds", 0, "", 0},
		{"the handover holds and removes packages", 0, "network-manager nm-tools", 0},
		{"the handover fails", 3, "", 3},
		{"the handover fails with packages to remove", 4, "network-manager", 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			log := filepath.Join(dir, "calls")
			bin := filepath.Join(dir, "ostiole")
			stub := "#!/bin/sh\necho \"$*\" >> " + log + "\n[ \"$1\" = takeover ] && exit " + string(rune('0'+c.takeover)) + "\nexit 0\n"
			if err := os.WriteFile(bin, []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}
			script := "set -eu\nBIN_DIR=" + dir + "\nNETWORK_PKGS='" + c.pkgs + "'\nlast() {\n" + closingOf(t) + "\n}\nlast\n"
			err := exec.CommandContext(t.Context(), "sh", "-c", script).Run()
			status := 0
			if ee := (*exec.ExitError)(nil); errors.As(err, &ee) {
				status = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if status != c.want {
				t.Errorf("exit status = %d, want %d", status, c.want)
			}
			raw, _ := os.ReadFile(log)
			calls := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(calls) != 2 || !strings.HasPrefix(calls[0], "takeover --network --for-install") || calls[1] != "setup-code --closing" {
				t.Errorf("calls = %q, want the handover and then the closing", calls)
			}
		})
	}
}

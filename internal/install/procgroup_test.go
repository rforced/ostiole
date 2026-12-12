package install

import (
	"context"
	"testing"

	"ostiole/internal/procgroup/procgrouptest"
)

func TestTheInstallRunnerStartsItsChildInItsOwnGroup(t *testing.T) {
	t.Parallel()
	out, err := ExecRunner{}.Run(context.Background(), procgrouptest.Shell, procgrouptest.Script(t))
	if err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out)
}

// systemctl itself cannot be pointed at a script, so what is checked is
// the command that Run starts.
func TestSystemctlStartsInItsOwnGroup(t *testing.T) {
	t.Parallel()
	cmd := systemctlCmd(context.Background(), "is-active", "x.service")
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setpgid {
		t.Error("systemctl would share the caller's process group")
	}
}

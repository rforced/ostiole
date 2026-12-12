package tailscale

import (
	"context"
	"io"
	"testing"

	"ostiole/internal/procgroup/procgrouptest"
)

func TestTheTailscaleRunnerStartsItsChildInItsOwnGroup(t *testing.T) {
	t.Parallel()
	out, err := execRunner{}.Run(context.Background(), procgrouptest.Shell, procgrouptest.Script(t))
	if err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out)
}

func TestTheTailscaleStreamStartsItsChildInItsOwnGroup(t *testing.T) {
	t.Parallel()
	stdout, wait, err := execRunner{}.Stream(context.Background(), procgrouptest.Shell, procgrouptest.Script(t))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatal(err)
	}
	if err := wait(); err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out)
}

package install

import (
	"context"
	"testing"

	"ostiole/internal/procgroup/procgrouptest"
)

func TestTheInstallRunnerStartsItsChildInItsOwnGroup(t *testing.T) {
	t.Parallel()
	out, err := ExecRunner{}.Run(context.Background(), procgrouptest.Script(t))
	if err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out)
}

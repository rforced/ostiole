package services

import (
	"context"
	"testing"

	"ostiole/internal/procgroup/procgrouptest"
)

func TestTheServicesRunnerStartsItsChildInItsOwnGroup(t *testing.T) {
	t.Parallel()
	out, err := execCommander{}.Run(context.Background(), procgrouptest.Shell, procgrouptest.Script(t))
	if err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out)
}

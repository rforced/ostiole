package timezone

import (
	"context"
	"testing"

	"ostiole/internal/procgroup/procgrouptest"
)

func TestTheTimezoneRunnerStartsItsChildInItsOwnGroup(t *testing.T) {
	t.Parallel()
	out, err := System{}.run(context.Background(), procgrouptest.Shell, procgrouptest.Script(t))
	if err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out)
}

package shaping

import (
	"context"
	"testing"

	"ostiole/internal/procgroup/procgrouptest"
)

func TestTheTcRunnerStartsItsChildInItsOwnGroup(t *testing.T) {
	t.Parallel()
	x := &Exec{Bin: procgrouptest.Shell}
	out, err := x.run(context.Background(), "qdisc show", "", procgrouptest.Script(t))
	if err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out)
}

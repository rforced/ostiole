package nft

import (
	"context"
	"testing"

	"ostiole/internal/procgroup/procgrouptest"
)

func TestTheNftRunnerStartsItsChildInItsOwnGroup(t *testing.T) {
	t.Parallel()
	x := &Exec{Bin: procgrouptest.Shell}
	out, err := x.run(context.Background(), "check", "", procgrouptest.Script(t))
	if err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out)
}

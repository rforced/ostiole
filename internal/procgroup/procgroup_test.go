package procgroup

import (
	"context"
	"testing"

	"ostiole/internal/procgroup/procgrouptest"
)

func TestTheChildLeadsAGroupOfItsOwn(t *testing.T) {
	t.Parallel()
	out, err := Command(context.Background(), procgrouptest.Script(t)).Output()
	if err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out)
}

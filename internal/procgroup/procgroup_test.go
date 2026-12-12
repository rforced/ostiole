package procgroup

import (
	"bufio"
	"context"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/procgroup/procgrouptest"
)

func TestTheChildLeadsAGroupOfItsOwn(t *testing.T) {
	t.Parallel()
	out, err := Command(context.Background(), procgrouptest.Shell, procgrouptest.Script(t)).Output()
	if err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out)
}

// gone reports whether the process has exited; one nobody has reaped yet
// counts, since it can run no more.
func gone(pid int) bool {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	rest := string(raw[strings.LastIndexByte(string(raw), ')')+1:])
	return strings.HasPrefix(strings.TrimSpace(rest), "Z")
}

// A cancelled context takes the child's own children with it, which a kill
// of the child alone would leave running and holding its pipes.
func TestCancelKillsTheWholeGroup(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := Command(ctx, procgrouptest.Shell, "-c", "sleep 300 & echo $!; wait")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	grandchild, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(grandchild, syscall.SIGKILL) })
	cancel()
	_ = cmd.Wait()
	for deadline := time.Now().Add(5 * time.Second); !gone(grandchild); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("process %d outlived the cancelled command", grandchild)
		}
	}
}

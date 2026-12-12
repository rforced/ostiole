package procgroup

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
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
	t.Cleanup(func() {
		if !gone(grandchild) {
			_ = syscall.Kill(grandchild, syscall.SIGKILL)
		}
	})
	cancel()
	_ = cmd.Wait()
	for deadline := time.Now().Add(5 * time.Second); !gone(grandchild); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("process %d outlived the cancelled command", grandchild)
		}
	}
}

// A grandchild that left the group, and still holds the pipe the output goes
// through, does not hold the caller: Wait gives up on the pipe after
// WaitDelay. Without one the call below would not return until that
// grandchild did.
func TestAGrandchildHoldingThePipeDoesNotHoldTheCaller(t *testing.T) {
	t.Parallel()
	cmd := Command(context.Background(), procgrouptest.Shell, "-c", "setsid sleep 300 & echo $!")
	if cmd.WaitDelay != waitDelay {
		t.Fatalf("WaitDelay = %v, want %v", cmd.WaitDelay, waitDelay)
	}
	cmd.WaitDelay = 200 * time.Millisecond
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := cmd.CombinedOutput()
		done <- result{out, err}
	}()
	var r result
	select {
	case r = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the call is still waiting on a grandchild")
	}
	grandchild, perr := strconv.Atoi(strings.TrimSpace(string(r.out)))
	if perr != nil {
		t.Fatalf("output = %q: %v", r.out, perr)
	}
	t.Cleanup(func() {
		if !gone(grandchild) {
			_ = syscall.Kill(grandchild, syscall.SIGKILL)
		}
	})
	if !errors.Is(r.err, exec.ErrWaitDelay) {
		t.Errorf("err = %v, want exec.ErrWaitDelay", r.err)
	}
}

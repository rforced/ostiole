// Package procgrouptest lets a runner's test see that its children lead a
// process group of their own.
package procgrouptest

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// Shell runs a Script. The script goes to it as an argument and is never
// executed itself, since exec of a file that was just written fails with
// "text file busy" while another goroutine's fork still holds it open.
const Shell = "/bin/sh"

// Script writes a shell script that prints its process ID and its process
// group, and returns its path. Point a runner at Shell with this as its
// first argument.
func Script(t testing.TB) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report-group")
	body := "echo $$\ncut -d' ' -f5 /proc/$$/stat\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// WantOwnGroup fails the test unless out, the output of Script, shows a
// child that leads a group other than the test's own.
func WantOwnGroup(t testing.TB, out []byte) {
	t.Helper()
	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		t.Fatalf("output = %q, want a process ID and a group", out)
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil {
		t.Fatal(err)
	}
	group, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Fatal(err)
	}
	if group != pid || group == syscall.Getpgrp() {
		t.Errorf("child %d is in group %d, the caller's is %d; want a group of its own", pid, group, syscall.Getpgrp())
	}
}

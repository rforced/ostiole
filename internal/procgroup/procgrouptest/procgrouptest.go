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

// Script writes an executable that prints its process ID and its process
// group, and returns its path. Point a runner at it as the program.
func Script(t testing.TB) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report-group")
	body := "#!/bin/sh\necho $$\ncut -d' ' -f5 /proc/$$/stat\n"
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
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

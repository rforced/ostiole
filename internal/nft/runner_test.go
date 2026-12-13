package nft

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestErrorKeepsAndCutsStatement(t *testing.T) {
	t.Parallel()
	shortStmt := "add element inet ostiole alias_drop_v4 { 192.0.2.1 }"
	stderr := "In file included from /dev/stdin:1:1-10:\n/dev/stdin:2:1-5: Error: Could not process rule: File exists\n\n" + shortStmt + "\n^^^^^^^^^\n"
	err := &Error{Op: "apply", Stderr: stderr, Err: errors.New("exit status 1")}

	want := "nft apply: /dev/stdin:2:1-5: Error: Could not process rule: File exists: " + shortStmt
	if got := err.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if err.Stderr != stderr {
		t.Error("Stderr field was mutated")
	}

	// CutStderr omits the statement line so notices stay one line.
	if got, wantLine := CutStderr(stderr), "/dev/stdin:2:1-5: Error: Could not process rule: File exists"; got != wantLine {
		t.Errorf("CutStderr() = %q, want %q", got, wantLine)
	}

	hugeStmt := "add element inet ostiole alias_drop_v4 { " + strings.Repeat("192.0.2.1, ", 10000) + "192.0.2.2 }"
	hugeErr := &Error{
		Op:     "apply",
		Stderr: "/dev/stdin:2:1-5: Error: Could not process rule: File exists\n" + hugeStmt + "\n",
		Err:    errors.New("exit status 1"),
	}
	got := hugeErr.Error()
	if len(got) > maxFullErrorBytes {
		t.Errorf("len(Error()) = %d, want <= %d", len(got), maxFullErrorBytes)
	}
	if !strings.HasPrefix(got, "nft apply: /dev/stdin:2:1-5: Error: Could not process rule: File exists: add element inet ostiole alias_drop_v4 { 192.0.2.1") {
		t.Errorf("Error() missing error or statement prefix: %q", got)
	}
	if strings.Contains(got, "192.0.2.2") {
		t.Errorf("huge statement was not cut: %q", got)
	}
}

func TestErrorWithoutStatementLine(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		stderr string
		want   string
	}{
		"trailing whitespace": {
			stderr: "In file included from /dev/stdin:1:1-10:\nError: syntax error\n   \n",
			want:   "nft apply: Error: syntax error",
		},
		"followed by another error": {
			stderr: "Error: Could not process rule: Device or resource busy\n/dev/stdin:5:1-3: Error: No such file or directory\n",
			want:   "nft apply: Error: Could not process rule: Device or resource busy",
		},
		"followed by next file header": {
			stderr: "Error: Could not process rule: Device or resource busy\nIn file included from /dev/stdin:5:1-3:\n/dev/stdin:5:1-3: Error: foo\n",
			want:   "nft apply: Error: Could not process rule: Device or resource busy",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := &Error{Op: "apply", Stderr: tc.stderr, Err: errors.New("exit status 1")}
			if got := err.Error(); got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestErrorDropsControlChars(t *testing.T) {
	t.Parallel()
	err := &Error{
		Op:     "check",
		Stderr: "\x1b[31mError:\x07 bad\x00 token\r\t here\n\x07add\x1b rule\n",
		Err:    errors.New("exit status 1"),
	}
	if got, want := err.Error(), "nft check: [31mError: bad token here: add rule"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestErrorCutsOnRuneBoundary(t *testing.T) {
	t.Parallel()
	stmt := strings.Repeat("a", maxStatementBytes-1) + "é" + "tail"
	err := &Error{Op: "apply", Stderr: "Error: bad\n" + stmt + "\n", Err: errors.New("exit status 1")}
	got := err.Error()
	want := "nft apply: Error: bad: " + strings.Repeat("a", maxStatementBytes-1)
	if got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if !utf8.ValidString(got) {
		t.Errorf("Error() split a UTF-8 rune: %q", got)
	}

	// "nft apply: " (11) + 300 + ": " (2) + 146 = 459; 2-byte 'é' straddles maxFullErrorBytes (460).
	longErr := "Error: " + strings.Repeat("e", maxErrorBytes)
	longStmt := strings.Repeat("s", 146) + "é" + "tail"
	full := (&Error{Op: "apply", Stderr: longErr + "\n" + longStmt + "\n", Err: errors.New("exit status 1")}).Error()
	if len(full) != 459 || !utf8.ValidString(full) {
		t.Errorf("full error len=%d valid=%v: %q", len(full), utf8.ValidString(full), full)
	}

	stderrLine := "Error: " + strings.Repeat("x", 291) + "€" + "tail"
	cut := CutStderr(stderrLine)
	if len(cut) != 298 || !utf8.ValidString(cut) {
		t.Errorf("CutStderr len=%d valid=%v: %q", len(cut), utf8.ValidString(cut), cut)
	}
}

func TestErrorEmptyStderrFallsBack(t *testing.T) {
	t.Parallel()
	wrapped := errors.New("exit status 1")
	for name, stderr := range map[string]string{
		"empty":        "",
		"whitespace":   "   \n\t  \n",
		"control only": "\x07\x1b\x00\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := &Error{Op: "apply", Stderr: stderr, Err: wrapped}
			if got, want := err.Error(), "nft apply: exit status 1"; got != want {
				t.Errorf("Error() = %q, want %q", got, want)
			}
		})
	}
}

func TestErrorFirstLineWithoutErrorPrefix(t *testing.T) {
	t.Parallel()
	err := &Error{
		Op:     "list",
		Stderr: "\n  No such file or directory\nmore detail\n",
		Err:    errors.New("exit status 1"),
	}
	if got, want := err.Error(), "nft list: No such file or directory"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if !strings.Contains(err.Stderr, "No such file or directory") {
		t.Error("Stderr missing full message")
	}
}

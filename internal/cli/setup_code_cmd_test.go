package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"ostiole/internal/auth"
)

var codeInOutput = regexp.MustCompile(`[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}`)

func execSetupCode(t *testing.T, dir string, args ...string) (stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := newSetupCodeCmd(&globals{configDir: dir})
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("setup-code %v: %v", args, err)
	}
	return out.String(), errOut.String()
}

func makeAccount(t *testing.T, dir string) {
	t.Helper()
	svc, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Setup("admin", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
}

func codeFile(dir string) string { return filepath.Join(dir, auth.SetupCodeFile) }

// asTerminal makes the commands under test see standard output as a terminal
// or not. Not parallel: it swaps a package variable.
func asTerminal(t *testing.T, yes bool) {
	t.Helper()
	was := outIsTerminal
	outIsTerminal = func(io.Writer) bool { return yes }
	t.Cleanup(func() { outIsTerminal = was })
}

func TestSetupCodePrintsACodeThatOpensSetup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	out, _ := execSetupCode(t, dir)
	code := codeInOutput.FindString(out)
	if code == "" {
		t.Fatalf("no code in the output:\n%s", out)
	}
	links := 0
	for line := range strings.SplitSeq(out, "\n") {
		if strings.Contains(line, "/setup#code=") {
			links++
			if !strings.HasPrefix(strings.TrimSpace(line), "https://") || !strings.HasSuffix(line, "/setup#code="+code) {
				t.Errorf("link %q is not https://<address>/setup#code=%s", line, code)
			}
		}
	}
	if links == 0 {
		t.Errorf("no link in the output:\n%s", out)
	}
	svc, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.SetupAccount(svc, nil, "admin", "correct horse battery", code, "192.0.2.1"); err != nil {
		t.Errorf("the printed code does not open setup: %v", err)
	}
}

func TestSetupCodeReplacesTheOldCode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first, _ := execSetupCode(t, dir)
	second, _ := execSetupCode(t, dir)
	old, fresh := codeInOutput.FindString(first), codeInOutput.FindString(second)
	svc, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.SetupAccount(svc, nil, "admin", "correct horse battery", old, "192.0.2.1"); err == nil {
		t.Error("the first code still works after a second was made")
	}
	if err := auth.SetupAccount(svc, nil, "admin", "correct horse battery", fresh, "192.0.2.2"); err != nil {
		t.Errorf("the second code: %v", err)
	}
}

func TestSetupCodeWithAnAccountMakesNothing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	makeAccount(t, dir)
	out, _ := execSetupCode(t, dir)
	if !strings.Contains(out, "an account exists; nothing to set up") {
		t.Errorf("output:\n%s", out)
	}
	if strings.Contains(out, "#code=") || codeInOutput.MatchString(out) {
		t.Errorf("a code or a setup link with an account:\n%s", out)
	}
	if !strings.Contains(out, "https://") {
		t.Errorf("no plain URL:\n%s", out)
	}
	if _, err := os.Stat(codeFile(dir)); !os.IsNotExist(err) {
		t.Errorf("a code file was written with an account: %v", err)
	}
}

func TestSetupLinksBracketIPv6AndKeepTheCodeInTheFragment(t *testing.T) {
	t.Parallel()
	got := setupLinks([]string{"https://192.0.2.10:9443/", "https://[2001:db8::10]:9443/", "https://<this-host>:9443/"}, "ABCD-EFGH-JKMN")
	want := []string{
		"https://192.0.2.10:9443/setup#code=ABCD-EFGH-JKMN",
		"https://[2001:db8::10]:9443/setup#code=ABCD-EFGH-JKMN",
		"https://<this-host>:9443/setup#code=ABCD-EFGH-JKMN",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("links:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSetupCodeClosingFlagIsHidden(t *testing.T) {
	t.Parallel()
	f := newSetupCodeCmd(&globals{}).Flags().Lookup("closing")
	if f == nil || !f.Hidden {
		t.Errorf("--closing = %+v, want a hidden flag", f)
	}
}

func TestSetupClosingWithNoAccountOnATerminalPrintsTheCode(t *testing.T) {
	asTerminal(t, true)
	dir := t.TempDir()
	out, _ := execSetupCode(t, dir, "--closing")
	code := codeInOutput.FindString(out)
	if code == "" {
		t.Fatalf("no code in the output:\n%s", out)
	}
	for _, want := range []string{
		"web UI (self-signed certificate):",
		"behind a provider's NAT, use the server's public address",
		"1. open the link and create the admin account",
		"/setup#code=" + code,
		"2. run the setup wizard in the web UI, or from the shell: ostiole init --help",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(codeFile(dir)); err != nil {
		t.Errorf("no code on file: %v", err)
	}
	svc, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.SetupAccount(svc, nil, "admin", "correct horse battery", code, "192.0.2.1"); err != nil {
		t.Errorf("the printed code does not open setup: %v", err)
	}
}

func TestSetupClosingWithNoAccountAndNoTerminalPrintsNoCode(t *testing.T) {
	asTerminal(t, false)
	dir := t.TempDir()
	out, errOut := execSetupCode(t, dir, "--closing")
	if codeInOutput.MatchString(out+errOut) || strings.Contains(out, "#code=") {
		t.Errorf("a code reached a log:\n%s%s", out, errOut)
	}
	for _, want := range []string{
		"behind a provider's NAT, use the server's public address",
		"1. run `ostiole setup-code` for the setup code",
		"2. run the setup wizard in the web UI",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(codeFile(dir)); !os.IsNotExist(err) {
		t.Errorf("a code was made with no terminal to show it: %v", err)
	}
}

func TestSetupClosingWithAnAccountHasNoAccountStep(t *testing.T) {
	for _, tty := range []bool{true, false} {
		asTerminal(t, tty)
		dir := t.TempDir()
		makeAccount(t, dir)
		out, _ := execSetupCode(t, dir, "--closing")
		if strings.Contains(out, "create the admin account") || strings.Contains(out, "setup-code") || strings.Contains(out, "#code=") {
			t.Errorf("terminal %v: an account step with an account:\n%s", tty, out)
		}
		for _, want := range []string{
			"https://",
			"behind a provider's NAT, use the server's public address",
			"1. run the setup wizard in the web UI, or from the shell: ostiole init --help",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("terminal %v: output lacks %q:\n%s", tty, want, out)
			}
		}
		if _, err := os.Stat(codeFile(dir)); !os.IsNotExist(err) {
			t.Errorf("terminal %v: a code file with an account: %v", tty, err)
		}
	}
}

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"ostiole/internal/auth"
)

// outIsTerminal reports whether w is a terminal. A test replaces it.
var outIsTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func newSetupCodeCmd(g *globals) *cobra.Command {
	var closing bool
	cmd := &cobra.Command{
		Use:   "setup-code",
		Short: "Make a setup code for the first account",
		Long: `The web UI asks for a setup code before it makes the first account, from every
address. This makes a new one and prints it with a link for each address of the
box. A new code replaces the old. It works once and for 7 days.

With an account made already there is nothing to set up, and it only prints
the addresses. It needs write access to the configuration directory.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if closing {
				return setupClosing(cmd, g)
			}
			return runSetupCode(cmd, g)
		},
	}
	cmd.Flags().BoolVar(&closing, "closing", false, "print the end of an install")
	_ = cmd.Flags().MarkHidden("closing")
	return cmd
}

func runSetupCode(cmd *cobra.Command, g *globals) error {
	out := cmd.OutOrStdout()
	svc, err := g.accounts()
	if err != nil {
		return err
	}
	urls := uiURLs(installedListen())
	code, err := "", auth.ErrSetupDone
	if svc.NeedsSetup() {
		code, err = svc.IssueSetupCode()
	}
	if errors.Is(err, auth.ErrSetupDone) {
		fmt.Fprintln(out, "an account exists; nothing to set up")
		printList(out, "web UI:", urls)
		return nil
	}
	if err != nil {
		return fmt.Errorf("make a setup code: %w", err)
	}
	fmt.Fprintf(out, "setup code: %s\n", code)
	printList(out, "open one of these to create the admin account:", setupLinks(urls, code))
	return nil
}

// setupClosing is the end of an install: where the web UI is, then what to do
// next. A code is printed only to a terminal, so that a detached unit or a
// provider's boot script does not leave one in a journal.
func setupClosing(cmd *cobra.Command, g *globals) error {
	out := cmd.OutOrStdout()
	svc, err := g.accounts()
	if err != nil {
		return err
	}
	urls := uiURLs(installedListen())
	printList(out, "web UI (self-signed certificate):", urls)
	fmt.Fprintln(out, "behind a provider's NAT, use the server's public address")
	fmt.Fprintf(out, "\nnext:\n")
	step := 1
	needSetup, code := svc.NeedsSetup(), ""
	if needSetup && outIsTerminal(out) {
		switch code, err = svc.IssueSetupCode(); {
		case errors.Is(err, auth.ErrSetupDone):
			needSetup = false
		case err != nil:
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not make a setup code: %v\n", err)
		}
	}
	if needSetup {
		if code == "" {
			fmt.Fprintf(out, "  %d. run `ostiole setup-code` for the setup code, then open the link it prints to create the admin account\n", step)
		} else {
			fmt.Fprintf(out, "  %d. open the link and create the admin account\n", step)
			for _, l := range setupLinks(urls, code) {
				fmt.Fprintf(out, "       %s\n", l)
			}
			fmt.Fprintf(out, "     the setup code, to type it in: %s\n", code)
		}
		step++
	}
	fmt.Fprintf(out, "  %d. run the setup wizard in the web UI, or from the shell: ostiole init --help\n", step)
	return nil
}

func printList(out io.Writer, title string, items []string) {
	fmt.Fprintf(out, "\n%s\n", title)
	for _, it := range items {
		fmt.Fprintf(out, "  %s\n", it)
	}
}

// setupLinks turns the UI's URLs into links to the setup page that carry the
// code in the fragment, which a browser never sends to a server.
func setupLinks(urls []string, code string) []string {
	links := make([]string, len(urls))
	for i, u := range urls {
		links[i] = strings.TrimSuffix(u, "/") + "/setup#code=" + code
	}
	return links
}

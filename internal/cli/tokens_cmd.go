package cli

import (
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
)

func newTokensCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tokens",
		Short: "List, create, and delete API tokens",
		Long: `API tokens authenticate scripts and monitoring without a browser
session. Send one as "Authorization: Bearer ost_…". A token carries a
role: admin does everything, operator changes and applies the
configuration, viewer only reads (which is all a metrics scraper needs).
A token limited to certificates fetches those and can do nothing else.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			tk, err := auth.NewTokens(g.configDir)
			if err != nil {
				return err
			}
			list := tk.List()
			if len(list) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no API tokens")
				return nil
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tNAME\tOWNER\tROLE\tCREATED\tEXPIRES\tLAST USED")
			for _, t := range list {
				role := string(t.Role)
				switch {
				case len(t.Certificates) > 0:
					role = "certificates: " + strings.Join(t.Certificates, ", ")
				case t.Metrics:
					role = "metrics only"
				}
				owner := t.Owner
				if owner == "" {
					owner = "-"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.ID, t.Name, owner, role,
					t.CreatedAt.Format(time.DateOnly), stamp(t.ExpiresAt, "never"), stamp(t.LastUsedAt, "never"))
			}
			return w.Flush()
		},
	}

	var role string
	var days int
	var certificates []string
	var metrics bool
	var owner string
	create := &cobra.Command{
		Use:   "create <name>",
		Short: "Mint a token and print it once",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if owner != "" {
				svc, err := auth.NewService(g.configDir)
				if err != nil {
					return err
				}
				u, ok := svc.Account(owner)
				if !ok {
					return fmt.Errorf("%w %q", auth.ErrNoSuchUser, owner)
				}
				if !u.Role.Allows(auth.Role(role)) {
					return errors.New("a token cannot have more than its owner's role")
				}
				if len(certificates) > 0 && !u.Role.Allows(auth.RoleAdmin) {
					return errors.New("a certificate token hands out private keys, so only an administrator can own one")
				}
			}
			tk, err := auth.NewTokens(g.configDir)
			if err != nil {
				return err
			}
			var ttl time.Duration
			if days > 0 {
				ttl = time.Duration(days) * 24 * time.Hour
			}
			tok, secret, err := tk.Create(args[0], auth.Role(role), ttl, "cli", owner, auth.Limits{Certificates: certificates, Metrics: metrics})
			if err != nil {
				return err
			}
			g.audit().Add(audit.Event{Action: audit.TokenCreate, By: audit.ShellActor(), Target: tok.Name, Detail: tokenDetail(tok)})
			// To stdout on its own so it can be piped; everything else to
			// stderr, where it will not end up in a variable by accident.
			fmt.Fprintf(cmd.ErrOrStderr(), "created %s (%s, role %s)\nthis is the only time the token is shown:\n",
				tok.Name, tok.ID, tok.Role)
			fmt.Fprintln(cmd.OutOrStdout(), secret)
			return nil
		},
	}
	create.Flags().StringVar(&role, "role", string(auth.RoleViewer), "admin, operator, or viewer")
	create.Flags().IntVar(&days, "days", 0, "expire the token after this many days (0 never expires)")
	create.Flags().StringSliceVar(&certificates, "certificates", nil, "limit the token to fetching these certificates, and nothing else")
	create.Flags().BoolVar(&metrics, "metrics", false, "limit the token to reading /metrics, and nothing else")
	create.Flags().StringVar(&owner, "owner", "", "the account the token belongs to; none makes a router token")

	del := &cobra.Command{
		Use:   "delete <id-or-name>",
		Short: "Delete a token, which stops it working at once",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			tk, err := auth.NewTokens(g.configDir)
			if err != nil {
				return err
			}
			name := args[0]
			for _, t := range tk.List() {
				if t.ID == args[0] || strings.EqualFold(t.Name, args[0]) {
					name = t.Name
					break
				}
			}
			if err := tk.Delete(args[0]); err != nil {
				return err
			}
			g.audit().Add(audit.Event{Action: audit.TokenDelete, By: audit.ShellActor(), Target: name})
			fmt.Fprintf(cmd.OutOrStdout(), "deleted %s\n", args[0])
			return nil
		},
	}
	cmd.AddCommand(create, del)
	return cmd
}

// tokenDetail is a token's role as the audit log says it, or what it is
// limited to.
func tokenDetail(t auth.Token) string {
	switch {
	case len(t.Certificates) > 0:
		return "certificates"
	case t.Metrics:
		return "metrics"
	}
	return string(t.Role)
}

func stamp(t *time.Time, empty string) string {
	if t == nil {
		return empty
	}
	return t.Format(time.DateOnly)
}

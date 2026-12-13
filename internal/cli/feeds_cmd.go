package cli

import (
	"fmt"
	"os"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"ostiole/internal/feeds"
	"ostiole/internal/model"
)

func newAliasesCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "aliases",
		Short: "Show the aliases whose contents are fetched",
		Long: `Blocklists, country address ranges and the prefixes behind AS numbers are
fetched rather than typed, and cached on this router so a reboot without a
working line still blocks what it blocked yesterday. The daemon refreshes
them on a schedule; this shows what it has and refreshes on demand.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := g.store().Load()
			if err != nil {
				return err
			}
			statuses := g.feeds().Statuses(cfg)
			if len(statuses) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no aliases are fetched from anywhere")
				return nil
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "ALIAS\tENTRIES\tFETCHED\tSOURCES\tNOTE")
			for _, s := range statuses {
				fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", s.Alias, entriesOf(s), fetchedOf(s), len(s.Sources), noteOf(s))
			}
			return w.Flush()
		},
	}

	refresh := &cobra.Command{
		Use:   "refresh [alias]",
		Short: "Fetch the lists now and push them into the running ruleset",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			r := &feeds.Refresher{
				Cache:   g.feeds(),
				Fetcher: g.fetcher(),
				Source: func() *model.Config {
					cfg, err := g.store().Load()
					if err != nil {
						return nil
					}
					return cfg
				},
				CanPrune: neverPrune,
			}
			if os.Geteuid() == 0 {
				eng, err := g.engine()
				if err != nil {
					return err
				}
				r.Sets = engineSets{eng}
			}
			if len(args) == 1 {
				count, err := r.RefreshOne(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s: %d entries\n", args[0], count)
				return nil
			}
			r.Tick(cmd.Context(), true)
			fmt.Fprintln(cmd.OutOrStdout(), "refreshed; run `ostiole aliases` to see the result")
			return nil
		},
	}
	cmd.AddCommand(refresh)
	return cmd
}

func entriesOf(s feeds.Status) string {
	if !s.Known {
		return "not fetched"
	}
	return strconv.Itoa(s.Entries)
}

func fetchedOf(s feeds.Status) string {
	if s.FetchedAt.IsZero() {
		return "never"
	}
	return s.FetchedAt.Local().Format(time.RFC3339)
}

// noteOf leads with what the firewall holds, which outweighs a late fetch.
func noteOf(s feeds.Status) string {
	switch {
	case s.LoadError != "":
		return "not updated in the firewall: " + s.LoadError
	case s.NotLoaded:
		return "not in the firewall"
	case s.LastError != "":
		return s.LastError
	case s.Stale:
		return "stale"
	}
	return ""
}

package nft

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"ostiole/internal/procgroup"
)

// Runner abstracts the nft binary so the engine can be tested without it.
type Runner interface {
	// Check validates a ruleset without applying it (nft -c -f -).
	Check(ctx context.Context, ruleset string) error
	// Apply loads a ruleset atomically (nft -f -).
	Apply(ctx context.Context, ruleset string) error
	// ListTableJSON returns `nft -j list table inet ostiole` output, or
	// ErrNoTable if the table does not exist.
	ListTableJSON(ctx context.Context) ([]byte, error)
	// ListTableTerseJSON is ListTableJSON without the sets' elements
	// (nft -t). Every rule is there with its counter, and on a router
	// with feeds the elements are nearly all of a full listing.
	ListTableTerseJSON(ctx context.Context) ([]byte, error)
	// ListChainJSON returns `nft -j list chain inet ostiole <chain>`
	// output, or ErrNoTable if the table or the chain does not exist: nft
	// says the same of both.
	ListChainJSON(ctx context.Context, chain string) ([]byte, error)
	// HasTable reports whether Ostiole's table is loaded, from
	// `nft -j list tables inet`, which lists no contents at all.
	HasTable(ctx context.Context) (bool, error)
}

// ErrNoTable is returned by the listings when Ostiole's table is absent.
var ErrNoTable = errors.New("nftables table " + Table + " does not exist")

// Error carries nft's stderr, which is where the useful diagnostics live.
type Error struct {
	Op     string
	Stderr string
	Err    error
}

const (
	maxErrorBytes     = 300
	maxStatementBytes = 150
	maxFullErrorBytes = 460
)

func cutLimit(text string, limit int) string {
	var b strings.Builder
	for _, r := range text {
		if unicode.IsControl(r) {
			continue
		}
		n := utf8.RuneLen(r)
		if b.Len()+n > limit {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// CutMessage drops control characters and cuts text to 300 bytes on a rune
// boundary.
func CutMessage(text string) string {
	return cutLimit(text, maxErrorBytes)
}

func splitStderr(stderr string) (errLine, stmt string) {
	var first string
	foundErr := false
	for line := range strings.Lines(stderr) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if foundErr {
			if strings.Contains(trimmed, "Error:") || strings.HasPrefix(trimmed, "In file included from") {
				return errLine, ""
			}
			if clean := strings.TrimSpace(cutLimit(trimmed, maxStatementBytes)); clean != "" {
				return errLine, clean
			}
			continue
		}
		if strings.Contains(trimmed, "Error:") {
			errLine = strings.TrimSpace(cutLimit(trimmed, maxErrorBytes))
			foundErr = true
			continue
		}
		if first == "" {
			if clean := strings.TrimSpace(cutLimit(trimmed, maxErrorBytes)); clean != "" {
				first = clean
			}
		}
	}
	if foundErr {
		return errLine, ""
	}
	return first, ""
}

// CutStderr picks the error line from nft's stderr, drops control characters,
// and cuts it to 300 bytes on a rune boundary.
func CutStderr(stderr string) string {
	errLine, _ := splitStderr(stderr)
	return errLine
}

func (e *Error) Error() string {
	errLine, stmt := splitStderr(e.Stderr)
	if errLine == "" {
		return fmt.Sprintf("nft %s: %v", e.Op, e.Err)
	}
	if stmt != "" {
		return cutLimit(fmt.Sprintf("nft %s: %s: %s", e.Op, errLine, stmt), maxFullErrorBytes)
	}
	return cutLimit(fmt.Sprintf("nft %s: %s", e.Op, errLine), maxFullErrorBytes)
}

func (e *Error) Unwrap() error { return e.Err }

// Exec runs the real nft binary.
type Exec struct {
	// Bin is the nft executable; empty means "nft" on PATH.
	Bin string
	// Wrap, if set, is prepended to every command (used by tests to run
	// inside an unprivileged namespace, e.g. []string{"unshare","-Urn"}).
	Wrap []string
}

func (x *Exec) bin() string {
	if x.Bin == "" {
		return "nft"
	}
	return x.Bin
}

func (x *Exec) run(ctx context.Context, op string, stdin string, args ...string) ([]byte, error) {
	argv := append(append([]string{}, x.Wrap...), x.bin())
	argv = append(argv, args...)
	cmd := procgroup.Command(ctx, argv[0], argv[1:]...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), &Error{Op: op, Stderr: stderr.String(), Err: err}
	}
	return stdout.Bytes(), nil
}

// Check implements Runner.
func (x *Exec) Check(ctx context.Context, ruleset string) error {
	_, err := x.run(ctx, "check", ruleset, "-c", "-f", "-")
	return err
}

// Apply implements Runner.
func (x *Exec) Apply(ctx context.Context, ruleset string) error {
	_, err := x.run(ctx, "apply", ruleset, "-f", "-")
	return err
}

// ListTableJSON implements Runner.
func (x *Exec) ListTableJSON(ctx context.Context) ([]byte, error) {
	return x.listTable(ctx, "-j", "list", "table", "inet", "ostiole")
}

// ListTableTerseJSON implements Runner.
func (x *Exec) ListTableTerseJSON(ctx context.Context) ([]byte, error) {
	return x.listTable(ctx, "-j", "-t", "list", "table", "inet", "ostiole")
}

// ListChainJSON implements Runner.
func (x *Exec) ListChainJSON(ctx context.Context, chain string) ([]byte, error) {
	return x.listTable(ctx, "-j", "list", "chain", "inet", "ostiole", chain)
}

func (x *Exec) listTable(ctx context.Context, args ...string) ([]byte, error) {
	out, err := x.run(ctx, "list", "", args...)
	if err != nil {
		var nerr *Error
		if errors.As(err, &nerr) && strings.Contains(nerr.Stderr, "No such file or directory") {
			return nil, ErrNoTable
		}
		return nil, err
	}
	return out, nil
}

// HasTable implements Runner.
func (x *Exec) HasTable(ctx context.Context) (bool, error) {
	out, err := x.run(ctx, "list tables", "", "-j", "list", "tables", "inet")
	if err != nil {
		return false, err
	}
	var doc struct {
		Nftables []struct {
			Table *struct {
				Family string `json:"family"`
				Name   string `json:"name"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return false, fmt.Errorf("parse nft tables: %w", err)
	}
	for _, item := range doc.Nftables {
		if t := item.Table; t != nil && t.Family+" "+t.Name == Table {
			return true, nil
		}
	}
	return false, nil
}

// GateLoaded reports whether an alias's gate holds its element, which it
// does only once the alias's list was loaded with it. A table without the
// gate is false; no table at all is ErrNoTable.
func (x *Exec) GateLoaded(ctx context.Context, alias string) (bool, error) {
	out, err := x.listSet(ctx, aliasGateSet(alias), false)
	if err != nil || out == nil {
		return false, err
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return false, fmt.Errorf("parse nft set: %w", err)
	}
	for _, item := range doc.Nftables {
		if item.Set != nil {
			return len(item.Set.Elem) > 0, nil
		}
	}
	return false, nil
}

// SetExists reports whether Ostiole's table holds a set, reading none of
// its elements. No table at all is ErrNoTable.
func (x *Exec) SetExists(ctx context.Context, set string) (bool, error) {
	out, err := x.listSet(ctx, set, true)
	return out != nil, err
}

// listSet lists one set, or returns nil when the table lacks it. nft says
// "No such file or directory" of a missing set and a missing table alike,
// so the table is asked after.
func (x *Exec) listSet(ctx context.Context, set string, terse bool) ([]byte, error) {
	args := []string{"-j"}
	if terse {
		args = append(args, "-t")
	}
	out, err := x.run(ctx, "list set", "", append(args, "list", "set", "inet", "ostiole", set)...)
	if err == nil {
		return out, nil
	}
	var nerr *Error
	if !errors.As(err, &nerr) || !strings.Contains(nerr.Stderr, "No such file or directory") {
		return nil, err
	}
	has, herr := x.HasTable(ctx)
	switch {
	case herr != nil:
		return nil, herr
	case !has:
		return nil, ErrNoTable
	}
	return nil, nil
}

// Version returns the nft version string, e.g. "nftables v1.1.6 (…)".
func (x *Exec) Version(ctx context.Context) (string, error) {
	out, err := x.run(ctx, "version", "", "--version")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ChainRef names one chain and the table it belongs to.
type ChainRef struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
}

// ListChains returns every chain on the router. One call answers what is
// inside the tables Ostiole does not own, which is what tells a leftover
// from an older firewall apart from the working ruleset of something that
// is still running.
func (x *Exec) ListChains(ctx context.Context) ([]ChainRef, error) {
	out, err := x.run(ctx, "list chains", "", "-j", "list", "chains")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []struct {
			Chain *ChainRef `json:"chain"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("parse nft chains: %w", err)
	}
	var chains []ChainRef
	for _, item := range doc.Nftables {
		if item.Chain != nil {
			chains = append(chains, *item.Chain)
		}
	}
	return chains, nil
}

// DeleteTable removes one table. It is the only call in this package that
// touches a table Ostiole does not own, and nothing reaches it without an
// operator asking for exactly that table by name.
func (x *Exec) DeleteTable(ctx context.Context, family, name string) error {
	if family == "" || name == "" {
		return errors.New("delete table: a family and a name are required")
	}
	if family+" "+name == Table {
		return errors.New("delete table: " + Table + " is Ostiole's own table; apply a configuration instead")
	}
	_, err := x.run(ctx, "delete table", "", "delete", "table", family, name)
	return err
}

// ListTables returns every nftables table that holds a chain, as
// "family name", e.g. "inet firewalld", so foreign rulesets can be
// reported. A table without a chain filters nothing, and iptables-nft
// makes four of them whenever anything on the router runs iptables at
// all, tailscaled included.
func (x *Exec) ListTables(ctx context.Context) ([]string, error) {
	out, err := x.run(ctx, "list chains", "", "-j", "list", "chains")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []struct {
			Chain *struct {
				Family string `json:"family"`
				Table  string `json:"table"`
			} `json:"chain"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("parse nft chains: %w", err)
	}
	var tables []string
	seen := map[string]bool{}
	for _, item := range doc.Nftables {
		if item.Chain == nil {
			continue
		}
		key := item.Chain.Family + " " + item.Chain.Table
		if !seen[key] {
			seen[key] = true
			tables = append(tables, key)
		}
	}
	return tables, nil
}

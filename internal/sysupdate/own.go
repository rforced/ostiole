package sysupdate

import (
	"context"
	"os"
	"slices"
	"strings"
)

// AddedReposFile lists the repositories the install script added. Read at
// every check and every status, never cached.
var AddedReposFile = "/etc/ostiole/added-repos"

const (
	tailscaleRepo = "ostiole-tailscale"
	elrepoRepo    = "elrepo"
)

// ownRepoOrder is the compiled list, in the order the page names them. An id
// that is not on it is ignored, so the registry cannot widen security mode
// to a repository of the distribution.
var ownRepoOrder = []string{tailscaleRepo, elrepoRepo}

var ownRepoNames = map[string]string{tailscaleRepo: "Tailscale", elrepoRepo: "ELRepo"}

// addedRepos reads the registry: the ids on the compiled list that it holds.
// A missing or unreadable file is an empty list.
func addedRepos() []string {
	raw, err := os.ReadFile(AddedReposFile)
	if err != nil {
		return nil
	}
	written := map[string]bool{}
	for _, line := range lines(raw) {
		written[strings.TrimSpace(line)] = true
	}
	var ids []string
	for _, id := range ownRepoOrder {
		if written[id] {
			ids = append(ids, id)
		}
	}
	return ids
}

// ownNames turns repository ids into the names the page shows.
func ownNames(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, ownRepoNames[id])
	}
	return out
}

// ownRepoDriver is a driver that can install from the repositories Ostiole
// added. The ids it is given are the registry's, already narrowed by ownIDs.
type ownRepoDriver interface {
	// ownIDs keeps the registry ids this router really takes updates from.
	ownIDs(ids []string) []string
	// checkOwn is Check for those ids: it marks what comes from them and
	// notes a repository that could not be read.
	checkOwn(ctx context.Context, run Runner, ids []string) (Pending, error)
	// ownExcludes names what the main upgrade command must leave alone
	// because OwnRepoArgvs installs it from the repository it belongs to.
	ownExcludes(ids []string) []string
	// mainHasWork says whether the main upgrade command has anything to do.
	mainHasWork(security bool, pending Pending) bool
	// OwnRepoArgvs are the commands that install the waiting updates of those
	// repositories, run after the main one. exclude is the never-upgrade
	// list as the administrator wrote it.
	OwnRepoArgvs(security bool, exclude []string, pending Pending) [][]string
}

// ownIDs is the registry as this router's driver reads it.
func (m *Manager) ownIDs() []string {
	if d, ok := m.Driver.(ownRepoDriver); ok {
		return d.ownIDs(addedRepos())
	}
	return nil
}

// withExcludes returns exclude with extra added, leaving the caller's slice alone.
func withExcludes(exclude, extra []string) []string {
	out := slices.Clone(exclude)
	for _, e := range extra {
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

func countOwn(pkgs []Package) int {
	n := 0
	for _, p := range pkgs {
		if p.OwnRepo {
			n++
		}
	}
	return n
}

// unreadableNote is what the page says beside a repository whose metadata
// could not be fetched or verified at the last check.
func unreadableNote(ids []string) string {
	notes := make([]string, 0, len(ids))
	for _, id := range ids {
		notes = append(notes, ownRepoNames[id]+"'s repository could not be read at the last check, so its updates are not listed.")
	}
	return strings.Join(notes, " ")
}

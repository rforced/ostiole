package network

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"ostiole/internal/netlink"
)

// ForeignUnit describes a non-Ostiole systemd-networkd unit file found on disk.
type ForeignUnit struct {
	Name     string   `json:"name"`
	Path     string   `json:"path"`
	Kind     string   `json:"kind"`     // "network" or "netdev"
	Scope    string   `json:"scope"`    // "etc", "run", or "lib"
	Severity string   `json:"severity"` // "active" or "shadowed"
	Links    []string `json:"links,omitempty"`
	Precedes bool     `json:"precedes,omitempty"`
}

// NetworkdSearchDirs lists the directories systemd-networkd searches in
// priority order (higher priority overrides same-named files below it).
var NetworkdSearchDirs = []string{
	"/etc/systemd/network",
	"/run/systemd/network",
	"/usr/local/lib/systemd/network",
	"/usr/lib/systemd/network",
}

// NetworkdNetifDir is where systemd-networkd writes per-link runtime state.
var NetworkdNetifDir = "/run/systemd/netif/links"

// ListForeignEtcUnits returns sorted basenames of non-Ostiole .network and
// .netdev files in dir, ignoring dotfiles, directories, .link files, and
// /dev/null mask symlinks.
func ListForeignEtcUnits(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if !isForeignUnitName(name) {
			continue
		}
		full := filepath.Join(dir, name)
		info, err := os.Lstat(full)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 && isDevNullSymlink(full) {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// InspectForeignUnits scans systemd-networkd search directories and runtime
// link assignments under fsRoot ("" means the live root filesystem) and returns
// non-Ostiole units that are either active or shadowed in /etc/systemd/network.
func InspectForeignUnits(fsRoot string) ([]ForeignUnit, error) {
	linksByFile := activeNetworkFiles(fsRoot)
	matchedByScan := map[string]bool{}
	seen := map[string]bool{}

	var out []ForeignUnit
	for _, dir := range NetworkdSearchDirs {
		scope := scopeOfDir(dir)
		realDir := filepath.Join(fsRoot, dir)
		entries, err := os.ReadDir(realDir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			name := e.Name()
			if !isForeignUnitName(name) {
				continue
			}
			full := filepath.Join(realDir, name)
			info, err := os.Lstat(full)
			if err != nil || info.IsDir() {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 && isDevNullSymlink(full) {
				// A /dev/null symlink masks same-named files in lower dirs.
				seen[name] = true
				continue
			}
			if seen[name] {
				continue
			}
			seen[name] = true

			unitPath := filepath.Join(dir, name)
			kind := "network"
			if strings.HasSuffix(name, ".netdev") {
				kind = "netdev"
			}
			precedes := kind == "network" && name < NetworkdCatchAll
			links := linksByFile[unitPath]
			if len(links) > 0 {
				matchedByScan[unitPath] = true
			}

			active := len(links) > 0 || (kind == "netdev" && dir != "/usr/lib/systemd/network") || precedes
			var severity string
			switch {
			case active:
				severity = "active"
			case scope == "etc":
				severity = "shadowed"
			default:
				continue
			}
			out = append(out, ForeignUnit{
				Name:     name,
				Path:     unitPath,
				Kind:     kind,
				Scope:    scope,
				Severity: severity,
				Links:    links,
				Precedes: precedes,
			})
		}
	}

	// Include any live link whose NETWORK_FILE points to a non-Ostiole unit
	// outside the standard directories (such as /lib/systemd/network).
	for unitPath, links := range linksByFile {
		if matchedByScan[unitPath] {
			continue
		}
		name := filepath.Base(unitPath)
		if IsOwnedUnit(name) {
			continue
		}
		out = append(out, ForeignUnit{
			Name:     name,
			Path:     unitPath,
			Kind:     "network",
			Scope:    scopeOfDir(filepath.Dir(unitPath)),
			Severity: "active",
			Links:    links,
			Precedes: name < NetworkdCatchAll,
		})
	}

	slices.SortFunc(out, func(a, b ForeignUnit) int {
		if a.Severity != b.Severity {
			if a.Severity == "active" {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Path, b.Path)
	})
	return out, nil
}

func isForeignUnitName(name string) bool {
	if strings.HasPrefix(name, ".") || IsOwnedUnit(name) {
		return false
	}
	return strings.HasSuffix(name, ".network") || strings.HasSuffix(name, ".netdev")
}

func isDevNullSymlink(path string) bool {
	target, err := os.Readlink(path)
	return err == nil && target == "/dev/null"
}

func scopeOfDir(dir string) string {
	switch {
	case strings.HasPrefix(dir, "/etc/"):
		return "etc"
	case strings.HasPrefix(dir, "/run/"):
		return "run"
	default:
		return "lib"
	}
}

func activeNetworkFiles(fsRoot string) map[string][]string {
	netifDir := filepath.Join(fsRoot, NetworkdNetifDir)
	entries, err := os.ReadDir(netifDir)
	if err != nil {
		return nil
	}
	byIndex := linkNamesByIndex(fsRoot)
	out := map[string][]string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		idx, err := strconv.Atoi(e.Name())
		if err != nil || idx <= 0 {
			continue
		}
		linkName, ok := byIndex[idx]
		if !ok {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(netifDir, e.Name()))
		if err != nil {
			continue
		}
		nf := parseNetworkFile(string(raw))
		if nf == "" {
			continue
		}
		out[nf] = append(out[nf], linkName)
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

func linkNamesByIndex(fsRoot string) map[int]string {
	out := map[int]string{}
	if fsRoot == "" {
		links, err := netlink.Links()
		if err == nil {
			for _, l := range links {
				if l.Flags&net.FlagLoopback != 0 || l.Name == "lo" {
					continue
				}
				out[l.Index] = l.Name
			}
			return out
		}
	}
	sysNet := filepath.Join(fsRoot, "sys/class/net")
	entries, err := os.ReadDir(sysNet)
	if err != nil {
		return out
	}
	for _, e := range entries {
		name := e.Name()
		if name == "lo" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(sysNet, name, "ifindex"))
		if err != nil {
			continue
		}
		idx, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || idx <= 0 {
			continue
		}
		out[idx] = name
	}
	return out
}

func parseNetworkFile(content string) string {
	for line := range strings.Lines(content) {
		line = strings.TrimSpace(line)
		val, ok := strings.CutPrefix(line, "NETWORK_FILE=")
		if !ok {
			continue
		}
		return strings.Trim(strings.TrimSpace(val), `"'`)
	}
	return ""
}

package network

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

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
		nf := parseLinkState(string(raw)).networkFile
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

// ErrNetdevUncheckable means a .netdev file is too large, is not a regular
// file, or uses syntax the parser refuses to interpret.
var ErrNetdevUncheckable = errors.New("netdev file cannot be checked")

const maxNetdevBytes = 64 * 1024

type netifLinkState struct {
	adminState  string
	networkFile string
}

func (s netifLinkState) unsettled() bool {
	return s.adminState == "" || s.adminState == "pending" || (s.adminState == "initialized" && s.networkFile == "")
}

func parseLinkState(content string) netifLinkState {
	var st netifLinkState
	for line := range strings.Lines(content) {
		line = strings.TrimSpace(line)
		if val, ok := strings.CutPrefix(line, "NETWORK_FILE="); ok {
			st.networkFile = strings.Trim(strings.TrimSpace(val), `"'`)
		} else if val, ok := strings.CutPrefix(line, "ADMIN_STATE="); ok {
			st.adminState = strings.Trim(strings.TrimSpace(val), `"'`)
		}
	}
	return st
}

type unsettledLinkError struct{ name string }

func (e unsettledLinkError) Error() string {
	return fmt.Sprintf("systemd-networkd has not finished with %s yet. Try again in a few seconds; if this stays, look at networkctl list on the console.", e.name)
}

// LinksByNetworkFile maps each NETWORK_FILE path in systemd-networkd's runtime
// link state to the sorted link names following it. Unlike InspectForeignUnits,
// it counts lo, refuses unreadable state or failed link listings, keeps unnamed
// indices as "link <n>", and refuses links that networkd has not settled yet.
func LinksByNetworkFile(fsRoot string) (map[string][]string, error) {
	netifDir := filepath.Join(fsRoot, NetworkdNetifDir)
	entries, err := os.ReadDir(netifDir)
	if err != nil {
		return nil, fmt.Errorf("read networkd link state: %w", err)
	}
	states := make(map[int]netifLinkState, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		idx, err := strconv.Atoi(e.Name())
		if err != nil || idx <= 0 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(netifDir, e.Name()))
		if errors.Is(err, os.ErrNotExist) {
			// Vanished between listing and reading; refused below only if the
			// link is still present in the subsequent link listing.
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read networkd state for link %d: %w", idx, err)
		}
		states[idx] = parseLinkState(string(raw))
	}

	byIndex, err := strictLinkNamesByIndex(fsRoot)
	if err != nil {
		return nil, err
	}

	linkIndices := make([]int, 0, len(byIndex))
	for idx := range byIndex {
		linkIndices = append(linkIndices, idx)
	}
	sort.Ints(linkIndices)
	for _, idx := range linkIndices {
		linkName := byIndex[idx]
		st, ok := states[idx]
		if !ok || st.unsettled() {
			return nil, unsettledLinkError{name: linkName}
		}
	}

	stateIndices := make([]int, 0, len(states))
	for idx := range states {
		stateIndices = append(stateIndices, idx)
	}
	sort.Ints(stateIndices)

	out := map[string][]string{}
	for _, idx := range stateIndices {
		st := states[idx]
		linkName := byIndex[idx]
		if linkName == "" {
			linkName = fmt.Sprintf("link %d", idx)
		}
		if st.unsettled() {
			return nil, unsettledLinkError{name: linkName}
		}
		if st.networkFile != "" {
			out[st.networkFile] = append(out[st.networkFile], linkName)
		}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out, nil
}

func strictLinkNamesByIndex(fsRoot string) (map[int]string, error) {
	if fsRoot == "" {
		links, err := netlink.Links()
		if err != nil {
			return nil, fmt.Errorf("list links: %w", err)
		}
		out := make(map[int]string, len(links))
		for _, l := range links {
			name := l.Name
			if name == "" {
				name = fmt.Sprintf("link %d", l.Index)
			}
			out[l.Index] = name
		}
		return out, nil
	}
	sysNet := filepath.Join(fsRoot, "sys/class/net")
	entries, err := os.ReadDir(sysNet)
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	out := make(map[int]string, len(entries))
	for _, e := range entries {
		name := e.Name()
		full := filepath.Join(sysNet, name)
		info, err := os.Stat(full)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("stat link %s: %w", name, err)
		}
		if !info.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(full, "ifindex"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read ifindex for %s: %w", name, err)
		}
		idx, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || idx <= 0 {
			return nil, fmt.Errorf("invalid ifindex for %s", name)
		}
		out[idx] = name
	}
	return out, nil
}

// NetdevDevice reads Name= and Kind= from the [NetDev] section of path,
// following symlinks. A dangling symlink returns empty strings with a nil
// error. Files with trailing backslashes or repeated Name=/Kind= in [NetDev]
// return ErrNetdevUncheckable. File contents are never included in errors.
func NetdevDevice(path string) (name, kind string, err error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		if linfo, lerr := os.Lstat(path); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			return "", "", nil
		}
		return "", "", err
	}
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() || info.Size() > maxNetdevBytes {
		return "", "", ErrNetdevUncheckable
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		if linfo, lerr := os.Lstat(path); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			return "", "", nil
		}
		return "", "", err
	}
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", "", err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxNetdevBytes {
		return "", "", ErrNetdevUncheckable
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxNetdevBytes+1))
	if err != nil {
		return "", "", err
	}
	if len(raw) > maxNetdevBytes {
		return "", "", ErrNetdevUncheckable
	}
	return parseNetdev(string(raw))
}

func parseNetdev(content string) (name, kind string, err error) {
	content = strings.TrimPrefix(content, "\xef\xbb\xbf")
	// networkd ends a line at a lone carriage return or a NUL too.
	if strings.ContainsAny(strings.ReplaceAll(content, "\r\n", "\n"), "\r\x00") {
		return "", "", ErrNetdevUncheckable
	}
	var section string
	var seenName, seenKind bool
	for rawLine := range strings.Lines(content) {
		line := strings.TrimRight(rawLine, "\r\n")
		if strings.HasSuffix(line, "\\") {
			return "", "", ErrNetdevUncheckable
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = trimmed[1 : len(trimmed)-1]
			continue
		}
		if section != "NetDev" {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Name":
			if seenName {
				return "", "", ErrNetdevUncheckable
			}
			seenName = true
			name = strings.TrimSpace(v)
		case "Kind":
			if seenKind {
				return "", "", ErrNetdevUncheckable
			}
			seenKind = true
			kind = strings.TrimSpace(v)
		}
	}
	return name, kind, nil
}

// DeviceState reports whether a link named name exists in the kernel and
// whether anything uses it: an address other than IPv6 link-local (fe80::/10),
// membership in a bridge or bond, or another link with it as parent or master.
func DeviceState(name string) (exists, inUse bool, err error) {
	links, err := netlink.Links()
	if err != nil {
		return false, false, fmt.Errorf("list links: %w", err)
	}
	return deviceStateWith(name, links, func() ([]netlink.Addr, error) {
		return netlink.Addrs(unix.AF_UNSPEC)
	})
}

func deviceStateWith(name string, links []netlink.Link, readAddrs func() ([]netlink.Addr, error)) (exists, inUse bool, err error) {
	var target netlink.Link
	for _, l := range links {
		if l.Name == name {
			target = l
			exists = true
			break
		}
	}
	if !exists {
		return false, false, nil
	}
	if target.MasterIndex != 0 {
		return true, true, nil
	}
	for _, l := range links {
		if l.Index != target.Index && (l.ParentIndex == target.Index || l.MasterIndex == target.Index) {
			return true, true, nil
		}
	}
	addrs, err := readAddrs()
	if err != nil {
		return true, false, fmt.Errorf("list addresses: %w", err)
	}
	for _, a := range addrs {
		if a.LinkIndex == target.Index && a.IPNet != nil && !isIPv6LinkLocal(a.IPNet.IP) {
			return true, true, nil
		}
	}
	return true, false, nil
}

func isIPv6LinkLocal(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	ip16 := ip.To16()
	return ip16 != nil && ip16[0] == 0xfe && ip16[1]&0xc0 == 0x80
}

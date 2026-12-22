package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"ostiole/internal/engine"
	"ostiole/internal/install"
	"ostiole/internal/network"
)

// ErrUnitNotFound means the named file is not a foreign systemd-networkd unit
// in /etc/systemd/network.
var ErrUnitNotFound = errors.New("not a foreign systemd-networkd file in /etc/systemd/network")

// ErrUnitHeld means a foreign systemd-networkd unit cannot be removed right now.
var ErrUnitHeld = errors.New("networkd unit cannot be removed")

type unitNotFoundError struct{ name string }

func (e unitNotFoundError) Error() string {
	return fmt.Sprintf("%s is not a foreign systemd-networkd file in %s", e.name, install.NetworkdUnitDir)
}

func (e unitNotFoundError) Is(target error) bool { return target == ErrUnitNotFound }

type unitHeldError struct{ msg string }

func (e unitHeldError) Error() string        { return e.msg }
func (e unitHeldError) Is(target error) bool { return target == ErrUnitHeld }

func held(format string, args ...any) error {
	return unitHeldError{msg: fmt.Sprintf(format, args...)}
}

// Idler runs fn while no apply is in flight, pending or unfinished.
type Idler interface {
	WhileIdle(fn func() error) (engine.Idle, error)
}

// RemoveForeignUnit moves a foreign systemd-networkd unit out of
// /etc/systemd/network into <configDir>/networkd-removed after checking that
// removing it is safe.
func RemoveForeignUnit(ctx context.Context, d Deps, eng Idler, requested string) (string, error) {
	if !d.Root {
		return "", ErrNotRoot
	}
	if d.Backend == "none" {
		return "", unitNotFoundError{name: requested}
	}

	var output string
	idle, err := eng.WhileIdle(func() error {
		stCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		// Read Owned under the engine lock without calling Status (whose
		// TableLoaded takes the engine lock and would deadlock).
		ns := networkState(stCtx, d)
		if !ns.Owned {
			return held("%s", notOwnedReason(ns))
		}

		etcDir := filepath.Join(d.FSRoot, install.NetworkdUnitDir)
		catchAllPath := filepath.Join(etcDir, network.NetworkdCatchAll)
		catchAllInfo, err := os.Stat(catchAllPath)
		if errors.Is(err, os.ErrNotExist) || (err == nil && (!catchAllInfo.Mode().IsRegular() || catchAllInfo.Size() == 0)) {
			return held("Apply the configuration first, then remove it.")
		}
		if err != nil {
			return held("cannot check %s: %v", network.NetworkdCatchAll, err)
		}

		linksByFile, err := network.LinksByNetworkFile(d.FSRoot)
		if err != nil {
			return held("%s", err.Error())
		}

		units, err := network.InspectForeignUnits(d.FSRoot)
		if err != nil {
			return err
		}
		wantPath := install.NetworkdUnitDir + "/" + requested
		var unit network.ForeignUnit
		found := false
		for _, u := range units {
			if u.Name == requested && u.Path == wantPath {
				unit = u
				found = true
				break
			}
		}
		if !found {
			return unitNotFoundError{name: requested}
		}
		// The name from the directory listing, never the caller's, builds the paths.
		name := unit.Name

		unitDiskPath := filepath.Join(etcDir, name)
		if _, err := os.Lstat(unitDiskPath); errors.Is(err, os.ErrNotExist) {
			return unitNotFoundError{name: name}
		} else if err != nil {
			return err
		}

		var devName string
		var devExists bool
		switch unit.Kind {
		case "network":
			if err := checkNetworkUnit(d, etcDir, unit, linksByFile); err != nil {
				return err
			}
		case "netdev":
			var err error
			devName, devExists, err = checkNetdevUnit(d, etcDir, unitDiskPath, name, linksByFile)
			if err != nil {
				return err
			}
		default:
			return unitNotFoundError{name: name}
		}

		removedDir := filepath.Join(d.Dir, install.NetworkdRemovedDir)
		backupDir := filepath.Join(d.Dir, install.NetworkdBackupDir)
		cameBack := existsLstat(filepath.Join(removedDir, name)) || existsLstat(filepath.Join(backupDir, name))

		if err := install.RemoveForeignNetworkd(etcDir, removedDir, name); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return unitNotFoundError{name: name}
			}
			return err
		}

		sentences := []string{fmt.Sprintf("Moved %s to %s.", name, removedDir)}
		if unit.Kind == "netdev" && devName != "" {
			if devExists {
				sentences = append(sentences, fmt.Sprintf("%s stays until the next restart.", devName))
			} else {
				sentences = append(sentences, fmt.Sprintf("There is no %s now. If a .link file renamed it, that device is not made again after a restart.", devName))
			}
		}
		if unit.Kind == "network" && unit.Precedes {
			sentences = append(sentences, "networkd forgets it at its next reload or restart.")
		}
		if cameBack {
			sentences = append(sentences, "It was moved away before and came back, so something on this machine may write it, such as a provider's network helper. Turn that off to keep it away.")
		}
		output = strings.Join(sentences, " ")
		return nil
	})
	switch idle {
	case engine.IdlePending:
		return "", engine.ErrPending
	case engine.IdleUnfinished:
		return "", held("an unfinished apply is being undone; try again in a few seconds")
	}
	if err != nil {
		return "", err
	}
	return output, nil
}

func notOwnedReason(ns NetworkState) string {
	switch {
	case ns.Reverting:
		return "a network handover revert is running; wait for it to finish"
	case ns.Switching:
		return "a network handover is running; wait for it to finish"
	case ns.Stalled():
		return "systemd-networkd is stopped while a revert timer is armed; it reverts by itself"
	case ns.Pending:
		return "a network handover is waiting to be confirmed; settle it first"
	case ns.Networkd != "active":
		return "systemd-networkd is not running"
	default:
		return "Ostiole does not own networking on this router"
	}
}

func checkNetworkUnit(d Deps, etcDir string, u network.ForeignUnit, linksByFile map[string][]string) error {
	var using []string
	for path, links := range linksByFile {
		if filepath.Base(path) == u.Name {
			using = append(using, links...)
		}
	}
	if len(using) > 0 {
		slices.Sort(using)
		using = slices.Compact(using)
		joined := strings.Join(using, ", ")
		if u.Precedes {
			if len(using) == 1 {
				return held("%s follows %s, so removing it can change its addresses. On the console, move the file away and run networkctl reload.", joined, u.Name)
			}
			return held("%s follow %s, so removing it can change their addresses. On the console, move the file away and run networkctl reload.", joined, u.Name)
		}
		if len(using) == 1 {
			return held("%s still follows %s, although Ostiole blocks it. On the console, run networkctl reload, or restart systemd-networkd if that does not help. Then remove it.", joined, u.Name)
		}
		return held("%s still follow %s, although Ostiole blocks it. On the console, run networkctl reload, or restart systemd-networkd if that does not help. Then remove it.", joined, u.Name)
	}
	if u.Precedes {
		left, err := configuredLinkLeftAlone(d, etcDir, u.Name, linksByFile)
		if err != nil {
			return held("cannot check the configured links: %v", err)
		}
		if left != "" {
			return held("%s is in the configuration, but systemd-networkd does not manage it, so removing %s can change its addresses. On the console, move the file away and run networkctl reload.", left, u.Name)
		}
		lower, err := lowerSameNamedFile(d.FSRoot, u.Name)
		if err != nil {
			return held("cannot check lower search directories for %s: %v", u.Name, err)
		}
		if lower != "" {
			return held("%s has the same name and would take its place.", lower)
		}
	}
	return nil
}

// configuredLinkLeftAlone names a configured link that is there and follows no
// file at all, though its own sorts after unit. networkd writes no
// NETWORK_FILE= for a link that an Unmanaged=yes file matches, so an early file
// can hold such a link without being named.
func configuredLinkLeftAlone(d Deps, etcDir, unit string, linksByFile map[string][]string) (string, error) {
	followed := map[string]bool{}
	for _, links := range linksByFile {
		for _, l := range links {
			followed[l] = true
		}
	}
	entries, err := os.ReadDir(etcDir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		link, ok := strings.CutPrefix(e.Name(), network.NetworkdPrefix)
		if !ok {
			continue
		}
		link, ok = strings.CutSuffix(link, ".network")
		if !ok || e.Name() < unit || followed[link] {
			continue
		}
		exists, _, err := d.deviceState(link)
		if err != nil {
			return "", err
		}
		if exists {
			return link, nil
		}
	}
	return "", nil
}

func (d Deps) deviceState(name string) (exists, inUse bool, err error) {
	if d.DeviceState != nil {
		return d.DeviceState(name)
	}
	return network.DeviceState(name)
}

func checkNetdevUnit(d Deps, etcDir, unitDiskPath, name string, linksByFile map[string][]string) (devName string, devExists bool, err error) {
	lower, err := lowerSameNamedFile(d.FSRoot, name)
	if err != nil {
		return "", false, held("cannot check lower search directories for %s: %v", name, err)
	}
	if lower != "" {
		return "", false, held("%s has the same name and would take its place.", lower)
	}

	for _, dir := range network.NetworkdSearchDirs {
		dropIn := filepath.Join(d.FSRoot, dir, name+".d")
		info, statErr := os.Stat(dropIn)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			return "", false, held("cannot check drop-in files for %s: %v", name, statErr)
		}
		if info.IsDir() {
			return "", false, held("It has drop-in files. Remove it by hand on the console.")
		}
	}

	dn, dk, err := network.NetdevDevice(unitDiskPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, unitNotFoundError{name: name}
	}
	if err != nil {
		return "", false, held("%s cannot be checked. Remove it by hand on the console.", name)
	}
	switch dk {
	case "veth", "vxcan", "l2tp", "fou":
		return "", false, held("A %s file does not make just the device it names. Remove it by hand on the console.", dk)
	}
	if strings.ContainsAny(dn, "/\\") {
		return "", false, held("%s cannot be checked. Remove it by hand on the console.", name)
	}
	if dn == "" {
		return "", false, nil
	}

	// A duplicate of an Ostiole-managed .netdev is safe to remove without
	// affecting the device at the next restart.
	ostioleNetdev := filepath.Join(etcDir, network.NetworkdPrefix+dn+".netdev")
	dupInfo, dupErr := os.Stat(ostioleNetdev)
	if dupErr == nil && dupInfo.Mode().IsRegular() && dupInfo.Size() > 0 {
		return "", false, nil
	}
	if dupErr != nil && !errors.Is(dupErr, os.ErrNotExist) {
		return "", false, held("cannot check %s: %v", filepath.Base(ostioleNetdev), dupErr)
	}

	ostioleNet := filepath.Join(etcDir, network.NetworkdPrefix+dn+".network")
	if info, statErr := os.Stat(ostioleNet); statErr == nil && !info.IsDir() {
		return "", false, held("%s is in the configuration and this file makes it. Take %s out of the configuration first.", dn, dn)
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return "", false, held("cannot check %s: %v", filepath.Base(ostioleNet), statErr)
	}

	if foreignNet := foreignNetworkForLink(linksByFile, dn); foreignNet != "" {
		return "", false, held("%s follows %s. On the console, move that file away and run networkctl reload first.", dn, foreignNet)
	}

	exists, inUse, err := d.deviceState(dn)
	if err != nil {
		return "", false, held("cannot check device %s: %v", dn, err)
	}
	if exists && inUse {
		return "", false, held("Something uses %s. Take its addresses and the links on it away first, on the console.", dn)
	}
	return dn, exists, nil
}

// lowerSameNamedFile searches the directories below /etc/systemd/network in
// priority order for name. Directories are skipped. The search stops at the
// first non-directory match: a /dev/null symlink or an empty regular file is a
// mask and blocks lower directories without refusing.
func lowerSameNamedFile(fsRoot, name string) (string, error) {
	for _, dir := range network.NetworkdSearchDirs[1:] {
		realPath := filepath.Join(fsRoot, dir, name)
		info, err := os.Lstat(realPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if info.IsDir() {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(realPath)
			if rerr == nil && target == "/dev/null" {
				return "", nil
			}
			if sinfo, serr := os.Stat(realPath); serr == nil && sinfo.Mode().IsRegular() && sinfo.Size() == 0 {
				return "", nil
			}
			return filepath.Join(dir, name), nil
		}
		if info.Mode().IsRegular() && info.Size() == 0 {
			return "", nil
		}
		return filepath.Join(dir, name), nil
	}
	return "", nil
}

func foreignNetworkForLink(linksByFile map[string][]string, devName string) string {
	paths := make([]string, 0, len(linksByFile))
	for p := range linksByFile {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if !slices.Contains(linksByFile[p], devName) {
			continue
		}
		if network.IsOwnedUnit(filepath.Base(p)) {
			continue
		}
		cleaned := filepath.Clean(p)
		if filepath.Dir(cleaned) == install.NetworkdUnitDir {
			return filepath.Base(cleaned)
		}
		return p
	}
	return ""
}

func existsLstat(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

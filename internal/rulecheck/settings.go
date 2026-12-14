package rulecheck

import (
	"slices"

	"ostiole/internal/model"
)

// settingsHits are the management settings that changed for the worse, by
// direction. They are written here and not taken from model.AdminChanges, which
// answers who may change a setting and also fires on a new certificate, on SSH
// passwords turned on and on anti-lockout getting wider, which lock nobody out.
//
// Raised: the web or SSH port changed; SSH passwords went from on to off; a
// zone's anti-lockout went from on to off, a deleted zone included; its sources
// got narrower; an interface joined the private-blocked list. Not raised: a
// certificate, SSH passwords on, anti-lockout on, a source added, the source
// list emptied, a source respelled. An interface leaving an anti-lockout zone
// is the management interface changing, which is not checked.
//
// Nothing saved has nothing to lose, so it raises none.
func settingsHits(saved, draft *model.Config) []hit {
	if len(saved.Zones) == 0 && len(saved.Interfaces) == 0 && len(saved.Rules) == 0 {
		return nil
	}
	var out []hit
	add := func(kind, id, zone, text string) { out = append(out, hit{kind, id, zone, CodeMayLockOut, text}) }
	was, now := saved.System.Management, draft.System.Management
	if text := portChange(was.WebPort, now.WebPort, model.DefaultWebPort, textWebPort, textWebPortZero); text != "" {
		add(KindManagement, "webPort", "", text)
	}
	if text := portChange(was.SSHPort, now.SSHPort, model.DefaultSSHPort, textSSHPort, textSSHPortZero); text != "" {
		add(KindManagement, "sshPort", "", text)
	}
	if was.SSHPasswords && !now.SSHPasswords {
		add(KindManagement, "sshPasswords", "", textSSHPasswords)
	}
	for _, z := range saved.Zones {
		if !z.AntiLockout.Enabled {
			continue
		}
		dz, ok := draft.Zone(z.Name)
		switch {
		case !ok || !dz.AntiLockout.Enabled:
			add(KindZone, z.Name, z.Name, textAntiLockoutOff(z.Name))
		case narrower(z.AntiLockout.Sources, dz.AntiLockout.Sources):
			add(KindZone, z.Name, z.Name, textAntiLockoutNarrower(z.Name))
		}
	}
	blocked := saved.AntiLockoutPrivateBlocked()
	for _, name := range draft.AntiLockoutPrivateBlocked() {
		if slices.Contains(blocked, name) {
			continue
		}
		zone := ""
		if in, ok := draft.Interface(name); ok {
			zone = in.Zone
		}
		add(KindInterface, name, zone, textPrivateBlocked(name))
	}
	return out
}

// portChange is the sentence for a management port that changed, or "" when it
// did not. A port of 0 is the default one, which anti-lockout leaves out, so
// going to 0 is raised in its own words and going from 0 to the default moves
// nothing and takes a port into anti-lockout.
func portChange(was, now, def uint16, changed, zero string) string {
	switch {
	case was == now, was == 0 && now == def:
		return ""
	case now == 0:
		return zero
	}
	return changed
}

// narrower reports whether a list of anti-lockout sources lets in less than
// before: it was empty, which is any, and is not now, or a source that was
// listed is gone while the list is not empty. Sources compare as canonical
// prefixes, so 192.0.2.5 and 192.0.2.5/32 are one, and an entry that does not
// parse compares as its text. Telling a narrower network from a wider one is
// not worth the code, so a swapped one counts.
func narrower(was, now []string) bool {
	if len(was) == 0 {
		return len(now) != 0
	}
	if len(now) == 0 {
		return false
	}
	have := map[string]bool{}
	for _, s := range now {
		have[canonSource(s)] = true
	}
	return slices.ContainsFunc(was, func(s string) bool { return !have[canonSource(s)] })
}

func canonSource(s string) string {
	if p, err := model.ParseAddress(s); err == nil {
		return p.String()
	}
	return s
}

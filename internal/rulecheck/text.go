package rulecheck

import (
	"fmt"
	"strings"
)

// The sentences of a risk. Each names its item by id or name and nothing
// else a person typed.

const textUPnPOpensWAN = "UPnP is on, so a device inside can open ports on the outside."

func textRuleOpensWAN(id, zone string) string {
	return fmt.Sprintf("Rule %s lets traffic in from the external zone %s.", id, zone)
}

func textRuleAnyToAny(id string) string {
	return fmt.Sprintf("Rule %s matches any source and any destination.", id)
}

func textRuleRouterItself(id string) string {
	return fmt.Sprintf("Rule %s has this router itself as its destination.", id)
}

func textRuleMayLockOut(id, zone string) string {
	return fmt.Sprintf("Rule %s blocks traffic in zone %s and could cut off your access to this router.", id, zone)
}

func textForwardOpensWAN(id, zone string) string {
	return fmt.Sprintf("Port forward %s opens a port on the external zone %s to a device inside.", id, zone)
}

func textForwardMayLockOut(id string) string {
	return fmt.Sprintf("Port forward %s takes this router's own web or SSH port, which could cut off your access.", id)
}

func textMappingOpensWAN(id, zone string) string {
	return fmt.Sprintf("1:1 mapping %s opens every port of an address on the external zone %s to a host inside.", id, zone)
}

func textMappingMayLockOut(id string) string {
	return fmt.Sprintf("1:1 mapping %s takes this router's own outside address, so its web and SSH ports go to a host inside, which could cut off your access.", id)
}

func textLostAccept(id string) string {
	return fmt.Sprintf("Rule %s let you reach this router's web or SSH port, and the draft removes or narrows that.", id)
}

func textLostAcceptKept(id, zone string) string {
	return fmt.Sprintf("Rule %s let you reach this router's web or SSH port, and the draft changes that. Anti-lockout on zone %s still lets everyone in.", id, zone)
}

func textClosesAccept(id string) string {
	return fmt.Sprintf("Rule %s no longer accepts traffic.", id)
}

func textClosesBlock(id string) string {
	return fmt.Sprintf("Rule %s now blocks traffic.", id)
}

func textLostBlock(id, zone string, external bool) string {
	if external {
		return fmt.Sprintf("Rule %s held traffic back in the external zone %s. The draft removes or changes it, so what follows it can let that traffic in.", id, zone)
	}
	return fmt.Sprintf("Rule %s held traffic back in zone %s. The draft removes or changes it, so what follows it can let that traffic in.", id, zone)
}

// A port of 0 is the default port, which anti-lockout leaves out.
const (
	textWebPort      = "The web port changed, which cuts off a browser that still uses the old one."
	textWebPortZero  = "The web port is set to 0, which puts the web UI on its default port and leaves it out of anti-lockout."
	textSSHPort      = "The SSH port changed, which cuts off a client that still uses the old one."
	textSSHPortZero  = "The SSH port is set to 0, which puts SSH on its default port and leaves it out of anti-lockout."
	textSSHPasswords = "SSH passwords are turned off, which cuts off anyone who signs in to SSH with one."
)

func textAntiLockoutOff(zone string) string {
	return fmt.Sprintf("Anti-lockout no longer covers zone %s, so its rules can now cut off your access.", zone)
}

func textAntiLockoutNarrower(zone string) string {
	return fmt.Sprintf("Anti-lockout on zone %s now lets in fewer sources than before.", zone)
}

func textPrivateBlocked(name string) string {
	return fmt.Sprintf("Interface %s now drops private source addresses in a zone with anti-lockout, so management from a private address through it is dropped.", name)
}

func textInterfaceInside(name string) string {
	return fmt.Sprintf("Interface %s is no longer in an external zone, so what is meant for the inside, rules, DNS, DHCP and UPnP, now faces its network.", name)
}

func textAntiLockoutOutside(zone string, web, ssh bool) string {
	ports := "web and SSH ports"
	switch {
	case web && !ssh:
		ports = "web port"
	case ssh && !web:
		ports = "SSH port"
	}
	return fmt.Sprintf("Anti-lockout on the external zone %s now keeps this router's %s open to the internet, or to more of it than before.", zone, ports)
}

func textServiceOutside(id string, names []string) string {
	which := "an interface"
	if len(names) > 1 {
		which = "interfaces"
	}
	return fmt.Sprintf("The %s service now answers on %s in an external zone: %s.", strings.ToUpper(id), which, strings.Join(names, ", "))
}

//go:build windows

package service

import (
	"fmt"
	"os"
	"strings"
)

// EnsureReachable makes sure inbound UDP can arrive at this program.
//
// A service running as LocalSystem cannot show the firewall prompt an
// interactive program gets, so Windows silently discards every inbound packet
// and a peer on the same network just sees a timeout.
//
// Once added, a rule persists across reboots, so the usual case is a single
// check that finds nothing to do. It runs on every start anyway for the two
// cases where the rule is present but useless: the binary has moved, so the
// rule names a path that no longer runs, or the rule was removed by a user or
// a policy refresh. Both otherwise leave the machine silently unreachable
// with no way to recover except reinstalling.
func EnsureReachable(port uint16) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if ruleCovers(exe) {
		return nil
	}
	if err := addFirewallRule(exe); err != nil {
		return fmt.Errorf("adding a Windows Firewall rule for UDP %d: %w", port, err)
	}
	return nil
}

// ruleCovers reports whether link's firewall rule exists and refers to this
// executable.
func ruleCovers(exe string) bool {
	dump, err := runCommand("netsh", "advfirewall", "firewall", "show", "rule",
		"name="+firewallRuleName, "verbose")
	if err != nil {
		return false // no such rule
	}
	return ruleCoversProgram(dump, exe)
}

// ruleCoversProgram reports whether a netsh rule listing refers to exe.
//
// It searches the whole listing rather than parsing the "Program:" field,
// because netsh translates its field labels and this has to work on a Windows
// installed in any language.
func ruleCoversProgram(dump, exe string) bool {
	if exe == "" {
		return false
	}
	return strings.Contains(strings.ToLower(dump), strings.ToLower(exe))
}

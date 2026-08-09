//go:build windows

package service

import (
	"os"
	"path/filepath"
)

// DefaultConfigDir puts a Windows service's configuration somewhere an
// administrator can find, back up and inspect.
//
// A service runs as LocalSystem, whose profile lives at
// C:\Windows\System32\config\systemprofile. Leaving the identity and the list
// of paired devices buried there is both hard to discover and easy to lose to
// a Windows repair. ProgramData is the conventional place for machine-wide
// state and is protected from ordinary users.
func DefaultConfigDir(account string) string {
	if account != "" {
		return "" // a named account uses its own profile
	}
	base := os.Getenv("ProgramData")
	if base == "" {
		return ""
	}
	return filepath.Join(base, "link")
}

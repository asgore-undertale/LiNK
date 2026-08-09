// Package service installs link as a system service, so a machine is
// reachable from boot without anyone logging in and typing a command.
package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Name is the service's identifier with the operating system.
const Name = "link"

// Config describes the service to install.
type Config struct {
	// Exec is the absolute path of the link binary to run.
	Exec string
	// User is the account the service runs as. Empty means the system
	// account, which on Linux is root and on Windows is LocalSystem.
	//
	// Running as a named user matters: a service that runs as root hands
	// out root shells to any paired device.
	User string
	// Allow is the service list passed through to the daemon.
	Allow string
	// Port is the UDP port the daemon listens on.
	Port uint16
	// Advertise is a public address peers should use, for a port that was
	// forwarded by hand.
	Advertise string
	// Config is where the service keeps its identity and paired devices.
	// Empty means the service account's own configuration directory.
	Config string
	// AtBoot starts the service automatically when the machine boots.
	// It is off unless asked for: installing link should not quietly
	// arrange for a machine to start accepting remote shells forever.
	AtBoot bool
}

// State is what the operating system reports about the service.
type State struct {
	Installed bool
	Running   bool
	Enabled   bool // starts at boot
	Detail    string
}

// Manager installs and controls the service on this platform.
type Manager interface {
	// Install writes the service definition. It starts the service at boot
	// only if Config.AtBoot is set.
	Install(cfg Config) error
	// Uninstall stops and removes it.
	Uninstall() error
	// Start and Stop control it now, without changing what happens at boot.
	Start() error
	Stop() error
	// Enable and Disable control whether it starts at boot, without
	// starting or stopping it now.
	Enable() error
	Disable() error
	// State reports what the system thinks.
	State() (State, error)
	// Describe names the mechanism, for messages.
	Describe() string
	// NeedsAdmin reports whether the current process can manage services.
	NeedsAdmin() bool
	// SupportsUser reports whether the service can run as a named account.
	//
	// Only systemd can here. A Windows service running as anything other
	// than LocalSystem needs that account's password stored with the
	// service, which is worse than the problem it solves. Callers must ask
	// rather than assume, or installing on Windows fails outright.
	SupportsUser() bool
	// SystemAccount names the account used when SupportsUser is false, for
	// warning the user what they are getting.
	SystemAccount() string
}

// New returns the manager for this platform.
func New() Manager { return newManager() }

// ExecPath resolves the running binary to an absolute path, which the
// service definition needs.
func ExecPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return exe, nil
	}
	return resolved, nil
}

// runCommand runs a command and returns its combined output on failure,
// which is where service managers put the useful part of an error.
//
// It is a variable so tests can watch what would be run without touching the
// real service manager.
var runCommand = func(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text != "" {
			return text, fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), text)
		}
		return text, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return text, nil
}

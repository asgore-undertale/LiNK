//go:build linux

package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// unitPath is where the system unit lives. It is a variable so tests can
// point it somewhere harmless.
var unitPath = "/etc/systemd/system/" + Name + ".service"

type systemd struct{}

func newManager() Manager { return systemd{} }

func (systemd) Describe() string { return "systemd (" + unitPath + ")" }

// SupportsUser is true: a systemd unit drops privileges with User=.
func (systemd) SupportsUser() bool { return true }

// SystemAccount is what a unit without User= runs as.
func (systemd) SystemAccount() string { return "root" }

// Unit renders the systemd unit for a configuration. It is exported so the
// exact text can be tested, and shown to a user before it is installed.
func Unit(cfg Config) string {
	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=link direct device-to-device access\n")
	b.WriteString("Documentation=https://github.com/cachy/link\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")

	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s service run --allow %s --port %d",
		cfg.Exec, shellQuote(cfg.Allow), cfg.Port)
	if cfg.Config != "" {
		fmt.Fprintf(&b, " --config %s", shellQuote(cfg.Config))
	}
	if cfg.Advertise != "" {
		fmt.Fprintf(&b, " --advertise %s", shellQuote(cfg.Advertise))
	}
	b.WriteString("\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5\n")

	// RuntimeDirectory gives the service /run/link, owned by it, which is
	// where the control socket goes.
	fmt.Fprintf(&b, "RuntimeDirectory=%s\n", Name)
	b.WriteString("RuntimeDirectoryMode=0700\n")

	if cfg.User != "" {
		// Dropping to a named account is the difference between a remote
		// shell being that user's shell and it being a root shell.
		fmt.Fprintf(&b, "User=%s\n", cfg.User)
		if home := userHome(cfg.User); home != "" {
			fmt.Fprintf(&b, "Environment=HOME=%s\n", home)
			fmt.Fprintf(&b, "WorkingDirectory=%s\n", home)
		}
	}
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String()
}

// userHome finds an account's home directory from /etc/passwd, avoiding a
// dependency on cgo's user lookup.
func userHome(name string) string {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) >= 6 && fields[0] == name {
			return fields[5]
		}
	}
	return ""
}

// shellQuote makes a value safe inside a systemd ExecStart line.
func shellQuote(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"'\\$") {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// needsAdmin is indirected for tests, which cannot be root.
var needsAdmin = func() bool { return os.Geteuid() != 0 }

func (systemd) NeedsAdmin() bool { return needsAdmin() }

func (m systemd) Install(cfg Config) error {
	if m.NeedsAdmin() {
		return fmt.Errorf("installing a system service needs root; try: sudo %s service install", cfg.Exec)
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(unitPath, []byte(Unit(cfg)), 0o644); err != nil {
		return err
	}
	if _, err := runCommand("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if cfg.AtBoot {
		if _, err := runCommand("systemctl", "enable", Name); err != nil {
			return err
		}
	}
	return nil
}

// Enable makes the service start at boot.
func (m systemd) Enable() error {
	if m.NeedsAdmin() {
		return fmt.Errorf("changing boot behaviour needs root; try: sudo link service enable")
	}
	_, err := runCommand("systemctl", "enable", Name)
	return err
}

// Disable stops the service starting at boot. It keeps running now.
func (m systemd) Disable() error {
	if m.NeedsAdmin() {
		return fmt.Errorf("changing boot behaviour needs root; try: sudo link service disable")
	}
	_, err := runCommand("systemctl", "disable", Name)
	return err
}

func (m systemd) Uninstall() error {
	if m.NeedsAdmin() {
		return fmt.Errorf("removing a system service needs root; try: sudo link service uninstall")
	}
	_, _ = runCommand("systemctl", "stop", Name)
	_, _ = runCommand("systemctl", "disable", Name)
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	_, _ = runCommand("systemctl", "daemon-reload")
	return nil
}

func (m systemd) Start() error {
	if m.NeedsAdmin() {
		return fmt.Errorf("starting a system service needs root; try: sudo link service start")
	}
	_, err := runCommand("systemctl", "start", Name)
	return err
}

func (m systemd) Stop() error {
	if m.NeedsAdmin() {
		return fmt.Errorf("stopping a system service needs root; try: sudo link service stop")
	}
	_, err := runCommand("systemctl", "stop", Name)
	return err
}

func (systemd) State() (State, error) {
	var s State
	if _, err := os.Stat(unitPath); err == nil {
		s.Installed = true
	}
	// systemctl exits non-zero for inactive or disabled, which is an answer
	// rather than a failure, so the output is what matters.
	active, _ := runCommand("systemctl", "is-active", Name)
	s.Running = active == "active"
	enabled, _ := runCommand("systemctl", "is-enabled", Name)
	s.Enabled = enabled == "enabled"
	s.Detail = strings.TrimSpace(active)
	if s.Detail == "" {
		s.Detail = "unknown"
	}
	return s, nil
}

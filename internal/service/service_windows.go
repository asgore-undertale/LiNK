//go:build windows

package service

import (
	"fmt"
	"strconv"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type windowsSCM struct{}

func newManager() Manager { return windowsSCM{} }

func (windowsSCM) Describe() string { return "Windows Service Control Manager (" + Name + ")" }

// SupportsUser is false: a Windows service can only run as another account
// if that account's password is stored alongside the service, which is a
// worse exposure than the privilege it would drop.
func (windowsSCM) SupportsUser() bool { return false }

// SystemAccount is the account a Windows service runs as.
func (windowsSCM) SystemAccount() string { return "LocalSystem" }

// NeedsAdmin reports whether this process lacks the rights to manage
// services, which on Windows means it is not running elevated.
func (windowsSCM) NeedsAdmin() bool {
	m, err := mgr.Connect()
	if err != nil {
		return true
	}
	m.Disconnect()
	return false
}

// connect opens the service manager with a clear error when not elevated.
func connect() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("cannot manage services: %w\n\n"+
			"Run this from an Administrator PowerShell:\n"+
			"  Start-Process powershell -Verb RunAs", err)
	}
	return m, nil
}

func (windowsSCM) Install(cfg Config) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	if s, err := m.OpenService(Name); err == nil {
		s.Close()
		return fmt.Errorf("the %s service is already installed; remove it first with: link service uninstall", Name)
	}

	startType := uint32(mgr.StartManual)
	if cfg.AtBoot {
		startType = mgr.StartAutomatic
	}
	config := mgr.Config{
		DisplayName:  "link device-to-device access",
		Description:  "Accepts connections from devices paired with link.",
		StartType:    startType,
		ErrorControl: mgr.ErrorNormal,
	}
	// An account other than LocalSystem needs its password, which is worse
	// than the alternative, so a named user is not offered here.
	if cfg.User != "" {
		return fmt.Errorf("a named account is not supported for the Windows service; " +
			"it runs as LocalSystem")
	}

	args := []string{"service", "run", "--allow", cfg.Allow, "--port", strconv.Itoa(int(cfg.Port))}
	if cfg.Config != "" {
		args = append(args, "--config", cfg.Config)
	}
	if cfg.Advertise != "" {
		args = append(args, "--advertise", cfg.Advertise)
	}
	s, err := m.CreateService(Name, cfg.Exec, config, args...)
	if err != nil {
		return err
	}
	defer s.Close()

	// A service running as LocalSystem cannot show the firewall prompt that
	// an interactive program gets, so without this rule Windows silently
	// drops every inbound packet and devices on the same network simply
	// fail to connect. Installing already requires Administrator, which is
	// exactly what adding the rule needs.
	if err := addFirewallRule(cfg.Exec); err != nil {
		// The service is still usable for outgoing connections, so this is
		// reported rather than fatal.
		fmt.Printf("warning: could not add a Windows Firewall rule: %v\n", err)
		fmt.Println("Devices may fail to reach this machine until you allow link through the firewall.")
	}

	// Restart automatically if the service ever fails.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, uint32((24 * time.Hour).Seconds())); err != nil {
		// Recovery is a nicety; a service without it is still usable.
		_ = err
	}
	return nil
}

func (windowsSCM) Uninstall() error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(Name)
	if err != nil {
		return fmt.Errorf("the %s service is not installed", Name)
	}
	defer s.Close()

	if status, err := s.Query(); err == nil && status.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err == nil {
			waitFor(s, svc.Stopped, 20*time.Second)
		}
	}
	removeFirewallRule()
	return s.Delete()
}

// firewallRuleName identifies the rules link creates.
const firewallRuleName = "link (device-to-device access)"

// addFirewallRule allows inbound UDP to the link binary on every profile.
func addFirewallRule(exe string) error {
	removeFirewallRule()
	_, err := runCommand("netsh", "advfirewall", "firewall", "add", "rule",
		"name="+firewallRuleName,
		"dir=in",
		"action=allow",
		"program="+exe,
		"protocol=udp",
		"profile=any",
		"enable=yes",
	)
	return err
}

// removeFirewallRule deletes any rule link previously added.
func removeFirewallRule() {
	_, _ = runCommand("netsh", "advfirewall", "firewall", "delete", "rule", "name="+firewallRuleName)
}

// setStartType changes only whether the service starts at boot.
func setStartType(startType uint32) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(Name)
	if err != nil {
		return fmt.Errorf("the %s service is not installed; run: link service install", Name)
	}
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return err
	}
	cfg.StartType = startType
	return s.UpdateConfig(cfg)
}

// Enable makes the service start at boot.
func (windowsSCM) Enable() error { return setStartType(mgr.StartAutomatic) }

// Disable stops it starting at boot; it keeps running now.
func (windowsSCM) Disable() error { return setStartType(mgr.StartManual) }

func (windowsSCM) Start() error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(Name)
	if err != nil {
		return fmt.Errorf("the %s service is not installed; run: link service install", Name)
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return err
	}
	waitFor(s, svc.Running, 20*time.Second)
	return nil
}

func (windowsSCM) Stop() error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(Name)
	if err != nil {
		return fmt.Errorf("the %s service is not installed", Name)
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil {
		return err
	}
	waitFor(s, svc.Stopped, 20*time.Second)
	return nil
}

func (windowsSCM) State() (State, error) {
	var st State
	m, err := mgr.Connect()
	if err != nil {
		// Querying without elevation is not possible; say so rather than
		// claiming the service is absent.
		return st, fmt.Errorf("cannot query services without Administrator rights")
	}
	defer m.Disconnect()

	s, err := m.OpenService(Name)
	if err != nil {
		st.Detail = "not installed"
		return st, nil
	}
	defer s.Close()
	st.Installed = true

	if cfg, err := s.Config(); err == nil {
		st.Enabled = cfg.StartType == mgr.StartAutomatic
	}
	status, err := s.Query()
	if err != nil {
		st.Detail = "unknown"
		return st, nil
	}
	st.Running = status.State == svc.Running
	st.Detail = stateName(status.State)
	return st, nil
}

func stateName(s svc.State) string {
	switch s {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continuing"
	case svc.PausePending:
		return "pausing"
	case svc.Paused:
		return "paused"
	}
	return "unknown"
}

// waitFor polls until the service reaches a state or the timeout passes.
func waitFor(s *mgr.Service, want svc.State, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := s.Query()
		if err != nil || status.State == want {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// IsWindowsService reports whether this process was started by the service
// control manager rather than from a command line.
func IsWindowsService() bool {
	isSvc, err := svc.IsWindowsService()
	return err == nil && isSvc
}

// RunAsService hands control to the service control manager, calling body to
// do the work. body must return when its context is cancelled.
func RunAsService(body func(stop <-chan struct{}) error) error {
	return svc.Run(Name, &handler{body: body})
}

type handler struct {
	body func(stop <-chan struct{}) error
}

func (h *handler) Execute(args []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- h.body(stop) }()

	s <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				s <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				close(stop)
				<-done
				return false, 0
			}
		case err := <-done:
			s <- svc.Status{State: svc.StopPending}
			if err != nil {
				return false, 1
			}
			return false, 0
		}
	}
}

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/user"
	"strings"

	"github.com/cachy/link/internal/app"
	"github.com/cachy/link/internal/control"
	"github.com/cachy/link/internal/service"
)

func runService(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: link service <install|uninstall|start|stop|enable|disable|status|run>")
	}
	switch args[0] {
	case "install":
		return serviceInstall(args[1:])
	case "uninstall", "remove":
		return serviceUninstall()
	case "start":
		return serviceStart()
	case "stop":
		return serviceStop()
	case "enable":
		return serviceEnable()
	case "disable":
		return serviceDisable()
	case "status":
		return runStatus(ctx, nil)
	case "run":
		return serviceRun(ctx, args[1:])
	default:
		return fmt.Errorf("unknown service command %q; try install, uninstall, start, stop, enable, disable, status or run", args[0])
	}
}

// serviceInstall registers link with the operating system so it starts at
// boot.
func serviceInstall(args []string) error {
	fs := flag.NewFlagSet("service install", flag.ContinueOnError)
	allow := fs.String("allow", "shell,files,read,forward,reverse",
		"services to offer: "+strings.Join(app.ServiceNames, ",")+", or all")
	asUser := fs.String("user", "", "run the service as this account (default: the invoking user)")
	asRoot := fs.Bool("as-root", false, "run the service as root, so remote shells are root shells")
	atBoot := fs.Bool("at-boot", false, "also start the service automatically at boot")
	port := fs.Uint("port", app.DefaultPort, "UDP port to listen on (keep it stable so saved addresses last)")
	advertise := fs.String("advertise", "", "public address peers should use, when you have forwarded a port by hand (host[:port])")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := app.ParsePolicy(*allow); err != nil {
		return err
	}

	exe, err := service.ExecPath()
	if err != nil {
		return err
	}
	m := service.New()

	account, err := serviceAccount(m, *asUser, *asRoot)
	if err != nil {
		return err
	}
	cfg := service.Config{
		Exec: exe, Allow: *allow, AtBoot: *atBoot,
		User: account, Port: uint16(*port), Config: service.DefaultConfigDir(account),
		Advertise: *advertise,
	}
	if err := m.Install(cfg); err != nil {
		return err
	}
	fmt.Printf("installed %s\n", m.Describe())
	if cfg.User != "" {
		fmt.Printf("runs as:   %s\n", cfg.User)
	} else {
		fmt.Printf("runs as:   %s\n", m.SystemAccount())
		fmt.Println()
		fmt.Println("WARNING: this service runs with full system privileges, so a remote")
		fmt.Println("shell from any paired device is an administrative shell.")
	}
	fmt.Printf("offers:    %s\n", *allow)
	fmt.Printf("port:      %d\n", cfg.Port)
	if cfg.Config != "" {
		fmt.Printf("config:    %s\n", cfg.Config)
	}
	if cfg.Advertise != "" {
		fmt.Printf("advertise: %s\n", cfg.Advertise)
	}
	fmt.Printf("at boot:   %s\n", yesNo(cfg.AtBoot))
	fmt.Println()
	fmt.Println("Next:")
	fmt.Println("  link service start     start it now")
	fmt.Println("  link pair              get a code to pair another device")
	if !cfg.AtBoot {
		fmt.Println("  link service enable    also start it automatically at boot")
	}
	return nil
}

// serviceEnable turns on automatic start at boot.
func serviceEnable() error {
	m := service.New()
	if err := m.Enable(); err != nil {
		return err
	}
	fmt.Println("the link service will now start at boot")
	fmt.Println("(this does not start it now; use: link service start)")
	return nil
}

// serviceDisable turns it off again, leaving a running service alone.
func serviceDisable() error {
	m := service.New()
	if err := m.Disable(); err != nil {
		return err
	}
	fmt.Println("the link service will no longer start at boot")
	fmt.Println("(it keeps running now; use: link service stop)")
	return nil
}

// serviceAccount decides which account the service should run as.
//
// Asking the platform rather than assuming matters: Windows services cannot
// run as a named account without storing its password, so defaulting to the
// invoking user there made "link service install" fail every time.
func serviceAccount(m service.Manager, requested string, asSystem bool) (string, error) {
	if !m.SupportsUser() {
		if requested != "" {
			return "", fmt.Errorf("--user is not supported on this platform: the service runs as %s",
				m.SystemAccount())
		}
		return "", nil
	}
	if asSystem {
		return "", nil
	}
	if requested != "" {
		return requested, nil
	}
	return invokingUser(), nil
}

// invokingUser is the account that ran this command, including when it was
// run through sudo, so the service does not silently end up as root.
func invokingUser() string {
	if name := os.Getenv("SUDO_USER"); name != "" && name != "root" {
		return name
	}
	if u, err := user.Current(); err == nil && u.Username != "root" {
		return u.Username
	}
	return ""
}

// defaultServiceDir picks where received files land.
func defaultServiceDir(username string) string {
	if username != "" {
		if u, err := user.Lookup(username); err == nil && u.HomeDir != "" {
			return u.HomeDir
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		return home
	}
	return "."
}

func serviceUninstall() error {
	m := service.New()
	if err := m.Uninstall(); err != nil {
		return err
	}
	fmt.Println("removed the link service")
	return nil
}

func serviceStart() error {
	m := service.New()
	if err := m.Start(); err != nil {
		return err
	}
	fmt.Println("started")
	return nil
}

func serviceStop() error {
	m := service.New()
	if err := m.Stop(); err != nil {
		return err
	}
	fmt.Println("stopped")
	return nil
}

// serviceRun is the daemon itself. The operating system calls this; a user
// can too, to watch it in the foreground.
func serviceRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("service run", flag.ContinueOnError)
	allow := fs.String("allow", "shell,files,read,forward,reverse", "services to offer")
	port := fs.Uint("port", app.DefaultPort, "UDP port to listen on")
	advertise := fs.String("advertise", "", "public address peers should use (host[:port])")
	config := fs.String("config", "", "directory holding this device's identity and paired devices")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *config != "" {
		// The daemon reads this on startup; setting it here keeps the
		// service definition as the single place the location is stated.
		if err := os.Setenv("LINK_CONFIG_DIR", *config); err != nil {
			return err
		}
	}
	policy, err := app.ParsePolicy(*allow)
	if err != nil {
		return err
	}
	return runDaemon(ctx, policy, uint16(*port), *advertise)
}

// --- pair and status --------------------------------------------------------

// runPair asks the running service for a pairing code.
func runPair(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	reply := fs.String("reply", "", "send a peer's reply code to the service, for hole punching")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client, err := control.Dial()
	if err != nil {
		return err
	}

	if *reply != "" {
		resp, err := client.Do(ctx, control.Request{Op: control.OpReply, Arg: *reply})
		if err != nil {
			return err
		}
		if err := resp.Err(); err != nil {
			return err
		}
		fmt.Println(resp.Message)
		return nil
	}

	resp, err := client.Do(ctx, control.Request{Op: control.OpPair})
	if err != nil {
		return err
	}
	if err := resp.Err(); err != nil {
		return err
	}

	code, err := parseCodeForDisplay(resp.Code)
	if err != nil {
		return err
	}
	ui := newCLIUI(false)
	ui.ShowCode(app.CodeDisplay{
		Title:   "On the other device run:",
		Code:    code,
		Command: resp.Command,
	})
	fmt.Fprintf(os.Stderr, "This code stops working at %s.\n", resp.Expires.Format("15:04:05"))
	fmt.Fprintln(os.Stderr, "If that device cannot reach this one, it will print a reply code;")
	fmt.Fprintln(os.Stderr, "bring it back here with:  link pair --reply <code>")
	return nil
}

// runStatus reports what the service is doing.
func runStatus(ctx context.Context, args []string) error {
	m := service.New()
	state, stateErr := m.State()

	client, err := control.Dial()
	if err != nil {
		fmt.Printf("service:   not running\n")
		fmt.Printf("mechanism: %s\n", m.Describe())
		if stateErr == nil {
			fmt.Printf("installed: %s\n", yesNo(state.Installed))
			if state.Installed {
				fmt.Printf("at boot:   %s\n", yesNo(state.Enabled))
			}
		}
		fmt.Printf("log:       %s\n", LogPath())
		fmt.Println()
		if !state.Installed {
			fmt.Println("Install it with:  link service install")
		} else {
			fmt.Println("Start it with:    link service start")
		}
		fmt.Println("Or run one session in this terminal:  link host")
		return nil
	}

	resp, err := client.Do(ctx, control.Request{Op: control.OpStatus})
	if err != nil {
		return err
	}
	if err := resp.Err(); err != nil {
		return err
	}
	s := resp.Status
	if s == nil {
		return fmt.Errorf("service returned no status")
	}

	if s.Starting {
		fmt.Printf("service:   starting (%s)\n", s.Uptime)
	} else {
		fmt.Printf("service:   running (%s)\n", s.Uptime)
	}
	fmt.Printf("device:    %s  %s\n", s.Device, s.Fingerprint)
	fmt.Printf("listening: %s\n", s.Addrs)
	fmt.Printf("offering:  %s\n", strings.Join(s.Offering, ", "))
	if stateErr == nil && state.Installed {
		fmt.Printf("at boot:   %s\n", yesNo(state.Enabled))
	}
	if s.Peer != "" {
		fmt.Printf("connected: %s\n", s.Peer)
	} else {
		fmt.Printf("connected: nobody\n")
	}
	if len(s.Paired) > 0 {
		fmt.Printf("paired:    %s\n", strings.Join(s.Paired, ", "))
	} else {
		fmt.Printf("paired:    nothing yet - run \"link pair\"\n")
	}
	if !s.PairingUntil.IsZero() {
		fmt.Printf("pairing:   open until %s\n", s.PairingUntil.Format("15:04:05"))
	}
	fmt.Printf("log:       %s\n", LogPath())
	return nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

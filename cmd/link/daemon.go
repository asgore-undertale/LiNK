package main

import (
	"context"
	"fmt"

	"github.com/cachy/link/internal/app"
	"github.com/cachy/link/internal/control"
	"github.com/cachy/link/internal/pairing"
	"github.com/cachy/link/internal/service"
)

// runDaemon is the service body: it listens for paired devices for as long as
// it is running, and answers the local command line over the control socket.
func runDaemon(ctx context.Context, policy app.Policy, port uint16, advertise string) error {
	// Under the Windows service control manager there is no console, so
	// hand control to it and let it decide when to stop.
	if service.IsWindowsService() {
		return service.RunAsService(func(stop <-chan struct{}) error {
			ctx, cancel := context.WithCancel(ctx)
			go func() {
				<-stop
				cancel()
			}()
			return serveDaemon(ctx, policy, port, advertise)
		})
	}
	return serveDaemon(ctx, policy, port, advertise)
}

func serveDaemon(ctx context.Context, policy app.Policy, port uint16, advertise string) error {
	logOut, closeLog, err := openServiceLog()
	if err != nil {
		return err
	}
	defer closeLog()

	ui := newLogUI(logOut)
	a, err := app.New(ui)
	if err != nil {
		return err
	}
	ui.Logf("link service starting (log: %s)", LogPath())

	// The firewall rule is ensured on every start, not just at install.
	// Upgrading the binary without reinstalling the service used to leave
	// the machine silently unreachable, which is hard to work out from the
	// other end: packets simply vanish.
	if err := service.EnsureReachable(port); err != nil {
		ui.Logf("warning: could not make this machine reachable: %v", err)
	}
	daemon := app.NewDaemon(a, policy, port, advertise)

	// The control socket is what makes an unattended service usable: it is
	// how someone at this keyboard asks for a pairing code.
	ln, token, err := control.Listen()
	if err != nil {
		return err
	}
	defer ln.Close()
	ui.Logf("control socket: %s", control.Address())

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	controlErr := make(chan error, 1)
	go func() { controlErr <- control.Serve(ctx, ln, token, daemon) }()

	runErr := make(chan error, 1)
	go func() { runErr <- daemon.Run(ctx) }()

	select {
	case err := <-runErr:
		cancel()
		return err
	case err := <-controlErr:
		cancel()
		if err != nil {
			return fmt.Errorf("control socket: %w", err)
		}
		return <-runErr
	case <-ctx.Done():
		return nil
	}
}

// parseCodeForDisplay turns the service's code string back into a code so the
// command line can render it as a QR block.
func parseCodeForDisplay(s string) (*pairing.Code, error) {
	code, err := pairing.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("service returned an unreadable code: %w", err)
	}
	return code, nil
}

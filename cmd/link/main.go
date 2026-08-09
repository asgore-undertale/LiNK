// Command link creates a direct encrypted connection between two devices the
// user has physical access to. No third device or server is ever involved:
// the user carries the pairing code between the machines, and the only
// network helper used is each device's own router (UPnP/NAT-PMP).
//
// This file and its siblings are the command-line front-end. All behaviour
// lives in internal/app, which the dashboard drives too, so the two
// front-ends cannot drift apart.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	args := os.Args[1:]
	var err error

	if len(args) == 0 {
		// Bare "link" reports what the service is doing, which is the most
		// useful thing to say when given no instructions.
		args = []string{"status"}
	}
	switch args[0] {
	case "host":
		err = runHost(ctx, args[1:])
	case "connect", "shell":
		err = runConnect(ctx, args[1:])
	case "push":
		err = runPush(ctx, args[1:])
	case "pull":
		err = runPull(ctx, args[1:])
	case "forward":
		err = runForward(ctx, args[1:])
	case "reverse":
		err = runReverse(ctx, args[1:])
	case "peers", "devices":
		err = runPeers(ctx, args[1:])
	case "service":
		err = runService(ctx, args[1:])
	case "pair":
		err = runPair(ctx, args[1:])
	case "status":
		err = runStatus(ctx, args[1:])
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "link: unknown command %q\n\n", args[0])
		usage()
		os.Exit(2)
	}

	switch {
	case ctx.Err() != nil, errors.Is(err, context.Canceled):
		// Interrupted before finishing. Report it the conventional way for
		// a signal, so a script can tell "stopped" from "succeeded"; the
		// old behaviour of exiting 0 made a killed command look like a
		// completed one.
		if err != nil {
			fmt.Fprintln(os.Stderr, "link: interrupted")
		}
		os.Exit(130)
	case err == nil:
		return
	case errors.Is(err, flag.ErrHelp):
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "link:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `link - direct device-to-device access, with no servers

Use a device:

  link connect <device>            open a shell on it
  link push <device> PATH... DEST  copy files or directories to it
  link pull <device> PATH... DEST  copy files or directories from it
  link forward <device> SPEC...    listen here, connect on it
  link reverse <device> SPEC...    listen on it, connect here

  A forwarding SPEC is [bind:]port:host:port, for example:
    link forward pc 8080:localhost:80
    link reverse pc 9000:localhost:3000

  Both read like cp: sources first, destination last. Whoever runs the
  command says where the result goes, on either machine:

    link push pc report.pdf ~/Documents
    link pull pc 'C:\Users\me\Pictures' ./from-pc

  Push and pull both take whole directories. Nothing is overwritten: an
  existing name gets "-1" appended.

Make this machine reachable:

  link service install [flags]     register with the system
  link service start | stop        start or stop it now
  link service enable | disable    start at boot, or not (off by default)
  link service uninstall           remove it
  link service run [flags]         run the daemon in this terminal
  link status                      what the service is doing
  link pair [--reply CODE]         get a code to pair another device
  link host [flags]                one interactive session, no service

Manage paired devices:

  link peers                       list them
  link peers forget <device>       remove one
  link peers rename <old> <new>    give one a friendlier name

Devices pair once, with a code, then know each other by key. After that every
command above takes the device name:

  link pair                        (on the machine to be reached)
  link connect <code>              (once, on this machine)
  link connect windows-pc          (from then on)

service install flags:
  --allow LIST   services to offer (default shell,files,read,forward,reverse)
                 one or more of: shell,files,read,forward,reverse,all
  --user NAME    run as this account (Linux only; default: the installing user)
  --as-root      run as root, so remote shells are root shells (Linux only)
  --at-boot      also start at boot (otherwise use: link service enable)
  --port N       UDP port to listen on (default 41497)
  --advertise A  public address peers should use, as host[:port], for when
                 you have forwarded a port on the router by hand

On Windows the service always runs as LocalSystem, so a remote shell from a
paired device is an administrative shell.

The service listens on a fixed UDP port so that a device which saved this
machine's address can still reach it after a restart. Allow that port through
any firewall on this machine.

Reaching a machine from outside its own network needs an address that works
from outside. link finds one automatically if the router supports UPnP or
NAT-PMP. If it does not, forward a UDP port to this machine on the router and
name the result with --advertise; peers then save that address and can reach
it from anywhere. Without either, a device is reachable only on its own LAN,
however unchanging its address is.

A running service accepts only devices it has already been paired with. A new
device can be added only while "link pair" has opened a window from this
machine, so nothing on the network can pair itself in.

Devices on the same LAN connect directly. Across the internet, link asks each
router for a port mapping (UPnP/NAT-PMP) and falls back to NAT hole punching,
for which you carry a reply code back with "link pair --reply".
`)
}

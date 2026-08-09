package main

import (
	"context"
	"flag"
	"strings"

	"github.com/cachy/link/internal/app"
	"github.com/cachy/link/internal/pairing"
)

func runHost(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("host", flag.ContinueOnError)
	allow := fs.String("allow", "shell,files,read,forward,reverse",
		"services to offer: "+strings.Join(app.ServiceNames, ",")+", or all")
	once := fs.Bool("once", false, "stop after the first peer disconnects")
	port := fs.Uint("port", 0, "UDP port to listen on (0 picks a free one)")
	advertise := fs.String("advertise", "", "public address peers should use (host[:port])")
	if err := fs.Parse(args); err != nil {
		return err
	}

	policy, err := app.ParsePolicy(*allow)
	if err != nil {
		return err
	}

	ui := newCLIUI(false)
	a, err := app.New(ui)
	if err != nil {
		return err
	}

	// Reply codes are typed in while waiting for a peer.
	replies := readReplyCodes()

	ui.Logf("this device: %s  (%s)", a.Name(), a.Fingerprint())

	return a.HostInteractive(ctx, policy, uint16(*port), *advertise, *once, replies,
		func(code *pairing.Code, addrs string) {
			ui.Logf("listening on: %s", addrs)
			ui.ShowCode(app.CodeDisplay{
				Title:   "On the other device run:",
				Code:    code,
				Command: "link connect " + code.String(),
			})
			ui.Logf("offering: %s", strings.Join(app.Offered(policy), ", "))
			if known := a.PeerNames(); len(known) > 0 {
				ui.Logf("already paired (no code needed): %s", strings.Join(known, ", "))
			}
			if *once {
				ui.Logf("will stop after one connection (--once)")
			} else {
				ui.Logf("the code stays valid until you quit; press Ctrl-C to stop")
			}
			ui.Logf("Waiting for peer...")
			ui.Logf("(if it cannot reach us it will print a reply code; paste it here + Enter)")
		})
}

package main

import (
	"context"
	"flag"
	"fmt"

	"github.com/cachy/link/internal/agent"
	"github.com/cachy/link/internal/app"
	"github.com/cachy/link/internal/forward"
	"github.com/cachy/link/internal/proto"
)

// Port forwarding is two commands rather than one with a direction flag,
// because which way a tunnel runs is the whole point of it and deserves to
// be in the verb.

// runForward listens here and connects on the device.
//
//	link forward <device> <[bind:]port:host:port>...
func runForward(ctx context.Context, args []string) error {
	return runTunnel(ctx, args, false)
}

// runReverse listens on the device and connects here.
//
//	link reverse <device> <[bind:]port:host:port>...
func runReverse(ctx context.Context, args []string) error {
	return runTunnel(ctx, args, true)
}

func runTunnel(ctx context.Context, args []string, reverse bool) error {
	name := "forward"
	if reverse {
		name = "reverse"
	}

	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	operands, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	target, rawSpecs := splitTarget(operands)

	specs := make([]forward.Spec, 0, len(rawSpecs))
	for _, raw := range rawSpecs {
		spec, err := forward.ParseSpec(raw)
		if err != nil {
			return err
		}
		specs = append(specs, spec)
	}
	if target == "" || len(specs) == 0 {
		return fmt.Errorf("usage: link %s <device> <[bind:]port:host:port>...\n\n"+
			"  link forward pc 8080:localhost:80    reach the device's port 80 at localhost:8080\n"+
			"  link reverse pc 9000:localhost:3000  let the device reach our port 3000 at its 9000",
			name)
	}

	ui := newCLIUI(false)
	return withLink(ctx, ui, target, func(ctx context.Context, link *app.Link) error {
		// A reverse tunnel means the device opens streams back to us, so
		// this side has to service them. It is allowed to reach only the
		// targets asked for here: without that restriction a hostile
		// device could use the tunnel to reach anything this machine can.
		if reverse {
			targets := make([]proto.ForwardHeader, 0, len(specs))
			for _, spec := range specs {
				targets = append(targets, spec.Target())
			}
			link.ServeIncoming(ctx, app.Policy{
				Forward:      true,
				ForwardAllow: agent.AllowOnly(targets),
			})
		}
		for _, spec := range specs {
			var err error
			if reverse {
				err = link.Reverse(ctx, spec)
			} else {
				err = link.Forward(ctx, spec)
			}
			if err != nil {
				return err
			}
		}
		ui.Logf("forwarding; press Ctrl-C to stop")
		select {
		case <-ctx.Done():
		case <-link.Closed():
			ui.Logf("the device disconnected")
		}
		return nil
	})
}

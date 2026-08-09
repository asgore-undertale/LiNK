package main

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/cachy/link/internal/app"
)

// Every command that acts on another device follows the same shape:
//
//	link <verb> <device> [operands]
//
// so the device is always the first argument and each verb does one thing.
// withLink holds the part they share: resolve the target, connect, run the
// operation, close cleanly.

// parseArgs parses flags that appear anywhere among the operands and returns
// the operands in order.
//
// The standard flag package stops at the first non-flag argument, which would
// make "link pull pc file --out dir" treat "--out" as another file to pull.
// Since every command here starts with a device name, that is the normal
// shape rather than an edge case.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var operands []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		operands = append(operands, args[0])
		args = args[1:]
	}
	return operands, nil
}

// splitTarget separates the device from the rest of the operands.
func splitTarget(operands []string) (target string, rest []string) {
	if len(operands) == 0 {
		return "", nil
	}
	return operands[0], operands[1:]
}

// withLink connects to target and runs fn. It is the only place that knows
// how a connection is set up and torn down.
func withLink(ctx context.Context, ui *cliUI, target string, fn func(context.Context, *app.Link) error) error {
	a, err := app.New(ui)
	if err != nil {
		return err
	}
	if target == "" {
		return fmt.Errorf("no device given%s", knownHint(a))
	}
	resolved, err := a.ResolveTarget(target)
	if err != nil {
		return err
	}
	link, err := a.Connect(ctx, resolved)
	if err != nil {
		return err
	}
	defer link.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if err := fn(ctx, link); err != nil {
		return err
	}
	return link.Close()
}

func knownHint(a *app.App) string {
	names := a.PeerNames()
	if len(names) == 0 {
		return "\n\nNo devices paired yet. Run \"link pair\" on the other machine."
	}
	return "\n\nknown devices: " + strings.Join(names, ", ")
}

// runConnect opens an interactive shell on a device. Connecting to a machine
// almost always means wanting a terminal on it, so that is all this does.
func runConnect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	operands, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	target, _ := splitTarget(operands)
	if target == "" {
		return fmt.Errorf("usage: link connect <device|code>")
	}

	ui := newCLIUI(false)
	return withLink(ctx, ui, target, func(ctx context.Context, link *app.Link) error {
		code, err := link.Shell(ctx)
		if err != nil {
			return err
		}
		if code != 0 {
			ui.Logf("remote shell exited with status %d", code)
		}
		return nil
	})
}

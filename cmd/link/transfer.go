package main

import (
	"context"
	"flag"
	"fmt"

	"github.com/cachy/link/internal/app"
)

// Both commands read like cp: sources first, destination last. Whoever runs
// the command says where the result goes, on either machine.

// runPush copies local files or directories to a device.
//
//	link push <device> <path>... <remote destination>
func runPush(ctx context.Context, args []string) error {
	target, paths, dest, err := transferArgs("push", args)
	if err != nil {
		return err
	}
	ui := newCLIUI(false)
	ask := newConflictPrompt()
	return withLink(ctx, ui, target, func(ctx context.Context, link *app.Link) error {
		for _, path := range paths {
			if err := link.Push(ctx, path, dest, ask); err != nil {
				return err
			}
		}
		return nil
	})
}

// runPull fetches files or directories from a device.
//
//	link pull <device> <remote path>... <local destination>
func runPull(ctx context.Context, args []string) error {
	target, paths, dest, err := transferArgs("pull", args)
	if err != nil {
		return err
	}
	ui := newCLIUI(false)
	ask := newConflictPrompt()
	return withLink(ctx, ui, target, func(ctx context.Context, link *app.Link) error {
		for _, path := range paths {
			if _, err := link.Pull(ctx, path, dest, ask); err != nil {
				return err
			}
		}
		return nil
	})
}

// transferArgs splits "<device> <source>... <destination>".
func transferArgs(verb string, args []string) (target string, paths []string, dest string, err error) {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	operands, err := parseArgs(fs, args)
	if err != nil {
		return "", nil, "", err
	}
	target, rest := splitTarget(operands)

	if target == "" || len(rest) < 2 {
		where := "remote"
		if verb == "pull" {
			where = "local"
		}
		return "", nil, "", fmt.Errorf(
			"usage: link %s <device> <file or directory>... <%s destination directory>\n\n"+
				"  link %s pc notes.txt %s\n"+
				"  link %s pc a.txt b.txt project/ %s",
			verb, where, verb, exampleDest(verb), verb, exampleDest(verb))
	}
	return target, rest[:len(rest)-1], rest[len(rest)-1], nil
}

func exampleDest(verb string) string {
	if verb == "pull" {
		return "."
	}
	return "~/Downloads"
}

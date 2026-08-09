package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/cachy/link/internal/xfer"
)

// newConflictPrompt asks what to do about each file that already exists.
//
// It returns nil when there is nobody to ask, which makes transfers keep
// their safe default: a clashing name gets a free one, so a script can never
// destroy anything by running unattended.
func newConflictPrompt() xfer.Resolver {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil
	}
	in := bufio.NewReader(os.Stdin)
	var forAll xfer.Action
	decided := false

	return func(path string) xfer.Action {
		if decided {
			return forAll
		}
		for {
			fmt.Fprintf(os.Stderr, "\n%s already exists.\n", path)
			fmt.Fprintf(os.Stderr, "  [o]verwrite  [s]kip  [r]ename  "+
				"[a]ll overwrite  [n]one overwrite  [c]ancel: ")

			line, err := in.ReadString('\n')
			if err != nil {
				// No more input: stop rather than guess.
				fmt.Fprintln(os.Stderr)
				return xfer.Cancel
			}
			switch strings.ToLower(strings.TrimSpace(line)) {
			case "o", "overwrite":
				return xfer.Overwrite
			case "s", "skip":
				return xfer.Skip
			case "r", "rename", "":
				return xfer.Rename
			case "a", "all":
				forAll, decided = xfer.Overwrite, true
				return forAll
			case "n", "none":
				forAll, decided = xfer.Skip, true
				return forAll
			case "c", "cancel", "q":
				return xfer.Cancel
			}
			fmt.Fprintln(os.Stderr, "  please answer o, s, r, a, n or c")
		}
	}
}

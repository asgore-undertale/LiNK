package main

import (
	"bufio"
	"os"
	"strings"
)

// readReplyCodes yields lines typed on stdin while a host waits for a peer.
//
// A peer that cannot reach this machine prints a reply code; pasting it here
// tells the host where to punch. Nothing else reads stdin, so a single
// goroutine can own it for the life of the command.
func readReplyCodes() <-chan string {
	lines := make(chan string, 4)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			if text := strings.TrimSpace(scanner.Text()); text != "" {
				lines <- text
			}
		}
	}()
	return lines
}

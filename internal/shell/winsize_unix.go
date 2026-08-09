//go:build !windows

package shell

import (
	"os"
	"os/signal"
	"syscall"
)

// watchResize reports terminal size changes. On Unix the kernel tells us via
// SIGWINCH, so there is nothing to poll.
func watchResize(stop <-chan struct{}, onChange func()) {
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	go func() {
		defer signal.Stop(winch)
		for {
			select {
			case <-winch:
				onChange()
			case <-stop:
				return
			}
		}
	}()
}

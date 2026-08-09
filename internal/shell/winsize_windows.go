//go:build windows

package shell

import "time"

// resizePoll is how often the Windows console is checked for a new size.
// Windows has no SIGWINCH equivalent for a console application, so the only
// portable option is polling; twice a second is imperceptible to the user
// and costs nothing measurable.
const resizePoll = 500 * time.Millisecond

// watchResize reports terminal size changes by polling.
func watchResize(stop <-chan struct{}, onChange func()) {
	go func() {
		t := time.NewTicker(resizePoll)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				onChange()
			case <-stop:
				return
			}
		}
	}()
}

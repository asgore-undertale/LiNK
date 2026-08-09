//go:build windows

package shell

import (
	"os"

	"golang.org/x/sys/windows"
)

// enableVirtualTerminal turns on ANSI escape-sequence processing for the
// console, which Windows leaves off by default. Without it, output from a
// remote Unix shell arrives as literal escape codes. The returned function
// puts the console mode back the way it was.
func enableVirtualTerminal() (restore func(), err error) {
	out := windows.Handle(os.Stdout.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(out, &mode); err != nil {
		return func() {}, err
	}
	want := mode | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING | windows.DISABLE_NEWLINE_AUTO_RETURN
	if err := windows.SetConsoleMode(out, want); err != nil {
		// Older consoles reject the flags; carry on without them.
		return func() {}, err
	}
	return func() { _ = windows.SetConsoleMode(out, mode) }, nil
}

//go:build !windows

package shell

// enableVirtualTerminal is a no-op outside Windows: Unix terminals already
// interpret ANSI escape sequences.
func enableVirtualTerminal() (restore func(), err error) {
	return func() {}, nil
}

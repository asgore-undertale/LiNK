package shell

import "io"

// ptySession is a running child process attached to a pseudo-terminal.
//
// The two implementations are deliberately separate. Unix uses creack/pty,
// which is a thin syscall wrapper; Windows uses go-pty for its ConPTY
// support. Sharing one cross-platform library instead would drag
// u-root/pkg/termios into the Unix build for an SSH feature link never uses,
// costing well over a megabyte of binary for nothing.
type ptySession interface {
	// Read and Write carry terminal traffic; Close releases the PTY.
	io.ReadWriteCloser

	// Resize sets the terminal size in character cells.
	Resize(cols, rows int) error

	// Wait blocks until the child exits and returns its result, in the
	// same form as exec.Cmd.Wait.
	Wait() error

	// Kill terminates the child, best effort.
	Kill()
}

// ptyRequest describes the child to start.
type ptyRequest struct {
	Argv []string
	Env  []string
	Dir  string
	Cols int
	Rows int
}

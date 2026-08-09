package shell

import (
	"context"
	"io"
	"os"

	"github.com/muesli/cancelreader"
	"golang.org/x/term"

	"github.com/cachy/link/internal/proto"
)

// resetTerminal puts the local terminal back to a sane state after a remote
// shell has had its way with it.
//
// term.Restore only undoes the tty line discipline. The modes a remote shell
// switches on live in the terminal emulator, and it never sees the remote
// exit, so they survive: PowerShell under ConPTY leaves win32 input mode on,
// after which the emulator reports every keypress as an escape sequence and
// the session looks frozen. Mouse reporting and the alternate screen strand a
// terminal just as thoroughly.
//
// This resets only the modes a shell realistically turns on. A full reset
// (ESC c) would also clear the scrollback, losing whatever the user was
// looking at.
const resetTerminal = "\x1b[?9001l" + // win32 input mode (ConPTY)
	"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l" + // mouse reporting
	"\x1b[?2004l" + // bracketed paste
	"\x1b[?1049l" + // alternate screen
	"\x1b[?1l" + // application cursor keys
	"\x1b[?7h" + // auto-wrap
	"\x1b[?25h" + // visible cursor
	"\x1b[0m" // character attributes

// Run drives an interactive shell over stream, putting the local terminal in
// raw mode and forwarding window-size changes. It returns the remote exit
// code.
func Run(ctx context.Context, stream io.ReadWriteCloser) (int, error) {
	defer stream.Close()

	fd := int(os.Stdin.Fd())
	isTTY := term.IsTerminal(fd)

	cols, rows := 80, 24
	if isTTY {
		if w, h, err := term.GetSize(fd); err == nil {
			cols, rows = w, h
		}
	}
	req := proto.ShellRequest{
		Term: os.Getenv("TERM"),
		Cols: uint16(cols),
		Rows: uint16(rows),
	}
	if err := proto.WriteMessage(stream, req); err != nil {
		return -1, err
	}

	fw := proto.NewFrameWriter(stream)
	fr := proto.NewFrameReader(stream)

	if isTTY {
		// Registered before MakeRaw so it runs after Restore: the reset is
		// written to a terminal that is back in its normal line mode.
		defer os.Stdout.WriteString(resetTerminal)

		state, err := term.MakeRaw(fd)
		if err != nil {
			return -1, err
		}
		defer term.Restore(fd, state)

		// Windows consoles need virtual-terminal processing switched on
		// before they interpret the escape sequences a remote shell emits.
		if restoreVT, err := enableVirtualTerminal(); err == nil {
			defer restoreVT()
		}

		// Keep the remote PTY the same size as our window. watchResize is
		// signal-driven on Unix and polled on Windows; either way we only
		// send a frame when the size actually changed.
		stopResize := make(chan struct{})
		defer close(stopResize)
		lastCols, lastRows := cols, rows
		watchResize(stopResize, func() {
			w, h, err := term.GetSize(fd)
			if err != nil || w <= 0 || h <= 0 || (w == lastCols && h == lastRows) {
				return
			}
			lastCols, lastRows = w, h
			_ = fw.WriteJSON(proto.FrameResize, proto.Winsize{Cols: uint16(w), Rows: uint16(h)})
		})
	}

	// Local input to the remote PTY.
	//
	// This reader must be genuinely stoppable. A plain goroutine blocked in
	// os.Stdin.Read outlives the shell and then steals keystrokes from
	// whatever reads stdin next (the dashboard, or the user's own shell),
	// so we use a cancelable reader and wait for it to finish before
	// returning.
	// cancelreader only works on pollable inputs; when stdin is a pipe or a
	// regular file (link connect --exec ... < file) it fails, and there we
	// fall back to a plain read since nothing reclaims the terminal after.
	var (
		stdin     io.Reader = os.Stdin
		stopInput           = func() {}
		inputDone           = make(chan struct{})
	)
	if cr, err := cancelreader.NewReader(os.Stdin); err == nil {
		stdin = cr
		stopInput = func() {
			cr.Cancel()
			<-inputDone
		}
	}
	go func() {
		defer close(inputDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := stdin.Read(buf)
			if n > 0 {
				if werr := fw.WriteData(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	defer stopInput()

	// Cancelling the context (Ctrl-C at a higher level, or a dying link)
	// unblocks the frame loop below. The done channel keeps this goroutine
	// from outliving the call.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			stream.Close()
		case <-done:
		}
	}()

	for {
		t, payload, err := fr.ReadFrame()
		if err != nil {
			if proto.IsClosed(err) {
				return 0, nil
			}
			return -1, err
		}
		switch t {
		case proto.FrameData:
			if _, err := os.Stdout.Write(payload); err != nil {
				return -1, err
			}
		case proto.FrameExit:
			var st proto.ExitStatus
			if err := unmarshal(payload, &st); err != nil {
				return -1, err
			}
			return st.Code, nil
		}
	}
}

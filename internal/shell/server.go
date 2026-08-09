// Package shell implements the interactive remote terminal: a PTY-backed
// session on the host, driven by a raw-mode terminal on the client.
//
// The PTY is provided by go-pty, which maps to a Unix pseudo-terminal on
// Linux/macOS/BSD and to a Windows ConPTY, so a host on either platform can
// serve a shell to a client on the other.
package shell

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/cachy/link/internal/proto"
)

func unmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// Refuse rejects a shell request in the shell stream's own framing, so the
// client prints the reason and exits cleanly instead of seeing garbage.
func Refuse(stream io.ReadWriteCloser, reason string) error {
	defer stream.Close()
	fw := proto.NewFrameWriter(stream)
	if err := fw.WriteData([]byte(reason + "\r\n")); err != nil {
		return err
	}
	return fw.WriteJSON(proto.FrameExit, proto.ExitStatus{Code: 1})
}

// Serve handles one KindShell stream: it spawns a PTY, pumps it in both
// directions, and reports the exit status before the stream ends.
func Serve(stream io.ReadWriteCloser) error {
	defer stream.Close()

	fr := proto.NewFrameReader(stream)
	fw := proto.NewFrameWriter(stream)

	var req proto.ShellRequest
	if err := proto.ReadMessage(stream, &req); err != nil {
		return err
	}

	cols, rows := int(req.Cols), int(req.Rows)
	if cols <= 0 || rows <= 0 {
		cols, rows = 80, 24
	}
	dir, _ := os.UserHomeDir()

	ptmx, err := startPTY(ptyRequest{
		Argv: defaultShell(),
		Env:  shellEnv(req.Term),
		Dir:  dir,
		Cols: cols,
		Rows: rows,
	})
	if err != nil {
		return Refuse(stream, "link: cannot start a shell: "+err.Error())
	}
	// Wait below reaps the child; this only guarantees the PTY is released
	// and the child cannot outlive the stream.
	defer func() {
		_ = ptmx.Close()
		ptmx.Kill()
	}()

	// PTY output to the peer.
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				if werr := fw.WriteData(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return // PTY closed: the shell exited
			}
		}
	}()

	// Peer input and control frames into the PTY.
	inErr := make(chan error, 1)
	go func() {
		for {
			t, payload, err := fr.ReadFrame()
			if err != nil {
				inErr <- err
				return
			}
			switch t {
			case proto.FrameData:
				if _, err := ptmx.Write(payload); err != nil {
					inErr <- err
					return
				}
			case proto.FrameResize:
				var ws proto.Winsize
				if err := unmarshal(payload, &ws); err == nil && ws.Cols > 0 && ws.Rows > 0 {
					_ = ptmx.Resize(int(ws.Cols), int(ws.Rows))
				}
			}
		}
	}()

	// The shell exiting ends the session; so does the peer hanging up.
	waitErr := make(chan error, 1)
	go func() { waitErr <- ptmx.Wait() }()

	var code int
	select {
	case err := <-waitErr:
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else if err != nil {
			code = -1
		}
	case <-inErr:
		// Peer went away: kill the shell and stop.
		ptmx.Kill()
		<-waitErr
		return nil
	}

	// Drain remaining PTY output before announcing the exit status.
	_ = ptmx.Close()
	<-outDone
	return fw.WriteJSON(proto.FrameExit, proto.ExitStatus{Code: code})
}

// shellEnv builds the child environment, overriding TERM with the client's.
func shellEnv(term string) []string {
	if term == "" {
		term = "xterm-256color"
	}
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "TERM=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "TERM="+term)
}

//go:build !windows

package shell

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/creack/pty"
)

// unixPTY is a child process on the master side of a Unix pseudo-terminal.
type unixPTY struct {
	master *os.File
	cmd    *exec.Cmd
}

func startPTY(req ptyRequest) (ptySession, error) {
	if len(req.Argv) == 0 {
		return nil, fmt.Errorf("no command to run")
	}
	cmd := exec.Command(req.Argv[0], req.Argv[1:]...)
	cmd.Env = req.Env
	cmd.Dir = req.Dir

	size := &pty.Winsize{Cols: uint16(req.Cols), Rows: uint16(req.Rows)}
	master, err := pty.StartWithSize(cmd, size)
	if err != nil {
		return nil, err
	}
	return &unixPTY{master: master, cmd: cmd}, nil
}

func (p *unixPTY) Read(b []byte) (int, error)  { return p.master.Read(b) }
func (p *unixPTY) Write(b []byte) (int, error) { return p.master.Write(b) }
func (p *unixPTY) Close() error                { return p.master.Close() }
func (p *unixPTY) Wait() error                 { return p.cmd.Wait() }

func (p *unixPTY) Resize(cols, rows int) error {
	return pty.Setsize(p.master, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}

func (p *unixPTY) Kill() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
}

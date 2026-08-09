//go:build windows

package shell

import (
	"fmt"

	"github.com/aymanbagabas/go-pty"
)

// windowsPTY is a child process attached to a ConPTY.
type windowsPTY struct {
	pty pty.Pty
	cmd *pty.Cmd
}

func startPTY(req ptyRequest) (ptySession, error) {
	if len(req.Argv) == 0 {
		return nil, fmt.Errorf("no command to run")
	}
	p, err := pty.New()
	if err != nil {
		return nil, err
	}
	if err := p.Resize(req.Cols, req.Rows); err != nil {
		_ = p.Close()
		return nil, err
	}
	cmd := p.Command(req.Argv[0], req.Argv[1:]...)
	cmd.Env = req.Env
	cmd.Dir = req.Dir
	if err := cmd.Start(); err != nil {
		_ = p.Close()
		return nil, err
	}
	return &windowsPTY{pty: p, cmd: cmd}, nil
}

func (p *windowsPTY) Read(b []byte) (int, error)  { return p.pty.Read(b) }
func (p *windowsPTY) Write(b []byte) (int, error) { return p.pty.Write(b) }
func (p *windowsPTY) Close() error                { return p.pty.Close() }
func (p *windowsPTY) Wait() error                 { return p.cmd.Wait() }

func (p *windowsPTY) Resize(cols, rows int) error { return p.pty.Resize(cols, rows) }

func (p *windowsPTY) Kill() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
}

//go:build windows

package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Windows has no unix sockets that Go can secure by mode bits, and a named
// pipe with a proper security descriptor needs a third-party library. Instead
// the service listens on a random loopback port and writes the port together
// with a random token to a file in its own configuration directory.
//
// Reaching the service therefore requires reading that file, which is what
// Windows file permissions already restrict to the owner and administrators.
// The token stops any other local process that guesses the port.

// endpointFile records how to reach a running service.
type endpointFile struct {
	Port  int    `json:"port"`
	Token string `json:"token"`
}

// endpointPath is where that file lives.
func endpointPath() string {
	if dir := os.Getenv("LINK_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "control.json")
	}
	if dir := os.Getenv("ProgramData"); dir != "" {
		return filepath.Join(dir, "link", "control.json")
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "link", "control.json")
}

// Listen opens the control endpoint and returns the token clients must send.
func Listen() (net.Listener, string, error) {
	if c, err := Dial(); err == nil {
		if _, err := c.Do(context.Background(), Request{Op: OpStatus}); err == nil {
			return nil, "", fmt.Errorf("another link service is already running")
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		ln.Close()
		return nil, "", err
	}
	token := hex.EncodeToString(raw[:])

	path := endpointPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		ln.Close()
		return nil, "", err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	data, err := json.Marshal(endpointFile{Port: port, Token: token})
	if err != nil {
		ln.Close()
		return nil, "", err
	}
	// 0600 maps to an owner-only ACL, which is the access control here.
	if err := os.WriteFile(path, data, 0o600); err != nil {
		ln.Close()
		return nil, "", err
	}
	return &cleanupListener{Listener: ln, path: path}, token, nil
}

// cleanupListener removes the endpoint file when the service stops, so a
// later client fails fast instead of dialling a dead port.
type cleanupListener struct {
	net.Listener
	path string
}

func (l *cleanupListener) Close() error {
	_ = os.Remove(l.path)
	return l.Listener.Close()
}

// Dial connects to a running service.
func Dial() (*Client, error) {
	data, err := os.ReadFile(endpointPath())
	if err != nil {
		return nil, ErrNotRunning
	}
	var ep endpointFile
	if err := json.Unmarshal(data, &ep); err != nil || ep.Port == 0 {
		return nil, ErrNotRunning
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ep.Port))
	return &Client{
		token: ep.Token,
		dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, ErrNotRunning
			}
			return conn, nil
		},
	}, nil
}

// Address describes where the service listens, for diagnostics.
func Address() string {
	data, err := os.ReadFile(endpointPath())
	if err != nil {
		return endpointPath()
	}
	var ep endpointFile
	if err := json.Unmarshal(data, &ep); err != nil {
		return endpointPath()
	}
	return strings.TrimSpace(fmt.Sprintf("127.0.0.1:%d", ep.Port))
}

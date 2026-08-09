//go:build !windows

package control

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// On Unix the control channel is a socket in the filesystem, so access is
// decided by ordinary file permissions: mode 0600 means only the user running
// the service, and root, can ask it to do anything. No token is needed,
// because the kernel is already enforcing the rule.

// socketPath is where the service listens. A system service is given
// /run/link by systemd's RuntimeDirectory; the fallback keeps things working
// when running the daemon by hand.
func socketPath() string {
	if dir := os.Getenv("RUNTIME_DIRECTORY"); dir != "" {
		return filepath.Join(dir, "control.sock")
	}
	if dir := os.Getenv("LINK_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "control.sock")
	}
	if os.Geteuid() == 0 {
		return "/run/link/control.sock"
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "link", "control.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("link-%d", os.Getuid()), "control.sock")
}

// Listen opens the control socket, replacing any stale one left by a crash.
// It returns the listener and the token clients must present, which is empty
// here because permissions do the work.
func Listen() (net.Listener, string, error) {
	path := socketPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, "", err
	}
	// A socket file left behind by a crash would block binding; removing it
	// is safe because a live service still holding it would have answered
	// the dial we make first.
	if conn, err := net.Dial("unix", path); err == nil {
		conn.Close()
		return nil, "", fmt.Errorf("another link service is already running (%s)", path)
	}
	_ = os.Remove(path)

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, "", err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, "", err
	}
	return ln, "", nil
}

// Dial connects to a running service.
func Dial() (*Client, error) {
	path := socketPath()
	if _, err := os.Stat(path); err != nil {
		return nil, ErrNotRunning
	}
	return &Client{
		dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "unix", path)
			if err != nil {
				return nil, ErrNotRunning
			}
			return conn, nil
		},
	}, nil
}

// Address describes where the service listens, for diagnostics.
func Address() string { return socketPath() }

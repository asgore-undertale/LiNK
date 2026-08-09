package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/cachy/link/internal/identity"
)

// maxLogBytes caps the service log. A daemon that runs for months should not
// quietly fill the disk, and only the recent past is useful anyway.
const maxLogBytes = 4 << 20

// LogPath is where the service writes what it is doing.
//
// A Windows service has no console, so without this there is no way to find
// out why it is not working. On Unix systemd captures stderr into the
// journal, but a file keeps the two platforms answering the same question the
// same way.
func LogPath() string {
	dir, err := identity.Dir()
	if err != nil {
		return filepath.Join(os.TempDir(), "link-service.log")
	}
	return filepath.Join(dir, "service.log")
}

// openServiceLog returns a writer for the daemon, and whether it also reaches
// a terminal.
func openServiceLog() (io.Writer, func(), error) {
	path := LogPath()
	if info, err := os.Stat(path); err == nil && info.Size() > maxLogBytes {
		// Keep one previous file so a crash loop does not erase the cause.
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, func() {}, fmt.Errorf("cannot open %s: %w", path, err)
	}
	closer := func() { _ = f.Close() }

	// Always write to stderr as well as the file. Under a service manager
	// stderr goes nowhere and the file is the only record; run by hand, or
	// with stderr redirected somewhere deliberately, the caller still gets
	// what they asked for.
	return io.MultiWriter(os.Stderr, f), closer, nil
}

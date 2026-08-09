//go:build !windows

package service

// IsWindowsService is always false off Windows.
func IsWindowsService() bool { return false }

// RunAsService is only meaningful under the Windows service control manager.
// Elsewhere the daemon is an ordinary process and systemd supervises it, so
// this just runs the body with a stop channel that never fires.
func RunAsService(body func(stop <-chan struct{}) error) error {
	return body(make(chan struct{}))
}

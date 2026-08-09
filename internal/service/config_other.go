//go:build !windows

package service

// DefaultConfigDir returns no override.
//
// On Unix the service runs as a named account by default, so it already uses
// that user's own configuration, which is the same one their shell sees. A
// service deliberately run as root keeps root's, which is what was asked for.
func DefaultConfigDir(account string) string { return "" }

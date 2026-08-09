//go:build !windows

package service

// EnsureReachable is a no-op outside Windows.
//
// Unix firewalls are administered deliberately and vary too much to edit
// safely from a program; if one is blocking the port, saying so is more
// useful than silently changing the machine's rules.
func EnsureReachable(port uint16) error { return nil }

//go:build !linux && !windows

package service

import "fmt"

// unsupported stands in on platforms with no service integration, so the
// rest of link still builds and says something useful.
type unsupported struct{}

func newManager() Manager { return unsupported{} }

func (unsupported) Describe() string      { return "no service manager for this platform" }
func (unsupported) NeedsAdmin() bool      { return false }
func (unsupported) SupportsUser() bool    { return false }
func (unsupported) SystemAccount() string { return "the system account" }

func (unsupported) Install(Config) error { return errUnsupported() }
func (unsupported) Uninstall() error     { return errUnsupported() }
func (unsupported) Start() error         { return errUnsupported() }
func (unsupported) Stop() error          { return errUnsupported() }
func (unsupported) Enable() error        { return errUnsupported() }
func (unsupported) Disable() error       { return errUnsupported() }

func (unsupported) State() (State, error) {
	return State{Detail: "unsupported"}, nil
}

func errUnsupported() error {
	return fmt.Errorf("link cannot install a service on this platform; run \"link service run\" yourself")
}

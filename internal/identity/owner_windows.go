//go:build windows

package identity

import "os"

// owner is a no-op on Windows: there is no sudo, and an elevated shell keeps
// the same user profile, so configuration already lands in the right place.
type owner struct{}

func (owner) apply(string) {}

func configBase() (string, owner, error) {
	base, err := os.UserConfigDir()
	return base, owner{}, err
}

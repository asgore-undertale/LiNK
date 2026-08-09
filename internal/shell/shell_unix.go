//go:build !windows

package shell

import (
	"os"
	"os/exec"
)

// defaultShell picks the user's login shell, falling back to sh. Every
// returned path is absolute, because a bare name would be resolved against
// the child's working directory rather than PATH.
func defaultShell() []string {
	if s := os.Getenv("SHELL"); s != "" {
		if path, err := exec.LookPath(s); err == nil {
			return []string{path, "-i"}
		}
	}
	for _, candidate := range []string{"/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(candidate); err == nil {
			return []string{candidate, "-i"}
		}
	}
	if path, err := exec.LookPath("sh"); err == nil {
		return []string{path, "-i"}
	}
	return []string{"/bin/sh", "-i"}
}

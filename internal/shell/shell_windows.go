//go:build windows

package shell

import (
	"os"
	"os/exec"
)

// defaultShell prefers PowerShell, then falls back to cmd.exe.
//
// Every returned path is absolute. A bare name like "powershell.exe" would be
// resolved against the child's working directory (the user's home), not PATH,
// and the shell would fail to start.
func defaultShell() []string {
	for _, candidate := range []string{"pwsh.exe", "powershell.exe"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return []string{path, "-NoLogo"}
		}
	}
	if c := os.Getenv("COMSPEC"); c != "" {
		return []string{c}
	}
	if path, err := exec.LookPath("cmd.exe"); err == nil {
		return []string{path}
	}
	return []string{`C:\Windows\System32\cmd.exe`}
}

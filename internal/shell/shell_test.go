package shell

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDefaultShellIsAbsolute guards a bug that made the Windows host
// unusable: a bare "powershell.exe" was resolved against the child's working
// directory (the user's home) instead of PATH, so no shell could ever start.
func TestDefaultShellIsAbsolute(t *testing.T) {
	argv := defaultShell()
	if len(argv) == 0 {
		t.Fatal("defaultShell returned no argv")
	}
	if !filepath.IsAbs(argv[0]) {
		t.Fatalf("defaultShell()[0] = %q, want an absolute path", argv[0])
	}
	if _, err := os.Stat(argv[0]); err != nil {
		t.Errorf("default shell %q is not present on this machine: %v", argv[0], err)
	}
}

// TestDefaultShellIgnoresBogusSHELL checks the fallback path when $SHELL
// points at something that does not exist.
func TestDefaultShellIgnoresBogusSHELL(t *testing.T) {
	t.Setenv("SHELL", "/nonexistent/definitely-not-a-shell")
	argv := defaultShell()
	if _, err := os.Stat(argv[0]); err != nil {
		t.Fatalf("fell back to an unusable shell %q: %v", argv[0], err)
	}
}

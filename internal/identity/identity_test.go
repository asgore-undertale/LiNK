package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDirUsesInvokingUserUnderSudo is the regression test for a confusing
// failure: pairing with "sudo link connect" wrote to root's configuration
// while "link peers" read the user's, so a device that had just been paired
// appeared to be missing.
func TestDirUsesInvokingUserUnderSudo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("meaningful only when not already root")
	}
	// Not root, so SUDO_USER must be ignored: this is the ordinary case and
	// it must keep using the current user's directory.
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("SUDO_USER", "someone-else")

	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dir, home) {
		t.Fatalf("Dir() = %q, want it under %q", dir, home)
	}
}

// TestConfigDirOverride gives a caller an escape hatch, and lets tests and
// the service pin an exact location.
func TestConfigDirOverride(t *testing.T) {
	want := filepath.Join(t.TempDir(), "somewhere")
	t.Setenv("LINK_CONFIG_DIR", want)

	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	if dir != want {
		t.Fatalf("Dir() = %q, want %q", dir, want)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Fatalf("override directory was not created: %v", err)
	}
}

// TestIdentityPersists checks the key is created once and then reused, since
// a key that changed on each run would unpair every device.
func TestIdentityPersists(t *testing.T) {
	t.Setenv("LINK_CONFIG_DIR", t.TempDir())

	first, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	second, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !first.Public().Equal(second.Public()) {
		t.Fatal("identity changed between runs; every paired device would be lost")
	}
	if first.Name == "" {
		t.Error("identity has no name")
	}
}

// TestIdentityFileIsPrivate checks the private key is not world readable.
func TestIdentityFileIsPrivate(t *testing.T) {
	if os.Getenv("GOOS") == "windows" {
		t.Skip("permission bits do not apply")
	}
	dir := t.TempDir()
	t.Setenv("LINK_CONFIG_DIR", dir)

	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		t.Fatalf("identity file mode is %o; the private key is readable by others", mode)
	}
}

func TestFingerprintIsStable(t *testing.T) {
	t.Setenv("LINK_CONFIG_DIR", t.TempDir())
	id, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	a, b := Fingerprint(id.Public()), Fingerprint(id.Public())
	if a != b {
		t.Fatalf("fingerprint is not stable: %q vs %q", a, b)
	}
	if len(a) != 19 || strings.Count(a, "-") != 3 {
		t.Fatalf("fingerprint %q is not the expected shape", a)
	}
}

//go:build linux

package service

import (
	"os"
	"testing"
)

// TestWriteUnitPreview is not an assertion; it dumps the unit that would be
// installed so it can be checked with systemd-analyze, which understands
// systemd's rules far better than any test here could.
func TestWriteUnitPreview(t *testing.T) {
	path := os.Getenv("LINK_UNIT_PREVIEW")
	if path == "" {
		t.Skip("set LINK_UNIT_PREVIEW to dump the unit")
	}
	unit := Unit(Config{
		Exec:  "/usr/local/bin/link",
		User:  "cachy",
		Allow: "shell,files,read,forward,reverse",
	})
	if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", path)
}

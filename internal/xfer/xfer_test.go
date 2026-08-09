package xfer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFreeNameNeverOverwrites guards a data-loss hazard: pushing into a
// directory that already holds something of that name must not destroy it.
// It matters most when the destination happens to contain the very file
// being sent, where truncating it would empty the source mid-transfer.
func TestFreeNameNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	original := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(original, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := freeName(original, false)
	if err != nil {
		t.Fatal(err)
	}
	if got == original {
		t.Fatal("freeName handed back the existing path; it would have been overwritten")
	}
	if filepath.Base(got) != "notes-1.txt" {
		t.Errorf("new name is %q, want notes-1.txt", filepath.Base(got))
	}
	if kept, _ := os.ReadFile(original); string(kept) != "precious" {
		t.Fatalf("original was modified: %q", kept)
	}
}

// TestFreeNameForDirectories keeps the whole name, since a directory has no
// extension to preserve.
func TestFreeNameForDirectories(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "project")
	if err := os.Mkdir(existing, 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := freeName(existing, true)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "project-1" {
		t.Fatalf("got %q, want project-1", filepath.Base(got))
	}
}

// TestSafeRelativeRejectsEscapes is the guard that keeps a hostile peer's
// directory tree inside the download directory.
func TestSafeRelativeRejectsEscapes(t *testing.T) {
	bad := []string{
		"../escaped",
		"../../etc/passwd",
		"/etc/passwd",
		`..\..\windows\system32\evil`,
		"a/../../b",
		"..",
		".",
		"",
		`C:\windows\evil`,
	}
	for _, p := range bad {
		if got, err := safeRelative(p); err == nil {
			t.Errorf("safeRelative(%q) = %q, want an error", p, got)
		}
	}

	good := map[string]string{
		"file.txt":       "file.txt",
		"sub/file.txt":   "sub/file.txt",
		"a/b/c/d.bin":    "a/b/c/d.bin",
		`sub\file.txt`:   "sub/file.txt",
		"./sub/file.txt": "sub/file.txt",
	}
	for in, want := range good {
		got, err := safeRelative(in)
		if err != nil {
			t.Errorf("safeRelative(%q) failed: %v", in, err)
			continue
		}
		if got != filepath.FromSlash(want) {
			t.Errorf("safeRelative(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSafeNameRejectsEscapes(t *testing.T) {
	for _, name := range []string{"../../etc/passwd", "/etc/passwd", `..\..\windows\x`} {
		got, err := safeName(name)
		if err != nil {
			continue
		}
		if strings.ContainsAny(got, `/\`) {
			t.Errorf("safeName(%q) = %q, which is not a single element", name, got)
		}
	}
	if _, err := safeName(".."); err == nil {
		t.Error(`safeName accepted ".."`)
	}
	if _, err := safeName(""); err == nil {
		t.Error("safeName accepted an empty name")
	}
}

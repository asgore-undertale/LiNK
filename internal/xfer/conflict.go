package xfer

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Action is what to do about a file that is already there.
type Action int

const (
	// Rename writes alongside the existing file under a free name. It is
	// the default when nobody is available to ask.
	Rename Action = iota
	// Overwrite replaces the existing file.
	Overwrite
	// Skip leaves the existing file alone and does not transfer the new one.
	Skip
	// Cancel abandons the whole transfer.
	Cancel
)

// Resolver is asked what to do about each path that already exists. It is
// called once per conflicting file, on the machine running the command, and
// may return the same answer for the rest by remembering it itself.
//
// A nil Resolver means nobody is there to ask: nothing is overwritten and
// nothing is lost, because conflicts get a free name instead.
type Resolver func(path string) Action

// relPaths lists the entries a push would create, relative to the transfer
// root, so the far side can say which already exist.
//
// It walks the tree a second time. That costs a few directory reads and keeps
// the transfer itself streaming, which is worth far more than saving them.
func relPaths(root string, isDir bool) ([]string, error) {
	if !isDir {
		return []string{filepath.Base(root)}, nil
	}
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		if len(out) > maxEntries {
			return errTooManyEntries
		}
		return nil
	})
	return out, err
}

// existing returns which of paths are already present beneath root.
func existing(root string, paths []string) []string {
	var out []string
	for _, p := range paths {
		rel, err := safeRelative(p)
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, rel)); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// resolveAll asks about each conflict and returns the paths to overwrite and
// the paths to leave alone. A Cancel answer stops the questions immediately.
func resolveAll(conflicts []string, ask Resolver) (overwrite, skip map[string]bool, cancelled bool) {
	overwrite, skip = map[string]bool{}, map[string]bool{}
	for _, p := range conflicts {
		switch ask(p) {
		case Overwrite:
			overwrite[p] = true
		case Skip:
			skip[p] = true
		case Cancel:
			return nil, nil, true
		default: // Rename: the receiver's own default
		}
	}
	return overwrite, skip, false
}

// keys returns a map's keys, for putting on the wire.
func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// slashPath is how entry paths travel, so lookups agree on both sides.
func slashPath(p string) string { return strings.ReplaceAll(p, "\\", "/") }

// ErrCancelled means the person driving the transfer stopped it.
var ErrCancelled = errors.New("transfer cancelled")

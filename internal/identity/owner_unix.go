//go:build !windows

package identity

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// owner is the account that configuration files should belong to. It differs
// from the running process only when a command was run through sudo.
type owner struct {
	uid, gid int
	valid    bool
}

// apply gives a path back to the invoking user, so that a file created while
// root does not become unreadable to them afterwards.
func (o owner) apply(path string) {
	if !o.valid {
		return
	}
	_ = os.Chown(path, o.uid, o.gid)
	entries, err := os.ReadDir(path)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.Chown(filepath.Join(path, e.Name()), o.uid, o.gid)
	}
}

// configBase returns the directory holding per-user configuration, and who
// should own anything created inside it.
func configBase() (string, owner, error) {
	// SUDO_USER is set only when a command was elevated with sudo. A daemon
	// started by systemd as root has it unset, and correctly keeps root's
	// own configuration.
	name := os.Getenv("SUDO_USER")
	if name == "" || name == "root" || os.Geteuid() != 0 {
		base, err := os.UserConfigDir()
		return base, owner{}, err
	}

	u, err := user.Lookup(name)
	if err != nil || u.HomeDir == "" {
		base, err := os.UserConfigDir()
		return base, owner{}, err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	own := owner{uid: uid, gid: gid, valid: err1 == nil && err2 == nil}

	// Honour XDG_CONFIG_HOME only when it belongs to that user; sudo may
	// have carried over a value that points somewhere else entirely.
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" && withinHome(xdg, u.HomeDir) {
		return xdg, own, nil
	}
	return filepath.Join(u.HomeDir, ".config"), own, nil
}

// withinHome reports whether path sits inside home.
func withinHome(path, home string) bool {
	rel, err := filepath.Rel(home, path)
	if err != nil {
		return false
	}
	return rel != ".." && !filepath.IsAbs(rel) && rel[0] != '.'
}

// Package identity manages this device's long-term key pair.
//
// The key is created once, on first use, and lives in the user's config
// directory. It is what lets two devices recognise each other after the
// one-time pairing, so the pairing code never has to be typed again.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Identity is this device's key pair and display name.
type Identity struct {
	Name    string
	Private ed25519.PrivateKey
}

// Public returns the public half, which is what peers store.
type file struct {
	Name       string `json:"name"`
	PrivateKey string `json:"private_key"`
}

// Public returns this device's public key.
func (id *Identity) Public() ed25519.PublicKey {
	return id.Private.Public().(ed25519.PublicKey)
}

// Fingerprint is a short, human-comparable form of a public key. Users can
// read it aloud to confirm two devices agree on who they are talking to.
func Fingerprint(pub ed25519.PublicKey) string {
	s := base64.RawStdEncoding.EncodeToString(pub)
	if len(s) < 16 {
		return s
	}
	return fmt.Sprintf("%s-%s-%s-%s", s[0:4], s[4:8], s[8:12], s[12:16])
}

// Dir returns the directory holding link's configuration.
//
// When a command is run through sudo, this is the invoking user's directory
// rather than root's. Otherwise "sudo link connect" would pair into
// /root/.config/link while "link peers" reads ~/.config/link, and the device
// you just paired would appear to have vanished.
func Dir() (string, error) {
	if custom := os.Getenv("LINK_CONFIG_DIR"); custom != "" {
		if err := os.MkdirAll(custom, 0o700); err != nil {
			return "", err
		}
		return custom, nil
	}
	base, owner, err := configBase()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "link")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// Files created while root must stay usable by the real user afterwards.
	owner.apply(dir)
	return dir, nil
}

// Load returns this device's identity, creating one on first use.
func Load() (*Identity, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "identity.json")

	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		var f file
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("%s is corrupt: %w", path, err)
		}
		key, err := base64.StdEncoding.DecodeString(f.PrivateKey)
		if err != nil || len(key) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("%s contains an unusable key", path)
		}
		return &Identity{Name: f.Name, Private: ed25519.PrivateKey(key)}, nil
	case !os.IsNotExist(err):
		return nil, err
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	id := &Identity{Name: defaultName(), Private: priv}
	f := file{
		Name:       id.Name,
		PrivateKey: base64.StdEncoding.EncodeToString(priv),
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	// 0600: this is a private key.
	if err := writeFilePrivate(path, data); err != nil {
		return nil, err
	}
	return id, nil
}

// writeFilePrivate writes data to path atomically with owner-only access.
func writeFilePrivate(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// defaultName suggests a display name for this device.
func defaultName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "device"
	}
	// Trim mDNS suffixes and normalise, so the name is easy to type as a
	// connect target.
	host = strings.TrimSuffix(host, ".local")
	host = strings.ToLower(host)
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		}
		return '-'
	}, host)
	return strings.Trim(host, "-")
}

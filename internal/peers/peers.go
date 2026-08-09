// Package peers stores the devices this machine has already paired with, so
// that a pairing code is only ever needed once per pair of devices.
package peers

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cachy/link/internal/identity"
)

// Peer is one remembered device.
type Peer struct {
	Name string `json:"name"`
	// Key is the peer's long-term public key: the thing that actually
	// identifies it. Endpoints are only hints.
	Key Key `json:"key"`
	// Endpoints are where the peer was last reachable, best first.
	Endpoints []netip.AddrPort `json:"endpoints"`
	AddedAt   time.Time        `json:"added_at"`
	LastSeen  time.Time        `json:"last_seen"`
}

// Fingerprint renders the peer's key for display.
func (p Peer) Fingerprint() string { return identity.Fingerprint(ed25519.PublicKey(p.Key)) }

// DisplayName, FirstAddress and Seen let one helper render a peer list for
// both the service and the command line.
func (p *Peer) DisplayName() string { return p.Name }
func (p *Peer) Seen() time.Time     { return p.LastSeen }

func (p *Peer) FirstAddress() string {
	if len(p.Endpoints) == 0 {
		return ""
	}
	return p.Endpoints[0].String()
}

// Key is an ed25519 public key that serialises as base64.
type Key ed25519.PublicKey

func (k Key) MarshalJSON() ([]byte, error) {
	return json.Marshal(base64.StdEncoding.EncodeToString(k))
}

func (k *Key) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	if len(raw) != ed25519.PublicKeySize {
		return fmt.Errorf("stored key has wrong length %d", len(raw))
	}
	*k = Key(raw)
	return nil
}

// Equal reports whether k is the same key as pub.
func (k Key) Equal(pub ed25519.PublicKey) bool {
	return ed25519.PublicKey(k).Equal(pub)
}

// Store is the on-disk set of known peers. It is safe for concurrent use.
//
// The file is re-read whenever it changes on disk, because a long-running
// service and a command line invocation are different processes: without
// this, "link peers forget" would appear to work while the service happily
// kept letting the removed device in.
type Store struct {
	mu    sync.Mutex
	path  string
	peers map[string]*Peer // keyed by name
	// modTime is the file state the in-memory map reflects.
	modTime time.Time
	size    int64
}

// Load reads the peer store, returning an empty one if it does not exist.
func Load() (*Store, error) {
	dir, err := identity.Dir()
	if err != nil {
		return nil, err
	}
	s := &Store{
		path:  filepath.Join(dir, "peers.json"),
		peers: map[string]*Peer{},
	}
	b, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Peer
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %w", s.path, err)
	}
	for _, p := range list {
		s.peers[p.Name] = p
	}
	s.noteFileState()
	return s, nil
}

// noteFileState records what the map currently reflects. Callers hold the
// mutex, or hold the store exclusively.
func (s *Store) noteFileState() {
	if info, err := os.Stat(s.path); err == nil {
		s.modTime, s.size = info.ModTime(), info.Size()
	} else {
		s.modTime, s.size = time.Time{}, 0
	}
}

// refresh re-reads the file if another process has changed it. Callers must
// hold the mutex.
func (s *Store) refresh() {
	info, err := os.Stat(s.path)
	if err != nil {
		if len(s.peers) > 0 && !s.modTime.IsZero() {
			// The file went away: so did every device.
			s.peers = map[string]*Peer{}
			s.modTime, s.size = time.Time{}, 0
		}
		return
	}
	if info.ModTime().Equal(s.modTime) && info.Size() == s.size {
		return
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var list []*Peer
	if err := json.Unmarshal(b, &list); err != nil {
		return // keep what we have rather than forgetting everything
	}
	s.peers = make(map[string]*Peer, len(list))
	for _, p := range list {
		s.peers[p.Name] = p
	}
	s.modTime, s.size = info.ModTime(), info.Size()
}

// Get returns the peer with the given name.
func (s *Store) Get(name string) (*Peer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	p, ok := s.peers[name]
	return p, ok
}

// ByKey returns the peer with the given public key, if known. This is what
// the host uses to recognise a returning device.
func (s *Store) ByKey(pub ed25519.PublicKey) (*Peer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	for _, p := range s.peers {
		if p.Key.Equal(pub) {
			return p, true
		}
	}
	return nil, false
}

// List returns all peers, sorted by name.
func (s *Store) List() []*Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	out := make([]*Peer, 0, len(s.peers))
	for _, p := range s.peers {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Remember records a peer, or refreshes one already known. The suggested
// name is only used for a new peer, and is made unique if it collides with a
// different device. It returns the stored entry.
func (s *Store) Remember(pub ed25519.PublicKey, suggested string, endpoints []netip.AddrPort) (*Peer, error) {
	s.mu.Lock()
	s.refresh()

	now := time.Now()
	// Known device: refresh its endpoints, keep the name the user knows.
	for _, p := range s.peers {
		if p.Key.Equal(pub) {
			if len(endpoints) > 0 {
				p.Endpoints = endpoints
			}
			p.LastSeen = now
			s.mu.Unlock()
			return p, s.save()
		}
	}

	name := uniqueName(s.peers, sanitize(suggested))
	p := &Peer{
		Name:      name,
		Key:       Key(pub),
		Endpoints: endpoints,
		AddedAt:   now,
		LastSeen:  now,
	}
	s.peers[name] = p
	s.mu.Unlock()
	return p, s.save()
}

// Rename changes a peer's local name, which matters because names come from
// hostnames and two devices can easily share one. It returns the name
// actually stored, which is the sanitised form of the request.
func (s *Store) Rename(oldName, newName string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.refresh()
	p, ok := s.peers[oldName]
	if !ok {
		return "", fmt.Errorf("no saved device named %q", oldName)
	}
	clean := sanitize(newName)
	if clean == oldName {
		return clean, nil
	}
	if _, taken := s.peers[clean]; taken {
		return "", fmt.Errorf("the name %q is already used by another device", clean)
	}
	delete(s.peers, oldName)
	p.Name = clean
	s.peers[clean] = p

	// save takes the lock itself, so release it first.
	s.mu.Unlock()
	err := s.save()
	s.mu.Lock()
	return clean, err
}

// Forget removes a peer by name.
func (s *Store) Forget(name string) (bool, error) {
	s.mu.Lock()
	s.refresh()
	_, ok := s.peers[name]
	if ok {
		delete(s.peers, name)
	}
	s.mu.Unlock()
	if !ok {
		return false, nil
	}
	return true, s.save()
}

// save writes the store atomically. Callers must not hold the mutex.
func (s *Store) save() error {
	s.mu.Lock()
	list := make([]*Peer, 0, len(s.peers))
	for _, p := range s.peers {
		list = append(list, p)
	}
	s.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })

	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.mu.Lock()
	s.noteFileState()
	s.mu.Unlock()
	return nil
}

// sanitize reduces a suggested name to something easy to type.
func sanitize(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		}
		return '-'
	}, name)
	name = strings.Trim(name, "-")
	if name == "" {
		return "device"
	}
	return name
}

// uniqueName appends a counter until the name is free.
func uniqueName(existing map[string]*Peer, base string) string {
	if _, taken := existing[base]; !taken {
		return base
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s-%d", base, i)
		if _, taken := existing[candidate]; !taken {
			return candidate
		}
	}
}

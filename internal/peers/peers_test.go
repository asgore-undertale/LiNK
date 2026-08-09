package peers

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"
)

// isolate points the config directory at a temporary location so tests never
// touch the user's real peer list.
func isolate(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir) // Linux
	t.Setenv("AppData", dir)         // Windows
	t.Setenv("HOME", dir)            // macOS and fallback
}

func newKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestRememberAndReload(t *testing.T) {
	isolate(t)
	store, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	eps := []netip.AddrPort{netip.MustParseAddrPort("192.168.1.5:41641")}

	p, err := store.Remember(key, "Windows PC", eps)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "windows-pc" {
		t.Fatalf("name %q was not normalised to something typeable", p.Name)
	}

	// A fresh Load must see the same device: the point of the store.
	reloaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.Get("windows-pc")
	if !ok {
		t.Fatal("device did not survive a reload")
	}
	if !got.Key.Equal(key) {
		t.Fatal("stored key changed across reload")
	}
	if len(got.Endpoints) != 1 || got.Endpoints[0] != eps[0] {
		t.Fatalf("endpoints not preserved: %v", got.Endpoints)
	}
	if _, ok := reloaded.ByKey(key); !ok {
		t.Fatal("ByKey could not find the device the host would recognise")
	}
}

// TestRememberSameDeviceKeepsName checks that reconnecting refreshes the
// address without renaming or duplicating the device.
func TestRememberSameDeviceKeepsName(t *testing.T) {
	isolate(t)
	store, _ := Load()
	key := newKey(t)

	first, _ := store.Remember(key, "laptop", []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:1")})
	second, err := store.Remember(key, "something-else", []netip.AddrPort{netip.MustParseAddrPort("10.0.0.2:2")})
	if err != nil {
		t.Fatal(err)
	}
	if second.Name != first.Name {
		t.Fatalf("device was renamed on reconnect: %q -> %q", first.Name, second.Name)
	}
	if len(store.List()) != 1 {
		t.Fatalf("reconnect created a duplicate entry: %d devices", len(store.List()))
	}
	if second.Endpoints[0].String() != "10.0.0.2:2" {
		t.Fatalf("address was not refreshed: %v", second.Endpoints)
	}
}

// TestNameCollision ensures two different devices wanting the same name both
// remain reachable.
func TestNameCollision(t *testing.T) {
	isolate(t)
	store, _ := Load()

	a, _ := store.Remember(newKey(t), "pc", nil)
	b, _ := store.Remember(newKey(t), "pc", nil)
	if a.Name == b.Name {
		t.Fatalf("two distinct devices share the name %q", a.Name)
	}
	if len(store.List()) != 2 {
		t.Fatalf("expected 2 devices, got %d", len(store.List()))
	}
}

func TestForget(t *testing.T) {
	isolate(t)
	store, _ := Load()
	key := newKey(t)
	p, _ := store.Remember(key, "gone", nil)

	removed, err := store.Forget(p.Name)
	if err != nil || !removed {
		t.Fatalf("Forget returned (%v, %v)", removed, err)
	}
	if _, ok := store.Get(p.Name); ok {
		t.Fatal("device still present after Forget")
	}
	reloaded, _ := Load()
	if _, ok := reloaded.ByKey(key); ok {
		t.Fatal("device came back after reload: removal was not persisted")
	}

	if removed, _ := store.Forget("never-existed"); removed {
		t.Fatal("Forget reported removing a device that was not there")
	}
}

func TestRename(t *testing.T) {
	isolate(t)
	store, _ := Load()
	key := newKey(t)
	p, _ := store.Remember(key, "cachyos", nil)

	got, err := store.Rename(p.Name, "Windows PC")
	if err != nil {
		t.Fatal(err)
	}
	if got != "windows-pc" {
		t.Fatalf("Rename produced %q, want a sanitised %q", got, "windows-pc")
	}
	if _, ok := store.Get("cachyos"); ok {
		t.Fatal("old name still resolves")
	}
	reloaded, _ := Load()
	after, ok := reloaded.Get("windows-pc")
	if !ok {
		t.Fatal("rename did not persist")
	}
	if !after.Key.Equal(key) {
		t.Fatal("rename changed the identity key")
	}

	// Renaming onto an existing name must not silently merge two devices.
	other, _ := store.Remember(newKey(t), "laptop", nil)
	if _, err := store.Rename(other.Name, "windows-pc"); err == nil {
		t.Fatal("rename overwrote a different device")
	}
	if len(store.List()) != 2 {
		t.Fatalf("expected 2 devices after failed rename, got %d", len(store.List()))
	}
}

// TestStoreSeesExternalChanges matters because a long-running service and a
// "link peers forget" command are separate processes. Without re-reading,
// the service would keep admitting a device the user believes is gone.
func TestStoreSeesExternalChanges(t *testing.T) {
	isolate(t)

	service, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	if _, err := service.Remember(key, "laptop", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := service.ByKey(key); !ok {
		t.Fatal("device missing right after pairing")
	}

	// A separate process removes it.
	cli, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	// Timestamps have coarse resolution on some filesystems; the size check
	// covers that, but make the change unambiguous anyway.
	time.Sleep(10 * time.Millisecond)
	removed, err := cli.Forget("laptop")
	if err != nil || !removed {
		t.Fatalf("Forget returned (%v, %v)", removed, err)
	}

	if _, ok := service.ByKey(key); ok {
		t.Fatal("the service still admits a device that was forgotten by another process")
	}
	if names := service.List(); len(names) != 0 {
		t.Fatalf("service still lists %d devices", len(names))
	}
}

// TestStoreSeesExternalAdditions is the same in reverse: a device paired by
// one process must be visible to the other.
func TestStoreSeesExternalAdditions(t *testing.T) {
	isolate(t)

	a, _ := Load()
	b, _ := Load()

	key := newKey(t)
	time.Sleep(10 * time.Millisecond)
	if _, err := a.Remember(key, "desktop", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.ByKey(key); !ok {
		t.Fatal("a device paired by another process is invisible")
	}
}

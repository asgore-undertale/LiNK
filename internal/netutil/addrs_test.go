package netutil

import (
	"net/netip"
	"testing"
)

func TestIsVirtualIface(t *testing.T) {
	virtual := []string{
		"docker0", "br-1a2b3c", "veth9f2", "virbr0", "tun0", "tailscale0",
		"vEthernet (WSL)", "vEthernet (Default Switch)", "VMware Network Adapter VMnet1",
		"VirtualBox Host-Only Network", "Teredo Tunneling Pseudo-Interface",
		"Loopback Pseudo-Interface 1", "wg0", "ZeroTier One",
	}
	for _, name := range virtual {
		if !isVirtualIface(name) {
			t.Errorf("isVirtualIface(%q) = false, want true", name)
		}
	}

	real := []string{"eth0", "enp3s0", "wlan0", "wlp2s0", "Ethernet", "Wi-Fi", "en0"}
	for _, name := range real {
		if isVirtualIface(name) {
			t.Errorf("isVirtualIface(%q) = true, want false", name)
		}
	}
}

// TestBestOfPrefersReachable checks that a LAN address is never crowded out
// of the pairing code by less useful ones.
func TestBestOfPrefersReachable(t *testing.T) {
	addrs := []netip.Addr{
		netip.MustParseAddr("169.254.5.5"), // link-local leftovers rank last
		netip.MustParseAddr("100.64.0.1"),  // CGNAT range: not private
		netip.MustParseAddr("192.168.1.10"),
		netip.MustParseAddr("10.0.0.4"),
	}
	got := bestOf(addrs)
	if len(got) != maxAddrsPerFamily {
		t.Fatalf("got %d addresses, want %d", len(got), maxAddrsPerFamily)
	}
	if !got[0].IsPrivate() || !got[1].IsPrivate() {
		t.Fatalf("private LAN addresses must come first, got %v", got)
	}
	for _, a := range got {
		if a.String() == "169.254.5.5" {
			t.Fatal("link-local address displaced a useful candidate")
		}
	}
}

// TestLocalAddrsSane just checks the real machine yields usable candidates.
func TestLocalAddrsSane(t *testing.T) {
	for _, a := range LocalAddrs() {
		if a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
			t.Errorf("LocalAddrs returned unusable address %v", a)
		}
	}
}

// TestOnSameNetwork checks the test used to tell a firewall problem apart
// from a NAT problem, which change the advice completely.
func TestOnSameNetwork(t *testing.T) {
	local := LocalAddrs()
	if len(local) == 0 {
		t.Skip("no usable network interfaces here")
	}
	// Our own address is by definition on our own network.
	for _, a := range local {
		if !OnSameNetwork(a) {
			t.Errorf("OnSameNetwork(%v) = false for one of this machine's own addresses", a)
		}
	}

	// A documentation-range public address is not.
	if OnSameNetwork(netip.MustParseAddr("203.0.113.7")) {
		t.Error("a public address was reported as being on this network")
	}
	if OnSameNetwork(netip.MustParseAddr("127.0.0.1")) {
		t.Error("loopback should not count as the local network")
	}
	if OnSameNetwork(netip.Addr{}) {
		t.Error("an invalid address should not match")
	}
}

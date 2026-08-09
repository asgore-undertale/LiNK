// Package netutil provides local address discovery and router port mapping.
// It never talks to any host outside the local network: the only external
// information source is the user's own gateway (UPnP IGD / NAT-PMP).
package netutil

import (
	"net"
	"net/netip"
	"sort"
	"strings"
)

// virtualIfaceMarkers appear in the names of container, VM, VPN and tunnel
// interfaces, whose addresses are useless to a peer and only bloat the
// pairing code. Matching is case-insensitive and on substrings because
// naming differs sharply across platforms: "veth1234" and "docker0" on
// Linux, "vEthernet (WSL)" and "VirtualBox Host-Only Network" on Windows.
var virtualIfaceMarkers = []string{
	"docker", "veth", "virbr", "vnet", "lxc", "lxd", "podman", "cni",
	"flannel", "tun", "tap", "wg", "zt", "tailscale", "utun", "wsl",
	"hyper-v", "vmware", "virtualbox", "vmnet", "loopback", "teredo",
	"isatap", "bluetooth", "vpn", "zerotier",
}

func isVirtualIface(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "br-") {
		return true
	}
	for _, m := range virtualIfaceMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// maxAddrsPerFamily caps how many addresses we advertise, to keep the
// pairing code short enough to type comfortably.
const maxAddrsPerFamily = 3

// addrRank orders candidates by how likely they are to be the address a peer
// can actually reach. Lower is better.
func addrRank(addr netip.Addr) int {
	switch {
	case addr.IsPrivate():
		return 0 // ordinary LAN address: the common case
	case addr.IsGlobalUnicast():
		return 1 // a directly routable address, rarer but excellent
	default:
		return 2
	}
}

// eachRealAddr calls fn for every address on a physical, usable interface.
// Virtual adapters (containers, VPNs, tunnels) are skipped: their addresses
// mean nothing to a peer.
func eachRealAddr(fn func(*net.IPNet)) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || isVirtualIface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				fn(ipnet)
			}
		}
	}
}

// LocalAddrs returns the machine's plausible unicast IP addresses, best
// first and IPv4 before IPv6. Loopback, link-local and virtual-adapter
// addresses are excluded so that the few slots in the pairing code go to
// addresses a peer might really reach.
func LocalAddrs() []netip.Addr {
	var v4, v6 []netip.Addr
	eachRealAddr(func(ipnet *net.IPNet) {
		addr, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok {
			return
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
			addr.IsMulticast() || addr.IsUnspecified() {
			return
		}
		if addr.Is4() {
			v4 = append(v4, addr)
		} else if addr.IsGlobalUnicast() {
			v6 = append(v6, addr)
		}
	})
	return append(bestOf(v4), bestOf(v6)...)
}

// OnSameNetwork reports whether addr is on a network this machine is
// directly attached to, using each interface's real netmask rather than
// guessing from the address range.
//
// It answers a question that changes the advice worth giving: a peer that is
// one hop away and still unreachable is almost always blocked by a firewall
// on that machine, not by anything NAT traversal can fix.
func OnSameNetwork(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsLoopback() {
		return false
	}
	target := net.IP(addr.AsSlice())

	found := false
	eachRealAddr(func(ipnet *net.IPNet) {
		if ipnet.Contains(target) {
			found = true
		}
	})
	return found
}

// bestOf sorts by rank and keeps at most maxAddrsPerFamily entries.
func bestOf(addrs []netip.Addr) []netip.Addr {
	sort.SliceStable(addrs, func(i, j int) bool {
		return addrRank(addrs[i]) < addrRank(addrs[j])
	})
	if len(addrs) > maxAddrsPerFamily {
		addrs = addrs[:maxAddrsPerFamily]
	}
	return addrs
}

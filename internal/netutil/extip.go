package netutil

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackpal/gateway"
	natpmp "github.com/jackpal/go-nat-pmp"
)

// ExternalIP asks the local gateway for the WAN address without requesting a
// port mapping. Many routers answer this even when mappings are disabled.
// Addresses that are private or otherwise unroutable (CGNAT) are rejected,
// because a peer could never reach them.
func ExternalIP(ctx context.Context) (netip.Addr, error) {
	for _, d := range discoverIGDs(ctx) {
		s, err := d.ExternalIPAddress(ctx)
		if err != nil {
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil && usableWAN(ip) {
			return ip, nil
		}
	}
	if gwIP, err := gateway.DiscoverGateway(); err == nil {
		client := natpmp.NewClientWithTimeout(gwIP, 2*time.Second)
		if resp, err := client.GetExternalAddress(); err == nil {
			ip := netip.AddrFrom4(resp.ExternalIPAddress)
			if usableWAN(ip) {
				return ip, nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("could not learn a public WAN address from the router (no UPnP/NAT-PMP, or CGNAT)")
}

// usableWAN reports whether an address could actually be reached by a peer on
// the internet.
func usableWAN(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsPrivate() &&
		!ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast()
}
